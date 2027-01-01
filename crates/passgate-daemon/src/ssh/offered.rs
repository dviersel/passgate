// SPDX-License-Identifier: GPL-3.0-or-later
//! The list of offered SSH keys: what the agent can name without Touch ID.
//!
//! It is stored through [`KeyGuard`], which only the genuine daemon can read
//! and write (INV-3), so a prompt names the key the list says it does (INV-6).
//! It holds public keys and names, never private keys. A list that cannot be
//! read is an error, never an empty list (INV-11).
//!
//! The methods block, like [`KeyGuard`]'s: call them from `spawn_blocking`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use passgate_backend_api::{KeyError, KeyGuard};
use passgate_domain::KeyFingerprint;
use passgate_ssh::parse_public;
use serde::{Deserialize, Serialize};

/// The most keys that can be offered.
pub const MAX_OFFERED_KEYS: usize = 64;
/// The version of the stored format.
const VERSION: u32 = 1;

/// One key the agent offers, and the item its private key is read from.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferedKey {
    /// The public key line (`type base64 [comment]`).
    pub public_key: String,
    /// The item title, as prompts show it.
    pub title: String,
    /// The vault name, as prompts show it.
    pub vault: String,
    /// The vault's upstream id.
    pub vault_id: String,
    /// The item's upstream id.
    pub item_id: String,
}

impl OfferedKey {
    /// The fingerprint of the public key, which every listed key has.
    pub fn fingerprint(&self) -> Option<KeyFingerprint> {
        parse_public(&self.public_key).ok().map(|p| KeyFingerprint(p.fingerprint))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    v: u32,
    keys: Vec<OfferedKey>,
}

/// The stored list. Share one instance: changes are only atomic within it.
pub struct OfferedKeys {
    guard: Arc<dyn KeyGuard>,
    /// Held from load to save, so that no change is lost.
    changing: Mutex<()>,
    /// How often the list was cleared or a logout was approved.
    clears: AtomicU64,
}

fn unreadable() -> KeyError {
    KeyError::Backend("the list of offered SSH keys is unreadable".into())
}

impl OfferedKeys {
    /// The list kept by `guard`.
    pub fn new(guard: Arc<dyn KeyGuard>) -> Self {
        Self { guard, changing: Mutex::new(()), clears: AtomicU64::new(0) }
    }

    /// The offered keys; empty if none were stored since enrolment.
    pub fn load(&self) -> Result<Vec<OfferedKey>, KeyError> {
        let Some(data) = self.guard.offered_ssh_keys()? else {
            return Ok(Vec::new());
        };
        let stored: Stored = serde_json::from_slice(&data).map_err(|_| unreadable())?;
        let valid = stored.v == VERSION
            && stored.keys.len() <= MAX_OFFERED_KEYS
            && stored.keys.iter().all(|k| parse_public(&k.public_key).is_ok());
        if valid { Ok(stored.keys) } else { Err(unreadable()) }
    }

    /// How often the list was cleared or a logout was approved. Take this before a request is
    /// approved and hand it to [`Self::put`].
    pub fn clears(&self) -> u64 {
        self.clears.load(Ordering::SeqCst)
    }

    /// Refuses every later change or signature that was approved before now,
    /// ahead of [`Self::clear_with`].
    pub fn void_approvals(&self) {
        self.clears.fetch_add(1, Ordering::SeqCst);
    }

    /// Runs `wipe` (which destroys or replaces the key, and with it the
    /// stored list) while no change is in progress, so that none can write
    /// the old list back.
    pub fn clear_with<T>(&self, wipe: impl FnOnce() -> T) -> T {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        self.void_approvals();
        wipe()
    }

    /// Adds `key`, or replaces the entry of the same item and returns the old
    /// one. An entry of another item with the same public key goes too: a
    /// signature is asked for by public key, so a second entry could never be
    /// used, or would hide this one behind an item that is gone. Refused if the
    /// list was cleared since `clears` was taken: the approval behind `key`
    /// belongs to what was cleared.
    pub fn put(&self, key: OfferedKey, clears: u64) -> Result<Option<OfferedKey>, KeyError> {
        let Ok(public) = parse_public(&key.public_key) else {
            return Err(KeyError::Backend("not a supported SSH public key".into()));
        };
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        if clears != self.clears() {
            return Err(KeyError::Backend("the list of offered SSH keys was cleared by a logout".into()));
        }
        let mut keys = self.load()?;
        let old = keys.iter().find(|k| k.item_id == key.item_id).cloned();
        let replaced = |k: &OfferedKey| {
            k.item_id == key.item_id || parse_public(&k.public_key).is_ok_and(|p| p.blob == public.blob)
        };
        let at = keys.iter().position(replaced).unwrap_or(keys.len());
        keys.retain(|k| !replaced(k));
        if keys.len() >= MAX_OFFERED_KEYS {
            return Err(KeyError::Backend(format!("no more than {MAX_OFFERED_KEYS} SSH keys can be offered")));
        }
        keys.insert(at, key);
        self.save(keys)?;
        Ok(old)
    }

    /// Gives the entry `known` the names its item has now. Does nothing if
    /// the list no longer has exactly this entry, so that a key that was
    /// removed in the meantime is not offered again.
    pub fn rename(&self, known: &OfferedKey, title: String, vault: String) -> Result<(), KeyError> {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut keys = self.load()?;
        let Some(entry) = keys.iter_mut().find(|k| *k == known) else { return Ok(()) };
        (entry.title, entry.vault) = (title, vault);
        self.save(keys)
    }

    /// Removes and returns the entry of `item_id`, if there is one.
    pub fn remove(&self, item_id: &str) -> Result<Option<OfferedKey>, KeyError> {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut keys = self.load()?;
        let Some(at) = keys.iter().position(|k| k.item_id == item_id) else { return Ok(None) };
        let old = keys.remove(at);
        self.save(keys)?;
        Ok(Some(old))
    }

    /// The entry whose public key has the wire encoding `blob`.
    pub fn find(&self, blob: &[u8]) -> Result<Option<OfferedKey>, KeyError> {
        Ok(self.load()?.into_iter().find(|k| parse_public(&k.public_key).is_ok_and(|p| p.blob == blob)))
    }

    fn save(&self, keys: Vec<OfferedKey>) -> Result<(), KeyError> {
        let data = serde_json::to_vec(&Stored { v: VERSION, keys })
            .map_err(|_| KeyError::Backend("cannot encode the list of offered SSH keys".into()))?;
        self.guard.set_offered_ssh_keys(&data)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use passgate_backend_api::{KeyError, KeyGuard, LocalKey, PromptCancel};
    use passgate_domain::ApprovalPrompt;
    use passgate_ssh::{SigningKey, parse_public};

    use super::*;

    /// Only the offered-key methods of a key guard. Reading is slow, so that
    /// unprotected load-change-save cycles overlap.
    #[derive(Default)]
    struct Guard {
        data: Mutex<Option<Vec<u8>>>,
        broken: bool,
    }

    impl KeyGuard for Guard {
        fn is_enrolled(&self) -> bool {
            true
        }
        fn enroll(&self) -> Result<LocalKey, KeyError> {
            unimplemented!()
        }
        fn unlock(&self, _: &ApprovalPrompt, _: &PromptCancel) -> Result<LocalKey, KeyError> {
            unimplemented!()
        }
        fn destroy(&self) -> Result<(), KeyError> {
            unimplemented!()
        }
        fn policy_generation(&self) -> Result<Option<u64>, KeyError> {
            unimplemented!()
        }
        fn set_policy_generation(&self, _: u64) -> Result<(), KeyError> {
            unimplemented!()
        }
        fn offered_ssh_keys(&self) -> Result<Option<Vec<u8>>, KeyError> {
            if self.broken {
                return Err(KeyError::Backend("unreadable".into()));
            }
            let data = self.data.lock().unwrap().clone();
            std::thread::sleep(Duration::from_millis(2));
            Ok(data)
        }
        fn set_offered_ssh_keys(&self, data: &[u8]) -> Result<(), KeyError> {
            *self.data.lock().unwrap() = Some(data.to_vec());
            Ok(())
        }
    }

    fn list() -> (Arc<Guard>, OfferedKeys) {
        let guard = Arc::new(Guard::default());
        (Arc::clone(&guard), OfferedKeys::new(guard))
    }

    fn public_line() -> String {
        SigningKey::generate_ed25519("laptop").unwrap().public().line
    }

    fn entry(item: &str, public_key: &str) -> OfferedKey {
        OfferedKey {
            public_key: public_key.into(),
            title: format!("title of {item}"),
            vault: "Work".into(),
            vault_id: "share-Work".into(),
            item_id: item.into(),
        }
    }

    #[test]
    fn nothing_stored_is_an_empty_list() {
        let (_, keys) = list();
        assert!(keys.load().unwrap().is_empty());
    }

    #[test]
    fn put_replaces_same_item() {
        let (guard, keys) = list();
        let line = public_line();
        keys.put(entry("a", &line), 0).unwrap();
        keys.put(entry("b", &public_line()), 0).unwrap();
        let mut renamed = entry("a", &line);
        renamed.title = "new title".into();
        assert!(keys.put(renamed.clone(), 0).unwrap().unwrap() == entry("a", &line));
        let stored = OfferedKeys::new(guard.clone()).load().unwrap();
        assert_eq!(stored.len(), 2);
        assert!(stored[0] == renamed);
        let json = String::from_utf8(guard.data.lock().unwrap().clone().unwrap()).unwrap();
        assert!(json.starts_with(r#"{"v":1,"keys":[{"#), "{json}");
    }

    /// A key that is imported again after its item was deleted in Proton must
    /// not stay behind the entry of the deleted item.
    #[test]
    fn put_lists_a_key_once_and_the_newest_item_wins() {
        let (guard, keys) = list();
        let (line, other) = (public_line(), public_line());
        let commented = format!("{} elsewhere", line.rsplit_once(' ').unwrap().0);
        keys.put(entry("deleted", &line), 0).unwrap();
        keys.put(entry("other", &other), 0).unwrap();
        // No entry of this item was there, so there is none to report.
        assert!(keys.put(entry("again", &commented), 0).unwrap().is_none());
        let items = |keys: &OfferedKeys| keys.load().unwrap().into_iter().map(|k| k.item_id).collect::<Vec<_>>();
        assert_eq!(items(&keys), ["again", "other"]);
        let asked = parse_public(&line).unwrap();
        assert_eq!(keys.find(&asked.blob).unwrap().unwrap().item_id, "again");

        // A list from before this rule is put right by adding the live item.
        let both = vec![entry("deleted", &line), entry("other", &other), entry("again", &line)];
        guard.set_offered_ssh_keys(&serde_json::to_vec(&Stored { v: VERSION, keys: both }).unwrap()).unwrap();
        assert!(keys.put(entry("again", &line), 0).unwrap().unwrap() == entry("again", &line));
        assert_eq!(items(&keys), ["again", "other"]);

        // An item that now holds another item's key: both old entries go, and
        // the item's own old key is reported.
        assert!(keys.put(entry("other", &line), 0).unwrap().unwrap() == entry("other", &other));
        assert_eq!(items(&keys), ["other"]);
    }

    #[test]
    fn remove_drops_only_that_item() {
        let (_, keys) = list();
        let line = public_line();
        keys.put(entry("a", &line), 0).unwrap();
        keys.put(entry("b", &public_line()), 0).unwrap();
        assert!(keys.remove("a").unwrap().unwrap() == entry("a", &line));
        assert!(keys.remove("a").unwrap().is_none());
        let left = keys.load().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].item_id, "b");
    }

    #[test]
    fn rename_never_offers_a_removed_key_again() {
        let (_, keys) = list();
        let known = entry("a", &public_line());
        keys.put(known.clone(), 0).unwrap();
        keys.rename(&known, "new".into(), "Home".into()).unwrap();
        let stored = keys.load().unwrap();
        assert_eq!((stored[0].title.as_str(), stored[0].vault.as_str()), ("new", "Home"));
        // The entry is not the one that was read any more.
        keys.rename(&known, "newer".into(), "Home".into()).unwrap();
        assert_eq!(keys.load().unwrap()[0].title, "new");
        keys.remove("a").unwrap();
        keys.rename(&known, "new".into(), "Home".into()).unwrap();
        assert!(keys.load().unwrap().is_empty());
    }

    #[test]
    fn find_by_blob_ignores_comment() {
        let (_, keys) = list();
        let line = public_line();
        keys.put(entry("a", &line), 0).unwrap();
        let without_comment = line.rsplit_once(' ').unwrap().0;
        let asked = parse_public(&format!("{without_comment} another comment")).unwrap();
        assert_eq!(keys.find(&asked.blob).unwrap().unwrap().item_id, "a");
        let other = parse_public(&public_line()).unwrap();
        assert!(keys.find(&other.blob).unwrap().is_none());
    }

    #[test]
    fn inv11_corrupt_list_is_an_error() {
        let line = public_line();
        let good = format!(r#"{{"public_key":"{line}","title":"t","vault":"v","vault_id":"s","item_id":"i"}}"#);
        for bad in [
            String::new(),
            "not json".into(),
            "[]".into(),
            r#"{"keys":[]}"#.into(),
            r#"{"v":2,"keys":[]}"#.into(),
            r#"{"v":1,"keys":[],"extra":1}"#.into(),
            format!(r#"{{"v":1,"keys":[{}]}}"#, good.replace(r#""title":"t""#, r#""title":"t","extra":1"#)),
            format!(r#"{{"v":1,"keys":[{}]}}"#, good.replace(&line, "not a key")),
            format!(r#"{{"v":1,"keys":[{}]}}"#, vec![good.clone(); MAX_OFFERED_KEYS + 1].join(",")),
        ] {
            let (guard, keys) = list();
            guard.set_offered_ssh_keys(bad.as_bytes()).unwrap();
            assert!(keys.load().is_err(), "{bad}");
            assert!(keys.find(b"blob").is_err(), "{bad}");
            // A change must not replace a list that cannot be read.
            assert!(keys.put(entry("a", &line), 0).is_err(), "{bad}");
            assert!(keys.remove("i").is_err(), "{bad}");
            assert!(guard.data.lock().unwrap().as_deref() == Some(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn inv11_unreadable_guard_is_an_error() {
        let keys = OfferedKeys::new(Arc::new(Guard { broken: true, ..Guard::default() }));
        assert!(keys.load().is_err());
        assert!(keys.put(entry("a", &public_line()), 0).is_err());
    }

    #[test]
    fn refuses_a_public_key_that_could_not_be_read_back() {
        let (guard, keys) = list();
        assert!(keys.put(entry("a", "not a key"), 0).is_err());
        assert!(guard.data.lock().unwrap().is_none());
    }

    #[test]
    fn refuses_more_than_64_keys() {
        let (_, keys) = list();
        let first = public_line();
        keys.put(entry("0", &first), 0).unwrap();
        for n in 1..MAX_OFFERED_KEYS {
            keys.put(entry(&n.to_string(), &public_line()), 0).unwrap();
        }
        assert!(keys.put(entry("one-too-many", &public_line()), 0).is_err());
        // Replacing is still possible when the list is full.
        keys.put(entry("0", &first), 0).unwrap();
        keys.put(entry("imported again", &first), 0).unwrap();
        assert_eq!(keys.load().unwrap().len(), MAX_OFFERED_KEYS);
    }

    #[test]
    fn inv11_a_change_from_before_a_clear_is_refused() {
        let (guard, keys) = list();
        let before = keys.clears();
        keys.clear_with(|| *guard.data.lock().unwrap() = None);
        assert!(keys.put(entry("a", &public_line()), before).is_err());
        assert!(guard.data.lock().unwrap().is_none());
        keys.put(entry("a", &public_line()), keys.clears()).unwrap();
    }

    #[test]
    fn inv11_clearing_is_not_undone_by_a_change_in_progress() {
        for _ in 0..20 {
            let (guard, keys) = list();
            keys.put(entry("a", &public_line()), 0).unwrap();
            let line = public_line();
            std::thread::scope(|s| {
                // Loading is slow, so the clear falls inside this change.
                s.spawn(|| drop(keys.put(entry("b", &line), 0)));
                s.spawn(|| keys.clear_with(|| *guard.data.lock().unwrap() = None));
            });
            assert!(guard.data.lock().unwrap().is_none());
        }
    }

    #[test]
    fn simultaneous_changes_are_not_lost() {
        let (_, keys) = list();
        std::thread::scope(|s| {
            for n in 0..8 {
                let keys = &keys;
                s.spawn(move || keys.put(entry(&n.to_string(), &public_line()), 0).unwrap());
            }
        });
        assert_eq!(keys.load().unwrap().len(), 8);
    }
}
