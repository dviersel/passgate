// SPDX-License-Identifier: GPL-3.0-or-later
//! In-memory [`VaultPort`] used by every automated test above the Proton
//! adapter. It enforces the key cell like a real adapter: all data
//! operations fail with `Locked` when the daemon has not unlocked the key.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use passgate_backend_api::{Item, KeyCell, LoginUi, NewItemSpec, VaultError, VaultPort, VaultStatus};
use passgate_domain::ItemKind;
use passgate_domain::refs::ItemRef;
use passgate_proto::{FieldChange, FieldValue, ItemSummary, SecretValue, VaultInfo};
use tokio::sync::{Mutex, OwnedRwLockWriteGuard, RwLock};

use crate::canary::{AWS_SECRET, CUSTOM_TOKEN, GITHUB_PASSWORD, GITHUB_TOTP, NOTE_TEXT};

#[derive(Clone)]
struct StoredItem {
    id: String,
    vault: String,
    title: String,
    kind: String,
    fields: Vec<(String, bool, String)>,
}

struct State {
    logged_in: bool,
    items: Vec<StoredItem>,
    vaults: Vec<String>,
    next_id: u64,
    trashed: Vec<StoredItem>,
}

/// In-memory vault.
pub struct FakeVault {
    key: KeyCell,
    state: Mutex<State>,
    /// Held for reading by creating an SSH key, by deleting and by logging out.
    writes: Arc<RwLock<()>>,
    /// Held for reading by reading an item.
    reads: Arc<RwLock<()>>,
    /// Calls that [`Self::hold_writes`] and [`Self::hold_reads`] can hold.
    writes_started: AtomicUsize,
    reads_started: AtomicUsize,
    reads_finished: AtomicUsize,
    panic_on_read: AtomicBool,
    fail_read: std::sync::Mutex<Option<VaultError>>,
}

impl FakeVault {
    /// Empty vault, logged out.
    pub fn new(key: KeyCell) -> Self {
        Self {
            key,
            writes: Arc::default(),
            reads: Arc::default(),
            writes_started: AtomicUsize::new(0),
            reads_started: AtomicUsize::new(0),
            reads_finished: AtomicUsize::new(0),
            panic_on_read: AtomicBool::new(false),
            fail_read: std::sync::Mutex::default(),
            state: Mutex::new(State {
                logged_in: false,
                items: Vec::new(),
                vaults: Vec::new(),
                next_id: 1,
                trashed: Vec::new(),
            }),
        }
    }

    /// Logged in, with vaults `Test` and `Work` holding canary items.
    pub fn seeded(key: KeyCell) -> Self {
        let v = Self::new(key);
        {
            let mut s = v.state.try_lock().expect("fresh");
            s.logged_in = true;
            s.vaults = vec!["Test".into(), "Work".into()];
            let mk = |id: &str, vault: &str, title: &str, kind: &str, fields: &[(&str, bool, &str)]| StoredItem {
                id: id.into(),
                vault: vault.into(),
                title: title.into(),
                kind: kind.into(),
                fields: fields.iter().map(|(n, s, val)| ((*n).to_owned(), *s, (*val).to_owned())).collect(),
            };
            s.items = vec![
                mk(
                    "item-github",
                    "Test",
                    "Github",
                    "login",
                    &[
                        ("username", false, "octocat"),
                        ("password", true, GITHUB_PASSWORD),
                        ("url", false, "https://github.com"),
                        ("totp", true, GITHUB_TOTP),
                        ("api-token", true, CUSTOM_TOKEN),
                    ],
                ),
                mk(
                    "item-gitlab",
                    "Test",
                    "Gitlab",
                    "login",
                    &[("username", false, "tanuki"), ("password", true, "gitlab-pw")],
                ),
                mk("item-note", "Test", "Recovery codes", "note", &[("note", true, NOTE_TEXT)]),
                mk("item-aws", "Work", "AWS", "login", &[("username", false, "admin"), ("password", true, AWS_SECRET)]),
            ];
        }
        v
    }

    async fn unlocked(&self) -> Result<tokio::sync::MutexGuard<'_, State>, VaultError> {
        if !self.key.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let s = self.state.lock().await;
        if !s.logged_in {
            return Err(VaultError::NotLoggedIn);
        }
        Ok(s)
    }

    /// Makes SSH key creation, deletion and logging out wait, like a slow upstream,
    /// until the guard is dropped.
    pub async fn hold_writes(&self) -> OwnedRwLockWriteGuard<()> {
        Arc::clone(&self.writes).write_owned().await
    }

    /// Makes reading an item wait, like a slow upstream, until the guard is
    /// dropped.
    pub async fn hold_reads(&self) -> OwnedRwLockWriteGuard<()> {
        Arc::clone(&self.reads).write_owned().await
    }

    /// How many calls that [`Self::hold_writes`] can hold were started.
    pub fn writes_started(&self) -> usize {
        self.writes_started.load(Ordering::SeqCst)
    }

    /// How many item reads were started.
    pub fn reads_started(&self) -> usize {
        self.reads_started.load(Ordering::SeqCst)
    }

    /// How many item reads ran to their end, with or without a result.
    pub fn reads_finished(&self) -> usize {
        self.reads_finished.load(Ordering::SeqCst)
    }

    /// Makes the next item read panic.
    pub fn panic_on_next_read(&self) {
        self.panic_on_read.store(true, Ordering::SeqCst);
    }

    /// Makes the next item read fail with `error`.
    ///
    /// # Panics
    ///
    /// Panics if an earlier read panicked while taking its error.
    pub fn fail_next_read(&self, error: VaultError) {
        *self.fail_read.lock().expect("not poisoned") = Some(error);
    }

    /// Loses the Proton session, or gets it back, without a logout.
    pub async fn set_logged_in(&self, logged_in: bool) {
        self.state.lock().await.logged_in = logged_in;
    }

    /// Titles of trashed items (test inspection).
    pub async fn trashed_titles(&self) -> Vec<String> {
        self.state.lock().await.trashed.iter().map(|i| i.title.clone()).collect()
    }

    /// Renames an item, as another Proton client would.
    ///
    /// # Panics
    ///
    /// Panics if there is no item `id`.
    pub async fn rename_item(&self, id: &str, title: &str) {
        let mut s = self.state.lock().await;
        let item = s.items.iter_mut().find(|i| i.id == id).expect("item to rename");
        title.clone_into(&mut item.title);
    }

    /// Trashes an item, as another Proton client would.
    ///
    /// # Panics
    ///
    /// Panics if there is no item `id`.
    pub async fn trash_item(&self, id: &str) {
        let mut s = self.state.lock().await;
        let at = s.items.iter().position(|i| i.id == id).expect("item to trash");
        let item = s.items.remove(at);
        s.trashed.push(item);
    }

    /// Changes the value of a field, as another Proton client would.
    ///
    /// # Panics
    ///
    /// Panics if there is no item `id` or it has no such field.
    pub async fn change_field(&self, id: &str, field: &str, value: &str) {
        let mut s = self.state.lock().await;
        let item = s.items.iter_mut().find(|i| i.id == id).expect("item to change");
        let field = item.fields.iter_mut().find(|f| f.0 == field).expect("field to change");
        value.clone_into(&mut field.2);
    }
}

/// The vault name a selector means: the name itself or its id, `share-<name>`.
fn vault_name<'a>(vaults: &[String], selector: &'a str) -> &'a str {
    selector.strip_prefix("share-").filter(|name| vaults.iter().any(|v| v == name)).unwrap_or(selector)
}

/// The name of the vault for a new item, refusing a title already in it.
fn vault_for_new_item(s: &State, selector: &str, title: &str) -> Result<String, VaultError> {
    let vault = vault_name(&s.vaults, selector);
    if !s.vaults.iter().any(|v| v == vault) {
        return Err(VaultError::NotFound(format!("vault \"{selector}\"")));
    }
    if s.items.iter().any(|i| i.vault == vault && i.title == title) {
        return Err(VaultError::Invalid(format!("an item titled \"{title}\" already exists in \"{vault}\"")));
    }
    Ok(vault.to_owned())
}

/// Like the Proton adapter: an active item by id or title, else certainty
/// about a trashed one by id.
fn find<'a>(s: &'a mut State, r: &ItemRef) -> Result<&'a mut StoredItem, VaultError> {
    let vault = vault_name(&s.vaults, r.vault());
    let items = &mut s.items;
    let matches: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, i)| (i.vault == vault) && (i.title == r.item() || i.id == r.item()))
        .map(|(n, _)| n)
        .collect();
    match matches.as_slice() {
        [] if s.trashed.iter().any(|i| i.vault == vault && i.id == r.item()) => {
            Err(VaultError::Trashed(format!("item \"{}\"", r.item())))
        }
        [] => Err(VaultError::NotFound(format!("item \"{}\" in vault \"{}\"", r.item(), r.vault()))),
        [n] => Ok(&mut items[*n]),
        _ => Err(VaultError::Ambiguous(format!("several items titled \"{}\"", r.item()))),
    }
}

#[async_trait]
impl VaultPort for FakeVault {
    async fn status(&self) -> Result<VaultStatus, VaultError> {
        Ok(VaultStatus { logged_in: self.state.lock().await.logged_in })
    }

    async fn login(&self, ui: &mut dyn LoginUi) -> Result<(), VaultError> {
        if !self.key.is_unlocked() {
            return Err(VaultError::Locked);
        }
        ui.open_url("https://account.proton.me/desktop/login?app=pass#fake").await?;
        let mut s = self.state.lock().await;
        s.logged_in = true;
        if s.vaults.is_empty() {
            s.vaults.push("Personal".into());
        }
        Ok(())
    }

    async fn logout(&self) -> Result<(), VaultError> {
        self.writes_started.fetch_add(1, Ordering::SeqCst);
        let _open = self.writes.read().await;
        let mut s = self.state.lock().await;
        s.logged_in = false;
        s.items.clear();
        s.vaults.clear();
        Ok(())
    }

    async fn list_vaults(&self) -> Result<Vec<VaultInfo>, VaultError> {
        let s = self.unlocked().await?;
        Ok(s.vaults.iter().map(|v| VaultInfo { id: format!("share-{v}"), name: v.clone() }).collect())
    }

    async fn list_items(&self, vault: Option<&str>) -> Result<Vec<ItemSummary>, VaultError> {
        let s = self.unlocked().await?;
        let vault = vault.map(|v| vault_name(&s.vaults, v));
        if let Some(v) = vault
            && !s.vaults.iter().any(|x| x == v)
        {
            return Err(VaultError::NotFound(format!("vault \"{v}\"")));
        }
        Ok(s.items
            .iter()
            .filter(|i| vault.is_none_or(|v| v == i.vault))
            .map(|i| ItemSummary {
                id: i.id.clone(),
                vault: i.vault.clone(),
                title: i.title.clone(),
                kind: i.kind.clone(),
            })
            .collect())
    }

    async fn read_item(&self, reference: &ItemRef) -> Result<Item, VaultError> {
        self.reads_started.fetch_add(1, Ordering::SeqCst);
        let _open = self.reads.read().await;
        self.reads_finished.fetch_add(1, Ordering::SeqCst);
        assert!(!self.panic_on_read.swap(false, Ordering::SeqCst), "told to panic");
        if let Some(error) = self.fail_read.lock().expect("not poisoned").take() {
            return Err(error);
        }
        let mut s = self.unlocked().await?;
        let i = find(&mut s, reference)?;
        Ok(Item {
            id: i.id.clone(),
            vault: i.vault.clone(),
            title: i.title.clone(),
            kind: i.kind.clone(),
            fields: i
                .fields
                .iter()
                .map(|(n, secret, v)| FieldValue {
                    name: n.clone(),
                    secret: *secret,
                    value: SecretValue::new(v.clone()),
                })
                .collect(),
        })
    }

    async fn create(&self, item: NewItemSpec) -> Result<String, VaultError> {
        let mut s = self.unlocked().await?;
        let ssh_key = || VaultError::Invalid("use pgate ssh create".into());
        if item.kind == ItemKind::SshKey {
            return Err(ssh_key());
        }
        if item.kind == ItemKind::Login && item.note.is_some() {
            return Err(VaultError::Invalid("a login item takes no note".into()));
        }
        if matches!(item.kind, ItemKind::Note | ItemKind::Custom)
            && (item.username.is_some() || item.url.is_some() || item.password.is_some())
        {
            return Err(VaultError::Invalid("a note or custom item takes no username, url or password".into()));
        }
        let vault = vault_for_new_item(&s, &item.vault, &item.title)?;
        let id = format!("item-new-{}", s.next_id);
        s.next_id += 1;
        let mut fields = Vec::new();
        if let Some(u) = item.username {
            fields.push(("username".to_owned(), false, u));
        }
        if let Some(p) = &item.password {
            fields.push(("password".to_owned(), true, p.expose().to_owned()));
        }
        if let Some(u) = item.url {
            fields.push(("url".to_owned(), false, u));
        }
        if let Some(n) = &item.note {
            fields.push(("note".to_owned(), true, n.expose().to_owned()));
        }
        for f in &item.fields {
            fields.push((f.field.clone(), true, f.value.expose().to_owned()));
        }
        let kind = match item.kind {
            ItemKind::Login => "login",
            ItemKind::Note => "note",
            ItemKind::Custom => "custom",
            ItemKind::SshKey => return Err(ssh_key()),
        };
        s.items.push(StoredItem { id: id.clone(), vault, title: item.title, kind: kind.into(), fields });
        Ok(id)
    }

    async fn create_ssh_key(
        &self,
        vault: &str,
        title: &str,
        private_key: SecretValue,
        public_key: &str,
        details: &[(&str, &str)],
    ) -> Result<String, VaultError> {
        self.writes_started.fetch_add(1, Ordering::SeqCst);
        let _open = self.writes.read().await;
        let mut s = self.unlocked().await?;
        let vault = vault_for_new_item(&s, vault, title)?;
        let id = format!("item-new-{}", s.next_id);
        s.next_id += 1;
        let mut fields = vec![
            ("private_key".to_owned(), true, private_key.expose().to_owned()),
            ("public_key".to_owned(), false, public_key.to_owned()),
        ];
        fields.extend(details.iter().map(|(name, value)| ((*name).to_owned(), false, (*value).to_owned())));
        s.items.push(StoredItem { id: id.clone(), vault, title: title.to_owned(), kind: "ssh_key".into(), fields });
        Ok(id)
    }

    async fn edit(&self, reference: &ItemRef, changes: Vec<FieldChange>) -> Result<(), VaultError> {
        let mut s = self.unlocked().await?;
        let i = find(&mut s, reference)?;
        for c in changes {
            if let Some(f) = i.fields.iter_mut().find(|f| f.0 == c.field) {
                c.value.expose().clone_into(&mut f.2);
            } else {
                i.fields.push((c.field, true, c.value.expose().to_owned()));
            }
        }
        Ok(())
    }

    async fn delete(&self, reference: &ItemRef) -> Result<(), VaultError> {
        self.writes_started.fetch_add(1, Ordering::SeqCst);
        let _open = self.writes.read().await;
        let mut s = self.unlocked().await?;
        let id = find(&mut s, reference)?.id.clone();
        let pos = s.items.iter().position(|i| i.id == id).expect("found above");
        let item = s.items.remove(pos);
        s.trashed.push(item);
        Ok(())
    }
}
