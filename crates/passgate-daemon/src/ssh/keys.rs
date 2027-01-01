// SPDX-License-Identifier: GPL-3.0-or-later
//! Making SSH keys and managing which ones are offered.
//!
//! Everything a request brings is checked before the prompt
//! ([`Daemon::prepare_ssh`]): `pgate` is not trusted to have done it. Private keys stay in
//! [`SigningKey`] and [`SecretValue`] and never reach a response or an error
//! (INV-9).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use passgate_domain::refs::ItemRef;
use passgate_domain::sanitize::is_deceptive;
use passgate_domain::{DenyReason, ItemKind, KeyFingerprint, Operation};
use passgate_proto::{ErrorCode, Request, Response, SecretValue, SshKeyInfo, VaultInfo};
use passgate_ssh::{KeyError, PublicKeyLine, SigningKey, comment_problem, parse_public};
use tokio::sync::Semaphore;
use tracing::warn;

use super::offered::{OfferedKey, OfferedKeys};
use crate::Daemon;
use crate::conn::Conn;
use crate::handlers::{denied, err, vault_err};

/// What to do once an SSH request is approved.
pub(crate) enum SshJob {
    /// Store a generated or imported key as a new item and offer it.
    Store {
        vault: String,
        title: String,
        key: Box<SigningKey>,
    },
    /// Offer the key of an existing item.
    Add(ItemRef),
    Remove(ItemRef),
    List,
    /// Writes are off, so the key was not even read.
    WritesDisabled,
}

fn bad(message: impl Into<String>) -> Response {
    err(ErrorCode::BadRequest, message)
}

/// Why `comment` cannot be the comment of an offered key.
fn comment_refusal(comment: &str) -> Option<&'static str> {
    comment_problem(comment).or_else(|| {
        comment.chars().any(is_deceptive).then_some("the comment has invisible or bidirectional characters")
    })
}

/// Gives `key` its comment: `wanted`, else its own, else `title`. `remedy`
/// says what to do about an unusable comment of its own.
fn commented(key: SigningKey, wanted: Option<&str>, title: &str, remedy: &str) -> Result<SigningKey, Response> {
    let comment = match wanted {
        Some(c) => c,
        None => key.comment().ok_or_else(|| bad(format!("the comment of the key is not UTF-8; {remedy}")))?,
    };
    let comment = if comment.is_empty() { title } else { comment }.to_owned();
    if let Some(problem) = comment_refusal(&comment) {
        return Err(bad(match wanted {
            Some(_) => problem.to_owned(),
            None => format!("{problem}; {remedy}"),
        }));
    }
    Ok(key.with_comment(&comment))
}

/// Refuses a vault or title that could not be named in a `pass://` reference.
fn check_names(vault: &str, title: &str) -> Result<(), Response> {
    ItemRef::new(vault, "item", None).map_err(|e| bad(format!("invalid vault: {e}")))?;
    ItemRef::new("vault", title, None).map_err(|e| bad(format!("invalid title: {e}")))?;
    Ok(())
}

/// Counts as a request in progress, so that the local key is kept.
pub(super) struct Active(Arc<Daemon>);

impl Active {
    pub(super) fn new(daemon: Arc<Daemon>) -> Self {
        daemon.active.fetch_add(1, Ordering::SeqCst);
        Self(daemon)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Runs blocking `work` once `gate` is free. The permit goes with the work,
/// so giving up on the answer does not let a second one start.
async fn one_at_a_time<T: Send + 'static>(
    gate: &Arc<Semaphore>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let permit = Arc::clone(gate).acquire_owned().await.ok()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .ok()
}

fn create_op(vault: &str, title: &str) -> Operation {
    let (vault, title) = (vault.to_owned(), title.to_owned());
    Operation::Create { vault, kind: ItemKind::SshKey, title, fields: Vec::new() }
}

fn import_op(vault: &str, title: &str, fingerprint: String) -> Operation {
    let (vault, title) = (vault.to_owned(), title.to_owned());
    Operation::ImportSshKey { vault, title, fingerprint: KeyFingerprint(fingerprint) }
}

/// The everyday name of a key type, for people.
fn key_type(algorithm: &str) -> &str {
    match algorithm {
        "ssh-ed25519" => "Ed25519",
        "ecdsa-sha2-nistp256" => "ECDSA P-256",
        "ecdsa-sha2-nistp384" => "ECDSA P-384",
        "ecdsa-sha2-nistp521" => "ECDSA P-521",
        other => other,
    }
}

impl Daemon {
    /// Checks an SSH request and names the operation to approve. Nothing is
    /// read or changed here. While writes are off no key is generated or
    /// opened: the request goes on to be refused and audited.
    pub(crate) async fn prepare_ssh(&self, request: Request) -> Result<(Operation, SshJob), Response> {
        Ok(match request {
            Request::SshCreate { vault, title, comment } => {
                check_names(&vault, &title)?;
                let comment = comment.filter(|c| !c.is_empty()).unwrap_or_else(|| title.clone());
                if let Some(problem) = comment_refusal(&comment) {
                    return Err(bad(problem));
                }
                let op = create_op(&vault, &title);
                if !self.precheck_policy().await.allow_writes() {
                    return Ok((op, SshJob::WritesDisabled));
                }
                let key = SigningKey::generate_ed25519(&comment).map_err(|e| bad(e.to_string()))?;
                (op, SshJob::Store { vault, title, key: Box::new(key) })
            }
            Request::SshImport { vault, title, comment, private_key, passphrase } => {
                check_names(&vault, &title)?;
                if !self.precheck_policy().await.allow_writes() {
                    return Ok((import_op(&vault, &title, "not read".into()), SshJob::WritesDisabled));
                }
                let open = move || {
                    SigningKey::from_openssh(private_key.expose(), passphrase.as_ref().map(SecretValue::expose))
                };
                let key = one_at_a_time(&self.derivation, open)
                    .await
                    .ok_or_else(|| err(ErrorCode::Internal, "cannot read the key"))?
                    .map_err(|e| bad(e.to_string()))?;
                let key = commented(key, comment.as_deref(), &title, "pass --comment")?;
                let op = import_op(&vault, &title, key.public().fingerprint);
                (op, SshJob::Store { vault, title, key: Box::new(key) })
            }
            Request::SshAdd { reference } => {
                let target = reference.without_field();
                (Operation::OfferSshKey { target: target.clone() }, SshJob::Add(target))
            }
            Request::SshRemove { reference } => {
                let target = reference.without_field();
                (Operation::WithdrawSshKey { target: target.clone() }, SshJob::Remove(target))
            }
            Request::SshList => (Operation::ListSshKeys, SshJob::List),
            _ => return Err(bad("unexpected request")),
        })
    }
}

fn info(title: String, vault: String, public: PublicKeyLine) -> SshKeyInfo {
    SshKeyInfo {
        title,
        vault,
        algorithm: public.algorithm,
        fingerprint: public.fingerprint,
        public_key: public.line,
        unlocked_here: false,
    }
}

/// The vault `selector` means: by id, else by its unique name.
fn select_vault(vaults: Vec<VaultInfo>, selector: &str) -> Result<VaultInfo, Response> {
    if let Some(v) = vaults.iter().find(|v| v.id == selector) {
        return Ok(v.clone());
    }
    let mut named = vaults.into_iter().filter(|v| v.name == selector);
    match (named.next(), named.next()) {
        (Some(v), None) => Ok(v),
        (None, _) => Err(err(ErrorCode::NotFound, format!("vault \"{selector}\" not found"))),
        (Some(_), Some(_)) => Err(err(ErrorCode::NotFound, format!("several vaults named \"{selector}\""))),
    }
}

impl Daemon {
    /// Runs `f` on the list of offered keys, off the async runtime.
    pub(super) async fn with_offered<T: Send + 'static>(
        &self,
        f: impl FnOnce(&OfferedKeys) -> Result<T, passgate_backend_api::KeyError> + Send + 'static,
    ) -> Result<T, String> {
        let offered = Arc::clone(&self.offered);
        match tokio::task::spawn_blocking(move || f(&offered)).await {
            Ok(r) => r.map_err(|e| e.to_string()),
            Err(_) => Err("cannot reach the list of offered SSH keys".into()),
        }
    }

    /// Changes the list with `change`, which returns the entry it displaced,
    /// and ends the unlocks of that key. Both are done even if the request is
    /// given up halfway.
    pub(super) async fn withdraw_with(
        self: &Arc<Self>,
        change: impl FnOnce(&OfferedKeys) -> Result<Option<OfferedKey>, passgate_backend_api::KeyError> + Send + 'static,
    ) -> Result<bool, String> {
        let me = Arc::clone(self);
        let work = async move {
            let displaced = me.with_offered(change).await?;
            if let Some(old) = &displaced {
                me.end_unlocks_of(old).await;
            }
            Ok(displaced.is_some())
        };
        tokio::spawn(work).await.unwrap_or_else(|_| Err("cannot change the list of offered SSH keys".into()))
    }

    /// Runs an approved write and its list update to the end, whether or
    /// not the connection still waits for it, within [`Daemon::write_timeout`].
    /// The local key is kept until then. `unsure` is what the client is told
    /// if it cannot wait: what may have happened and how to find out.
    async fn finish_apart(
        self: &Arc<Self>,
        conn: &mut Conn,
        unsure: String,
        work: impl Future<Output = Response> + Send + 'static,
    ) -> Response {
        conn.on_timeout(err(ErrorCode::Internal, unsure.clone()));
        let active = Active::new(Arc::clone(self));
        let me = Arc::clone(self);
        let message = unsure.clone();
        let task = tokio::spawn(async move {
            let response = tokio::time::timeout(me.write_timeout, work).await.unwrap_or_else(|_| {
                warn!("an SSH key write did not finish in time");
                err(ErrorCode::Internal, message)
            });
            drop(active);
            me.after_request().await;
            response
        });
        task.await.unwrap_or_else(|_| err(ErrorCode::Internal, unsure))
    }

    /// Serves an approved SSH request. `clears` was taken before the
    /// approval.
    pub(crate) async fn serve_ssh(self: &Arc<Self>, job: SshJob, clears: u64, conn: &mut Conn) -> Response {
        let served = match job {
            SshJob::Store { vault, title, key } => {
                let unsure = format!(
                    "the request timed out; the item \"{title}\" may exist: check `pgate ssh list`, and if it is \
                     not there run `pgate ssh add \"pass://{vault}/{title}\"`"
                );
                let me = Arc::clone(self);
                let work = async move {
                    me.store_ssh_key(&vault, title, &key, clears).await.unwrap_or_else(|refused| refused)
                };
                return self.finish_apart(conn, unsure, work).await;
            }
            SshJob::WritesDisabled => return denied(DenyReason::WritesDisabled),
            SshJob::Add(reference) => self.add_ssh_key(&reference, clears).await,
            SshJob::Remove(reference) => self.remove_ssh_key(&reference).await,
            SshJob::List => self.list_ssh_keys(conn).await,
        };
        served.unwrap_or_else(|refused| refused)
    }

    async fn vault_named(&self, selector: &str) -> Result<VaultInfo, Response> {
        let vaults = self.c.vault.list_vaults().await.map_err(|e| vault_err(&e))?;
        select_vault(vaults, selector)
    }

    async fn store_ssh_key(
        &self,
        selector: &str,
        title: String,
        key: &SigningKey,
        clears: u64,
    ) -> Result<Response, Response> {
        let internal = |e: KeyError| err(ErrorCode::Internal, e.to_string());
        // Looked up first, so that nothing is created that cannot be listed.
        let vault = self.vault_named(selector).await?;
        let public = key.public();
        let pem = key.to_openssh().map_err(internal)?;
        let private_key = SecretValue::new(pem.as_str().to_owned());
        // For people who look in the Proton Pass app; never read back.
        let details = [("Fingerprint", public.fingerprint.as_str()), ("Key type", key_type(&public.algorithm))];
        let id = self
            .c
            .vault
            .create_ssh_key(&vault.id, &title, private_key, &public.line, &details)
            .await
            .map_err(|e| vault_err(&e))?;
        let entry = OfferedKey {
            public_key: public.line.clone(),
            title: title.clone(),
            vault: vault.name.clone(),
            vault_id: vault.id,
            item_id: id.clone(),
        };
        self.with_offered(move |o| o.put(entry, clears)).await.map_err(|e| {
            err(
                ErrorCode::Internal,
                format!(
                    "the item \"{title}\" was created, but its key is not offered ({e}); \
                     run `pgate ssh add \"pass://{selector}/{id}\"`"
                ),
            )
        })?;
        Ok(Response::SshKey(Box::new(info(title, vault.name, public))))
    }

    async fn add_ssh_key(self: &Arc<Self>, reference: &ItemRef, clears: u64) -> Result<Response, Response> {
        let item = self.c.vault.read_item(reference).await.map_err(|e| vault_err(&e))?;
        if item.kind != "ssh_key" {
            return Err(bad(format!("\"{}\" is not an SSH key item", reference.item())));
        }
        let stored = item.field("private_key").ok_or_else(|| bad("the item has no private key"))?;
        let key = SigningKey::from_openssh(stored.value.expose(), None).map_err(|e| {
            bad(match e {
                KeyError::Encrypted => "this key has a passphrase; import it with pgate ssh import".to_owned(),
                other => other.to_string(),
            })
        })?;
        // The stored public key is not trusted: it need not match.
        let public = commented(key, None, &item.title, "fix the item")?.public();
        let vault = self.vault_named(reference.vault()).await?;
        let entry = OfferedKey {
            public_key: public.line.clone(),
            title: item.title.clone(),
            vault: vault.name.clone(),
            vault_id: vault.id,
            item_id: item.id.clone(),
        };
        // An unlock goes on if the same key is offered again.
        let put = move |o: &OfferedKeys| {
            let new = entry.fingerprint();
            Ok(o.put(entry, clears)?.filter(|old| old.fingerprint() != new))
        };
        self.withdraw_with(put).await.map_err(|e| err(ErrorCode::Internal, e))?;
        Ok(Response::SshKey(Box::new(info(item.title.clone(), vault.name, public))))
    }

    async fn remove_ssh_key(self: &Arc<Self>, reference: &ItemRef) -> Result<Response, Response> {
        let internal = |e: String| err(ErrorCode::Internal, e);
        let keys = self.with_offered(OfferedKeys::load).await.map_err(internal)?;
        let ids: BTreeSet<String> = keys
            .into_iter()
            .filter(|k| reference.vault() == k.vault || reference.vault() == k.vault_id)
            .filter(|k| reference.item() == k.title || reference.item() == k.item_id)
            .map(|k| k.item_id)
            .collect();
        let mut ids = ids.into_iter();
        let id = match (ids.next(), ids.next()) {
            (Some(id), None) => id,
            (None, _) => return Err(err(ErrorCode::NotFound, format!("{reference} is not offered"))),
            (Some(_), Some(_)) => {
                return Err(err(
                    ErrorCode::NotFound,
                    format!("several offered keys match {reference}; use the item id"),
                ));
            }
        };
        self.withdraw_with(move |o| o.remove(&id)).await.map_err(internal)?;
        Ok(Response::Ok)
    }

    async fn list_ssh_keys(&self, conn: &Conn) -> Result<Response, Response> {
        let tab = self.tab_of(conn);
        let keys = self.with_offered(OfferedKeys::load).await.map_err(|e| err(ErrorCode::Internal, e))?;
        let unlocked = self.unlocked_in(tab.as_ref(), &keys).await;
        let listed = keys
            .into_iter()
            .zip(unlocked)
            .map(|(k, unlocked_here)| {
                let public = parse_public(&k.public_key).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
                Ok(SshKeyInfo { unlocked_here, ..info(k.title, k.vault, public) })
            })
            .collect::<Result<_, Response>>()?;
        Ok(Response::SshKeys(listed))
    }

    /// Deletes an item (already approved) and stops offering its key.
    pub(crate) async fn delete_item(self: &Arc<Self>, reference: ItemRef, conn: &mut Conn) -> Response {
        match self.with_offered(OfferedKeys::load).await {
            Ok(keys) if !keys.is_empty() => {
                self.delete_maybe_offered(&reference, &keys, conn).await.unwrap_or_else(|refused| refused)
            }
            listed => match (self.c.vault.delete(&reference).await, listed) {
                (Err(e), _) => vault_err(&e),
                (Ok(()), Ok(_)) => Response::Ok,
                (Ok(()), Err(e)) => still_offered(&e),
            },
        }
    }

    async fn delete_maybe_offered(
        self: &Arc<Self>,
        reference: &ItemRef,
        keys: &[OfferedKey],
        conn: &mut Conn,
    ) -> Result<Response, Response> {
        // Resolved once and deleted by id, so that the item trashed is the
        // one whose key is withdrawn: the list may know it under an older
        // title, and another item may take its title at any moment.
        let exact = |vault: &str, item: &str| ItemRef::new(vault, item, None).map_err(|e| bad(e.to_string()));
        let vault = self.vault_named(reference.vault()).await?;
        let selected = exact(&vault.id, reference.item())?;
        let item = self.c.vault.read_item(&selected).await.map_err(|e| vault_err(&e))?;
        let target = exact(&vault.id, &item.id)?;
        if !keys.iter().any(|k| k.item_id == item.id) {
            self.c.vault.delete(&target).await.map_err(|e| vault_err(&e))?;
            return Ok(Response::Ok);
        }
        let unsure = format!(
            "the request timed out; {reference} may be in the trash with its key still offered: check \
             `pgate ssh list`, and stop offering it with `pgate ssh remove`"
        );
        let me = Arc::clone(self);
        let work = async move {
            if let Err(e) = me.c.vault.delete(&target).await {
                return vault_err(&e);
            }
            let id = item.id;
            match me.withdraw_with(move |o| o.remove(&id)).await {
                Ok(_) => Response::Ok,
                Err(e) => still_offered(&e),
            }
        };
        Ok(self.finish_apart(conn, unsure, work).await)
    }
}

fn still_offered(reason: &str) -> Response {
    err(ErrorCode::Internal, format!("the item was moved to trash, but its SSH key may still be offered ({reason})"))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::sync::Semaphore;

    use super::one_at_a_time;

    #[tokio::test(flavor = "multi_thread")]
    async fn only_one_key_is_opened_at_a_time_even_if_nobody_waits() {
        let gate = Arc::new(Semaphore::new(1));
        let (running, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let work = || {
            let (running, most) = (Arc::clone(&running), Arc::clone(&most));
            move || {
                most.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(50));
                running.fetch_sub(1, Ordering::SeqCst);
            }
        };
        // Given up on while its work runs: the next one must still wait.
        let abandoned = tokio::time::timeout(Duration::from_millis(5), one_at_a_time(&gate, work())).await;
        assert!(abandoned.is_err());
        let (a, b) = tokio::join!(one_at_a_time(&gate, work()), one_at_a_time(&gate, work()));
        assert!(a.is_some() && b.is_some());
        assert_eq!(most.load(Ordering::SeqCst), 1);
    }
}
