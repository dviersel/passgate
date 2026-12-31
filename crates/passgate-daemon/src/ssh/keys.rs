// SPDX-License-Identifier: GPL-3.0-or-later
//! Making SSH keys and managing which ones are offered.
//!
//! Everything a request brings is checked before the prompt ([`prepare`]):
//! `pgate` is not trusted to have done it. Private keys stay in
//! [`SigningKey`] and [`SecretValue`] and never reach a response or an error
//! (INV-9).

use std::collections::BTreeSet;
use std::sync::Arc;

use passgate_domain::refs::ItemRef;
use passgate_domain::sanitize::is_deceptive;
use passgate_domain::{ItemKind, Operation};
use passgate_proto::{ErrorCode, Request, Response, SecretValue, SshKeyInfo, VaultInfo};
use passgate_ssh::{KeyError, PublicKeyLine, SigningKey, comment_problem, parse_public};

use super::offered::{OfferedKey, OfferedKeys};
use crate::Daemon;
use crate::handlers::{err, vault_err};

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

fn store(vault: String, title: String, key: SigningKey) -> (Operation, SshJob) {
    let op =
        Operation::Create { vault: vault.clone(), kind: ItemKind::SshKey, title: title.clone(), fields: Vec::new() };
    (op, SshJob::Store { vault, title, key: Box::new(key) })
}

/// Checks an SSH request and names the operation to approve. Nothing is read
/// or changed here.
pub(crate) async fn prepare(request: Request) -> Result<(Operation, SshJob), Response> {
    Ok(match request {
        Request::SshCreate { vault, title, comment } => {
            check_names(&vault, &title)?;
            let comment = comment.filter(|c| !c.is_empty()).unwrap_or_else(|| title.clone());
            if let Some(problem) = comment_refusal(&comment) {
                return Err(bad(problem));
            }
            let key = SigningKey::generate_ed25519(&comment).map_err(|e| bad(e.to_string()))?;
            store(vault, title, key)
        }
        Request::SshImport { vault, title, comment, private_key, passphrase } => {
            check_names(&vault, &title)?;
            // An encrypted key takes a slow key derivation to open.
            let key = tokio::task::spawn_blocking(move || {
                SigningKey::from_openssh(private_key.expose(), passphrase.as_ref().map(SecretValue::expose))
            })
            .await
            .map_err(|_| err(ErrorCode::Internal, "cannot read the key"))?
            .map_err(|e| bad(e.to_string()))?;
            let key = commented(key, comment.as_deref(), &title, "pass --comment")?;
            store(vault, title, key)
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

fn info(title: String, vault: String, public: PublicKeyLine) -> SshKeyInfo {
    SshKeyInfo {
        title,
        vault,
        algorithm: public.algorithm,
        fingerprint: public.fingerprint,
        public_key: public.line,
        // Task 7 adds unlocks.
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
    async fn with_offered<T: Send + 'static>(
        &self,
        f: impl FnOnce(&OfferedKeys) -> Result<T, passgate_backend_api::KeyError> + Send + 'static,
    ) -> Result<T, String> {
        let offered = Arc::clone(&self.offered);
        match tokio::task::spawn_blocking(move || f(&offered)).await {
            Ok(r) => r.map_err(|e| e.to_string()),
            Err(_) => Err("cannot reach the list of offered SSH keys".into()),
        }
    }

    /// Serves an approved SSH request. `clears` was taken before the
    /// approval.
    pub(crate) async fn serve_ssh(&self, job: SshJob, clears: u64) -> Response {
        let served = match job {
            SshJob::Store { vault, title, key } => self.store_ssh_key(&vault, title, &key, clears).await,
            SshJob::Add(reference) => self.add_ssh_key(&reference, clears).await,
            SshJob::Remove(reference) => self.remove_ssh_key(&reference).await,
            SshJob::List => self.list_ssh_keys().await,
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
        let id = self
            .c
            .vault
            .create_ssh_key(&vault.id, &title, private_key, &public.line)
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

    async fn add_ssh_key(&self, reference: &ItemRef, clears: u64) -> Result<Response, Response> {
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
        self.with_offered(move |o| o.put(entry, clears)).await.map_err(|e| err(ErrorCode::Internal, e))?;
        Ok(Response::SshKey(Box::new(info(item.title.clone(), vault.name, public))))
    }

    async fn remove_ssh_key(&self, reference: &ItemRef) -> Result<Response, Response> {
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
        self.with_offered(move |o| o.remove(&id)).await.map_err(internal)?;
        Ok(Response::Ok)
    }

    async fn list_ssh_keys(&self) -> Result<Response, Response> {
        let keys = self.with_offered(OfferedKeys::load).await.map_err(|e| err(ErrorCode::Internal, e))?;
        let listed = keys
            .into_iter()
            .map(|k| {
                let public = parse_public(&k.public_key).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
                Ok(info(k.title, k.vault, public))
            })
            .collect::<Result<_, Response>>()?;
        Ok(Response::SshKeys(listed))
    }

    /// Deletes an item (already approved) and stops offering its key.
    pub(crate) async fn delete_item(&self, reference: &ItemRef) -> Response {
        let offered = self.with_offered(OfferedKeys::load).await;
        // The id is looked up first: the list may know the item under an
        // older title, and afterwards it cannot be found any more.
        let id = match &offered {
            Ok(keys) if !keys.is_empty() => match self.c.vault.read_item(reference).await {
                Ok(item) => Some(item.id),
                Err(e) => return vault_err(&e),
            },
            _ => None,
        };
        if let Err(e) = self.c.vault.delete(reference).await {
            return vault_err(&e);
        }
        let withdrawn = match (offered, id) {
            (Err(e), _) => Err(e),
            (Ok(_), Some(id)) => self.with_offered(move |o| o.remove(&id)).await.map(drop),
            (Ok(_), None) => Ok(()),
        };
        match withdrawn {
            Ok(()) => Response::Ok,
            Err(e) => err(
                ErrorCode::Internal,
                format!("the item was moved to trash, but its SSH key may still be offered ({e})"),
            ),
        }
    }
}
