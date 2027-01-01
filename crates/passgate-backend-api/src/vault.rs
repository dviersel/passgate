// SPDX-License-Identifier: GPL-3.0-or-later
//! The vault port: what the daemon needs from Proton Pass.
//!
//! The daemon calls these methods only after it decided to allow the
//! request. Implementations read the local key from the shared
//! [`crate::KeyCell`] and must fail with [`VaultError::Locked`] when it is
//! empty (defence in depth for INV-1).

use async_trait::async_trait;
use passgate_domain::refs::ItemRef;
use passgate_proto::{FieldChange, FieldValue, ItemSummary, NewItem, PromptKind, SecretValue, VaultInfo};
use thiserror::Error;

/// Fields of a new item (same shape as on the wire).
pub type NewItemSpec = NewItem;

/// A full item.
#[derive(Debug)]
pub struct Item {
    /// Upstream item id.
    pub id: String,
    /// Vault name.
    pub vault: String,
    /// Title.
    pub title: String,
    /// Kind ("login", "note", ...).
    pub kind: String,
    /// Fields with canonical names (`username`, `password`, `email`, `url`,
    /// `totp`, `note`, custom field names).
    pub fields: Vec<FieldValue>,
}

impl Item {
    /// Finds a field by exact name, else case-insensitively (as `pass-cli`
    /// does).
    pub fn field(&self, name: &str) -> Option<&FieldValue> {
        self.fields
            .iter()
            .find(|f| f.name == name)
            .or_else(|| self.fields.iter().find(|f| f.name.eq_ignore_ascii_case(name)))
    }
}

/// Session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultStatus {
    /// A Proton session is stored.
    pub logged_in: bool,
}

/// Errors. Messages never contain secret values.
#[derive(Debug, Error)]
pub enum VaultError {
    /// The local key is not in memory.
    #[error("vault is locked")]
    Locked,
    /// No session.
    #[error("not logged in; run `pgate login`")]
    NotLoggedIn,
    /// Vault, item or field not found. Not proof that it is gone: the Proton
    /// library leaves out what it cannot open, for example when fetching a
    /// key fails halfway.
    #[error("not found: {0}")]
    NotFound(String),
    /// The item with this id is in the trash. Certain, unlike
    /// [`VaultError::NotFound`].
    #[error("not found: {0} is in the trash")]
    Trashed(String),
    /// More than one item matches a title.
    #[error("ambiguous: {0}")]
    Ambiguous(String),
    /// Invalid input.
    #[error("invalid: {0}")]
    Invalid(String),
    /// Upstream or I/O failure.
    #[error("vault error: {0}")]
    Upstream(String),
}

/// Interaction with the user during login, relayed over IPC to `pgate`.
#[async_trait]
pub trait LoginUi: Send {
    /// Asks the user to open `url` (web login).
    async fn open_url(&mut self, url: &str) -> Result<(), VaultError>;
    /// Shows progress.
    async fn progress(&mut self, message: &str) -> Result<(), VaultError>;
    /// Asks for input.
    async fn prompt(&mut self, kind: PromptKind, message: &str) -> Result<SecretValue, VaultError>;
}

/// Proton Pass operations.
#[async_trait]
pub trait VaultPort: Send + Sync {
    /// Whether a session exists. Must not need the key or reveal data.
    async fn status(&self) -> Result<VaultStatus, VaultError>;
    /// Logs in. The key cell holds a freshly enrolled key.
    async fn login(&self, ui: &mut dyn LoginUi) -> Result<(), VaultError>;
    /// Logs out remotely (best effort) and wipes local data.
    async fn logout(&self) -> Result<(), VaultError>;
    /// Lists vaults.
    async fn list_vaults(&self) -> Result<Vec<VaultInfo>, VaultError>;
    /// Lists items of one vault or all vaults.
    async fn list_items(&self, vault: Option<&str>) -> Result<Vec<ItemSummary>, VaultError>;
    /// Reads an item (the reference's field is ignored). The reference may
    /// name the vault and item by id; the result carries the current vault
    /// name and title. A trashed item is [`VaultError::Trashed`] when named by
    /// id, and not found by title.
    async fn read_item(&self, reference: &ItemRef) -> Result<Item, VaultError>;
    /// Creates an item; returns its id.
    async fn create(&self, item: NewItemSpec) -> Result<String, VaultError>;
    /// Creates an SSH key item without a passphrase; returns its id. Like
    /// [`VaultPort::create`], it refuses the title of an existing active
    /// item in the vault. The private key is never put in an error (INV-9).
    /// `details` are names and values the vault's own app shows as plain text
    /// next to the key. They are for people only: nothing reads them back.
    async fn create_ssh_key(
        &self,
        vault: &str,
        title: &str,
        private_key: SecretValue,
        public_key: &str,
        details: &[(&str, &str)],
    ) -> Result<String, VaultError>;
    /// Changes fields of an item.
    async fn edit(&self, reference: &ItemRef, changes: Vec<FieldChange>) -> Result<(), VaultError>;
    /// Deletes (trashes) an item.
    async fn delete(&self, reference: &ItemRef) -> Result<(), VaultError>;
    /// Called when the daemon forgets the local key: drop every decrypted
    /// cache, database handle and client holding key material.
    async fn on_lock(&self) {}
}
