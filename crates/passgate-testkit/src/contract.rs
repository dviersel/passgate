// SPDX-License-Identifier: GPL-3.0-or-later
//! Contract tests for any [`VaultPort`] (section 7.6). They run against
//! [`crate::FakeVault`] always and against the Proton adapter only with
//! `PASSGATE_E2E=1` and a dedicated test account.
//!
//! The vault under test must be logged in and contain an item
//! `pass://<vault>/<item>` with a `password` field.

use passgate_backend_api::{KeyCell, LocalKey, VaultError, VaultPort};
use passgate_domain::refs::ItemRef;
use passgate_proto::SecretValue;

use crate::canary;

/// Title of the item [`ssh_key_round_trip`] creates.
pub const SSH_CONTRACT_TITLE: &str = "passgate-contract-ssh-key";

/// Data operations fail closed while the key cell is empty (INV-1).
pub async fn locked_vault_refuses_data_access(v: &dyn VaultPort, key: &KeyCell, item: &ItemRef) {
    key.clear();
    assert!(matches!(v.list_vaults().await, Err(VaultError::Locked)));
    assert!(matches!(v.list_items(None).await, Err(VaultError::Locked)));
    assert!(matches!(v.read_item(item).await, Err(VaultError::Locked)));
    assert!(matches!(v.delete(item).await, Err(VaultError::Locked)));
    let create = v.create_ssh_key(item.vault(), "locked", SecretValue::new("unused".into()), "unused", &[]).await;
    assert!(matches!(create, Err(VaultError::Locked)));
}

/// A new SSH key item is read back by its ids with its CURRENT title and
/// vault name, a second item with the same title is refused, and a trashed
/// item is not found. The vault needs no item titled [`SSH_CONTRACT_TITLE`];
/// the one created here is left in the trash.
pub async fn ssh_key_round_trip(v: &dyn VaultPort, key: &KeyCell, unlock: LocalKey, vault: &str) {
    key.set(unlock);
    let (private_key, public_key) = canary::ssh_key();
    let details = [("Fingerprint", "SHA256:contract"), ("Key type", "Ed25519")];
    let create = || {
        let private_key = SecretValue::new(private_key.expose().to_owned());
        v.create_ssh_key(vault, SSH_CONTRACT_TITLE, private_key, &public_key, &details)
    };
    let id = create().await.expect("create SSH key");
    let vaults = v.list_vaults().await.expect("list vaults");
    let vault_id = &vaults.iter().find(|x| x.name == vault).expect("vault").id;
    let by_ids = ItemRef::new(vault_id, &id, None).expect("ids make a valid reference");

    let item = v.read_item(&by_ids).await.expect("read by ids");
    assert_eq!(
        (item.id.as_str(), item.vault.as_str(), item.title.as_str(), item.kind.as_str()),
        (id.as_str(), vault, SSH_CONTRACT_TITLE, "ssh_key")
    );
    let private = item.field("private_key").expect("private_key");
    assert!(private.secret);
    assert!(private.value.expose() == private_key.expose(), "private key changed on the way");
    let public = item.field("public_key").expect("public_key");
    assert!(!public.secret);
    assert_eq!(public.value.expose(), public_key);
    for (name, value) in details {
        let detail = item.field(name).expect(name);
        assert!(!detail.secret, "{name}");
        assert_eq!(detail.value.expose(), value);
    }

    assert!(matches!(create().await, Err(VaultError::Invalid(_))), "duplicate title");

    v.delete(&by_ids).await.expect("trash");
    assert!(matches!(v.read_item(&by_ids).await, Err(VaultError::Trashed(_))), "trashed item");
}

/// Listing and reading work when unlocked.
pub async fn unlocked_vault_reads(v: &dyn VaultPort, key: &KeyCell, unlock: LocalKey, item: &ItemRef) {
    key.set(unlock);
    let vaults = v.list_vaults().await.expect("list vaults");
    assert!(vaults.iter().any(|x| x.name == item.vault()));
    let items = v.list_items(Some(item.vault())).await.expect("list items");
    assert!(items.iter().any(|x| x.title == item.item()));
    let full = v.read_item(item).await.expect("read");
    assert!(full.field("password").is_some());
    let missing = ItemRef::new(item.vault(), "no-such-item-passgate", None).expect("valid");
    assert!(matches!(v.read_item(&missing).await, Err(VaultError::NotFound(_))));
    assert!(v.status().await.expect("status").logged_in);
}
