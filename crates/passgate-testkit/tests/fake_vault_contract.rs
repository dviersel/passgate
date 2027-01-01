// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(missing_docs, clippy::doc_markdown, clippy::unused_async)]
use passgate_backend_api::{KeyCell, LocalKey, VaultError, VaultPort};
use passgate_domain::refs::ItemRef;
use passgate_testkit::{FakeVault, contract};

#[tokio::test]
async fn fake_vault_meets_vault_contract() {
    let key = KeyCell::new();
    let v = FakeVault::seeded(key.clone());
    let item = ItemRef::parse("pass://Test/Github").unwrap();
    contract::locked_vault_refuses_data_access(&v, &key, &item).await;
    contract::unlocked_vault_reads(&v, &key, LocalKey::generate(), &item).await;
}

#[tokio::test]
async fn ssh_key_round_trip() {
    let key = KeyCell::new();
    let v = FakeVault::seeded(key.clone());
    contract::ssh_key_round_trip(&v, &key, LocalKey::generate(), "Test").await;
}

#[tokio::test]
async fn read_by_ids_reports_the_new_title_after_a_rename() {
    let key = KeyCell::new();
    key.set(LocalKey::generate());
    let v = FakeVault::seeded(key);
    let by_ids = ItemRef::new("share-Test", "item-github", None).unwrap();
    v.rename_item("item-github", "Renamed").await;
    let item = v.read_item(&by_ids).await.unwrap();
    assert_eq!((item.title.as_str(), item.vault.as_str()), ("Renamed", "Test"));
    let old = ItemRef::new("Test", "Github", None).unwrap();
    assert!(matches!(v.read_item(&old).await, Err(VaultError::NotFound(_))));
}
