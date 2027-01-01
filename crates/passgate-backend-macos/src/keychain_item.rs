// SPDX-License-Identifier: GPL-3.0-or-later
//! Small values only the daemon may read or change: the policy generation
//! (INV-10, ADR 0013) and the list of offered SSH keys. Each is a
//! generic-password item of the data-protection keychain, in the daemon's
//! access group. Only binaries signed by the Passgate team with that
//! entitlement can read or write it (INV-3), so a same-user process can
//! neither roll back the generation together with an old policy file nor
//! change which key a prompt names. The items have no access control beyond
//! the access group: reading them never prompts.

use std::ptr;

use objc2_core_foundation::{CFData, CFDictionary, CFRetained, CFString, CFType};
use objc2_security::{SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate};
use passgate_backend_api::KeyError;

use crate::MacBackend;
use crate::ffi::{self, ERR_SEC_ITEM_NOT_FOUND, ERR_SEC_SUCCESS, cf};
use crate::keyguard::status_error;

/// One of the items; they share the service name from the config.
pub(crate) struct KeychainItem {
    /// Account name. Installed items are found by it: never change one.
    account: &'static str,
    /// What the item holds, for error messages.
    holds: &'static str,
}

/// The policy generation: an 8-byte big-endian counter.
pub(crate) const POLICY_GENERATION: KeychainItem = KeychainItem { account: "policy", holds: "policy generation" };
/// The list of offered SSH keys, encoded by the daemon.
pub(crate) const OFFERED_SSH_KEYS: KeychainItem = KeychainItem { account: "ssh-keys", holds: "offered SSH keys" };

/// Decodes the policy generation. Anything but exactly 8 bytes is corrupt.
pub(crate) fn decode_generation(bytes: &[u8]) -> Result<u64, KeyError> {
    <[u8; 8]>::try_from(bytes).map(u64::from_be_bytes).map_err(|_| KeyError::Corrupt)
}

impl MacBackend {
    /// Runs `f` with the attributes identifying `item`.
    fn with_item_query<R>(
        &self,
        item: &KeychainItem,
        extra: &[(&CFType, &CFType)],
        f: impl FnOnce(&CFDictionary) -> R,
    ) -> R {
        let c = ffi::sec();
        let service = CFString::from_str(&self.config.generation_service);
        let account = CFString::from_str(item.account);
        let group = CFString::from_str(&self.config.access_group);
        let mut pairs: Vec<(&CFType, &CFType)> = vec![
            (cf(c.class), cf(c.class_generic_password)),
            (cf(c.service), cf(&*service)),
            (cf(c.account), cf(&*account)),
            (cf(c.access_group), cf(&*group)),
            (cf(c.data_protection), ffi::cf_true()),
        ];
        pairs.extend_from_slice(extra);
        let query = ffi::dict(&pairs);
        f(query.as_opaque())
    }

    /// The item's data, or `None` if there is no such item.
    pub(crate) fn read_item(&self, item: &KeychainItem) -> Result<Option<Vec<u8>>, KeyError> {
        let c = ffi::sec();
        let mut out: *const CFType = ptr::null();
        let st = self.with_item_query(
            item,
            &[(cf(c.return_data), ffi::cf_true()), (cf(c.match_limit), cf(c.match_limit_one))],
            |query| {
                #[allow(unsafe_code)]
                // SAFETY: valid query dictionary and out pointer.
                unsafe {
                    SecItemCopyMatching(query, &raw mut out)
                }
            },
        );
        match st {
            ERR_SEC_SUCCESS => {}
            ERR_SEC_ITEM_NOT_FOUND => return Ok(None),
            st => return Err(status_error(&format!("read {}", item.holds), st)),
        }
        let out = ptr::NonNull::new(out.cast_mut()).ok_or_else(|| KeyError::Backend("no data returned".into()))?;
        #[allow(unsafe_code)]
        // SAFETY: "Copy" function, +1 retain count taken over exactly once.
        let data: CFRetained<CFType> = unsafe { CFRetained::from_raw(out) };
        let data = data.downcast::<CFData>().map_err(|_| KeyError::Corrupt)?;
        Ok(Some(data.to_vec()))
    }

    /// Creates the item or replaces its data.
    pub(crate) fn write_item(&self, item: &KeychainItem, data: &[u8]) -> Result<(), KeyError> {
        let c = ffi::sec();
        let data = CFData::from_bytes(data);
        let update = ffi::dict(&[(cf(c.value_data), cf(&*data))]);
        let st = self.with_item_query(item, &[], |query| {
            #[allow(unsafe_code)]
            // SAFETY: valid query and attribute dictionaries.
            unsafe {
                SecItemUpdate(query, update.as_opaque())
            }
        });
        let st = if st == ERR_SEC_ITEM_NOT_FOUND {
            self.with_item_query(
                item,
                &[(cf(c.value_data), cf(&*data)), (cf(c.accessible), cf(c.accessible_this_device))],
                |attrs| {
                    #[allow(unsafe_code)]
                    // SAFETY: valid attribute dictionary; no result requested.
                    unsafe {
                        SecItemAdd(attrs, ptr::null_mut())
                    }
                },
            )
        } else {
            st
        };
        match st {
            ERR_SEC_SUCCESS => Ok(()),
            st => Err(status_error(&format!("store {}", item.holds), st)),
        }
    }

    /// Deletes the item. Missing is not an error.
    pub(crate) fn delete_item(&self, item: &KeychainItem) -> Result<(), KeyError> {
        let st = self.with_item_query(item, &[], |query| {
            #[allow(unsafe_code)]
            // SAFETY: valid query dictionary.
            unsafe {
                SecItemDelete(query)
            }
        });
        match st {
            ERR_SEC_SUCCESS | ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            st => Err(status_error(&format!("delete {}", item.holds), st)),
        }
    }
}
