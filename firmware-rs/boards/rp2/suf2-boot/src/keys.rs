// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Trusted keys generated at build time by `tools/firmware/lib/suf2_keys_rust.py`.

use crate::port::RustCryptoPort;
use suf2_receiver::port::crypto::CryptoPort;
use suf2_receiver::port::key::{KeyError, KeyPort};
use suf2_receiver::types::{AES_KEY_SIZE, PUBLIC_KEY_SIZE, SALT_SIZE};

mod signing {
    include!(concat!(env!("OUT_DIR"), "/signing_keys.rs"));
}
mod master {
    include!(concat!(env!("OUT_DIR"), "/master_keys.rs"));
}

const _: () = assert!(
    signing::TRUSTED_KEYS.len() == 1,
    "this loader requires one signing public key"
);
const _: () = assert!(
    master::MASTER_KEYS.len() <= 1,
    "this loader supports at most one master key"
);

pub const HAS_DECRYPTION_KEY: bool = !master::MASTER_KEYS.is_empty();

pub struct Keys {
    pub crypto: RustCryptoPort,
}

impl KeyPort for Keys {
    fn get_public_key(
        &self,
        key_id: u32,
        public_key: &mut [u8; PUBLIC_KEY_SIZE],
    ) -> Result<(), KeyError> {
        if key_id == 0 {
            return Err(KeyError::InvalidArgument);
        }
        if key_id != signing::TRUSTED_KEYS[0].0 {
            return Err(KeyError::NotFound);
        }
        public_key.copy_from_slice(&signing::TRUSTED_KEYS[0].1);
        Ok(())
    }

    fn get_encryption_key(
        &self,
        key_id: u32,
        salt: &[u8; SALT_SIZE],
        package_key: &mut [u8; AES_KEY_SIZE],
    ) -> Result<(), KeyError> {
        if key_id == 0 {
            return Err(KeyError::InvalidArgument);
        }
        let Some((id, master_key)) = master::MASTER_KEYS.first() else {
            return Err(KeyError::NotFound);
        };
        if key_id != *id {
            return Err(KeyError::NotFound);
        }
        let mut derived = [0u8; AES_KEY_SIZE];
        let result =
            self.crypto
                .hkdf_sha256(salt, master_key, b"SUF2-PACKAGE-AEAD-v1", &mut derived);
        if result.is_ok() {
            package_key.copy_from_slice(&derived);
        }
        derived.fill(0);
        result.map_err(|_| KeyError::BackendFailed)
    }
}
