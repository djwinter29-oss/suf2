// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Mock ports for module unit tests, standing in for the C CMock mocks.
//!
//! The mock hash is a deterministic stand-in, not SHA-256; real-crypto
//! behavior is covered by the conformance crate in `tests/firmware/rust/`.

use core::cell::{Cell, RefCell};

use crate::port::crypto::{CryptoPort, Sha256Hasher};
use crate::port::key::{KeyError, KeyPort};
use crate::types::{
    Status, AES_KEY_SIZE, DIGEST_SIZE, NONCE_SIZE, PUBLIC_KEY_SIZE, SALT_SIZE, SIGNATURE_SIZE,
    TAG_SIZE,
};

pub struct MockHasher {
    acc: [u8; DIGEST_SIZE],
    index: usize,
    fail_update: bool,
}

impl Sha256Hasher for MockHasher {
    fn update(&mut self, data: &[u8]) -> Result<(), Status> {
        if self.fail_update {
            return Err(Status::CryptoBackend);
        }
        for &b in data {
            self.acc[self.index % DIGEST_SIZE] ^= b.wrapping_add(self.index as u8);
            self.index += 1;
        }
        Ok(())
    }

    fn finish(self, digest: &mut [u8; DIGEST_SIZE]) -> Result<(), Status> {
        *digest = self.acc;
        Ok(())
    }
}

#[derive(Default)]
pub struct MockCrypto {
    pub fail_hash_update: Cell<bool>,
    pub verify_result: Cell<Option<Status>>,
    pub gcm_result: Cell<Option<Status>>,
    pub gcm_calls: Cell<u32>,
    pub last_aad: RefCell<Vec<u8>>,
    pub last_nonce: Cell<[u8; NONCE_SIZE]>,
    pub last_hash: Cell<[u8; DIGEST_SIZE]>,
}

impl CryptoPort for MockCrypto {
    type Sha256 = MockHasher;

    fn sha256_start(&self) -> Result<MockHasher, Status> {
        Ok(MockHasher {
            acc: [0; DIGEST_SIZE],
            index: 0,
            fail_update: self.fail_hash_update.get(),
        })
    }

    fn p256_verify(
        &self,
        _key: &[u8; PUBLIC_KEY_SIZE],
        hash: &[u8; DIGEST_SIZE],
        _sig: &[u8; SIGNATURE_SIZE],
    ) -> Result<(), Status> {
        self.last_hash.set(*hash);
        self.verify_result.get().map_or(Ok(()), Err)
    }

    fn hkdf_sha256(
        &self,
        _salt: &[u8; SALT_SIZE],
        _ikm: &[u8; AES_KEY_SIZE],
        _info: &[u8],
        _out: &mut [u8; AES_KEY_SIZE],
    ) -> Result<(), Status> {
        Ok(())
    }

    fn gcm_decrypt(
        &self,
        _key: &[u8; AES_KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        aad: &[u8],
        ciphertext: &[u8],
        _tag: &[u8; TAG_SIZE],
        plaintext: &mut [u8],
    ) -> Result<(), Status> {
        self.gcm_calls.set(self.gcm_calls.get() + 1);
        *self.last_aad.borrow_mut() = aad.to_vec();
        self.last_nonce.set(*nonce);
        if let Some(status) = self.gcm_result.get() {
            return Err(status);
        }
        for (out, &c) in plaintext.iter_mut().zip(ciphertext) {
            *out = c ^ 0xA5;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct MockKeys {
    pub public: Cell<Option<KeyError>>,
    pub encryption: Cell<Option<KeyError>>,
    pub derive_calls: Cell<u32>,
}

impl KeyPort for MockKeys {
    fn get_public_key(&self, _id: u32, key: &mut [u8; PUBLIC_KEY_SIZE]) -> Result<(), KeyError> {
        match self.public.get() {
            Some(e) => Err(e),
            None => {
                key[0] = 4;
                Ok(())
            }
        }
    }

    fn get_encryption_key(
        &self,
        _id: u32,
        _salt: &[u8; SALT_SIZE],
        key: &mut [u8; AES_KEY_SIZE],
    ) -> Result<(), KeyError> {
        self.derive_calls.set(self.derive_calls.get() + 1);
        match self.encryption.get() {
            Some(e) => Err(e),
            None => {
                *key = [7; AES_KEY_SIZE];
                Ok(())
            }
        }
    }
}
