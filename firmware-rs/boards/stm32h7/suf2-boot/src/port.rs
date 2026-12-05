// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! STM32H753 crypto port (software; the H753 HASH, CRYP and PKA peripherals are unused): software RustCrypto implementation of
//! [`suf2_receiver::port::crypto::CryptoPort`].
//!
//! Each board owns its port so it can be replaced by a hardware-backed one
//! without touching other boards. This one is software-only and has not been
//! reviewed for side-channel resistance.
// The pinned aes-gcm 0.10 API is built on generic-array 0.14.
#![allow(deprecated)]

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit};
use hkdf::Hkdf;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use suf2_receiver::port::crypto::{CryptoPort, Sha256Hasher};
use suf2_receiver::{
    Status, AES_KEY_SIZE, DIGEST_SIZE, NONCE_SIZE, PUBLIC_KEY_SIZE, SALT_SIZE, SIGNATURE_SIZE,
    TAG_SIZE,
};

/// Incremental SHA-256 context.
pub struct RustCryptoSha256(Sha256);

impl Sha256Hasher for RustCryptoSha256 {
    fn update(&mut self, data: &[u8]) -> Result<(), Status> {
        Digest::update(&mut self.0, data);
        Ok(())
    }

    fn finish(self, digest: &mut [u8; DIGEST_SIZE]) -> Result<(), Status> {
        digest.copy_from_slice(&self.0.finalize());
        Ok(())
    }
}

/// Stateless software crypto backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct RustCryptoPort;

impl CryptoPort for RustCryptoPort {
    type Sha256 = RustCryptoSha256;

    fn sha256_start(&self) -> Result<Self::Sha256, Status> {
        Ok(RustCryptoSha256(Sha256::new()))
    }

    fn p256_verify(
        &self,
        public_key: &[u8; PUBLIC_KEY_SIZE],
        hash: &[u8; DIGEST_SIZE],
        signature: &[u8; SIGNATURE_SIZE],
    ) -> Result<(), Status> {
        let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|_| Status::CryptoBackend)?;
        let signature = Signature::from_slice(signature).map_err(|_| Status::Signature)?;
        key.verify_prehash(hash, &signature)
            .map_err(|_| Status::Signature)
    }

    fn hkdf_sha256(
        &self,
        salt: &[u8; SALT_SIZE],
        ikm: &[u8; AES_KEY_SIZE],
        info: &[u8],
        out: &mut [u8; AES_KEY_SIZE],
    ) -> Result<(), Status> {
        Hkdf::<Sha256>::new(Some(salt), ikm)
            .expand(info, out)
            .map_err(|_| Status::CryptoBackend)
    }

    fn gcm_decrypt(
        &self,
        key: &[u8; AES_KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; TAG_SIZE],
        plaintext: &mut [u8],
    ) -> Result<(), Status> {
        if plaintext.len() != ciphertext.len() {
            return Err(Status::CryptoBackend);
        }
        let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
        plaintext.copy_from_slice(ciphertext);
        let result = cipher.decrypt_in_place_detached(
            GenericArray::from_slice(nonce),
            aad,
            plaintext,
            GenericArray::from_slice(tag),
        );
        if result.is_err() {
            plaintext.fill(0);
            return Err(Status::GcmTag);
        }
        Ok(())
    }
}
