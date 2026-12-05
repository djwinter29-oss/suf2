// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Exact-length plaintext hashing, mirroring `suf2_region.h`.
//!
//! A [`Region`] hashes one authenticated region's plaintext and refuses
//! excess input. Compare the resulting digest with the manifest's region
//! digest in constant time; a matching digest is the only evidence that the
//! region is authentic.

use crate::common::erase;
use crate::port::crypto::{CryptoPort, Sha256Hasher};
use crate::types::{Status, DIGEST_SIZE};

/// Exact-length SHA-256 calculation over one region.
///
/// Dropping an active region releases the provider context. A region that
/// ended in failure retains its first error until the next
/// [`init`](Self::init).
pub struct Region<H: Sha256Hasher> {
    hasher: Option<H>,
    remaining: u32,
    status: Option<Status>,
}

impl<H: Sha256Hasher> Default for Region<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: Sha256Hasher> Region<H> {
    /// Create an inactive context.
    pub const fn new() -> Self {
        Self {
            hasher: None,
            remaining: 0,
            status: None,
        }
    }

    /// Whether a calculation is in progress.
    pub fn is_active(&self) -> bool {
        self.hasher.is_some()
    }

    /// Start an exact-length plaintext hash.
    ///
    /// Returns [`Status::Argument`] for a zero length or an already active
    /// context, or the provider error.
    pub fn init<C: CryptoPort<Sha256 = H>>(
        &mut self,
        crypto: &C,
        length: u32,
    ) -> Result<(), Status> {
        if length == 0 || self.hasher.is_some() {
            return Err(Status::Argument);
        }
        match crypto.sha256_start() {
            Ok(hasher) => {
                *self = Self {
                    hasher: Some(hasher),
                    remaining: length,
                    status: None,
                };
                Ok(())
            }
            Err(status) => {
                *self = Self {
                    hasher: None,
                    remaining: length,
                    status: Some(status),
                };
                Err(status)
            }
        }
    }

    fn inactive_error(&self) -> Status {
        self.status.unwrap_or(Status::Argument)
    }

    /// Finalize the provider, retain `status` and publish a digest only on success.
    fn end(
        &mut self,
        status: Option<Status>,
        digest: Option<&mut [u8; DIGEST_SIZE]>,
    ) -> Result<(), Status> {
        let mut calculated = [0u8; DIGEST_SIZE];
        let finished = match self.hasher.take() {
            Some(hasher) => hasher.finish(&mut calculated),
            None => Ok(()),
        };
        let result = match (status, finished) {
            (Some(earlier), _) => Err(earlier),
            (None, Err(e)) => Err(e),
            (None, Ok(())) => Ok(()),
        };
        self.status = result.err();
        if result.is_ok() {
            if let Some(out) = digest {
                *out = calculated;
            }
        }
        erase(&mut calculated);
        result
    }

    /// Add plaintext without exceeding the declared length.
    ///
    /// Excess input ends the calculation and latches [`Status::Coverage`].
    pub fn update(&mut self, data: &[u8]) -> Result<(), Status> {
        let Some(hasher) = self.hasher.as_mut() else {
            return Err(self.inactive_error());
        };
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        if len > self.remaining || len as usize != data.len() {
            return self.end(Some(Status::Coverage), None);
        }
        if len == 0 {
            return Ok(());
        }
        if let Err(status) = hasher.update(data) {
            return self.end(Some(status), None);
        }
        self.remaining -= len;
        Ok(())
    }

    /// Finish an exact-length hash, or cancel it with `None`.
    ///
    /// With a digest buffer, fewer bytes than declared yield
    /// [`Status::Coverage`]. The digest is written only on success.
    pub fn finish(&mut self, digest: Option<&mut [u8; DIGEST_SIZE]>) -> Result<(), Status> {
        if self.hasher.is_none() {
            return Err(self.inactive_error());
        }
        let status = (digest.is_some() && self.remaining != 0).then_some(Status::Coverage);
        self.end(status, digest)
    }
}

#[cfg(test)]
mod tests;
