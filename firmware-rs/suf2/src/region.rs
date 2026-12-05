// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Exact-length plaintext hashing, mirroring `suf2_region.h`.
//!
//! A [`Region`] hashes one authenticated region's plaintext and refuses
//! excess input. Compare the resulting digest with the manifest's region
//! digest in constant time; a matching digest is the only evidence that the
//! region is authentic.

use crate::common::erase;
use crate::crypto_port::{CryptoPort, Sha256Hasher};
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
        Self { hasher: None, remaining: 0, status: None }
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
                *self = Self { hasher: Some(hasher), remaining: length, status: None };
                Ok(())
            }
            Err(status) => {
                *self = Self { hasher: None, remaining: length, status: Some(status) };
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
mod tests {
    use super::*;
    use crate::test_support::{MockCrypto, MockHasher};

    fn started(length: u32) -> (MockCrypto, Region<MockHasher>) {
        let crypto = MockCrypto::default();
        let mut region = Region::new();
        region.init(&crypto, length).unwrap();
        (crypto, region)
    }

    #[test]
    fn exact_coverage_in_any_chunking_gives_one_digest() {
        let (_, mut a) = started(5);
        a.update(b"hello").unwrap();
        let mut da = [0; 32];
        a.finish(Some(&mut da)).unwrap();

        let (_, mut b) = started(5);
        b.update(b"he").unwrap();
        b.update(b"").unwrap();
        b.update(b"llo").unwrap();
        let mut db = [0; 32];
        b.finish(Some(&mut db)).unwrap();
        assert_eq!(da, db);
        assert!(!a.is_active());
    }

    #[test]
    fn init_rejects_zero_length_and_active_context() {
        let crypto = MockCrypto::default();
        let mut region = Region::<MockHasher>::new();
        assert_eq!(region.init(&crypto, 0), Err(Status::Argument));
        region.init(&crypto, 1).unwrap();
        assert_eq!(region.init(&crypto, 1), Err(Status::Argument));
    }

    #[test]
    fn excess_input_latches_coverage() {
        let (_, mut r) = started(2);
        assert_eq!(r.update(b"abc"), Err(Status::Coverage));
        assert!(!r.is_active());
        assert_eq!(r.update(b"a"), Err(Status::Coverage));
        let mut digest = [0; 32];
        assert_eq!(r.finish(Some(&mut digest)), Err(Status::Coverage));
        assert_eq!(digest, [0; 32]);
    }

    #[test]
    fn short_input_fails_but_cancel_succeeds() {
        let (_, mut r) = started(4);
        r.update(b"ab").unwrap();
        let mut digest = [0; 32];
        assert_eq!(r.finish(Some(&mut digest)), Err(Status::Coverage));
        assert_eq!(digest, [0; 32]);

        let (_, mut r) = started(4);
        r.update(b"ab").unwrap();
        assert_eq!(r.finish(None), Ok(()));
    }

    #[test]
    fn inactive_context_reports_argument_without_a_retained_error() {
        let mut r = Region::<MockHasher>::new();
        assert_eq!(r.update(b"a"), Err(Status::Argument));
        assert_eq!(r.finish(None), Err(Status::Argument));
    }

    #[test]
    fn provider_failure_is_retained() {
        let crypto = MockCrypto::default();
        crypto.fail_hash_update.set(true);
        let mut r = Region::new();
        r.init(&crypto, 3).unwrap();
        assert_eq!(r.update(b"abc"), Err(Status::CryptoBackend));
        assert_eq!(r.finish(None), Err(Status::CryptoBackend));
    }
}
