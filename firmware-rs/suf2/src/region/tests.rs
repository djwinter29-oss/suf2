// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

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
