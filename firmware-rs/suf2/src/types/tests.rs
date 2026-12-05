// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

use super::*;

const ALL: [Status; 22] = [
    Status::BlockFormat,
    Status::BlockBounds,
    Status::PackageMismatch,
    Status::ConflictingDuplicate,
    Status::BlockCount,
    Status::Padding,
    Status::SessionFailed,
    Status::Coverage,
    Status::ManifestFormat,
    Status::PolicyProduct,
    Status::PolicyAddress,
    Status::PolicySize,
    Status::PolicyEncryptionRequired,
    Status::PolicyFamily,
    Status::UnknownKey,
    Status::Signature,
    Status::NoDecryptionKey,
    Status::PlaintextDigest,
    Status::CryptoBackend,
    Status::GcmTag,
    Status::Storage,
    Status::Argument,
];

#[test]
fn codes_match_the_c_enumeration() {
    let expected = [
        10, 11, 12, 13, 14, 15, 16, 17, 30, 50, 51, 52, 53, 54, 70, 71, 72, 73, 74, 75, 90, 91,
    ];
    for (status, code) in ALL.iter().zip(expected) {
        assert_eq!(status.code(), code);
    }
}

#[test]
fn numeric_lookup_agrees_with_variant_names() {
    for status in ALL {
        assert_eq!(status_name(status.code()), status.name());
    }
    assert_eq!(status_name(0), "OK");
}

#[test]
fn undefined_codes_are_unknown() {
    for code in [1, 9, 18, 29, 31, 55, 69, 76, 89, 92, u32::MAX] {
        assert_eq!(status_name(code), "UNKNOWN");
    }
}
