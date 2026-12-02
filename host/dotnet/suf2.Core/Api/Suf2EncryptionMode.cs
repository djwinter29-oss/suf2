// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2;

/// <summary>Controls which package payloads are encrypted in transit.</summary>
public enum Suf2EncryptionMode
{
    /// <summary>Leave the signed manifest and image payloads unencrypted.</summary>
    None,

    /// <summary>Encrypt image payloads while leaving the signed manifest readable.</summary>
    Firmware,

    /// <summary>Encrypt both image payloads and the signed manifest.</summary>
    All
}
