// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.App.Desktop;

internal sealed record FirmwareBuilderFormValues(
    string InputPath,
    string SigningKeyPath,
    string ProductName,
    string SigningKeyId,
    string FamilyId,
    string BaseAddress,
    string SecurityVersion,
    string Creator,
    string MasterKeyPath,
    string MasterKeyId,
    Suf2EncryptionMode? EncryptionMode);
