// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using Suf2.WireFormat;

namespace Suf2.Packaging;

internal sealed class BlockAad
{
    private static ReadOnlySpan<byte> Domain => "SUF2-PACKAGE-BLOCK-AEAD\0"u8;

    private const int FamilyField = 24;
    private const int FlagsField = 28;
    private const int MasterKeyIdField = 32;
    private const int TotalField = 36;
    private const int NumberField = 40;
    private const int TargetField = 44;
    private const int UsefulField = 48;
    private const int SaltField = 52;

    private readonly byte[] _bytes = new byte[SaltField + BlockLayout.SaltLength];

    internal BlockAad(uint family, uint total, ReadOnlySpan<byte> salt)
    {
        Domain.CopyTo(_bytes);
        Put(FamilyField, family);
        Put(TotalField, total);
        salt.CopyTo(_bytes.AsSpan(SaltField));
    }

    internal ReadOnlySpan<byte> For(uint flags, uint masterKeyId, uint number, uint target, uint useful)
    {
        Put(FlagsField, flags);
        Put(MasterKeyIdField, masterKeyId);
        Put(NumberField, number);
        Put(TargetField, target);
        Put(UsefulField, useful);
        return _bytes;
    }

    private void Put(int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(_bytes.AsSpan(offset, 4), value);
}
