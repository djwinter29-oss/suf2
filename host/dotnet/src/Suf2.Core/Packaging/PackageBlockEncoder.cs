// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using System.Security.Cryptography;
using Suf2.WireFormat;

namespace Suf2.Packaging;

internal sealed class PackageBlockEncoder : IDisposable
{
    internal const uint ManifestFlags = 10;
    internal const uint ImageFlags = 8;

    private readonly PackRequest _request;
    private readonly uint _count;
    private readonly byte[] _salt = new byte[BlockLayout.SaltLength];
    private readonly AesGcm? _aes;
    private readonly BlockAad _aad;
    private readonly byte[] _block = new byte[Uf2Format.BlockSize];
    private readonly byte[] _nonce = new byte[BlockLayout.NonceLength];

    internal PackageBlockEncoder(PackRequest request, uint count)
    {
        _request = request;
        _count = count;
        if (request.MasterKey is not null)
            RandomNumberGenerator.Fill(_salt);
        _aad = new BlockAad(request.Family, count, _salt);
        if (request.MasterKey is { } masterKey)
        {
            Span<byte> packageKey = stackalloc byte[32];
            try
            {
                HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, packageKey, _salt,
                    "SUF2-PACKAGE-AEAD-v1"u8);
                _aes = new AesGcm(packageKey, BlockLayout.TagLength);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(packageKey);
            }
        }
    }

    // The returned buffer is reused by the next call.
    internal byte[] Encode(uint number, uint flags, uint target, ReadOnlySpan<byte> content)
    {
        Array.Clear(_block);
        var useful = (uint)content.Length;
        var encrypted = _aes is not null &&
            (_request.Encryption == Suf2EncryptionMode.All || flags == ImageFlags);
        var masterId = encrypted ? _request.MasterKeyId.GetValueOrDefault() : 0;
        if (encrypted)
            flags |= BlockLayout.EncryptedFlag;
        Put(_block, 0, BlockLayout.MagicStart);
        Put(_block, 4, Uf2Format.MagicStart1);
        Put(_block, BlockLayout.OuterFlagsOffset, BlockLayout.OuterFlags);
        Put(_block, BlockLayout.TargetOffset, target);
        Put(_block, BlockLayout.SizeOffset, 4 * ((BlockLayout.HeaderLength + useful + 3) / 4));
        Put(_block, BlockLayout.NumberOffset, number);
        Put(_block, BlockLayout.TotalOffset, _count);
        Put(_block, BlockLayout.FamilyOffset, _request.Family);
        Put(_block, BlockLayout.UsefulOffset, useful);
        Put(_block, BlockLayout.FlagsOffset, flags);
        Put(_block, BlockLayout.MasterKeyIdOffset, masterId);
        if (encrypted && _aes is not null)
        {
            _salt.CopyTo(_block, BlockLayout.SaltOffset);
            Put(_nonce, 0, number);
            _aes.Encrypt(_nonce, content, _block.AsSpan(BlockLayout.DataOffset, content.Length),
                _block.AsSpan(BlockLayout.TagOffset, BlockLayout.TagLength),
                _aad.For(flags, masterId, number, target, useful));
        }
        else
            content.CopyTo(_block.AsSpan(BlockLayout.DataOffset));
        Put(_block, Uf2Format.EndMagicOffset, Uf2Format.MagicEnd);
        return _block;
    }

    public void Dispose() => _aes?.Dispose();

    private static void Put(byte[] bytes, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset, 4), value);
}
