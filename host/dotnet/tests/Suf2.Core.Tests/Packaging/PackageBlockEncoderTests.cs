// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Suf2.WireFormat;
using Suf2.Input.Regions;
using Suf2.Packaging;
using Xunit;

namespace Suf2.Core.Tests.Packaging;

public sealed class PackageBlockEncoderTests
{
    private static PackRequest Request(ECDsa key, byte[]? master) => new(
        ImageRegionNormalizer.Normalize([new ImageSegment(0x1000, [1])]),
        new Suf2PackageMetadata("", "", 1, 0, 0, 0x1234), key,
        master is null ? Suf2EncryptionMode.None : Suf2EncryptionMode.Firmware, master is null ? null : 7, master);

    private static uint Read(byte[] block, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(offset, 4));

    [Fact]
    public void Plain_block_carries_content_and_framing_fields()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var encoder = new PackageBlockEncoder(Request(key, null), 3);

        var block = encoder.Encode(2, PackageBlockEncoder.ImageFlags, 0x1000, [9, 8, 7]);

        Assert.Equal(Uf2Format.BlockSize, block.Length);
        Assert.Equal(Uf2Format.MagicEnd, Read(block, Uf2Format.EndMagicOffset));
        Assert.Equal(2u, Read(block, BlockLayout.NumberOffset));
        Assert.Equal(3u, Read(block, BlockLayout.TotalOffset));
        Assert.Equal(0x1234u, Read(block, BlockLayout.FamilyOffset));
        Assert.Equal(3u, Read(block, BlockLayout.UsefulOffset));
        Assert.Equal(PackageBlockEncoder.ImageFlags, Read(block, BlockLayout.FlagsOffset));
        Assert.Equal(new byte[] { 9, 8, 7 }, block.AsSpan(BlockLayout.DataOffset, 3).ToArray());
    }

    [Fact]
    public void Encrypted_block_decrypts_with_the_derived_key_and_documented_aad()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var master = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        using var encoder = new PackageBlockEncoder(Request(key, master), 3);
        var content = new byte[] { 1, 2, 3, 4, 5 };

        var block = encoder.Encode(2, PackageBlockEncoder.ImageFlags, 0x1000, content);

        var flags = Read(block, BlockLayout.FlagsOffset);
        Assert.Equal(PackageBlockEncoder.ImageFlags + 1, flags);
        var salt = block.AsSpan(BlockLayout.SaltOffset, BlockLayout.SaltLength);
        var packageKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, master, 32, salt.ToArray(),
            Encoding.ASCII.GetBytes("SUF2-PACKAGE-AEAD-v1"));
        var aad = new byte[68];
        Encoding.ASCII.GetBytes("SUF2-PACKAGE-BLOCK-AEAD").CopyTo(aad, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(24), 0x1234);
        BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(28), flags);
        BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(32), 7);
        BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(36), 3);
        BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(40), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(44), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(48), (uint)content.Length);
        salt.CopyTo(aad.AsSpan(52));
        var nonce = new byte[12];
        BinaryPrimitives.WriteUInt32LittleEndian(nonce, 2);
        var plain = new byte[content.Length];

        using var aes = new AesGcm(packageKey, 16);
        aes.Decrypt(nonce, block.AsSpan(BlockLayout.DataOffset, content.Length),
            block.AsSpan(BlockLayout.TagOffset, 16), plain, aad);

        Assert.Equal(content, plain);
    }
}
