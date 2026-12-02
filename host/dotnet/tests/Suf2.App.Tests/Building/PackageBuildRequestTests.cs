// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2;
using Suf2.App.Building;
using Xunit;

namespace Suf2.App.Tests.Building;

public sealed class PackageBuildRequestTests
{
    private static PackageBuildFields Input() => new()
    {
        InputPath = "firmware.bin",
        OutputPath = "firmware.suf2",
        SigningKeyPath = "signing.pem",
        ProductName = "product",
        SigningKeyId = "1",
        FamilyId = "2",
        BaseAddress = "0x1000"
    };

    [Fact]
    public void Converts_shared_form_values_into_a_typed_build_request()
    {
        var request = PackageBuildRequest.Parse(Input() with
        {
            BaseAddress = "0xffffffff",
            EndAddress = "0x100000000",
            FillByte = "255",
            Encryption = Suf2EncryptionMode.All,
            MasterKeyPath = "master.pem",
            MasterKeyId = "3"
        });

        Assert.Equal(uint.MaxValue, request.BaseAddress);
        Assert.Equal(1UL << 32, request.EndAddress);
        Assert.Equal(byte.MaxValue, request.FillByte);
        Assert.Equal(Suf2EncryptionMode.All, request.Encryption);
        Assert.Equal("master.pem", request.MasterKeyPath);
        Assert.Equal(3U, request.MasterKeyId);
    }

    [Theory]
    [InlineData(Suf2EncryptionMode.Firmware)]
    [InlineData(Suf2EncryptionMode.All)]
    public void Encryption_requires_both_master_key_fields(Suf2EncryptionMode mode)
    {
        Assert.Throws<ArgumentException>(() =>
            PackageBuildRequest.Parse(Input() with { Encryption = mode }));
    }

    [Fact]
    public void End_and_fill_must_be_supplied_together()
    {
        Assert.Throws<ArgumentException>(() =>
            PackageBuildRequest.Parse(Input() with { EndAddress = "0x2000" }));
        Assert.Throws<ArgumentException>(() =>
            PackageBuildRequest.Parse(Input() with { FillByte = "255" }));
    }
}
