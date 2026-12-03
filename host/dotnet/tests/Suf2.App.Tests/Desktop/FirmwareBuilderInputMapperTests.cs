// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.App.Desktop;
using Xunit;

namespace Suf2.App.Tests.Desktop;

public sealed class FirmwareBuilderInputMapperTests
{
    [Fact]
    public void Non_binary_input_and_disabled_encryption_ignore_stale_form_values()
    {
        var values = Values() with
        {
            InputPath = "firmware.hex",
            BaseAddress = "not an address",
            MasterKeyPath = "stale.pem",
            MasterKeyId = "not-an-id"
        };

        var request = FirmwareBuilderInputMapper.CreateRequest(values);

        Assert.Null(request.BaseAddress);
        Assert.Equal(Suf2EncryptionMode.None, request.Encryption);
        Assert.Null(request.MasterKeyPath);
        Assert.Null(request.MasterKeyId);
    }

    [Fact]
    public void Binary_address_and_active_encryption_values_are_mapped()
    {
        var values = Values() with
        {
            BaseAddress = "0x2000",
            MasterKeyPath = "master.pem",
            MasterKeyId = "0xFFFFFFFF",
            SigningKeyId = "4294967295",
            EncryptionMode = Suf2EncryptionMode.All
        };

        var request = FirmwareBuilderInputMapper.CreateRequest(values);

        Assert.Equal(0x2000U, request.BaseAddress);
        Assert.Equal(Suf2EncryptionMode.All, request.Encryption);
        Assert.Equal("master.pem", request.MasterKeyPath);
        Assert.Equal(uint.MaxValue, request.Metadata.SigningKeyId);
        Assert.Equal(uint.MaxValue, request.MasterKeyId);
    }

    [Fact]
    public void Unsupported_encryption_selection_is_rejected()
    {
        var values = Values() with { EncryptionMode = (Suf2EncryptionMode)99 };

        var error = Assert.Throws<ArgumentException>(() => FirmwareBuilderInputMapper.CreateRequest(values));

        Assert.Contains("encryption mode", error.Message);
    }

    [Fact]
    public void Missing_encryption_selection_is_rejected()
    {
        var values = Values() with { EncryptionMode = null };

        var error = Assert.Throws<ArgumentException>(() => FirmwareBuilderInputMapper.CreateRequest(values));

        Assert.Contains("encryption mode", error.Message);
    }

    private static FirmwareBuilderFormValues Values() =>
        new("firmware.bin", "signing.pem", "product", "1", "2", "0x1000",
            "0", "", "", "1", Suf2EncryptionMode.None);
}
