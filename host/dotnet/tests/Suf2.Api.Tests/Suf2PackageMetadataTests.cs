// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Xunit;

namespace Suf2.Api.Tests;

public sealed class Suf2PackageMetadataTests
{
    [Theory]
    [InlineData("1234567890123", "", 1U)]
    [InlineData("product", "1234567890123456", 1U)]
    [InlineData("product", "line\nbreak", 1U)]
    [InlineData("product", "", 0U)]
    [InlineData("\u00e9", "", 1U)]
    public void Invalid_signed_metadata_is_rejected_without_loading_an_image_or_key(
        string product, string creator, uint keyId)
    {
        Assert.Throws<ArgumentException>(() =>
            new Suf2PackageMetadata(product, creator, keyId, 0, 0, 0));
    }
}
