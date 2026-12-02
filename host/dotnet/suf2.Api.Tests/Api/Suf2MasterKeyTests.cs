// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Xunit;

namespace Suf2.Api.Tests.Api;

public sealed class Suf2MasterKeyTests
{
    [Fact]
    public void Constructor_rejects_wrong_length_and_all_zero_bytes()
    {
        Assert.Throws<ArgumentException>(() => new Suf2MasterKey(new byte[31]));
        Assert.Throws<ArgumentException>(() => new Suf2MasterKey(new byte[32]));
    }
}
