// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.App.Diagnostics;
using Xunit;

namespace Suf2.App.Tests.Diagnostics;

public sealed class OperationErrorsTests
{
    [Fact]
    public void Crypto_errors_do_not_expose_provider_details_to_either_frontend()
    {
        var error = new CryptographicException("sensitive provider details");

        Assert.True(OperationErrors.IsExpected(error));
        Assert.DoesNotContain("sensitive provider details", OperationErrors.Message(error));
    }

    [Fact]
    public void Input_diagnostics_are_preserved_but_programming_errors_are_not_caught()
    {
        var error = new ArgumentException("Invalid signing-key ID.");

        Assert.Equal(error.Message, OperationErrors.Message(error));
        Assert.True(OperationErrors.IsExpected(error));
        Assert.False(OperationErrors.IsExpected(new NullReferenceException()));
        Assert.False(OperationErrors.IsExpected(new InvalidOperationException()));
        Assert.False(OperationErrors.IsExpected(new ObjectDisposedException("key")));
    }
}
