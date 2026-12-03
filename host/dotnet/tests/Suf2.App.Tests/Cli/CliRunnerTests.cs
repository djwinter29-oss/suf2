// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.App.Cli;
using Xunit;

namespace Suf2.App.Tests.Cli;

public sealed class CliRunnerTests
{
    [Fact]
    public void Io_errors_preserve_the_operating_system_message()
    {
        var error = new FileNotFoundException("Input file was not found.", "/tmp/missing.hex");

        Assert.Equal(error.Message, CliRunner.FormatError(error));
    }

    [Fact]
    public void Package_cleanup_errors_preserve_the_combined_failure_context()
    {
        var error = new IOException("Package write and cleanup both failed.",
            new AggregateException(new IOException("write"), new IOException("cleanup")));

        Assert.Equal(error.Message, CliRunner.FormatError(error));
    }

    [Fact]
    public void Cryptographic_errors_remain_redacted()
    {
        var error = new CryptographicException("provider details");

        Assert.Equal("Invalid key or cryptographic operation failed.", CliRunner.FormatError(error));
    }
}
