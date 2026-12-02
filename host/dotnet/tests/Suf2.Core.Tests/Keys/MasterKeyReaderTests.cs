// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Keys;
using Xunit;

namespace Suf2.Core.Tests.Keys;

public sealed class MasterKeyReaderTests
{
    [Fact]
    public void Master_bundles_enforce_canonical_encoding_flags_and_key_material()
    {
        var path = Path.GetTempFileName();
        try
        {
            var payload = new byte[41];
            "SUF2KMR1"u8.CopyTo(payload);
            payload[8] = 1;
            payload[9] = 42;
            void Save(string body) => File.WriteAllText(path,
                $"-----BEGIN SUF2 AES-256 MASTER KEY-----\n{body}\n-----END SUF2 AES-256 MASTER KEY-----\n");
            Save(Convert.ToBase64String(payload));
            Assert.Equal(payload[9..], MasterKeyReader.Read(path));
            var canonical = Convert.ToBase64String(payload);
            File.WriteAllText(path,
                $"-----BEGIN SUF2 AES-256 MASTER KEY-----\r\n{canonical}\r\n" +
                "-----END SUF2 AES-256 MASTER KEY-----\r\n");
            Assert.Equal(payload[9..], MasterKeyReader.Read(path));
            Save(new string('!', 56));
            Assert.Throws<FormatException>(() => MasterKeyReader.Read(path));
            Save(" " + Convert.ToBase64String(payload));
            Assert.Throws<ArgumentException>(() => MasterKeyReader.Read(path));
            foreach (var invalid in new[] { "legacy", "flags", "zero" })
            {
                var changed = payload.ToArray();
                if (invalid == "legacy")
                    "SUF2AES1"u8.CopyTo(changed);
                else if (invalid == "flags")
                    changed[8] = 2;
                else
                    changed[9] = 0;
                Save(Convert.ToBase64String(changed));
                Assert.Throws<ArgumentException>(() => MasterKeyReader.Read(path));
            }
        }
        finally
        {
            File.Delete(path);
        }
    }
}
