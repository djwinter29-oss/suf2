// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using System.Security.Cryptography;
using Suf2.App.Workflows.Packaging;
using Xunit;

namespace Suf2.App.Tests.Packaging;

public sealed class PackageBuildWorkflowTests
{
    [Fact]
    public void Build_preserves_embedded_image_address_without_an_explicit_base()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var input = Path.Combine(directory.FullName, "firmware.hex");
            var output = Path.Combine(directory.FullName, "firmware.suf2");
            var keyPath = Path.Combine(directory.FullName, "signing.pem");
            File.WriteAllText(input, ":021000000708DF\n:00000001FF\n");
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            File.WriteAllText(keyPath, key.ExportPkcs8PrivateKeyPem());
            var request = PackageBuildRequest.Parse(new PackageBuildInput
            {
                InputPath = input,
                SigningKeyPath = keyPath,
                ProductName = "product",
                SigningKeyId = "1",
                FamilyId = "2"
            });

            var result = PackageBuildWorkflow.Build(request);

            Assert.Equal(2L, result.ImageBytes);
            Assert.Single(result.Regions);
            Assert.Equal("firmware.suf2", result.SuggestedFileName);
            Assert.False(File.Exists(output));
            result.Package.WriteExclusive(output);
            var package = File.ReadAllBytes(output);
            Assert.Equal(result.Package.Data.ToArray(), package);
            Assert.Equal(0x1000U, BinaryPrimitives.ReadUInt32LittleEndian(package.AsSpan(512 + 12)));
            Assert.Equal(new byte[] { 7, 8 }, package.AsSpan(512 + 76, 2).ToArray());
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
