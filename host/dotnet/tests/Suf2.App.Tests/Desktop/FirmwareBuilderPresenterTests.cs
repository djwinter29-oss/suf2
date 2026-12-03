// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.App.Desktop;
using Suf2.App.Workflows.Packaging;
using Xunit;
using static Suf2.App.Tests.Desktop.PackagePreviewFixture;

namespace Suf2.App.Tests.Desktop;

public sealed class FirmwareBuilderPresenterTests
{
    [Fact]
    public async Task Signed_only_build_validates_signing_key_and_returns_to_ready_state()
    {
        var purposes = new List<KeyPurpose>();
        var builds = 0;
        var presenter = new FirmwareBuilderPresenter(_ =>
        {
            builds++;
            return Preview();
        }, (_, purpose) =>
        {
            purposes.Add(purpose);
            return Task.FromResult<string?>(null);
        });

        var preview = await presenter.BuildPackageAsync(() => Request(Suf2EncryptionMode.None));

        Assert.NotNull(preview);
        Assert.Equal(new[] { KeyPurpose.Signing }, purposes);
        Assert.Equal(1, builds);
        Assert.False(presenter.IsBusy);
        Assert.True(presenter.CanBuild);
        Assert.Contains("Signed package is ready", presenter.Status);
    }

    [Fact]
    public async Task Encrypted_build_rejects_master_key_before_packing()
    {
        var purposes = new List<KeyPurpose>();
        var builds = 0;
        var presenter = new FirmwareBuilderPresenter(_ =>
        {
            builds++;
            return Preview(Suf2EncryptionMode.Firmware);
        }, (_, purpose) =>
        {
            purposes.Add(purpose);
            return Task.FromResult<string?>(purpose == KeyPurpose.Master ? "rejected" : null);
        });
        presenter.SetMasterKeyEnabled(true);

        var preview = await presenter.BuildPackageAsync(() => Request(Suf2EncryptionMode.Firmware));

        Assert.Null(preview);
        Assert.Equal(new[] { KeyPurpose.Signing, KeyPurpose.Master }, purposes);
        Assert.Equal(0, builds);
        Assert.Equal("Encryption master key rejected: rejected",
            presenter.KeyError(KeyPurpose.Master));
        Assert.False(presenter.CanBuild);
    }

    private static PackageBuildRequest Request(Suf2EncryptionMode encryption) =>
        new("firmware.hex", "signing.pem",
            new Suf2PackageMetadata("product", "", 1, 0, 0, 1),
            null, null, null, encryption,
            encryption == Suf2EncryptionMode.None ? null : "master.pem",
            encryption == Suf2EncryptionMode.None ? null : 1);
}
