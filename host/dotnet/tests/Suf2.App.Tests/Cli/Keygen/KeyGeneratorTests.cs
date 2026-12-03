// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Suf2;
using Suf2.App.Cli.Keygen;
using Xunit;

namespace Suf2.App.Tests.Cli.Keygen;

public sealed class KeyGeneratorTests
{
    [Fact]
    public void Invalid_key_generation_mode_is_rejected_before_creating_the_directory()
    {
        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                KeyGenerator.Run(directory, (KeyGenerationMode)int.MaxValue));
            Assert.False(Directory.Exists(directory));
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void Generated_keys_round_trip_and_are_never_overwritten()
    {
        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            KeyGenerator.Run(directory, KeyGenerationMode.All);
            using var signing = Suf2KeyReader.LoadSigningKey(Path.Combine(directory, "signing-private.pem"));
            using var master = Suf2KeyReader.LoadMasterKey(Path.Combine(directory, "master-key.pem"));
            if (!OperatingSystem.IsWindows())
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    File.GetUnixFileMode(Path.Combine(directory, "master-key.pem")));
            Assert.Throws<ArgumentException>(() => KeyGenerator.Run(directory, KeyGenerationMode.All));
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, true);
        }
    }

    [Fact]
    public void Signing_only_generation_writes_only_the_signing_pair()
    {
        AssertGeneratedFiles(KeyGenerationMode.SigningOnly,
            "signing-private.pem", "signing-public.pem");
    }

    [Fact]
    public void Master_only_generation_writes_only_the_master_bundle()
    {
        AssertGeneratedFiles(KeyGenerationMode.MasterOnly, "master-key.pem");
    }

    [Fact]
    public void Generated_windows_key_files_allow_only_trusted_accounts()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            KeyGenerator.Run(directory, KeyGenerationMode.All);

            var currentUser = WindowsIdentity.GetCurrent().User!;
            var trustedUsers = new HashSet<SecurityIdentifier>
            {
                currentUser,
                new(WellKnownSidType.LocalSystemSid, null),
                new(WellKnownSidType.BuiltinAdministratorsSid, null)
            };
            var directorySecurity = new DirectoryInfo(directory).GetAccessControl();
            Assert.True(directorySecurity.AreAccessRulesProtected);
            Assert.Equal(currentUser, directorySecurity.GetOwner(typeof(SecurityIdentifier)));
            AssertTrustedAccessRules(directorySecurity, trustedUsers);
            foreach (var name in new[] { "signing-private.pem", "master-key.pem" })
                AssertTrustedAccessRules(new FileInfo(Path.Combine(directory, name)).GetAccessControl(),
                    trustedUsers);
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, true);
        }
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Windows_key_generation_rejects_untrusted_directory_owners()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var currentUser = WindowsIdentity.GetCurrent().User!;
        var trustedUsers = new HashSet<SecurityIdentifier>
        {
            currentUser,
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null)
        };
        KeyOutputDirectorySecurity.EnsureTrustedWindowsOwner(currentUser, trustedUsers);
        Assert.Throws<ArgumentException>(() => KeyOutputDirectorySecurity.EnsureTrustedWindowsOwner(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), trustedUsers));
    }

    [Fact]
    public void Existing_windows_output_directory_rejects_unprotected_acl()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        Directory.CreateDirectory(directory);
        try
        {
            var directoryInfo = new DirectoryInfo(directory);
            var security = directoryInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            directoryInfo.SetAccessControl(security);
            Assert.False(directoryInfo.GetAccessControl().AreAccessRulesProtected);

            Assert.Throws<ArgumentException>(() =>
                KeyGenerator.Run(directory, KeyGenerationMode.SigningOnly));
            Assert.Empty(Directory.GetFiles(directory));
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public void Existing_windows_output_directory_rejects_access_for_other_accounts()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        Directory.CreateDirectory(directory);
        try
        {
            var directoryInfo = new DirectoryInfo(directory);
            var security = directoryInfo.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            directoryInfo.SetAccessControl(security);

            Assert.Throws<ArgumentException>(() =>
                KeyGenerator.Run(directory, KeyGenerationMode.SigningOnly));
            Assert.Empty(Directory.GetFiles(directory));
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void AssertTrustedAccessRules(FileSystemSecurity security,
        HashSet<SecurityIdentifier> trustedUsers)
    {
        var rules = security.GetAccessRules(
                includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .ToArray();
        Assert.NotEmpty(rules);
        foreach (var rule in rules)
        {
            if (rule.AccessControlType == AccessControlType.Allow && rule.FileSystemRights != 0)
                Assert.Contains((SecurityIdentifier)rule.IdentityReference, trustedUsers);
        }
    }

    private static void AssertGeneratedFiles(KeyGenerationMode mode, params string[] expectedNames)
    {
        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            KeyGenerator.Run(directory, mode);

            var actualNames = Directory.GetFiles(directory)
                .Select(path => Path.GetFileName(path)!)
                .OrderBy(name => name, StringComparer.Ordinal)
                .ToArray();
            Assert.Equal(expectedNames.OrderBy(name => name, StringComparer.Ordinal), actualNames);
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }
}
