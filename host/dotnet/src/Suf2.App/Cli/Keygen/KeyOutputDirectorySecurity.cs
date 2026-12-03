// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Suf2.App.Cli.Keygen;

internal static class KeyOutputDirectorySecurity
{
    internal static void Prepare(string output)
    {
        if (OperatingSystem.IsWindows())
        {
            PrepareWindows(output);
            return;
        }
        Directory.CreateDirectory(output,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var shared = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if ((File.GetUnixFileMode(output) & shared) != 0)
            throw new ArgumentException("Output directory must not allow group or other access.");
    }

    [SupportedOSPlatform("windows")]
    internal static void EnsureTrustedWindowsOwner(
        SecurityIdentifier? owner, HashSet<SecurityIdentifier> trustedUsers)
    {
        if (owner is null || !trustedUsers.Contains(owner))
            throw new ArgumentException(
                "Output directory must be owned by the current user, SYSTEM, or Administrators.");
    }

    [SupportedOSPlatform("windows")]
    private static void PrepareWindows(string output)
    {
        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new UnauthorizedAccessException("Could not determine the current Windows user.");
        var trustedUsers = new[]
        {
            currentUser,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)
        };
        var trustedSet = new HashSet<SecurityIdentifier>(trustedUsers);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(currentUser);
        foreach (var user in trustedUsers)
        {
            security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        }

        var directory = security.CreateDirectory(output);
        var access = directory.GetAccessControl(
            AccessControlSections.Access | AccessControlSections.Owner);
        EnsureTrustedWindowsOwner(
            access.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier,
            trustedSet);
        if (!access.AreAccessRulesProtected)
            throw new ArgumentException("Output directory ACL must be protected from inheritance.");
        foreach (FileSystemAccessRule rule in access.GetAccessRules(
                     includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow &&
                rule.FileSystemRights != 0 &&
                (rule.IdentityReference is not SecurityIdentifier sid || !trustedSet.Contains(sid)))
            {
                throw new ArgumentException(
                    "Output directory must not allow access to accounts other than the current user, SYSTEM, or Administrators.");
            }
        }
    }
}
