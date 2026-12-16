# Publishing Suf2.Core to NuGet

This guide covers the separate workflow for publishing the reusable
`Suf2.Core` package. For routine tagged releases, see the
[release guide](./releasing.md).

[Routine publication](#publish) · [Initial setup](#set-up-a-nuget-account-and-trusted-publisher) ·
[Local rehearsal](#optional-local-rehearsal) · [Troubleshooting](#if-publication-fails)

## How publication works

### Automatic release

[Publish Core to NuGet](../../.github/workflows/publish-nuget.yml) runs after a
successful final-tag **Release** run. It builds and publishes `Suf2.Core` at
the tag's version and commit, subject to approval in the `nuget` environment.

### Version selection

Use the same planned version for App and Core, not a separate library version
sequence. The workflow applies one `MinVerVersionOverride` to solution tests
and the package build. Releases use the existing `vMAJOR.MINOR.PATCH` tag
policy; the workflow does not publish prereleases.

## Set up a NuGet account and trusted publisher

### On NuGet.org

1. Open the [NuGet.org sign-in page](https://www.nuget.org/users/account/LogOn)
   and choose **Sign in with Microsoft**. Use or create a Microsoft account,
   enable two-factor authentication, and complete registration and any email
   confirmation. Choose the NuGet profile username carefully; it is not your
   email address. See [individual account setup](https://learn.microsoft.com/en-us/nuget/nuget-org/individual-accounts).
2. Check that you can publish the `Suf2.Core` package ID. A search does not
   reserve the name, and a reserved prefix or existing owner can prevent a
   first publication. If the ID is unavailable, update package metadata,
   workflow paths, validation fixtures and consumer documentation together
   before publishing under another name.

#### Configure the trusted publisher

On NuGet.org, open your account's **Trusted Publishing** page and add a GitHub
policy for the NuGet account that will own the package:

| Policy field | Value |
| --- | --- |
| Repository owner | `djwinter29-oss` |
| Repository | `suf2` |
| Workflow file | `publish-nuget.yml` (filename only) |
| Environment | `nuget` |
| Package scope, where offered | `Suf2.Core`; allow new packages and new versions |

Follow the [NuGet trusted-publishing instructions](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing)
for account/organization ownership. If the policy shows a temporary activation
window, complete activation within that window or reactivate it before
publishing.

### In GitHub

1. In this repository, open **Settings > Environments** and create
   **nuget**. Configure required reviewers and restrict deployment to the
   default branch (`main`). Required reviewers must actually be configured;
   naming an environment in YAML alone does not provide an approval gate.
   If self-review is disabled, another reviewer must approve. Confirm the
   repository's plan supports the required environment protection.
2. In that environment, add secret **NUGET_USER**, containing your exact
   NuGet profile username, not your Microsoft login/email. Do not add a
   long-lived NuGet API key; the workflow uses OIDC trusted publishing.
3. Merge the workflow and package changes, then wait for **PR Check** to pass
   on the exact commit being published. Account setup and repository
   protection are manual prerequisites; the workflow does not configure them.

## Publish

1. Push the final release tag. Approve the `nuget` environment only after
   reviewing the tagged commit and the package results.
2. Publication requires successful PR Check results for the exact tagged
   release commit, rechecked after approval. The publish job pushes the verified
   artifact from that run without rebuilding. It requests a short-lived
   NuGet key immediately before the push.
3. Check the package listing and indexing status on NuGet.org, then install
   the exact version into a fresh consumer. In the example below, replace
   `0.1.0` with the version being verified, without the tag's `v` prefix:
   `dotnet add package Suf2.Core --version 0.1.0`.

NuGet publication is public. Versions cannot be overwritten, and unlisting
does not make a version reusable. An existing version causes the workflow to
fail rather than silently skip publication. Record the version, source commit
and workflow result. Distinguish the stable format from the prototype library
and describe its limitations.
Publishing a package does not establish receiver conformance or product readiness.

## If publication fails

A successful GitHub release does not mean NuGet publication succeeded.
Check the [publication run](https://github.com/djwinter29-oss/suf2/actions/workflows/publish-nuget.yml)
and the [Suf2.Core listing](https://www.nuget.org/packages/Suf2.Core) for the
tagged version. If the push succeeded, allow time for indexing and verify
the published package before retrying anything. Do not push an existing
version again. If the package needs correction, publish a new release version.

If the push never occurred, resolve the reported failure before rerunning
the failed jobs for the original release. Do not move the tag.

## Optional local rehearsal

This preflight from a repository checkout does not publish.

From the repository root, run:

```sh
dotnet test host/dotnet/suf2.slnx -c Release -p:MinVerVersionOverride=0.1.0-alpha.1
dotnet pack host/dotnet/src/Suf2.Core/Suf2.Core.csproj -c Release \
  -p:MinVerVersionOverride=0.1.0-alpha.1 -o build/nuget
python3 tests/release/check_nuget_package.py \
  build/nuget/Suf2.Core.0.1.0-alpha.1.nupkg --version 0.1.0-alpha.1
```

The package checker restores only from its temporary local feed and empty
cache, outside the source tree. Its consumer exercises signed file output,
encryption, saving after key disposal and overwrite rejection. It does not
publish or contact NuGet.org for package dependencies.
