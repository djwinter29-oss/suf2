# Publishing Suf2.Core to NuGet

This guide covers the separate workflow for publishing the reusable
`Suf2.Core` package. For routine tagged releases, see the
[release guide](./releasing.md).

## How publication works

### Automatic release

[Publish Core to NuGet](../../.github/workflows/publish-nuget.yml) runs after a
successful final-tag **Release** run. It builds and publishes `Suf2.Core` at
the tag's version and commit, subject to approval in the `nuget` environment.

### Manual run

You can run the workflow from **Actions > Publish Core to NuGet > Run workflow**.
By default, it tests the .NET solution and CLI interoperability, packs only
`Suf2.Core`, runs the isolated consumer and uploads a `nuget-package` artifact.
This build-only run creates no tag or GitHub release. Select **publish**
explicitly to publish a manually run package.

### Version selection

Use the same planned version for App and Core, not a separate library version
sequence. The workflow applies one `MinVerVersionOverride` to solution tests
and the package build. Manual runs accept these version forms:

- `MAJOR.MINOR.PATCH`
- `MAJOR.MINOR.PATCH-alpha.N`
- `MAJOR.MINOR.PATCH-beta.N`
- `MAJOR.MINOR.PATCH-rc.N`

Do not use leading zeroes or build metadata. For example, use `0.1.0-alpha.1`
when testing a shared App/Core version. Automatic releases use the existing
`vMAJOR.MINOR.PATCH` tag policy.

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

## Rehearse, then publish

Steps 1 and 2 build and inspect a package without publishing. Continue with
steps 3 through 5 only when you are ready to publish it. The optional local
rehearsal below is a preflight from a repository checkout; it does not publish.

1. In **Actions > Publish Core to NuGet > Run workflow**, select `main`,
   enter the shared prerelease version and leave **publish** unchecked.
2. Inspect the successful checks and download the `nuget-package` artifact.
   It contains the library assembly, XML API documentation, consumer README
   and BSD license, without app binaries, runtime dependencies or key fixtures.

3. When ready for a public release, dispatch the workflow again from `main`
   with the intended version and **publish** checked. Approve the `nuget`
   environment only after reviewing the selected commit and package results.
4. Publication requires successful PR Check results for the exact workflow
   commit, rechecked after approval. The publish job pushes the verified
   artifact from that run without rebuilding. It requests a short-lived
   NuGet key immediately before the push.
5. Check the package listing and indexing status on NuGet.org, then install
   the exact prerelease into a fresh consumer. For example:
   `dotnet add package Suf2.Core --version 0.1.0-alpha.1`.

NuGet publication is public. Versions cannot be overwritten, and unlisting
does not make a version reusable. An existing version causes the workflow to
fail rather than silently skip publication. Record the version, source commit
and workflow result. Describe the draft profile and prototype limitations.
Publishing a package does not establish receiver conformance or product readiness.

## Optional local rehearsal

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
