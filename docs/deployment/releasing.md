# Releasing SUF2

This page covers what CI checks, how to cut a release, and the one-time
repository setup that publishing needs.

## What CI runs

Every pull request and every push to `main` runs **PR Check**
([pr-check.yml](../../.github/workflows/pr-check.yml)). It calls two
reusable workflows.

[Firmware validation](../../.github/workflows/firmware-validation.yml):

- Runs portable Ceedling unit tests (Unity/CMock) and native library checks
  (`tools/firmware/build.sh --test-only`).
- Keeps portable source tests in `firmware/suf2/tests/` and system checks in
  [tests/firmware/](../../tests/firmware/). System checks do not run demo boot,
  storage or USB code; bootloader runtime validation is manual on real hardware.
- Uploads the unit-test reports, including JUnit XML.
- Retains catalogue-disposition JSON from default and enlarged native builds.
  Executed package assertions provide partial evidence, not full-case passes.
- Retains compiler/layout resource reports for native and board builds and
  native requested-allocation samples. These do not replace target stack/heap
  measurements or establish a whole-system RAM bound. The native default
  profile enforces per-core-frame and disk-layout regression ceilings; see
  [resource evidence](../../firmware/suf2/README.md#resource-evidence-and-remaining-platform-gates).
- Builds the RP2040 and RP2350 loaders with the published development test keys.
- Cross-builds the ESP32-S3 custom bootloader, USB recovery app and signed native
  blink example with the pinned ESP-IDF/TinyUSB libraries. Checks flash arguments,
  partition bounds, merged-loader contents, shared keys, native image metadata
  and exact signed BIN
  preservation, including its length and trailing zero bytes.
- Runs `tests/firmware/verify-build.py` on each loader. It checks:
  - the loader fits in its flash region;
  - every RP2 loader UF2 block has the right family ID;
  - the signed blink example passes library-only package authentication,
    coverage and digest verification, not installation or boot simulation.
- Confirms that a production configure (`SUF2_PRODUCTION=ON`) refuses a
  test key.

[Host validation](../../.github/workflows/host-validation.yml):

- Dashboard source syntax checks and Node tests, plus staging regressions that
  preserve unrelated output contents and verify the staged project license.
- Python and .NET CLI checks on Linux, macOS and Windows, plus focused tests
  for the Avalonia app's launch modes. The Windows job also starts the built
  desktop app and verifies its native window opens.
  Release rehearsal still checks each staged platform archive below.
- A Core NuGet package built on each host platform, checked for metadata,
  licensing and unexpected content, then restored from a local-only feed into
  an isolated consumer with an empty package cache.
- Dashboard tests on Linux and macOS cover the separate Direct Dashboard
  project. The .NET app uses native Avalonia controls and shares the C# packer
  path with its CLI. The independent .NET and Python CLIs target the same
  current profile; self-checks compare conversion and signed fields, decrypt
  encrypted packages and verify signatures with OpenSSL.
- Python tests on 3.10, the oldest supported version.
- A wheel built, installed into a clean virtual environment and used to
  generate a signing pair and pack an image; its `pip show` version must
  match `suf2.__version__`.
- `bash -n` and ShellCheck on every script, and the tag-format rules.
- Release publication gate regressions for pending checks, latest-run selection,
  unsuccessful or missing checks, and bounded timeouts.
- Distribution checks for complete license texts, .NET dependency-notice
  coverage and refusal to substitute unreviewed license metadata for text.

For useful local checks, run `tests/runner/run_host_tests.sh`,
`tools/firmware/build.sh --test-only` and
`tests/runner/syntax-check-shell.sh`. These do not reproduce the full CI
matrix: the workflows also run platform-specific package and startup checks,
resource and fuzz checks, and board artifact verification. See
[host validation](../../.github/workflows/host-validation.yml) and
[firmware validation](../../.github/workflows/firmware-validation.yml) for
the exact CI commands. CI builds do not validate bootloader behavior on
hardware.

## Cutting a release

### Qualification claims

Releasing host tools does not establish product qualification. Before
claiming a product integration is qualified, the product owner must record:

- The exact library revision, wire profile, provider, configuration and producer
  compatibility, with applicable conformance results and explicit exclusions.
- Chosen static-RAM, stack and heap budgets, manual maximum-load measurements
  on the actual device, and margin against each budget. Native compiler frames
  and requested-allocation samples are not substitutes.
- Manual install, interruption, recovery and per-boot checks on the actual
  hardware and its intended trust/provisioning configuration.
- An independent security assessment, its scope and disposition of findings.

These are open gates until evidence is recorded. Do not mark them passed from
CI builds, dry runs, host crypto tests or the native resource growth checks.
Do not automate security provisioning or flash attached devices merely to
complete this checklist.

### Publication procedure

For the first publication of a format, record its frozen contract, including
the per-block discriminator, and identify the matching producer and receiver
implementations. Keep the implementation inventory in
[support and validation](../project/support-and-validation.md); release notes must distinguish format
compatibility from implementation support.

The PR Check workflow does not itself enforce merge policy. Before relying on
it as a merge gate, maintainers must confirm that repository rules protect
`main`, require all status checks from both PR Check validation workflows,
require the PR branch to be up to date, dismiss stale approvals after new
commits, and prevent unreviewed direct pushes.

1. Merge everything into `main` and wait for PR Check to pass on that commit.
2. Create and push a tag using the exact `v<major>.<minor>.<patch>` format,
   with no leading zeros or prerelease suffix.

3. The **Release** workflow ([release.yml](../../.github/workflows/release.yml))
   runs both validations again and builds the release files. Before it
   publishes anything, it requires the latest PR Check run and attempt on the
   tagged commit to pass. If that run is queued or running, publication waits
   up to 30 minutes, polling every 30 seconds. A missing run, unsuccessful
   completed run or timeout blocks publication; an older successful run does
   not override a newer pending or failed one.

If publication was blocked by a queued check, let PR Check finish first. If it
fails, fix the failure and qualify the corrected commit before releasing.
If it passes for the tagged commit, re-run the failed jobs in the existing
Release run. There is no need to move the tag or bypass the gate. A runner that
remains queued without being assigned must still obtain capacity; waiting does
not make the tests optional.

The GitHub release contains these files; `<version>` is derived from the
release tag:

| File | What it is |
| --- | --- |
| `suf2-<version>-py3-none-any.whl` | Python CLI (`pip install` it, then run `suf2`) |
| `suf2-dotnet-v<version>-linux-x64.tar.gz` | Self-contained Avalonia app and CLI |
| `suf2-dotnet-v<version>-osx-arm64.tar.gz` | The same for Apple silicon Macs |
| `suf2-dotnet-v<version>-win-x64.zip` | The same for Windows |
| `suf2-dashboard-v<version>.zip` | Offline copy of the dashboard; serve it from any static web server |
| `suf2-firmware-v<version>-rp2040.zip` | RP2040 demo loader UF2 and matching signed blink update |
| `suf2-firmware-v<version>-rp2350.zip` | RP2350 demo loader UF2 and matching signed blink update |
| `suf2-firmware-v<version>-stm32h753.zip` | STM32H753 demo loader BIN for ST-LINK/SWD and matching signed blink update |
| `suf2-firmware-v<version>-blackpill.zip` | Experimental STM32F411 Black Pill loader BIN for ST-LINK/SWD and matching signed blink update |
| `suf2-firmware-v<version>-esp32s3.zip` | ESP32-S3 merged provisioning BIN and matching signed native-container blink update |
| `SHA256SUMS-*.txt` | SHA-256 checksums for each of the above |

The latest published release, v0.0.6, predates STM32H753 and Black Pill
firmware packaging and contains neither archive. The workflow changes add them
to future releases; they do not alter or republish v0.0.6.

The wheel, dashboard and .NET archives carry SUF2's full license text.
The Python package's [license copy](../../host/python/LICENSE) must stay identical
to the repository [LICENSE](../../LICENSE); wheel checks enforce this.
Python dependencies are installed separately and retain their own notices.

The Python package version is derived with `setuptools-scm`, not a manually
edited constant. Release builds set `SETUPTOOLS_SCM_PRETEND_VERSION_FOR_SUF2`
from the validated tag: `v1.2.3` becomes distribution version `1.2.3`.
The development-publish workflow uses the same override with its explicit
`0.0.0.dev<run-id>` version. Other Git builds use development versions when
not on a clean release tag; source archives without version metadata fall back
to `0.0.0.dev0`, never a final release version.

The .NET app and Core library versions are derived the same way with
[MinVer](https://github.com/adamralph/minver), a build-only dependency that is
not shipped. Both projects use the shared settings in
[Directory.Build.props](../../host/dotnet/Directory.Build.props). Release
builds pass `-p:MinVerVersionOverride=<version>` from the validated tag; the
same override applies to App and Core. Other Git builds use the next patch as a development version,
for example `0.0.3-dev.5` five commits after `v0.0.2`; builds without Git
history use `0.0.0-dev`. The desktop window title shows the version; development
builds also show a short commit. The release smoke test requires the published
`suf2.deps.json` to record the expected version.

The installed-wheel check runs outside the source tree with `PYTHONPATH`
removed. It requires `python -m pip show suf2`, `suf2.__version__` and the
expected release version to agree before exercising the console CLI.

Use a fresh .NET publish directory. After publishing locally, run
`python tools/release/dotnet_notices.py <publish-directory>` before archiving.
This reads the published dependency list and restored NuGet cache, including
the self-contained runtime, and writes full license texts and bundled notices
to `THIRD-PARTY-NOTICES.txt`, refusing to replace an existing notices file.
Packages that omit license texts need an explicitly
reviewed upstream revision; an SPDX identifier or URL alone does not pass.
The .NET archive smoke check requires notice coverage for every published
dependency. Changes to dependencies must include a notice review.

Workflow YAML keeps job wiring, setup, permissions and secret bindings. Release
orchestration lives in [package_artifacts.py](../../tools/release/package_artifacts.py)
for all release archives, using its `dotnet`, `dashboard` and `firmware`
subcommands. [firmware_release.py](../../tools/release/firmware_release.py) handles
only public-key derivation and host-CLI signing; archiving does not receive the
private signing key. Version resolution and archive/publication validation
share [release_version.py](../../tools/release/release_version.py); run
`python3 tools/release/release_version.py v1.2.3` to resolve a tag locally.
Only final `vMAJOR.MINOR.PATCH` tags without leading zeroes or extra text are
accepted. Python tools import the validator directly, without invoking Bash.
Validation commands live
under [tests/release/](../../tests/release/) and
[tests/firmware/](../../tests/firmware/); the PyPI and Pages publishing workflows reuse the
[release gate](../../tools/release/require_release_checks.py) with `--published`
to reject drafts and prereleases before checking the required workflow runs.

The checked-in texts used when NuGet packages omit them come from
[Avalonia](https://github.com/AvaloniaUI/Avalonia/blob/cf8e564674700348947e93ab19105f27afe859a9/licence.md),
[MicroCom](https://github.com/kekekeks/MicroCom/blob/76785efcafd91b5902fd19dd11145f6dd655b7b4/LICENSE)
and [Tmds.DBus](https://github.com/tmds/Tmds.DBus/blob/b4a7fed0b878f74cb54f7cca84d2889af4e596ba/COPYING).
The [notice helper](../../tools/release/dotnet_notices.py) limits fallback use
to reviewed package revisions and includes their own copyright metadata.

When the release is published, two follow-up workflows start:

- [publish-pypi.yml](../../.github/workflows/publish-pypi.yml) downloads the
  wheel from the release, checks its checksum, name and version, and uploads
  it to PyPI as `suf2`.
- [publish-dashboard.yml](../../.github/workflows/publish-dashboard.yml)
  deploys the dashboard from the tagged commit to GitHub Pages.

Both re-check that the release is final and that its tests passed, so a
failed or draft release never reaches PyPI or Pages.

### Rehearsing a release

Run **Release** by hand from the Actions tab and give it a valid release tag.
It builds and uploads every file as a workflow artifact, but it
creates no tag and no release. **Publish .NET app** can also be run on its
own the same way.

Before publishing a .NET release, extract and launch the staged app archive on
each supported target (Linux x64, Windows x64 and macOS Apple silicon). Start
the executable with no arguments, confirm the native package-builder window
opens, and close it normally. Record the tested artifact and result with the
release rehearsal. This checks desktop startup only; it is not evidence of
SUF2 conformance or hardware behavior.

Also exercise the native Open/Save dialogs on each supported operating system:
local-file selection, cancellation, existing-output rejection and permission
failures. Headless UI tests and the Windows startup smoke check do not
establish native-dialog behavior. Record these results with the rehearsal.

With the platform's native screen reader, navigate the builder by keyboard,
including the BIN base address and encrypted-mode fields. Confirm meaningful
field names, distinct signing/master-key IDs and contextual Browse actions.
Headless automation-name tests do not establish native screen-reader behavior;
record the screen reader and results with the rehearsal.

For the browser dashboard, check address/fill edits during file loading and
navigating away and back during a build. Confirm that obsolete work cannot
replace the current preview, reopen a result or interfere with a new build.
Record the browser and results; Node fake-DOM tests do not establish browser
navigation or back/forward-cache behavior.

To try the Pages or PyPI step without a release, run the workflow by hand
with **test_publish** ticked. Be careful with PyPI: a test publish uploads a
development prerelease, and published versions can never be reused or deleted.

## Core NuGet releases

[Publish Core to NuGet](../../.github/workflows/publish-nuget.yml) is separate
from the standalone app archive and final-tag release workflows. It runs
automatically after a successful final-tag **Release** run, building and publishing
`Suf2.Core` at the tag's version and commit once the release is published and the
`nuget` environment is approved. It can also be dispatched by hand. A manual
run's default is **build-only**: it tests the .NET
solution and CLI interoperability, packs only `Suf2.Core`, runs the isolated
consumer and uploads a `nuget-package` artifact. It never creates a tag or
GitHub release. A manual run publishes only if **publish** is explicitly selected.

Choose the same planned version for App and Core, not a separate library
version sequence. The workflow applies one `MinVerVersionOverride` to the
solution tests and package build. Manual versions must be
`MAJOR.MINOR.PATCH` or `MAJOR.MINOR.PATCH-alpha.N`, `-beta.N` or `-rc.N`, without
leading zeroes or build metadata. For example, use `0.1.0-alpha.1` when testing
that shared App/Core version. The automatic path derives the version from the
existing `vMAJOR.MINOR.PATCH` tag policy, which is unchanged.

### Set up a NuGet account and trusted publisher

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
3. In this GitHub repository, open **Settings > Environments** and create
   **nuget**. Configure required reviewers and restrict deployment to the
   default branch (`main`). Required reviewers must actually be configured;
   naming an environment in YAML alone does not provide an approval gate.
   If self-review is disabled, another reviewer must approve. Confirm the
   repository's plan supports the required environment protection.
4. In that environment, add secret **NUGET_USER**, containing your exact
   NuGet profile username, not your Microsoft login/email. Do not add a
   long-lived NuGet API key; the workflow uses OIDC trusted publishing.
5. On NuGet.org, open your account's **Trusted Publishing** page and add a
   GitHub policy for the NuGet account that will own the package:

   | Policy field | Value |
   | --- | --- |
   | Repository owner | `djwinter29-oss` |
   | Repository | `suf2` |
   | Workflow file | `publish-nuget.yml` (filename only) |
   | Environment | `nuget` |
   | Package scope, where offered | `Suf2.Core`; allow new packages and new versions |

   Follow the [NuGet trusted-publishing instructions](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing)
   for account/organization ownership. If the policy shows a temporary
   activation window, complete activation within that window or reactivate
   it before publishing.
6. Merge the workflow and package changes, then wait for **PR Check** to pass
   on the exact commit being published. Account setup and repository
   protection are manual prerequisites; the workflow does not configure them.

### Rehearse, then publish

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
and workflow result. Describe the draft profile and prototype limitations;
NuGet availability does not establish receiver conformance or product readiness.

For a local, non-publishing rehearsal from the repository root:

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
publish, contact NuGet.org for package dependencies, or qualify hardware.

## Signed demo firmware

The [firmware packaging workflow](../../.github/workflows/release-firmware.yml)
builds RP2040, RP2350, STM32H753, Black Pill and ESP32-S3 demos after host and
firmware validation.
Its jobs use the `firmware-release` environment. The
`SUF2_RELEASE_SIGNING_KEY_PEM` environment secret must contain an unencrypted
P-256 private PEM key distinct from the published development key. A missing,
invalid or published development key fails packaging; there is no fallback.
Because the workflow is reusable, the [release workflow](../../.github/workflows/release.yml)
must pass this secret by name even though it exists only in the environment;
an unpassed environment secret silently resolves to an empty string.

Only public-key derivation and the separate blink signing step receive the
secret. OpenSSL derives the public key without writing the private key to disk.
The host CLI reads the private key from an owner-only temporary file created
for the signing step; temporary-directory cleanup removes it on success or failure. The secret
is removed from the environment before launching the CLI.
Compilation receives only its public key, signing-key ID `1` and product name
`SUF2RELDEMO`, with `SUF2_PRODUCTION=ON` and empty `SUF2_DECRYPTION_KEYS`.
The production option enforces build-time key/product guards; it does not
establish product readiness or provision hardware security.

The firmware release helper calls `python -m suf2 pack` from the Python host project to sign
the complete application BIN with the generated board configuration, then runs
the existing `verify-build.py` loader-layout and native package verification
checks. Python's standard archive and SHA-256 libraries create the release archives
and checksums; the helper does not implement a separate SUF2 encoder or signer. A failed check blocks
packaging and release publication.
Each board archive contains only its provisioning image, `blink.suf2`, public
key, demo instructions and project/dependency license texts. It contains no
AES master keys, private signing keys, application-project bootloader or ELF
files. ESP32-S3 signs at execution base `0x42000000`; its merged provisioning
BIN is separate from the signed application package.

Release demos are signing-only, not production-ready or independently
security-reviewed, and are not fully hardware-validated; see
[Hardware evidence](../project/support-and-validation.md#hardware-evidence). The
STM32H753 archive provides `stm32h753.bin` for manual ST-LINK/SWD
provisioning at `0x08000000`; the debug port remains open and option-byte
protections are not configured. The Black Pill archive provides `blackpill.bin` for manual ST-LINK/SWD
provisioning at `0x08000000`, with BOOT0 available for ROM recovery. See the
[STM32H7 guide](../../firmware/boards/stm32h7/README.md) and
[Black Pill guide](../../firmware/boards/blackpill/README.md) for limitations. These demos do not trust the dashboard's public
development signing key. Users can copy the supplied blink update, but must
rebuild with their own public key to package and install their own firmware.
Rotating the release signing secret changes trust for newly built loaders;
earlier loaders need reprovisioning to accept that key.

PR validation continues to build with public development fixtures and retains
its `suf2-dev-*` artifacts for 14 days. It does not access the release environment
or signing secret. Release rehearsals build the protected-key archives as
workflow artifacts without publishing; pushed release tags attach them to the
GitHub Release permanently.

Each product must still build its own loader from the release tag:

```sh
tools/firmware/build.sh --no-sign rp2350 -- \
  -DSUF2_PRODUCTION=ON \
  -DSUF2_TRUSTED_KEYS=1:/path/to/your-public.pem \
  -DSUF2_PRODUCT_NAME=<up to 12 characters>
```

See the [library build configuration](../../firmware/suf2/README.md#build-configuration-and-compatibility)
and [board guides](../../firmware/README.md#board-demos) for build options.

## One-time repository setup

These settings are made by a maintainer. Nothing in the workflows changes
them.

**GitHub Pages.** Under *Settings → Pages*, set **Source** to
**GitHub Actions**. With the GitHub CLI:

```sh
gh api -X PUT repos/djwinter29-oss/suf2/pages -f build_type=workflow
```

Until you change this, Pages keeps serving the old `gh-pages` branch. Once
the switch is made and the first deployment succeeds, that branch can be
deleted.

**PyPI.** On PyPI, add a trusted publisher for the `suf2` project, or a
pending publisher if the project does not exist yet:

| Field | Value |
| --- | --- |
| Owner | `djwinter29-oss` |
| Repository | `suf2` |
| Workflow | `publish-pypi.yml` |
| Environment | `pypi` |

**Environments.** Create a `pypi` environment under *Settings → Environments*.
Adding required reviewers there gives you a manual approval step before every
upload. GitHub creates the `github-pages` environment itself.

Create a separate `firmware-release` environment with the
`SUF2_RELEASE_SIGNING_KEY_PEM` environment secret described above. Permit
protected `main` for manual rehearsals and release tags matching `v*`.
Restrict changes to those refs to trusted maintainers; environment approval
can add a further review gate. Never expose the secret to PR jobs, commit it,
or copy it into a Pages build. These workflows do not create or alter the
environment or its protection rules.

**Branch protection.** Make the PR Check jobs required on `main`. The release
gate checks that PR Check passed, so it is only as strong as that rule.

## Dependency updates

Dependabot ([dependabot.yml](../../.github/dependabot.yml)) proposes weekly
updates for the Python package and the pinned GitHub Actions. All actions are
pinned to a full commit SHA, with the version in a comment.

The `pico-sdk`, Mbed TLS, ESP-IDF, TinyUSB, CMSIS and STM32 device-header
dependencies are pinned in `firmware/boards/cmake/suf2_dependencies.cmake` and
updated by hand. Move them to a release tag's commit, never a branch head, and note the change in the pull request.
