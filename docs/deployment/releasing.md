# Releasing SUF2

Use this guide to prepare a tagged SUF2 release and configure repository-wide
publishing settings. Separate guides cover Core NuGet publishing and signed
demo firmware.

## Choose your path

- **Routine release:** start with [Cutting a release](#cutting-a-release).
- **First-time publishing setup:** follow [One-time repository setup](#one-time-repository-setup).
- **Publish `Suf2.Core` separately:** see [Publishing Core to NuGet](./publishing-core-nuget.md).
- **Review signed board-demo archives:** see [Signed demo firmware](./signed-demo-firmware.md).
- **Review the validation boundary:** see [What CI establishes](#what-ci-establishes).

## Routine tagged release at a glance

1. Review [support and validation](../project/support-and-validation.md)
   for the release, then merge the changes to `main` and wait for PR Check to pass on the
   resulting commit.
2. Tag that commit `vMAJOR.MINOR.PATCH` (no leading zeroes or prerelease suffix).
3. Watch the **Release** workflow. It waits for the latest
   PR Check run on the tagged commit; a newer failed or pending run blocks
   publication.
4. Once the GitHub release appears, check its files and confirm the follow-up
   PyPI, NuGet, crates.io and Pages workflows completed.

The [detailed publication procedure](#detailed-publication-procedure) explains
the release gate and how to handle a blocked run. The separate publishing
guides are linked above.

## Cutting a release

### Detailed publication procedure

PR Check does not enforce merge policy by itself. Before relying on it as a
merge gate, verify that [`main` branch protection](#branch-protection) is
configured and that its required checks match the current workflows.

During release preparation, compare the implementation inventory, test
records and known gaps in [support and validation](../project/support-and-validation.md)
with the release candidate. Update changed claims and the review date before
merging. Keep original test dates and revisions visible; reviewing an older
record does not establish that the candidate passed the same checks.

1. Merge the release changes into `main`, then wait for PR Check to pass on
   that commit.
2. Create and push a tag using the exact `v<major>.<minor>.<patch>` format,
   with no leading zeros or prerelease suffix.
3. The **Release** workflow ([release.yml](../../.github/workflows/release.yml))
   runs both validations again and builds the release files. Before it
   publishes anything, it requires the latest PR Check run and attempt on the
   tagged commit to pass. If that run is queued or running, publication waits
   up to 30 minutes, polling every 30 seconds. A missing run, unsuccessful
   completed run or timeout blocks publication; an older successful run does
   not override a newer pending or failed one.
4. After publication, check the release files and confirm that the follow-up
   PyPI, NuGet, crates.io and Pages workflows completed.

When PR Check is queued, wait for PR Check to finish. If PR Check fails, fix
the issue and release from a corrected commit after its checks pass. If PR
Check passes but the Release workflow fails, rerun the failed jobs in that
Release run. Do not move an existing tag or bypass the gate to clear a failure.
A queued runner still needs capacity; waiting does not make its tests optional.

### First release of a format (if applicable)

For the first release of a format, record its frozen contract, including the
per-block discriminator, and identify the matching producer and receiver
implementations. Keep the implementation inventory in
[support and validation](../project/support-and-validation.md); release notes
should distinguish format compatibility from implementation support.

### Release files

The GitHub release contains the following files. `<version>` comes from the
release tag; check the selected release for its actual assets.

**Host tools and dashboard**

- `suf2-<version>-py3-none-any.whl`: Python CLI (`pip install` it, then run
  `suf2`).
- Self-contained .NET app and CLI archives:
  - `suf2-dotnet-v<version>-linux-x64.tar.gz` (Linux x64)
  - `suf2-dotnet-v<version>-osx-arm64.tar.gz` (Apple silicon)
  - `suf2-dotnet-v<version>-win-x64.zip` (Windows x64)
- `suf2-dashboard-v<version>.zip`: offline dashboard copy to serve from a
  static web server.

**Demo firmware**

- `suf2-firmware-v<version>-rp2040.zip`: RP2040 demo loader UF2 and signed
  blink update.
- `suf2-firmware-v<version>-rp2350.zip`: RP2350 demo loader UF2 and signed
  blink update.
- `suf2-firmware-v<version>-stm32h753.zip`: STM32H753 demo loader BIN for
  ST-LINK/SWD and signed blink update.
- `suf2-firmware-v<version>-blackpill.zip`: experimental STM32F411 Black Pill
  loader BIN for ST-LINK/SWD and signed blink update.
- `suf2-firmware-v<version>-esp32s3.zip`: ESP32-S3 merged provisioning BIN
  and signed native-container blink update.

**Rust demo firmware**

A second set of the same five boards, built from `firmware-rs/` with the same
release public key, product name and no AES keys. Each archive also lists the
Rust crates built into the loader with their declared licenses, and includes the
license files their packages ship.

- `suf2-firmware-rust-v<version>-<board>.zip` for `rp2040`, `rp2350`,
  `stm32h753`, `blackpill` and `esp32s3`: the loader (UF2 for RP2, BIN for
  STM32) and a signed blink update. The ESP32-S3 archive holds only the Rust
  second-stage bootloader and partition table; its USB recovery app is the C
  one, from the matching C archive. See the
  [Rust board guide](../../firmware-rs/boards/README.md) for what has been run
  on hardware.

#### Checksums

Download the matching `SHA256SUMS-*.txt` from the same release. Compare
the SHA-256 digest of the downloaded file with the entry for its exact
filename. Do not use a file if the digests differ. A matching checksum
checks the download against the release listing, not the publisher's identity.

Changes to the release workflow do not add assets to or republish an existing
[GitHub release](https://github.com/djwinter29-oss/suf2/releases).

### Follow-up publishing

PyPI, dashboard and NuGet publishing start after **Release** succeeds.
Rust publishing starts on the same tag push and waits for the required
workflows before checking the published release:

- [publish-pypi.yml](../../.github/workflows/publish-pypi.yml) downloads the
  wheel from the release, checks its checksum, name and version, and uploads
  it to PyPI as `suf2`.
- [publish-dashboard.yml](../../.github/workflows/publish-dashboard.yml)
  deploys the dashboard from the tagged commit to GitHub Pages.
- [publish-nuget.yml](../../.github/workflows/publish-nuget.yml) builds and
  publishes `Suf2.Core`; see the [NuGet guide](publishing-core-nuget.md).
- [publish-rust.yml](../../.github/workflows/publish-rust.yml) stages, tests and
  publishes the Rust `suf2` crate with the tag-derived version.

They require a final published release and successful checks.

### Rust crate publishing

The final tag `vMAJOR.MINOR.PATCH` supplies the crates.io package version.
The workflow uses a tag `push` trigger because crates.io Trusted Publishing
rejects `workflow_run`. A `release` trigger would not reliably start here:
the GitHub release is created using `GITHUB_TOKEN`, whose release events do
not trigger other workflows.
The package job waits up to one hour per required workflow for the tagged
commit's PR Check and Release runs to appear and succeed. Failed runs block
immediately. It then requires the final published release before building.
The checked-in Rust workspace version is only a development value.
[stage_rust_crate.py](../../tools/release/stage_rust_crate.py) resolves workspace
metadata into a standalone crate under ignored `build/`, replacing its version
without changing the source workspace or its consumers' lockfiles.
It also updates the README's dependency example to that version and pins its
repository and API links to the release tag and crate version.

The package job tests and packages that staged crate without publishing
credentials. A separate `crates-io` environment job rechecks the release after
approval and publishes the verified sources without executing package builds.
Only the publishing job has `id-token: write`. It uses the pinned
`rust-lang/crates-io-auth-action` to exchange GitHub's OIDC token for a
short-lived crates.io token; the action revokes that token when the job ends.
No long-lived `CARGO_REGISTRY_TOKEN` secret is required, and there is no manual
publishing trigger.

Before enabling publication:

1. Confirm the publishing account owns the `suf2` crate on crates.io.
2. Create the GitHub environment `crates-io`, allow only release tags matching
   `v*` using a tag deployment rule, and configure required reviewers. A
   default-branch-only rule blocks this tag-triggered workflow.
3. In the `suf2` crate's settings on crates.io, add a GitHub
   [Trusted Publisher](https://crates.io/docs/trusted-publishing) with:
   - Repository owner: `djwinter29-oss`
   - Repository name: `suf2`
   - Workflow filename: `publish-rust.yml`
   - Environment: `crates-io`

The workflow filename is the publishing workflow, not `release.yml`, and the
environment must match exactly. The crate must already exist before configuring
Trusted Publishing. After changing the workflow, rerunning an older failed run
still uses that run's original workflow revision.

Versions cannot be overwritten. Version `0.1.0` has already been published;
the next release must use a new version. A duplicate-version publication fails
explicitly rather than silently skipping it.

### Rehearsing a release

Automated checks do not cover every native desktop or browser interaction.
Run and record these checks against release artifacts. They are rehearsal
evidence, not conformance or hardware-validation results.

1. **Build the rehearsal artifacts.** Run **Release** manually from the
   Actions tab with a valid tag. It uploads workflow artifacts but creates no
   tag or GitHub release. **Publish .NET app** can also be run on its own.
2. **Check desktop startup.** On Linux x64, Windows x64 and macOS Apple silicon,
   launch the staged app with no arguments, confirm the package-builder window
   opens, and close it normally. Record the artifact, platform and result.
3. **Check native dialogs.** On each supported operating system, try file
   selection, cancellation, existing-output rejection and permission failures.
   Record the operating system and results.
4. **Check screen-reader navigation.** Using the platform's native screen
   reader, navigate the builder by keyboard, including the BIN base address
   and encrypted-mode fields. Check field names, signing/master-key IDs and
   Browse actions. Record the screen reader and results.
5. **Check browser navigation.** During file loading and a build, edit address
   and fill settings, navigate away and back, and confirm obsolete work cannot
   replace the current preview, reopen a result or interfere with a new build.
   Record the browser and results.

PyPI, NuGet, crates.io and Pages publish only after a release. To retry a failed
publication, re-run the failed workflow from the Actions tab. To check changes
without publishing, use the Release rehearsal above.

### Reference: build and package details

Python and .NET package versions come from the validated release tag, using
`setuptools-scm` and MinVer respectively. Shared version resolution lives in
[release_version.py](../../tools/release/release_version.py); run
`python3 tools/release/release_version.py v1.2.3` to check a tag locally.

The wheel, dashboard and .NET archives include SUF2's full license text. The
Python package's [license copy](../../host/python/LICENSE) must match the
repository [LICENSE](../../LICENSE). Python dependencies retain their own
notices. For local .NET archives, run
[`dotnet_notices.py`](../../tools/release/dotnet_notices.py) before packaging;
it gathers dependency license texts and notices, and the archive checks require
coverage for published dependencies.

Archive orchestration lives in
[`package_artifacts.py`](../../tools/release/package_artifacts.py). Release
validation is under [tests/release](../../tests/release/) and
[tests/firmware](../../tests/firmware/). The workflows remain the reference for
their exact jobs and release gates.

## What CI establishes

Every pull request and push to `main` runs [PR Check](../../.github/workflows/pr-check.yml),
which calls the [host](../../.github/workflows/host-validation.yml) and
[firmware](../../.github/workflows/firmware-validation.yml) validation
workflows. Together they test the host tools and portable library, check
release packages and demo build artifacts, and run selected fuzz, resource and
consumer checks.

CI checks do not establish bootloader installation, recovery or boot behavior
on hardware, nor do they qualify a product integration. This project releases
host tools, a portable library and board demos; it does not qualify products or
platforms. Crypto providers are part of each platform integration, not a
separately qualified project feature. Product owners making integration claims
should use the [platform security considerations](../security/platform-security-considerations.md)
and [support and validation](../project/support-and-validation.md) guidance.

For local checks, run
`tests/runner/run_host_tests.sh`, `tools/firmware/build.sh --test-only` and
`tests/runner/syntax-check-shell.sh`. These commands do not reproduce the full
CI matrix; consult the linked workflows for job-specific coverage.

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
`SUF2_RELEASE_SIGNING_KEY_PEM` secret described in the
[signed demo firmware guide](./signed-demo-firmware.md). Permit protected
`main` for manual rehearsals and release tags matching `v*`.
Restrict changes to those refs to trusted maintainers; environment approval
can add a further review gate. Never expose the secret to PR jobs, commit it,
or copy it into a Pages build. These workflows do not create or alter the
environment or its protection rules.

### Branch protection

Protect `main` with at least one required review approval and all required
status checks from the host and firmware validation workflows. Require the
branch to be up to date, dismiss stale approvals after new commits, enforce the
rules for administrators, and disable force-pushes and branch deletion.
Recheck the required status-check names when workflow jobs change. The release
gate depends on these rules; it cannot prevent an unreviewed direct push if the
branch rules allow one.

## Maintainer reference: workflow security and maintenance

- **Trigger separation.** `publish-nuget.yml`, `publish-pypi.yml` and
  `publish-dashboard.yml` run on `workflow_run` after a successful **Release**.
  `publish-rust.yml` runs on release-tag pushes and waits for passing PR Check
  and Release runs and a final published release; crates.io Trusted Publishing
  rejects `workflow_run`. None has a manual publishing trigger. The only manual runs are the Release
  rehearsal and the .NET app build, and both are skipped on branches other than
  the default branch.
- **Privileged jobs run trusted scripts.** Jobs with `id-token: write` check
  out the default branch for tooling and take the release commit as a verified
  artifact or SHA, not as code to run.
- **No build caches.** The `setup-*` actions in release and publishing
  workflows disable caching. The NuGet publish job repeats the release-gate
  check after environment approval.
- **Bounded runs and pinned runners.** Every job has `timeout-minutes` and
  Linux jobs use `ubuntu-24.04`, not `ubuntu-latest`, so a runner image change
  does not break installs unannounced. The exception is the `host-apps` matrix
  in `host-validation.yml`: its job names include the runner label and are
  required status checks, so renaming the label means updating branch protection. Move the pin deliberately; Playwright's
  browser dependencies, for example, lagged behind a new Ubuntu release.
- **Main runs are not cancelled.** [PR Check](../../.github/workflows/pr-check.yml)
  cancels superseded pull-request runs only. A cancelled `main` run would leave
  a commit without the passing check the release gate requires.

## Maintainer reference: dependency updates

Dependabot ([dependabot.yml](../../.github/dependabot.yml)) proposes weekly
updates for the Python package and the pinned GitHub Actions. All actions are
pinned to a full commit SHA, with the version in a comment.

The `pico-sdk`, Mbed TLS, ESP-IDF, TinyUSB, CMSIS and STM32 device-header
dependencies are pinned in `firmware/boards/cmake/suf2_dependencies.cmake` and
updated by hand. Move them to a release tag's commit, never a branch head, and note the change in the pull request.

Test and validation tooling, such as Ceedling, mypy, Ruff and the `pip`
packages the tests use, is deliberately not pinned. A new release can then fail
CI early, before it reaches a release. This is acceptable because those tools do
not build, sign or ship release artifacts. Pin anything that does: the fetched
firmware libraries, toolchains and the signing path.
