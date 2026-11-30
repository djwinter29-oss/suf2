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
  [resource evidence](../../firmware/README.md#resource-evidence-and-remaining-platform-gates).
- Builds the RP2040 and RP2350 loaders with the published development test keys.
- Cross-builds the ESP32-S3 custom bootloader, USB recovery app and signed native
  blink example with the pinned ESP-IDF/TinyUSB libraries. Checks flash arguments,
  partition bounds, merged-loader contents, shared keys, native image metadata
  and exact signed BIN
  preservation, including its length and trailing zero bytes.
- Runs `tools/release/verify-build.py` on each loader. It checks:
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
  for the Avalonia app's launch modes and local dashboard server.
- Dashboard tests on Linux and macOS. The Avalonia UI embeds these same
  dashboard assets. The independent .NET and Python CLIs target the same
  current profile; self-checks compare conversion and signed fields, decrypt
  encrypted packages and verify signatures with OpenSSL.
- Python tests on 3.10, the oldest supported version.
- A wheel built, installed into a clean virtual environment and used to pack
  an image.
- `bash -n` and ShellCheck on every script, and the tag-format rules.
- Release publication gate regressions for pending checks, latest-run selection,
  unsuccessful or missing checks, and bounded timeouts.
- Distribution checks for complete license texts, .NET dependency-notice
  coverage and refusal to substitute unreviewed license metadata for text.

You can run most of this locally with `tools/host/run_tests.sh`,
`tools/firmware/build.sh all --test` and `tests/runner/syntax-check-shell.sh`.

## Cutting a release

### Qualification claims

Prototype host-tool releases do not establish product qualification. Before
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
versions. Keep the implementation inventory in [SUF2 status](../status.md);
release notes must distinguish format compatibility from implementation support.

1. Merge everything into `main` and wait for PR Check to pass on that commit.
2. Tag the commit and push the tag:

   ```sh
   git tag v1.2.3
   git push origin v1.2.3
   ```

   Tags must be exactly `vMAJOR.MINOR.PATCH`: no leading zeros and no
   suffixes such as `-rc1`.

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

The GitHub release contains:

| File | What it is |
| --- | --- |
| `suf2_host-1.2.3-py3-none-any.whl` | Python CLI (`pip install` it, then run `suf2`) |
| `suf2-dotnet-v1.2.3-linux-x64.tar.gz` | Self-contained .NET Avalonia app and CLI; Linux WebView libraries are system prerequisites |
| `suf2-dotnet-v1.2.3-osx-arm64.tar.gz` | The same for Apple silicon Macs |
| `suf2-dotnet-v1.2.3-win-x64.zip` | The same for Windows |
| `suf2-dashboard-v1.2.3.zip` | Offline copy of the dashboard; serve it from any static web server |
| `SHA256SUMS-*.txt` | SHA-256 checksums for each of the above |

The wheel, dashboard and .NET archives carry SUF2's full license text.
The Python package's [license copy](../../host/python/LICENSE) must stay identical
to the repository [LICENSE](../../LICENSE); wheel checks enforce this.
Python dependencies are installed separately and retain their own notices.

Use a fresh .NET publish directory. After publishing locally, run
`python tools/release/dotnet_notices.py <publish-directory>` before archiving.
This reads the published dependency list and restored NuGet cache, including
the self-contained runtime, and writes full license texts and bundled notices
to `THIRD-PARTY-NOTICES.txt`, refusing to replace an existing notices file.
Packages that omit license texts need an explicitly
reviewed upstream revision; an SPDX identifier or URL alone does not pass.
The .NET archive smoke check requires notice coverage for every published
dependency. Changes to dependencies must include a notice review.

The checked-in texts used when NuGet packages omit them come from
[Avalonia](https://github.com/AvaloniaUI/Avalonia/blob/cf8e564674700348947e93ab19105f27afe859a9/licence.md),
[MicroCom](https://github.com/kekekeks/MicroCom/blob/76785efcafd91b5902fd19dd11145f6dd655b7b4/LICENSE)
and [Tmds.DBus](https://github.com/tmds/Tmds.DBus/blob/b4a7fed0b878f74cb54f7cca84d2889af4e596ba/COPYING).
The explicitly listed WebView revision also declares MIT with AvaloniaUI
copyright in its NuGet metadata. The
[notice helper](../../tools/release/dotnet_notices.py) limits fallback use to
reviewed package revisions and includes their own copyright metadata.

When the release is published, two follow-up workflows start:

- [publish-pypi.yml](../../.github/workflows/publish-pypi.yml) downloads the
  wheel from the release, checks its checksum, name and version, and uploads
  it to PyPI as `suf2-host`.
- [publish-dashboard.yml](../../.github/workflows/publish-dashboard.yml)
  deploys the dashboard from the tagged commit to GitHub Pages.

Both re-check that the release is final and that its tests passed, so a
failed or draft release never reaches PyPI or Pages.

### Rehearsing a release

Run **Release** by hand from the Actions tab and give it a tag such as
`v1.2.3`. It builds and uploads every file as a workflow artifact, but it
creates no tag and no release. **Publish .NET app** can also be run on its
own the same way.

To try the Pages or PyPI step without a release, run the workflow by hand
with **test_publish** ticked. Be careful with PyPI: a test publish uploads a
`0.0.0.devN` version, and PyPI versions can never be reused or deleted.

## Why the release has no loader binaries

A SUF2 loader is built for one product. Its trusted public keys and its
product ID are compiled in. A loader built by CI would trust either a
throwaway test key or the repository's example key. Neither is safe to put
on a device.

So each product builds its own loader from the release tag:

```sh
tools/firmware/build.sh --no-sign rp2350 -- \
  -DSUF2_PRODUCTION=ON \
  -DSUF2_TRUSTED_KEYS=1:/path/to/your-public.pem \
  -DSUF2_PRODUCT_NAME=<up to 12 characters>
```

See [firmware/README.md](../../firmware/README.md) for all the build options.
The loaders CI builds for each pull request are kept for 14 days as
`suf2-dev-*` artifacts. They are for testing only.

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

**PyPI.** On PyPI, add a trusted publisher for the `suf2-host` project, or a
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

**Branch protection.** Make the PR Check jobs required on `main`. The release
gate checks that PR Check passed, so it is only as strong as that rule.

## Dependency updates

Dependabot ([dependabot.yml](../../.github/dependabot.yml)) proposes weekly
updates for the Python package and the pinned GitHub Actions. All actions are
pinned to a full commit SHA, with the version in a comment.

The `pico-sdk`, Mbed TLS, ESP-IDF and standalone TinyUSB submodules are updated by hand. Move them to a
release tag, never a branch head, and note the change in the pull request.
