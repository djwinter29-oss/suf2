# Host functional test record: 2026-12-02

## Result and provenance

**Result: Pass for all applicable checks.** This is local working-tree
evidence, not a published release, CI result, complete conformance claim or
hardware validation.

- Shared run: **2026-12-02 20:10:53–20:13:27 UTC**.
- Base revision: `be0284affb534b9a51d5aa5daf441440c445952a`.
- Worktree: modified; the new adapter, runner/reporting changes and test
  documentation were not committed during this run.
- Platform: Linux `6.18.60+rpt-rpi-v8`, ARM64, glibc 2.41.
- Python: `3.13.5`; .NET SDK: `10.0.404`; Node: `v24.22.3`.
- OpenSSL: `3.5.9`, library `3.5.9`.
- Procedure and scope: [host functional test plan](../host-functional-test-plan.md).

SHA-256 identities for the tested implementation and generated report:

| File | SHA-256 |
| --- | --- |
| `tests/host/check_cli_interop.py` | `b44b852047dc9723473ee816c86b794bc4dbe922ee5ff81da8a453280bb70a08` |
| `tests/host/dashboard_adapter.mjs` | `2e73d9092bed842bd6a876daf3c18658a2d06b2b3ccced7743464ecb643c13f7` |
| `build/tests-host/functional-report.json` | `750e987a86b1cba4bf0e9ed8b25a02360ea86f5b56f81a479ea6c83a9b5cf837` |

The JSON report is generated local build output, not a committed fixture.
It additionally records input hashes and lengths for each case. The full
observed disposition matrix is retained below so this record remains useful
without that generated file.

## Commands performed

From the repository root:

```sh
dotnet build host/dotnet/suf2.slnx -c Release --nologo -v quiet
python3 tests/host/check_cli_interop.py --dashboard \
  --report build/tests-host/functional-report.json
PYTHONPATH=host/python/src python3 -m unittest discover -s host/python/tests -v
dotnet test host/dotnet/suf2.slnx -c Release --no-build --no-restore --nologo -v minimal
npm --prefix host/direct run checks
npm --prefix host/direct test
node --check tests/host/dashboard_adapter.mjs
bash -n tests/runner/run_host_tests.sh
git diff --check
```

The shared functional command was run twice. Both runs passed; the second
run above is the recorded final result and additionally checks preservation
of existing package files for **both** CLIs.

The .NET build succeeded with zero errors and the existing AVA3001 warning
for intentional unstable Avalonia APIs in the headless test project.

The workflow YAML parsed successfully and its Linux host step was checked
for the strict three-producer command. A local evidence check matched all
101 rows below, their producer statuses and the recorded hashes against the
generated JSON report. ShellCheck was unavailable and **not run**; Bash syntax
validation passed.

## Summary by implementation

| What was tested | Dashboard core | Python | .NET |
| --- | --- | --- | --- |
| Shared known-input package corpus | **Pass: 96; N/A: 5** | **Pass: 101** | **Pass: 101** |
| Valid-package field/content/digest/signature checks and encrypted recovery | Pass | Pass | Pass |
| Malformed input, invalid metadata and invalid key rejection | Pass where applicable | Pass | Pass |
| Existing package output unchanged after repeat write attempt | N/A: browser core has no filesystem output API | Pass | Pass |
| CLI help, syntax and diagnostic parity: 121 paired comparisons | N/A: no dashboard CLI | Pass | Pass |
| Key generation: combined/signing/master bundles, derivation and overwrite protection | N/A: no dashboard key generator | Pass | Pass |
| Local key-directory permissions, existing files and dangling symlinks | N/A: not a browser-core function | Pass on Linux | Pass on Linux |
| Component unit/headless tests | Pass: 56 reported Node checks, including 2 fixture-module loads | Pass: 74 tests | Pass: 214 tests |
| .NET public API/core/app test breakdown | N/A | N/A | Pass: 45 API, 54 core, 115 app |
| Dashboard and adapter JavaScript syntax | Pass | N/A | N/A |
| Real browser UI, navigation, file picker and assistive technology | **Not run** | N/A | N/A |
| Native desktop UI, native dialogs and screen reader | N/A | N/A | **Not run** |
| Optional portable C verifier for these newly generated outputs | **Not run** | **Not run** | **Not run** |
| Windows/macOS execution of this working tree | **Not run** | **Not run** | **Not run** |

There were **101 known-input cases**: 47 expected acceptance and 54 expected
rejection. Python and .NET each passed all 101. The dashboard passed 44
acceptance and 52 rejection cases; its remaining five cases were N/A.
Across the shared corpus there were **298 applicable producer/case passes,
zero failures and five N/A dispositions**.

**Pass on a Reject row means the producer correctly rejected the input, with
an explicit error and no output artifact.** It does not mean that invalid
input was packaged successfully.

## Shared known-input case results

Case IDs identify the generated input fixture and encryption selection.
`none`, `firmware` and `all` select signed-only, firmware-only encryption and
all-block encryption. They are test configuration labels, not format
definitions.

The accepted cases independently checked exact included bytes/addresses,
signed fields, region digests, transport coverage/padding, low-S signatures
and OpenSSL verification. Encrypted cases additionally derived the package
key and decrypted the blocks independently. Signatures and salts were not
required to be byte-identical between producers.

| Case / what was tested | Expected | Dashboard | Python | .NET |
| --- | --- | --- | --- | --- |
| `image.bin:none` | Accept | Pass | Pass | Pass |
| `defaults.bin:none` | Accept | N/A | Pass | Pass |
| `key-id-1.bin:all` | Accept | Pass | Pass | Pass |
| `key-id-10.bin:all` | Accept | Pass | Pass | Pass |
| `key-id-11.bin:all` | Accept | Pass | Pass | Pass |
| `key-id-4294967295.bin:all` | Accept | Pass | Pass | Pass |
| ` path with spaces.bin:none` | Accept | Pass | Pass | Pass |
| `empty.bin:none` | Reject | Pass | Pass | Pass |
| `overflow.bin:none` | Reject | Pass | Pass | Pass |
| `last.bin:none` | Accept | Pass | Pass | Pass |
| `discard.bin:none` | Reject | Pass | Pass | Pass |
| `tail.bin:none` | Accept | Pass | Pass | Pass |
| `gap.bin:none` | Reject | Pass | Pass | Pass |
| `fill-only.bin:none` | Reject | Pass | Pass | Pass |
| `wrong-base.hex:none` | Reject | N/A | Pass | Pass |
| `large.bin:none` | Reject | Pass | Pass | Pass |
| `contiguous.uf2:none` | Accept | Pass | Pass | Pass |
| `sparse.uf2:none` | Accept | Pass | Pass | Pass |
| `overlap.uf2:none` | Reject | Pass | Pass | Pass |
| `wrong-base.uf2:none` | Reject | N/A | Pass | Pass |
| `unaligned.uf2:none` | Reject | Pass | Pass | Pass |
| `flags.uf2:none` | Reject | Pass | Pass | Pass |
| `suf2-input.uf2:none` | Reject | Pass | Pass | Pass |
| `truncated.uf2:none` | Reject | Pass | Pass | Pass |
| `encrypted.uf2:all` | Accept | Pass | Pass | Pass |
| `contiguous.hex:none` | Accept | Pass | Pass | Pass |
| `sparse.hex:none` | Accept | Pass | Pass | Pass |
| `filled.hex:none` | Accept | Pass | Pass | Pass |
| `missing-eof.hex:none` | Reject | Pass | Pass | Pass |
| `after-eof.hex:none` | Reject | Pass | Pass | Pass |
| `checksum.hex:none` | Reject | Pass | Pass | Pass |
| `overlap.hex:none` | Reject | Pass | Pass | Pass |
| `control-length.hex:none` | Reject | Pass | Pass | Pass |
| `bad-eof.hex:none` | Reject | Pass | Pass | Pass |
| `bad-start-segment.hex:none` | Reject | Pass | Pass | Pass |
| `bad-start-linear.hex:none` | Reject | Pass | Pass | Pass |
| `duplicate-start-segment.hex:none` | Reject | Pass | Pass | Pass |
| `duplicate-start-linear.hex:none` | Reject | Pass | Pass | Pass |
| `control-address.hex:none` | Reject | Pass | Pass | Pass |
| `unsupported.hex:none` | Reject | Pass | Pass | Pass |
| `overflow.hex:none` | Reject | Pass | Pass | Pass |
| `window.hex:none` | Accept | Pass | Pass | Pass |
| `default-window.hex:none` | Accept | Pass | Pass | Pass |
| `linear-window.hex:none` | Accept | Pass | Pass | Pass |
| `segmented-gap.hex:none` | Accept | Pass | Pass | Pass |
| `segmented-window.hex:none` | Accept | Pass | Pass | Pass |
| `mixed-address-modes.hex:none` | Accept | Pass | Pass | Pass |
| `image32.elf:none` | Accept | Pass | Pass | Pass |
| `unused-header32.elf:none` | Accept | Pass | Pass | Pass |
| `sparse32.elf:none` | Accept | Pass | Pass | Pass |
| `filled32.elf:none` | Accept | Pass | Pass | Pass |
| `overlap32.elf:none` | Reject | Pass | Pass | Pass |
| `truncated32.elf:none` | Reject | Pass | Pass | Pass |
| `memsz32.elf:none` | Reject | Pass | Pass | Pass |
| `big-endian32.elf:none` | Reject | Pass | Pass | Pass |
| `shared32.elf:none` | Reject | Pass | Pass | Pass |
| `image64.elf:none` | Accept | Pass | Pass | Pass |
| `unused-header64.elf:none` | Accept | Pass | Pass | Pass |
| `sparse64.elf:none` | Accept | Pass | Pass | Pass |
| `filled64.elf:none` | Accept | Pass | Pass | Pass |
| `overlap64.elf:none` | Reject | Pass | Pass | Pass |
| `truncated64.elf:none` | Reject | Pass | Pass | Pass |
| `memsz64.elf:none` | Reject | Pass | Pass | Pass |
| `big-endian64.elf:none` | Reject | Pass | Pass | Pass |
| `shared64.elf:none` | Reject | Pass | Pass | Pass |
| `curve.bin:none` (wrong signing curve) | Reject | Pass | Pass | Pass |
| `public.bin:none` (public key instead of private key) | Reject | Pass | Pass | Pass |
| `encrypted.bin:none` | Accept | Pass | Pass | Pass |
| `encrypted.hex:none` | Accept | Pass | Pass | Pass |
| `fragmented.hex:none` | Accept | Pass | Pass | Pass |
| `encrypted.bin:firmware` | Accept | Pass | Pass | Pass |
| `encrypted.hex:firmware` | Accept | Pass | Pass | Pass |
| `fragmented.hex:firmware` | Accept | Pass | Pass | Pass |
| `encrypted.bin:all` | Accept | Pass | Pass | Pass |
| `encrypted.hex:all` | Accept | Pass | Pass | Pass |
| `fragmented.hex:all` | Accept | Pass | Pass | Pass |
| `empty-name.bin:none` | Accept | Pass | Pass | Pass |
| `explicit-cli.bin:none` | Accept | N/A | Pass | Pass |
| `explicit-cli-encrypted.bin:all` | Accept | N/A | Pass | Pass |
| `invalid-product-78787878787878787878787878.bin:none` (13 characters) | Reject | Pass | Pass | Pass |
| `invalid-product-6261640a6e616d65.bin:none` (newline) | Reject | Pass | Pass | Pass |
| `invalid-product-c3a9.bin:none` (non-ASCII) | Reject | Pass | Pass | Pass |
| `invalid-creator-78787878787878787878787878787878.bin:none` (16 characters) | Reject | Pass | Pass | Pass |
| `invalid-creator-6261640a6e616d65.bin:none` (newline) | Reject | Pass | Pass | Pass |
| `invalid-key_id-30.bin:none` (zero) | Reject | Pass | Pass | Pass |
| `invalid-key_id-34323934393637323936.bin:none` (overflow) | Reject | Pass | Pass | Pass |
| `invalid-family-2d31.bin:none` (negative) | Reject | Pass | Pass | Pass |
| `invalid-family-34323934393637323936.bin:none` (overflow) | Reject | Pass | Pass | Pass |
| `invalid-security_version-2d31.bin:none` (negative) | Reject | Pass | Pass | Pass |
| `invalid-security_version-34323934393637323936.bin:none` (overflow) | Reject | Pass | Pass | Pass |
| `invalid-timestamp-2d31.bin:none` (negative) | Reject | Pass | Pass | Pass |
| `invalid-timestamp-3138343436373434303733373039353531363136.bin:none` (overflow) | Reject | Pass | Pass | Pass |
| `invalid-master-id-0.bin:all` | Reject | Pass | Pass | Pass |
| `invalid-master-id-4294967296.bin:all` | Reject | Pass | Pass | Pass |
| `invalid-master.bin:all` | Reject | Pass | Pass | Pass |
| `chunk-1.bin:none` | Accept | Pass | Pass | Pass |
| `chunk-255.bin:none` | Accept | Pass | Pass | Pass |
| `chunk-256.bin:none` | Accept | Pass | Pass | Pass |
| `distant.hex:none` | Accept | Pass | Pass | Pass |
| `generated-python-keys:all` | Accept | Pass | Pass | Pass |
| `generated-dotnet-keys:all` | Accept | Pass | Pass | Pass |

### Input-purpose notes

- The normal BIN input contains a partial final producer chunk. `chunk-*`
  additionally exercises one byte and lengths immediately below/at the
  producer's selected chunk boundary.
- `last` accepts the final addressable byte; `overflow` rejects a range that
  crosses the address limit; `large` rejects an oversized input.
- `discard` rejects an explicit range that would lose included bytes; `tail`
  checks explicit fill beyond the loaded bytes; `gap` and `fill-only` reject
  incomplete range/fill settings.
- `window`, `segmented-*` and `mixed-address-modes` check HEX address-window
  crossing, segmented wrap behavior, gaps and changes of addressing mode.
- ELF `image*` checks physical rather than virtual load addresses and excludes
  BSS. `unused-header*` confirms a non-load header is ignored, even when its
  file offset is not a valid data offset.
- Each `fragmented.hex` case has multiple signed regions and a fragmented
  manifest, with maximum-width signed numeric metadata and boundary-length
  text. The three encryption choices are separate cases.
- `distant.hex` preserves two included bytes separated by a large empty
  address span, without implicit gap filling.
- Generated-key cases package with key material produced by each CLI and
  verify the resulting packages from every applicable producer.

### Dashboard N/A reasons

| Case | Reason |
| --- | --- |
| `defaults.bin:none` | Tests omitted CLI arguments; the adapter supplies explicit core requests. |
| `wrong-base.hex:none` | Tests a CLI explicit-base constraint; the dashboard sparse-input path infers base. |
| `wrong-base.uf2:none` | Same interface difference as the HEX case. |
| `explicit-cli.bin:none` | Tests the CLI launch prefix, not a browser-core capability. |
| `explicit-cli-encrypted.bin:all` | Tests the same CLI launch prefix with encryption. |

These are intentional applicability exclusions, not ignored failures. Explicit
range/fill core API cases were still exercised; they do not prove that the
browser UI exposes those controls. Empty product acceptance likewise describes
the core API, not the UI's required product-name field.

## Failure-path and cleanup check

An additional inline Python fault-injection check imported the runner,
replaced only its OpenSSL `genpkey` command with a failing call, and invoked
`main()` with `--dashboard --report build/tests-host/intentional-failure-report.json`.

**Pass:** the failure propagated, the report recorded overall **Fail**,
unstarted CLI/key-generation groups remained **Not run**, and no newly created
temporary test directory remained. This expected injected failure is not a
failed producer case and is separate from the successful 101-case run.

## CI matrix follow-up

The shared functional command is now unconditional in the existing Linux,
macOS and Windows host matrix. PR Check calls that reusable workflow for
pull requests and pushes to `main`. macOS selects Homebrew OpenSSL 3, and
each OS uploads a distinct `host-functional-<runner-image>` JSON artifact,
including on failure when a report exists. Matrix fail-fast remains disabled.

**Pass, local configuration checks:** parsed both workflow YAML files;
verified the PR trigger and reusable-workflow call, all three matrix OSes,
the functional step's lack of an OS restriction, report names/paths and
failure upload condition; checked action SHA pins, embedded Bash syntax and
test-plan links. `git diff --check` passed. Actionlint was unavailable and
**not run**.

These are configuration checks, not GitHub Actions executions. Windows and
macOS functional results remain **Not run** in this record until CI executes.

## Limits and follow-up

- No actual browser automation, native desktop interaction, screen-reader
  test, board flashing or hardware test was performed.
- The optional C verifier was not supplied. Existing frozen-vector/native
  checks were not rerun and are not included in this record's pass counts.
- This run was on Linux ARM64 only. Workflow integration was edited, not
  executed on GitHub Actions.
- No packages were published, deployed or uploaded.
- The corpus is finite. Passing it does not establish every corner case,
  complete encrypted conformance, secure deployment or production readiness.
