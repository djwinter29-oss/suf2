# SUF2 CLI user guide

The Python and .NET CLIs use the same commands, options and defaults to convert
firmware into authenticated `.suf2` packages. Use either in a local build or CI
pipeline, then copy the package to a compatible SUF2-aware receiver using the
usual UF2-style workflow. Ordinary UF2 loaders cannot install SUF2 packages.

This guide owns shared CLI usage. See the [Python README](python/README.md) or
[.NET README](dotnet/README.md#desktop-and-command-line-tools) for installation
and runtime requirements. The [implementation status](../docs/project/implementation-status.md) records current
compatibility and evidence.

## Choose an entry point

The shell examples below use POSIX syntax. Install the Python package or use a
standalone .NET build as described in its README. Run from your firmware working
directory; firmware paths and receiver configuration are illustrative.

| Entry point | Invocation |
| --- | --- |
| Python package installed in the selected interpreter | `python -m suf2 ARGS` |
| Python console command in an activated venv or on `PATH` | `suf2 ARGS` |
| .NET executable on Linux/macOS | `./suf2 ARGS` |
| .NET executable on Windows (PowerShell) | `.\suf2.exe ARGS` |

The .NET examples assume the executable is in the working directory; otherwise
use its actual path.

For Python, activate the venv containing the package, or use the interpreter
where it was installed locally. Without activation, replace `python` with
`.venv/bin/python` on POSIX or `.\.venv\Scripts\python.exe` on Windows.
The `suf2` console command requires the venv or user scripts directory on `PATH`;
`python -m suf2` selects the Python runtime explicitly. See
[Python installation](python/README.md) for venv, user-local and source-tree
instructions.

Replace one entry point with another without changing `ARGS`. One optional
leading `--cli` explicitly selects CLI mode:

```sh
python -m suf2 --cli --help
./suf2 --cli --help
```

`--help`, `-h`, `pack --help` and `keygen --help` show the same help; command
help also accepts `-h`, and each form accepts
the leading `--cli`. `--cli` alone shows help. The intentional launch difference
is **no arguments**: Python prints help, while .NET opens its desktop dashboard.
The native desktop UI uses the same C# packer as the .NET CLI, independently
of the browser dashboard. Its build/review/save flow, automatic timestamp and
1-10 key-ID dropdowns are desktop conveniences, not CLI defaults or limits.

## Generate local test keys

Both CLIs provide the same key-generation command:

```sh
python -m suf2 keygen --output /private/path/local-test-keys
./suf2 keygen --output /private/path/other-local-test-keys
```

Each invocation creates fresh `signing-private.pem` (unencrypted PKCS#8 P-256),
the matching `signing-public.pem` (SubjectPublicKeyInfo), and `master-key.pem`
(the current `SUF2 AES-256 MASTER KEY` bundle). The master bundle is marked
test-only; these keys are for local testing, not products.

Use `--signing-only` for just the signing pair, or `--master-only` for just the
master bundle. The flags are mutually exclusive. `--output` is required, and
any selected filename that already exists causes an error without replacing
keys. You can add a master bundle to an existing signing-only directory using
`--master-only`. Failed writes remove files created by that invocation; cleanup
failures report the incomplete paths.

On Unix, new output directories use mode `0700` and key files use `0600`.
An existing output directory must not allow group or other access; the command
does not change its permissions. On Windows, protect the directory's ACL
before running the Python CLI. The .NET CLI creates new output directories
with a protected ACL for the current user, SYSTEM and Administrators, and
rejects existing directories that grant access to other accounts. Choose a
protected parent directory on either platform. Keys are written locally, never
printed or uploaded. Custom output directories may not be Git-ignored; never
commit private or master keys.

This replaces the standalone `tools/keys/generate-keys.py` utility. It does
not generate its obsolete `encryption-key.pem` direct-AES bundle or accept
`--aes-only`; current packers and firmware key tools reject that legacy format.
Key generation does not provision devices or assign key IDs. Configure matching
nonzero signing/master-key IDs separately when packing and provisioning.

## Pack your first image

Prepare a signing key and configure the product, signing-key ID, family and
execution base to match the receiver's protected policy. The receiver must
trust the corresponding public key under that ID and allow the image's address
ranges, region count and manifest size. A successful pack does not check the
receiver's provisioning.

```sh
mkdir -p build
python -m suf2 --cli pack \
  --input firmware.bin --output build/firmware.suf2 \
  --key /private/path/signing-private.pem \
  --product EXAMPLE --key-id 1 --family 0x12345678 --base 0x08000000
```

Replace `python -m suf2` with `./suf2` (or `.\suf2.exe` in PowerShell) for the
same operation with .NET. PowerShell examples require its own line-continuation
syntax, or put the arguments on one line.
The output must not already exist. On success, the tool prints the included
image-byte count, region count and encryption mode. Package size is not the
same as included image size.

Copy the result only to a receiver configured for that image. For concrete
board layouts and update steps, follow the [RP2](../firmware/boards/rp2/README.md)
or [ESP32-S3](../firmware/boards/esp32s3/README.md) demo guide rather than using
the example addresses unchanged.

## Command and options

```text
suf2 [--cli] pack --input FILE --output FILE --key PEM
  --product NAME --key-id NUMBER --family NUMBER --base ADDRESS
  [--end ADDRESS --fill BYTE]
  [--security-version NUMBER] [--timestamp NUMBER] [--creator NAME]
  [--encrypt none|firmware|all --master-key PEM --master-key-id NUMBER]
```

Options may appear in any order after `pack`. Use separate `--option value`
arguments, not `--option=value`. Commands, option names and encryption modes
are case-sensitive. Unknown, duplicate and incomplete options are errors.
Numeric values accept unsigned decimal or `0x`/`0X` hexadecimal, without signs,
whitespace or underscores. Quote paths and names containing spaces.
Required file and directory paths must not be empty or whitespace-only.

### Required options

| Option | Meaning |
| --- | --- |
| `--input FILE` | Firmware input; the extension selects BIN, Intel HEX, ELF or UF2 parsing |
| `--output FILE` | New output file; existing files are never overwritten |
| `--key PEM` | Unencrypted PKCS#8 PEM P-256 private signing key |
| `--product NAME` | Literal, case-sensitive product code of up to 12 printable ASCII characters; `--product ""` is allowed and is not a wildcard |
| `--key-id NUMBER` | Nonzero unsigned 32-bit signing-key ID provisioned on the receiver; not derived from the key |
| `--family NUMBER` | Unsigned 32-bit target UF2 family ID |
| `--base ADDRESS` | Unsigned 32-bit execution base; for HEX/ELF/UF2 it must equal the lowest loaded physical address |

### Optional arguments

| Option | Meaning and default |
| --- | --- |
| `--end ADDRESS` | Exclusive end of an explicitly filled image; requires `--fill`, must exceed base and include every loaded byte; may equal `0x100000000` |
| `--fill BYTE` | Fill byte from 0 to 255; requires `--end`; no filling by default |
| `--security-version NUMBER` | Unsigned 32-bit product counter covered by the signature; default `0`; does not implement anti-rollback |
| `--timestamp NUMBER` | Unsigned 64-bit UTC Unix seconds covered by the signature; default `0` means unknown, not the current time |
| `--creator NAME` | Label covered by the signature, up to 15 printable ASCII characters; default empty |
| `--encrypt MODE` | `none` (default), `firmware` or `all`; signing remains mandatory |
| `--master-key PEM` | Dedicated encryption master-key bundle; required with `firmware` or `all`, rejected with `none` |
| `--master-key-id NUMBER` | Nonzero unsigned 32-bit master-key ID provisioned on the receiver; required with encryption, rejected with `none` |

Product and creator names are not trimmed, case-folded or truncated.
Both signing-key and master-key IDs accept the full nonzero unsigned 32-bit
range; neither CLI restricts them to the desktop dropdown choices.
The old `--product-id` syntax is not accepted. Earlier unpublished package
profiles are not emitted as a fallback.

## Input conversion and address policy

These are the current CLI input rules, not a definition of the wire format:

- **BIN (`.bin`):** every byte is mapped from the supplied base.
- **Intel HEX (`.hex`):** checksums, lengths, EOF and standard record types
  0 through 5 are checked. Data retains its physical addresses. Linear
  addressing carries across 64 KiB record boundaries; segment-addressed
  records wrap their record offset within the segment. Entry-point records
  are validated but do not override the base. One type-03 and one type-05
  record may appear; repeated records of the same type are rejected.
- **ELF (`.elf`):** only little-endian executable ELF32/ELF64 (`ET_EXEC`).
  File-backed `PT_LOAD` bytes retain `p_paddr`, not `p_vaddr` or the entry point.
  Segment bounds and `filesz <= memsz` are checked; BSS is not synthesized.
  Extended program-header counts are unsupported.

- **UF2 (`.uf2`):** ordinary main-flash UF2 only, with the same strict rules as
  the [dashboard](direct/README.md). Blocks must be complete, have the UF2
  magic numbers, a consistent block count, unique block numbers and
  consistent flags/family metadata. Flags must be 0 or the family-ID flag;
  file-container, MD5 and extension-tag blocks are rejected. Payloads are 4 to
  476 bytes, and the address and length are 4-byte aligned. Padding must be zero.
  Blocks may appear in any order. The UF2 family ID is not compared with
  `--family`. SUF2 packages are rejected as input.

All loaded bytes are included at their original addresses. Overlaps fail even
when the overlapping bytes agree. Adjacent ranges merge into maximal regions;
sparse gaps remain excluded without allocating their address span. No option
silently rebases addresses or drops RAM or secondary regions.

BIN input is limited to 16 MiB; Intel HEX text and ELF containers are limited
to 64 MiB each. Ordinary UF2 files are limited to 32 MiB because of block overhead.
The included image must contain 1 byte to 16 MiB and fit the 32-bit address
space. Receiver limits may be smaller.
The Python and .NET CLIs additionally limit Intel HEX input to 16,384 temporary
data ranges and normalized images to 1,024 regions. Adjacent HEX records are
merged by address when compaction is needed, including out-of-order records.
These are implementation resource limits, not format limits; exceeding them
rejects the input without changing its layout.

The ESP32-S3 demo's experimental native-container profile requires the complete
ESP-IDF application BIN at its documented execution-window base, not an ELF,
physical partition offset or merged provisioning image. See its board guide.

### Deliberately include gaps or a trailing range

Supply both `--end` and `--fill`:

```sh
python -m suf2 pack \
  --input firmware.hex --output build/firmware-filled.suf2 \
  --key /private/path/signing-private.pem \
  --product EXAMPLE --key-id 1 --family 0x12345678 \
  --base 0x08000000 --end 0x08001000 --fill 0xff
```

This example requires all loaded bytes to lie within the selected range.
Filled bytes become part of the signed image and will be installed. The entire
filled span must fit the image-size limit and the receiver's writable policy.
Neither option can be supplied alone.

## Signing keys and optional transit encryption

Signing is mandatory, including when `--encrypt none` is selected. Signing
keys must be unencrypted PKCS#8 P-256 private PEMs; SEC1 `EC PRIVATE KEY`,
encrypted PEM, public-only PEM and other curves are rejected. Signatures are
normalized to low-S.

Generate and store signing keys in a protected environment. For example, on a
POSIX system, replace the private path before running:

```sh
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -out /private/path/signing-private.pem
```

For local test material, use [keygen](#generate-local-test-keys). Never commit
private keys. The committed keys in [secret/](../secret/README.md) are public
development fixtures: they provide no production trust or confidentiality.
The tools process keys and firmware locally, without server uploads or
persistence of selected keys for later use.

Encryption modes:

| Mode | Encrypted content |
| --- | --- |
| `none` | None; the package is still signed |
| `firmware` | Image blocks only |
| `all` | Image and manifest blocks |

```sh
python -m suf2 pack \
  --input firmware.bin --output build/firmware-encrypted.suf2 \
  --key /private/path/signing-private.pem \
  --product EXAMPLE --key-id 1 --family 0x12345678 --base 0x08000000 \
  --encrypt all --master-key /private/path/master-key.pem --master-key-id 1
```

Use a dedicated `SUF2 AES-256 MASTER KEY` PEM bundle and provision its ID and
key on the receiver separately from signing credentials. Legacy direct-AES
bundles are rejected; the key tooling documents the supported bundle.

Each encrypted run generates a fresh CSPRNG salt and derives a package key
before encryption. User-supplied salts and nonces are not supported. Changed
output requires a new run; exact package copies can be distributed unchanged.
Deployments must assess aggregate salt-collision risk and protect master keys.
Encryption protects transit content, not installed plaintext at rest; even
`all` leaves transport headers and image addresses visible.

## Build and CI integration

Run the packer after linking or binary conversion. Supply private-key **paths**
from protected local or CI storage, not key contents on the command line.
Choose a new output path for each build, or explicitly remove a known prior
artifact under your build system's control; neither CLI offers an overwrite
switch.

The packer returns `0` on success or help, and `1` for handled argument, input,
key or output errors. Success summaries go to stdout; failures use
`Error: ...` on stderr. Gate artifact distribution on the process exit code,
not the presence of a file or a success-like log fragment.

Python removes output it created if writing or closing fails. If that cleanup
also fails, it reports the incomplete path on stderr; remove that specific
artifact before retrying. Existing destinations are never removed.

The CLIs share argument diagnostics, but I/O, file-format and crypto failure
details may differ by CLI. Signatures are randomized and encrypted runs use
fresh salts, so equal inputs and metadata do not imply byte-identical packages.
Set timestamp and creator explicitly when build provenance is required;
timestamp may use a build-system value such as `SOURCE_DATE_EPOCH`.

| Symptom | Check |
| --- | --- |
| Unknown, duplicate or incomplete option | Use the exact option names, separate values and only one occurrence of each option |
| Base mismatch or excluded loaded bytes | Use the lowest physical loaded address and a range that retains every loaded byte; do not rebase or discard bytes |
| Cannot read input/keys or create output | Check the operation and OS reason in the message, then verify paths, permissions, and the output destination |
| Package builds but the receiver rejects it | Check product, family, provisioned key IDs, authorized addresses and receiver resource limits against the board/product configuration |

The [specification](../docs/spec/suf2-specification.md) owns the exact format
and cryptographic construction. Packaging success is not full conformance,
hardware validation, platform secure boot or anti-rollback enforcement.
