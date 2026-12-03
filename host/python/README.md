# suf2

Sign firmware and package it as a SUF2 file, an authenticated UF2 container, from a
terminal or a Python script. SUF2 packages carry an ECDSA P-256 signed manifest and can
optionally encrypt the image with AES-256-GCM. The package format is defined by the
[SUF2 specification](https://github.com/djwinter29-oss/suf2/blob/main/docs/spec/suf2-specification.md).

This tool only creates packages. A receiver on the target must verify them, and platform
security such as secure boot is separate. SUF2 has not had an independent security review
and has not been validated on production hardware.

The current SUF2 wire format is stable; the Python API remains experimental while the
package is `0.x`.

## Install

Requires Python 3.10 or later. The only dependency is `cryptography`.

```sh
python -m pip install suf2
suf2 --help
```

If pip reports an externally managed environment, install into a virtual environment:

```sh
python -m venv .venv
. .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install suf2
```

`python -m suf2` works even when the `suf2` script is not on `PATH`.

## Quick start

Generate local **test** keys. Never use them in products:

```sh
suf2 keygen --output ./test-keys
```

**Windows permissions:** Python key generation does not set or verify directory
ACLs. Create or secure the output directory before running this command or
calling `generate_keys()`; see the [key-generation security notes](../command-line-guide.md#generate-local-test-keys).
On POSIX, the command creates private directories and key files.

Package a raw binary. Use your own product name, key ID, family ID and load address:

```sh
suf2 pack \
  --input firmware.bin --output firmware.suf2 \
  --key test-keys/signing-private.pem \
  --product EXAMPLE --key-id 1 --family 0x12345678 --base 0x08000000
```

Supported inputs are BIN, Intel HEX, ELF and ordinary UF2. Existing output files are never
overwritten. The
[command-line guide](https://github.com/djwinter29-oss/suf2/blob/main/host/command-line-guide.md)
covers every option, address ranges and fill, and encryption.

## Python API

The command line is the primary interface. The functions below are also exported from
the top-level `suf2` package; other modules are internal and may change. Invalid input,
keys, options and packages raise `suf2.SUF2Error`, a `ValueError` subclass whose text
matches what the CLI prints. File errors raise `OSError`.

| Function | Purpose |
|---|---|
| `load(path, base, end=None, fill=None)` | Read a `.bin`, `.hex`, `.elf` or `.uf2` file (limits apply) into ordered, non-overlapping regions; `base` must equal the lowest loaded address. |
| `read(extension, data, base)` | Convert already-loaded bytes into address segments. `base` is the BIN load address; HEX, ELF and UF2 retain their embedded addresses. |
| `read_pem(path)` | Read a bounded PEM file as bytes. |
| `load_signing_key(pem)` | Parse an unencrypted PKCS#8 P-256 PEM into a `cryptography` private key. |
| `load_master_key(path)` | Read a SUF2 master-key bundle as 32 bytes. |
| `generate_keys(directory, kind="all")` | Create local **test** keys; never use them in products. On Windows, secure the directory ACL first. |
| `pack(regions, product, pem, *, key_id, family, ...)` | Sign and encode regions into package bytes. Optional arguments: `security_version`, `timestamp`, `creator`, `encrypt` (`"none"`, `"firmware"` or `"all"`), `master_key` and `master_key_id`. |
| `pack_to(path, regions, product, pem, *, key_id, family, ...)` | Sign and publish directly to a file without holding the complete package in memory. Uses the same optional arguments as `pack`. |
| `publish_exclusive(path, data)` | Publish existing package bytes atomically; an existing file is never replaced. |

```python
from pathlib import Path

import suf2

regions = suf2.load(Path("firmware.bin"), base=0x10010000)
package = suf2.pack(regions, "myproduct", Path("signing-private.pem").read_bytes(),
                    key_id=1, family=0xE48BFF56)
suf2.publish_exclusive(Path("firmware.suf2"), package)
```

For larger images, `suf2.pack_to(...)` streams blocks to a private staging file and atomically
publishes the completed package. On POSIX, the resulting file is owner-readable/writable only.
Publication requires hard-link support; it fails rather than writing directly to the destination.
If directory syncing fails after publication, the complete output may exist even though the call
reports an error.

The library does not store or log keys; protecting them is the caller's responsibility.
The API is versioned with the package (`suf2.__version__`).

## Python implementation limits

The Python packer accepts up to 1,024 normalized image regions. Intel HEX input
is compacted by address when its temporary range count reaches 16,384; adjacent
ranges merge even when the input records are out of order. The normalized image
is still limited to 1,024 regions. These are Python implementation limits, not
SUF2 format limits, and a receiver may accept fewer regions.

## Development

Install from a checkout, run from the repository root:

```sh
python -m pip install ./host/python
```

Or run without installing, with `cryptography` already installed (POSIX shell):

```sh
PYTHONPATH=host/python/src python -m suf2 --help
```

Run the tests from the repository root. Use `discover` as shown: the tests import the shared
`fixtures` module from their own folder, so running a single test file directly does not work.

```sh
PYTHONPATH=host/python/src python -m unittest discover -s host/python/tests -v
```

The package is type-checked with `mypy --strict` (`python -m mypy` from this directory) and
linted with Ruff (`python -m ruff check .`); both are configured in `pyproject.toml`.
Mypy checks `src/`; tests are run but are not included in the strict type check.

The non-gating packaging benchmark compares `pack()` plus publication with `pack_to()`:

```sh
PYTHONPATH=host/python/src python3 host/python/benchmarks/benchmark_pack.py \
  --size-mib 16 --iterations 3 --warmups 1 --encrypt none
```

It alternates the method order and runs each sample in an isolated subprocess. It reports
wall time, incremental `tracemalloc` peak and process peak RSS separately. Input image
allocation is excluded from the traced peak but included in RSS. RSS is unavailable on
platforms without a supported standard-library measurement.

### Package structure

The source package is organized by role under `src/suf2/`:

- `cli/`: argument parsing (`arguments.py`), help text (`help.py`) and command orchestration (`runner.py`).
- `input/`: extension dispatch and size limits (`dispatch.py`), BIN, Intel HEX, ELF and UF2
  readers, region normalization and fill (`regions.py`), and file loading with size limits
  and streamed HEX parsing (`loader.py`).
- `output/`: manifest building and signing (`manifest.py`), SUF2 block encoding (`encoder.py`) and
  the `pack()` and `pack_to()` entry points (`package.py`). `publish.py` stages output in a private
  same-directory file, syncs it, and links it into place without replacing an existing file;
  `stream.py` ensures complete writes. Publication does not fall back to writing directly to the
  destination. A process crash can leave a hidden staging file, but cannot expose a partial package
  at the final path.
- `keys/`: test-key generation (`generation.py`), master-key bundle encoding and parsing
  (`master_key.py`), signing-key loading (`signing_key.py`), bounded PEM reading (`pem.py`) and
  incomplete key-file cleanup (`cleanup.py`).
- `errors.py`: the `SUF2Error` type.
- `bounds.py`: field validators, option types and implementation limits shared by the CLI,
  input, manifest and encoder.
- `uf2_format.py`: UF2 container constants shared by the reader and encoder.

`input/` does not depend on `output/`. Tests live under `tests/` in the same `cli/`, `input/`,
`output/` and `keys/` folders, with shared helpers in `tests/fixtures.py`.

## License

SUF2 is distributed under the
[BSD-3-Clause license](https://github.com/djwinter29-oss/suf2/blob/main/LICENSE).
