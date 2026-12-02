# Python CLI

Use the Python CLI to package firmware from a terminal or script. For
supported inputs, signing, optional encryption and command examples, see the
[CLI user guide](https://github.com/djwinter29-oss/suf2/blob/main/host/command-line-guide.md).

## Install in a virtual environment (recommended)

You need Python 3.10 or later. Installing the package also installs
`cryptography`.
For installs from a checkout, run the commands below from the repository root.
The PyPI install later in this guide works from any directory.

```sh
python -m venv .venv
```

Activate the environment for your shell:

| Shell | Activate |
| --- | --- |
| POSIX shell | `. .venv/bin/activate` |
| Windows PowerShell | `.\.venv\Scripts\Activate.ps1` |

Then install and run:

```sh
python -m pip install ./host/python
python -m suf2 --help
suf2 --help
```

While activated, `python` and the installed `suf2` command use the venv. If the
package is already installed there, skip installation. Commands work from any
directory after installation. Use `python3` instead of `python` if that is
your Python 3 interpreter's name.

Activation is optional. Invoke the venv interpreter directly when it is not
activated, or if PowerShell activation is restricted:

```sh
.venv/bin/python -m suf2 --help
```

On Windows, use `.\.venv\Scripts\python.exe -m suf2 --help`. Use that same
interpreter with `-m pip install ./host/python` to install without activation.

## Install for your local user

Outside a venv, where the interpreter permits user installations:

```sh
python -m pip install --user ./host/python
python -m suf2 --help
```

The `suf2` console command also works if Python's user scripts directory is on
`PATH`; pip reports when it is missing. `python -m suf2` does not require that
scripts directory on `PATH`, but must use the interpreter that owns the
installation. User-installed packages are normally not visible inside an
isolated venv.

If pip reports an externally managed environment, use a venv rather than
overriding the system Python's protections.

## Install the published package

Install the package from PyPI with the selected interpreter:

```sh
python -m pip install suf2
python -m suf2 --help
```

## Run from the source tree

Without installing the package, use `PYTHONPATH` with an already installed
`cryptography` dependency (POSIX shell):

```sh
PYTHONPATH=host/python/src python -m suf2 --help
```

## Package structure

The source package is organized by role under `src/suf2/`:

- `cli/`: argument parsing (`arguments.py`), help text (`help.py`) and command orchestration (`runner.py`).
- `input/`: format detection (`detect.py`), BIN, Intel HEX, ELF and UF2 readers, the shared UF2
  container constants (`uf2_format.py`), region normalization and fill (`regions.py`), and file
  loading with size limits (`loader.py`).
- `output/`: manifest building and signing (`manifest.py`), SUF2 block encoding (`encoder.py`) and
  the `pack()` entry point (`package.py`). `publish.py` writes the package to a temporary
  file in the output directory and links it into place, so an interrupted run never
  leaves a partial package and an existing file is never replaced.
- `keys/`: test-key generation (`generation.py`), master-key bundle encoding and parsing
  (`master_key.py`), signing-key loading (`signing_key.py`) and bounded PEM reading (`pem.py`).
- `bounds.py`: field validators, option types and implementation limits shared by the CLI,
  input, manifest and encoder.
- `fsutil.py`: cleanup of incomplete files, shared by output publishing and key generation.

`input/` does not depend on `output/`. Tests live under `tests/` in
the same `cli/`, `input/`, `output/` and `keys/` folders, with shared helpers in
`tests/fixtures.py`. The package is type-checked with `mypy --strict` (`python -m mypy` from
this directory) and linted with Ruff (`python -m ruff check .`); both are configured in
`pyproject.toml`.

The package is a command-line tool. Its modules are internal and have no stability
guarantee; use `suf2 pack` and `suf2 keygen` rather than importing them.

## Python implementation limits

The Python packer accepts up to 1,024 normalized image regions. Intel HEX input
is compacted by address when its temporary range count reaches 16,384; adjacent
ranges merge even when the input records are out of order. The normalized image
is still limited to 1,024 regions. These are Python implementation limits, not
SUF2 format limits, and a receiver may accept fewer regions.

## Checks

Requires Python 3.10+ and an installed `cryptography` dependency. Run from the
repository root; the SUF2 package itself does not need to be installed.

```sh
PYTHONPATH=host/python/src python -m unittest discover -s host/python/tests -v
```

Use `discover` as shown: the tests import the shared `fixtures` module from their own
folder, so running a single test file directly from the repository root does not work.

## License

SUF2 is distributed under the
[BSD-3-Clause license](https://github.com/djwinter29-oss/suf2/blob/main/LICENSE).
