# Python CLI

The Python implementation is CLI-only. See the common
[CLI user guide](https://github.com/djwinter29-oss/suf2/blob/main/host/command-line-guide.md) for commands, options, image conversion, signing,
encryption and build/CI usage.

## Install in a virtual environment (recommended)

Requires Python 3.10+; installation includes the `cryptography` dependency.
The wheel includes SUF2's [BSD-3-Clause license](https://github.com/djwinter29-oss/suf2/blob/main/LICENSE); dependency
distributions provide their own license texts and notices.
From the repository root:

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
directory after installation; only the install command above assumes the
repository root. Use `python3` instead of `python` if that is your Python 3
interpreter's name.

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

## Published packages and installed version

Install the published package from PyPI with the selected interpreter:

```sh
python -m pip install suf2
```

Inspect the version installed in that same interpreter:

```sh
python -m pip show suf2
python -c "import suf2; print(suf2.__version__)"
```

Both report the installed distribution version. A release tag such as
`v1.2.3` produces package version `1.2.3`; there is no manually maintained
version constant to update for each release. Installed Git checkouts can
have development versions. A source-only checkout without distribution
metadata reports `0.0.0.dev0`, which is not a released version.

This is the host package version, not the SUF2 wire profile or the firmware's
`--security-version` counter. See the
[release guide](https://github.com/djwinter29-oss/suf2/blob/main/docs/deployment/releasing.md)
for artifact versioning and publication gates.

## Run from the source tree

Without installing the package, use `PYTHONPATH` with an already installed
`cryptography` dependency (POSIX shell):

```sh
PYTHONPATH=host/python/src python -m suf2 --help
```

## Checks

From the repository root, without installing the package:

```sh
PYTHONPATH=host/python/src python -m unittest discover -s host/python/tests -v
```
