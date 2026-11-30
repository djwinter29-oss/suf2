# Python CLI

The Python implementation is CLI-only. See the common
[CLI user guide](../cli.md) for commands, options, image conversion, signing,
encryption and build/CI usage.

## Install and run

Requires Python 3.10+; installation includes the `cryptography` dependency.
From the repository root:

```sh
python -m pip install ./host/python
suf2 --help
python -m suf2 --help
```

Without installing the package, use the source-tree launcher with an already
installed `cryptography` dependency:

```sh
tools/host/run_python.sh --help
```

The launcher honors `PYTHON` to select an interpreter.

## Checks

From the repository root, without installing the package:

```sh
PYTHONPATH=host/python/src python -m unittest discover -s host/python/tests -v
```
