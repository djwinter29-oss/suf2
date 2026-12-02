# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from suf2.cli.arguments import parse, parse_keygen
from suf2.cli.help import HELP
from suf2.input.loader import load
from suf2.keys import generate_keys, load_master_key, read_pem
from suf2.output import pack
from suf2.output.publish import publish_exclusive

HELP_FLAGS = ("--help", "-h")


class _CommandError(Exception):
    """A user-facing failure whose message is printed as is."""


@contextmanager
def _step(operation: str) -> Iterator[None]:
    """Label filesystem failures with the step that hit them."""
    try:
        yield
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise _CommandError(
            "Cannot read input/keys or create output (existing outputs are not overwritten): "
            f"{operation}: {reason}."
        ) from error


def _wants_help(args: list[str]) -> bool:
    if not args:
        return True
    if args[0] in ("pack", "keygen"):
        return len(args) == 2 and args[1] in HELP_FLAGS
    return args == [args[0]] and args[0] in HELP_FLAGS


def _run_keygen(args: list[str]) -> None:
    output, kind = parse_keygen(args)
    with _step("key generation"):
        generate_keys(Path(output), kind)
    print("Created local key material. Never use it in production.")


def _run_pack(args: list[str]) -> None:
    options = parse(args)
    with _step("signing key"):
        pem = read_pem(Path(options.key), "Signing key PEM is too large.")
    with _step("firmware input"):
        image = load(Path(options.input), options.base, options.end, options.fill)
    with _step("master key"):
        master_key = (load_master_key(Path(options.master_key_path))
                      if options.master_key_path is not None else None)
    with _step("package construction"):
        result = pack(image, options.product, pem, key_id=options.key_id,
                      family=options.family, security_version=options.security_version,
                      timestamp=options.timestamp, creator=options.creator,
                      encrypt=options.encrypt, master_key=master_key,
                      master_key_id=options.master_key_id)
    with _step("output package"):
        publish_exclusive(Path(options.output), result)
    length = sum(len(region.data) for region in image)
    print(f"Created signed package: {length} image bytes in {len(image)} region(s); "
          f"encryption: {options.encrypt}.")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    # The .NET executable needs --cli to select command-line mode; accept it here for parity.
    if args[:1] == ["--cli"]:
        args = args[1:]
    if _wants_help(args):
        print(HELP, end="")
        return 0
    try:
        if args[0] == "keygen":
            _run_keygen(args[1:])
        else:
            _run_pack(args)
    except (_CommandError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0
