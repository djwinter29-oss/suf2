# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import sys
from pathlib import Path

from suf2.cli.arguments import parse, parse_keygen
from suf2.cli.help import HELP
from suf2.input.loader import load
from suf2.keys import generate_keys, load_master_key, read_pem
from suf2.output import pack
from suf2.output.publish import publish_exclusive

HELP_FLAGS = ("--help", "-h")


def _wants_help(args: list[str]) -> bool:
    if not args:
        return True
    if args[0] in ("pack", "keygen"):
        return len(args) == 2 and args[1] in HELP_FLAGS
    return args == [args[0]] and args[0] in HELP_FLAGS


def _error_message(error: Exception, operation: str) -> str:
    if isinstance(error, OSError):
        reason = error.strerror or type(error).__name__
        return ("Cannot read input/keys or create output (existing outputs are not overwritten): "
                f"{operation}: {reason}.")
    return str(error)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["--cli"]:
        args = args[1:]
    if _wants_help(args):
        print(HELP, end="")
        return 0
    operation = "command"
    try:
        if args[0] == "keygen":
            operation = "key generation"
            output, kind = parse_keygen(args[1:])
            generate_keys(Path(output), kind)
            print("Created local key material. Never use it in production.")
            return 0
        options = parse(args)
        operation = "signing key"
        pem = read_pem(Path(options.key), "Signing key PEM is too large.")
        operation = "firmware input"
        image = load(Path(options.input), options.base, options.end, options.fill)
        operation = "master key"
        master_key = (load_master_key(Path(options.master_key_path))
                      if options.master_key_path is not None else None)
        operation = "package construction"
        result = pack(image, options.product, pem, key_id=options.key_id,
                      family=options.family, security_version=options.security_version,
                      timestamp=options.timestamp, creator=options.creator,
                      encrypt=options.encrypt, master_key=master_key,
                      master_key_id=options.master_key_id)
        operation = "output package"
        publish_exclusive(Path(options.output), result)
    except (OSError, ValueError) as error:
        print(f"Error: {_error_message(error, operation)}", file=sys.stderr)
        return 1
    length = sum(len(content) for _, content in image)
    print(f"Created signed package: {length} image bytes in {len(image)} region(s); "
          f"encryption: {options.encrypt}.")
    return 0
