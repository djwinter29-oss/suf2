import sys
from pathlib import Path

from .arguments import HELP, parse
from ..input.image import load
from ..keys import generate_keys, load_master_key
from ..output.packer import pack


def keygen(args: list[str]) -> None:
    output = None
    flags = set()
    i = 0
    while i < len(args):
        option = args[i]
        if option == "--output" and output is None:
            if i + 1 == len(args) or args[i + 1].startswith("--"):
                raise ValueError("Unknown, duplicate or incomplete option; use --help.")
            output = args[i + 1]
            i += 2
        elif option in ("--signing-only", "--master-only") and option not in flags:
            flags.add(option)
            i += 1
        else:
            raise ValueError("Unknown, duplicate or incomplete option; use --help.")
    if not output:
        raise ValueError("Missing --output.")
    if len(flags) > 1:
        raise ValueError("Use only one of --signing-only and --master-only.")
    kind = "signing" if "--signing-only" in flags else "master" if flags else "all"
    generate_keys(Path(output), kind)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["--cli"]:
        args = args[1:]
    if not args or args in (["--help"], ["-h"], ["pack", "--help"], ["pack", "-h"],
                           ["keygen", "--help"], ["keygen", "-h"]):
        print(HELP, end="")
        return 0
    created_output = None
    operation = "command"
    try:
        if args[0] == "keygen":
            operation = "key generation"
            keygen(args[1:])
            print("Created local key material. Never use it in production.")
            return 0
        options = parse(args)
        operation = "signing key"
        with Path(options["key"]).open("rb") as source:
            pem = source.read(16 * 1024 + 1)
        if len(pem) > 16 * 1024:
            raise ValueError("Signing key PEM is too large.")
        operation = "firmware input"
        image = load(Path(options["input"]), options["base"], options["end"], options["fill"])
        operation = "master key"
        master_key = (load_master_key(Path(options["master_key_path"]))[0]
                      if options["master_key_path"] is not None else None)
        operation = "package construction"
        result = pack(image, options["product"], pem, key_id=options["key_id"],
                      family=options["family"], security_version=options["security_version"],
                      timestamp=options["timestamp"], creator=options["creator"],
                      encrypt=options["encrypt"], master_key=master_key,
                      master_key_id=options["master_key_id"])
        operation = "output package"
        with Path(options["output"]).open("xb") as output:
            created_output = Path(options["output"])
            output.write(result)
    except (OSError, ValueError, TypeError) as error:
        if isinstance(error, OSError):
            reason = error.strerror or type(error).__name__
            message = (
                "Cannot read input/keys or create output (existing outputs are not overwritten): "
                f"{operation}: {reason}."
            )
        else:
            message = str(error)
        print(f"Error: {message}", file=sys.stderr)
        if created_output is not None:
            try:
                created_output.unlink(missing_ok=True)
            except OSError as cleanup_error:
                print(f"Error: Cannot remove incomplete output '{created_output}': {cleanup_error}",
                      file=sys.stderr)
        return 1
    length = sum(len(content) for _, content in image)
    print(f"Created signed package: {length} image bytes in {len(image)} region(s); "
          f"encryption: {options['encrypt']}.")
    return 0
