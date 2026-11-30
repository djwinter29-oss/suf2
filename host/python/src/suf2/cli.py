import sys
from pathlib import Path

from .image import load
from .keys import load_master_key
from .packer import pack, text_field

ADDRESS_LIMIT = 1 << 32
HEX_DIGITS = "0123456789abcdefABCDEF"

HELP = """\
SUF2 packer (current draft profile)
Usage:
  suf2 [--cli] pack --input firmware.{bin,hex,elf} --output firmware.suf2
    --key signing-private.pem --product <name> --key-id <nonzero u32>
    --family <u32> --base <0x...>
    [--end <exclusive address>] [--fill <byte>]
    [--security-version <u32>] [--timestamp <u64>] [--creator <name>]
    [--encrypt none|firmware|all --master-key <PEM> --master-key-id <nonzero u32>]
  suf2 [--cli] --help

All addresses are decimal or 0x-prefixed hexadecimal. The base is required.
Fill is a decimal or 0x-prefixed byte (0..255).
Sparse regions are preserved. Filling requires BOTH --end and --fill.
Product names are 0..12 printable ASCII characters; creators are 0..15.
Signing/master-key IDs are provisioned labels, not hashes; no bytes are rebased.
Images are limited to 16 MiB. Only unencrypted PKCS#8 P-256 private PEM keys
are accepted. Output is created exclusively; existing files are never replaced.
Encryption needs a SUF2 AES-256 MASTER KEY PEM bundle, not a legacy AES key.
Salts are generated afresh; user-supplied salts and nonces are not supported.
Use --help to show this text.
"""

ALLOWED = ("--input", "--output", "--key", "--product", "--key-id", "--family",
           "--base", "--end", "--fill", "--security-version", "--timestamp",
           "--creator", "--encrypt", "--master-key", "--master-key-id")


def number(text: str, maximum: int, name: str) -> int:
    hexadecimal = text[:2].lower() == "0x"
    digits = text[2:] if hexadecimal else text
    valid = "0123456789" if not hexadecimal else HEX_DIGITS
    if not digits or any(c not in valid for c in digits):
        raise ValueError(f"Invalid {name} value.")
    digits = digits.lstrip("0") or "0"
    if len(digits) > len(format(maximum, "x" if hexadecimal else "d")):
        raise ValueError(f"Invalid {name} value.")
    value = int(digits, 16 if hexadecimal else 10)
    if value > maximum:
        raise ValueError(f"Invalid {name} value.")
    return value


def parse(args: list[str]) -> dict:
    if not args or args[0] != "pack":
        raise ValueError("Expected 'pack'; use --help for usage.")
    values: dict[str, str] = {}
    for i in range(1, len(args), 2):
        if (args[i] not in ALLOWED or i + 1 == len(args)
                or (args[i + 1].startswith("--") and args[i] not in ("--product", "--creator"))
                or args[i] in values):
            raise ValueError("Unknown, duplicate or incomplete option; use --help.")
        values[args[i]] = args[i + 1]

    def required(name: str, *, empty: bool = False) -> str:
        if name not in values or (not empty and not values[name]):
            raise ValueError(f"Missing {name}.")
        return values[name]

    options = {"input": required("--input"), "output": required("--output"), "key": required("--key")}
    options["product"] = required("--product", empty=True)
    text_field(options["product"], 12, "Product name")
    options["key_id"] = number(required("--key-id"), 0xFFFFFFFF, "signing-key ID")
    if not options["key_id"]:
        raise ValueError("Signing-key ID must be nonzero.")
    options["family"] = number(required("--family"), 0xFFFFFFFF, "family")
    options["security_version"] = number(values.get("--security-version", "0"), 0xFFFFFFFF,
                                         "security version")
    options["timestamp"] = number(values.get("--timestamp", "0"), 0xFFFFFFFFFFFFFFFF, "timestamp")
    options["creator"] = values.get("--creator", "")
    text_field(options["creator"], 16, "Creator", terminated=True)
    options["encrypt"] = values.get("--encrypt", "none")
    if options["encrypt"] not in ("none", "firmware", "all"):
        raise ValueError("--encrypt must be none, firmware or all.")
    options["master_key_path"] = None
    options["master_key_id"] = None
    if options["encrypt"] == "none":
        if "--master-key" in values or "--master-key-id" in values:
            raise ValueError("Master-key options require --encrypt firmware or all.")
    else:
        options["master_key_path"] = required("--master-key")
        options["master_key_id"] = number(required("--master-key-id"), 0xFFFFFFFF, "master-key ID")
        if not options["master_key_id"]:
            raise ValueError("Master-key ID must be nonzero.")
    options["base"] = number(required("--base"), 0xFFFFFFFF, "base")
    options["end"] = number(values["--end"], ADDRESS_LIMIT, "end") if "--end" in values else None
    options["fill"] = number(values["--fill"], 255, "fill") if "--fill" in values else None
    if options["fill"] is not None and options["end"] is None:
        raise ValueError("--fill requires --end.")
    if options["end"] is not None and options["fill"] is None:
        raise ValueError("--end requires --fill.")
    if options["end"] is not None and options["end"] <= options["base"]:
        raise ValueError("--end must be greater than --base.")
    return options


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["--cli"]:
        args = args[1:]
    if not args or args in (["--help"], ["-h"], ["pack", "--help"], ["pack", "-h"]):
        print(HELP, end="")
        return 0
    created_output = None
    try:
        options = parse(args)
        with Path(options["key"]).open("rb") as source:
            pem = source.read(16 * 1024 + 1)
        if len(pem) > 16 * 1024:
            raise ValueError("Signing key PEM is too large.")
        image = load(Path(options["input"]), options["base"], options["end"], options["fill"])
        master_key = (load_master_key(Path(options["master_key_path"]))[0]
                      if options["master_key_path"] is not None else None)
        result = pack(image, options["product"], pem, key_id=options["key_id"],
                      family=options["family"], security_version=options["security_version"],
                      timestamp=options["timestamp"], creator=options["creator"],
                      encrypt=options["encrypt"], master_key=master_key,
                      master_key_id=options["master_key_id"])
        with Path(options["output"]).open("xb") as output:
            created_output = Path(options["output"])
            output.write(result)
    except (OSError, ValueError, TypeError) as error:
        if isinstance(error, OSError):
            message = "Cannot read input/keys or create output (existing outputs are not overwritten)."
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
