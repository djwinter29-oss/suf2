import sys
from pathlib import Path

from .image import load
from .packer import pack

ADDRESS_LIMIT = 1 << 32
HEX_DIGITS = "0123456789abcdefABCDEF"

HELP = """\
SUF2 signed-only packer (revised draft contract)
Usage:
  suf2 pack --input firmware.{bin,hex,elf} --output firmware.suf2
    --key signing-private.pem --product-id <32 hex> --base <0x...>
    [--end <exclusive address>] [--fill <byte>]

All addresses are decimal or 0x-prefixed hexadecimal. The base is required.
Fill is a decimal or 0x-prefixed byte (0..255).
Sparse images require BOTH --end and --fill; no loaded bytes may be discarded.
Images are limited to 16 MiB. Only unencrypted PKCS#8 P-256 private PEM keys
are accepted. Output is created exclusively; existing files are never replaced.
No encryption options are supported. Use --help to show this text.
"""

ALLOWED = ("--input", "--output", "--key", "--product-id", "--base", "--end", "--fill")


def number(text: str, maximum: int, name: str) -> int:
    hexadecimal = text[:2].lower() == "0x"
    digits = text[2:] if hexadecimal else text
    valid = "0123456789" if not hexadecimal else HEX_DIGITS
    if not digits or any(c not in valid for c in digits):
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
        if (args[i] not in ALLOWED or i + 1 == len(args) or args[i + 1].startswith("--")
                or args[i] in values):
            raise ValueError("Unknown, duplicate or incomplete option; use --help.")
        values[args[i]] = args[i + 1]

    def required(name: str) -> str:
        if not values.get(name):
            raise ValueError(f"Missing {name}.")
        return values[name]

    options = {"input": required("--input"), "output": required("--output"), "key": required("--key")}
    product = required("--product-id")
    if len(product) != 32 or any(c not in HEX_DIGITS for c in product):
        raise ValueError("Product ID must be exactly 32 hexadecimal characters.")
    options["product_id"] = bytes.fromhex(product)
    options["base"] = number(required("--base"), 0xFFFFFFFF, "base")
    options["end"] = number(values["--end"], ADDRESS_LIMIT, "end") if "--end" in values else None
    options["fill"] = number(values["--fill"], 255, "fill") if "--fill" in values else None
    if options["fill"] is not None and options["end"] is None:
        raise ValueError("--fill requires --end.")
    if options["end"] is not None and options["end"] <= options["base"]:
        raise ValueError("--end must be greater than --base.")
    return options


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args in (["--help"], ["-h"], ["pack", "--help"], ["pack", "-h"]):
        print(HELP)
        return 0
    try:
        options = parse(args)
        with Path(options["key"]).open("rb") as source:
            pem = source.read(16 * 1024 + 1)
        if len(pem) > 16 * 1024:
            raise ValueError("Signing key PEM is too large.")
        image = load(Path(options["input"]), options["base"], options["end"], options["fill"])
        result = pack(image, options["base"], options["product_id"], pem)
        with Path(options["output"]).open("xb") as output:
            output.write(result)
    except (OSError, ValueError, TypeError) as error:
        if isinstance(error, OSError):
            message = "Cannot read input/key or create output (existing outputs are not overwritten)."
        else:
            message = str(error)
        print(f"Error: {message}", file=sys.stderr)
        return 1
    print(f"Created signed-only package: {len(image)} image bytes.")
    return 0
