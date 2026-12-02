# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from dataclasses import dataclass
from typing import cast
from string import digits as DECIMAL_DIGITS, hexdigits as HEX_DIGITS

from suf2.bounds import (
    ADDRESS_SPACE, CREATOR_LENGTH, ENCRYPTION_MODES, PRODUCT_LENGTH, UINT32_MAX, UINT64_MAX,
    EncryptionMode, KeyKind, text_field,
)

SYNTAX_ERROR = "Unknown, duplicate or incomplete option; use --help."
PACK_OPTIONS = (
    "--input", "--output", "--key", "--product", "--key-id", "--family", "--base", "--end",
    "--fill", "--security-version", "--timestamp", "--creator", "--encrypt", "--master-key",
    "--master-key-id",
)
# These two may legitimately take a value that begins with "--".
FREE_TEXT_OPTIONS = ("--product", "--creator")


def number(text: str, maximum: int, name: str) -> int:
    hexadecimal = text[:2].lower() == "0x"
    digits = text[2:] if hexadecimal else text
    valid = HEX_DIGITS if hexadecimal else DECIMAL_DIGITS
    if not digits or any(c not in valid for c in digits):
        raise ValueError(f"Invalid {name} value.")
    digits = digits.lstrip("0") or "0"
    if len(digits) > len(format(maximum, "x" if hexadecimal else "d")):
        raise ValueError(f"Invalid {name} value.")
    value = int(digits, 16 if hexadecimal else 10)
    if value > maximum:
        raise ValueError(f"Invalid {name} value.")
    return value


@dataclass(frozen=True)
class PackOptions:
    input: str
    output: str
    key: str
    product: str
    key_id: int
    family: int
    security_version: int
    timestamp: int
    creator: str
    encrypt: EncryptionMode
    master_key_path: str | None
    master_key_id: int | None
    base: int
    end: int | None
    fill: int | None


def parse_keygen(args: list[str]) -> tuple[str, KeyKind]:
    output = None
    flags = set()
    i = 0
    while i < len(args):
        option = args[i]
        if option == "--output" and output is None:
            if i + 1 == len(args) or args[i + 1].startswith("--"):
                raise ValueError(SYNTAX_ERROR)
            output = args[i + 1]
            i += 2
        elif option in ("--signing-only", "--master-only") and option not in flags:
            flags.add(option)
            i += 1
        else:
            raise ValueError(SYNTAX_ERROR)
    if not output:
        raise ValueError("Missing --output.")
    if len(flags) > 1:
        raise ValueError("Use only one of --signing-only and --master-only.")
    kind: KeyKind = "signing" if "--signing-only" in flags else "master" if flags else "all"
    return output, kind


def parse(args: list[str]) -> PackOptions:
    if not args or args[0] != "pack":
        raise ValueError("Expected 'pack' or 'keygen'; use --help for usage.")
    return _build(_collect(args[1:]))


def _collect(args: list[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for i in range(0, len(args), 2):
        option = args[i]
        if (option not in PACK_OPTIONS or i + 1 == len(args) or option in values
                or (args[i + 1].startswith("--") and option not in FREE_TEXT_OPTIONS)):
            raise ValueError(SYNTAX_ERROR)
        values[option] = args[i + 1]
    return values


def _build(values: dict[str, str]) -> PackOptions:
    def required(name: str, *, empty: bool = False) -> str:
        if name not in values or (not empty and not values[name]):
            raise ValueError(f"Missing {name}.")
        return values[name]

    def nonzero(value: int, name: str) -> int:
        if not value:
            raise ValueError(f"{name} must be nonzero.")
        return value

    product = required("--product", empty=True)
    text_field(product, PRODUCT_LENGTH, "Product name")
    key_id = nonzero(number(required("--key-id"), UINT32_MAX, "signing-key ID"),
                     "Signing-key ID")
    family = number(required("--family"), UINT32_MAX, "family")
    security_version = number(values.get("--security-version", "0"), UINT32_MAX,
                              "security version")
    timestamp = number(values.get("--timestamp", "0"), UINT64_MAX, "timestamp")
    creator = values.get("--creator", "")
    text_field(creator, CREATOR_LENGTH, "Creator", terminated=True)
    encrypt_value = values.get("--encrypt", "none")
    if encrypt_value not in ENCRYPTION_MODES:
        raise ValueError("--encrypt must be none, firmware or all.")
    encrypt = cast(EncryptionMode, encrypt_value)
    master_key_path = None
    master_key_id = None
    if encrypt == "none":
        if "--master-key" in values or "--master-key-id" in values:
            raise ValueError("Master-key options require --encrypt firmware or all.")
    else:
        master_key_path = required("--master-key")
        master_key_id = nonzero(
            number(required("--master-key-id"), UINT32_MAX, "master-key ID"), "Master-key ID")
    base = number(required("--base"), UINT32_MAX, "base")
    end = number(values["--end"], ADDRESS_SPACE, "end") if "--end" in values else None
    fill = number(values["--fill"], 255, "fill") if "--fill" in values else None
    if fill is not None and end is None:
        raise ValueError("--fill requires --end.")
    if end is not None and fill is None:
        raise ValueError("--end requires --fill.")
    if end is not None and end <= base:
        raise ValueError("--end must be greater than --base.")
    return PackOptions(
        required("--input"), required("--output"), required("--key"), product, key_id,
        family, security_version, timestamp, creator, encrypt, master_key_path,
        master_key_id, base, end, fill,
    )
