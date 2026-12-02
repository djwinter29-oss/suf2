# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from dataclasses import dataclass
from string import digits as DECIMAL_DIGITS
from string import hexdigits as HEX_DIGITS
from typing import cast

from suf2.bounds import (
    ADDRESS_SPACE,
    CREATOR_LENGTH,
    ENCRYPTION_MODES,
    PRODUCT_LENGTH,
    UINT32_MAX,
    UINT64_MAX,
    EncryptionMode,
    KeyKind,
    text_field,
)
from suf2.errors import SUF2Error

SYNTAX_ERROR = "Unknown, duplicate or incomplete option; use --help."
# Pack option -> PackOptions field; tests check that every field has an option.
PACK_OPTION_FIELDS = {
    "--input": "input", "--output": "output", "--key": "key", "--product": "product",
    "--key-id": "key_id", "--family": "family", "--base": "base", "--end": "end",
    "--fill": "fill", "--security-version": "security_version", "--timestamp": "timestamp",
    "--creator": "creator", "--encrypt": "encrypt", "--master-key": "master_key_path",
    "--master-key-id": "master_key_id",
}
PACK_OPTIONS = tuple(PACK_OPTION_FIELDS)
FREE_TEXT_OPTIONS = ("--product", "--creator")


def parse_number(text: str, maximum: int, name: str) -> int:
    hexadecimal = text[:2].lower() == "0x"
    digits = text[2:] if hexadecimal else text
    valid = HEX_DIGITS if hexadecimal else DECIMAL_DIGITS
    if not digits or any(c not in valid for c in digits):
        raise SUF2Error(f"Invalid {name} value.")
    digits = digits.lstrip("0") or "0"
    if len(digits) > len(format(maximum, "x" if hexadecimal else "d")):
        raise SUF2Error(f"Invalid {name} value.")
    value = int(digits, 16 if hexadecimal else 10)
    if value > maximum:
        raise SUF2Error(f"Invalid {name} value.")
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
                raise SUF2Error(SYNTAX_ERROR)
            output = args[i + 1]
            i += 2
        elif option in ("--signing-only", "--master-only") and option not in flags:
            flags.add(option)
            i += 1
        else:
            raise SUF2Error(SYNTAX_ERROR)
    if output is None or not output.strip():
        raise SUF2Error("Missing --output.")
    if len(flags) > 1:
        raise SUF2Error("Use only one of --signing-only and --master-only.")
    kind: KeyKind = "signing" if "--signing-only" in flags else "master" if flags else "all"
    return output, kind


def parse(args: list[str]) -> PackOptions:
    if not args or args[0] != "pack":
        raise SUF2Error("Expected 'pack' or 'keygen'; use --help for usage.")
    return _build(_collect(args[1:]))


def _collect(args: list[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for i in range(0, len(args), 2):
        option = args[i]
        if (option not in PACK_OPTIONS or i + 1 == len(args) or option in values
                or (args[i + 1].startswith("--") and option not in FREE_TEXT_OPTIONS)):
            raise SUF2Error(SYNTAX_ERROR)
        values[option] = args[i + 1]
    return values


def _required(values: dict[str, str], name: str, *, empty: bool = False) -> str:
    if (name not in values or (not empty and not values[name])
            or (name in ("--input", "--output", "--key", "--master-key")
                and not values[name].strip())):
        raise SUF2Error(f"Missing {name}.")
    return values[name]


def _nonzero(value: int, name: str) -> int:
    if not value:
        raise SUF2Error(f"{name} must be nonzero.")
    return value


def _master_key_options(values: dict[str, str],
                        encrypt: EncryptionMode) -> tuple[str | None, int | None]:
    if encrypt == "none":
        if "--master-key" in values or "--master-key-id" in values:
            raise SUF2Error("Master-key options require --encrypt firmware or all.")
        return None, None
    path = _required(values, "--master-key")
    key_id = _nonzero(
        parse_number(_required(values, "--master-key-id"), UINT32_MAX, "master-key ID"),
        "Master-key ID")
    return path, key_id


def _range_options(values: dict[str, str], base: int) -> tuple[int | None, int | None]:
    end = parse_number(values["--end"], ADDRESS_SPACE, "end") if "--end" in values else None
    fill = parse_number(values["--fill"], 255, "fill") if "--fill" in values else None
    if fill is not None and end is None:
        raise SUF2Error("--fill requires --end.")
    if end is not None and fill is None:
        raise SUF2Error("--end requires --fill.")
    if end is not None and end <= base:
        raise SUF2Error("--end must be greater than --base.")
    return end, fill


def _build(values: dict[str, str]) -> PackOptions:
    encrypt_value = values.get("--encrypt", "none")
    if encrypt_value not in ENCRYPTION_MODES:
        raise SUF2Error("--encrypt must be none, firmware or all.")
    encrypt = cast(EncryptionMode, encrypt_value)
    input_path = _required(values, "--input")
    output_path = _required(values, "--output")
    key_path = _required(values, "--key")
    product = _required(values, "--product", empty=True)
    key_id_text = _required(values, "--key-id")
    family_text = _required(values, "--family")
    base_text = _required(values, "--base")
    key_id = parse_number(key_id_text, UINT32_MAX, "signing-key ID")
    family = parse_number(family_text, UINT32_MAX, "family")
    security_version = parse_number(values.get("--security-version", "0"), UINT32_MAX,
                              "security version")
    timestamp = parse_number(values.get("--timestamp", "0"), UINT64_MAX, "timestamp")
    creator = values.get("--creator", "")
    text_field(product, PRODUCT_LENGTH, "Product name")
    text_field(creator, CREATOR_LENGTH, "Creator", terminated=True)
    _nonzero(key_id, "Signing-key ID")
    master_key_path, master_key_id = _master_key_options(values, encrypt)
    base = parse_number(base_text, UINT32_MAX, "base")
    end, fill = _range_options(values, base)
    return PackOptions(
        input=input_path, output=output_path, key=key_path, product=product, key_id=key_id, family=family,
        security_version=security_version, timestamp=timestamp, creator=creator,
        encrypt=encrypt, master_key_path=master_key_path, master_key_id=master_key_id,
        base=base, end=end, fill=fill,
    )
