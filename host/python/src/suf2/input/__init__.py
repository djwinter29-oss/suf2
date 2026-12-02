"""Firmware image input: format readers and image normalization."""

from .binary import binary
from .elf import elf
from .intel_hex import intel_hex


def read(extension: str, data: bytes, base: int) -> list[tuple[int, bytes]]:
    extension = extension.lower()
    if extension == ".bin":
        return binary(data, base)
    if extension == ".hex":
        return intel_hex(data)
    if extension == ".elf":
        return elf(data)
    raise ValueError("Input must be a .bin, .hex or .elf file")


__all__ = ["binary", "elf", "intel_hex", "read"]
