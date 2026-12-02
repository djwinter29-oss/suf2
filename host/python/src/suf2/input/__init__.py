"""Firmware image input: format readers and image normalization."""

from .elf import elf
from .intel_hex import intel_hex
from .uf2 import uf2


def read(extension: str, data: bytes, base: int) -> list[tuple[int, bytes]]:
    extension = extension.lower()
    if extension == ".bin":
        return [(base, data)] if data else []
    if extension == ".hex":
        return intel_hex(data)
    if extension == ".elf":
        return elf(data)
    if extension == ".uf2":
        return uf2(data)
    raise ValueError("Input must be a .bin, .hex, .elf or .uf2 file")


__all__ = ["elf", "intel_hex", "read", "uf2"]
