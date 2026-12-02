import struct

from suf2.limits import MAX_IMAGE_SIZE


def elf(data: bytes) -> list[tuple[int, bytes]]:
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ValueError("Invalid ELF header")
    elf_class = data[4]
    if data[5:7] != b"\x01\x01" or elf_class not in (1, 2):
        raise ValueError("Only little-endian ELF32/ELF64 version 1 is supported")
    header_size = 52 if elf_class == 1 else 64
    if len(data) < header_size:
        raise ValueError("Truncated ELF header")
    if struct.unpack_from("<H", data, 16)[0] != 2:
        raise ValueError("Only executable ELF files (ET_EXEC) are supported")
    if struct.unpack_from("<I", data, 20)[0] != 1:
        raise ValueError("Unsupported ELF version")
    if elf_class == 1:
        phoff = struct.unpack_from("<I", data, 28)[0]
        ehsize, phsize, count = struct.unpack_from("<HHH", data, 40)
        expected = 32
    else:
        phoff = struct.unpack_from("<Q", data, 32)[0]
        ehsize, phsize, count = struct.unpack_from("<HHH", data, 52)
        expected = 56
    if ehsize != header_size or phsize != expected or count in (0, 0xFFFF):
        raise ValueError("Unsupported ELF program-header layout")
    if phoff < header_size or phoff + phsize * count > len(data):
        raise ValueError("Truncated ELF program-header table")
    load_segments = []
    total_size = 0
    for index in range(count):
        pos = phoff + index * phsize
        if elf_class == 1:
            kind, start, _, address, size, memory, _, _ = struct.unpack_from("<8I", data, pos)
        else:
            kind, _, start, _, address, size, memory, _ = struct.unpack_from("<II6Q", data, pos)
        if kind != 1:
            continue
        if size > memory or start + size > len(data):
            raise ValueError("Invalid ELF load segment")
        if size > MAX_IMAGE_SIZE - total_size:
            raise ValueError("ELF loadable image exceeds 16 MiB")
        total_size += size
        if size:
            load_segments.append((address, start, size))
    return [(address, data[start:start + size])
            for address, start, size in load_segments]
