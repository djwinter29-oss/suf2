import struct

BLOCK_SIZE = 512
SUF2_FAMILY = 0x1E0424ED


def uf2(data: bytes) -> list[tuple[int, bytes]]:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("UF2 input must contain complete 512-byte blocks")
    count = len(data) // BLOCK_SIZE
    seen = bytearray(count)
    segments = []
    first = None
    for index in range(count):
        offset = index * BLOCK_SIZE
        (magic0, magic1, flags, address, size, number, total, metadata
         ) = struct.unpack_from("<8I", data, offset)
        (magic_end,) = struct.unpack_from("<I", data, offset + 508)
        label = f"UF2 block {index}"
        if (magic0, magic1, magic_end) != (0x0A324655, 0x9E5D5157, 0x0AB16F30):
            raise ValueError(f"{label}: invalid magic")
        if flags & 0x2000 and metadata == SUF2_FAMILY:
            raise ValueError("SUF2 packages are not firmware input; "
                             "select the original BIN, HEX, ELF or ordinary UF2")
        if flags not in (0, 0x2000):
            raise ValueError(f"{label}: unsupported flags; only ordinary main-flash UF2 "
                             "without metadata extensions is supported")
        if first is None:
            first = (flags, metadata)
        elif (flags, metadata) != first:
            raise ValueError(f"{label}: inconsistent flags or family/file-size metadata")
        if total != count or number >= count:
            raise ValueError(f"{label}: inconsistent block count or out-of-range block number")
        if seen[number]:
            raise ValueError(f"{label}: duplicate block number")
        seen[number] = 1
        if not 0 < size <= 476 or size % 4 or address % 4 or address + size > 0x100000000:
            raise ValueError(f"{label}: payload must be 4 to 476 bytes, with 4-byte-aligned "
                             "length/address and no address overflow")
        if any(data[offset + 32 + size:offset + 508]):
            raise ValueError(f"{label}: nonzero content padding")
        segments.append((address, data[offset + 32:offset + 32 + size]))
    return segments
