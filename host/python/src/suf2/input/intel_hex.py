from io import StringIO

from ..limits import MAX_HEX_SEGMENTS, MAX_REGIONS


def intel_hex(data: bytes) -> list[tuple[int, bytes]]:
    segments = []
    offset = 0
    segmented = False
    ended = False
    start_types = set()

    def compact_segments() -> None:
        nonlocal segments
        segments.sort(key=lambda segment: segment[0])
        compacted = []
        for address, payload in segments:
            if compacted and address == compacted[-1][0] + len(compacted[-1][1]):
                compacted[-1][1].extend(payload)
            else:
                compacted.append((address, payload))
        segments = compacted

    def append_segment(address: int, payload: bytes) -> None:
        if not payload:
            return
        if segments and address == segments[-1][0] + len(segments[-1][1]):
            segments[-1][1].extend(payload)
            return
        if len(segments) >= MAX_HEX_SEGMENTS:
            compact_segments()
            if len(segments) > MAX_REGIONS:
                raise ValueError(
                    f"Intel HEX exceeds the Python limit of {MAX_REGIONS:,} separate data ranges"
                )
        segments.append((address, bytearray(payload)))

    for line in StringIO(data.decode("ascii"), newline=None):
        line = line.rstrip("\n")
        if not line.strip():
            continue
        if ended:
            raise ValueError("Intel HEX data follows the end-of-file record")
        if not line.startswith(":") or len(line) % 2 != 1:
            raise ValueError("Invalid Intel HEX record")
        if any(c not in "0123456789abcdefABCDEF" for c in line[1:]):
            raise ValueError("Invalid Intel HEX hexadecimal data")
        raw = bytes.fromhex(line[1:])
        if len(raw) < 5 or len(raw) != raw[0] + 5 or sum(raw) % 256:
            raise ValueError("Invalid Intel HEX length or checksum")
        count, address, kind = raw[0], int.from_bytes(raw[1:3], "big"), raw[3]
        payload = raw[4:-1]
        if kind == 0:
            leading = min(count, 0x10000 - address) if segmented else count
            if offset + address + leading > 0x100000000:
                raise ValueError("Intel HEX data overflows the 32-bit address range")
            if leading:
                append_segment(offset + address, payload[:leading])
            if leading < count:
                append_segment(offset, payload[leading:])
        elif kind == 1:
            if count != 0 or address != 0:
                raise ValueError("Invalid Intel HEX end-of-file record")
            ended = True
        elif kind in (2, 4):
            if count != 2 or address != 0:
                raise ValueError("Invalid Intel HEX extended-address record")
            offset = int.from_bytes(payload, "big") << (4 if kind == 2 else 16)
            segmented = kind == 2
        elif kind in (3, 5):
            if count != 4 or address != 0:
                raise ValueError("Invalid Intel HEX entry-point record")
            if kind in start_types:
                raise ValueError(f"Duplicate Intel HEX type {kind} entry-point record")
            start_types.add(kind)
        else:
            raise ValueError("Unsupported Intel HEX record type")
    if not ended:
        raise ValueError("Intel HEX end-of-file record is missing")
    compact_segments()
    return [(address, bytes(payload)) for address, payload in segments]
