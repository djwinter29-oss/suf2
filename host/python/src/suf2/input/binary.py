def binary(data: bytes, base: int) -> list[tuple[int, bytes]]:
    return [(base, data)] if data else []
