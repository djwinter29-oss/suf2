ENCRYPTION_MODES = ("none", "firmware", "all")
UINT32_MAX = 0xFFFFFFFF
UINT64_MAX = 0xFFFFFFFFFFFFFFFF
PRODUCT_LENGTH = 12
CREATOR_LENGTH = 16


def uint(value: object, bits: int, name: str, *, nonzero: bool = False) -> int:
    if (not isinstance(value, int) or isinstance(value, bool)
            or not int(nonzero) <= value < 1 << bits):
        raise ValueError(f"{name} must be {'a nonzero' if nonzero else 'an'} unsigned {bits}-bit integer")
    return value


def text_field(value: str, length: int, name: str, *, terminated: bool = False) -> bytes:
    limit = length - int(terminated)
    if (not isinstance(value, str) or len(value) > limit
            or any(not 0x20 <= ord(character) <= 0x7E for character in value)):
        raise ValueError(f"{name} must contain at most {limit} printable ASCII characters")
    return value.encode("ascii").ljust(length, b"\0")
