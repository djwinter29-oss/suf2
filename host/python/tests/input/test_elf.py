# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import struct
import tracemalloc
import unittest

from fixtures import elf_fixture

from suf2 import read
from suf2.bounds import MAX_IMAGE_SIZE
from suf2.input.elf import read_elf as elf
from suf2.input.regions import assemble


class ElfTests(unittest.TestCase):
    def test_elf_32_and_64_excludes_bss(self):
        for wide in (False, True):
            self.assertEqual(assemble(elf(elf_fixture(wide=wide)), 0x10010000),
                             [(0x10010000, b"firmware")])

    def test_sparse_elf_keeps_physical_addresses_without_including_bss_gaps(self):
        segments = [(0x1000, b"ab"), (0x1004, b"cd")]
        for wide in (False, True):
            with self.subTest(wide=wide):
                self.assertEqual(assemble(elf(elf_fixture(wide=wide, segments=segments)), 0x1000),
                                 segments)

    def test_elf_rejects_truncation_and_nonexecutable(self):
        with self.assertRaisesRegex(ValueError, "segment"):
            elf(elf_fixture()[:-1])
        value = bytearray(elf_fixture())
        struct.pack_into("<H", value, 16, 3)
        with self.assertRaisesRegex(ValueError, "executable"):
            elf(value)

    def test_public_reader_rejects_elf_physical_address_overflow(self):
        cases = (
            (True, b"x", 1 << 32, "<Q", 64 + 24),
            (False, b"ab", 0xFFFFFFFF, "<I", 52 + 12),
        )
        for wide, payload, address, address_format, address_offset in cases:
            with self.subTest(wide=wide):
                data = bytearray(elf_fixture(payload=payload, wide=wide))
                struct.pack_into(address_format, data, address_offset, address)
                with self.assertRaisesRegex(ValueError, "address range exceeds 32 bits"):
                    read(".elf", bytes(data), 0)

    def test_elf_rejects_oversized_aggregate_before_copying_segments(self):
        count, size = 257, MAX_IMAGE_SIZE // 256
        for wide in (False, True):
            with self.subTest(wide=wide):
                header_size, program_header_size = (64, 56) if wide else (52, 32)
                data = bytearray(elf_fixture(
                    wide=wide, segments=[(index * 0x10000, b"x") for index in range(count)]
                ))
                payload_offset = header_size + count * program_header_size
                for index in range(count):
                    entry = header_size + index * program_header_size
                    if wide:
                        struct.pack_into("<Q", data, entry + 8, payload_offset)
                        struct.pack_into("<QQ", data, entry + 32, size, size)
                    else:
                        struct.pack_into("<I", data, entry + 4, payload_offset)
                        struct.pack_into("<II", data, entry + 16, size, size)
                data = bytes(data[:payload_offset]) + bytes(size)

                tracemalloc.start()
                try:
                    with self.assertRaisesRegex(ValueError, "ELF loadable image exceeds 16 MiB"):
                        elf(data)
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                self.assertLess(peak, 1 << 20)


if __name__ == "__main__":
    unittest.main()
