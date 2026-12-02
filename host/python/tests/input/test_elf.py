import struct
import unittest

from suf2.input.elf import elf
from suf2.input.image import assemble
from support import elf_fixture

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



if __name__ == "__main__":
    unittest.main()
