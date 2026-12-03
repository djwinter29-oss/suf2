# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import tempfile
import unittest
from pathlib import Path

from fixtures import elf_fixture, record

from suf2.bounds import (
    MAX_ELF_INPUT_SIZE,
    MAX_HEX_INPUT_SIZE,
    MAX_IMAGE_SIZE,
    MAX_UF2_FILE_SIZE,
)
from suf2.input.loader import load


class LoaderTests(unittest.TestCase):
    @staticmethod
    def write_sparse(path: Path, content: bytes, size: int):
        with path.open("wb") as output:
            output.write(content)
            output.truncate(size)

    def test_input_file_limits_depend_on_format(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, size in (("big.bin", MAX_IMAGE_SIZE + 1), ("big.uf2", MAX_UF2_FILE_SIZE + 1)):
                path = Path(folder) / name
                path.write_bytes(bytes(size))
                with self.subTest(name), self.assertRaisesRegex(ValueError, "exceeds the"):
                    load(path, 0)

    def test_unknown_extension_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "image.txt"
            with path.open("wb") as output:
                output.truncate(MAX_IMAGE_SIZE + 1)
            with self.assertRaisesRegex(ValueError, "must be a .bin"):
                load(path, 0)

    def test_hex_loader_handles_universal_line_endings_incrementally(self):
        with tempfile.TemporaryDirectory() as folder:
            for newline in (b"\n", b"\r", b"\r\n"):
                path = Path(folder) / "image.hex"
                path.write_bytes(
                    (record(0, 0, b"x") + "\n" + record(0, 1) + "\n")
                    .encode().replace(b"\n", newline)
                )
                with self.subTest(newline=newline):
                    self.assertEqual(load(path, 0), [(0, b"x")])

            path = Path(folder) / "chunk-boundary.hex"
            prefix = (b" " * 1_000 + b"\r\n") * 4 + b" " * 87 + b"\r\n"
            path.write_bytes(prefix + (record(0, 0, b"x") + "\r\n" +
                                       record(0, 1) + "\r\n").encode())
            self.assertEqual(load(path, 0), [(0, b"x")])

    def test_hex_and_elf_containers_can_exceed_the_loaded_image_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            hex_path = Path(folder) / "image.hex"
            with hex_path.open("wb") as output:
                output.write((record(0, 0, b"x") + "\n" + record(0, 1) + "\n").encode())
                padding = b" " * 1_000 + b"\n"
                while output.tell() <= MAX_IMAGE_SIZE:
                    output.write(padding)
            self.assertEqual(load(hex_path, 0), [(0, b"x")])

            elf_path = Path(folder) / "image.elf"
            self.write_sparse(elf_path, elf_fixture(), MAX_IMAGE_SIZE + 1)
            self.assertEqual(load(elf_path, 0x10010000), [(0x10010000, b"firmware")])

    def test_hex_and_elf_containers_are_capped_at_64_mib(self):
        with tempfile.TemporaryDirectory() as folder:
            for suffix, limit in ((".hex", MAX_HEX_INPUT_SIZE), (".elf", MAX_ELF_INPUT_SIZE)):
                path = Path(folder) / f"oversized{suffix}"
                self.write_sparse(path, b"", limit + 1)
                with self.subTest(suffix=suffix), self.assertRaisesRegex(ValueError, "64 MiB"):
                    load(path, 0)


if __name__ == "__main__":
    unittest.main()
