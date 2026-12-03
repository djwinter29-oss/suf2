# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import unittest

from suf2.output.stream import write_all


class _ShortWriter:
    def __init__(self):
        self.data = bytearray()

    def write(self, data):
        chunk = memoryview(data)[:2]
        self.data.extend(chunk)
        return len(chunk)


class WriteAllTests(unittest.TestCase):
    def test_writes_bytes_like_buffers_across_short_writes(self):
        for data in (b"payload", bytearray(b"payload"), memoryview(b"payload"),
                     memoryview(b"payload")[::2]):
            with self.subTest(data_type=type(data).__name__):
                writer = _ShortWriter()
                write_all(writer, data)
                self.assertEqual(writer.data, bytes(data))


if __name__ == "__main__":
    unittest.main()
