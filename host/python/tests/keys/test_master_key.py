# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import base64
import tempfile
import unittest
from pathlib import Path

from suf2.keys import encode_master_key, load_master_key, read_pem


class MasterKeyTests(unittest.TestCase):
    def test_encoded_key_round_trips_and_rejects_invalid_keys(self):
        key = bytes(range(1, 33))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "key.pem"
            path.write_bytes(encode_master_key(key))
            self.assertEqual(load_master_key(path), key)
        for bad in (bytes(32), bytes(31), bytes(33)):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                encode_master_key(bad)

    def test_key_files_over_the_pem_limit_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "big.pem"
            path.write_bytes(bytes(16 * 1024 + 1))
            with self.assertRaisesRegex(ValueError, "too large"):
                read_pem(path, "too large")
            with self.assertRaisesRegex(ValueError, "too large"):
                load_master_key(path)

    def test_master_bundle_rejects_malformed_legacy_and_zero_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "key.pem"
            for payload in (b"SUF2KMR1" + b"\x02" + bytes(range(32)),
                            b"SUF2KMR1" + b"\0" * 33, b"SUF2KEY1" + b"\0" * 33):
                encoded = base64.b64encode(payload).decode("ascii")
                path.write_text("-----BEGIN SUF2 AES-256 MASTER KEY-----\n" + encoded
                                + "\n-----END SUF2 AES-256 MASTER KEY-----\n")
                with self.assertRaises(ValueError):
                    load_master_key(path)



if __name__ == "__main__":
    unittest.main()
