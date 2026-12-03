# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import tempfile
import unittest
from pathlib import Path

from fixtures import signing_pem

import suf2


class PublicApiTests(unittest.TestCase):
    def test_exported_names_are_the_documented_api(self):
        self.assertEqual(sorted(suf2.__all__), sorted([
            "SUF2Error", "__version__", "generate_keys", "load", "load_master_key",
            "load_signing_key", "pack", "pack_to", "publish_exclusive", "read", "read_pem"]))

    def test_round_trip_uses_only_the_top_level_package(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "firmware.bin").write_bytes(b"firmware")
            regions = suf2.load(root / "firmware.bin", base=0x1000)
            package = suf2.pack(regions, "test", signing_pem(), key_id=1, family=7)
            suf2.publish_exclusive(root / "firmware.suf2", package)
            self.assertEqual((root / "firmware.suf2").read_bytes(), package)
            with self.assertRaises(FileExistsError):
                suf2.publish_exclusive(root / "firmware.suf2", package)
            streamed = root / "streamed.suf2"
            suf2.pack_to(streamed, regions, "test", signing_pem(), key_id=1, family=7)
            self.assertTrue(streamed.is_file())

    def test_failures_use_suf2_error_which_is_a_value_error(self):
        with self.assertRaises(suf2.SUF2Error):
            suf2.pack([(0x1000, b"x")], "a-product-name-too-long", signing_pem(), key_id=1, family=7)
        self.assertTrue(issubclass(suf2.SUF2Error, ValueError))


if __name__ == "__main__":
    unittest.main()
