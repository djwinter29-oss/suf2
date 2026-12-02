import base64
from pathlib import Path
import tempfile
import unittest

from suf2.keys import load_master_key

class MasterKeyTests(unittest.TestCase):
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
