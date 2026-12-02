import unittest

from suf2.output import encode_suf2

class EncoderTests(unittest.TestCase):
    def test_output_encoder_rejects_invalid_encryption_combinations(self):
        master = bytes(range(32))
        invalid = (
            ("all", None, 1),
            ("none", master, 1),
            ("none", None, 1),
            ("all", master, 0),
            ("all", bytes(32), 1),
            ("unknown", master, 1),
        )
        for encrypt, master_key, master_key_id in invalid:
            with self.subTest(encrypt=encrypt, master_key_id=master_key_id), \
                    self.assertRaises(ValueError):
                encode_suf2(
                    b"manifest", [(0x1000, b"firmware")], family=1,
                    encrypt=encrypt, master_key=master_key, master_key_id=master_key_id,
                )



if __name__ == "__main__":
    unittest.main()
