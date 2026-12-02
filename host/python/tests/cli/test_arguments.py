import unittest

from suf2.cli.arguments import parse

class ArgumentTests(unittest.TestCase):
    def test_metadata_and_encryption_options_are_validated_before_file_access(self):
        base = ["pack", "--input", "missing.bin", "--output", "out", "--key", "missing.pem",
                "--product", "", "--key-id", "1", "--family", "0", "--base", "0"]
        parsed = parse(base + ["--security-version", "0xffffffff", "--timestamp", "0xffffffffffffffff"])
        self.assertEqual((parsed["product"], parsed["security_version"], parsed["timestamp"]),
                         ("", 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF))
        names = base.copy()
        names[names.index("--product") + 1] = "--PRODUCT"
        self.assertEqual(parse(names + ["--creator", "--builder"])["product"], "--PRODUCT")
        for value in ("0" * 5000 + "1", "0x" + "0" * 5000 + "1"):
            numeric = base.copy()
            numeric[numeric.index("--family") + 1] = value
            self.assertEqual(parse(numeric)["family"], 1)
        for value in ("1" * 5000, "0x" + "f" * 5000):
            numeric = base.copy()
            numeric[numeric.index("--family") + 1] = value
            with self.assertRaisesRegex(ValueError, "Invalid family value"):
                parse(numeric)
        for extra in (["--key-id", "0"], ["--key-id", "-1"], ["--key-id", "4294967296"],
                      ["--family", "-1"], ["--family", "4294967296"],
                      ["--product", "too long name"], ["--creator", "a" * 16],
                      ["--security-version", "4294967296"], ["--timestamp", "18446744073709551616"],
                      ["--encrypt", "all"], ["--master-key", "key.pem"],
                      ["--encrypt", "all", "--master-key", "key.pem", "--master-key-id", "0"]):
            replaced = [item for pair in zip(base[1::2], base[2::2])
                        if pair[0] not in extra[::2] for item in pair]
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                parse(["pack", *replaced, *extra])



if __name__ == "__main__":
    unittest.main()
