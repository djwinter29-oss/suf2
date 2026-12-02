# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import unittest

from suf2.cli.arguments import PACK_OPTION_FIELDS, PackOptions, parse, parse_keygen, parse_number
from suf2.cli.help import HELP


class ArgumentTests(unittest.TestCase):
    def test_incomplete_commands_use_the_shared_validation_order(self):
        for args, message in (
                (["pack"], "Missing --input."),
                (["pack", "--input", "firmware.bin"], "Missing --output."),
                (["pack", "--encrypt", "unknown"], "--encrypt must be none, firmware or all.")):
            with self.subTest(args=args):
                with self.assertRaises(ValueError) as error:
                    parse(args)
                self.assertEqual(str(error.exception), message)

    def test_blank_required_paths_are_rejected_without_trimming_metadata(self):
        base = ["pack", "--input", "missing.bin", "--output", "out", "--key", "missing.pem",
                "--product", " ", "--key-id", "1", "--family", "0", "--base", "0"]
        self.assertEqual(parse(base).product, " ")
        for name in ("--input", "--output", "--key", "--master-key"):
            args = base.copy()
            if name == "--master-key":
                args += ["--encrypt", "all", "--master-key", "master.pem", "--master-key-id", "1"]
            args[args.index(name) + 1] = " \t "
            with self.subTest(name=name):
                with self.assertRaises(ValueError) as error:
                    parse(args)
                self.assertEqual(str(error.exception), f"Missing {name}.")

    def test_metadata_and_encryption_options_are_validated_before_file_access(self):
        base = ["pack", "--input", "missing.bin", "--output", "out", "--key", "missing.pem",
                "--product", "", "--key-id", "1", "--family", "0", "--base", "0"]
        parsed = parse(base + ["--security-version", "0xffffffff", "--timestamp", "0xffffffffffffffff"])
        self.assertEqual((parsed.product, parsed.security_version, parsed.timestamp),
                         ("", 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF))
        names = base.copy()
        names[names.index("--product") + 1] = "--PRODUCT"
        self.assertEqual(parse(names + ["--creator", "--builder"]).product, "--PRODUCT")
        for value in ("0" * 5000 + "1", "0x" + "0" * 5000 + "1"):
            numeric = base.copy()
            numeric[numeric.index("--family") + 1] = value
            self.assertEqual(parse(numeric).family, 1)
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


    def test_number_accepts_the_maximum_and_rejects_malformed_text(self):
        self.assertEqual(parse_number("4294967295", 0xFFFFFFFF, "x"), 0xFFFFFFFF)
        self.assertEqual(parse_number("0XfF", 255, "x"), 255)
        for text in ("", "0x", " 1", "1 ", "+1", "1_0", "0x1g", "256"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_number(text, 255, "x")

    def test_end_may_reach_the_top_of_the_address_space_but_not_pass_it(self):
        base = ["pack", "--input", "a", "--output", "b", "--key", "k", "--product", "",
                "--key-id", "1", "--family", "0", "--base", "0", "--fill", "0"]
        self.assertEqual(parse(base + ["--end", "4294967296"]).end, 1 << 32)
        with self.assertRaises(ValueError):
            parse(base + ["--end", "4294967297"])

    def test_keygen_arguments(self):
        self.assertEqual(parse_keygen(["--output", "keys"]), ("keys", "all"))
        self.assertEqual(parse_keygen(["--master-only", "--output", "keys"]), ("keys", "master"))
        for args in ([], ["--output"], ["--output", ""], ["--output", " \t "],
                     ["--output", "--signing-only"],
                     ["--output", "a", "--output", "b"], ["--output", "a", "--signing-only", "--master-only"],
                     ["--output", "a", "--signing-only", "--signing-only"], ["--output", "a", "extra"]):
            with self.subTest(args), self.assertRaises(ValueError):
                parse_keygen(args)
    def test_every_pack_option_field_has_an_option(self):
        from dataclasses import fields
        self.assertEqual(sorted(PACK_OPTION_FIELDS.values()),
                         sorted(field.name for field in fields(PackOptions)))

    def test_help_documents_every_pack_option(self):
        for option in PACK_OPTION_FIELDS:
            with self.subTest(option):
                self.assertIn(option, HELP)


if __name__ == "__main__":
    unittest.main()
