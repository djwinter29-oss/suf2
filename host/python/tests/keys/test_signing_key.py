# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from fixtures import signing_pem
from suf2.keys.signing_key import load_signing_key


class SigningKeyTests(unittest.TestCase):
    def test_loads_an_unencrypted_p256_pkcs8_key(self):
        key = load_signing_key(signing_pem())
        self.assertIsInstance(key.curve, ec.SECP256R1)

    def test_rejects_unsupported_keys(self):
        key = ec.generate_private_key(ec.SECP256R1())
        encrypted = key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.BestAvailableEncryption(b"secret"))
        traditional = key.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.TraditionalOpenSSL,
                                        serialization.NoEncryption())
        truncated = signing_pem()[:60]
        cases = {
            "unencrypted PKCS#8": encrypted,
            "unencrypted PKCS#8 ": traditional,
            "Cannot parse": truncated,
            "ECDSA P-256": signing_pem(curve=ec.SECP384R1),
        }
        for message, pem in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message.strip()):
                load_signing_key(pem)


if __name__ == "__main__":
    unittest.main()
