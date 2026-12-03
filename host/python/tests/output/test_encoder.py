# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import struct
import unittest
from io import BytesIO

from cryptography.hazmat.primitives import serialization
from fixtures import signing_pem

from suf2.input.regions import Region
from suf2.output.encoder import encode_package, encode_package_to
from suf2.output.manifest import (
    MANIFEST_FIXED_SIZE,
    MANIFEST_REGION_SIZE,
    ManifestMetadata,
    build_manifest,
)


def manifest_fixture(region_count=1):
    manifest = bytearray(b"SUF2" + bytes(116 + 40 * region_count))
    struct.pack_into("<I", manifest, 20, region_count)
    return bytes(manifest)


class EncoderTests(unittest.TestCase):
    def test_streaming_encoder_matches_bytes_encoder(self):
        manifest = manifest_fixture()
        regions = [Region(0x1000, b"firmware")]
        options = dict(family=1, encrypt="none", master_key=None, master_key_id=None)
        stream = BytesIO()
        encode_package_to(stream, manifest, regions, **options)
        self.assertEqual(
            stream.getvalue(),
            encode_package(manifest, regions, **options),
        )

    def test_streaming_encoder_retries_short_writes(self):
        class ShortWriter(BytesIO):
            def write(self, data):
                return super().write(data[:17])

        manifest = manifest_fixture()
        regions = [Region(0x1000, b"firmware")]
        options = dict(family=1, encrypt="none", master_key=None, master_key_id=None)
        stream = ShortWriter()
        encode_package_to(stream, manifest, regions, **options)
        self.assertEqual(
            stream.getvalue(),
            encode_package(manifest, regions, **options),
        )

    def test_built_manifest_matches_the_layout_the_encoder_parses(self):
        key = serialization.load_pem_private_key(signing_pem(), None)
        regions = [Region(0x1000, b"abcd"), Region(0x2000, b"efgh")]
        manifest = build_manifest(regions, ManifestMetadata.create("product", 1, 2, 0, 0, ""), key)
        self.assertEqual(len(manifest), MANIFEST_FIXED_SIZE + MANIFEST_REGION_SIZE * len(regions))
        self.assertEqual(len(encode_package(manifest, regions, family=2, encrypt="none",
                                            master_key=None, master_key_id=None)) % 512, 0)

    def test_internal_encoder_rejects_invalid_encryption_combinations(self):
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
                encode_package(
                    manifest_fixture(), [Region(0x1000, b"firmware")], family=1,
                    encrypt=encrypt, master_key=master_key, master_key_id=master_key_id,
                )

    def test_internal_encoder_requires_a_manifest_and_normalized_image(self):
        valid_manifest = manifest_fixture()
        two_region_manifest = manifest_fixture(2)
        options = dict(family=1, encrypt="none", master_key=None, master_key_id=None)
        invalid = (
            (b"", [(0x1000, b"firmware")]),
            (b"not a manifest", [(0x1000, b"firmware")]),
            (valid_manifest, []),
            (valid_manifest, [(0x1000, b"")]),
            (two_region_manifest, [(0x1000, b"ab"), (0x1001, b"c")]),
            (two_region_manifest, [(0x1000, b"ab"), (0x1002, b"c")]),
            (two_region_manifest, [(0x1002, b"c"), (0x1000, b"ab")]),
        )
        for manifest, regions in invalid:
            with self.subTest(manifest_length=len(manifest), regions=len(regions)), \
                self.assertRaises(ValueError):
                encode_package(manifest, [Region(*r) for r in regions], **options)


if __name__ == "__main__":
    unittest.main()
