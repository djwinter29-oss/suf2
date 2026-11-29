"""Behaviour tests for the SUF2 firmware core, driven through suf2_harness.

Packages are built here with full control over every field so that both
valid and deliberately broken packages can be produced. One test also uses the
host Python packer to make sure the firmware accepts its output.
"""

import hashlib
import base64
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HARNESS = sys.argv.pop(1) if len(sys.argv) > 1 else os.environ.get("SUF2_HARNESS", "")
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
PRODUCT = bytes(range(16))
BASE = 0x10020000
FAMILY = 0x1E0424ED


def public_point(key):
    return key.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint)


def key_id(key):
    return hashlib.sha256(public_point(key)).digest()[:16]


def sign(key, manifest, high_s=False):
    der = key.sign(b"SUF2-MANIFEST\0" + bytes(manifest[:192]), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    s = min(s, N - s)
    if high_s:
        s = N - s
    manifest[192:256] = r.to_bytes(32, "big") + s.to_bytes(32, "big")


def make_manifest(key, image, **kw):
    m = bytearray(256)
    m[0:8] = b"SUF2MFST"
    m[8:24] = kw.get("product", PRODUCT)
    struct.pack_into("<II", m, 24, kw.get("base", BASE), kw.get("length", len(image)))
    m[32:48] = kw.get("key_id", key_id(key))
    digest = hashlib.sha256(image).digest()
    m[48:80] = kw.get("plaintext_digest", digest)
    for offset, value in kw.get("patch", {}).items():
        m[offset:offset + len(value)] = value
    if kw.get("sign", True):
        sign(key, m, kw.get("high_s", False))
    return m


def blocks(manifest, image, package_id=None, num_blocks=None):
    pid = package_id or hashlib.sha256(bytes(manifest)).digest()[:16]
    chunks = [image[i:i + 256] for i in range(0, len(image), 256)]
    total = num_blocks or len(chunks) + 1
    out = []
    for no, content in enumerate([bytes(manifest)] + chunks):
        base = struct.unpack_from("<I", manifest, 24)[0]
        out.append(block(no, total, pid, content, target=0 if no == 0 else base + (no - 1) * 256,
                         useful=len(content)))
    return out


def block(no, total, pid, content, flags=0x2001, target=None, payload=476, family=FAMILY, tail=b"",
          useful=256, transport_flags=0, aes_id=bytes(16), nonce=bytes(12), tag=bytes(16)):
    target = (0 if no == 0 else BASE + (no - 1) * 256) if target is None else target
    header = struct.pack("<8I", 0x0A324655, 0x9E5D5157, flags, target, payload, no, total, family)
    transport = pid + struct.pack("<I", transport_flags) + aes_id + struct.pack("<I", useful) + nonce + tag
    data = (transport + content.ljust(256, b"\0") + tail).ljust(476, b"\0")
    return header + data + struct.pack("<I", 0x0AB16F30)


class Harness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.other = ec.generate_private_key(ec.SECP256R1())
        cls.image = bytes((i * 31 + 7) & 0xFF for i in range(1000))
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_stream(self, sectors, keys=None, extra=(), aes_keys=()):
        path = os.path.join(self.tmp.name, "stream.bin")
        with open(path, "wb") as f:
            f.write(b"".join(sectors))
        keys = keys if keys is not None else [self.key]
        args = [HARNESS, "--stream", path, "--product", PRODUCT.hex(), "--base", hex(BASE)]
        for k in keys:
            args += ["--key", public_point(k).hex()]
        for i, (label, key) in enumerate(aes_keys):
            key_path = os.path.join(self.tmp.name, f"aes-{i}.bin")
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(label + key)
            args += ["--aes-key-file", key_path]
        out = subprocess.run(args + list(extra), check=True, capture_output=True, text=True).stdout
        return json.loads(out)

    def package(self, image=None, **kw):
        image = self.image if image is None else image
        return blocks(make_manifest(self.key, image, **kw), image)

    def assert_ok(self, result):
        self.assertEqual((result["state"], result["verify"], result["boot"]), ("COMPLETE", "OK", "OK"), result)

    def assert_failed(self, result, cause):
        self.assertEqual((result["state"], result["error"]), ("FAILED", cause), result)

    def assert_rejected(self, result, cause):
        self.assert_failed(result, cause)
        self.assertIn(result["verify"], ("-", cause), result)

    def test_esp32_release_check_preserves_bin_bytes_and_length(self):
        script = Path(__file__).resolve().parents[3] / "tools/release/verify-build.py"
        spec = importlib.util.spec_from_file_location("verify_build", script)
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        build = Path(self.tmp.name) / "esp32-build"
        blink = build / "blink"
        blink.mkdir(parents=True)
        public_key = build / "public.pem"
        public_key.write_bytes(self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        values = {"SUF2_SLOT_SIZE": 4096, "product": PRODUCT, "base": 0x42000000}
        for length in (256, 257):
            image = bytes(range(255)) + bytes(length - 255)
            sectors = blocks(make_manifest(self.key, image, base=values["base"]), image)
            (blink / "blink.bin").write_bytes(image)
            for reverse in (False, True):
                with self.subTest(length=length, reverse=reverse):
                    ordered = list(reversed(sectors)) if reverse else sectors
                    (blink / "blink.suf2").write_bytes(b"".join(ordered))
                    verifier.check_app(build, values, Path(HARNESS), public_key, "esp32s3")
            for changed in (image[:-1], image + b"\0", b"\x01" + image[1:]):
                with self.subTest(length=length, changed_length=len(changed)):
                    (blink / "blink.bin").write_bytes(changed)
                    with self.assertRaisesRegex(SystemExit, "does not contain the complete"):
                        verifier.check_app(build, values, Path(HARNESS), public_key, "esp32s3")

    # ---- Acceptance ---------------------------------------------------

    def test_in_order(self):
        r = self.run_stream(self.package())
        self.assert_ok(r)
        self.assertEqual(r["results"], "SSSSS")

    def test_any_order_and_image_before_manifest(self):
        p = self.package()
        self.assert_ok(self.run_stream([p[3], p[1], p[4], p[2], p[0]]))

    def test_sizes_at_chunk_boundaries(self):
        for size in (1, 255, 256, 257, 512):
            with self.subTest(size=size):
                self.assert_ok(self.run_stream(self.package(self.image[:size])))

    def test_identical_duplicates_and_foreign_sectors(self):
        p = self.package()
        other_family = block(0, 2, bytes(16), bytes(256), family=0xE48BFF56)
        no_family_flag = block(0, 2, bytes(16), bytes(256), flags=0x1)
        stream = [b"\0" * 512, p[0], other_family, p[1], p[1], p[0], no_family_flag, p[2], p[3], p[4]]
        r = self.run_stream(stream)
        self.assert_ok(r)
        self.assertEqual(r["results"], "ISISDDISSS")

    def test_ignored_sectors_never_start_a_session(self):
        r = self.run_stream([b"\xff" * 512, block(0, 2, bytes(16), bytes(256), family=0x12345678)])
        self.assertEqual((r["state"], r["results"]), ("IDLE", "II"))

    def test_python_host_packer_output(self):
        from suf2.packer import pack
        pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
        data = pack(self.image, BASE, PRODUCT, pem)
        self.assert_ok(self.run_stream([data[i:i + 512] for i in range(0, len(data), 512)]))

    def test_second_provisioned_key(self):
        self.assert_ok(self.run_stream(self.package(), keys=[self.other, self.key]))

    # ---- Session rules (section 8.2) ---------------------------------

    def test_complete_session_ignores_repeat_and_drops_others(self):
        p = self.package()
        foreign = self.package(self.image[:300])[0]
        r = self.run_stream(p + [p[2], foreign])
        self.assert_ok(r)
        self.assertEqual(r["results"], "SSSSSDR")
        self.assertEqual(r["reports"], ["SESSION_COMPLETE"])

    def test_conflicting_duplicate_fails_then_drops(self):
        p = self.package()
        changed = bytearray(p[1]); changed[150] ^= 1
        r = self.run_stream([p[0], p[1], bytes(changed), p[2]])
        self.assert_failed(r, "CONFLICTING_DUPLICATE")
        self.assertEqual(r["reports"], ["CONFLICTING_DUPLICATE", "SESSION_FAILED"])

    def test_conflicting_manifest_duplicate(self):
        p = self.package()
        other = self.package(patch={8: b"\x55"})
        changed = bytearray(other[0]); changed[32:48] = p[0][32:48]
        self.assert_failed(self.run_stream([p[0], bytes(changed)]), "CONFLICTING_DUPLICATE")

    def test_mixed_packages(self):
        p = self.package()
        q = self.package(self.image[::-1])
        self.assert_failed(self.run_stream([p[0], p[1], q[2]]), "PACKAGE_MISMATCH")

    def test_different_num_blocks(self):
        p = self.package()
        m = bytearray(p[2]); struct.pack_into("<I", m, 24, 6)
        self.assert_failed(self.run_stream([p[1], bytes(m)]), "PACKAGE_MISMATCH")

    def test_malformed_first_block_fails_without_staging(self):
        p = self.package()
        bad = bytearray(p[1]); struct.pack_into("<I", bad, 12, 0x10000000)
        r = self.run_stream([bytes(bad)] + p)
        self.assert_failed(r, "POLICY_ADDRESS")
        self.assertEqual(r["results"], "R" * 6)
        self.assertEqual(r["reception_mutations"], 0)

    def test_address_underflow_overflow_and_image_limit_before_manifest(self):
        package = self.package()
        underflow = bytearray(package[2])
        struct.pack_into("<I", underflow, 12, 1)
        overflow = bytearray(package[1])
        struct.pack_into("<I", overflow, 12, 0xFFFFFF80)
        for sector, options, cause in (
            (underflow, [], "BLOCK_BOUNDS"),
            (overflow, [], "BLOCK_BOUNDS"),
            (package[-1], ["--max-size", "999"], "POLICY_SIZE"),
        ):
            with self.subTest(cause=cause):
                result = self.run_stream([bytes(sector)], extra=options)
                self.assert_failed(result, cause)
                self.assertEqual(result["reception_mutations"], 0)

    def test_block_header_rules(self):
        pid = bytes(16)
        cases = {
            "flags": block(1, 3, pid, bytes(256), flags=0x2000),
            "extra flag": block(1, 3, pid, bytes(256), flags=0x2001 | 0x4000),
            "manifest targetAddr": block(0, 3, pid, bytes(256), target=BASE),
            "payloadSize": block(1, 3, pid, bytes(256), payload=272),
            "tail": block(1, 3, pid, bytes(256), tail=b"\x01"),
        }
        for name, sector in cases.items():
            with self.subTest(name):
                self.assert_failed(self.run_stream([sector]), "BLOCK_FORMAT")

    def test_block_bounds(self):
        pid = bytes(16)
        for name, sector in {"one block": block(0, 1, pid, bytes(256)),
                             "blockNo too large": block(3, 3, pid, bytes(256)),
                             "beyond capacity": block(1, 300, pid, bytes(256))}.items():
            with self.subTest(name):
                self.assert_failed(self.run_stream([sector]), "BLOCK_BOUNDS")

    def test_bitmap_limit(self):
        r = self.run_stream(self.package(bytes(2048)), extra=["--bitmap-bytes", "1"])
        self.assert_failed(r, "BLOCK_BOUNDS")

    # ---- Block 0 checks ----------------------------------------------

    def test_wrong_package_identifier(self):
        m = make_manifest(self.key, self.image)
        self.assert_failed(self.run_stream(blocks(m, self.image, package_id=b"\x11" * 16)), "PACKAGE_ID")

    def test_block_count_disagrees_with_length(self):
        m = make_manifest(self.key, self.image)
        p = blocks(m, self.image, num_blocks=6)
        pid = p[0][32:48]
        self.assert_failed(self.run_stream(p + [block(5, 6, pid, bytes(256))]), "BLOCK_COUNT")

    def test_nonzero_padding(self):
        m = make_manifest(self.key, self.image)
        p = blocks(m, self.image)
        last = bytearray(p[4]); last[100 + 255] = 1
        self.assert_failed(self.run_stream([p[0], bytes(last)]), "PADDING")
        self.assert_failed(self.run_stream([bytes(last), p[0]]), "PADDING")

    def test_manifest_structure(self):
        cases = {
            "magic": ({"patch": {0: b"SUF2MFSX"}}, "MANIFEST_FORMAT"),
            "reserved first": ({"patch": {80: b"\x01"}}, "MANIFEST_FORMAT"),
            "reserved middle": ({"patch": {120: b"\x01"}}, "MANIFEST_FORMAT"),
            "reserved last": ({"patch": {191: b"\x01"}}, "MANIFEST_FORMAT"),
        }
        for name, (kw, cause) in cases.items():
            with self.subTest(name):
                self.assert_failed(self.run_stream(self.package(**kw)), cause)

    # ---- Candidate verification (section 9.1) ------------------------

    def test_policy(self):
        self.assert_rejected(self.run_stream(self.package(product=b"\xaa" * 16)), "POLICY_PRODUCT")
        self.assert_rejected(self.run_stream(self.package(base=BASE + 0x100)), "POLICY_ADDRESS")
        self.assert_rejected(self.run_stream(self.package(), extra=["--max-size", "999"]), "POLICY_SIZE")
        self.assert_rejected(self.run_stream(self.package(), extra=["--require-encryption"]),
                             "POLICY_ENCRYPTION_REQUIRED")

    def test_policy_is_checked_before_signature(self):
        m = make_manifest(self.key, self.image, product=b"\xaa" * 16)
        m[200] ^= 1
        self.assert_rejected(self.run_stream(blocks(m, self.image)), "POLICY_PRODUCT")

    def test_unknown_key(self):
        self.assert_rejected(self.run_stream(self.package(), keys=[self.other]), "UNKNOWN_KEY")

    def test_signature_failures(self):
        m = make_manifest(self.key, self.image)
        m[48] ^= 1
        cases = {"altered": m, "high S": make_manifest(self.key, self.image, high_s=True)}
        zero_r = make_manifest(self.key, self.image); zero_r[192:224] = bytes(32)
        big_r = make_manifest(self.key, self.image); big_r[192:224] = N.to_bytes(32, "big")
        other_signer = make_manifest(self.other, self.image, key_id=key_id(self.key))
        cases.update({"r = 0": zero_r, "r = n": big_r, "wrong signer": other_signer})
        for name, manifest in cases.items():
            with self.subTest(name):
                self.assert_rejected(self.run_stream(blocks(manifest, self.image)), "SIGNATURE")

    def test_legacy_signature_domain_is_not_accepted(self):
        manifest = make_manifest(self.key, self.image)
        der = self.key.sign(b"SUF2-MANIFEST-V1\0" + bytes(manifest[:192]), ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der)
        manifest[192:] = r.to_bytes(32, "big") + min(s, N - s).to_bytes(32, "big")
        self.assert_rejected(self.run_stream(blocks(manifest, self.image)), "SIGNATURE")

    def test_plaintext_digest(self):
        m = make_manifest(self.key, self.image)
        tampered = bytearray(self.image); tampered[700] ^= 1
        self.assert_rejected(self.run_stream(blocks(m, bytes(tampered))), "PLAINTEXT_DIGEST")

    def test_encrypted_package_without_decryption_key(self):
        key, label = AESGCM.generate_key(bit_length=256), os.urandom(16)
        p = self.encrypted_package(self.image, key, label)
        self.assert_rejected(self.run_stream(p), "NO_DECRYPTION_KEY")

    def encrypted_package(self, image, key, label, plaintext_digest=None, manifest=None):
        m = manifest if manifest is not None else make_manifest(
            self.key, image, plaintext_digest=plaintext_digest or hashlib.sha256(image).digest())
        pid = hashlib.sha256(m).digest()[:16]
        count = 1 + (len(image) + 255) // 256
        out = [block(0, count, pid, m, transport_flags=1, aes_id=label)]
        for index, offset in enumerate(range(0, len(image), 256)):
            plain = image[offset:offset + 256]
            nonce = os.urandom(12)
            address = BASE + offset
            aad = (b"SUF2-CHUNK-AEAD\0" + pid + struct.pack("<I", 1) + label +
                   struct.pack("<IIII", count, index, address, len(plain)))
            encrypted = AESGCM(key).encrypt(nonce, plain, aad)
            out.append(block(index + 1, count, pid, encrypted[:-16], target=address,
                             useful=len(plain), transport_flags=1, aes_id=label,
                             nonce=nonce, tag=encrypted[-16:]))
        return out

    def test_encrypted_install_at_block_and_sector_boundaries(self):
        key, label = AESGCM.generate_key(bit_length=256), os.urandom(16)
        output = os.path.join(self.tmp.name, "installed.bin")
        for size in (1, 15, 16, 17, 255, 256, 257, 4095, 4096, 4097, 8193):
            with self.subTest(size=size):
                image = os.urandom(size)
                package = self.encrypted_package(image, key, label)
                r = self.run_stream(list(reversed(package)), aes_keys=[(label, key)],
                                    extra=["--require-encryption", "--installed-out", output])
                self.assert_ok(r)
                self.assertEqual((r["install"], r["meta"]), ("OK", "COMMITTED"))
                self.assertTrue(r["staging_unchanged"])
                self.assertEqual(Path(output).read_bytes(), image)

    def test_encrypted_failures_never_modify_metadata_or_application(self):
        key, label = AESGCM.generate_key(bit_length=256), os.urandom(16)
        package = self.encrypted_package(self.image, key, label)
        cases = [
            (package, [], "NO_DECRYPTION_KEY"),
            (package, [(os.urandom(16), key)], "NO_DECRYPTION_KEY"),
            (package, [(label, AESGCM.generate_key(bit_length=256))], "GCM_TAG"),
        ]
        for offset in (84, 100):
            bad = bytearray(package[1])
            bad[offset] ^= 1
            cases.append(([package[0], bytes(bad), *package[2:]], [(label, key)], "GCM_TAG"))
        wrong_digest = self.encrypted_package(self.image, key, label, bytes(32))
        cases.append((wrong_digest, [(label, key)], "PLAINTEXT_DIGEST"))
        for sectors, keys, cause in cases:
            with self.subTest(cause=cause):
                r = self.run_stream(sectors, aes_keys=keys)
                self.assert_rejected(r, cause)
                self.assertEqual(r["mutations"], 0)
                self.assertNotEqual(r["meta"], "COMMITTED")
                self.assertTrue(r["staging_unchanged"])

    def test_encrypted_target_address_is_bound_before_manifest_arrival(self):
        key, label = AESGCM.generate_key(bit_length=256), os.urandom(16)
        package = self.encrypted_package(self.image, key, label)
        bad = bytearray(package[1])
        struct.pack_into("<I", bad, 12, BASE + 256)
        result = self.run_stream([bytes(bad)], aes_keys=[(label, key)], extra=["--base", hex(BASE + 256)])
        self.assert_failed(result, "GCM_TAG")

    def test_reencrypted_duplicate_conflicts_even_when_plaintext_matches(self):
        key, label = AESGCM.generate_key(bit_length=256), os.urandom(16)
        package = self.encrypted_package(self.image, key, label)
        repeated = self.encrypted_package(self.image, key, label, manifest=package[0][100:356])
        self.assert_failed(self.run_stream([package[0], package[1], repeated[1]],
                                         aes_keys=[(label, key)]), "CONFLICTING_DUPLICATE")
        self.assert_ok(self.run_stream(package + [package[1]], aes_keys=[(label, key)]))

    def test_transport_encryption_policy_is_enforced_before_manifest_arrives(self):
        signed = self.package()
        result = self.run_stream([signed[1]], extra=["--require-encryption"])
        self.assert_failed(result, "POLICY_ENCRYPTION_REQUIRED")
        self.assertEqual(result["reception_mutations"], 0)

    def test_bad_chunk_tag_never_writes_its_plaintext(self):
        key, label = AESGCM.generate_key(bit_length=256), os.urandom(16)
        package = self.encrypted_package(self.image, key, label)
        bad = bytearray(package[1])
        bad[84] ^= 1
        result = self.run_stream([package[0], bytes(bad)], aes_keys=[(label, key)])
        self.assert_failed(result, "GCM_TAG")
        self.assertEqual(result["reception_mutations"], 0)

    def test_encrypted_install_recovers_from_interrupted_flash_operations(self):
        key, label = AESGCM.generate_key(bit_length=256), os.urandom(16)
        image = os.urandom(5001)
        package = self.encrypted_package(image, key, label)
        output = os.path.join(self.tmp.name, "recovered.bin")
        for successful_operations in (2, 3, 4, 5, 6):
            with self.subTest(successful_operations=successful_operations):
                r = self.run_stream(package, aes_keys=[(label, key)],
                    extra=["--fail-install-after", str(successful_operations), "--installed-out", output])
                self.assertEqual((r["verify"], r["install"], r["meta"], r["retry"], r["boot"]),
                                 ("OK", "STORAGE", "PENDING", "OK", "OK"), r)
                self.assertTrue(r["staging_unchanged"])
                self.assertEqual(Path(output).read_bytes(), image)

    # ---- Boot verification (section 9.2) -----------------------------

    def test_boot_detects_modified_image(self):
        r = self.run_stream(self.package(), extra=["--tamper-installed", "999"])
        self.assertEqual((r["verify"], r["boot"]), ("OK", "PLAINTEXT_DIGEST"))

    def test_encrypted_boot_checks_installed_plaintext_without_aes_keys(self):
        key, label = AESGCM.generate_key(bit_length=256), os.urandom(16)
        package = self.encrypted_package(self.image, key, label)
        r = self.run_stream(package, aes_keys=[(label, key)], extra=["--tamper-installed", "999"])
        self.assertEqual((r["verify"], r["install"], r["boot"]), ("OK", "OK", "PLAINTEXT_DIGEST"))


class KeyProvisioning(unittest.TestCase):
    tools = Path(__file__).resolve().parents[3] / "tools" / "firmware"
    generator = Path(__file__).resolve().parents[3] / "tools" / "keys" / "generate-keys.py"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)

    def generate(self, *args):
        return subprocess.run([sys.executable, str(self.generator), "--output", str(self.folder / "local"),
                               *args], capture_output=True, text=True)

    def header(self, keys, *args):
        return subprocess.run([sys.executable, str(self.tools / "suf2_aes_keys_header.py"),
            "--output", str(self.folder / "keys.h"), *args, *(str(k) for k in keys)],
            capture_output=True, text=True)

    def write_key(self, path, label, key, test_only):
        payload = b"SUF2AES1" + bytes([int(test_only)]) + label + key
        encoded = base64.b64encode(payload).decode("ascii")
        lines = "\n".join(encoded[i:i + 64] for i in range(0, len(encoded), 64))
        path.write_text(f"-----BEGIN SUF2 AES-256 KEY-----\n{lines}\n"
                        "-----END SUF2 AES-256 KEY-----\n")

    def test_generated_keys_are_private_and_refuse_overwrite(self):
        self.assertEqual(self.generate().returncode, 0)
        local = self.folder / "local"
        self.assertEqual(local.stat().st_mode & 0o777, 0o700)
        originals = {p.name: p.read_bytes() for p in local.iterdir()}
        self.assertEqual(len(originals), 3)
        for p in local.iterdir():
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(self.generate().returncode, 0)
        self.assertEqual(originals, {p.name: p.read_bytes() for p in local.iterdir()})
        key = local / "encryption-key.pem"
        self.assertEqual(self.header([key]).returncode, 0)
        self.assertEqual((self.folder / "keys.h").stat().st_mode & 0o777, 0o600)
        key.unlink()
        self.assertEqual(self.generate("--aes-only").returncode, 0)
        for name in ("signing-private.pem", "signing-public.pem"):
            self.assertEqual((local / name).read_bytes(), originals[name])

    def test_header_rejects_invalid_duplicate_and_production_test_keys(self):
        label, secret = os.urandom(16), os.urandom(32)
        key = self.folder / "key.pem"
        self.write_key(key, label, secret, True)
        self.assertNotEqual(self.header([key], "--production").returncode, 0)
        self.write_key(key, label, secret, False)
        self.assertEqual(self.header([key], "--production").returncode, 0)
        self.assertNotEqual(self.header([key], "--production", "--forbid-dir", str(self.folder)).returncode, 0)
        self.assertNotEqual(self.header([key, key]).returncode, 0)
        other = self.folder / "other.pem"
        self.write_key(other, os.urandom(16), secret, False)
        self.assertNotEqual(self.header([key, other]).returncode, 0)
        invalid_payloads = [
            b"SUF2AES1\x00" + bytes(16) + secret,
            b"SUF2AES1\x02" + label + secret,
            b"SUF2AES0\x00" + label + secret,
            b"SUF2AES1\x00" + label + secret[:-1],
        ]
        for payload in invalid_payloads:
            encoded = base64.b64encode(payload).decode("ascii")
            lines = "\n".join(encoded[i:i + 64] for i in range(0, len(encoded), 64))
            key.write_text(f"-----BEGIN SUF2 AES-256 KEY-----\n{lines}\n"
                           "-----END SUF2 AES-256 KEY-----\n")
            self.assertNotEqual(self.header([key]).returncode, 0)
        key.write_text("-----BEGIN SUF2 AES-256 KEY-----\n?\n"
                       "-----END SUF2 AES-256 KEY-----\n")
        self.assertNotEqual(self.header([key]).returncode, 0)
        key.write_text('{"kty":"oct","kty":"oct"}')
        self.assertNotEqual(self.header([key]).returncode, 0)

if __name__ == "__main__":
    if not HARNESS:
        sys.exit("usage: test_suf2_core.py PATH_TO_suf2_harness")
    unittest.main()
