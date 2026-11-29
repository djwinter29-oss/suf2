"""Loader storage tests: install, tamper and power loss on simulated flash.

Runs sim_loader, which links the real RP2 flash_store.c and msc_disk.c.
Packages come from the host Python packer, the same tool users run.
"""

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "tools" / "firmware"))
from suf2_region_pack import build_package  # noqa: E402

SIM = os.environ.get("SUF2_SIM_LOADER", "")
PRODUCT = "SUF2SIM"
FAMILY = 0xE48BFF56
APP_BASE = 0x10011000
APP_OFFSET, META_OFFSET, SLOT, MAX_IMAGE = 0x11000, 0x10000, 0x1EF000, 0x100000


def pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def point(key):
    return key.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint).hex()


def package(key, regions, product=PRODUCT, family=FAMILY, key_id=1):
    return build_package(regions, pem(key), product=product, key_id=key_id, family=family,
                         security_version=0, timestamp=1_700_000_000, creator="sim")[0]


@unittest.skipUnless(SIM, "set SUF2_SIM_LOADER to the sim_loader binary")
class LoaderSim(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.tmp = tempfile.mkdtemp()
        cls.old_image = bytes((i * 7) & 0xFF for i in range(20_000))
        cls.new_image = os.urandom(9_001)
        cls.big_image = os.urandom(70_001)
        cls.old = cls.write("old.suf2", package(cls.key, [(APP_BASE, cls.old_image)]))
        cls.new = cls.write("new.suf2", package(cls.key, [(APP_BASE, cls.new_image)]))
        cls.big = cls.write("big.suf2", package(cls.key, [(APP_BASE, cls.big_image)]))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    @classmethod
    def write(cls, name, data):
        path = os.path.join(cls.tmp, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def setUp(self):
        self.flash = os.path.join(self.tmp, f"{self.id()}.flash")
        if os.path.exists(self.flash):
            os.remove(self.flash)

    def sim(self, *args, power_cut=None, cut_style="half"):
        cmd = [SIM, "--flash", self.flash, "--product", PRODUCT, "--family", str(FAMILY),
               "--key", f"1:{point(self.key)}"]
        if power_cut is not None:
            cmd += ["--power-cut", str(power_cut), "--cut-style", cut_style]
        out = subprocess.run(cmd + list(args), check=True, capture_output=True, text=True).stdout
        return json.loads(out)

    def flash_bytes(self, offset, length):
        with open(self.flash, "rb") as f:
            f.seek(offset)
            return f.read(length)

    def install(self, path):
        result = self.sim("copy", path)
        self.assertEqual(result.get("commit"), "OK", result)
        return result

    def test_install_then_boot(self):
        self.install(self.big)
        self.assertEqual(self.sim("boot"), {"meta": "COMMITTED", "boot": "OK"})
        self.assertEqual(self.flash_bytes(APP_OFFSET, len(self.big_image)), self.big_image)

    def test_journal_and_commit_layout(self):
        self.install(self.new)
        with open(self.new, "rb") as f:
            blocks = [f.read(512) for _ in range(os.path.getsize(self.new) // 512)]
        manifest = b"".join(b[76:76 + struct.unpack_from("<I", b, 32)[0]]
                            for b in blocks if struct.unpack_from("<I", b, 36)[0] in (10, 11))
        journal = self.flash_bytes(META_OFFSET, 12 + 280 + 4)
        magic, version, length = struct.unpack_from("<III", journal)
        self.assertEqual((magic, version, length), (0x4C4A3253, 2, len(manifest)))
        self.assertEqual(journal[12:12 + length], manifest)
        commit = self.flash_bytes(META_OFFSET + 4096 - 256, 24)
        magic, package_id, check = struct.unpack("<I16sI", commit)
        self.assertEqual((magic, check), (0x4B4F3253, 0xB4B0CDAC))
        self.assertEqual(package_id, hashlib.sha256(manifest).digest()[:16])

    def test_tampered_app_does_not_boot(self):
        self.install(self.new)
        with open(self.flash, "r+b") as f:
            f.seek(APP_OFFSET + 1234)
            byte = f.read(1)
            f.seek(APP_OFFSET + 1234)
            f.write(bytes([byte[0] ^ 1]))
        self.assertEqual(self.sim("boot")["boot"], "PLAINTEXT_DIGEST")

    def test_receiving_a_package_removes_the_old_application(self):
        self.install(self.old)
        # The first block invalidates the retained manifest even if the rest never arrives.
        with open(self.new, "rb") as f:
            partial = self.write("partial.suf2", f.read(512 * 3))
        result = self.sim("copy", partial)
        self.assertNotEqual(result["state"], 2, result)
        self.assertEqual(self.sim("boot"), {"meta": "EMPTY"})

    def test_rejected_package_never_commits(self):
        other = ec.generate_private_key(ec.SECP256R1())
        cases = {
            "wrong-key": (package(other, [(APP_BASE, self.new_image)]), "SIGNATURE"),
            "wrong-base": (package(self.key, [(APP_BASE - 0x1000, self.new_image)]), "POLICY_ADDRESS"),
            "wrong-product": (package(self.key, [(APP_BASE, self.new_image)], product="OTHER"), "POLICY_PRODUCT"),
            "unaligned": (package(self.key, [(APP_BASE, self.new_image), (APP_BASE + 0x2800, self.new_image)]),
                          "POLICY_ADDRESS"),
            "too-big": (package(self.key, [(APP_BASE, bytes(MAX_IMAGE + 256))]), "POLICY_ADDRESS"),
        }
        for name, (data, cause) in cases.items():
            with self.subTest(name):
                if os.path.exists(self.flash):
                    os.remove(self.flash)
                self.install(self.old)
                result = self.sim("copy", self.write(f"{name}.suf2", data))
                self.assertIn(cause, (result.get("verify"), result.get("error")), result)
                self.assertNotIn("commit", result)
                # Rejected before the first write the old app survives; otherwise it is gone.
                boot = self.sim("boot")
                self.assertIn(boot, ({"meta": "EMPTY"}, {"meta": "COMMITTED", "boot": "OK"}))

    def test_foreign_family_is_ignored(self):
        foreign = self.write("foreign.suf2", package(self.key, [(APP_BASE, self.new_image)], family=0x1234))
        result = self.sim("copy", foreign)
        self.assertEqual(result["state"], 0, result)
        self.assertEqual(self.sim("boot"), {"meta": "EMPTY"})

    def test_power_cut_at_every_flash_operation(self):
        total = self.install(self.new)["ops"]
        self.assertGreater(total, 10)
        for cut, style in [(c, st) for st in ("half", "clean") for c in range(1, total + 1)]:
            with self.subTest(cut=cut, style=style):
                if os.path.exists(self.flash):
                    os.remove(self.flash)
                self.install(self.old)
                self.assertEqual(self.sim("copy", self.new, power_cut=cut, cut_style=style)["result"], "POWER_CUT")
                boot = self.sim("boot")
                if boot["meta"] == "EMPTY":
                    # Interrupted before the journal: update mode, then copy again.
                    self.assertLess(cut, total)
                    self.install(self.new)
                    boot = self.sim("boot")
                    self.assertEqual(boot, {"meta": "COMMITTED", "boot": "OK"})
                elif boot["meta"] == "PENDING":
                    self.assertEqual(boot, {"meta": "PENDING", "resume": "OK", "meta_after": "COMMITTED",
                                            "boot": "OK"})
                else:
                    self.assertEqual(boot, {"meta": "COMMITTED", "boot": "OK"})
                    if cut == 1 and style == "clean":
                        # Nothing was touched: the old package is still installed.
                        self.assertEqual(self.flash_bytes(APP_OFFSET, len(self.old_image)), self.old_image)
                        continue
                self.assertEqual(self.flash_bytes(APP_OFFSET, len(self.new_image)), self.new_image)

    def test_power_cut_between_journal_and_commit_resumes(self):
        total = self.install(self.new)["ops"]
        os.remove(self.flash)
        self.sim("copy", self.new, power_cut=total, cut_style="clean")
        self.assertEqual(self.sim("boot", power_cut=1, cut_style="clean"),
                         {"meta": "PENDING", "resume": "POWER_CUT"})
        self.assertEqual(self.sim("boot"), {"meta": "PENDING", "resume": "OK", "meta_after": "COMMITTED",
                                            "boot": "OK"})

    def test_drive_is_a_valid_fat16_volume(self):
        disk = os.path.join(self.tmp, "disk.img")
        self.sim("disk", disk)
        if shutil.which("fsck.fat"):
            subprocess.run(["fsck.fat", "-n", disk], check=True, capture_output=True)
        with open(disk, "rb") as f:
            boot = f.read(512)
            self.assertEqual(boot[54:62], b"FAT16   ")
            bps, spc, reserved, fats, root_entries = struct.unpack_from("<HBHBH", boot, 11)
            fat_sectors = struct.unpack_from("<H", boot, 22)[0]
            root = (reserved + fats * fat_sectors) * bps
            f.seek(root)
            entries = [f.read(32) for _ in range(3)]
            names = [e[:11] for e in entries]
            self.assertEqual(names, [b"SUF2BOOT   ", b"SUF2INFOTXT", b"STATUS  TXT"])
            data = root + root_entries * 32
            size = struct.unpack_from("<I", entries[1], 28)[0]
            f.seek(data)
            self.assertEqual(f.read(size), b"SUF2 loader simulation\r\n")


if __name__ == "__main__":
    unittest.main()
