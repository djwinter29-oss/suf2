#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Cross-check host packers with OpenSSL and an optional C verifier.

The default preserves CLI-only checks. --dashboard adds the browser core under
Node to the same generated input corpus and independent package assertions.
"""
import argparse
import base64
import hashlib
import json
import os
import platform
from datetime import datetime, timezone
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = Path(__file__).resolve().parents[2]
DLL = ROOT / "host/dotnet/src/Suf2.App/bin/Release/net10.0/suf2.dll"
ORDER = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)


def command(*args):
    return subprocess.run(args, capture_output=True, check=True)


def hex_record(address, kind, data=b""):
    record = bytes([len(data)]) + address.to_bytes(2, "big") + bytes([kind]) + data
    return ":" + (record + bytes([-sum(record) & 255])).hex().upper() + "\n"


def elf(bits, segments):
    header_size, ph_size = (52, 32) if bits == 32 else (64, 56)
    header = bytearray(header_size)
    header[:7] = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1, 1])
    struct.pack_into("<HHI", header, 16, 2, 3 if bits == 32 else 62, 1)
    struct.pack_into("<I" if bits == 32 else "<Q", header, 28 if bits == 32 else 32, header_size)
    struct.pack_into("<HHH", header, 40 if bits == 32 else 52, header_size, ph_size, len(segments))
    offset = header_size + ph_size * len(segments)
    program_headers, payload = bytearray(), bytearray()
    for address, data, bss in segments:
        if bits == 32:
            ph = struct.pack("<IIIIIIII", 1, offset, address + 4096, address, len(data),
                             len(data) + bss, 5, 1)
        else:
            ph = struct.pack("<IIQQQQQQ", 1, 5, offset, address + 4096, address, len(data),
                             len(data) + bss, 1)
        program_headers.extend(ph)
        payload.extend(data)
        offset += len(data)
    return header + program_headers + payload


def uf2(segments, flags=0x2000, family=0xE48BFF56, magic0=0x0A324655):
    return b"".join(
        struct.pack("<8I", magic0, 0x9E5D5157, flags, address, len(data), index,
                    len(segments), family)
        + data + bytes(476 - len(data)) + struct.pack("<I", 0x0AB16F30)
        for index, (address, data) in enumerate(segments))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", type=Path, help="optional native verifier built for at least eight regions")
    parser.add_argument("--dashboard", action="store_true", help="require Node and test the dashboard core too")
    parser.add_argument("--report", type=Path, help="write JSON results, including failures, to this path")
    options = parser.parse_args()
    verifier = options.verifier
    if verifier is not None:
        verifier = verifier.resolve()
    if not DLL.is_file():
        raise SystemExit("Build first: dotnet build host/dotnet/suf2.slnx -c Release")
    if options.dashboard and shutil.which("node") is None:
        parser.error("--dashboard requires Node.js; the dashboard must not be silently skipped")
    work = ROOT / "build/cli-interop" / uuid.uuid4().hex
    work.mkdir(parents=True, mode=0o700)
    checks = 0
    syntax_checks = 0
    report = {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "commit": command("git", "-C", str(ROOT), "rev-parse", "HEAD").stdout.decode().strip(),
        "worktree_dirty": bool(command("git", "-C", str(ROOT), "status", "--porcelain").stdout),
        "platform": platform.platform(),
        "runtimes": {
            "python": sys.version.split()[0],
            "dotnet": command("dotnet", "--version").stdout.decode().strip(),
            "openssl": command("openssl", "version").stdout.decode().strip(),
            "node": command("node", "--version").stdout.decode().strip() if options.dashboard else None,
        },
        "cli_syntax": "Not run", "key_generation": "Not run",
        "native_verifier": str(verifier) if verifier else None,
        "cases": [], "result": "Fail",
    }
    try:
        key = work / "private.pem"
        command("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-out", str(key))
        key.chmod(0o600)
        public = work / "public.pem"
        command("openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public))
        point = command("openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER").stdout[-65:]
        assert len(point) == 65 and point[0] == 4
        master = bytes(range(32))
        master_path = work / "master.pem"
        master_path.write_text("-----BEGIN SUF2 AES-256 MASTER KEY-----\n"
                              + base64.b64encode(b"SUF2KMR1\1" + master).decode("ascii")
                              + "\n-----END SUF2 AES-256 MASTER KEY-----\n")
        master_path.chmod(0o600)
        master_raw = work / "master.raw"
        master_raw.write_bytes(master)
        master_raw.chmod(0o600)
        environment = dict(os.environ, PYTHONPATH=str(ROOT / "host/python/src"))

        def syntax(args, code, message=None, *, compare_stdout=True):
            nonlocal syntax_checks
            syntax_checks += 1
            dotnet = subprocess.run(["dotnet", str(DLL), *args], cwd=work,
                                    capture_output=True, text=True)
            python = subprocess.run([sys.executable, "-m", "suf2", *args], env=environment,
                                    cwd=work, capture_output=True, text=True)
            io_error_prefixes = (
                "Error: Cannot read input/keys or create output",
                "Error: Could not find file ",
                "Error: Access to the path ",
            )
            equivalent_io_errors = (
                message == "Cannot read input/keys"
                and dotnet.stderr.startswith(io_error_prefixes)
                and python.stderr.startswith(io_error_prefixes)
            )
            assert dotnet.returncode == python.returncode, (args, dotnet, python)
            if compare_stdout:
                assert dotnet.stdout == python.stdout, (args, dotnet, python)
            assert dotnet.stderr == python.stderr or equivalent_io_errors, (args, dotnet, python)
            assert dotnet.returncode == code, (args, dotnet)
            if message is not None:
                assert dotnet.stdout == "" and (message in dotnet.stderr or equivalent_io_errors), (
                    args, dotnet)
                assert message in python.stderr or equivalent_io_errors, (args, python)
            return dotnet.stdout, python.stdout

        dotnet_help, python_help = syntax(["--help"], 0, compare_stdout=False)
        assert "Usage:" in dotnet_help and "Usage:" in python_help
        for args in (["-h"], ["pack", "--help"], ["pack", "-h"], ["--cli"],
                     ["--cli", "--help"], ["--cli", "-h"], ["--cli", "pack", "--help"],
                     ["--cli", "pack", "-h"], ["keygen", "--help"], ["keygen", "-h"],
                     ["--cli", "keygen", "--help"], ["--cli", "keygen", "-h"]):
            alias_dotnet_help, alias_python_help = syntax(args, 0, compare_stdout=False)
            assert alias_dotnet_help == dotnet_help
            assert alias_python_help == python_help
        assert dotnet_help.endswith("\n") and not dotnet_help.endswith("\n\n")
        assert python_help.endswith("\n") and not python_help.endswith("\n\n")
        python_empty = subprocess.run([sys.executable, "-m", "suf2"], env=environment,
                                      capture_output=True, text=True)
        assert (python_empty.returncode, python_empty.stdout, python_empty.stderr) == (
            0, python_help, "")
        required = ["--input", str(work / "missing.bin"), "--output", str(work / "syntax.suf2"),
                    "--key", str(work / "missing.pem"),
                    "--product", "EXAMPLE", "--key-id", "1", "--family", "0", "--base", "0"]
        argument_cases = [
            (["pack"], "Missing --input."),
            (["pack", "--input", "firmware.bin"], "Missing --output."),
            (["pack", "--encrypt", "unknown"], "--encrypt must be none, firmware or all."),
            (["unpack"], "Expected 'pack'"),
            (["--cli", "--cli"], "Expected 'pack'"),
            (["pack", "--input"], "Unknown, duplicate or incomplete option"),
            (["pack", "--input=firmware.bin"], "Unknown, duplicate or incomplete option"),
            (["pack", "--INPUT", "firmware.bin"], "Unknown, duplicate or incomplete option"),
            (["keygen"], "Missing --output."),
            (["keygen", "--output", ""], "Missing --output."),
            (["keygen", "--output", " \t "], "Missing --output."),
            (["keygen", "--output"], "Unknown, duplicate or incomplete option"),
            (["keygen", "--output=x"], "Unknown, duplicate or incomplete option"),
            (["keygen", "--output", "unused", "--output", "other"], "Unknown, duplicate or incomplete option"),
            (["keygen", "--output", "unused", "--master-only", "--master-only"],
             "Unknown, duplicate or incomplete option"),
            (["keygen", "--output", "unused", "--signing-only", "--master-only"],
             "Use only one of --signing-only and --master-only."),
            (["keygen", "--output", "unused", "--aes-only"], "Unknown, duplicate or incomplete option"),
        ]
        for index in range(0, len(required), 2):
            argument_cases.append((["pack", *required[:index], *required[index + 2:]],
                                   f"Missing {required[index]}"))
        for name in ("--input", "--output", "--key"):
            changed = required.copy()
            changed[changed.index(name) + 1] = " \t "
            argument_cases.append((["pack", *changed], f"Missing {name}."))
        argument_cases.append((["pack", *required, "--encrypt", "all",
                                "--master-key", " \t ", "--master-key-id", "1"],
                               "Missing --master-key."))
        changed = required.copy()
        changed[changed.index("--key-id") + 1] = "0"
        changed[changed.index("--family") + 1] = "invalid"
        argument_cases.append((["pack", *changed], "Invalid family value."))
        for name, value in (
                ("--input", "other.bin"), ("--unknown", "x"), ("--product-id", "00" * 16),
                ("--salt", "00" * 16), ("--nonce", "00" * 12),
                ("--creator", "x" * 16), ("--creator", "bad\nname"),
                ("--timestamp", str(1 << 64)), ("--security-version", "-1"),
                ("--security-version", str(1 << 32)), ("--fill", "256"),
                ("--fill", "255"), ("--end", "4096"),
                ("--encrypt", "unknown"), ("--encrypt", "all"), ("--master-key", "master.pem")):
            argument_cases.append((["pack", *required, name, value], "Error: "))
        for name, value in (("--product", "x" * 13), ("--product", "\u00e9"), ("--key-id", "0"),
                            ("--key-id", str(1 << 32)), ("--family", "-1"),
                            ("--family", "1" * 5000), ("--family", "0x" + "f" * 5000),
                            ("--base", str(1 << 32))):
            changed = required.copy()
            changed[changed.index(name) + 1] = value
            argument_cases.append((["pack", *changed], "Error: "))
        for args, message in argument_cases:
            for prefix in ([], ["--cli"]):
                syntax([*prefix, *args], 1, message)
        for value in ("0" * 5000 + "1", "0x" + "0" * 5000 + "1"):
            changed = required.copy()
            changed[changed.index("--family") + 1] = value
            syntax(["pack", *changed], 1, "Cannot read input/keys")
        report["cli_syntax"] = "Pass"

        def pack(name, data, expected=None, base="0x1000", extra=(), signing_key=key,
                 mode="none", product="EXAMPLE", key_id=1, family=0x12345678,
                 security_version=0, timestamp=0, creator="", explicit_cli=False,
                 master_key_id=2, omit_defaults=False, case_id=None, master_key=None):
            nonlocal checks
            checks += 1
            source, output = work / name, work / f"{checks}.suf2"
            source.write_bytes(data)
            selected_master = master_path if master_key is None else master_key
            entry = {
                "id": case_id or f"{name}:{mode}",
                "input_sha256": hashlib.sha256(data).hexdigest(),
                "input_bytes": len(data), "encryption": mode,
                "expected": "reject" if expected is None else "accept",
                "results": {producer: {"status": "Not run"} for producer in ("dotnet", "python", "dashboard")},
            }
            report["cases"].append(entry)
            args = ["dotnet", str(DLL), "pack", "--input", str(source), "--output", str(output),
                    "--key", str(signing_key), "--product", product, "--key-id", str(key_id),
                    "--family", str(family), "--base", base]
            if not omit_defaults:
                args += ["--security-version", str(security_version), "--timestamp", str(timestamp),
                         "--creator", creator, "--encrypt", mode]
            args += extra
            if explicit_cli:
                args.insert(2, "--cli")
            if mode != "none":
                args += ["--master-key", str(selected_master), "--master-key-id", str(master_key_id)]
            result = subprocess.run(args, capture_output=True)
            python_output = work / f"{checks}-python.suf2"
            python_args = [sys.executable, "-m", "suf2", *args[2:]]
            python_args[python_args.index("--output") + 1] = str(python_output)
            python_result = subprocess.run(python_args, env=environment, capture_output=True)
            candidates = [("dotnet", result, output), ("python", python_result, python_output)]
            reason = None
            if not options.dashboard:
                reason = "Dashboard not requested; use --dashboard for a three-producer run."
                entry["results"]["dashboard"]["status"] = "Not run"
            elif name in ("wrong-base.hex", "wrong-base.uf2"):
                reason = "The dashboard sparse-input path infers base; this case tests a CLI explicit-base constraint."
                entry["results"]["dashboard"]["status"] = "N/A"
            elif explicit_cli or omit_defaults:
                reason = "CLI entry-point/default-argument behavior is not a dashboard-core feature."
                entry["results"]["dashboard"]["status"] = "N/A"
            if reason:
                entry["results"]["dashboard"]["reason"] = reason
            else:
                dashboard_output = work / f"{checks}-dashboard.suf2"
                request = {
                    "input": str(source), "output": str(dashboard_output), "base": int(base, 0),
                    "product": product, "keyId": key_id, "family": family,
                    "securityVersion": security_version, "timestamp": str(timestamp), "creator": creator,
                    "signingKey": str(signing_key), "masterKey": str(selected_master),
                    "masterKeyId": master_key_id, "mode": mode,
                }
                for flag, value in zip(extra[::2], extra[1::2]):
                    assert flag in ("--end", "--fill"), f"Unmapped dashboard option: {flag}"
                    request[flag[2:]] = int(value, 0)
                dashboard_result = subprocess.run(
                    ["node", str(ROOT / "tests/host/dashboard_adapter.mjs")],
                    input=json.dumps(request).encode(), capture_output=True)
                candidates.append(("dashboard", dashboard_result, dashboard_output))
            if expected is None:
                for producer, failed, path in candidates:
                    entry["results"][producer]["status"] = "Fail"
                    assert failed.returncode != 0 and failed.stderr.startswith(b"Error:"), failed
                    assert b"BEGIN PRIVATE KEY" not in failed.stderr and b"\n    at " not in failed.stderr
                    assert not path.exists()
                    entry["results"][producer]["status"] = "Pass"
                return
            assert result.returncode == 0, result.stderr.decode()
            assert python_result.returncode == 0, python_result.stderr.decode()
            assert result.stdout == python_result.stdout and result.stderr == python_result.stderr == b""
            regions = [(int(base, 0), expected)] if isinstance(expected, bytes) else expected
            unsigned = b"SUF2" + product.encode("ascii").ljust(12, b"\0")
            unsigned += struct.pack("<IIQ", key_id, len(regions), timestamp)
            unsigned += creator.encode("ascii").ljust(16, b"\0") + struct.pack("<II", security_version, family)
            for address, content in regions:
                unsigned += struct.pack("<II", address, len(content)) + hashlib.sha256(content).digest()
            manifest_length = len(unsigned) + 64
            layout = [(10, offset, min(432, manifest_length - offset), None)
                      for offset in range(0, manifest_length, 432)]
            layout += [(8, address + offset, len(content[offset:offset + 256]), content[offset:offset + 256])
                       for address, content in regions for offset in range(0, len(content), 256)]

            def der_integer(value):
                encoded = value.to_bytes((value.bit_length() + 7) // 8, "big")
                if encoded[0] & 128:
                    encoded = b"\0" + encoded
                return b"\x02" + bytes([len(encoded)]) + encoded

            for producer, produced, path in candidates:
                entry["results"][producer]["status"] = "Fail"
                assert produced.returncode == 0, (entry["id"], producer, produced.stderr.decode())
                assert produced.stderr == b"", (entry["id"], producer, produced.stderr.decode())
                package = path.read_bytes()
                assert len(package) == len(layout) * 512
                manifest = bytearray()
                package_salt = None
                aes = None
                for index, (kind, address, useful, plaintext) in enumerate(layout):
                    block = package[index * 512:(index + 1) * 512]
                    encrypted = mode == "all" or mode == "firmware" and kind == 8
                    flags = kind + int(encrypted)
                    assert struct.unpack_from("<11I", block) == (
                        0x32465553, 0x9E5D5157, 0x2001, address,
                        4 * ((44 + useful + 3) // 4), index, len(layout), family,
                        useful, flags, master_key_id if encrypted else 0)
                    assert block[76 + useful:508] == bytes(432 - useful)
                    assert struct.unpack_from("<I", block, 508)[0] == 0x0AB16F30
                    content = block[76:76 + useful]
                    if encrypted:
                        if package_salt is None:
                            package_salt = block[44:60]
                            aes = AESGCM(HKDF(hashes.SHA256(), 32, package_salt,
                                              b"SUF2-PACKAGE-AEAD-v1").derive(master))
                        assert block[44:60] == package_salt
                        aad = b"SUF2-PACKAGE-BLOCK-AEAD\0" + struct.pack(
                            "<7I", family, flags, master_key_id, len(layout), index, address, useful) + package_salt
                        content = aes.decrypt(struct.pack("<I", index) + bytes(8),
                                              content + block[60:76], aad)
                    else:
                        assert block[40:76] == bytes(36)
                    if kind == 10:
                        assert address == len(manifest)
                        manifest.extend(content)
                    else:
                        assert content == plaintext
                assert manifest[:-64] == unsigned
                r, s = (int.from_bytes(manifest[start:start + 32], "big")
                        for start in (len(manifest) - 64, len(manifest) - 32))
                assert 1 <= r < ORDER and 1 <= s <= ORDER // 2
                integers = der_integer(r) + der_integer(s)
                signature, signed = work / "signature.der", work / "signed.bin"
                signature.write_bytes(b"\x30" + bytes([len(integers)]) + integers)
                signed.write_bytes(b"SUF2-REGION-MANIFEST\0" + manifest[:-64])
                command("openssl", "dgst", "-sha256", "-verify", str(public),
                        "-signature", str(signature), str(signed))
                if verifier is not None:
                    span = regions[-1][0] + len(regions[-1][1]) - regions[0][0]
                    verified = command(str(verifier), "--stream", str(path), "--product", product,
                                       "--family", str(family), "--base", base, "--max-size", str(span),
                                       "--key", f"{key_id}:{point.hex()}",
                                       "--master-file", f"{master_key_id}:{master_raw}")
                    assert b'"verify":"OK"' in verified.stdout.replace(b" ", b"")
                if producer != "dashboard":
                    invocation = args if producer == "dotnet" else python_args
                    again = subprocess.run(invocation, env=environment, capture_output=True)
                    assert again.returncode != 0 and path.read_bytes() == package, (
                        entry["id"], producer, "Existing output was not preserved")
                if mode != "none":
                    fresh_path = work / f"{checks}-{producer}-fresh.suf2"
                    if producer == "dashboard":
                        fresh_request = dict(request, output=str(fresh_path))
                        fresh = subprocess.run(
                            ["node", str(ROOT / "tests/host/dashboard_adapter.mjs")],
                            input=json.dumps(fresh_request).encode(), capture_output=True)
                    else:
                        fresh_args = (args if producer == "dotnet" else python_args).copy()
                        fresh_args[fresh_args.index("--output") + 1] = str(fresh_path)
                        fresh = subprocess.run(
                            fresh_args, env=environment if producer == "python" else None,
                            capture_output=True)
                    assert fresh.returncode == 0 and fresh.stderr == b"", (
                        entry["id"], producer, fresh.stderr.decode())
                    fresh_package = fresh_path.read_bytes()
                    assert len(fresh_package) == len(package)
                    fresh_salts = set()
                    fresh_invocations = set()
                    fresh_aes = None
                    fresh_manifest = bytearray()
                    for index, (kind, address, useful, plaintext) in enumerate(layout):
                        block = fresh_package[index * 512:(index + 1) * 512]
                        encrypted = mode == "all" or mode == "firmware" and kind == 8
                        flags = kind + int(encrypted)
                        assert struct.unpack_from("<11I", block) == (
                            0x32465553, 0x9E5D5157, 0x2001, address,
                            4 * ((44 + useful + 3) // 4), index, len(layout), family,
                            useful, flags, master_key_id if encrypted else 0)
                        content = block[76:76 + useful]
                        if encrypted:
                            salt = block[44:60]
                            fresh_salts.add(salt)
                            nonce = struct.pack("<I", index) + bytes(8)
                            fresh_invocations.add((salt, nonce))
                            if fresh_aes is None:
                                fresh_aes = AESGCM(HKDF(
                                    hashes.SHA256(), 32, salt,
                                    b"SUF2-PACKAGE-AEAD-v1").derive(master))
                            aad = b"SUF2-PACKAGE-BLOCK-AEAD\0" + struct.pack(
                                "<7I", family, flags, master_key_id, len(layout), index,
                                address, useful) + salt
                            content = fresh_aes.decrypt(
                                nonce, content + block[60:76], aad)
                        else:
                            assert block[40:76] == bytes(36)
                        if kind == 10:
                            assert address == len(fresh_manifest)
                            fresh_manifest.extend(content)
                        else:
                            assert content == plaintext
                    assert len(fresh_salts) == 1 and len(fresh_invocations) == sum(
                        mode == "all" or kind == 8 for kind, _, _, _ in layout)
                    assert fresh_manifest[:-64] == unsigned
                    assert fresh_salts != {package_salt}, (
                        entry["id"], producer, "Encrypted rebuild reused its salt")
                entry["results"][producer]["status"] = "Pass"

        image = bytes(range(256)) + b"\x42"
        pack("image.bin", image, image)
        pack("defaults.bin", image, image, omit_defaults=True)
        for key_id in (1, 10, 11, 0xFFFFFFFF):
            pack(f"key-id-{key_id}.bin", image, image, mode="all",
                 key_id=key_id, master_key_id=key_id)
        pack(" path with spaces.bin", image, image, product="--PRODUCT", creator="--builder")
        pack("empty.bin", b"")
        pack("overflow.bin", b"ab", base="0xffffffff")
        pack("last.bin", b"x", b"x", base="0xffffffff", extra=("--end", "0x100000000", "--fill", "0"))
        pack("discard.bin", image, extra=("--end", "0x1100", "--fill", "0xff"))
        pack("tail.bin", b"ab", b"ab\xff\xff", extra=("--end", "0x1004", "--fill", "0xff"))
        pack("gap.bin", b"ab", extra=("--end", "0x1004"))
        pack("fill-only.bin", b"ab", extra=("--fill", "0xff"))
        pack("wrong-base.hex", (hex_record(0x1001, 0, b"ab") + hex_record(0, 1)).encode())
        pack("large.bin", bytes(16 * 1024 * 1024 + 1))
        pack("contiguous.uf2", uf2([(0x1004, b"efgh"), (0x1000, b"abcd")]), b"abcdefgh")
        pack("sparse.uf2", uf2([(0x1000, b"abcd"), (0x1008, b"efgh")], flags=0),
             [(0x1000, b"abcd"), (0x1008, b"efgh")])
        pack("overlap.uf2", uf2([(0x1000, b"abcdefgh"), (0x1004, b"wxyz")]))
        pack("wrong-base.uf2", uf2([(0x1004, b"abcd")]))
        pack("unaligned.uf2", uf2([(0x1000, b"abc")]))
        pack("flags.uf2", uf2([(0x1000, b"abcd")], flags=0x4000))
        pack("suf2-input.uf2", uf2([(0x1000, b"abcd")], family=0x1E0424ED))
        pack("truncated.uf2", uf2([(0x1000, b"abcd")])[:-1])
        pack("encrypted.uf2", uf2([(0x1000, b"abcd"), (0x1008, b"efgh")]),
             [(0x1000, b"abcd"), (0x1008, b"efgh")], mode="all")
        eof = hex_record(0, 1)
        contiguous = (hex_record(0, 2, b"\x01\x00") + hex_record(0, 0, b"ab") +
                      hex_record(0, 3, bytes(4)) + hex_record(0, 5, bytes(4)) + eof).encode()
        pack("contiguous.hex", contiguous, b"ab")
        sparse = (hex_record(0, 4, b"\0\0") + hex_record(0x1000, 0, b"ab") +
                  hex_record(0x1004, 0, b"cd") + eof).encode()
        pack("sparse.hex", sparse, [(0x1000, b"ab"), (0x1004, b"cd")])
        pack("filled.hex", sparse, b"ab\xff\xffcd\xff\xff",
             extra=("--end", "0x1008", "--fill", "255"))
        pack("missing-eof.hex", hex_record(0x1000, 0, b"ab").encode())
        pack("after-eof.hex", contiguous + hex_record(0x1002, 0, b"c").encode())
        pack("checksum.hex", contiguous.replace(b"6162", b"6163"))
        pack("overlap.hex", (hex_record(0x1000, 0, b"ab") +
                            hex_record(0x1001, 0, b"b") + eof).encode())
        pack("control-length.hex", (hex_record(0, 4, b"\0") + eof).encode())
        pack("bad-eof.hex", (hex_record(0x1000, 0, b"ab") + hex_record(0, 1, b"\0")).encode())
        pack("bad-start-segment.hex", (hex_record(0, 3, bytes(3)) + eof).encode())
        pack("bad-start-linear.hex", (hex_record(0, 5, bytes(5)) + eof).encode())
        pack("duplicate-start-segment.hex",
             (hex_record(0, 3, bytes(4)) + hex_record(0, 3, bytes(4)) + eof).encode())
        pack("duplicate-start-linear.hex",
             (hex_record(0, 5, bytes(4)) + hex_record(0, 5, bytes(4)) + eof).encode())
        pack("control-address.hex", (hex_record(1, 2, b"\0\0") + eof).encode())
        pack("unsupported.hex", (hex_record(0, 6) + eof).encode())
        pack("overflow.hex", (hex_record(0, 4, b"\xff\xff") +
                             hex_record(0xffff, 0, b"ab") + eof).encode(), base="0xffffffff")
        pack("window.hex", (hex_record(0, 4, b"\0\0") +
                           hex_record(0xffff, 0, b"ab") + eof).encode(), b"ab", base="0xffff")
        pack("default-window.hex", (hex_record(0xffff, 0, b"ab") + eof).encode(), b"ab", base="0xffff")
        pack("linear-window.hex", (hex_record(0, 4, b"\x08\0") +
                                  hex_record(0xfffe, 0, b"abcd") + eof).encode(), b"abcd", base="0x0800fffe")
        segmented = (hex_record(0, 2, b"\x01\0") + hex_record(0xffff, 0, b"ab") + eof).encode()
        pack("segmented-gap.hex", segmented, [(0x1000, b"b"), (0x10FFF, b"a")])
        pack("segmented-window.hex", segmented, b"b" + bytes(65534) + b"a",
             extra=("--end", "0x11000", "--fill", "0"))
        mixed = (hex_record(0, 2, b"\x01\0") + hex_record(0xffff, 0, b"ab") +
                 hex_record(0, 4, b"\0\x01") + hex_record(0xffff, 0, b"cd") + eof).encode()
        mixed_image = bytearray(0x1f001)
        mixed_image[0] = ord("b")
        mixed_image[0xffff] = ord("a")
        mixed_image[-2:] = b"cd"
        pack("mixed-address-modes.hex", mixed, bytes(mixed_image),
             extra=("--end", "0x20001", "--fill", "0"))
        for bits in (32, 64):
            pack(f"image{bits}.elf", elf(bits, [(0x1000, b"abcd", 128)]), b"abcd")
            unused = elf(bits, [(0x1000, b"abcd", 128), (0x2000, b"ignored", 0)])
            second = 52 + 32 if bits == 32 else 64 + 56
            struct.pack_into("<I", unused, second, 0)
            struct.pack_into("<I" if bits == 32 else "<Q", unused,
                             second + (4 if bits == 32 else 8), (1 << bits) - 1)
            pack(f"unused-header{bits}.elf", unused, b"abcd")
            pack(f"sparse{bits}.elf", elf(bits, [(0x1000, b"ab", 2), (0x1004, b"cd", 0)]),
                 [(0x1000, b"ab"), (0x1004, b"cd")])
            pack(f"filled{bits}.elf", elf(bits, [(0x1000, b"ab", 2), (0x1004, b"cd", 0)]),
                 b"ab\xff\xffcd", extra=("--end", "0x1006", "--fill", "0xff"))
            pack(f"overlap{bits}.elf", elf(bits, [(0x1000, b"ab", 0), (0x1001, b"b", 0)]))
            pack(f"truncated{bits}.elf", elf(bits, [(0x1000, b"abcd", 0)])[:-1])
            invalid = elf(bits, [(0x1000, b"abcd", 0)])
            struct.pack_into("<I" if bits == 32 else "<Q", invalid, (52 + 20) if bits == 32 else (64 + 40), 3)
            pack(f"memsz{bits}.elf", invalid)
            invalid = elf(bits, [(0x1000, b"abcd", 0)])
            invalid[5] = 2
            pack(f"big-endian{bits}.elf", invalid)
            invalid = elf(bits, [(0x1000, b"abcd", 0)])
            struct.pack_into("<H", invalid, 16, 3)
            pack(f"shared{bits}.elf", invalid)
        other = work / "other.pem"
        command("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                "ec_paramgen_curve:P-384", "-out", str(other))
        pack("curve.bin", b"ab", signing_key=other)
        pack("public.bin", b"ab", signing_key=public)
        for mode in ("none", "firmware", "all"):
            pack("encrypted.bin", image, image, mode=mode)
            pack("encrypted.hex", sparse, [(0x1000, b"ab"), (0x1004, b"cd")], mode=mode)
            regions = [(0x1000 + index * 0x100, bytes([index])) for index in range(8)]
            fragmented = "".join(hex_record(address, 0, content) for address, content in regions) + eof
            pack("fragmented.hex", fragmented.encode(), regions, mode=mode,
                 product="Product Name", key_id=0xFFFFFFFF, family=0xFFFFFFFF,
                 security_version=0xFFFFFFFF, timestamp=0xFFFFFFFFFFFFFFFF, creator="123456789012345")
        pack("empty-name.bin", b"x", b"x", product="")
        pack("explicit-cli.bin", image, image, explicit_cli=True)
        pack("explicit-cli-encrypted.bin", image, image, mode="all", explicit_cli=True)

        for field, value in (
                ("product", "x" * 13), ("product", "bad\nname"), ("product", "\u00e9"),
                ("creator", "x" * 16), ("creator", "bad\nname"),
                ("key_id", 0), ("key_id", 1 << 32),
                ("family", -1), ("family", 1 << 32),
                ("security_version", -1), ("security_version", 1 << 32),
                ("timestamp", -1), ("timestamp", 1 << 64)):
            pack(f"invalid-{field}-{str(value).encode().hex()}.bin", b"x", **{field: value})
        for master_key_id in (0, 1 << 32):
            pack(f"invalid-master-id-{master_key_id}.bin", b"x", mode="all", master_key_id=master_key_id)
        invalid_master = work / "invalid-master.pem"
        invalid_master.write_text("not a master-key bundle\n")
        pack("invalid-master.bin", b"x", mode="all", master_key=invalid_master)
        for length in (1, 255, 256):
            content = bytes(index % 256 for index in range(length))
            pack(f"chunk-{length}.bin", content, content)
        distant = (hex_record(0, 0, b"a") + hex_record(0, 4, b"\x10\x00")
                   + hex_record(0, 0, b"b") + eof).encode()
        pack("distant.hex", distant, [(0, b"a"), (0x10000000, b"b")], base="0")

        for producer, prefix in (("python", [sys.executable, "-m", "suf2"]),
                                 ("dotnet", ["dotnet", str(DLL)])):
            for kind, flags, names in (
                    ("all", [], {"signing-private.pem", "signing-public.pem", "master-key.pem"}),
                    ("signing", ["--signing-only"], {"signing-private.pem", "signing-public.pem"}),
                    ("master", ["--master-only"], {"master-key.pem"})):
                directory = work / f"{producer}-{kind}-keys"
                args = [*prefix, "--cli", "keygen", "--output", str(directory), *flags]
                result = subprocess.run(args, env=environment, capture_output=True, text=True)
                assert (result.returncode, result.stdout, result.stderr) == (
                    0, "Created local key material. Never use it in production.\n", ""), result
                assert {path.name for path in directory.iterdir()} == names
                original = {name: (directory / name).read_bytes() for name in names}
                if os.name == "posix":
                    assert directory.stat().st_mode & 0o777 == 0o700
                    assert all((directory / name).stat().st_mode & 0o777 == 0o600 for name in names)
                if kind != "master":
                    # DER comparison ignores platform-specific PEM line endings.
                    derived = command("openssl", "pkey", "-in", str(directory / "signing-private.pem"),
                                      "-pubout", "-outform", "DER").stdout
                    public_der = command("openssl", "pkey", "-pubin",
                                         "-in", str(directory / "signing-public.pem"),
                                         "-pubout", "-outform", "DER").stdout
                    assert derived == public_der
                if kind != "signing":
                    bundle = original["master-key.pem"].decode("ascii").splitlines()
                    assert bundle[0] == "-----BEGIN SUF2 AES-256 MASTER KEY-----"
                    assert bundle[-1] == "-----END SUF2 AES-256 MASTER KEY-----"
                    payload = base64.b64decode("".join(bundle[1:-1]), validate=True)
                    assert len(payload) == 41 and payload[:9] == b"SUF2KMR1\1" and any(payload[9:])
                refused = subprocess.run(args, env=environment, capture_output=True, text=True)
                assert refused.returncode == 1 and refused.stdout == ""
                assert "refusing to overwrite keys" in refused.stderr
                assert all((directory / name).read_bytes() == value for name, value in original.items())

            signing_only = work / f"{producer}-signing-keys"
            original = {path.name: path.read_bytes() for path in signing_only.iterdir()}
            subprocess.run([*prefix, "keygen", "--master-only", "--output", str(signing_only)],
                           env=environment, check=True, stdout=subprocess.PIPE)
            assert {path.name for path in signing_only.iterdir()} == {
                "signing-private.pem", "signing-public.pem", "master-key.pem"}
            assert all((signing_only / name).read_bytes() == value for name, value in original.items())

            existing = work / f"{producer}-existing-master"
            existing.mkdir(mode=0o700)
            (existing / "master-key.pem").write_bytes(b"existing key")
            refused = subprocess.run([*prefix, "keygen", "--output", str(existing)],
                                     env=environment, capture_output=True, text=True)
            assert refused.returncode == 1 and "refusing to overwrite keys" in refused.stderr
            assert {path.name for path in existing.iterdir()} == {"master-key.pem"}
            assert (existing / "master-key.pem").read_bytes() == b"existing key"
            if os.name == "posix":
                shared = work / f"{producer}-shared-directory"
                shared.mkdir()
                shared.chmod(0o755)
                refused = subprocess.run([*prefix, "keygen", "--output", str(shared)],
                                         env=environment, capture_output=True, text=True)
                assert refused.returncode == 1 and "group or other access" in refused.stderr
                assert shared.stat().st_mode & 0o777 == 0o755 and not list(shared.iterdir())
                link_directory = work / f"{producer}-dangling-key"
                link_directory.mkdir(mode=0o700)
                (link_directory / "signing-public.pem").symlink_to(link_directory / "missing.pem")
                refused = subprocess.run([*prefix, "keygen", "--output", str(link_directory)],
                                         env=environment, capture_output=True, text=True)
                assert refused.returncode == 1 and "refusing to overwrite keys" in refused.stderr
                assert {path.name for path in link_directory.iterdir()} == {"signing-public.pem"}
                assert (link_directory / "signing-public.pem").is_symlink()

            directory = work / f"{producer}-all-keys"
            key, public = directory / "signing-private.pem", directory / "signing-public.pem"
            master_path = directory / "master-key.pem"
            point = command("openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER").stdout[-65:]
            master = base64.b64decode(master_path.read_text().splitlines()[1], validate=True)[9:]
            master_raw.write_bytes(master)
            pack("generated-keys.bin", image, image, signing_key=key, mode="all",
                 case_id=f"generated-{producer}-keys:all")

        report["key_generation"] = "Pass"
        report["result"] = "Pass"
        print(f"PASS: shared key generation, CLI syntax/help/diagnostics and {checks} package cases, "
              "current wire fields, decryption, OpenSSL signatures and overwrite checks")
        if options.dashboard:
            results = [case["results"]["dashboard"]["status"] for case in report["cases"]]
            print(f"Dashboard core: {results.count('Pass')} passed, {results.count('N/A')} N/A")
    finally:
        report["completed_at"] = datetime.now(timezone.utc).isoformat()
        report["cli_syntax_comparisons"] = syntax_checks
        shutil.rmtree(work)
        try:
            work.parent.rmdir()
        except OSError:
            pass
        if options.report:
            options.report.parent.mkdir(parents=True, exist_ok=True)
            options.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
