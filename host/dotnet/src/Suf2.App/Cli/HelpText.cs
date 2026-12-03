// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.App.Cli;

internal static class HelpText
{
    internal const string Text = """
        SUF2 packer (current profile)
        Usage:
          suf2 [--cli] pack --input firmware.{bin,hex,elf,uf2} --output firmware.suf2
            --key signing-private.pem --product <name> --key-id <nonzero u32>
            --family <u32> --base <0x...>
            [--end <exclusive address>] [--fill <byte>]
            [--security-version <u32>] [--timestamp <u64>] [--creator <name>]
            [--encrypt none|firmware|all --master-key <PEM> --master-key-id <nonzero u32>]
          suf2 [--cli] keygen --output <directory> [--signing-only|--master-only]
          suf2 [--cli] --help

        All addresses are decimal or 0x-prefixed hexadecimal. The base is required.
        Fill is a decimal or 0x-prefixed byte (0..255).
        Sparse regions are preserved. Filling requires BOTH --end and --fill.
        Product names are 0..12 printable ASCII characters; creators are 0..15.
        Signing/master-key IDs are provisioned labels, not hashes; no bytes are rebased.
        Loaded image data is limited to 16 MiB. Intel HEX and ELF source files are
        limited to 64 MiB; ordinary UF2 source files are limited to 32 MiB.
        Only unencrypted PKCS#8 P-256 private PEM keys
        are accepted. Output is created exclusively; existing files are never replaced.
        Encryption needs a SUF2 AES-256 MASTER KEY PEM bundle, not a legacy AES key.
        Salts are generated afresh; user-supplied salts and nonces are not supported.
        Keygen creates local test keys: signing-private.pem, signing-public.pem and
        master-key.pem. The master bundle is marked test-only. Never use these in products.
        The output directory is required. Existing keys are never replaced.
        On Unix, new directories use 0700 and files 0600; existing directories must
        not allow group or other access. On Windows, protect the directory with ACLs.
        Existing Windows directories must have a protected ACL and a trusted owner.
        Use --help to show this text.
        """;
}
