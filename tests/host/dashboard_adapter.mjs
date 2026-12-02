#!/usr/bin/env node
// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
// Test adapter for the browser core, not a production CLI or browser UI test.
import fs from "node:fs";
import { webcrypto } from "node:crypto";
import {
  detectFormat, parseFirmwareImage, parseFirmwareSegments
} from "../../host/direct/web/core/input/index.js";
import { packSigned } from "../../host/direct/web/core/output/index.js";

try {
  const request = JSON.parse(fs.readFileSync(0, "utf8"));
  const bytes = new Uint8Array(fs.readFileSync(request.input));
  const options = { format: detectFormat(request.input), base: request.base };
  let regions;
  if (request.end !== undefined || request.fill !== undefined) {
    const parsed = parseFirmwareImage(bytes, { ...options, end: request.end, fill: request.fill });
    regions = [{ address: parsed.base, bytes: parsed.image }];
  } else {
    regions = parseFirmwareSegments(bytes, options).regions;
  }
  const result = await packSigned({
    regions,
    productName: request.product,
    signingKeyId: request.keyId,
    familyId: request.family,
    securityVersion: request.securityVersion,
    timestamp: BigInt(request.timestamp),
    creator: request.creator,
    privateKeyPem: fs.readFileSync(request.signingKey, "utf8"),
    encryptionMode: request.mode,
    masterKeyId: request.masterKeyId,
    masterKeyPem: request.mode === "none" ? undefined : fs.readFileSync(request.masterKey, "utf8")
  }, webcrypto);
  fs.writeFileSync(request.output, result.bytes, { flag: "wx" });
} catch (error) {
  console.error(`Error: ${error.message}`);
  process.exitCode = 1;
}
