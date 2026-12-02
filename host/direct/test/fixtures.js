// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { webcrypto } from "node:crypto";
import assert from "node:assert/strict";
import { hex } from "../web/core/output/index.js";

export const encoder = new TextEncoder();
export const FAMILY = 0x12345678;
export const SIGNING_ID = 7;
export const MASTER_ID = 9;
export const zero = bytes => assert.ok(bytes.every(byte => byte === 0));

export async function createKey() {
  const pair = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const der = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", pair.privateKey));
  const pem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(der).toString("base64")}\n-----END PRIVATE KEY-----`;
  der.fill(0);
  return { pem, publicKey: pair.publicKey };
}

export function record(type, address = 0, data = []) {
  const bytes = [data.length, address >> 8, address & 255, type, ...data];
  bytes.push((-bytes.reduce((sum, byte) => sum + byte, 0)) & 255);
  return `:${hex(bytes)}`;
}

export const eof = record(1);
export const ihex = (...records) => encoder.encode(records.join("\n"));
