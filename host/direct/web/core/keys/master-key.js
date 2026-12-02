// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
export function parseMasterKey(pem) {
  if (typeof pem !== "string" || !pem.length || pem.length > 16384 || /[^\x00-\x7f]/.test(pem)) {
    throw new Error("Master-key PEM must be ASCII text, from 1 byte to 16 KiB.");
  }
  const lines = pem.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
  if (lines[0] !== "-----BEGIN SUF2 AES-256 MASTER KEY-----" || lines.at(-1) !== "-----END SUF2 AES-256 MASTER KEY-----") {
    throw new Error("Use a SUF2 AES-256 MASTER KEY PEM bundle, not a legacy AES key, signing key, JWK or raw key.");
  }
  const body = lines.slice(1, -1).join("");
  if (!/^[A-Za-z0-9+/]{55}=$/.test(body) || lines.slice(1, -1).join("\n") !== body) {
    throw new Error("Master-key PEM must contain one canonical base64 line.");
  }
  const payload = Uint8Array.from(atob(body), character => character.charCodeAt(0));
  try {
    if (btoa(Array.from(payload, byte => String.fromCharCode(byte)).join("")) !== body) {
      throw new Error("Master-key PEM must use canonical base64 encoding.");
    }
    if (payload.length !== 41 || new TextDecoder().decode(payload.subarray(0, 8)) !== "SUF2KMR1") {
      throw new Error("Master-key PEM must contain a 41-byte SUF2KMR1 bundle.");
    }
    if (payload[8] & ~1) throw new Error("Master-key PEM contains unsupported flags.");
    if (payload.subarray(9).every(byte => byte === 0)) throw new Error("K_master must not be all zero.");
    return { key: payload.slice(9), testOnly: Boolean(payload[8] & 1) };
  } finally {
    payload.fill(0);
  }
}
