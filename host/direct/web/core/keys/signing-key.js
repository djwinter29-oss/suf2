// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
function decodePrivateKeyPem(pem) {
  if (typeof pem !== "string" || pem.length > 65536) throw new Error("Private key PEM must be at most 64 KiB.");
  const match = /^\s*-----BEGIN PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END PRIVATE KEY-----\s*$/.exec(pem);
  if (!match) throw new Error("Use an unencrypted PKCS#8 PEM (BEGIN PRIVATE KEY), not SEC1 or an encrypted key.");
  const body = match[1].replace(/[\r\n]/g, "");
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(body) || !body.length) {
    throw new Error("Private key PEM contains invalid base64.");
  }
  return Uint8Array.from(atob(body), character => character.charCodeAt(0));
}

export async function validateSigningKeyPem(pem, crypto = globalThis.crypto) {
  if (!crypto?.subtle) throw new Error("WebCrypto is unavailable. Use HTTPS or localhost in a supported browser.");
  let der;
  try {
    der = decodePrivateKeyPem(pem);
    await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  } catch (error) {
    throw new Error("Supply a valid unencrypted PKCS#8 P-256 private key.", { cause: error });
  } finally {
    der?.fill(0);
  }
}

export { decodePrivateKeyPem };
