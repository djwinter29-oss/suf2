// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { decodePrivateKeyPem } from "../keys/signing-key.js";
import { P256_ORDER, hex } from "./metadata.js";
import { writeU32 } from "./binary.js";

const MANIFEST_DOMAIN = new TextEncoder().encode("SUF2-REGION-MANIFEST\0");

function lowSSignature(signature) {
  if (!(signature instanceof Uint8Array) || signature.length !== 64) {
    throw new Error("WebCrypto must return a 64-byte IEEE P1363 P-256 signature.");
  }
  const integer = bytes => BigInt(`0x${hex(bytes)}`);
  const r = integer(signature.subarray(0, 32));
  let s = integer(signature.subarray(32));
  if (r < 1n || r >= P256_ORDER || s < 1n || s >= P256_ORDER) throw new Error("Invalid ECDSA signature integers.");
  if (s > (P256_ORDER - 1n) / 2n) s = P256_ORDER - s;
  const result = signature.slice();
  result.set(Uint8Array.from(s.toString(16).padStart(64, "0").match(/../g), pair => Number.parseInt(pair, 16)), 32);
  return result;
}

async function signManifest(manifest, keyPem, crypto) {
  let der;
  let signingKey;
  try {
    der = decodePrivateKeyPem(keyPem);
    signingKey = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    der.fill(0);
    const signatureOffset = manifest.length - 64;
    const message = new Uint8Array(MANIFEST_DOMAIN.length + signatureOffset);
    message.set(MANIFEST_DOMAIN);
    message.set(manifest.subarray(0, signatureOffset), MANIFEST_DOMAIN.length);
    const signature = lowSSignature(new Uint8Array(await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, signingKey, message
    )));
    signingKey = null;
    manifest.set(signature, signatureOffset);
  } catch (error) {
    if (error instanceof Error && /P-256|64-byte|signature integers/.test(error.message)) throw error;
    throw new Error("Unable to sign with this key. Supply a valid unencrypted PKCS#8 ECDSA P-256 private key.", { cause: error });
  } finally {
    der?.fill(0);
    signingKey = null;
    keyPem = null;
  }
}

export function manifestSize(regionCount) {
  return 120 + 40 * regionCount;
}

export async function buildManifest({
  regions, product, signingKeyId, timestamp, creator, securityVersion, familyId, privateKeyPem
}, crypto) {
  const manifestLength = manifestSize(regions.length);
  const manifest = new Uint8Array(manifestLength);
  const view = new DataView(manifest.buffer);
  manifest.set(new TextEncoder().encode("SUF2"));
  manifest.set(product, 4);
  writeU32(view, 16, signingKeyId);
  writeU32(view, 20, regions.length);
  view.setBigUint64(24, timestamp, true);
  manifest.set(creator, 32);
  writeU32(view, 48, securityVersion);
  writeU32(view, 52, familyId);

  for (let index = 0; index < regions.length; index++) {
    const region = regions[index];
    const entry = 56 + 40 * index;
    writeU32(view, entry, region.address);
    writeU32(view, entry + 4, region.bytes.length);
    manifest.set(new Uint8Array(await crypto.subtle.digest("SHA-256", region.bytes)), entry + 8);
  }
  await signManifest(manifest, privateKeyPem, crypto);
  privateKeyPem = null;
  return manifest;
}
