import { MAX_BYTES } from "./input.js?v=4";
export { parseFirmware } from "./input.js?v=4";

export const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const DOMAIN = new TextEncoder().encode("SUF2-MANIFEST\0");
const AEAD_DOMAIN = new TextEncoder().encode("SUF2-BLOCK-AEAD\0");

export function hex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

export function parseProductId(value) {
  if (typeof value !== "string" || !/^[0-9a-f]{32}$/i.test(value)) {
    throw new Error("Product ID must be exactly 32 hexadecimal digits.");
  }
  return Uint8Array.from(value.match(/../g), pair => Number.parseInt(pair, 16));
}

function decodeBase64(value) {
  return Uint8Array.from(atob(value), character => character.charCodeAt(0));
}

function pemBytes(pem) {
  if (typeof pem !== "string" || pem.length > 65536) throw new Error("Private key PEM must be at most 64 KiB.");
  const match = /^\s*-----BEGIN PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END PRIVATE KEY-----\s*$/.exec(pem);
  if (!match) throw new Error("Use an unencrypted PKCS#8 PEM (BEGIN PRIVATE KEY), not SEC1 or an encrypted key.");
  const body = match[1].replace(/[\r\n]/g, "");
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(body) || !body.length) {
    throw new Error("Private key PEM contains invalid base64.");
  }
  return decodeBase64(body);
}

export function parseAesKey(pem) {
  if (typeof pem !== "string" || !pem.length || pem.length > 16384 || /[^\x00-\x7f]/.test(pem)) {
    throw new Error("AES key PEM must be ASCII text, from 1 byte to 16 KiB.");
  }
  const lines = pem.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
  if (lines[0] !== "-----BEGIN SUF2 AES-256 KEY-----" || lines.at(-1) !== "-----END SUF2 AES-256 KEY-----") {
    throw new Error("Use a SUF2 AES-256 KEY PEM bundle, not a signing key, JWK or raw AES key.");
  }
  const body = lines.slice(1, -1).join("");
  if (!/^[A-Za-z0-9+/]{76}$/.test(body) || lines.slice(1, -1).join("\n") !== `${body.slice(0, 64)}\n${body.slice(64)}`) {
    throw new Error("AES key PEM must contain canonical base64 with 64-character lines.");
  }
  const payload = decodeBase64(body);
  try {
    if (payload.length !== 57 || new TextDecoder().decode(payload.subarray(0, 8)) !== "SUF2AES1") {
      throw new Error("AES key PEM must contain a 57-byte SUF2AES1 bundle.");
    }
    if (payload[8] & ~1) throw new Error("AES key PEM contains unsupported flags.");
    if (payload.subarray(9, 25).every(byte => byte === 0)) throw new Error("AES key identifier must be nonzero.");
    return { id: payload.slice(9, 25), key: payload.slice(25), testOnly: Boolean(payload[8] & 1) };
  } finally {
    payload.fill(0);
  }
}

function blockAad(block) {
  const aad = new Uint8Array(AEAD_DOMAIN.length + 52);
  aad.set(AEAD_DOMAIN);
  aad.set(block.subarray(32, 68), AEAD_DOMAIN.length);
  aad.set(block.subarray(24, 28), AEAD_DOMAIN.length + 36);
  aad.set(block.subarray(20, 24), AEAD_DOMAIN.length + 40);
  aad.set(block.subarray(12, 16), AEAD_DOMAIN.length + 44);
  aad.set(block.subarray(68, 72), AEAD_DOMAIN.length + 48);
  return aad;
}

export function lowSSignature(signature) {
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

export async function packSigned({
  image, base, productId, privateKeyPem, encryptionMode = "none", encryptionKeyPem
}, crypto = globalThis.crypto) {
  if (!crypto?.subtle) throw new Error("WebCrypto is unavailable. Use HTTPS or localhost in a supported browser.");
  if (!["none", "firmware", "all"].includes(encryptionMode)) throw new Error("Choose none, firmware only or all blocks for encryption.");
  if (encryptionMode !== "none" && typeof crypto.getRandomValues !== "function") {
    throw new Error("A cryptographically secure random generator is required for encryption.");
  }
  if (!(image instanceof Uint8Array) || !image.length || image.length > MAX_BYTES) {
    throw new Error("Image must be 1 byte to 16 MiB.");
  }
  if (!Number.isInteger(base) || base < 0 || base > 0xffffffff || base + image.length > 0x100000000) {
    throw new Error("Image execution range is outside the 32-bit address space.");
  }
  const product = parseProductId(productId);
  image = image.slice();
  let der;
  let temporaryKey;
  let signingKey;
  let jwk;
  let aesBundle;
  let aesKey;
  try {
    if (encryptionMode !== "none") {
      aesBundle = parseAesKey(encryptionKeyPem);
      encryptionKeyPem = null;
      try {
        aesKey = await crypto.subtle.importKey("raw", aesBundle.key, "AES-GCM", false, ["encrypt"]);
      } catch (error) {
        throw new Error("Unable to import the AES-256 key; no package was produced.", { cause: error });
      } finally {
        aesBundle.key.fill(0);
      }
    }
    der = pemBytes(privateKeyPem);
    privateKeyPem = null;
    try {
      temporaryKey = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
      jwk = await crypto.subtle.exportKey("jwk", temporaryKey);
      temporaryKey = null;
      const coordinate = value => decodeBase64(value.replace(/-/g, "+").replace(/_/g, "/") + "=");
      const x = coordinate(jwk.x);
      const y = coordinate(jwk.y);
      if (x.length !== 32 || y.length !== 32) throw new Error("Invalid public coordinates.");
      const publicPoint = new Uint8Array(65);
      publicPoint[0] = 4;
      publicPoint.set(x, 1);
      publicPoint.set(y, 33);
      delete jwk.d;
      jwk = null;
      signingKey = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
      der.fill(0);
      const signingKeyId = new Uint8Array(await crypto.subtle.digest("SHA-256", publicPoint)).slice(0, 16);
      const manifest = new Uint8Array(256);
      const view = new DataView(manifest.buffer);
      manifest.set(new TextEncoder().encode("SUF2MFST"));
      manifest.set(product, 8);
      view.setUint32(24, base, true);
      view.setUint32(28, image.length, true);
      manifest.set(signingKeyId, 32);
      const imageDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", image));
      manifest.set(imageDigest, 48);
      const message = new Uint8Array(DOMAIN.length + 192);
      message.set(DOMAIN);
      message.set(manifest.subarray(0, 192), DOMAIN.length);
      const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signingKey, message);
      signingKey = null;
      manifest.set(lowSSignature(new Uint8Array(signature)), 192);
      const verifyingKey = await crypto.subtle.importKey("raw", publicPoint, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, verifyingKey, manifest.subarray(192), message)) {
        throw new Error("The private key does not match its public point; no package was produced.");
      }
      const packageId = new Uint8Array(await crypto.subtle.digest("SHA-256", manifest)).slice(0, 16);
      const blocks = Math.ceil(image.length / 256) + 1;
      const bytes = new Uint8Array(blocks * 512);
      const transport = new DataView(bytes.buffer);
      const nonces = new Set();
      let encryptedBlocks = 0;
      for (let block = 0; block < blocks; block++) {
        const offset = block * 512;
        transport.setUint32(offset, 0x0a324655, true);
        transport.setUint32(offset + 4, 0x9e5d5157, true);
        transport.setUint32(offset + 8, 0x2001, true);
        transport.setUint32(offset + 12, block === 0 ? 0 : base + (block - 1) * 256, true);
        transport.setUint32(offset + 16, 476, true);
        transport.setUint32(offset + 20, block, true);
        transport.setUint32(offset + 24, blocks, true);
        transport.setUint32(offset + 28, 0x1e0424ed, true);
        bytes.set(packageId, offset + 32);
        const content = block === 0 ? manifest : image.subarray((block - 1) * 256, block * 256);
        const encrypted = encryptionMode === "all" || (encryptionMode === "firmware" && block > 0);
        transport.setUint32(offset + 48, encryptionMode === "none" ? 0 : encrypted ? 3 : 2, true);
        transport.setUint32(offset + 68, content.length, true);
        if (encrypted) {
          bytes.set(aesBundle.id, offset + 52);
          let nonce;
          try {
            nonce = crypto.getRandomValues(new Uint8Array(12));
          } catch (error) {
            throw new Error("Unable to generate a secure nonce; no package was produced.", { cause: error });
          }
          const nonceId = hex(nonce);
          if (nonces.has(nonceId)) throw new Error("Random generator repeated a nonce; no package was produced.");
          nonces.add(nonceId);
          bytes.set(nonce, offset + 72);
          let sealed;
          try {
            sealed = new Uint8Array(await crypto.subtle.encrypt({
              name: "AES-GCM", iv: nonce, additionalData: blockAad(bytes.subarray(offset, offset + 512)), tagLength: 128
            }, aesKey, content));
          } catch (error) {
            throw new Error(`AES-GCM encryption failed for block ${block}; no package was produced.`, { cause: error });
          }
          if (sealed.length !== content.length + 16) throw new Error("AES-GCM returned an invalid ciphertext/tag length.");
          bytes.set(sealed.subarray(0, content.length), offset + 100);
          bytes.set(sealed.subarray(content.length), offset + 84);
          encryptedBlocks++;
        } else {
          bytes.set(content, offset + 100);
        }
        transport.setUint32(offset + 508, 0x0ab16f30, true);
      }
      return {
        bytes, manifest, packageId, signingKeyId, imageDigest, encryptionMode, encryptedBlocks,
        encryptionKeyId: aesBundle?.id ?? new Uint8Array(16), encryptionTestOnly: aesBundle?.testOnly ?? false
      };
    } catch (error) {
      if (error.name === "DataError" || error.name === "OperationError" || error.name === "SyntaxError") {
        throw new Error("Unable to use this key. Supply a valid unencrypted PKCS#8 ECDSA P-256 private key.", { cause: error });
      }
      throw error;
    }
  } finally {
    der?.fill(0);
    if (jwk) delete jwk.d;
    jwk = null;
    temporaryKey = null;
    signingKey = null;
    privateKeyPem = null;
    aesBundle?.key.fill(0);
    aesBundle = null;
    aesKey = null;
    encryptionKeyPem = null;
  }
}
