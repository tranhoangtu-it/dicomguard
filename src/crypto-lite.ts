import type { DicomProfile, UidVaultData } from "./types.js";

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const textEncoder = new TextEncoder();

function rotr(value: number, bits: number): number {
  return (value >>> bits) | (value << (32 - bits));
}

export function sha256Bytes(data: Uint8Array): Uint8Array {
  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data, 0);
  padded[data.length] = 0x80;

  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15] ?? 0, 7) ^ rotr(w[i - 15] ?? 0, 18) ^ ((w[i - 15] ?? 0) >>> 3);
      const s1 = rotr(w[i - 2] ?? 0, 17) ^ rotr(w[i - 2] ?? 0, 19) ^ ((w[i - 2] ?? 0) >>> 10);
      w[i] = (((w[i - 16] ?? 0) + s0 + (w[i - 7] ?? 0) + s1) >>> 0) & 0xffffffff;
    }

    let [a, b, c, d, e, f, g, hh] = [
      h[0] ?? 0,
      h[1] ?? 0,
      h[2] ?? 0,
      h[3] ?? 0,
      h[4] ?? 0,
      h[5] ?? 0,
      h[6] ?? 0,
      h[7] ?? 0,
    ];

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + S1 + ch + (K[i] ?? 0) + (w[i] ?? 0)) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h[0] = ((h[0] ?? 0) + a) >>> 0;
    h[1] = ((h[1] ?? 0) + b) >>> 0;
    h[2] = ((h[2] ?? 0) + c) >>> 0;
    h[3] = ((h[3] ?? 0) + d) >>> 0;
    h[4] = ((h[4] ?? 0) + e) >>> 0;
    h[5] = ((h[5] ?? 0) + f) >>> 0;
    h[6] = ((h[6] ?? 0) + g) >>> 0;
    h[7] = ((h[7] ?? 0) + hh) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    outView.setUint32(i * 4, h[i] ?? 0, false);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

export function sha256HexBytes(bytes: Uint8Array): string {
  return bytesToHex(sha256Bytes(bytes));
}

export function hmacSha256Bytes(secret: string, message: string): Uint8Array {
  let keyBytes: Uint8Array = textEncoder.encode(secret);
  if (keyBytes.length > 64) {
    keyBytes = sha256Bytes(keyBytes);
  }
  const paddedKey = new Uint8Array(64);
  paddedKey.set(keyBytes, 0);

  const oPad = new Uint8Array(64);
  const iPad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    const k = paddedKey[i] ?? 0;
    oPad[i] = k ^ 0x5c;
    iPad[i] = k ^ 0x36;
  }

  const msgBytes = textEncoder.encode(message);
  const inner = new Uint8Array(64 + msgBytes.length);
  inner.set(iPad, 0);
  inner.set(msgBytes, 64);
  const innerHash = sha256Bytes(inner);

  const outer = new Uint8Array(64 + innerHash.length);
  outer.set(oPad, 0);
  outer.set(innerHash, 64);
  return sha256Bytes(outer);
}

export function hmacSha256Hex(secret: string, message: string): string {
  return bytesToHex(hmacSha256Bytes(secret, message));
}

/**
 * Deterministically maps an original DICOM UID to a NEMA-valid `2.25.<uint128>` OID (<= 64 chars).
 */
export function deriveDicomUid(originalUid: string, secret: string): string {
  const mac = hmacSha256Bytes(
    secret || "dicomguard-default-key",
    `dicom-uid:${originalUid.trim()}`,
  );
  let num = 0n;
  for (let i = 0; i < 16; i++) {
    num = (num << 8n) | BigInt(mac[i] ?? 0);
  }
  if (num === 0n) num = 1n;
  return `2.25.${num.toString(10)}`;
}

export function deriveDicomShiftDays(secret: string, subjectKey: string): number {
  const digest = hmacSha256Hex(secret || "dicomguard-default-key", `date-shift:${subjectKey}`);
  const sample = Number.parseInt(digest.slice(0, 8), 16);
  const magnitude = 30 + (sample % 336);
  const sign = (sample & 1) === 0 ? -1 : 1;
  return sign * magnitude;
}

export function shiftDicomDate(
  rawDa: string,
  shiftDays: number,
  isBirthDate = false,
  referenceYear = 2026,
  capAgeOver89 = true,
): string {
  const clean = rawDa.trim();
  const match = clean.match(/^(\d{4})(\d{2})(\d{2})$/);
  if (!match) return clean;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (isBirthDate && capAgeOver89 && referenceYear - year > 89) {
    return "19000101";
  }
  const utcMs = Date.UTC(year, month - 1, day) + shiftDays * 86_400_000;
  const shifted = new Date(utcMs);
  const yyyy = String(shifted.getUTCFullYear()).padStart(4, "0");
  const mm = String(shifted.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(shifted.getUTCDate()).padStart(2, "0");
  return `${yyyy}${mm}${dd}`;
}

export function canonicalVaultPayload(vault: Omit<UidVaultData, "hmac">): string {
  const sortedUidMap = Object.fromEntries(
    Object.entries(vault.uidMap).sort(([a], [b]) => a.localeCompare(b)),
  );
  const sortedShifts = Object.fromEntries(
    Object.entries(vault.dateShifts).sort(([a], [b]) => a.localeCompare(b)),
  );
  return JSON.stringify({
    version: vault.version,
    profile: vault.profile,
    createdAt: vault.createdAt,
    uidMap: sortedUidMap,
    dateShifts: sortedShifts,
  });
}

export function signUidVault(vault: Omit<UidVaultData, "hmac">, secret: string): UidVaultData {
  const hmac = hmacSha256Hex(secret || "dicomguard-default-key", canonicalVaultPayload(vault));
  return { ...vault, hmac };
}

export function verifyUidVault(vault: UidVaultData, secret: string): boolean {
  if (!vault.hmac) return false;
  const expected = hmacSha256Hex(
    secret || "dicomguard-default-key",
    canonicalVaultPayload({
      version: vault.version,
      profile: vault.profile,
      createdAt: vault.createdAt,
      uidMap: vault.uidMap,
      dateShifts: vault.dateShifts,
    }),
  );
  return expected === vault.hmac;
}

export function createEmptyVault(profile: DicomProfile, seed?: UidVaultData): UidVaultData {
  if (seed) {
    return {
      version: 1,
      profile,
      createdAt: seed.createdAt,
      uidMap: { ...seed.uidMap },
      dateShifts: { ...seed.dateShifts },
    };
  }
  return {
    version: 1,
    profile,
    createdAt: new Date().toISOString(),
    uidMap: {},
    dateShifts: {},
  };
}

export function bytesToBase64(bytes: Uint8Array): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    const triplet = (b0 << 16) | ((b1 ?? 0) << 8) | (b2 ?? 0);
    out += alphabet[(triplet >> 18) & 63];
    out += alphabet[(triplet >> 12) & 63];
    out += b1 === undefined ? "=" : alphabet[(triplet >> 6) & 63];
    out += b2 === undefined ? "=" : alphabet[triplet & 63];
  }
  return out;
}

export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const lookup = new Int16Array(256).fill(-1);
  for (let i = 0; i < alphabet.length; i++) {
    lookup[alphabet.charCodeAt(i)] = i;
  }

  let padding = 0;
  if (clean.endsWith("==")) padding = 2;
  else if (clean.endsWith("=")) padding = 1;
  const byteLen = Math.floor((clean.length * 3) / 4) - padding;
  const out = new Uint8Array(Math.max(0, byteLen));

  let outIdx = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const r0 = lookup[clean.charCodeAt(i)] ?? -1;
    const r1 = lookup[clean.charCodeAt(i + 1)] ?? -1;
    const r2 = lookup[clean.charCodeAt(i + 2)] ?? -1;
    const r3 = lookup[clean.charCodeAt(i + 3)] ?? -1;
    const c0 = r0 < 0 ? 0 : r0;
    const c1 = r1 < 0 ? 0 : r1;
    const c2 = r2 < 0 ? 0 : r2;
    const c3 = r3 < 0 ? 0 : r3;
    const triplet = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    if (outIdx < out.length) out[outIdx++] = (triplet >> 16) & 0xff;
    if (outIdx < out.length) out[outIdx++] = (triplet >> 8) & 0xff;
    if (outIdx < out.length) out[outIdx++] = triplet & 0xff;
  }
  return out;
}
