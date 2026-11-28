// 跨 Scripting JSC 与 Node 测试环境的密码学与压缩原语：
// - SHA-1 / SHA-256 / SHA-384 / SHA-512（优先使用 Scripting 原生 Crypto，回退 node:crypto）
// - 流式 SHA-1 / SHA-256（大 IPA 条目分块哈希，峰值内存常数级）
// - HMAC-SHA1 / HMAC-SHA256 与 PBKDF2-HMAC-SHA1 / SHA256
// - 纯 TypeScript AES-128/192/256 分组密码 + AES-CBC (PKCS#7) + 支持任意长度 IV（含 GSA 16 字节 IV）的 AES-GCM (NIST SP 800-38D)
// - CRC32 与裸 DEFLATE / Zlib 压缩解压

import { createHash, createHmac, pbkdf2Sync, randomBytes as nodeRandomBytes } from "node:crypto";
import { deflateRawSync, inflateRawSync, inflateSync } from "node:zlib";
import { concat, toNodeBuffer, utf8 } from "../core/bytes";

// Scripting 全局声明（Node 测试环境下可能未定义，必须 typeof 探测）
declare const Crypto:
  | {
      sha1(data: unknown): { toUint8Array(): Uint8Array | null };
      sha256(data: unknown): { toUint8Array(): Uint8Array | null };
      sha384(data: unknown): { toUint8Array(): Uint8Array | null };
      sha512(data: unknown): { toUint8Array(): Uint8Array | null };
      hmacSHA1(data: unknown, key: unknown): { toUint8Array(): Uint8Array | null };
      hmacSHA256(data: unknown, key: unknown): { toUint8Array(): Uint8Array | null };
    }
  | undefined;

declare const Data:
  | {
      fromUint8Array(bytes: Uint8Array): unknown;
    }
  | undefined;

function hasNativeCrypto(): boolean {
  return (
    typeof Crypto !== "undefined" &&
    Crypto !== null &&
    typeof Crypto.sha256 === "function" &&
    typeof Data !== "undefined" &&
    Data !== null &&
    typeof Data.fromUint8Array === "function"
  );
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  const webCrypto = (globalThis as { crypto?: { getRandomValues?: (arr: Uint8Array) => Uint8Array } }).crypto;
  if (webCrypto && typeof webCrypto.getRandomValues === "function") {
    webCrypto.getRandomValues(out);
    return out;
  }
  const buf = nodeRandomBytes(length);
  out.set(buf);
  return out;
}

export function uuidV4(): string {
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

export function uuidFromBytes(b: Uint8Array): string {
  if (b.length < 16) throw new Error("UUID requires 16 bytes");
  const h = Array.from(b.subarray(0, 16), (x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

// ── 哈希与 HMAC ─────────────────────────────────────────────────────────────

export function sha1(input: Uint8Array | string): Uint8Array {
  const bytes = typeof input === "string" ? utf8(input) : input;
  if (hasNativeCrypto() && bytes.length > 0) {
    const d = Data!.fromUint8Array(bytes);
    if (d) {
      const out = Crypto!.sha1(d)?.toUint8Array();
      if (out) return out;
    }
  }
  const buf = createHash("sha1").update(toNodeBuffer(bytes)).digest();
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function sha256(input: Uint8Array | string): Uint8Array {
  const bytes = typeof input === "string" ? utf8(input) : input;
  if (hasNativeCrypto() && bytes.length > 0) {
    const d = Data!.fromUint8Array(bytes);
    if (d) {
      const out = Crypto!.sha256(d)?.toUint8Array();
      if (out) return out;
    }
  }
  const buf = createHash("sha256").update(toNodeBuffer(bytes)).digest();
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function sha384(input: Uint8Array | string): Uint8Array {
  const bytes = typeof input === "string" ? utf8(input) : input;
  if (hasNativeCrypto() && bytes.length > 0) {
    const d = Data!.fromUint8Array(bytes);
    if (d) {
      const out = Crypto!.sha384(d)?.toUint8Array();
      if (out) return out;
    }
  }
  const buf = createHash("sha384").update(toNodeBuffer(bytes)).digest();
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function sha512(input: Uint8Array | string): Uint8Array {
  const bytes = typeof input === "string" ? utf8(input) : input;
  if (hasNativeCrypto() && bytes.length > 0) {
    const d = Data!.fromUint8Array(bytes);
    if (d) {
      const out = Crypto!.sha512(d)?.toUint8Array();
      if (out) return out;
    }
  }
  const buf = createHash("sha512").update(toNodeBuffer(bytes)).digest();
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export class HashStream {
  private readonly h;
  constructor(algorithm: "sha1" | "sha256") {
    this.h = createHash(algorithm);
  }
  update(chunk: Uint8Array): this {
    this.h.update(toNodeBuffer(chunk));
    return this;
  }
  digest(): Uint8Array {
    const buf = this.h.digest();
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
}

export function hmacSha1(key: Uint8Array, message: Uint8Array | string): Uint8Array {
  const msg = typeof message === "string" ? utf8(message) : message;
  if (hasNativeCrypto() && key.length > 0) {
    const kd = Data!.fromUint8Array(key);
    const md = Data!.fromUint8Array(msg);
    if (kd && md) {
      const out = Crypto!.hmacSHA1(md, kd)?.toUint8Array();
      if (out) return out;
    }
  }
  const buf = createHmac("sha1", toNodeBuffer(key)).update(toNodeBuffer(msg)).digest();
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function hmacSha256(key: Uint8Array, message: Uint8Array | string): Uint8Array {
  const msg = typeof message === "string" ? utf8(message) : message;
  if (hasNativeCrypto() && key.length > 0) {
    const kd = Data!.fromUint8Array(key);
    const md = Data!.fromUint8Array(msg);
    if (kd && md) {
      const out = Crypto!.hmacSHA256(md, kd)?.toUint8Array();
      if (out) return out;
    }
  }
  const buf = createHmac("sha256", toNodeBuffer(key)).update(toNodeBuffer(msg)).digest();
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function pbkdf2Fallback(
  prf: (k: Uint8Array, m: Uint8Array) => Uint8Array,
  hLen: number,
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  keyLen: number
): Uint8Array {
  const out = new Uint8Array(keyLen);
  const blocks = Math.ceil(keyLen / hLen);
  const saltBlock = new Uint8Array(salt.length + 4);
  saltBlock.set(salt, 0);
  const dv = new DataView(saltBlock.buffer);

  for (let i = 1; i <= blocks; i++) {
    dv.setUint32(salt.length, i, false);
    let u = prf(password, saltBlock);
    const t = new Uint8Array(u);
    for (let c = 1; c < iterations; c++) {
      u = prf(password, u);
      for (let k = 0; k < hLen; k++) t[k] ^= u[k];
    }
    const destOff = (i - 1) * hLen;
    const take = Math.min(hLen, keyLen - destOff);
    out.set(t.subarray(0, take), destOff);
  }
  return out;
}

export function pbkdf2HmacSha256(
  password: Uint8Array | string,
  salt: Uint8Array,
  iterations: number,
  keyLen: number
): Uint8Array {
  const pw = typeof password === "string" ? utf8(password) : password;
  if (typeof pbkdf2Sync === "function") {
    try {
      const buf = pbkdf2Sync(toNodeBuffer(pw), toNodeBuffer(salt), iterations, keyLen, "sha256");
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    } catch {
      // 回退到显式 HMAC 循环
    }
  }
  return pbkdf2Fallback(hmacSha256, 32, pw, salt, iterations, keyLen);
}

export function pbkdf2HmacSha1(
  password: Uint8Array | string,
  salt: Uint8Array,
  iterations: number,
  keyLen: number
): Uint8Array {
  const pw = typeof password === "string" ? utf8(password) : password;
  if (typeof pbkdf2Sync === "function") {
    try {
      const buf = pbkdf2Sync(toNodeBuffer(pw), toNodeBuffer(salt), iterations, keyLen, "sha1");
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    } catch {
      // 回退到显式 HMAC 循环
    }
  }
  return pbkdf2Fallback(hmacSha1, 20, pw, salt, iterations, keyLen);
}

// ── 纯 TypeScript AES-128 / 192 / 256 分组密码 ─────────────────────────────

const SBOX = new Uint8Array([
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]);

const INV_SBOX = new Uint8Array(256);
for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;

const RCON = new Uint8Array([
  0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a,
]);

function xtime(a: number): number {
  return ((a << 1) ^ ((a & 0x80) !== 0 ? 0x1b : 0)) & 0xff;
}

function mul(a: number, b: number): number {
  let res = 0;
  let aa = a & 0xff;
  let bb = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if ((bb & 1) !== 0) res ^= aa;
    aa = xtime(aa);
    bb >>= 1;
  }
  return res;
}

export class AesCipher {
  private readonly nr: number;
  private readonly rk: Uint8Array;

  constructor(key: Uint8Array) {
    if (key.length !== 16 && key.length !== 24 && key.length !== 32) {
      throw new Error(`Unsupported AES key length: ${key.length}`);
    }
    const nk = key.length >> 2;
    this.nr = nk + 6;
    const totalWords = 4 * (this.nr + 1);
    const rk = new Uint8Array(totalWords * 4);
    rk.set(key, 0);

    const temp = new Uint8Array(4);
    for (let i = nk; i < totalWords; i++) {
      const prev = (i - 1) * 4;
      temp[0] = rk[prev];
      temp[1] = rk[prev + 1];
      temp[2] = rk[prev + 2];
      temp[3] = rk[prev + 3];

      if (i % nk === 0) {
        const t = temp[0];
        temp[0] = SBOX[temp[1]] ^ RCON[i / nk];
        temp[1] = SBOX[temp[2]];
        temp[2] = SBOX[temp[3]];
        temp[3] = SBOX[t];
      } else if (nk > 6 && i % nk === 4) {
        temp[0] = SBOX[temp[0]];
        temp[1] = SBOX[temp[1]];
        temp[2] = SBOX[temp[2]];
        temp[3] = SBOX[temp[3]];
      }

      const base = (i - nk) * 4;
      const dst = i * 4;
      rk[dst] = rk[base] ^ temp[0];
      rk[dst + 1] = rk[base + 1] ^ temp[1];
      rk[dst + 2] = rk[base + 2] ^ temp[2];
      rk[dst + 3] = rk[base + 3] ^ temp[3];
    }
    this.rk = rk;
  }

  encryptBlock(block: Uint8Array, out = new Uint8Array(16)): Uint8Array {
    const s = new Uint8Array(16);
    for (let i = 0; i < 16; i++) s[i] = block[i] ^ this.rk[i];

    for (let round = 1; round < this.nr; round++) {
      // SubBytes + ShiftRows
      const t0 = SBOX[s[0]],  t1 = SBOX[s[5]],  t2 = SBOX[s[10]], t3 = SBOX[s[15]];
      const t4 = SBOX[s[4]],  t5 = SBOX[s[9]],  t6 = SBOX[s[14]], t7 = SBOX[s[3]];
      const t8 = SBOX[s[8]],  t9 = SBOX[s[13]], t10 = SBOX[s[2]], t11 = SBOX[s[7]];
      const t12 = SBOX[s[12]], t13 = SBOX[s[1]], t14 = SBOX[s[6]], t15 = SBOX[s[11]];

      const ro = round * 16;
      const mixCol = (a0: number, a1: number, a2: number, a3: number, idx: number) => {
        const x = a0 ^ a1 ^ a2 ^ a3;
        s[idx] = a0 ^ x ^ xtime(a0 ^ a1) ^ this.rk[ro + idx];
        s[idx + 1] = a1 ^ x ^ xtime(a1 ^ a2) ^ this.rk[ro + idx + 1];
        s[idx + 2] = a2 ^ x ^ xtime(a2 ^ a3) ^ this.rk[ro + idx + 2];
        s[idx + 3] = a3 ^ x ^ xtime(a3 ^ a0) ^ this.rk[ro + idx + 3];
      };
      mixCol(t0, t1, t2, t3, 0);
      mixCol(t4, t5, t6, t7, 4);
      mixCol(t8, t9, t10, t11, 8);
      mixCol(t12, t13, t14, t15, 12);
    }

    const ro = this.nr * 16;
    out[0] = SBOX[s[0]] ^ this.rk[ro];
    out[1] = SBOX[s[5]] ^ this.rk[ro + 1];
    out[2] = SBOX[s[10]] ^ this.rk[ro + 2];
    out[3] = SBOX[s[15]] ^ this.rk[ro + 3];
    out[4] = SBOX[s[4]] ^ this.rk[ro + 4];
    out[5] = SBOX[s[9]] ^ this.rk[ro + 5];
    out[6] = SBOX[s[14]] ^ this.rk[ro + 6];
    out[7] = SBOX[s[3]] ^ this.rk[ro + 7];
    out[8] = SBOX[s[8]] ^ this.rk[ro + 8];
    out[9] = SBOX[s[13]] ^ this.rk[ro + 9];
    out[10] = SBOX[s[2]] ^ this.rk[ro + 10];
    out[11] = SBOX[s[7]] ^ this.rk[ro + 11];
    out[12] = SBOX[s[12]] ^ this.rk[ro + 12];
    out[13] = SBOX[s[1]] ^ this.rk[ro + 13];
    out[14] = SBOX[s[6]] ^ this.rk[ro + 14];
    out[15] = SBOX[s[11]] ^ this.rk[ro + 15];
    return out;
  }

  decryptBlock(block: Uint8Array, out = new Uint8Array(16)): Uint8Array {
    const s = new Uint8Array(16);
    const lastRo = this.nr * 16;
    for (let i = 0; i < 16; i++) s[i] = block[i] ^ this.rk[lastRo + i];

    for (let round = this.nr - 1; round >= 1; round--) {
      // InvShiftRows + InvSubBytes
      const t0 = INV_SBOX[s[0]],  t1 = INV_SBOX[s[13]], t2 = INV_SBOX[s[10]], t3 = INV_SBOX[s[7]];
      const t4 = INV_SBOX[s[4]],  t5 = INV_SBOX[s[1]],  t6 = INV_SBOX[s[14]], t7 = INV_SBOX[s[11]];
      const t8 = INV_SBOX[s[8]],  t9 = INV_SBOX[s[5]],  t10 = INV_SBOX[s[2]], t11 = INV_SBOX[s[15]];
      const t12 = INV_SBOX[s[12]], t13 = INV_SBOX[s[9]], t14 = INV_SBOX[s[6]], t15 = INV_SBOX[s[3]];

      const ro = round * 16;
      const invMixCol = (x0: number, x1: number, x2: number, x3: number, idx: number) => {
        const a0 = x0 ^ this.rk[ro + idx];
        const a1 = x1 ^ this.rk[ro + idx + 1];
        const a2 = x2 ^ this.rk[ro + idx + 2];
        const a3 = x3 ^ this.rk[ro + idx + 3];
        s[idx] = mul(a0, 0x0e) ^ mul(a1, 0x0b) ^ mul(a2, 0x0d) ^ mul(a3, 0x09);
        s[idx + 1] = mul(a0, 0x09) ^ mul(a1, 0x0e) ^ mul(a2, 0x0b) ^ mul(a3, 0x0d);
        s[idx + 2] = mul(a0, 0x0d) ^ mul(a1, 0x09) ^ mul(a2, 0x0e) ^ mul(a3, 0x0b);
        s[idx + 3] = mul(a0, 0x0b) ^ mul(a1, 0x0d) ^ mul(a2, 0x09) ^ mul(a3, 0x0e);
      };
      invMixCol(t0, t1, t2, t3, 0);
      invMixCol(t4, t5, t6, t7, 4);
      invMixCol(t8, t9, t10, t11, 8);
      invMixCol(t12, t13, t14, t15, 12);
    }

    out[0] = INV_SBOX[s[0]] ^ this.rk[0];
    out[1] = INV_SBOX[s[13]] ^ this.rk[1];
    out[2] = INV_SBOX[s[10]] ^ this.rk[2];
    out[3] = INV_SBOX[s[7]] ^ this.rk[3];
    out[4] = INV_SBOX[s[4]] ^ this.rk[4];
    out[5] = INV_SBOX[s[1]] ^ this.rk[5];
    out[6] = INV_SBOX[s[14]] ^ this.rk[6];
    out[7] = INV_SBOX[s[11]] ^ this.rk[7];
    out[8] = INV_SBOX[s[8]] ^ this.rk[8];
    out[9] = INV_SBOX[s[5]] ^ this.rk[9];
    out[10] = INV_SBOX[s[2]] ^ this.rk[10];
    out[11] = INV_SBOX[s[15]] ^ this.rk[11];
    out[12] = INV_SBOX[s[12]] ^ this.rk[12];
    out[13] = INV_SBOX[s[9]] ^ this.rk[13];
    out[14] = INV_SBOX[s[6]] ^ this.rk[14];
    out[15] = INV_SBOX[s[3]] ^ this.rk[15];
    return out;
  }
}

// ── AES-CBC + PKCS#7 ────────────────────────────────────────────────────────

export function aesCbcEncryptPkcs7(key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array): Uint8Array {
  if (iv.length !== 16) throw new Error("AES-CBC IV must be 16 bytes");
  const aes = new AesCipher(key);
  const padLen = 16 - (plaintext.length % 16);
  const padded = new Uint8Array(plaintext.length + padLen);
  padded.set(plaintext, 0);
  padded.fill(padLen, plaintext.length);

  const out = new Uint8Array(padded.length);
  const prev = new Uint8Array(iv);
  const block = new Uint8Array(16);
  for (let off = 0; off < padded.length; off += 16) {
    for (let i = 0; i < 16; i++) block[i] = padded[off + i] ^ prev[i];
    aes.encryptBlock(block, prev);
    out.set(prev, off);
  }
  return out;
}

export function aesCbcDecryptPkcs7(key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  if (iv.length !== 16) throw new Error("AES-CBC IV must be 16 bytes");
  if (ciphertext.length === 0 || ciphertext.length % 16 !== 0) {
    throw new Error("Invalid AES-CBC ciphertext length");
  }
  const aes = new AesCipher(key);
  const out = new Uint8Array(ciphertext.length);
  const prev = new Uint8Array(iv);
  const dec = new Uint8Array(16);
  for (let off = 0; off < ciphertext.length; off += 16) {
    const c = ciphertext.subarray(off, off + 16);
    aes.decryptBlock(c, dec);
    for (let i = 0; i < 16; i++) out[off + i] = dec[i] ^ prev[i];
    prev.set(c);
  }
  const padLen = out[out.length - 1];
  if (padLen < 1 || padLen > 16) {
    throw new Error("Invalid PKCS#7 padding");
  }
  let diff = 0;
  for (let i = out.length - padLen; i < out.length; i++) {
    diff |= out[i] ^ padLen;
  }
  if (diff !== 0) {
    throw new Error("Invalid PKCS#7 padding");
  }
  return out.subarray(0, out.length - padLen);
}

// ── AES-GCM（遵循 NIST SP 800-38D，支持 12 字节及 GSA 16 字节 IV）───────────

const GCM_R = 0xe1000000000000000000000000000000n;

function blockToBigInt128(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = 0; i < 16; i++) {
    v = (v << 8n) | BigInt(b[i]);
  }
  return v;
}

function bigInt128ToBlock(v: bigint): Uint8Array {
  const out = new Uint8Array(16);
  let x = v;
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function gf128Mul(x: bigint, y: bigint): bigint {
  let z = 0n;
  let v = y;
  for (let i = 127; i >= 0; i--) {
    if (((x >> BigInt(i)) & 1n) === 1n) {
      z ^= v;
    }
    if ((v & 1n) === 0n) {
      v >>= 1n;
    } else {
      v = (v >> 1n) ^ GCM_R;
    }
  }
  return z;
}

function ghashBlocks(h: bigint, parts: Uint8Array[]): Uint8Array {
  let y = 0n;
  const block = new Uint8Array(16);
  for (const part of parts) {
    for (let off = 0; off < part.length; off += 16) {
      block.fill(0);
      const take = Math.min(16, part.length - off);
      block.set(part.subarray(off, off + take), 0);
      y = gf128Mul(y ^ blockToBigInt128(block), h);
    }
  }
  return bigInt128ToBlock(y);
}

function inc32(counter: Uint8Array): Uint8Array {
  const out = new Uint8Array(counter);
  const dv = new DataView(out.buffer);
  dv.setUint32(12, (dv.getUint32(12, false) + 1) >>> 0, false);
  return out;
}

function deriveGcmJ0(h: bigint, iv: Uint8Array): Uint8Array {
  if (iv.length === 0) throw new Error("AES-GCM IV must not be empty");
  if (iv.length === 12) {
    const j0 = new Uint8Array(16);
    j0.set(iv, 0);
    j0[15] = 1;
    return j0;
  }
  const lenBlock = new Uint8Array(16);
  new DataView(lenBlock.buffer).setBigUint64(8, BigInt(iv.length) * 8n, false);
  return ghashBlocks(h, [iv, lenBlock]);
}

function gctr(aes: AesCipher, icb: Uint8Array, input: Uint8Array): Uint8Array {
  if (input.length === 0) return new Uint8Array(0);
  const out = new Uint8Array(input.length);
  let cb: Uint8Array = new Uint8Array(icb);
  const ks = new Uint8Array(16);
  for (let off = 0; off < input.length; off += 16) {
    aes.encryptBlock(cb, ks);
    const take = Math.min(16, input.length - off);
    for (let i = 0; i < take; i++) {
      out[off + i] = input[off + i] ^ ks[i];
    }
    cb = inc32(cb);
  }
  return out;
}

function gcmLengthsBlock(aadLen: number, cipherLen: number): Uint8Array {
  const b = new Uint8Array(16);
  const dv = new DataView(b.buffer);
  dv.setBigUint64(0, BigInt(aadLen) * 8n, false);
  dv.setBigUint64(8, BigInt(cipherLen) * 8n, false);
  return b;
}

/** AES-GCM 加密，返回 `ciphertext || 16B tag`。支持 12B / 16B 等任意非空 IV。 */
export function aesGcmEncrypt(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(0)
): Uint8Array {
  const aes = new AesCipher(key);
  const h = blockToBigInt128(aes.encryptBlock(new Uint8Array(16)));
  const j0 = deriveGcmJ0(h, iv);
  const ciphertext = gctr(aes, inc32(j0), plaintext);
  const s = ghashBlocks(h, [aad, ciphertext, gcmLengthsBlock(aad.length, ciphertext.length)]);
  const tag = gctr(aes, j0, s);
  return concat(ciphertext, tag);
}

/** AES-GCM 解密（输入末尾含 16B 认证标签），标签不匹配时抛出异常。 */
export function aesGcmDecrypt(
  key: Uint8Array,
  iv: Uint8Array,
  ciphertextAndTag: Uint8Array,
  aad: Uint8Array = new Uint8Array(0)
): Uint8Array {
  if (ciphertextAndTag.length < 16) {
    throw new Error("AES-GCM ciphertext shorter than 16-byte tag");
  }
  const ciphertext = ciphertextAndTag.subarray(0, ciphertextAndTag.length - 16);
  const tag = ciphertextAndTag.subarray(ciphertextAndTag.length - 16);

  const aes = new AesCipher(key);
  const h = blockToBigInt128(aes.encryptBlock(new Uint8Array(16)));
  const j0 = deriveGcmJ0(h, iv);
  const s = ghashBlocks(h, [aad, ciphertext, gcmLengthsBlock(aad.length, ciphertext.length)]);
  const expectedTag = gctr(aes, j0, s);

  let diff = 0;
  for (let i = 0; i < 16; i++) {
    diff |= expectedTag[i] ^ tag[i];
  }
  if (diff !== 0) {
    throw new Error("AES-GCM authentication tag mismatch");
  }
  return gctr(aes, inc32(j0), ciphertext);
}

// ── CRC32 与 DEFLATE / Zlib ─────────────────────────────────────────────────

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32Update(crc: number, chunk: Uint8Array): number {
  let c = (crc ^ 0xffffffff) >>> 0;
  for (let i = 0; i < chunk.length; i++) {
    c = CRC32_TABLE[(c ^ chunk[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function crc32(bytes: Uint8Array): number {
  return crc32Update(0, bytes);
}

function fromZlibBuffer(buf: { buffer: ArrayBufferLike; byteOffset: number; byteLength: number }): Uint8Array {
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength).slice();
}

export function deflateRaw(bytes: Uint8Array, level = 6): Uint8Array {
  return fromZlibBuffer(deflateRawSync(toNodeBuffer(bytes), { level }));
}

export function inflateRaw(bytes: Uint8Array): Uint8Array {
  return fromZlibBuffer(inflateRawSync(toNodeBuffer(bytes)));
}

export function inflateZlib(bytes: Uint8Array): Uint8Array {
  return fromZlibBuffer(inflateSync(toNodeBuffer(bytes)));
}
