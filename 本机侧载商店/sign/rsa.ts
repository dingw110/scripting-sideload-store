// 纯 TypeScript 2048-bit RSA（BigInt）：
// - 生成 2048-bit RSA 私钥（含小素数筛 + Miller-Rabin 素性检测 + CRT 参数 dP/dQ/qInv）
// - PKCS#8 DER 编解码、PKCS#1 RSAPublicKey DER 编码
// - PKCS#1 v1.5 SHA-256 签名（CRT 加速 + 故障自检）与验签
// - PKCS#10 CSR 生成（PEM）
// - Keychain 安全持久化（不落明文盘）

import { concat, fromBase64, toBase64 } from "../core/bytes";
import { randomBytes, sha256 } from "./crypto_pure";
import * as der from "./der";

declare const Keychain:
  | {
      set(key: string, value: string): boolean;
      get(key: string): string | null;
      remove(key: string): boolean;
    }
  | undefined;

export const SIGNING_KEY_KEYCHAIN_ID = "localstore_signing_key_pkcs8_v1";

export interface RsaPrivateKey {
  n: bigint;
  e: bigint;
  d: bigint;
  p: bigint;
  q: bigint;
  dP: bigint;
  dQ: bigint;
  qInv: bigint;
}

const SMALL_PRIMES: number[] = (() => {
  const limit = 2048;
  const sieve = new Uint8Array(limit + 1);
  const out: number[] = [];
  for (let i = 3; i <= limit; i += 2) {
    if (!sieve[i]) {
      out.push(i);
      for (let j = i * i; j <= limit; j += i * 2) sieve[j] = 1;
    }
  }
  return out;
})();

const MR_BASES = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];

export function bytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = 0; i < bytes.length; i++) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

export function bigIntToBytes(n: bigint, fixedLength?: number): Uint8Array {
  if (n < 0n) throw new Error("Negative BigInt");
  if (n === 0n) {
    return new Uint8Array(fixedLength ?? 1);
  }
  let hex = n.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  const raw = new Uint8Array(hex.length >> 1);
  for (let i = 0; i < raw.length; i++) {
    raw[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  if (fixedLength === undefined) return raw;
  if (raw.length > fixedLength) {
    throw new Error(`BigInt byte length ${raw.length} exceeds ${fixedLength}`);
  }
  if (raw.length === fixedLength) return raw;
  const padded = new Uint8Array(fixedLength);
  padded.set(raw, fixedLength - raw.length);
  return padded;
}

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  if (mod === 1n) return 0n;
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    e >>= 1n;
    if (e > 0n) {
      b = (b * b) % mod;
    }
  }
  return result;
}

export function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

export function modInverse(a: bigint, m: bigint): bigint {
  let oldR = ((a % m) + m) % m;
  let r = m;
  let oldS = 1n;
  let s = 0n;
  while (r !== 0n) {
    const q = oldR / r;
    const nextR = oldR - q * r;
    oldR = r;
    r = nextR;
    const nextS = oldS - q * s;
    oldS = s;
    s = nextS;
  }
  if (oldR !== 1n) {
    throw new Error("Modular inverse does not exist");
  }
  return ((oldS % m) + m) % m;
}

function isProbablePrime(n: bigint): boolean {
  if (n < 2n) return false;
  if ((n & 1n) === 0n) return n === 2n;
  for (let i = 0; i < SMALL_PRIMES.length; i++) {
    const p = BigInt(SMALL_PRIMES[i]);
    if (n === p) return true;
    if (n % p === 0n) return false;
  }

  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s++;
  }

  witnessLoop: for (let i = 0; i < MR_BASES.length; i++) {
    const a = MR_BASES[i];
    if (a >= n - 1n) continue;
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let r = 1; r < s; r++) {
      x = (x * x) % n;
      if (x === n - 1n) continue witnessLoop;
      if (x === 1n) return false;
    }
    return false;
  }
  return true;
}

function generatePrime(bitsCount: number, e: bigint): bigint {
  const byteLen = bitsCount >> 3;
  while (true) {
    const buf = randomBytes(byteLen);
    // 置高两位为 11，确保两个 1024-bit 素数相乘严格满 2048-bit
    buf[0] |= 0xc0;
    buf[byteLen - 1] |= 0x01;
    let candidate = bytesToBigInt(buf);
    for (let step = 0; step < 512; step++, candidate += 2n) {
      // 防止越界超过 bitsCount 位
      if (candidate >= 1n << BigInt(bitsCount)) break;
      if ((candidate - 1n) % e === 0n) continue;
      if (isProbablePrime(candidate)) {
        return candidate;
      }
    }
  }
}

export function generateRsa2048Key(): RsaPrivateKey {
  const e = 65537n;
  const p = generatePrime(1024, e);
  let q = generatePrime(1024, e);
  const minDiff = 1n << 900n;
  while (q === p || (p > q ? p - q : q - p) < minDiff) {
    q = generatePrime(1024, e);
  }
  const n = p * q;
  const phi = (p - 1n) * (q - 1n);
  const d = modInverse(e, phi);
  const dP = d % (p - 1n);
  const dQ = d % (q - 1n);
  const qInv = modInverse(q, p);
  return { n, e, d, p, q, dP, dQ, qInv };
}

/** 编码 PKCS#1 RSAPublicKey DER: SEQUENCE { modulus, publicExponent }。 */
export function encodePkcs1PublicKeyDer(key: Pick<RsaPrivateKey, "n" | "e">): Uint8Array {
  return der.seq([der.intBig(key.n), der.intBig(key.e)]);
}

/** 编码 SubjectPublicKeyInfo DER。 */
export function encodeSpkiDer(key: Pick<RsaPrivateKey, "n" | "e">): Uint8Array {
  const pubPkcs1 = encodePkcs1PublicKeyDer(key);
  return der.seq([
    der.seq([der.oid("1.2.840.113549.1.1.1"), der.nullDer()]),
    der.bits(pubPkcs1),
  ]);
}

/** 编码 PKCS#8 PrivateKeyInfo v0 DER。 */
export function encodePkcs8PrivateKeyDer(key: RsaPrivateKey): Uint8Array {
  const rsaPriv = der.seq([
    der.int(0),
    der.intBig(key.n),
    der.intBig(key.e),
    der.intBig(key.d),
    der.intBig(key.p),
    der.intBig(key.q),
    der.intBig(key.dP),
    der.intBig(key.dQ),
    der.intBig(key.qInv),
  ]);
  return der.seq([
    der.int(0),
    der.seq([der.oid("1.2.840.113549.1.1.1"), der.nullDer()]),
    der.octets(rsaPriv),
  ]);
}

function readPositiveDerInt(t: der.Tlv): bigint {
  if (t.tag !== 0x02) throw new Error("Expected DER INTEGER");
  return bytesToBigInt(t.content);
}

/** 解码 PKCS#8 PrivateKeyInfo DER（或裸 PKCS#1 RSAPrivateKey DER）。 */
export function decodePkcs8PrivateKeyDer(derBytes: Uint8Array): RsaPrivateKey {
  const [outer] = der.readTlv(derBytes);
  if (outer.tag !== 0x30) throw new Error("Not a SEQUENCE");
  const outerItems = der.children(outer.content);

  let rsaItems: der.Tlv[];
  if (outerItems.length >= 9 && outerItems[0].tag === 0x02 && outerItems[1].tag === 0x02) {
    rsaItems = outerItems;
  } else if (outerItems.length >= 3 && outerItems[2].tag === 0x04) {
    const [inner] = der.readTlv(outerItems[2].content);
    if (inner.tag !== 0x30) throw new Error("Invalid PKCS#8 inner RSAPrivateKey");
    rsaItems = der.children(inner.content);
  } else {
    throw new Error("Unsupported RSA private key format");
  }

  if (rsaItems.length < 9) {
    throw new Error("Incomplete RSAPrivateKey");
  }
  const n = readPositiveDerInt(rsaItems[1]);
  const e = readPositiveDerInt(rsaItems[2]);
  const d = readPositiveDerInt(rsaItems[3]);
  const p = readPositiveDerInt(rsaItems[4]);
  const q = readPositiveDerInt(rsaItems[5]);
  const dP = readPositiveDerInt(rsaItems[6]);
  const dQ = readPositiveDerInt(rsaItems[7]);
  const qInv = readPositiveDerInt(rsaItems[8]);
  if (n <= 0n || e <= 0n || p * q !== n) {
    throw new Error("Corrupted RSA private key parameters");
  }
  return { n, e, d, p, q, dP, dQ, qInv };
}

export function decodePkcs8Pem(pem: string): RsaPrivateKey {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  return decodePkcs8PrivateKeyDer(fromBase64(body));
}

// SHA-256 DigestInfo 前缀: SEQUENCE { SEQUENCE { OID sha256, NULL }, OCTET STRING(32) }
const SHA256_DIGEST_INFO_PREFIX = new Uint8Array([
  0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
  0x00, 0x04, 0x20,
]);

export function rsaModulusByteLength(n: bigint): number {
  const hex = n.toString(16);
  return Math.ceil(hex.length / 2);
}

/** 对已有 32 字节 SHA-256 摘要执行 RSASSA-PKCS1-v1_5 签名。 */
export function rsaSignPkcs1v15Sha256Digest(key: RsaPrivateKey, digest32: Uint8Array): Uint8Array {
  if (digest32.length !== 32) {
    throw new Error(`SHA-256 digest must be 32 bytes, got ${digest32.length}`);
  }
  const k = rsaModulusByteLength(key.n);
  const t = concat(SHA256_DIGEST_INFO_PREFIX, digest32);
  if (k < t.length + 11) {
    throw new Error("RSA modulus too short for PKCS#1 v1.5 SHA-256");
  }
  const em = new Uint8Array(k);
  em[0] = 0x00;
  em[1] = 0x01;
  const psEnd = k - t.length - 1;
  em.fill(0xff, 2, psEnd);
  em[psEnd] = 0x00;
  em.set(t, psEnd + 1);

  const m = bytesToBigInt(em);
  const m1 = modPow(m % key.p, key.dP, key.p);
  const m2 = modPow(m % key.q, key.dQ, key.q);
  const diff = (((m1 - m2) % key.p) + key.p) % key.p;
  const h = (key.qInv * diff) % key.p;
  const s = m2 + h * key.q;

  // CRT 故障保护校验：验算 s^e mod n === m
  if (modPow(s, key.e, key.n) !== m) {
    throw new Error("RSA CRT fault check failed");
  }
  return bigIntToBytes(s, k);
}

/** 对消息字节执行 SHA-256 + RSASSA-PKCS1-v1_5 签名。 */
export function rsaSignPkcs1v15Sha256(key: RsaPrivateKey, message: Uint8Array): Uint8Array {
  return rsaSignPkcs1v15Sha256Digest(key, sha256(message));
}

/** 验证 RSASSA-PKCS1-v1_5 SHA-256 签名。 */
export function rsaVerifyPkcs1v15Sha256(
  pub: Pick<RsaPrivateKey, "n" | "e">,
  message: Uint8Array,
  signature: Uint8Array
): boolean {
  const k = rsaModulusByteLength(pub.n);
  if (signature.length !== k) return false;
  const s = bytesToBigInt(signature);
  if (s >= pub.n) return false;
  const m = modPow(s, pub.e, pub.n);
  const em = bigIntToBytes(m, k);
  const t = concat(SHA256_DIGEST_INFO_PREFIX, sha256(message));
  const psEnd = k - t.length - 1;
  if (psEnd < 10) return false;
  if (em[0] !== 0x00 || em[1] !== 0x01 || em[psEnd] !== 0x00) return false;
  for (let i = 2; i < psEnd; i++) {
    if (em[i] !== 0xff) return false;
  }
  for (let i = 0; i < t.length; i++) {
    if (em[psEnd + 1 + i] !== t[i]) return false;
  }
  return true;
}

/** 生成与 Xcode 一致的 PKCS#10 Certificate Signing Request (PEM)。 */
export function buildCsr(key: RsaPrivateKey, commonName = "LocalStore"): string {
  const rdn = (oidStr: string, val: Uint8Array) => der.set([der.seq([der.oid(oidStr), val])]);
  const subject = der.seq([
    rdn("2.5.4.6", der.printable("US")),
    rdn("2.5.4.10", der.utf8Der(commonName)),
    rdn("2.5.4.3", der.utf8Der(commonName)),
  ]);
  const spki = encodeSpkiDer(key);
  const info = der.seq([der.int(0), subject, spki, der.ctx(0, new Uint8Array(0))]);
  const sig = rsaSignPkcs1v15Sha256(key, info);
  const csr = der.seq([
    info,
    der.seq([der.oid("1.2.840.113549.1.1.11"), der.nullDer()]),
    der.bits(sig),
  ]);
  const b64 = toBase64(csr);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN CERTIFICATE REQUEST-----\n${lines.join("\n")}\n-----END CERTIFICATE REQUEST-----\n`;
}

// ── Keychain 持久化（在 Node 测试环境下提供内存兜底）─────────────────────────

let memoryKeyStore: Uint8Array | null = null;

export function loadSigningKey(): RsaPrivateKey | null {
  try {
    if (typeof Keychain !== "undefined" && Keychain !== null && typeof Keychain.get === "function") {
      const b64 = Keychain.get(SIGNING_KEY_KEYCHAIN_ID);
      if (!b64) return null;
      return decodePkcs8PrivateKeyDer(fromBase64(b64));
    }
    if (memoryKeyStore) {
      return decodePkcs8PrivateKeyDer(memoryKeyStore);
    }
  } catch {
    return null;
  }
  return null;
}

export function saveSigningKey(key: RsaPrivateKey): void {
  const pkcs8 = encodePkcs8PrivateKeyDer(key);
  if (typeof Keychain !== "undefined" && Keychain !== null && typeof Keychain.set === "function") {
    const ok = Keychain.set(SIGNING_KEY_KEYCHAIN_ID, toBase64(pkcs8));
    if (!ok) {
      throw new Error("无法将签名私钥保存到 Keychain");
    }
    return;
  }
  memoryKeyStore = pkcs8;
}

export function loadOrCreateSigningKey(): RsaPrivateKey {
  const existing = loadSigningKey();
  if (existing) return existing;
  const created = generateRsa2048Key();
  saveSigningKey(created);
  return created;
}

/**
 * 异步创建或加载 2048-bit RSA 签名私钥：
 * 优先使用宿主原生 WebCrypto C++/CommonCrypto 硬件生成（真机实测约 75ms，比纯 JS 快 40~60 倍且不阻塞 UI），
 * 不可用时自动回退纯 TypeScript 生成。
 */
export async function generateRsa2048KeyAsync(): Promise<RsaPrivateKey> {
  try {
    const subtle = (globalThis as Record<string, any>).crypto?.subtle;
    if (subtle && typeof subtle.generateKey === "function" && typeof subtle.exportKey === "function") {
      const kp = await subtle.generateKey(
        {
          name: "RSASSA-PKCS1-v1_5",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        },
        true,
        ["sign", "verify"]
      );
      const pkcs8Ab = (await subtle.exportKey("pkcs8", kp.privateKey)) as ArrayBuffer;
      return decodePkcs8PrivateKeyDer(new Uint8Array(pkcs8Ab));
    }
  } catch {
    // 回退纯 JS 生成
  }
  return generateRsa2048Key();
}

export async function loadOrCreateSigningKeyAsync(): Promise<RsaPrivateKey> {
  const existing = loadSigningKey();
  if (existing) return existing;
  const created = await generateRsa2048KeyAsync();
  saveSigningKey(created);
  return created;
}

export function keysEqual(a: RsaPrivateKey, b: RsaPrivateKey): boolean {
  return a.n === b.n && a.e === b.e && a.d === b.d;
}
