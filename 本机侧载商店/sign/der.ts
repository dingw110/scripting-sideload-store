// ASN.1 DER 最小编解码器：用于 PKCS#8 / PKCS#10 CSR / X.509 证书读取 / PKCS#12 / CMS SignedData / DER Entitlements。
// 涵盖 X.509 / PKCS#8 / PKCS#10 / PKCS#12 / CMS 所需最小子集。

import { concat, fromUtf8, utf8 } from "../core/bytes";

export function len(n: number): Uint8Array {
  if (n < 0x80) {
    return new Uint8Array([n]);
  }
  const bytes: number[] = [];
  let v = n >>> 0;
  // 支持超过 32 位但低于 Number.MAX_SAFE_INTEGER 的长度（虽然签名数据远小于 4 GiB）
  let big = BigInt(Math.trunc(n));
  while (big > 0n) {
    bytes.push(Number(big & 0xffn));
    big >>= 8n;
  }
  bytes.reverse();
  void v;
  const out = new Uint8Array(1 + bytes.length);
  out[0] = 0x80 | bytes.length;
  out.set(bytes, 1);
  return out;
}

export function tlv(tag: number, content: Uint8Array): Uint8Array {
  return concat(new Uint8Array([tag & 0xff]), len(content.length), content);
}

export function seq(parts: Uint8Array[]): Uint8Array {
  return tlv(0x30, concat(...parts));
}

export function set(parts: Uint8Array[]): Uint8Array {
  return tlv(0x31, concat(...parts));
}

export function intBytes(bigEndian: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bigEndian.length && bigEndian[start] === 0) {
    start++;
  }
  const trimmed = bigEndian.subarray(start);
  if (trimmed.length === 0) {
    return tlv(0x02, new Uint8Array([0]));
  }
  if ((trimmed[0] & 0x80) !== 0) {
    const padded = new Uint8Array(trimmed.length + 1);
    padded[0] = 0;
    padded.set(trimmed, 1);
    return tlv(0x02, padded);
  }
  return tlv(0x02, trimmed);
}

export function intBig(n: bigint): Uint8Array {
  if (n < 0n) throw new Error("Negative DER integer not supported here");
  if (n === 0n) return tlv(0x02, new Uint8Array([0]));
  let hex = n.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  const bytes = new Uint8Array(hex.length >> 1);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return intBytes(bytes);
}

export function int(n: number | bigint): Uint8Array {
  return intBig(typeof n === "bigint" ? n : BigInt(Math.trunc(n)));
}

export function oid(dotted: string): Uint8Array {
  const parts = dotted.split(".").map((p) => {
    const v = Number(p);
    if (!Number.isInteger(v) || v < 0) throw new Error(`Invalid OID arc: ${dotted}`);
    return v;
  });
  if (parts.length < 2) throw new Error(`Invalid OID: ${dotted}`);
  const body: number[] = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let p = BigInt(parts[i]);
    const chunk: number[] = [Number(p & 0x7fn)];
    p >>= 7n;
    while (p > 0n) {
      chunk.push(0x80 | Number(p & 0x7fn));
      p >>= 7n;
    }
    chunk.reverse();
    body.push(...chunk);
  }
  return tlv(0x06, new Uint8Array(body));
}

export function nullDer(): Uint8Array {
  return new Uint8Array([0x05, 0x00]);
}

export function utf8Der(s: string): Uint8Array {
  return tlv(0x0c, utf8(s));
}

export function printable(s: string): Uint8Array {
  return tlv(0x13, utf8(s));
}

export function ia5String(s: string): Uint8Array {
  return tlv(0x16, utf8(s));
}

export function octets(b: Uint8Array): Uint8Array {
  return tlv(0x04, b);
}

export function bits(b: Uint8Array): Uint8Array {
  const v = new Uint8Array(1 + b.length);
  v[0] = 0;
  v.set(b, 1);
  return tlv(0x03, v);
}

/** [n] EXPLICIT / constructed context tag (0xA0 | n). */
export function ctx(n: number, content: Uint8Array): Uint8Array {
  return tlv(0xa0 | (n & 0x1f), content);
}

/** [n] IMPLICIT primitive context tag (0x80 | n). */
export function ctxPrimitive(n: number, content: Uint8Array): Uint8Array {
  return tlv(0x80 | (n & 0x1f), content);
}

function divEuclid(a: number, b: number): number {
  const q = Math.trunc(a / b);
  const r = a % b;
  return r < 0 ? q - 1 : q;
}

function remEuclid(a: number, b: number): number {
  const r = a % b;
  return r < 0 ? r + Math.abs(b) : r;
}

/** Days since 1970-01-01 to [year, month, day], proleptic Gregorian. */
export function civilFromDays(zInput: number): [number, number, number] {
  const z = Math.trunc(zInput) + 719468;
  const era = divEuclid(z, 146097);
  const doe = remEuclid(z, 146097);
  const yoe = Math.trunc(
    (doe - Math.trunc(doe / 1460) + Math.trunc(doe / 36524) - Math.trunc(doe / 146096)) / 365
  );
  const y = yoe + era * 400;
  const doy = doe - (365 * yoe + Math.trunc(yoe / 4) - Math.trunc(yoe / 100));
  const mp = Math.trunc((5 * doy + 2) / 153);
  const d = doy - Math.trunc((153 * mp + 2) / 5) + 1;
  const m = mp < 10 ? mp + 3 : mp - 9;
  return [m <= 2 ? y + 1 : y, m, d];
}

export function utcTime(unixSeconds: number): Uint8Array {
  const u = Math.max(0, Math.floor(unixSeconds));
  const days = Math.floor(u / 86400);
  const secs = u % 86400;
  const [y, m, d] = civilFromDays(days);
  const pad2 = (v: number) => String(v).padStart(2, "0");
  const text = `${pad2(remEuclid(y, 100))}${pad2(m)}${pad2(d)}${pad2(Math.floor(secs / 3600))}${pad2(
    Math.floor((secs / 60) % 60)
  )}${pad2(secs % 60)}Z`;
  return tlv(0x17, utf8(text));
}

export interface Tlv {
  tag: number;
  raw: Uint8Array;
  content: Uint8Array;
}

export function readTlv(data: Uint8Array): [Tlv, Uint8Array] {
  if (data.length < 2) {
    throw new Error("truncated DER");
  }
  const tag = data[0];
  let length = 0;
  let header = 2;
  if ((data[1] & 0x80) === 0) {
    length = data[1];
    header = 2;
  } else {
    const n = data[1] & 0x7f;
    if (n === 0 || n > 4 || data.length < 2 + n) {
      throw new Error("bad DER length");
    }
    for (let i = 0; i < n; i++) {
      length = length * 256 + data[2 + i];
    }
    header = 2 + n;
  }
  const end = header + length;
  if (end > data.length) {
    throw new Error("truncated DER");
  }
  return [
    {
      tag,
      raw: data.subarray(0, end),
      content: data.subarray(header, end),
    },
    data.subarray(end),
  ];
}

export function children(content: Uint8Array): Tlv[] {
  const out: Tlv[] = [];
  let rest = content;
  while (rest.length > 0) {
    const [t, r] = readTlv(rest);
    out.push(t);
    rest = r;
  }
  return out;
}

export interface CertInfo {
  serial: Uint8Array; // full INTEGER TLV
  issuer: Uint8Array; // full Name TLV
  subject: Uint8Array; // full Name TLV
  spki: Uint8Array; // full SubjectPublicKeyInfo TLV
  notBefore: number;
  notAfter: number;
}

export function timeFromTlv(t: Tlv): number | undefined {
  let text: string;
  try {
    text = fromUtf8(t.content);
  } catch {
    return undefined;
  }
  if (!text.endsWith("Z")) return undefined;
  const body = text.slice(0, -1);
  const digits = (from: number, n: number): number | undefined => {
    if (from + n > body.length) return undefined;
    const sub = body.slice(from, from + n);
    if (!/^\d+$/.test(sub)) return undefined;
    return parseInt(sub, 10);
  };
  let year: number | undefined;
  let rest = 0;
  if (t.tag === 0x17) {
    const y2 = digits(0, 2);
    if (y2 === undefined) return undefined;
    year = y2 < 50 ? 2000 + y2 : 1900 + y2;
    rest = 2;
  } else if (t.tag === 0x18) {
    year = digits(0, 4);
    if (year === undefined) return undefined;
    rest = 4;
  } else {
    return undefined;
  }
  const mo = digits(rest, 2);
  const d = digits(rest + 2, 2);
  const h = digits(rest + 4, 2);
  const mi = digits(rest + 6, 2);
  const s = digits(rest + 8, 2);
  if (mo === undefined || d === undefined || h === undefined || mi === undefined || s === undefined) {
    return undefined;
  }
  const y = mo <= 2 ? year - 1 : year;
  const era = divEuclid(y, 400);
  const yoe = y - era * 400;
  const doy = Math.trunc((153 * (mo > 2 ? mo - 3 : mo + 9) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.trunc(yoe / 4) - Math.trunc(yoe / 100) + doy;
  const days = era * 146097 + doe - 719468;
  const unix = days * 86400 + h * 3600 + mi * 60 + s;
  return unix >= 0 ? unix : undefined;
}

export function certInfo(derBytes: Uint8Array): CertInfo {
  const [cert] = readTlv(derBytes);
  const parts = children(cert.content);
  if (parts.length < 3) {
    throw new Error("not a certificate");
  }
  const tbs = children(parts[0].content);
  const offset = tbs.length > 0 && tbs[0].tag === 0xa0 ? 1 : 0;
  const getRaw = (i: number): Uint8Array => {
    const item = tbs[offset + i];
    if (!item) throw new Error("short certificate");
    return item.raw;
  };
  let validity: Tlv[] = [];
  if (tbs[offset + 3]) {
    try {
      validity = children(tbs[offset + 3].content);
    } catch {
      validity = [];
    }
  }
  const notBefore = (validity[0] && timeFromTlv(validity[0])) ?? 0;
  const notAfter = (validity[1] && timeFromTlv(validity[1])) ?? 0;
  return {
    serial: getRaw(0),
    issuer: getRaw(2),
    subject: getRaw(4),
    spki: getRaw(5),
    notBefore,
    notAfter,
  };
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function bytesContainsSubslice(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0) return true;
  if (needle.length > haystack.length) return false;
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

/** 提取 X.509 Name 中首个指定 OID（如 2.5.4.3 = CN）的文本值。 */
export function nameValue(nameBytes: Uint8Array, dotted: string): string | undefined {
  try {
    const want = oid(dotted);
    const [n] = readTlv(nameBytes);
    for (const rdn of children(n.content)) {
      for (const atv of children(rdn.content)) {
        const kv = children(atv.content);
        if (kv.length === 2 && bytesEqual(kv[0].raw, want)) {
          return fromUtf8(kv[1].content);
        }
      }
    }
  } catch {
    return undefined;
  }
  return undefined;
}
