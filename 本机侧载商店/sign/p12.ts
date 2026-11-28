// RFC 7292 PKCS#12 (.p12) 读写器：
// - 写入：PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC) 加密私钥 + PKCS#12 SHA-256 MAC
//   用于：
//   1) SideStore / AltStore 包内嵌 `ALTCertificate.p12`（密码为 portal `machineId`）
//   2) 设置 › Apple 账号 › 证书 › 导出 .p12 供多设备共享同一开发证书
// - 读取：支持标准 OpenSSL 3 / Apple Security 导出的 PBES2 (HMAC-SHA1/SHA256 + AES-128/192/256-CBC) .p12

import {
  aesCbcDecryptPkcs7,
  aesCbcEncryptPkcs7,
  hmacSha256,
  pbkdf2HmacSha1,
  pbkdf2HmacSha256,
  randomBytes,
  sha1,
  sha256,
} from "./crypto_pure";
import * as der from "./der";
import {
  decodePkcs8PrivateKeyDer,
  encodePkcs1PublicKeyDer,
  encodePkcs8PrivateKeyDer,
  type RsaPrivateKey,
} from "./rsa";

const ITERATIONS = 2048;
const OID_DATA = "1.2.840.113549.1.7.1";
const OID_ENCRYPTED_DATA = "1.2.840.113549.1.7.6";
const OID_KEY_BAG = "1.2.840.113549.1.12.10.1.1";
const OID_SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2";
const OID_CERT_BAG = "1.2.840.113549.1.12.10.1.3";

const OLD_ENCRYPTION_MSG =
  "此 .p12 使用了旧版 RC2/3DES 加密，无法直接打开。请在原工具或 OpenSSL 3 中以现代 AES-256 格式导出后再导入。";

function encodeBmpString(s: string): Uint8Array {
  const units: number[] = [];
  for (let i = 0; i < s.length; i++) {
    units.push(s.charCodeAt(i));
  }
  const out = new Uint8Array(units.length * 2);
  for (let i = 0; i < units.length; i++) {
    out[i * 2] = (units[i] >> 8) & 0xff;
    out[i * 2 + 1] = units[i] & 0xff;
  }
  return out;
}

/** RFC 7292 Appendix B.2 PKCS#12 KDF (SHA-256: u = 32, v = 64)。 */
function pkcs12KdfSha256(
  password: string,
  salt: Uint8Array,
  id: number,
  iterations: number,
  outLen: number
): Uint8Array {
  const U = 32;
  const V = 64;
  const fill = (src: Uint8Array): Uint8Array => {
    if (src.length === 0) return new Uint8Array(0);
    const len = V * Math.ceil(src.length / V);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = src[i % src.length];
    return out;
  };

  const bmp = encodeBmpString(password);
  const pw = new Uint8Array(bmp.length + 2);
  pw.set(bmp, 0);
  const sFilled = fill(salt);
  const pFilled = fill(pw);
  const I = new Uint8Array(sFilled.length + pFilled.length);
  I.set(sFilled, 0);
  I.set(pFilled, sFilled.length);

  const D = new Uint8Array(V);
  D.fill(id & 0xff);

  const out = new Uint8Array(outLen);
  let written = 0;
  const B = new Uint8Array(V);

  while (written < outLen) {
    const di = new Uint8Array(D.length + I.length);
    di.set(D, 0);
    di.set(I, D.length);
    let A = sha256(di);
    for (let iter = 1; iter < iterations; iter++) {
      A = sha256(A);
    }
    for (let i = 0; i < V; i++) B[i] = A[i % A.length];

    for (let blockOff = 0; blockOff < I.length; blockOff += V) {
      let carry = 1;
      for (let k = V - 1; k >= 0; k--) {
        const sum = I[blockOff + k] + B[k] + carry;
        I[blockOff + k] = sum & 0xff;
        carry = sum >> 8;
      }
    }

    const take = Math.min(U, outLen - written);
    out.set(A.subarray(0, take), written);
    written += take;
  }
  return out;
}

function contentInfoData(content: Uint8Array): Uint8Array {
  return der.seq([der.oid(OID_DATA), der.ctx(0, der.octets(content))]);
}

function bagAttributes(localKeyId: Uint8Array, friendlyName: string): Uint8Array {
  return der.set([
    der.seq([
      der.oid("1.2.840.113549.1.9.20"),
      der.set([der.tlv(0x1e, encodeBmpString(friendlyName))]),
    ]),
    der.seq([der.oid("1.2.840.113549.1.9.21"), der.set([der.octets(localKeyId)])]),
  ]);
}

/** 将开发证书与 RSA 私钥打包为标准 PKCS#12 (.p12)。 */
export function buildP12(
  certDer: Uint8Array,
  key: RsaPrivateKey,
  password: string,
  friendlyName = "LocalStore"
): Uint8Array {
  const pkcs8 = encodePkcs8PrivateKeyDer(key);
  const localKeyId = sha1(certDer);
  const attrs = bagAttributes(localKeyId, friendlyName);

  const certBag = der.seq([
    der.oid(OID_CERT_BAG),
    der.ctx(
      0,
      der.seq([der.oid("1.2.840.113549.1.9.22.1"), der.ctx(0, der.octets(certDer))])
    ),
    attrs,
  ]);

  const salt = randomBytes(16);
  const iv = randomBytes(16);
  const aesKey = pbkdf2HmacSha256(password, salt, ITERATIONS, 32);
  const sealedKey = aesCbcEncryptPkcs7(aesKey, iv, pkcs8);

  const pbes2 = der.seq([
    der.oid("1.2.840.113549.1.5.13"),
    der.seq([
      der.seq([
        der.oid("1.2.840.113549.1.5.12"),
        der.seq([
          der.octets(salt),
          der.int(ITERATIONS),
          der.seq([der.oid("1.2.840.113549.2.9"), der.nullDer()]),
        ]),
      ]),
      der.seq([der.oid("2.16.840.1.101.3.4.1.42"), der.octets(iv)]),
    ]),
  ]);

  const keyBag = der.seq([
    der.oid(OID_SHROUDED_KEY_BAG),
    der.ctx(0, der.seq([pbes2, der.octets(sealedKey)])),
    attrs,
  ]);

  const authSafe = der.seq([
    contentInfoData(der.seq([certBag])),
    contentInfoData(der.seq([keyBag])),
  ]);

  const macSalt = randomBytes(16);
  const macKey = pkcs12KdfSha256(password, macSalt, 3, ITERATIONS, 32);
  const macDigest = hmacSha256(macKey, authSafe);
  const macData = der.seq([
    der.seq([
      der.seq([der.oid("2.16.840.1.101.3.4.2.1"), der.nullDer()]),
      der.octets(macDigest),
    ]),
    der.octets(macSalt),
    der.int(ITERATIONS),
  ]);

  return der.seq([der.int(3), contentInfoData(authSafe), macData]);
}

function isOid(t: der.Tlv, dotted: string): boolean {
  return der.bytesEqual(t.raw, der.oid(dotted));
}

function partsOf(t: der.Tlv): der.Tlv[] {
  if ((t.tag & 0x20) === 0) {
    throw new Error("无法解析此 .p12 文件结构");
  }
  return der.children(t.content);
}

function firstOf(content: Uint8Array): der.Tlv {
  return der.readTlv(content)[0];
}

function decryptPbes2(algTlv: der.Tlv, ciphertext: Uint8Array, password: string): Uint8Array {
  const alg = partsOf(algTlv);
  if (alg.length < 2 || !isOid(alg[0], "1.2.840.113549.1.5.13")) {
    throw new Error(OLD_ENCRYPTION_MSG);
  }
  const scheme = partsOf(alg[1]);
  if (scheme.length < 2) throw new Error(OLD_ENCRYPTION_MSG);
  const kdf = partsOf(scheme[0]);
  const enc = partsOf(scheme[1]);
  if (kdf.length < 2 || !isOid(kdf[0], "1.2.840.113549.1.5.12") || enc.length < 2) {
    throw new Error(OLD_ENCRYPTION_MSG);
  }

  const params = partsOf(kdf[1]);
  if (!params[0] || params[0].tag !== 0x04) throw new Error(OLD_ENCRYPTION_MSG);
  const salt = params[0].content;

  if (!params[1] || params[1].tag !== 0x02 || params[1].content.length > 4) {
    throw new Error(OLD_ENCRYPTION_MSG);
  }
  let iterations = 0;
  for (let i = 0; i < params[1].content.length; i++) {
    iterations = iterations * 256 + params[1].content[i];
  }
  if (iterations <= 0 || iterations > 1 << 24) {
    throw new Error(OLD_ENCRYPTION_MSG);
  }

  let useSha256 = false;
  const prfSeq = params.find((t) => t.tag === 0x30);
  if (prfSeq) {
    const prfParts = partsOf(prfSeq);
    if (!prfParts[0]) throw new Error(OLD_ENCRYPTION_MSG);
    if (isOid(prfParts[0], "1.2.840.113549.2.7")) {
      useSha256 = false;
    } else if (isOid(prfParts[0], "1.2.840.113549.2.9")) {
      useSha256 = true;
    } else {
      throw new Error(OLD_ENCRYPTION_MSG);
    }
  }

  let keySize = 0;
  if (isOid(enc[0], "2.16.840.1.101.3.4.1.2")) keySize = 16;
  else if (isOid(enc[0], "2.16.840.1.101.3.4.1.22")) keySize = 24;
  else if (isOid(enc[0], "2.16.840.1.101.3.4.1.42")) keySize = 32;
  else throw new Error(OLD_ENCRYPTION_MSG);

  const iv = enc[1].content;
  if (iv.length !== 16) throw new Error(OLD_ENCRYPTION_MSG);

  const key = useSha256
    ? pbkdf2HmacSha256(password, salt, iterations, keySize)
    : pbkdf2HmacSha1(password, salt, iterations, keySize);

  try {
    return aesCbcDecryptPkcs7(key, iv, ciphertext);
  } catch {
    throw new Error("Wrong password.");
  }
}

function extractDataContent(info: der.Tlv[]): Uint8Array {
  if (info.length >= 2 && isOid(info[0], OID_DATA) && info[1].tag === 0xa0) {
    const octets = firstOf(info[1].content);
    if (octets.tag !== 0x04) {
      throw new Error("无法解析此 .p12 文件结构");
    }
    return octets.content;
  }
  throw new Error("无法解析此 .p12 文件结构");
}

/** 读取 .p12 文件，返回匹配的 [certDer, rsaPrivateKey]。 */
export function openP12(p12Bytes: Uint8Array, password: string): [Uint8Array, RsaPrivateKey] {
  const pfx = partsOf(firstOf(p12Bytes));
  if (!pfx[1]) throw new Error("无法解析此 .p12 文件结构");
  const authSafe = extractDataContent(partsOf(pfx[1]));

  const certs: Uint8Array[] = [];
  const keys: Uint8Array[] = [];

  for (const infoItem of partsOf(firstOf(authSafe))) {
    const info = partsOf(infoItem);
    let bagsBytes: Uint8Array;
    if (info[0] && isOid(info[0], OID_ENCRYPTED_DATA)) {
      if (!info[1]) throw new Error(OLD_ENCRYPTION_MSG);
      const encrypted = partsOf(firstOf(info[1].content));
      if (!encrypted[1]) throw new Error(OLD_ENCRYPTION_MSG);
      const content = partsOf(encrypted[1]);
      if (!content[1] || !content[2] || content[2].tag !== 0x80) {
        throw new Error(OLD_ENCRYPTION_MSG);
      }
      bagsBytes = decryptPbes2(content[1], content[2].content, password);
    } else {
      bagsBytes = extractDataContent(info);
    }

    for (const bagItem of partsOf(firstOf(bagsBytes))) {
      const bag = partsOf(bagItem);
      if (!bag[0] || !bag[1]) continue;
      const value = firstOf(bag[1].content);
      if (isOid(bag[0], OID_CERT_BAG)) {
        const certParts = partsOf(value);
        if (certParts[1]) {
          certs.push(firstOf(certParts[1].content).content.slice());
        }
      } else if (isOid(bag[0], OID_KEY_BAG)) {
        keys.push(value.raw.slice());
      } else if (isOid(bag[0], OID_SHROUDED_KEY_BAG)) {
        const shrouded = partsOf(value);
        if (!shrouded[0] || !shrouded[1]) {
          throw new Error("无法解析此 .p12 文件结构");
        }
        keys.push(decryptPbes2(shrouded[0], shrouded[1].content, password));
      }
    }
  }

  if (keys.length === 0) {
    throw new Error(".p12 文件中不包含私钥。");
  }
  let key: RsaPrivateKey;
  try {
    key = decodePkcs8PrivateKeyDer(keys[0]);
  } catch {
    throw new Error("密码错误，或不是受支持的 RSA 私钥。");
  }

  const pubPkcs1 = encodePkcs1PublicKeyDer(key);
  const matchingCert = certs.find((c) => {
    try {
      const info = der.certInfo(c);
      return der.bytesContainsSubslice(info.spki, pubPkcs1);
    } catch {
      return false;
    }
  });
  if (!matchingCert) {
    throw new Error(".p12 文件中未找到与私钥匹配的证书。");
  }
  return [matchingCert, key];
}

/** 生成易抄写的 .p12 导出密码（如 `abcd-efgh-ijkl`）。 */
export function generateP12Password(): string {
  const alphabet = "abcdefghijkmnopqrstuvwxyz23456789";
  const b = randomBytes(12);
  let s = "";
  for (let i = 0; i < 12; i++) {
    if (i > 0 && i % 4 === 0) s += "-";
    s += alphabet[b[i] % alphabet.length];
  }
  return s;
}
