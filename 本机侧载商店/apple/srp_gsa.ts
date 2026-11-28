// Apple GrandSlam SRP-6a 客户端（RFC 5054 2048-bit 组 + SHA-256）。
// 注意与本机配对 (pair_setup.ts: 3072-bit + SHA-512 + 未填充 g) 的关键区别：
// 1) GrandSlam 使用 x = H(s | H(":" | derivedPasswordKey))（不含用户名 I）
// 2) GrandSlam 在计算 M1 时对 g 做 256 字节零填充 PAD(g)（否则 Apple 返回 -22406 密码错误）

import { concat, utf8 } from "../core/bytes";
import { randomBytes, sha256 } from "../sign/crypto_pure";
import { bigIntToBytes, bytesToBigInt, modPow } from "../sign/rsa";

const N_2048_HEX =
  "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050" +
  "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50" +
  "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8" +
  "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B" +
  "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748" +
  "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6" +
  "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6" +
  "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";

export const N_2048 = BigInt("0x" + N_2048_HEX);
export const G_2048 = 2n;
export const GROUP_LEN_2048 = 256;

function hashParts(...parts: Uint8Array[]): Uint8Array {
  return sha256(concat(...parts));
}

function hashToBigInt(...parts: Uint8Array[]): bigint {
  return bytesToBigInt(hashParts(...parts));
}

function pad256(v: bigint): Uint8Array {
  return bigIntToBytes(v, GROUP_LEN_2048);
}

export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** x = H(s | H(":" | derivedPasswordKey)) —— GrandSlam 专用（不含用户名）。 */
export function xWithoutUser(salt: Uint8Array, derivedPasswordKey: Uint8Array): bigint {
  const inner = hashParts(utf8(":"), derivedPasswordKey);
  return hashToBigInt(salt, inner);
}

export interface GsaSrpSession {
  premaster: Uint8Array;
  proof: Uint8Array;
  expectedServerProof: Uint8Array;
  verifyServer(serverProof: Uint8Array): boolean;
}

export class SrpClient2048 {
  readonly a: bigint;
  readonly bigA: bigint;

  private constructor(a: bigint, bigA: bigint) {
    this.a = a;
    this.bigA = bigA;
  }

  static create(): SrpClient2048 {
    while (true) {
      const a = bytesToBigInt(randomBytes(32));
      if (a <= 0n) continue;
      const bigA = modPow(G_2048, a, N_2048);
      if (bigIntToBytes(bigA).length === GROUP_LEN_2048) {
        return new SrpClient2048(a, bigA);
      }
    }
  }

  /** 仅供已知向量单元测试使用。 */
  static withSecretForTest(a: bigint): SrpClient2048 {
    const bigA = modPow(G_2048, a, N_2048);
    return new SrpClient2048(a, bigA);
  }

  publicBytes(): Uint8Array {
    return bigIntToBytes(this.bigA);
  }

  process(
    user: Uint8Array | string,
    salt: Uint8Array,
    serverPublicBytes: Uint8Array,
    x: bigint
  ): GsaSrpSession {
    const userBytes = typeof user === "string" ? utf8(user) : user;
    const bigB = bytesToBigInt(serverPublicBytes);
    if (bigB % N_2048 === 0n) {
      throw new Error("Invalid SRP server public value");
    }

    const nBytes = bigIntToBytes(N_2048);
    const k = hashToBigInt(nBytes, pad256(G_2048));
    const u = hashToBigInt(pad256(this.bigA), pad256(bigB));

    const kv = (k * modPow(G_2048, x, N_2048)) % N_2048;
    const base = (((bigB - kv) % N_2048) + N_2048) % N_2048;
    const exp = this.a + u * x;
    const s = modPow(base, exp, N_2048);

    const premaster = bigIntToBytes(s);
    const key = hashParts(premaster);

    // M1 = H( (H(N) xor H(PAD(g))) | H(I) | s | A | B_raw | K )
    const hn = hashParts(nBytes);
    const hg = hashParts(pad256(G_2048));
    const xor = new Uint8Array(32);
    for (let i = 0; i < 32; i++) xor[i] = hn[i] ^ hg[i];
    const hi = hashParts(userBytes);
    const aBytes = bigIntToBytes(this.bigA);

    const proof = hashParts(xor, hi, salt, aBytes, serverPublicBytes, key);
    const expectedServerProof = hashParts(aBytes, proof, key);

    return {
      premaster,
      proof,
      expectedServerProof,
      verifyServer(serverProof: Uint8Array): boolean {
        return sameBytes(expectedServerProof, serverProof);
      },
    };
  }
}
