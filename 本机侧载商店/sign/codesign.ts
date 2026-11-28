// Mach-O 64-bit (Thin & Fat) 纯 TypeScript 代码签名实现：
// - 解析 __TEXT / __LINKEDIT / LC_CODE_SIGNATURE / LC_UUID
// - 生成 Designated Requirements (0xFADE0C01 / 0xFADE0C00)
// - 生成 XML Entitlements (0xFADE7171) + ASN.1 DER Entitlements (0xFADE7172)
// - 生成 CodeDirectory v0x20400（SHA-256，16 KiB 分页，槽位 -1/-2/-3/-5/-7，execSegBase/Limit/Flags）
// - 生成 Detached CMS SignedData (0xFADE0B01)，携带 Apple 1.2.840.113635.100.9.1 / .2 cdhashes 属性
// - 单趟定长写入签名，避免二次分页哈希

import { concat, readU32LE, toHex, utf8 } from "../core/bytes";
import { decodePlist, encodeXmlPlistBytes, isPlistDict, type PlistDict, type PlistNode } from "../core/plist";
import { sha256 } from "./crypto_pure";
import * as der from "./der";
import {
  rsaModulusByteLength,
  rsaSignPkcs1v15Sha256Digest,
  type RsaPrivateKey,
} from "./rsa";

export const PAGE_SHIFT = 14;
export const PAGE_SIZE = 1 << PAGE_SHIFT; // 16384

const LC_SEGMENT_64 = 0x19;
const LC_CODE_SIGNATURE = 0x1d;
const LC_UUID = 0x1b;
const MH_EXECUTE = 2;

export const CSMAGIC_REQUIREMENT = 0xfade0c00;
export const CSMAGIC_REQUIREMENTS = 0xfade0c01;
export const CSMAGIC_CODEDIRECTORY = 0xfade0c02;
export const CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0;
export const CSMAGIC_ENTITLEMENTS = 0xfade7171;
export const CSMAGIC_DER_ENTITLEMENTS = 0xfade7172;
export const CSMAGIC_BLOBWRAPPER = 0xfade0b01;

export const SLOT_CODEDIRECTORY = 0;
export const SLOT_INFO = 1;
export const SLOT_REQUIREMENTS = 2;
export const SLOT_RESOURCES = 3;
export const SLOT_ENTITLEMENTS = 5;
export const SLOT_DER_ENTITLEMENTS = 7;
export const SLOT_SIGNATURE = 0x10000;

export interface SigningIdentity {
  leaf: Uint8Array;
  /** 不含 leaf 的中间证书与根证书链。 */
  chain: Uint8Array[];
  key: RsaPrivateKey;
  team: string;
  commonName: string;
}

export interface SignTarget {
  identifier: string;
  entitlements?: PlistDict;
  infoPlist?: Uint8Array;
  codeResources?: Uint8Array;
}

export function isMachO(data: Uint8Array): boolean {
  if (data.length < 4) return false;
  const b0 = data[0], b1 = data[1], b2 = data[2], b3 = data[3];
  return (
    (b0 === 0xcf && b1 === 0xfa && b2 === 0xed && b3 === 0xfe) ||
    (b0 === 0xfe && b1 === 0xed && b2 === 0xfa && b3 === 0xcf) ||
    (b0 === 0xce && b1 === 0xfa && b2 === 0xed && b3 === 0xfe) ||
    (b0 === 0xfe && b1 === 0xed && b2 === 0xfa && b3 === 0xce) ||
    (b0 === 0xca && b1 === 0xfe && b2 === 0xba && b3 === 0xbe) ||
    (b0 === 0xca && b1 === 0xfe && b2 === 0xba && b3 === 0xbf)
  );
}

interface Segment64 {
  vmsize: bigint;
  fileoff: bigint;
  filesize: bigint;
  cmdOffset: number;
}

interface ParsedThinMachO {
  data: Uint8Array;
  filetype: number;
  ncmds: number;
  sizeofcmds: number;
  text: Segment64;
  linkedit: Segment64;
  lastFileoff: bigint;
  firstSection?: number;
  signature?: { cmdOffset: number; dataoff: number; datasize: number };
  uuid?: string;
}

function readU64LEBig(d: Uint8Array, offset: number): bigint {
  return new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(offset, true);
}

function readU32BE(d: Uint8Array, offset: number): number {
  return new DataView(d.buffer, d.byteOffset, d.byteLength).getUint32(offset, false);
}

function writeU32LE(d: Uint8Array, offset: number, v: number): void {
  new DataView(d.buffer, d.byteOffset, d.byteLength).setUint32(offset, v >>> 0, true);
}

function writeU64LEBig(d: Uint8Array, offset: number, v: bigint): void {
  new DataView(d.buffer, d.byteOffset, d.byteLength).setBigUint64(offset, v, true);
}

function u32beBytes(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, false);
  return b;
}

function u64beBytes(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, false);
  return b;
}

function segNameStartsWith(segBytes16: Uint8Array, ascii: string): boolean {
  for (let i = 0; i < ascii.length; i++) {
    if (segBytes16[i] !== ascii.charCodeAt(i)) return false;
  }
  return ascii.length >= 16 || segBytes16[ascii.length] === 0;
}

function parseThinMachO(data: Uint8Array): ParsedThinMachO {
  if (data.length < 32) {
    throw new Error("Mach-O 文件过短");
  }
  if (
    (data[0] === 0xce && data[1] === 0xfa && data[2] === 0xed && data[3] === 0xfe) ||
    (data[0] === 0xfe && data[1] === 0xed && data[2] === 0xfa && data[3] === 0xce)
  ) {
    throw new Error("此 IPA 包含已淘汰的 32 位二进制文件，现代 iOS 无法运行。");
  }
  if (!(data[0] === 0xcf && data[1] === 0xfa && data[2] === 0xed && data[3] === 0xfe)) {
    throw new Error("不是小端 64 位 Mach-O 二进制文件");
  }

  const filetype = readU32LE(data, 12);
  const ncmds = readU32LE(data, 16);
  const sizeofcmds = readU32LE(data, 20);
  const end = 32 + sizeofcmds;
  if (end > data.length) {
    throw new Error("Mach-O Load Commands 超出文件末尾");
  }

  let text: Segment64 | undefined;
  let linkedit: Segment64 | undefined;
  let lastFileoff = 0n;
  let firstSection: number | undefined;
  let signature: { cmdOffset: number; dataoff: number; datasize: number } | undefined;
  let uuid: string | undefined;

  let off = 32;
  for (let c = 0; c < ncmds; c++) {
    if (off + 8 > end) throw new Error("Mach-O Load Command 截断");
    const cmd = readU32LE(data, off);
    const size = readU32LE(data, off + 4);
    if (size < 8 || off + size > end) {
      throw new Error("Mach-O Load Command 长度异常");
    }
    if (cmd === LC_SEGMENT_64 && size >= 72) {
      const segName = data.subarray(off + 8, off + 24);
      const seg: Segment64 = {
        vmsize: readU64LEBig(data, off + 32),
        fileoff: readU64LEBig(data, off + 40),
        filesize: readU64LEBig(data, off + 48),
        cmdOffset: off,
      };
      if (seg.filesize > 0n && seg.fileoff > lastFileoff) {
        lastFileoff = seg.fileoff;
      }
      const nsects = readU32LE(data, off + 64);
      for (let i = 0; i < nsects; i++) {
        const s = off + 72 + i * 80;
        if (s + 80 > off + size) break;
        const sectOff = readU32LE(data, s + 48);
        if (sectOff !== 0) {
          firstSection = firstSection === undefined ? sectOff : Math.min(firstSection, sectOff);
        }
      }
      if (segNameStartsWith(segName, "__TEXT")) {
        text = seg;
      } else if (segNameStartsWith(segName, "__LINKEDIT")) {
        linkedit = seg;
      }
    } else if (cmd === LC_CODE_SIGNATURE && size >= 16) {
      signature = {
        cmdOffset: off,
        dataoff: readU32LE(data, off + 8),
        datasize: readU32LE(data, off + 12),
      };
    } else if (cmd === LC_UUID && size >= 24) {
      uuid = toHex(data.subarray(off + 8, off + 24)).toUpperCase();
    }
    off += size;
  }

  if (!text) throw new Error("Mach-O 缺少 __TEXT 段");
  if (!linkedit) throw new Error("Mach-O 缺少 __LINKEDIT 段");

  return {
    data,
    filetype,
    ncmds,
    sizeofcmds,
    text,
    linkedit,
    lastFileoff,
    firstSection,
    signature,
    uuid,
  };
}

function getThinCodeEnd(m: ParsedThinMachO): number {
  if (m.linkedit.fileoff !== m.lastFileoff) {
    throw new Error("__LINKEDIT 不是最后一个段，无法安全重签名该二进制文件");
  }
  const linkeditEnd = Number(m.linkedit.fileoff + m.linkedit.filesize);
  if (m.signature) {
    const sigEnd = m.signature.dataoff + m.signature.datasize;
    if (sigEnd !== m.data.length || linkeditEnd !== m.data.length) {
      throw new Error("原有代码签名不在 Mach-O 末尾");
    }
    return m.signature.dataoff;
  }
  if (linkeditEnd !== m.data.length) {
    throw new Error("Mach-O 在 __LINKEDIT 之后存在未知尾随数据");
  }
  return m.data.length;
}

function buildPatchedCodePrefix(m: ParsedThinMachO, codeEnd: number, dataoff: number, datasize: number): Uint8Array {
  const out = new Uint8Array(dataoff);
  out.set(m.data.subarray(0, codeEnd), 0);
  // [codeEnd .. dataoff) 已默认零填充

  if (m.signature) {
    writeU32LE(out, m.signature.cmdOffset + 8, dataoff);
    writeU32LE(out, m.signature.cmdOffset + 12, datasize);
  } else {
    const at = 32 + m.sizeofcmds;
    if (m.firstSection === undefined || m.firstSection < at + 16) {
      throw new Error("Mach-O 头部剩余空间不足以插入 LC_CODE_SIGNATURE");
    }
    writeU32LE(out, 16, m.ncmds + 1);
    writeU32LE(out, 20, m.sizeofcmds + 16);
    writeU32LE(out, at, LC_CODE_SIGNATURE);
    writeU32LE(out, at + 4, 16);
    writeU32LE(out, at + 8, dataoff);
    writeU32LE(out, at + 12, datasize);
  }

  const newFilesize = BigInt(dataoff) - m.linkedit.fileoff + BigInt(datasize);
  const roundedVm = (newFilesize + 16383n) & ~16383n;
  const newVmsize = m.linkedit.vmsize > roundedVm ? m.linkedit.vmsize : roundedVm;
  writeU64LEBig(out, m.linkedit.cmdOffset + 32, newVmsize);
  writeU64LEBig(out, m.linkedit.cmdOffset + 48, newFilesize);
  return out;
}

export function machoUuid(data: Uint8Array): string | undefined {
  try {
    if (data.length >= 8 && readU32BE(data, 0) === 0xcafebabe) {
      const count = readU32BE(data, 4);
      for (let i = 0; i < count && 8 + (i + 1) * 20 <= data.length; i++) {
        const b = 8 + i * 20;
        const off = readU32BE(data, b + 8);
        const sz = readU32BE(data, b + 12);
        if (off + sz <= data.length) {
          const u = parseThinMachO(data.subarray(off, off + sz)).uuid;
          if (u) return u;
        }
      }
      return undefined;
    }
    return parseThinMachO(data).uuid;
  } catch {
    return undefined;
  }
}

function csBlob(magic: number, payload: Uint8Array): Uint8Array {
  return concat(u32beBytes(magic), u32beBytes(payload.length + 8), payload);
}

function csPaddedBytes(raw: Uint8Array): Uint8Array {
  const pad = (4 - (raw.length % 4)) % 4;
  const out = new Uint8Array(4 + raw.length + pad);
  new DataView(out.buffer).setUint32(0, raw.length >>> 0, false);
  out.set(raw, 4);
  return out;
}

/**
 * 构造 Designated Requirements 二进制 Blob:
 * identifier "X" and anchor apple generic and certificate leaf[subject.CN] = "CN"
 * and certificate 1[field.1.2.840.113635.100.6.2.1] exists
 */
export function buildRequirements(identifier: string, commonName: string): Uint8Array {
  const wwdrOidBody = new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x02, 0x01]);
  const expr = concat(
    u32beBytes(1),
    u32beBytes(6),
    u32beBytes(2),
    csPaddedBytes(utf8(identifier)),
    u32beBytes(6),
    u32beBytes(15),
    u32beBytes(6),
    u32beBytes(11),
    u32beBytes(0),
    csPaddedBytes(utf8("subject.CN")),
    u32beBytes(1),
    csPaddedBytes(utf8(commonName)),
    u32beBytes(14),
    u32beBytes(1),
    csPaddedBytes(wwdrOidBody),
    u32beBytes(0)
  );
  const inner = csBlob(CSMAGIC_REQUIREMENT, expr);
  return concat(
    u32beBytes(CSMAGIC_REQUIREMENTS),
    u32beBytes(20 + inner.length),
    u32beBytes(1),
    u32beBytes(3),
    u32beBytes(20),
    inner
  );
}

function encodeDerEntitlementValue(v: PlistNode): Uint8Array {
  if (typeof v === "boolean") {
    return der.tlv(0x01, new Uint8Array([v ? 0xff : 0x00]));
  }
  if (typeof v === "string") {
    return der.utf8Der(v);
  }
  if (typeof v === "number") {
    if (!Number.isInteger(v) || v < 0) {
      throw new Error(`Unsupported entitlement number: ${v}`);
    }
    return der.int(v);
  }
  if (typeof v === "bigint") {
    if (v < 0n) throw new Error(`Negative entitlement integer: ${v}`);
    return der.intBig(v);
  }
  if (v instanceof Uint8Array) {
    return der.octets(v);
  }
  if (Array.isArray(v)) {
    return der.tlv(0x30, concat(...v.map(encodeDerEntitlementValue)));
  }
  if (isPlistDict(v)) {
    return der.tlv(0xb0, encodeDerEntitlementEntries(v));
  }
  throw new Error("Unsupported entitlement value type");
}

function encodeDerEntitlementEntries(d: PlistDict): Uint8Array {
  const keys = Object.keys(d).filter((k) => d[k] !== undefined).sort();
  const parts: Uint8Array[] = [];
  for (const k of keys) {
    parts.push(der.seq([der.utf8Der(k), encodeDerEntitlementValue(d[k])]));
  }
  return concat(...parts);
}

export function encodeDerEntitlements(d: PlistDict): Uint8Array {
  return der.tlv(0x70, concat(der.int(1), der.tlv(0xb0, encodeDerEntitlementEntries(d))));
}

function buildCodeDirectory(
  identifier: string,
  team: string,
  codeLimit: number,
  specials: Array<[number, Uint8Array]>,
  pages: Uint8Array[],
  execBase: bigint,
  execLimit: bigint,
  execFlags: bigint
): Uint8Array {
  const identRaw = utf8(identifier);
  const ident = new Uint8Array(identRaw.length + 1);
  ident.set(identRaw, 0);

  let teamBytes: Uint8Array = new Uint8Array(0);
  if (team.length > 0) {
    const tRaw = utf8(team);
    teamBytes = new Uint8Array(tRaw.length + 1);
    teamBytes.set(tRaw, 0);
  }

  let highest = 0;
  for (const [slot] of specials) {
    if (slot > highest) highest = slot;
  }

  const headerLen = 0x58; // 88 bytes
  const teamOffset = team.length === 0 ? 0 : headerLen + ident.length;
  const hashOffset = headerLen + ident.length + teamBytes.length + highest * 32;
  const totalLen = hashOffset + pages.length * 32;

  const out = new Uint8Array(totalLen);
  const dv = new DataView(out.buffer);
  const headU32 = [
    CSMAGIC_CODEDIRECTORY,
    totalLen,
    0x20400,
    0,
    hashOffset,
    headerLen,
    highest,
    pages.length,
    codeLimit,
  ];
  for (let i = 0; i < headU32.length; i++) {
    dv.setUint32(i * 4, headU32[i] >>> 0, false);
  }
  out[36] = 32; // hashSize
  out[37] = 2; // hashType = SHA-256
  out[38] = 0; // platform
  out[39] = PAGE_SHIFT; // 14 (16 KiB)
  dv.setUint32(40, 0, false);
  dv.setUint32(44, 0, false);
  dv.setUint32(48, teamOffset >>> 0, false);
  dv.setUint32(52, 0, false);
  dv.setBigUint64(56, 0n, false);
  dv.setBigUint64(64, execBase, false);
  dv.setBigUint64(72, execLimit, false);
  dv.setBigUint64(80, execFlags, false);

  let pos = headerLen;
  out.set(ident, pos);
  pos += ident.length;
  out.set(teamBytes, pos);
  pos += teamBytes.length;

  for (let slot = highest; slot >= 1; slot--) {
    const found = specials.find(([s]) => s === slot);
    if (found) {
      out.set(found[1], pos);
    }
    pos += 32;
  }
  for (let i = 0; i < pages.length; i++) {
    out.set(pages[i], pos);
    pos += 32;
  }
  return out;
}

function buildSuperBlob(blobs: Array<[number, Uint8Array]>): Uint8Array {
  const sorted = blobs.slice().sort((a, b) => a[0] - b[0]);
  const indexSize = 12 + 8 * sorted.length;
  let bodyLen = 0;
  for (const [, payload] of sorted) bodyLen += payload.length;
  const totalLen = indexSize + bodyLen;

  const out = new Uint8Array(totalLen);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, CSMAGIC_EMBEDDED_SIGNATURE, false);
  dv.setUint32(4, totalLen >>> 0, false);
  dv.setUint32(8, sorted.length >>> 0, false);

  let bodyOff = indexSize;
  for (let i = 0; i < sorted.length; i++) {
    const [slot, payload] = sorted[i];
    dv.setUint32(12 + i * 8, slot >>> 0, false);
    dv.setUint32(16 + i * 8, bodyOff >>> 0, false);
    out.set(payload, bodyOff);
    bodyOff += payload.length;
  }
  return out;
}

function compareDerBytesLex(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function cmsAttribute(oidStr: string, values: Uint8Array[]): Uint8Array {
  return der.seq([der.oid(oidStr), der.set(values)]);
}

function cmsAlgorithm(oidStr: string): Uint8Array {
  return der.seq([der.oid(oidStr), der.nullDer()]);
}

export function buildCmsSignedData(
  codeDirectory: Uint8Array,
  id: SigningIdentity,
  doSign: boolean,
  nowSec = Math.floor(Date.now() / 1000)
): Uint8Array {
  const digest = sha256(codeDirectory);
  const info = der.certInfo(id.leaf);
  const issuerAndSerial = der.seq([info.issuer, info.serial]);
  const cdhashesXml = encodeXmlPlistBytes({ cdhashes: [digest.subarray(0, 20)] }, true);

  const sortedAttrs = [
    cmsAttribute("1.2.840.113549.1.9.3", [der.oid("1.2.840.113549.1.7.1")]),
    cmsAttribute("1.2.840.113549.1.9.5", [der.utcTime(nowSec)]),
    cmsAttribute("1.2.840.113549.1.9.4", [der.octets(digest)]),
    cmsAttribute("1.2.840.113635.100.9.2", [
      der.seq([der.oid("2.16.840.1.101.3.4.2.1"), der.octets(digest)]),
    ]),
    cmsAttribute("1.2.840.113635.100.9.1", [der.octets(cdhashesXml)]),
  ].sort(compareDerBytesLex);

  const signedSetForHash = der.set(sortedAttrs);
  const signature = doSign
    ? rsaSignPkcs1v15Sha256Digest(id.key, sha256(signedSetForHash))
    : new Uint8Array(rsaModulusByteLength(id.key.n));

  const signerInfo = der.seq([
    der.int(1),
    issuerAndSerial,
    cmsAlgorithm("2.16.840.1.101.3.4.2.1"),
    der.ctx(0, concat(...sortedAttrs)),
    cmsAlgorithm("1.2.840.113549.1.1.1"),
    der.octets(signature),
  ]);

  const certs = [id.leaf, ...id.chain].sort(compareDerBytesLex);
  const signedData = der.seq([
    der.int(1),
    der.set([cmsAlgorithm("2.16.840.1.101.3.4.2.1")]),
    der.seq([der.oid("1.2.840.113549.1.7.1")]),
    der.ctx(0, concat(...certs)),
    der.set([signerInfo]),
  ]);
  return der.seq([der.oid("1.2.840.113549.1.7.2"), der.ctx(0, signedData)]);
}

function hashPages(body: Uint8Array): Uint8Array[] {
  const count = Math.ceil(body.length / PAGE_SIZE);
  const out = new Array<Uint8Array>(count);
  for (let i = 0; i < count; i++) {
    const start = i * PAGE_SIZE;
    const end = Math.min(start + PAGE_SIZE, body.length);
    out[i] = sha256(body.subarray(start, end));
  }
  return out;
}

function signThinMachO(data: Uint8Array, t: SignTarget, id: SigningIdentity): Uint8Array {
  const mach = parseThinMachO(data);
  const codeEnd = getThinCodeEnd(mach);
  const dataoff = (codeEnd + 15) & ~15;

  const req = buildRequirements(t.identifier, id.commonName);
  const specials: Array<[number, Uint8Array]> = [[SLOT_REQUIREMENTS, sha256(req)]];
  if (t.infoPlist) {
    specials.push([SLOT_INFO, sha256(t.infoPlist)]);
  }
  if (t.codeResources) {
    specials.push([SLOT_RESOURCES, sha256(t.codeResources)]);
  }

  const blobs: Array<[number, Uint8Array]> = [[SLOT_REQUIREMENTS, req]];
  if (t.entitlements) {
    const xmlEnt = csBlob(CSMAGIC_ENTITLEMENTS, encodeXmlPlistBytes(t.entitlements, true));
    const derEnt = csBlob(CSMAGIC_DER_ENTITLEMENTS, encodeDerEntitlements(t.entitlements));
    specials.push([SLOT_ENTITLEMENTS, sha256(xmlEnt)]);
    specials.push([SLOT_DER_ENTITLEMENTS, sha256(derEnt)]);
    blobs.push([SLOT_ENTITLEMENTS, xmlEnt]);
    blobs.push([SLOT_DER_ENTITLEMENTS, derEnt]);
  }

  let execFlags = 0n;
  if (mach.filetype === MH_EXECUTE) {
    execFlags = 1n;
    if (t.entitlements) {
      if (t.entitlements["com.apple.private.amfi.can-load-cdhash"] === true) execFlags |= 0x100n;
      if (t.entitlements["com.apple.private.amfi.can-execute-cdhash"] === true) execFlags |= 0x200n;
    }
  }
  const execBase = mach.text.fileoff;
  const execLimit = mach.text.fileoff + mach.text.filesize;

  const pageCount = Math.ceil(dataoff / PAGE_SIZE);
  const zeroHash = new Uint8Array(32);
  const blankPages = new Array<Uint8Array>(pageCount).fill(zeroHash);
  const nowSec = Math.floor(Date.now() / 1000);

  const blankCd = buildCodeDirectory(
    t.identifier,
    id.team,
    dataoff,
    specials,
    blankPages,
    execBase,
    execLimit,
    execFlags
  );
  const wrapperLen = 8 + buildCmsSignedData(blankCd, id, false, nowSec).length;
  let existingBlobsBytes = 0;
  for (const [, b] of blobs) existingBlobsBytes += b.length;
  const sigSize =
    (12 + 8 * (blobs.length + 2) + blankCd.length + wrapperLen + existingBlobsBytes + 15) & ~15;

  const codePrefix = buildPatchedCodePrefix(mach, codeEnd, dataoff, sigSize);
  const realCd = buildCodeDirectory(
    t.identifier,
    id.team,
    dataoff,
    specials,
    hashPages(codePrefix),
    execBase,
    execLimit,
    execFlags
  );
  const cmsBytes = buildCmsSignedData(realCd, id, true, nowSec);
  blobs.push([SLOT_SIGNATURE, csBlob(CSMAGIC_BLOBWRAPPER, cmsBytes)]);
  blobs.push([SLOT_CODEDIRECTORY, realCd]);

  const sbRaw = buildSuperBlob(blobs);
  const sbAlignedLen = (sbRaw.length + 15) & ~15;
  if (sbAlignedLen !== sigSize) {
    throw new Error(`签名长度不一致 (${t.identifier}): 预期 ${sigSize}，实际 ${sbAlignedLen}`);
  }
  const out = new Uint8Array(dataoff + sigSize);
  out.set(codePrefix, 0);
  out.set(sbRaw, dataoff);
  return out;
}

/** 对 Thin 或 Fat 64-bit Mach-O 执行单趟重签名。 */
export function signMachO(data: Uint8Array, t: SignTarget, id: SigningIdentity): Uint8Array {
  if (data.length < 4) throw new Error("空二进制文件");
  const magicBE = readU32BE(data, 0);
  if (magicBE === 0xcafebabf) {
    throw new Error("暂不支持 64-bit Fat 头部的 Mach-O");
  }
  if (magicBE !== 0xcafebabe) {
    return signThinMachO(data, t, id);
  }

  const count = readU32BE(data, 4);
  if (count === 0 || count > 16 || data.length < 8 + count * 20) {
    throw new Error("损坏的 Fat Mach-O 头部");
  }
  const slices: Array<{ cpu: number; sub: number; align: number; bytes: Uint8Array }> = [];
  for (let i = 0; i < count; i++) {
    const b = 8 + i * 20;
    const cpu = readU32BE(data, b);
    const sub = readU32BE(data, b + 4);
    const off = readU32BE(data, b + 8);
    const size = readU32BE(data, b + 12);
    const align = Math.max(readU32BE(data, b + 16), PAGE_SHIFT);
    if (off + size > data.length) {
      throw new Error("Fat 切片超出文件边界");
    }
    const signedSlice = signThinMachO(data.subarray(off, off + size), t, id);
    slices.push({ cpu, sub, align, bytes: signedSlice });
  }

  let pos = 8 + count * 20;
  const offsets: number[] = [];
  for (const s of slices) {
    const boundary = 1 << s.align;
    pos = (pos + boundary - 1) & ~(boundary - 1);
    offsets.push(pos);
    pos += s.bytes.length;
  }

  const out = new Uint8Array(pos);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 0xcafebabe, false);
  dv.setUint32(4, count, false);
  for (let i = 0; i < slices.length; i++) {
    const b = 8 + i * 20;
    dv.setUint32(b, slices[i].cpu >>> 0, false);
    dv.setUint32(b + 4, slices[i].sub >>> 0, false);
    dv.setUint32(b + 8, offsets[i] >>> 0, false);
    dv.setUint32(b + 12, slices[i].bytes.length >>> 0, false);
    dv.setUint32(b + 16, slices[i].align >>> 0, false);
    out.set(slices[i].bytes, offsets[i]);
  }
  return out;
}

/** 提取已签名的 arm64 切片中的指定 SuperBlob 槽位（用于自检与单元测试）。 */
export function extractSignatureSlot(machoBytes: Uint8Array, slot: number): Uint8Array | null {
  let thin: Uint8Array | null = null;
  if (machoBytes.length >= 4 && machoBytes[0] === 0xcf && machoBytes[1] === 0xfa) {
    thin = machoBytes;
  } else if (machoBytes.length >= 8 && readU32BE(machoBytes, 0) === 0xcafebabe) {
    const count = readU32BE(machoBytes, 4);
    for (let i = 0; i < count && 8 + (i + 1) * 20 <= machoBytes.length; i++) {
      const b = 8 + i * 20;
      if (readU32BE(machoBytes, b) === 0x0100000c) {
        const off = readU32BE(machoBytes, b + 8);
        const sz = readU32BE(machoBytes, b + 12);
        if (off + sz <= machoBytes.length) {
          thin = machoBytes.subarray(off, off + sz);
          break;
        }
      }
    }
  }
  if (!thin) return null;
  const parsed = parseThinMachO(thin);
  if (!parsed.signature) return null;
  const sb = thin.subarray(parsed.signature.dataoff, parsed.signature.dataoff + parsed.signature.datasize);
  if (sb.length < 12 || readU32BE(sb, 0) !== CSMAGIC_EMBEDDED_SIGNATURE) return null;
  const blobCount = readU32BE(sb, 8);
  for (let i = 0; i < blobCount && 12 + (i + 1) * 8 <= sb.length; i++) {
    if (readU32BE(sb, 12 + i * 8) === slot >>> 0) {
      const at = readU32BE(sb, 16 + i * 8);
      if (at + 8 > sb.length) return null;
      const len = readU32BE(sb, at + 4);
      if (at + len > sb.length) return null;
      return sb.subarray(at, at + len);
    }
  }
  return null;
}

/** 从原 Mach-O 代码签名槽位提取嵌入的 XML Entitlements 字典（保留 keychain-access-groups 等配置）。 */
export function extractMachOEntitlements(machoBytes: Uint8Array): PlistDict | null {
  try {
    const slot = extractSignatureSlot(machoBytes, SLOT_ENTITLEMENTS);
    if (!slot || slot.length <= 8 || readU32BE(slot, 0) !== CSMAGIC_ENTITLEMENTS) {
      return null;
    }
    const parsed = decodePlist(slot.subarray(8));
    return isPlistDict(parsed) ? parsed : null;
  } catch {
    return null;
  }
}
