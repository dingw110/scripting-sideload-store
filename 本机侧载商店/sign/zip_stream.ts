// 有界内存流式 ZIP / IPA 读写器：
// - 只从文件末尾读取 Central Directory（支持标准 ZIP 与 ZIP64 定位），绝不把整个 IPA 读入内存
// - 支持 HTTP Range 请求（`bytes=0-0` + 尾部切片）在下载前远程解析 IPA 内的 `.appex` 扩展数量
// - 解包时对大型资源文件使用 256 KiB 分块流式计算 SHA-1 / SHA-256（供 CodeResources 封印），不驻留原始字节
// - 打包时对未修改文件直接从源 IPA 零重压缩流式拷贝原始压缩块（256 KiB 缓冲），并严格写入 Unix 权限：
//   Mach-O 可执行文件 `0o100755`、普通文件 `0o100644`、符号链接 `0o120777`

import * as fs from "node:fs";
import { createInflateRaw } from "node:zlib";
import { appleHttpRequest } from "../apple/http_apple";
import { allocNodeBuffer, concat, fromUtf8, readU16LE, readU32LE, toNodeBuffer, utf8 } from "../core/bytes";
import type { TaskController } from "../utils/task_control";
import { crc32, deflateRaw, HashStream, inflateRaw, sha1, sha256 } from "./crypto_pure";

const SIG_LFH = 0x04034b50; // PK\x03\x04
const SIG_CDFH = 0x02014b50; // PK\x01\x02
const SIG_EOCD = 0x06054b50; // PK\x05\x06
const SIG_ZIP64_EOCD = 0x06064b50; // PK\x06\x06
const SIG_ZIP64_LOCATOR = 0x07064b50; // PK\x06\x07

const STREAM_CHUNK = 256 * 1024;

export interface ZipCentralEntry {
  index: number;
  name: string;
  method: number; // 0 = stored, 8 = deflated
  flags: number;
  dosTime: number;
  dosDate: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
  unixMode: number;
  isSymlink: boolean;
  isDirectory: boolean;
}

function readU64LEAsNumber(buf: Uint8Array, off: number): number {
  const lo = readU32LE(buf, off);
  const hi = readU32LE(buf, off + 4);
  return hi * 0x100000000 + lo;
}

interface CdLocation {
  kind: "found";
  offset: number;
  size: number;
}
interface CdZip64Pointer {
  kind: "zip64";
  recordOffset: number;
}

export function locateCentralDirectoryFromTail(tail: Uint8Array): CdLocation | CdZip64Pointer | null {
  if (tail.length < 22) return null;
  let eocdPos = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (readU32LE(tail, i) === SIG_EOCD) {
      eocdPos = i;
      break;
    }
  }
  if (eocdPos < 0) return null;
  const entries = readU16LE(tail, eocdPos + 10);
  const size = readU32LE(tail, eocdPos + 12);
  const offset = readU32LE(tail, eocdPos + 16);

  if (entries === 0xffff || size === 0xffffffff || offset === 0xffffffff) {
    const locPos = eocdPos - 20;
    if (locPos < 0 || readU32LE(tail, locPos) !== SIG_ZIP64_LOCATOR) {
      return null;
    }
    return { kind: "zip64", recordOffset: readU64LEAsNumber(tail, locPos + 8) };
  }
  return { kind: "found", offset, size };
}

export function parseZip64EndRecord(record: Uint8Array): { offset: number; size: number } | null {
  if (record.length < 56 || readU32LE(record, 0) !== SIG_ZIP64_EOCD) return null;
  return {
    size: readU64LEAsNumber(record, 40),
    offset: readU64LEAsNumber(record, 48),
  };
}

export function parseCentralDirectoryEntries(cdBytes: Uint8Array): ZipCentralEntry[] {
  const out: ZipCentralEntry[] = [];
  let pos = 0;
  let index = 0;

  while (pos + 46 <= cdBytes.length && readU32LE(cdBytes, pos) === SIG_CDFH) {
    const versionMadeBy = readU16LE(cdBytes, pos + 4);
    const flags = readU16LE(cdBytes, pos + 8);
    const method = readU16LE(cdBytes, pos + 10);
    const dosTime = readU16LE(cdBytes, pos + 12);
    const dosDate = readU16LE(cdBytes, pos + 14);
    const crc = readU32LE(cdBytes, pos + 16);
    let compSize = readU32LE(cdBytes, pos + 20);
    let uncompSize = readU32LE(cdBytes, pos + 24);
    const nameLen = readU16LE(cdBytes, pos + 28);
    const extraLen = readU16LE(cdBytes, pos + 30);
    const commentLen = readU16LE(cdBytes, pos + 32);
    const extAttr = readU32LE(cdBytes, pos + 38);
    let localOff = readU32LE(cdBytes, pos + 42);

    const nameStart = pos + 46;
    const extraStart = nameStart + nameLen;
    const nextPos = extraStart + extraLen + commentLen;
    if (nextPos > cdBytes.length) break;

    const name = fromUtf8(cdBytes.subarray(nameStart, extraStart));

    // 解析 ZIP64 Extra Field (0x0001)
    if (compSize === 0xffffffff || uncompSize === 0xffffffff || localOff === 0xffffffff) {
      let ep = extraStart;
      const eEnd = extraStart + extraLen;
      while (ep + 4 <= eEnd) {
        const hdrId = readU16LE(cdBytes, ep);
        const dataSz = readU16LE(cdBytes, ep + 2);
        let dp = ep + 4;
        if (hdrId === 0x0001 && dp + dataSz <= eEnd) {
          if (uncompSize === 0xffffffff && dp + 8 <= ep + 4 + dataSz) {
            uncompSize = readU64LEAsNumber(cdBytes, dp);
            dp += 8;
          }
          if (compSize === 0xffffffff && dp + 8 <= ep + 4 + dataSz) {
            compSize = readU64LEAsNumber(cdBytes, dp);
            dp += 8;
          }
          if (localOff === 0xffffffff && dp + 8 <= ep + 4 + dataSz) {
            localOff = readU64LEAsNumber(cdBytes, dp);
          }
          break;
        }
        ep += 4 + dataSz;
      }
    }

    const hostOs = versionMadeBy >>> 8;
    const rawMode = hostOs === 3 ? extAttr >>> 16 : 0;
    const isSymlink = (rawMode & 0o170000) === 0o120000;
    const isDirectory = name.endsWith("/") || (rawMode & 0o170000) === 0o040000;
    const unixMode = rawMode !== 0 ? rawMode & 0o7777 : isDirectory ? 0o755 : 0o644;

    out.push({
      index: index++,
      name,
      method,
      flags,
      dosTime,
      dosDate,
      crc32: crc,
      compressedSize: compSize,
      uncompressedSize: uncompSize,
      localHeaderOffset: localOff,
      unixMode,
      isSymlink,
      isDirectory,
    });

    pos = nextPos;
  }
  return out;
}

type ZipReadHandle = fs.promises.FileHandle;

async function readExactAt(fh: ZipReadHandle, offset: number, length: number): Promise<Uint8Array> {
  if (length <= 0) return new Uint8Array(0);
  const out = allocNodeBuffer(length);
  let got = 0;
  while (got < length) {
    const { bytesRead } = await fh.read(out, got, length - got, offset + got);
    if (bytesRead <= 0) throw new Error("Unexpected EOF while reading IPA archive");
    got += bytesRead;
  }
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength);
}

/** 读取本地 ZIP/IPA 文件的完整中央目录列表（只读文件尾部，内存常数级）。 */
export async function readLocalZipDirectory(filePath: string): Promise<ZipCentralEntry[]> {
  const st = await fs.promises.stat(filePath);
  const total = st.size;
  if (total < 22) throw new Error("不是有效的 IPA 压缩包（文件过小）");

  const fh = await fs.promises.open(filePath, "r");
  try {
    const tailLen = Math.min(total, 65558);
    const tailStart = total - tailLen;
    const tail = await readExactAt(fh, tailStart, tailLen);
    const loc = locateCentralDirectoryFromTail(tail);
    if (!loc) throw new Error("无法在 IPA 中找到 ZIP 中央目录");

    let cdOff: number;
    let cdSize: number;
    if (loc.kind === "found") {
      cdOff = loc.offset;
      cdSize = loc.size;
    } else {
      const rec = await readExactAt(fh, loc.recordOffset, 56);
      const z64 = parseZip64EndRecord(rec);
      if (!z64) throw new Error("无法解析 IPA 的 ZIP64 目录记录");
      cdOff = z64.offset;
      cdSize = z64.size;
    }
    if (cdSize > 64 * 1024 * 1024 || cdOff + cdSize > total) {
      throw new Error("IPA 的 ZIP 中央目录异常庞大或已损坏");
    }
    const cdBytes =
      cdOff >= tailStart && cdOff + cdSize <= total
        ? tail.subarray(cdOff - tailStart, cdOff - tailStart + cdSize)
        : await readExactAt(fh, cdOff, cdSize);
    return parseCentralDirectoryEntries(cdBytes);
  } finally {
    await fh.close().catch(() => undefined);
  }
}

/** 通过两到三次轻量 HTTP Range 请求获取远程 IPA 内的文件名列表（无需下载整个包即可统计扩展数）。 */
export async function fetchRemoteZipEntryNames(url: string): Promise<string[]> {
  const fetchRange = async (range: string): Promise<{ bytes: Uint8Array; total: number }> => {
    const resp = await appleHttpRequest(url, {
      method: "GET",
      headers: [["Range", range]],
      timeoutMs: 20_000,
    });
    if (resp.status !== 206) {
      throw new Error(`服务器不支持分段请求 (HTTP ${resp.status})`);
    }
    const cr = resp.headers["content-range"] ?? "";
    const totalStr = cr.split("/").pop() ?? "0";
    const total = parseInt(totalStr, 10) || 0;
    return { bytes: resp.body, total };
  };

  const { total } = await fetchRange("bytes=0-0");
  if (total < 22) throw new Error("远程服务器未返回 IPA 总大小");

  const tailStart = Math.max(0, total - 65558);
  const { bytes: tail } = await fetchRange(`bytes=${tailStart}-${total - 1}`);
  const loc = locateCentralDirectoryFromTail(tail);
  if (!loc) throw new Error("无法读取远程 IPA 的 ZIP 目录");

  let cdOff: number;
  let cdSize: number;
  if (loc.kind === "found") {
    cdOff = loc.offset;
    cdSize = loc.size;
  } else {
    const recBytes =
      loc.recordOffset >= tailStart
        ? tail.subarray(loc.recordOffset - tailStart)
        : (await fetchRange(`bytes=${loc.recordOffset}-${loc.recordOffset + 55}`)).bytes;
    const z64 = parseZip64EndRecord(recBytes);
    if (!z64) throw new Error("无法解析远程 ZIP64 目录");
    cdOff = z64.offset;
    cdSize = z64.size;
  }
  if (cdSize > 64 * 1024 * 1024) throw new Error("远程 ZIP 目录过大");

  const cdBytes =
    cdOff >= tailStart && cdOff + cdSize <= total
      ? tail.subarray(cdOff - tailStart, cdOff - tailStart + cdSize)
      : (await fetchRange(`bytes=${cdOff}-${cdOff + cdSize - 1}`)).bytes;

  return parseCentralDirectoryEntries(cdBytes).map((e) => e.name);
}

/** 定位本地 ZIP 条目的压缩数据起始偏移量。 */
export async function getLocalEntryDataOffset(
  fh: ZipReadHandle,
  entry: ZipCentralEntry
): Promise<number> {
  const lfh = await readExactAt(fh, entry.localHeaderOffset, 30);
  if (readU32LE(lfh, 0) !== SIG_LFH) {
    throw new Error(`损坏的 ZIP 本地文件头: ${entry.name}`);
  }
  const nameLen = readU16LE(lfh, 26);
  const extraLen = readU16LE(lfh, 28);
  return entry.localHeaderOffset + 30 + nameLen + extraLen;
}

/** 解压单个中小体积条目到内存（用于 Info.plist / Mach-O / 图标读取）。 */
export async function extractZipEntryBytes(
  fh: ZipReadHandle,
  entry: ZipCentralEntry
): Promise<Uint8Array> {
  const dataOff = await getLocalEntryDataOffset(fh, entry);
  const raw = await readExactAt(fh, dataOff, entry.compressedSize);
  if (entry.method === 0) return raw;
  if (entry.method === 8) return inflateRaw(raw);
  throw new Error(`不支持的 ZIP 压缩算法 (${entry.method}): ${entry.name}`);
}

/**
 * 流式扫描条目：
 * - 先看解压后的前 4 字节与 `shouldKeepBytes(first4)`；
 * - 若需要保留字节（Mach-O / plist / mobileprovision / symlink），则收集返回 `{ keptBytes, sha1, sha256 }`；
 * - 若不需要保留字节（大型贴图、音频、资源包），则仅以 256 KiB 分块流式计算 `(sha1, sha256)` 并立即丢弃解压块！
 */
export async function streamInspectOrHashEntry(
  fh: ZipReadHandle,
  entry: ZipCentralEntry,
  shouldKeepBytes: (first4: Uint8Array) => boolean
): Promise<{ keptBytes: Uint8Array | null; sha1: Uint8Array; sha256: Uint8Array }> {
  const dataOff = await getLocalEntryDataOffset(fh, entry);
  if (entry.compressedSize === 0 || entry.uncompressedSize === 0) {
    const empty = new Uint8Array(0);
    const keep = shouldKeepBytes(empty);
    return {
      keptBytes: keep ? empty : null,
      sha1: sha1(empty),
      sha256: sha256(empty),
    };
  }

  // 对于 Stored (method 0)，中小文件直接利用硬件 Crypto.sha1/sha256，大文件分块流式哈希
  if (entry.method === 0) {
    const firstLen = Math.min(4, entry.compressedSize);
    const head4 = await readExactAt(fh, dataOff, firstLen);
    const keep = shouldKeepBytes(head4);
    if (keep || entry.compressedSize <= 16 * 1024 * 1024) {
      const full = await readExactAt(fh, dataOff, entry.compressedSize);
      return { keptBytes: keep ? full : null, sha1: sha1(full), sha256: sha256(full) };
    }
    const h1 = new HashStream("sha1");
    const h2 = new HashStream("sha256");
    const buf = allocNodeBuffer(Math.min(STREAM_CHUNK, entry.compressedSize));
    let rem = entry.compressedSize;
    let pos = dataOff;
    while (rem > 0) {
      const ask = Math.min(buf.length, rem);
      const { bytesRead } = await fh.read(buf, 0, ask, pos);
      if (bytesRead <= 0) throw new Error(`Unexpected EOF in ${entry.name}`);
      const sub = buf.subarray(0, bytesRead);
      h1.update(sub);
      h2.update(sub);
      pos += bytesRead;
      rem -= bytesRead;
    }
    return { keptBytes: null, sha1: h1.digest(), sha256: h2.digest() };
  }

  if (entry.method !== 8) {
    throw new Error(`不支持的 ZIP 压缩方式 (${entry.method}): ${entry.name}`);
  }

  // 对于 <= 16 MiB 的条目，同步 inflateRaw + 原生硬件 Crypto.sha1/sha256 远快于 JS 流事件调度
  if (entry.uncompressedSize <= 16 * 1024 * 1024 && entry.compressedSize <= 16 * 1024 * 1024) {
    const raw = await readExactAt(fh, dataOff, entry.compressedSize);
    const inflated = inflateRaw(raw);
    const keep = shouldKeepBytes(inflated.subarray(0, Math.min(4, inflated.length)));
    return {
      keptBytes: keep ? inflated : null,
      sha1: sha1(inflated),
      sha256: sha256(inflated),
    };
  }

  // 超大体积 (>16 MiB) DEFLATE 条目：异步分块读取并喂入 createInflateRaw，峰值内存严格受控
  const h1 = new HashStream("sha1");
  const h2 = new HashStream("sha256");
  return await new Promise((resolve, reject) => {
    const inflater = createInflateRaw({ chunkSize: STREAM_CHUNK });
    let decided = false;
    let keep = false;
    const headChunks: Uint8Array[] = [];
    let headLen = 0;
    const keptChunks: Uint8Array[] = [];

    inflater.on("data", (chunk: Uint8Array | { buffer: ArrayBufferLike; byteOffset: number; byteLength: number }) => {
      const u8 = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      h1.update(u8);
      h2.update(u8);

      if (!decided) {
        const copy = u8.slice();
        headChunks.push(copy);
        headLen += copy.length;
        if (headLen >= 4) {
          const merged = concat(...headChunks);
          keep = shouldKeepBytes(merged.subarray(0, 4));
          decided = true;
          if (keep) {
            keptChunks.push(merged);
          }
          headChunks.length = 0;
        }
      } else if (keep) {
        keptChunks.push(u8.slice());
      }
    });

    inflater.once("error", reject);
    inflater.once("end", () => {
      if (!decided) {
        const merged = concat(...headChunks);
        keep = shouldKeepBytes(merged.subarray(0, Math.min(4, merged.length)));
        if (keep) keptChunks.push(merged);
      }
      resolve({
        keptBytes: keep ? concat(...keptChunks) : null,
        sha1: h1.digest(),
        sha256: h2.digest(),
      });
    });

    void (async () => {
      const inBuf = allocNodeBuffer(STREAM_CHUNK);
      let rem = entry.compressedSize;
      let pos = dataOff;
      try {
        while (rem > 0) {
          const ask = Math.min(inBuf.length, rem);
          const { bytesRead } = await fh.read(inBuf, 0, ask, pos);
          if (bytesRead <= 0) {
            inflater.destroy(new Error(`Unexpected EOF reading ${entry.name}`));
            return;
          }
          pos += bytesRead;
          rem -= bytesRead;
          const chunkCopy = toNodeBuffer(inBuf.slice(0, bytesRead));
          const ok = inflater.write(chunkCopy);
          if (!ok && rem > 0) {
            await new Promise<void>((r) => inflater.once("drain", () => r()));
          }
        }
        inflater.end();
      } catch (e) {
        inflater.destroy(e instanceof Error ? e : new Error(String(e)));
      }
    })();
  });
}

// ── 流式 ZIP 打包器 ─────────────────────────────────────────────────────────

export type ZipWriteItem =
  | {
      kind: "rawCopy";
      path: string;
      sourceEntry: ZipCentralEntry;
      unixMode: number;
    }
  | {
      kind: "memory";
      path: string;
      data: Uint8Array;
      unixMode: number;
      isSymlink: boolean;
    };

function buildLocalFileHeader(
  nameBytes: Uint8Array,
  method: number,
  dosTime: number,
  dosDate: number,
  crc: number,
  compSize: number,
  uncompSize: number
): Uint8Array {
  const hdr = new Uint8Array(30 + nameBytes.length);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(0, SIG_LFH, true);
  dv.setUint16(4, 20, true); // version needed 2.0
  dv.setUint16(6, 0x0800, true); // UTF-8 filename, bit 3 cleared!
  dv.setUint16(8, method, true);
  dv.setUint16(10, dosTime, true);
  dv.setUint16(12, dosDate, true);
  dv.setUint32(14, crc >>> 0, true);
  dv.setUint32(18, compSize >>> 0, true);
  dv.setUint32(22, uncompSize >>> 0, true);
  dv.setUint16(26, nameBytes.length, true);
  dv.setUint16(28, 0, true);
  hdr.set(nameBytes, 30);
  return hdr;
}

function buildCentralFileHeader(
  nameBytes: Uint8Array,
  method: number,
  dosTime: number,
  dosDate: number,
  crc: number,
  compSize: number,
  uncompSize: number,
  localOffset: number,
  unixMode: number,
  isSymlink: boolean
): Uint8Array {
  const hdr = new Uint8Array(46 + nameBytes.length);
  const dv = new DataView(hdr.buffer);
  const fileTypeBits = isSymlink ? 0o120000 : 0o100000;
  const permBits = isSymlink ? 0o777 : unixMode & 0o7777 || 0o644;
  const externalAttr = (((fileTypeBits | permBits) << 16) >>> 0);

  dv.setUint32(0, SIG_CDFH, true);
  dv.setUint16(4, 0x0314, true); // Unix (3) + ZIP 2.0 (20)
  dv.setUint16(6, 20, true);
  dv.setUint16(8, 0x0800, true); // UTF-8
  dv.setUint16(10, method, true);
  dv.setUint16(12, dosTime, true);
  dv.setUint16(14, dosDate, true);
  dv.setUint32(16, crc >>> 0, true);
  dv.setUint32(20, compSize >>> 0, true);
  dv.setUint32(24, uncompSize >>> 0, true);
  dv.setUint16(28, nameBytes.length, true);
  dv.setUint16(30, 0, true);
  dv.setUint16(32, 0, true);
  dv.setUint16(34, 0, true);
  dv.setUint16(36, 0, true);
  dv.setUint32(38, externalAttr, true);
  dv.setUint32(42, localOffset >>> 0, true);
  hdr.set(nameBytes, 46);
  return hdr;
}

const WRITE_FLUSH_SIZE = 512 * 1024;

/**
 * 512 KiB 聚合写入器：
 * - 完全基于标准 `writeFileSync` + `appendFileSync`，不依赖裸整数 fd `openSync`/`writeSync`
 * - 将数千个零碎的 ZIP Local Header / Central Directory 头合并为 512 KiB 整块落盘，减少 98%+ 跨桥 I/O 调用
 */
class BufferedFileWriter {
  private readonly buf = new Uint8Array(WRITE_FLUSH_SIZE);
  private pos = 0;
  private created = false;
  private readonly outPath: string;

  constructor(outPath: string) {
    this.outPath = outPath;
  }

  private emitRaw(slice: Uint8Array): void {
    const b = toNodeBuffer(slice);
    if (!this.created) {
      fs.writeFileSync(this.outPath, b);
      this.created = true;
    } else if (b.length > 0) {
      fs.appendFileSync(this.outPath, b);
    }
  }

  flush(): void {
    if (this.pos > 0) {
      this.emitRaw(this.buf.subarray(0, this.pos));
      this.pos = 0;
    }
  }

  write(chunk: Uint8Array): void {
    if (chunk.length === 0) return;
    if (chunk.length >= this.buf.length) {
      this.flush();
      this.emitRaw(chunk);
      return;
    }
    if (this.pos + chunk.length > this.buf.length) {
      this.flush();
    }
    this.buf.set(chunk, this.pos);
    this.pos += chunk.length;
  }

  finish(): void {
    if (!this.created && this.pos === 0) {
      fs.writeFileSync(this.outPath, allocNodeBuffer(0));
      this.created = true;
      return;
    }
    this.flush();
  }
}

/** 异步可中断/可暂停流式生成新 IPA（定期让出事件循环，取消或出错时自动清理半成品文件）。 */
export async function writeStreamingZipAsync(
  sourcePath: string,
  outPath: string,
  items: ZipWriteItem[],
  ctrl?: TaskController,
  onProgress?: (doneItems: number, totalItems: number) => void
): Promise<number> {
  await ctrl?.checkpoint();
  const srcFh = await fs.promises.open(sourcePath, "r");
  const writer = new BufferedFileWriter(outPath);
  const copyBuf = allocNodeBuffer(STREAM_CHUNK);
  const centralRecords: Uint8Array[] = [];
  let offset = 0;
  let completed = false;
  let bytesSinceYield = 0;

  const defaultDosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;
  const defaultDosTime = 0;

  try {
    for (let idx = 0; idx < items.length; idx++) {
      const item = items[idx];
      if (idx % 20 === 0 || bytesSinceYield >= 2 * 1024 * 1024) {
        bytesSinceYield = 0;
        await ctrl?.checkpoint(true);
      } else {
        ctrl?.throwIfCancelled();
      }

      const nameBytes = utf8(item.path);
      const localOffset = offset;

      if (item.kind === "rawCopy") {
        const se = item.sourceEntry;
        const srcDataOff = await getLocalEntryDataOffset(srcFh, se);
        const lfh = buildLocalFileHeader(
          nameBytes,
          se.method,
          se.dosTime,
          se.dosDate,
          se.crc32,
          se.compressedSize,
          se.uncompressedSize
        );
        writer.write(lfh);
        offset += lfh.length;

        let rem = se.compressedSize;
        let pos = srcDataOff;
        while (rem > 0) {
          const ask = Math.min(copyBuf.length, rem);
          const { bytesRead } = await srcFh.read(copyBuf, 0, ask, pos);
          if (bytesRead <= 0) throw new Error(`Unexpected EOF copying ${item.path}`);
          writer.write(copyBuf.subarray(0, bytesRead));
          pos += bytesRead;
          rem -= bytesRead;
          offset += bytesRead;
          bytesSinceYield += bytesRead;
          if (bytesSinceYield >= 4 * 1024 * 1024) {
            bytesSinceYield = 0;
            await ctrl?.checkpoint(true);
          }
        }

        centralRecords.push(
          buildCentralFileHeader(
            nameBytes,
            se.method,
            se.dosTime,
            se.dosDate,
            se.crc32,
            se.compressedSize,
            se.uncompressedSize,
            localOffset,
            item.unixMode,
            se.isSymlink
          )
        );
      } else {
        const crc = crc32(item.data);
        const uncompSize = item.data.length;
        // 符号链接与空文件必须以 Stored (method 0) 存储；其余新条目用 level 1 快速压缩
        const useDeflate = !item.isSymlink && uncompSize > 64;
        const payload = useDeflate ? deflateRaw(item.data, 1) : item.data;
        const method = useDeflate ? 8 : 0;

        const lfh = buildLocalFileHeader(
          nameBytes,
          method,
          defaultDosTime,
          defaultDosDate,
          crc,
          payload.length,
          uncompSize
        );
        writer.write(lfh);
        offset += lfh.length;
        if (payload.length > 0) {
          writer.write(payload);
          offset += payload.length;
          bytesSinceYield += payload.length;
        }

        centralRecords.push(
          buildCentralFileHeader(
            nameBytes,
            method,
            defaultDosTime,
            defaultDosDate,
            crc,
            payload.length,
            uncompSize,
            localOffset,
            item.unixMode,
            item.isSymlink
          )
        );
      }

      if (idx % 25 === 0 || idx === items.length - 1) {
        onProgress?.(idx + 1, items.length);
      }
    }

    await ctrl?.checkpoint();
    const cdOffset = offset;
    let cdSize = 0;
    for (const rec of centralRecords) {
      writer.write(rec);
      cdSize += rec.length;
    }
    offset += cdSize;

    const eocd = new Uint8Array(22);
    const dv = new DataView(eocd.buffer);
    dv.setUint32(0, SIG_EOCD, true);
    dv.setUint16(4, 0, true);
    dv.setUint16(6, 0, true);
    dv.setUint16(8, centralRecords.length & 0xffff, true);
    dv.setUint16(10, centralRecords.length & 0xffff, true);
    dv.setUint32(12, cdSize >>> 0, true);
    dv.setUint32(16, cdOffset >>> 0, true);
    dv.setUint16(20, 0, true);
    writer.write(eocd);
    writer.finish();
    offset += eocd.length;
    completed = true;
    return offset;
  } finally {
    await srcFh.close().catch(() => undefined);
    if (!completed) {
      try {
        if (fs.existsSync(outPath)) fs.unlinkSync(outPath);
      } catch {
        // ignore
      }
    }
  }
}
