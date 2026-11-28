// 完整 XML Plist 与 Binary Plist (bplist00) 编解码器。
// 用于 Apple GrandSlam (gsa.apple.com)、开发者门户 (QH65B2)、IPA Info.plist / Entitlements / CodeResources、
// .mobileprovision 提取、以及与设备服务交互。

import { fromBase64, fromUtf8, toBase64, utf8 } from "./bytes";

export class PlistFloat {
  readonly value: number;
  constructor(value: number) {
    this.value = value;
  }
}

export class PlistUid {
  readonly value: number;
  constructor(value: number) {
    this.value = value;
  }
}

export type PlistNode =
  | null
  | boolean
  | number
  | bigint
  | PlistFloat
  | PlistUid
  | Date
  | string
  | Uint8Array
  | PlistNode[]
  | PlistDict;

export interface PlistDict {
  [key: string]: PlistNode;
}

export function isPlistDict(v: unknown): v is PlistDict {
  return (
    typeof v === "object" &&
    v !== null &&
    !Array.isArray(v) &&
    !(v instanceof Uint8Array) &&
    !(v instanceof Date) &&
    !(v instanceof PlistFloat) &&
    !(v instanceof PlistUid)
  );
}

// ── XML Plist 编码 ──────────────────────────────────────────────────────────

function xmlEscape(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function xmlUnescape(text: string): string {
  return text
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

function formatIsoUtc(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function encodeXmlNode(node: PlistNode, indent: string, sortKeys: boolean): string {
  if (node === null || node === undefined) {
    return `${indent}<string></string>`;
  }
  if (typeof node === "boolean") {
    return `${indent}<${node ? "true" : "false"}/>`;
  }
  if (typeof node === "bigint") {
    return `${indent}<integer>${node.toString()}</integer>`;
  }
  if (node instanceof PlistFloat) {
    return `${indent}<real>${String(node.value)}</real>`;
  }
  if (typeof node === "number") {
    if (!Number.isFinite(node)) throw new Error(`Invalid plist number: ${node}`);
    if (Number.isInteger(node)) {
      return `${indent}<integer>${node}</integer>`;
    }
    return `${indent}<real>${String(node)}</real>`;
  }
  if (node instanceof Date) {
    return `${indent}<date>${formatIsoUtc(node)}</date>`;
  }
  if (typeof node === "string") {
    return `${indent}<string>${xmlEscape(node)}</string>`;
  }
  if (node instanceof Uint8Array) {
    const b64 = toBase64(node);
    if (b64.length === 0) return `${indent}<data></data>`;
    const lines: string[] = [];
    for (let i = 0; i < b64.length; i += 68) {
      lines.push(`${indent}${b64.slice(i, i + 68)}`);
    }
    return `${indent}<data>\n${lines.join("\n")}\n${indent}</data>`;
  }
  if (Array.isArray(node)) {
    if (node.length === 0) return `${indent}<array/>`;
    const children = node.map((item) => encodeXmlNode(item, indent + "\t", sortKeys)).join("\n");
    return `${indent}<array>\n${children}\n${indent}</array>`;
  }
  if (node instanceof PlistUid) {
    return `${indent}<dict>\n${indent}\t<key>CF$UID</key>\n${indent}\t<integer>${node.value}</integer>\n${indent}</dict>`;
  }
  const keys = Object.keys(node);
  if (sortKeys) keys.sort();
  if (keys.length === 0) return `${indent}<dict/>`;
  const lines: string[] = [];
  for (const key of keys) {
    const val = node[key];
    if (val === undefined) continue;
    lines.push(`${indent}\t<key>${xmlEscape(key)}</key>`);
    lines.push(encodeXmlNode(val, indent + "\t", sortKeys));
  }
  return `${indent}<dict>\n${lines.join("\n")}\n${indent}</dict>`;
}

export function encodeXmlPlistString(root: PlistNode, options?: { sortKeys?: boolean }): string {
  const sortKeys = options?.sortKeys === true;
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    encodeXmlNode(root, "", sortKeys),
    "</plist>",
    "",
  ].join("\n");
}

export function encodeXmlPlist(root: PlistNode, options?: { sortKeys?: boolean }): Uint8Array {
  return utf8(encodeXmlPlistString(root, options));
}

export function encodeXmlPlistBytes(root: PlistNode, sortKeys = false): Uint8Array {
  return encodeXmlPlist(root, { sortKeys });
}

// ── XML Plist 解析 ──────────────────────────────────────────────────────────

/**
 * 解析 Apple / WebObjects / 标准 ISO-8601 的 `<date>` 文本。
 * JavaScriptCore 的 `Date.parse()` 对 `YYYY-MM-DD HH:MM:SS Etc/GMT`、`GMT`、`MM/DD/YY HH:MM`
 * 以及空 `<date/>` 会返回 `NaN`；此处显式兼容所有 Apple 门户日期格式，绝不因附属时间戳格式异常中断整个 Plist 解码。
 */
export function parsePlistDate(raw: string): Date {
  const s = raw.trim();
  if (!s) return new Date(0);

  // 1) ISO-8601 或 Apple WebObjects `YYYY-MM-DD[T ]HH:MM:SS(.sss)?(Z|GMT|UTC|Etc/GMT|[+-]HH:?MM)?`
  const isoMatch =
    /^(\d{4})-(\d{2})-(\d{2})[T\s](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?\s*(Z|GMT|UTC|Etc\/GMT|Etc\/UTC|([+-])(\d{2}):?(\d{2}))?$/i.exec(
      s
    );
  if (isoMatch) {
    const year = parseInt(isoMatch[1], 10);
    const month = parseInt(isoMatch[2], 10) - 1;
    const day = parseInt(isoMatch[3], 10);
    const hour = parseInt(isoMatch[4], 10);
    const min = parseInt(isoMatch[5], 10);
    const sec = parseInt(isoMatch[6], 10);
    const ms = isoMatch[7] ? parseInt(isoMatch[7].slice(0, 3).padEnd(3, "0"), 10) : 0;
    let utcMs = Date.UTC(year, month, day, hour, min, sec, ms);
    if (isoMatch[9]) {
      const sign = isoMatch[9] === "+" ? 1 : -1;
      const offMin = parseInt(isoMatch[10], 10) * 60 + parseInt(isoMatch[11], 10);
      utcMs -= sign * offMin * 60_000;
    }
    return new Date(utcMs);
  }

  // 2) Apple QH65B2 memberships 常见短日期：`MM/DD/YY HH:MM(:SS)?` 或 `MM/DD/YYYY HH:MM(:SS)?`
  const slashMatch = /^(\d{1,2})\/(\d{1,2})\/(\d{2,4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/.exec(s);
  if (slashMatch) {
    let year = parseInt(slashMatch[3], 10);
    if (year < 100) year += year >= 70 ? 1900 : 2000;
    const month = parseInt(slashMatch[1], 10) - 1;
    const day = parseInt(slashMatch[2], 10);
    const hour = slashMatch[4] ? parseInt(slashMatch[4], 10) : 0;
    const min = slashMatch[5] ? parseInt(slashMatch[5], 10) : 0;
    const sec = slashMatch[6] ? parseInt(slashMatch[6], 10) : 0;
    return new Date(Date.UTC(year, month, day, hour, min, sec));
  }

  // 3) 兜底尝试引擎内置解析；仍无法识别时回退为 Epoch 而非抛错炸毁整个响应
  const ts = Date.parse(s);
  return Number.isNaN(ts) ? new Date(0) : new Date(ts);
}

class XmlScanner {
  private pos = 0;
  private readonly src: string;
  constructor(src: string) {
    this.src = src;
  }

  private skipWsAndComments(): void {
    while (this.pos < this.src.length) {
      const ch = this.src.charCodeAt(this.pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        this.pos++;
        continue;
      }
      if (this.src.startsWith("<!--", this.pos)) {
        const end = this.src.indexOf("-->", this.pos + 4);
        if (end < 0) throw new Error("Unterminated XML comment");
        this.pos = end + 3;
        continue;
      }
      if (this.src.startsWith("<?", this.pos)) {
        const end = this.src.indexOf("?>", this.pos + 2);
        if (end < 0) throw new Error("Unterminated XML processing instruction");
        this.pos = end + 2;
        continue;
      }
      if (/^<!doctype\b/i.test(this.src.slice(this.pos, this.pos + 10))) {
        let depth = 0;
        let quote = "";
        let i = this.pos + 9;
        while (i < this.src.length) {
          const c = this.src[i];
          if (quote) {
            if (c === quote) quote = "";
          } else if (c === '"' || c === "'") {
            quote = c;
          } else if (c === "[") {
            depth++;
          } else if (c === "]") {
            depth--;
          } else if (c === ">" && depth <= 0) {
            i++;
            break;
          }
          i++;
        }
        this.pos = i;
        continue;
      }
      break;
    }
  }

  peekCloseTag(name: string): boolean {
    this.skipWsAndComments();
    if (!this.src.startsWith(`</${name}`, this.pos)) return false;
    const after = this.src[this.pos + 2 + name.length];
    if (after !== ">" && after !== " " && after !== "\t" && after !== "\r" && after !== "\n") {
      return false;
    }
    const end = this.src.indexOf(">", this.pos + 2 + name.length);
    if (end < 0) throw new Error(`Malformed closing tag </${name}>`);
    this.pos = end + 1;
    return true;
  }

  private readOpenTag(): { name: string; selfClosing: boolean } {
    this.skipWsAndComments();
    if (this.src[this.pos] !== "<") {
      throw new Error(`Expected '<' at offset ${this.pos}: ${this.src.slice(this.pos, this.pos + 40)}`);
    }
    let end = -1;
    let quote = "";
    for (let i = this.pos + 1; i < this.src.length; i++) {
      const c = this.src[i];
      if (quote) {
        if (c === quote) quote = "";
      } else if (c === '"' || c === "'") {
        quote = c;
      } else if (c === ">") {
        end = i;
        break;
      }
    }
    if (end < 0) throw new Error("Unterminated XML tag");
    const raw = this.src.slice(this.pos + 1, end).trim();
    this.pos = end + 1;
    if (raw.startsWith("/")) {
      throw new Error(`Unexpected closing tag <${raw}>`);
    }
    const selfClosing = raw.endsWith("/");
    const clean = (selfClosing ? raw.slice(0, -1) : raw).trim();
    const spaceIdx = clean.search(/\s/);
    const name = spaceIdx < 0 ? clean : clean.slice(0, spaceIdx);
    return { name, selfClosing };
  }

  private readTextContent(tagName: string): string {
    const closeTag = `</${tagName}`;
    let out = "";
    while (this.pos < this.src.length) {
      if (this.src.startsWith("<![CDATA[", this.pos)) {
        const cdataEnd = this.src.indexOf("]]>", this.pos + 9);
        if (cdataEnd < 0) throw new Error("Unterminated CDATA");
        out += this.src.slice(this.pos + 9, cdataEnd);
        this.pos = cdataEnd + 3;
        continue;
      }
      const nextLt = this.src.indexOf("<", this.pos);
      if (nextLt < 0) throw new Error(`Missing closing tag </${tagName}>`);
      out += xmlUnescape(this.src.slice(this.pos, nextLt));
      this.pos = nextLt;
      if (this.src.startsWith(closeTag, this.pos)) {
        const after = this.src[this.pos + closeTag.length];
        if (after === ">" || after === " " || after === "\t" || after === "\r" || after === "\n") {
          const gt = this.src.indexOf(">", this.pos + closeTag.length);
          if (gt < 0) throw new Error(`Unterminated closing tag </${tagName}>`);
          this.pos = gt + 1;
          return out;
        }
      }
      if (this.src.startsWith("<!--", this.pos)) {
        const end = this.src.indexOf("-->", this.pos + 4);
        if (end < 0) throw new Error("Unterminated comment inside text");
        this.pos = end + 3;
        continue;
      }
      throw new Error(`Unexpected nested tag inside <${tagName}> at ${this.pos}`);
    }
    throw new Error(`Missing closing tag </${tagName}>`);
  }

  parseRoot(): PlistNode {
    const first = this.readOpenTag();
    if (first.name === "plist") {
      if (first.selfClosing) return {};
      const value = this.parseValue();
      if (!this.peekCloseTag("plist")) {
        throw new Error("Expected </plist>");
      }
      return value;
    }
    return this.parseOpenedTag(first.name, first.selfClosing, 0);
  }

  parseValue(depth = 0): PlistNode {
    if (depth > 96) throw new Error("XML plist nested too deeply");
    const tag = this.readOpenTag();
    return this.parseOpenedTag(tag.name, tag.selfClosing, depth);
  }

  private parseOpenedTag(name: string, selfClosing: boolean, depth: number): PlistNode {
    switch (name) {
      case "true":
        if (!selfClosing) this.peekCloseTag("true");
        return true;
      case "false":
        if (!selfClosing) this.peekCloseTag("false");
        return false;
      case "null":
        if (!selfClosing) this.peekCloseTag("null");
        return null;
      case "string":
        return selfClosing ? "" : this.readTextContent("string");
      case "key":
        return selfClosing ? "" : this.readTextContent("key");
      case "data": {
        if (selfClosing) return new Uint8Array(0);
        const raw = this.readTextContent("data").replace(/\s+/g, "");
        return raw ? fromBase64(raw) : new Uint8Array(0);
      }
      case "integer": {
        const rawText = (selfClosing ? "0" : this.readTextContent("integer")).trim();
        if (!rawText) return 0;
        const cleanText = rawText.startsWith("+") ? rawText.slice(1) : rawText;
        try {
          const big = BigInt(cleanText);
          if (big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER)) {
            return Number(big);
          }
          return big;
        } catch {
          const n = Number(cleanText);
          if (Number.isFinite(n)) return Math.trunc(n);
          throw new Error(`Invalid plist integer: ${rawText}`);
        }
      }
      case "real": {
        const text = (selfClosing ? "0" : this.readTextContent("real")).trim();
        if (!text) return new PlistFloat(0);
        const lower = text.toLowerCase();
        if (lower === "inf" || lower === "+inf" || lower === "infinity") return new PlistFloat(Infinity);
        if (lower === "-inf" || lower === "-infinity") return new PlistFloat(-Infinity);
        if (lower === "nan") return new PlistFloat(NaN);
        return new PlistFloat(Number(text));
      }
      case "date": {
        const text = selfClosing ? "" : this.readTextContent("date");
        return parsePlistDate(text);
      }
      case "array": {
        if (selfClosing) return [];
        const items: PlistNode[] = [];
        while (!this.peekCloseTag("array")) {
          items.push(this.parseValue(depth + 1));
        }
        return items;
      }
      case "dict": {
        if (selfClosing) return {};
        const dict: PlistDict = {};
        while (!this.peekCloseTag("dict")) {
          const keyTag = this.readOpenTag();
          if (keyTag.name !== "key") {
            throw new Error(`Expected <key> in <dict>, got <${keyTag.name}>`);
          }
          const key = keyTag.selfClosing ? "" : this.readTextContent("key");
          dict[key] = this.parseValue(depth + 1);
        }
        return dict;
      }
      default:
        throw new Error(`Unsupported XML plist tag <${name}>`);
    }
  }
}

export function decodeXmlPlist(input: string | Uint8Array): PlistNode {
  const text = (typeof input === "string" ? input : fromUtf8(input)).replace(/^\uFEFF/, "").trim();
  if (!text) throw new Error("Empty XML plist");
  return new XmlScanner(text).parseRoot();
}

// ── Binary Plist (bplist00) 完整编解码（含 Date / 64位整数 / Real） ─────────

const BPLIST_MAGIC = "bplist00";
const APPLE_EPOCH_MS = 978307200000; // 2001-01-01T00:00:00Z

export function isBinaryPlist(bytes: Uint8Array): boolean {
  if (bytes.length < 8) return false;
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== BPLIST_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

function byteWidthForCount(n: number): number {
  if (n <= 0xff) return 1;
  if (n <= 0xffff) return 2;
  if (n <= 0xffffffff) return 4;
  return 8;
}

function writeUIntBE(value: number, width: number): Uint8Array {
  const out = new Uint8Array(width);
  let v = value;
  for (let i = width - 1; i >= 0; i--) {
    out[i] = v & 0xff;
    v = Math.floor(v / 256);
  }
  return out;
}

function bplistMarker(highNibble: number, count: number): Uint8Array {
  if (count < 15) return new Uint8Array([(highNibble << 4) | count]);
  const w = byteWidthForCount(count);
  const log2 = w === 1 ? 0 : w === 2 ? 1 : w === 4 ? 2 : 3;
  const out = new Uint8Array(2 + w);
  out[0] = (highNibble << 4) | 0x0f;
  out[1] = 0x10 | log2;
  out.set(writeUIntBE(count, w), 2);
  return out;
}

function encodeBplistInt(v: bigint): Uint8Array {
  if (v < 0n) {
    const out = new Uint8Array(9);
    out[0] = 0x13;
    new DataView(out.buffer).setBigInt64(1, v, false);
    return out;
  }
  if (v <= 0xffn) return new Uint8Array([0x10, Number(v)]);
  if (v <= 0xffffn) {
    const out = new Uint8Array(3);
    out[0] = 0x11;
    new DataView(out.buffer).setUint16(1, Number(v), false);
    return out;
  }
  if (v <= 0xffffffffn) {
    const out = new Uint8Array(5);
    out[0] = 0x12;
    new DataView(out.buffer).setUint32(1, Number(v), false);
    return out;
  }
  if (v <= 0x7fffffffffffffffn) {
    const out = new Uint8Array(9);
    out[0] = 0x13;
    new DataView(out.buffer).setBigUint64(1, v, false);
    return out;
  }
  // 16-byte unsigned int (0x14) for >= 2^63
  const out = new Uint8Array(17);
  out[0] = 0x14;
  new DataView(out.buffer).setBigUint64(9, v, false);
  return out;
}

export function encodeBinaryPlist(root: PlistNode): Uint8Array {
  const objects: PlistNode[] = [];
  const arrayRefs = new Map<number, number[]>();
  const dictRefs = new Map<number, { keys: number[]; values: number[] }>();

  function collect(node: PlistNode): number {
    const idx = objects.length;
    objects.push(node);
    if (Array.isArray(node)) {
      arrayRefs.set(idx, node.map(collect));
    } else if (isPlistDict(node)) {
      const keys = Object.keys(node).filter((k) => node[k] !== undefined);
      const kRefs = keys.map(collect);
      const vRefs = keys.map((k) => collect(node[k]));
      dictRefs.set(idx, { keys: kRefs, values: vRefs });
    }
    return idx;
  }
  collect(root);

  const count = objects.length;
  const refSize = byteWidthForCount(Math.max(0, count - 1));
  const encodedObjects: Uint8Array[] = [];
  const offsets: number[] = [];
  let pos = 8;

  for (let i = 0; i < count; i++) {
    const item = objects[i];
    let chunk: Uint8Array;
    if (item === null || item === undefined) {
      chunk = new Uint8Array([0x00]);
    } else if (typeof item === "boolean") {
      chunk = new Uint8Array([item ? 0x09 : 0x08]);
    } else if (typeof item === "bigint") {
      chunk = encodeBplistInt(item);
    } else if (item instanceof PlistFloat) {
      chunk = new Uint8Array(9);
      chunk[0] = 0x23;
      new DataView(chunk.buffer).setFloat64(1, item.value, false);
    } else if (typeof item === "number") {
      if (Number.isInteger(item)) {
        chunk = encodeBplistInt(BigInt(item));
      } else {
        chunk = new Uint8Array(9);
        chunk[0] = 0x23;
        new DataView(chunk.buffer).setFloat64(1, item, false);
      }
    } else if (item instanceof Date) {
      chunk = new Uint8Array(9);
      chunk[0] = 0x33;
      new DataView(chunk.buffer).setFloat64(1, (item.getTime() - APPLE_EPOCH_MS) / 1000, false);
    } else if (item instanceof PlistUid) {
      const w = byteWidthForCount(item.value);
      chunk = new Uint8Array(1 + w);
      chunk[0] = 0x80 | (w - 1);
      chunk.set(writeUIntBE(item.value, w), 1);
    } else if (item instanceof Uint8Array) {
      const head = bplistMarker(0x4, item.length);
      chunk = new Uint8Array(head.length + item.length);
      chunk.set(head);
      chunk.set(item, head.length);
    } else if (typeof item === "string") {
      let ascii = true;
      for (let c = 0; c < item.length; c++) {
        if (item.charCodeAt(c) > 0x7f) {
          ascii = false;
          break;
        }
      }
      if (ascii) {
        const head = bplistMarker(0x5, item.length);
        chunk = new Uint8Array(head.length + item.length);
        chunk.set(head);
        for (let c = 0; c < item.length; c++) chunk[head.length + c] = item.charCodeAt(c);
      } else {
        const head = bplistMarker(0x6, item.length);
        chunk = new Uint8Array(head.length + item.length * 2);
        chunk.set(head);
        const dv = new DataView(chunk.buffer);
        for (let c = 0; c < item.length; c++) dv.setUint16(head.length + c * 2, item.charCodeAt(c), false);
      }
    } else if (Array.isArray(item)) {
      const refs = arrayRefs.get(i) ?? [];
      const head = bplistMarker(0xa, refs.length);
      chunk = new Uint8Array(head.length + refs.length * refSize);
      chunk.set(head);
      refs.forEach((r, idx) => chunk.set(writeUIntBE(r, refSize), head.length + idx * refSize));
    } else {
      const refs = dictRefs.get(i) ?? { keys: [], values: [] };
      const head = bplistMarker(0xd, refs.keys.length);
      chunk = new Uint8Array(head.length + refs.keys.length * 2 * refSize);
      chunk.set(head);
      refs.keys.forEach((r, idx) => chunk.set(writeUIntBE(r, refSize), head.length + idx * refSize));
      refs.values.forEach((r, idx) =>
        chunk.set(writeUIntBE(r, refSize), head.length + (refs.keys.length + idx) * refSize),
      );
    }
    offsets.push(pos);
    pos += chunk.length;
    encodedObjects.push(chunk);
  }

  const offsetTableOffset = pos;
  const offsetSize = byteWidthForCount(offsetTableOffset);
  const out = new Uint8Array(offsetTableOffset + count * offsetSize + 32);
  for (let i = 0; i < 8; i++) out[i] = BPLIST_MAGIC.charCodeAt(i);
  let cursor = 8;
  for (const chunk of encodedObjects) {
    out.set(chunk, cursor);
    cursor += chunk.length;
  }
  for (const off of offsets) {
    out.set(writeUIntBE(off, offsetSize), cursor);
    cursor += offsetSize;
  }
  const trailer = new DataView(out.buffer, cursor, 32);
  out[cursor + 6] = offsetSize;
  out[cursor + 7] = refSize;
  trailer.setBigUint64(8, BigInt(count), false);
  trailer.setBigUint64(16, 0n, false);
  trailer.setBigUint64(24, BigInt(offsetTableOffset), false);
  return out;
}

function readUIntBE(bytes: Uint8Array, offset: number, width: number): number {
  let v = 0;
  for (let i = 0; i < width; i++) v = v * 256 + bytes[offset + i];
  return v;
}

export function decodeBinaryPlist(bytes: Uint8Array): PlistNode {
  if (!isBinaryPlist(bytes) || bytes.length < 40) throw new Error("Invalid bplist00 data");
  const trailer = bytes.length - 32;
  const offsetSize = bytes[trailer + 6];
  const refSize = bytes[trailer + 7];
  const count = readUIntBE(bytes, trailer + 8, 8);
  const topObject = readUIntBE(bytes, trailer + 16, 8);
  const offsetTableOffset = readUIntBE(bytes, trailer + 24, 8);
  if (
    offsetSize < 1 ||
    offsetSize > 8 ||
    refSize < 1 ||
    refSize > 8 ||
    count < 1 ||
    topObject >= count ||
    offsetTableOffset < 8 ||
    offsetTableOffset + count * offsetSize > trailer
  ) {
    throw new Error("Corrupted bplist00 trailer");
  }
  const offsets: number[] = [];
  for (let i = 0; i < count; i++) {
    offsets.push(readUIntBE(bytes, offsetTableOffset + i * offsetSize, offsetSize));
  }
  const cache = new Map<number, PlistNode>();
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  function readIntAt(off: number): { val: bigint; next: number } {
    const marker = bytes[off];
    if (marker >> 4 !== 1) throw new Error("Expected bplist int marker");
    const size = 1 << (marker & 0x0f);
    if (size === 8) {
      return { val: dv.getBigInt64(off + 1, false), next: off + 9 };
    }
    if (size === 16) {
      const hi = dv.getBigInt64(off + 1, false);
      const lo = dv.getBigUint64(off + 9, false);
      return { val: (hi << 64n) | lo, next: off + 17 };
    }
    let u = 0n;
    for (let i = 0; i < size; i++) u = (u << 8n) | BigInt(bytes[off + 1 + i]);
    return { val: u, next: off + 1 + size };
  }

  function decodeAt(index: number, depth: number): PlistNode {
    if (depth > 96 || index < 0 || index >= count) throw new Error("bplist reference out of bounds");
    if (cache.has(index)) return cache.get(index)!;
    let off = offsets[index];
    const head = bytes[off++];
    const type = head >> 4;
    let len = head & 0x0f;
    if (len === 0x0f && type !== 0x0 && type !== 0x1 && type !== 0x2 && type !== 0x3 && type !== 0x8) {
      const parsed = readIntAt(off);
      len = Number(parsed.val);
      off = parsed.next;
    }
    let result: PlistNode;
    switch (type) {
      case 0x0:
        result = head === 0x09 ? true : head === 0x08 ? false : null;
        break;
      case 0x1: {
        const parsed = readIntAt(off - 1);
        result =
          parsed.val >= BigInt(Number.MIN_SAFE_INTEGER) && parsed.val <= BigInt(Number.MAX_SAFE_INTEGER)
            ? Number(parsed.val)
            : parsed.val;
        break;
      }
      case 0x2: {
        const width = 1 << len;
        const n = width === 4 ? dv.getFloat32(off, false) : dv.getFloat64(off, false);
        result = Number.isInteger(n) ? new PlistFloat(n) : n;
        break;
      }
      case 0x3: {
        const secs = dv.getFloat64(off, false);
        result = new Date(Math.round(secs * 1000) + APPLE_EPOCH_MS);
        break;
      }
      case 0x4:
        result = bytes.slice(off, off + len);
        break;
      case 0x5: {
        let s = "";
        for (let i = 0; i < len; i++) s += String.fromCharCode(bytes[off + i]);
        result = s;
        break;
      }
      case 0x6: {
        let s = "";
        for (let i = 0; i < len; i++) s += String.fromCharCode(dv.getUint16(off + i * 2, false));
        result = s;
        break;
      }
      case 0x8:
        result = new PlistUid(readUIntBE(bytes, off, len + 1));
        break;
      case 0xa:
      case 0xc: {
        const arr: PlistNode[] = [];
        cache.set(index, arr);
        for (let i = 0; i < len; i++) {
          arr.push(decodeAt(readUIntBE(bytes, off + i * refSize, refSize), depth + 1));
        }
        return arr;
      }
      case 0xd: {
        const dict: PlistDict = {};
        cache.set(index, dict);
        for (let i = 0; i < len; i++) {
          const kRef = readUIntBE(bytes, off + i * refSize, refSize);
          const vRef = readUIntBE(bytes, off + (len + i) * refSize, refSize);
          dict[String(decodeAt(kRef, depth + 1))] = decodeAt(vRef, depth + 1);
        }
        return dict;
      }
      default:
        throw new Error(`Unsupported bplist type 0x${type.toString(16)}`);
    }
    cache.set(index, result);
    return result;
  }

  return decodeAt(topObject, 0);
}

/** 自动识别 bplist00、标准 XML plist 或 Apple 裸 `<dict>` 响应。 */
export function decodePlist(input: Uint8Array | string): PlistNode {
  if (input instanceof Uint8Array && isBinaryPlist(input)) {
    return decodeBinaryPlist(input);
  }
  let text = (typeof input === "string" ? input : fromUtf8(input)).replace(/^\uFEFF/, "").trim();
  if (!text) throw new Error("Empty plist payload");
  if (!text.startsWith("<")) {
    const xmlIdx = text.indexOf("<?xml");
    const plistIdx = text.indexOf("<plist");
    const startIdx = xmlIdx >= 0 ? xmlIdx : plistIdx;
    if (startIdx > 0) {
      text = text.slice(startIdx).trim();
    }
  }
  if (text.startsWith("<dict")) {
    return decodeXmlPlist(`<plist version="1.0">${text}</plist>`);
  }
  return decodeXmlPlist(text);
}

/** 从 CMS 包裹的 .mobileprovision 字节中提取内嵌的 XML plist 字典。 */
export function extractProfilePlist(profileBytes: Uint8Array): PlistDict {
  const xmlStart = utf8("<?xml");
  const xmlEnd = utf8("</plist>");
  let start = -1;
  for (let i = 0; i + xmlStart.length <= profileBytes.length; i++) {
    let ok = true;
    for (let j = 0; j < xmlStart.length; j++) {
      if (profileBytes[i + j] !== xmlStart[j]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      start = i;
      break;
    }
  }
  if (start < 0) throw new Error("描述文件中未找到 <?xml 头");

  let end = -1;
  for (let i = profileBytes.length - xmlEnd.length; i >= start; i--) {
    let ok = true;
    for (let j = 0; j < xmlEnd.length; j++) {
      if (profileBytes[i + j] !== xmlEnd[j]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      end = i + xmlEnd.length;
      break;
    }
  }
  if (end < 0) throw new Error("描述文件中未找到 </plist> 尾");

  const node = decodeXmlPlist(profileBytes.subarray(start, end));
  if (!isPlistDict(node)) throw new Error("描述文件顶层不是字典");
  return node;
}

/** 将 PlistNode 中的数値转成无符号 Number（兼容 number 与 bigint）。 */
export function asNumber(v: PlistNode | undefined): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "bigint") return Number(v);
  if (v instanceof PlistFloat) return v.value;
  return undefined;
}
