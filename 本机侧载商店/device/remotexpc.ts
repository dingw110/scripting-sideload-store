// RemoteXPC + 精简 HTTP/2 客户端（运行在 `ManagedDeviceTunnel.withRawService` 字节流之上）：
// - 用于访问非 lockdown shim 的原生 RemoteXPC 服务：
//   1) `com.apple.security.cryptexd.remote`（挂载 iOS 17–26+ 开发者镜像 Cryptex，含多路流式 FileTransfer）
//   2) `com.apple.coredevice.appservice`（启动待开启 JIT 的目标应用并获取 PID）
// - 完整实现 HTTP/2 流控窗口跟踪（connection window + per-stream window）、SETTINGS ACK、PING ACK 与流 5/7/9... 文件推送

import { concat, fromUtf8, readU16BE, readU32LE, utf8 } from "../core/bytes";
import { isPlistDict, PlistFloat, type PlistDict, type PlistNode } from "../core/plist";
import { BufferedReader, type ByteStream } from "../core/stream";
import { uuidFromBytes } from "../sign/crypto_pure";

const H2_PREFACE = utf8("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

const FRAME_DATA = 0;
const FRAME_HEADERS = 1;
const FRAME_RST_STREAM = 3;
const FRAME_SETTINGS = 4;
const FRAME_PING = 6;
const FRAME_GOAWAY = 7;
const FRAME_WINDOW_UPDATE = 8;

const FLAG_ACK = 0x01;
const FLAG_END_STREAM = 0x01;
const FLAG_END_HEADERS = 0x04;

const DEFAULT_WINDOW = 65_535;
const STREAM_ROOT = 1;
const STREAM_REPLY = 3;
const MAX_H2_DATA_FRAME = 16_384;

const XPC_WRAPPER_MAGIC = 0x29b00b92;
const XPC_PAYLOAD_MAGIC = 0x42133742;

export type XpcValue =
  | { kind: "null" }
  | { kind: "bool"; value: boolean }
  | { kind: "int"; value: bigint }
  | { kind: "uint"; value: bigint }
  | { kind: "double"; value: number }
  | { kind: "date"; value: bigint }
  | { kind: "data"; value: Uint8Array }
  | { kind: "string"; value: string }
  | { kind: "uuid"; value: Uint8Array } // 16 bytes
  | { kind: "fileTransfer"; id: bigint; size: bigint }
  | { kind: "array"; items: XpcValue[] }
  | { kind: "dict"; entries: Array<[string, XpcValue]> };

export const xpc = {
  nullVal: (): XpcValue => ({ kind: "null" }),
  bool: (value: boolean): XpcValue => ({ kind: "bool", value }),
  int: (value: number | bigint): XpcValue => ({
    kind: "int",
    value: typeof value === "bigint" ? value : BigInt(Math.trunc(value)),
  }),
  uint: (value: number | bigint): XpcValue => ({
    kind: "uint",
    value: typeof value === "bigint" ? value : BigInt(Math.max(0, Math.trunc(value))),
  }),
  double: (value: number): XpcValue => ({ kind: "double", value }),
  data: (value: Uint8Array): XpcValue => ({ kind: "data", value }),
  str: (value: string): XpcValue => ({ kind: "string", value }),
  uuid: (value: Uint8Array): XpcValue => ({ kind: "uuid", value }),
  fileTransfer: (id: number | bigint, size: number | bigint): XpcValue => ({
    kind: "fileTransfer",
    id: typeof id === "bigint" ? id : BigInt(id),
    size: typeof size === "bigint" ? size : BigInt(size),
  }),
  arr: (items: XpcValue[]): XpcValue => ({ kind: "array", items }),
  dict: (entries: Array<[string, XpcValue]>): XpcValue => ({ kind: "dict", entries }),
};

export function plistNodeToXpc(node: PlistNode): XpcValue {
  if (node === null || node === undefined) return xpc.nullVal();
  if (typeof node === "boolean") return xpc.bool(node);
  if (typeof node === "bigint") {
    return node >= 0n ? xpc.uint(node) : xpc.int(node);
  }
  if (node instanceof PlistFloat) return xpc.double(node.value);
  if (typeof node === "number") {
    if (Number.isInteger(node)) {
      return node >= 0 ? xpc.uint(node) : xpc.int(node);
    }
    return xpc.double(node);
  }
  if (typeof node === "string") return xpc.str(node);
  if (node instanceof Uint8Array) return xpc.data(node);
  if (Array.isArray(node)) return xpc.arr(node.map(plistNodeToXpc));
  if (isPlistDict(node)) {
    return xpc.dict(Object.entries(node).map(([k, v]) => [k, plistNodeToXpc(v)]));
  }
  return xpc.nullVal();
}

export function xpcToPlistNode(val: XpcValue): PlistNode {
  switch (val.kind) {
    case "null":
      return "";
    case "bool":
      return val.value;
    case "int":
    case "uint":
    case "date": {
      const n = Number(val.value);
      return Number.isSafeInteger(n) ? n : val.value;
    }
    case "double":
      return new PlistFloat(val.value);
    case "data":
      return val.value;
    case "string":
      return val.value;
    case "uuid":
      return uuidFromBytes(val.value);
    case "fileTransfer":
      return Number(val.size);
    case "array":
      return val.items.map(xpcToPlistNode);
    case "dict": {
      const out: PlistDict = {};
      for (const [k, v] of val.entries) {
        out[k] = xpcToPlistNode(v);
      }
      return out;
    }
  }
}

function u32leBuf(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

function i64leBuf(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigInt64(0, v, true);
  return b;
}

function u64leBuf(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

function f64leBuf(v: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setFloat64(0, v, true);
  return b;
}

function pad4Len(len: number): number {
  return (4 - (len % 4)) % 4;
}

export function encodeXpcValue(val: XpcValue): Uint8Array {
  switch (val.kind) {
    case "null":
      return u32leBuf(0x1000);
    case "bool":
      return concat(u32leBuf(0x2000), new Uint8Array([val.value ? 1 : 0, 0, 0, 0]));
    case "int":
      return concat(u32leBuf(0x3000), i64leBuf(val.value));
    case "uint":
      return concat(u32leBuf(0x4000), u64leBuf(val.value));
    case "double":
      return concat(u32leBuf(0x5000), f64leBuf(val.value));
    case "date":
      return concat(u32leBuf(0x7000), u64leBuf(val.value));
    case "data": {
      const pad = new Uint8Array(pad4Len(val.value.length));
      return concat(u32leBuf(0x8000), u32leBuf(val.value.length), val.value, pad);
    }
    case "string": {
      const raw = utf8(val.value);
      const withNullLen = raw.length + 1;
      const pad = new Uint8Array(pad4Len(withNullLen));
      return concat(u32leBuf(0x9000), u32leBuf(withNullLen), raw, new Uint8Array([0]), pad);
    }
    case "uuid": {
      if (val.value.length !== 16) throw new Error("XPC UUID must be 16 bytes");
      return concat(u32leBuf(0xa000), val.value);
    }
    case "fileTransfer": {
      return concat(
        u32leBuf(0x1a000),
        u64leBuf(val.id),
        encodeXpcValue(xpc.dict([["s", xpc.uint(val.size)]]))
      );
    }
    case "array": {
      const parts: Uint8Array[] = [u32leBuf(val.items.length)];
      for (const item of val.items) parts.push(encodeXpcValue(item));
      const body = concat(...parts);
      return concat(u32leBuf(0xe000), u32leBuf(body.length), body);
    }
    case "dict": {
      const parts: Uint8Array[] = [u32leBuf(val.entries.length)];
      for (const [k, v] of val.entries) {
        const kRaw = utf8(k);
        const pad = new Uint8Array(pad4Len(kRaw.length + 1));
        parts.push(kRaw, new Uint8Array([0]), pad, encodeXpcValue(v));
      }
      const body = concat(...parts);
      return concat(u32leBuf(0xf000), u32leBuf(body.length), body);
    }
  }
}

export function encodeXpcPayload(root: XpcValue): Uint8Array {
  return concat(u32leBuf(XPC_PAYLOAD_MAGIC), u32leBuf(5), encodeXpcValue(root));
}

export function decodeXpcPayload(data: Uint8Array): XpcValue {
  if (data.length < 8 || readU32LE(data, 0) !== XPC_PAYLOAD_MAGIC) {
    throw new Error("Invalid XPC payload magic");
  }
  const cursor = { at: 8 };
  return decodeXpcAt(data, cursor, 0);
}

function decodeXpcAt(data: Uint8Array, cursor: { at: number }, depth: number): XpcValue {
  if (depth > 32) throw new Error("XPC nested too deeply");
  const take = (n: number): Uint8Array => {
    if (cursor.at + n > data.length) throw new Error("Truncated XPC object");
    const sub = data.subarray(cursor.at, cursor.at + n);
    cursor.at += n;
    return sub;
  };
  const dvOf = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, b.byteLength);
  const skipPad = () => {
    cursor.at = (cursor.at + 3) & ~3;
  };

  const tag = readU32LE(take(4), 0);
  switch (tag) {
    case 0x1000:
      return xpc.nullVal();
    case 0x2000:
      return xpc.bool(take(4)[0] !== 0);
    case 0x3000:
      return xpc.int(dvOf(take(8)).getBigInt64(0, true));
    case 0x4000:
      return xpc.uint(dvOf(take(8)).getBigUint64(0, true));
    case 0x5000:
      return xpc.double(dvOf(take(8)).getFloat64(0, true));
    case 0x7000:
      return { kind: "date", value: dvOf(take(8)).getBigUint64(0, true) };
    case 0x8000: {
      const len = readU32LE(take(4), 0);
      const raw = take(len).slice();
      skipPad();
      return xpc.data(raw);
    }
    case 0x9000: {
      const len = readU32LE(take(4), 0);
      const raw = take(len);
      skipPad();
      let nul = raw.indexOf(0);
      if (nul < 0) nul = raw.length;
      return xpc.str(fromUtf8(raw.subarray(0, nul)));
    }
    case 0xa000:
      return xpc.uuid(take(16).slice());
    case 0xe000: {
      take(4); // body byte length
      const count = readU32LE(take(4), 0);
      const items: XpcValue[] = [];
      for (let i = 0; i < count; i++) items.push(decodeXpcAt(data, cursor, depth + 1));
      return xpc.arr(items);
    }
    case 0xf000: {
      take(4); // body byte length
      const count = readU32LE(take(4), 0);
      const entries: Array<[string, XpcValue]> = [];
      for (let i = 0; i < count; i++) {
        const rest = data.subarray(cursor.at);
        const nul = rest.indexOf(0);
        if (nul < 0) throw new Error("Unterminated XPC dictionary key");
        const key = fromUtf8(rest.subarray(0, nul));
        cursor.at += nul + 1;
        skipPad();
        entries.push([key, decodeXpcAt(data, cursor, depth + 1)]);
      }
      return xpc.dict(entries);
    }
    default:
      throw new Error(`Unknown XPC object tag 0x${tag.toString(16)}`);
  }
}

export function buildXpcWrapper(flags: number, body: XpcValue | null, messageId = 1n): Uint8Array {
  const payload = body ? encodeXpcPayload(body) : new Uint8Array(0);
  return concat(
    u32leBuf(XPC_WRAPPER_MAGIC),
    u32leBuf(flags),
    u64leBuf(BigInt(payload.length)),
    u64leBuf(messageId),
    payload
  );
}

function buildH2Frame(type: number, flags: number, streamId: number, payload: Uint8Array): Uint8Array {
  const hdr = new Uint8Array(9);
  hdr[0] = (payload.length >>> 16) & 0xff;
  hdr[1] = (payload.length >>> 8) & 0xff;
  hdr[2] = payload.length & 0xff;
  hdr[3] = type & 0xff;
  hdr[4] = flags & 0xff;
  new DataView(hdr.buffer).setUint32(5, streamId & 0x7fffffff, false);
  return payload.length > 0 ? concat(hdr, payload) : hdr;
}

export class RemoteXpcClient {
  private readonly stream: ByteStream;
  private readonly reader: BufferedReader;
  private rootBuf: Uint8Array = new Uint8Array(0);
  private replyBuf: Uint8Array = new Uint8Array(0);
  private connWindow = DEFAULT_WINDOW;
  private initialWindow = DEFAULT_WINDOW;
  private readonly streamWindows = new Map<number, number>();
  private nextFileStream = 5;

  private constructor(stream: ByteStream) {
    this.stream = stream;
    this.reader = new BufferedReader(stream);
  }

  static async connect(stream: ByteStream): Promise<RemoteXpcClient> {
    const client = new RemoteXpcClient(stream);
    const settingsPayload = new Uint8Array(12);
    const dv = new DataView(settingsPayload.buffer);
    dv.setUint16(0, 3, false); // MAX_CONCURRENT_STREAMS
    dv.setUint32(2, 100, false);
    dv.setUint16(6, 4, false); // INITIAL_WINDOW_SIZE
    dv.setUint32(8, 1_048_576, false);

    const winUpd = new Uint8Array(4);
    new DataView(winUpd.buffer).setUint32(0, 983_041, false);

    await stream.write(
      concat(
        H2_PREFACE,
        buildH2Frame(FRAME_SETTINGS, 0, 0, settingsPayload),
        buildH2Frame(FRAME_WINDOW_UPDATE, 0, 0, winUpd),
        buildH2Frame(FRAME_HEADERS, FLAG_END_HEADERS, STREAM_ROOT, new Uint8Array(0))
      )
    );
    await client.sendDataWithFlowControl(STREAM_ROOT, buildXpcWrapper(0x1, xpc.dict([])), false);
    await client.sendFrame(FRAME_HEADERS, FLAG_END_HEADERS, STREAM_REPLY, new Uint8Array(0));
    await client.sendDataWithFlowControl(STREAM_REPLY, buildXpcWrapper(0x0040_0001, null), false);
    await client.sendDataWithFlowControl(STREAM_ROOT, buildXpcWrapper(0x201, null), false);
    return client;
  }

  private async sendFrame(
    type: number,
    flags: number,
    streamId: number,
    payload: Uint8Array
  ): Promise<void> {
    await this.stream.write(buildH2Frame(type, flags, streamId, payload));
  }

  private getStreamWindow(streamId: number): number {
    let w = this.streamWindows.get(streamId);
    if (w === undefined) {
      w = this.initialWindow;
      this.streamWindows.set(streamId, w);
    }
    return w;
  }

  private async sendDataWithFlowControl(
    streamId: number,
    payload: Uint8Array,
    endStream: boolean
  ): Promise<void> {
    if (payload.length === 0) {
      await this.sendFrame(FRAME_DATA, endStream ? FLAG_END_STREAM : 0, streamId, new Uint8Array(0));
      return;
    }

    let offset = 0;
    while (offset < payload.length) {
      const chunkLen = Math.min(MAX_H2_DATA_FRAME, payload.length - offset);
      while (this.connWindow < chunkLen || this.getStreamWindow(streamId) < chunkLen) {
        await this.readNextFrame();
      }
      this.connWindow -= chunkLen;
      this.streamWindows.set(streamId, this.getStreamWindow(streamId) - chunkLen);

      const isLast = offset + chunkLen >= payload.length;
      const flags = endStream && isLast ? FLAG_END_STREAM : 0;
      await this.sendFrame(FRAME_DATA, flags, streamId, payload.subarray(offset, offset + chunkLen));
      offset += chunkLen;
    }
  }

  async sendMessage(body: XpcValue, wantingReply: boolean): Promise<void> {
    const flags = wantingReply ? 0x0001_0101 : 0x0000_0101;
    await this.sendDataWithFlowControl(STREAM_ROOT, buildXpcWrapper(flags, body), false);
  }

  /** 推送前一条消息中通过 `xpc.fileTransfer(id, size)` 声明的大体积文件负载（如 DDI Cryptex 镜像）。 */
  async sendFileTransfer(
    transferId: number | bigint,
    fileBytes: Uint8Array,
    onProgress?: (sentBytes: number, totalBytes: number) => void
  ): Promise<void> {
    const streamId = this.nextFileStream;
    this.nextFileStream += 2;
    await this.sendFrame(FRAME_HEADERS, FLAG_END_HEADERS, streamId, new Uint8Array(0));
    await this.sendDataWithFlowControl(
      streamId,
      buildXpcWrapper(0x0010_0001, null, BigInt(transferId)),
      false
    );

    const step = 64 * 1024;
    for (let off = 0; off < fileBytes.length; off += step) {
      const end = Math.min(off + step, fileBytes.length);
      await this.sendDataWithFlowControl(streamId, fileBytes.subarray(off, end), false);
      onProgress?.(end, fileBytes.length);
    }
    await this.sendDataWithFlowControl(streamId, new Uint8Array(0), true);
  }

  async receiveMessage(): Promise<XpcValue> {
    while (true) {
      for (const ch of [STREAM_ROOT, STREAM_REPLY] as const) {
        const buf = ch === STREAM_ROOT ? this.rootBuf : this.replyBuf;
        if (buf.length >= 24) {
          if (readU32LE(buf, 0) !== XPC_WRAPPER_MAGIC) {
            throw new Error("Invalid RemoteXPC wrapper magic from device");
          }
          const size = Number(
            new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getBigUint64(8, true)
          );
          if (buf.length >= 24 + size) {
            const payload = buf.subarray(24, 24 + size);
            const rest = buf.subarray(24 + size);
            if (ch === STREAM_ROOT) this.rootBuf = rest;
            else this.replyBuf = rest;

            if (size > 0) {
              const decoded = decodeXpcPayload(payload);
              if (!(decoded.kind === "dict" && decoded.entries.length === 0)) {
                return decoded;
              }
            }
            continue;
          }
        }
      }
      await this.readNextFrame();
    }
  }

  private async readNextFrame(): Promise<void> {
    const header = await this.reader.readExact(9);
    const len = (header[0] << 16) | (header[1] << 8) | header[2];
    const kind = header[3];
    const flags = header[4];
    const streamId =
      new DataView(header.buffer, header.byteOffset, 9).getUint32(5, false) & 0x7fffffff;
    const payload = len > 0 ? await this.reader.readExact(len) : new Uint8Array(0);

    switch (kind) {
      case FRAME_SETTINGS: {
        if ((flags & FLAG_ACK) === 0) {
          for (let off = 0; off + 6 <= payload.length; off += 6) {
            const id = readU16BE(payload, off);
            const val = new DataView(
              payload.buffer,
              payload.byteOffset + off + 2,
              4
            ).getUint32(0, false);
            if (id === 4) {
              const delta = val - this.initialWindow;
              this.initialWindow = val;
              for (const [s, w] of this.streamWindows.entries()) {
                this.streamWindows.set(s, w + delta);
              }
            }
          }
          await this.sendFrame(FRAME_SETTINGS, FLAG_ACK, 0, new Uint8Array(0));
        }
        break;
      }
      case FRAME_WINDOW_UPDATE: {
        if (payload.length === 4) {
          const inc =
            new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, false) & 0x7fffffff;
          if (streamId === 0) {
            this.connWindow += inc;
          } else {
            this.streamWindows.set(streamId, this.getStreamWindow(streamId) + inc);
          }
        }
        break;
      }
      case FRAME_PING: {
        if ((flags & FLAG_ACK) === 0) {
          await this.sendFrame(FRAME_PING, FLAG_ACK, 0, payload);
        }
        break;
      }
      case FRAME_DATA: {
        if (payload.length > 0) {
          const inc = new Uint8Array(4);
          new DataView(inc.buffer).setUint32(0, payload.length >>> 0, false);
          await this.sendFrame(FRAME_WINDOW_UPDATE, 0, 0, inc);
          await this.sendFrame(FRAME_WINDOW_UPDATE, 0, streamId, inc);
        }
        if (streamId === STREAM_ROOT) {
          this.rootBuf = this.rootBuf.length === 0 ? payload : concat(this.rootBuf, payload);
        } else if (streamId === STREAM_REPLY) {
          this.replyBuf = this.replyBuf.length === 0 ? payload : concat(this.replyBuf, payload);
        }
        break;
      }
      case FRAME_RST_STREAM: {
        if (streamId >= 5) {
          // 文件推送流完成后对端发送 RST_STREAM 属于正常行为
          break;
        }
        throw new Error(`设备重置了 RemoteXPC 流 ${streamId}`);
      }
      case FRAME_GOAWAY: {
        const msg = payload.length > 8 ? fromUtf8(payload.subarray(8)) : "GOAWAY";
        throw new Error(`设备主动关闭了 RemoteXPC 连接: ${msg}`);
      }
      default:
        break;
    }
  }
}
