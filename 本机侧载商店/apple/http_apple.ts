// Apple 服务（gsa.apple.com / developerservices2.apple.com / gs.apple.com）专用 HTTP/1.1 客户端：
// - GrandSlam 若复用连接可能偶发 5xx（均使用独立 HTTP/1.1 短连接 + Title-Case Header）
// - 优先通过 `node:tls` 发送严格保序/大小写的 HTTP/1.1 请求（`Connection: close`）
// - 若系统根证书缺少 Apple Root CA（非 Apple 宿主环境），自动附带内嵌 AppleRootCA 重试
// - 若当前环境不可用 `node:tls`，平滑回退到全局 `fetch()`

import { connect as tlsConnect, type ConnectionOptions as TlsConnectionOptions } from "node:tls";
import { gunzipSync, inflateRawSync, inflateSync } from "node:zlib";
import { concat, fromUtf8, toNodeBuffer, utf8 } from "../core/bytes";
import { APPLE_ROOT_CA, APPLE_ROOT_CA_G3, derToPem } from "../sign/apple_certs";
import { isTaskCancelledError, TaskCancelledError, type TaskAbortSignal } from "../utils/task_control";

declare const Data:
  | {
      fromUint8Array(bytes: Uint8Array): unknown;
    }
  | undefined;

export interface HttpResponseData {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
  text(): string;
  json<T = unknown>(): T;
}

export interface AppleHttpRequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "HEAD";
  headers?: Array<[string, string]> | Record<string, string>;
  body?: Uint8Array | string;
  timeoutMs?: number;
  /** 强制跳过裸 `node:tls`、直接走宿主 `fetch()`（用于本地代理兼容重试）。 */
  forceFetch?: boolean;
  /** 支持即时取消网络请求。 */
  signal?: TaskAbortSignal;
}

function copyBytes(src: ArrayLike<number>): Uint8Array {
  const out = new Uint8Array(src.length);
  out.set(src);
  return out;
}

function normalizeHeaderEntries(
  headers?: Array<[string, string]> | Record<string, string>
): Array<[string, string]> {
  if (!headers) return [];
  if (Array.isArray(headers)) return headers.slice();
  return Object.entries(headers);
}

function bufferToBytes(buf: ArrayLike<number> | { buffer: ArrayBufferLike; byteOffset: number; byteLength: number }): Uint8Array {
  if ("byteLength" in buf && typeof buf.byteLength === "number" && "buffer" in buf) {
    const view = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    return copyBytes(view);
  }
  return copyBytes(buf as ArrayLike<number>);
}

function hasCompleteChunkedBody(raw: Uint8Array): boolean {
  let pos = 0;
  while (pos < raw.length) {
    let lineEnd = -1;
    for (let i = pos; i + 1 < raw.length; i++) {
      if (raw[i] === 0x0d && raw[i + 1] === 0x0a) {
        lineEnd = i;
        break;
      }
    }
    if (lineEnd < 0) return false;
    const sizeLine = fromUtf8(raw.subarray(pos, lineEnd)).split(";")[0].trim();
    if (sizeLine.length === 0) {
      pos = lineEnd + 2;
      continue;
    }
    const chunkSize = parseInt(sizeLine, 16);
    if (!Number.isFinite(chunkSize) || chunkSize < 0) return false;
    pos = lineEnd + 2;
    if (chunkSize === 0) {
      // 0\r\n\r\n 终止块（允许无尾部 CRLF 或标准尾部 CRLF）
      return pos + 2 <= raw.length;
    }
    if (pos + chunkSize + 2 > raw.length) return false;
    pos += chunkSize + 2;
  }
  return false;
}

function isHttp1ResponseComplete(raw: Uint8Array, method: string): boolean {
  let sep = -1;
  for (let i = 0; i + 3 < raw.length; i++) {
    if (raw[i] === 0x0d && raw[i + 1] === 0x0a && raw[i + 2] === 0x0d && raw[i + 3] === 0x0a) {
      sep = i;
      break;
    }
  }
  if (sep < 0) return false;
  const headerText = fromUtf8(raw.subarray(0, sep));
  const lines = headerText.split("\r\n");
  const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})/.exec(lines[0] ?? "");
  if (!statusMatch) return false;
  const status = parseInt(statusMatch[1], 10);
  if (method === "HEAD" || status === 204 || status === 304 || (status >= 100 && status < 200)) {
    return true;
  }
  let contentLength: number | null = null;
  let isChunked = false;
  for (let i = 1; i < lines.length; i++) {
    const idx = lines[i].indexOf(":");
    if (idx <= 0) continue;
    const k = lines[i].slice(0, idx).trim().toLowerCase();
    const v = lines[i].slice(idx + 1).trim().toLowerCase();
    if (k === "transfer-encoding" && v.includes("chunked")) {
      isChunked = true;
    } else if (k === "content-length") {
      const parsed = parseInt(v, 10);
      if (Number.isFinite(parsed) && parsed >= 0) contentLength = parsed;
    }
  }
  const body = raw.subarray(sep + 4);
  if (isChunked) {
    return hasCompleteChunkedBody(body);
  }
  if (contentLength !== null) {
    return body.length >= contentLength;
  }
  return false;
}

function decompressBodyIfNeeded(raw: Uint8Array, contentEncoding: string | undefined): Uint8Array {
  if (raw.length === 0) return raw;
  const enc = (contentEncoding ?? "").trim().toLowerCase();
  const hasGzipMagic = raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b;
  if (hasGzipMagic || enc.includes("gzip")) {
    if (!hasGzipMagic) {
      // 宿主 fetch / URLSession 可能已在系统层自动解压，但仍保留了 Content-Encoding: gzip 头
      return raw;
    }
    return bufferToBytes(gunzipSync(toNodeBuffer(raw)));
  }
  if (enc.includes("deflate")) {
    try {
      return bufferToBytes(inflateSync(toNodeBuffer(raw)));
    } catch {
      try {
        return bufferToBytes(inflateRawSync(toNodeBuffer(raw)));
      } catch {
        return raw;
      }
    }
  }
  return raw;
}

export function decodeChunkedBody(raw: Uint8Array): Uint8Array {
  const chunks: Uint8Array[] = [];
  let pos = 0;
  let sawTerminalChunk = false;

  while (pos < raw.length) {
    // 跳过分块间可能多余的空行
    let lineEnd = -1;
    for (let i = pos; i + 1 < raw.length; i++) {
      if (raw[i] === 0x0d && raw[i + 1] === 0x0a) {
        lineEnd = i;
        break;
      }
    }
    if (lineEnd < 0) {
      throw new Error("Incomplete HTTP chunked header");
    }
    const sizeLine = fromUtf8(raw.subarray(pos, lineEnd)).split(";")[0].trim();
    if (sizeLine.length === 0) {
      pos = lineEnd + 2;
      continue;
    }
    const chunkSize = parseInt(sizeLine, 16);
    if (!Number.isFinite(chunkSize) || chunkSize < 0) {
      throw new Error(`Invalid HTTP chunk size: ${sizeLine}`);
    }
    pos = lineEnd + 2;
    if (chunkSize === 0) {
      sawTerminalChunk = true;
      break;
    }
    if (pos + chunkSize > raw.length) {
      throw new Error(`Truncated HTTP chunk (${raw.length - pos}/${chunkSize} bytes)`);
    }
    chunks.push(raw.subarray(pos, pos + chunkSize));
    pos += chunkSize;
    if (pos + 2 <= raw.length && raw[pos] === 0x0d && raw[pos + 1] === 0x0a) {
      pos += 2;
    }
  }

  if (!sawTerminalChunk) {
    throw new Error("Incomplete HTTP chunked body (missing 0-length terminator)");
  }
  return concat(...chunks);
}

export function parseHttp1Response(raw: Uint8Array, method = "GET"): HttpResponseData {
  let sep = -1;
  for (let i = 0; i + 3 < raw.length; i++) {
    if (raw[i] === 0x0d && raw[i + 1] === 0x0a && raw[i + 2] === 0x0d && raw[i + 3] === 0x0a) {
      sep = i;
      break;
    }
  }
  if (sep < 0) {
    throw new Error("Incomplete HTTP/1.1 response header");
  }
  const headerText = fromUtf8(raw.subarray(0, sep));
  const lines = headerText.split("\r\n");
  const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})/.exec(lines[0] ?? "");
  if (!statusMatch) {
    throw new Error(`Malformed HTTP status line: ${lines[0] ?? ""}`);
  }
  const status = parseInt(statusMatch[1], 10);
  const headers: Record<string, string> = {};
  for (let i = 1; i < lines.length; i++) {
    const idx = lines[i].indexOf(":");
    if (idx <= 0) continue;
    const k = lines[i].slice(0, idx).trim().toLowerCase();
    const v = lines[i].slice(idx + 1).trim();
    headers[k] = headers[k] ? `${headers[k]}, ${v}` : v;
  }

  let body: Uint8Array = raw.subarray(sep + 4);
  const noBodyResponse = method === "HEAD" || status === 204 || status === 304 || (status >= 100 && status < 200);
  if (noBodyResponse) {
    body = new Uint8Array(0);
  } else {
    const te = (headers["transfer-encoding"] ?? "").toLowerCase();
    if (te.includes("chunked")) {
      body = decodeChunkedBody(body);
    } else if (headers["content-length"]) {
      const cl = parseInt(headers["content-length"], 10);
      if (Number.isFinite(cl) && cl >= 0) {
        if (body.length < cl) {
          throw new Error(`Truncated HTTP/1.1 body (${body.length}/${cl} bytes)`);
        }
        if (body.length > cl) {
          body = body.subarray(0, cl);
        }
      }
    }
    body = decompressBodyIfNeeded(body, headers["content-encoding"]);
  }

  const finalBody = copyBytes(body);
  return {
    status,
    headers,
    body: finalBody,
    text: () => fromUtf8(finalBody),
    json: <T = unknown>() => JSON.parse(fromUtf8(finalBody)) as T,
  };
}

async function requestOverNodeTls(
  urlObj: URL,
  method: string,
  headerEntries: Array<[string, string]>,
  bodyBytes: Uint8Array | undefined,
  timeoutMs: number,
  useAppleCaOverride: boolean,
  signal?: TaskAbortSignal
): Promise<HttpResponseData> {
  if (signal?.aborted) {
    throw new TaskCancelledError();
  }
  const host = urlObj.hostname;
  const port = urlObj.port ? parseInt(urlObj.port, 10) : 443;
  const pathWithQuery = `${urlObj.pathname || "/"}${urlObj.search || ""}`;

  const hasHeader = (name: string) =>
    headerEntries.some(([k]) => k.toLowerCase() === name.toLowerCase());

  const reqLines: string[] = [`${method} ${pathWithQuery} HTTP/1.1`];
  if (!hasHeader("Host")) {
    reqLines.push(`Host: ${urlObj.port ? `${host}:${port}` : host}`);
  }
  if (!hasHeader("Accept-Encoding")) {
    reqLines.push("Accept-Encoding: gzip, deflate");
  }
  for (const [k, v] of headerEntries) {
    if (k.toLowerCase() === "connection") continue;
    reqLines.push(`${k}: ${v}`);
  }
  if (bodyBytes && !hasHeader("Content-Length")) {
    reqLines.push(`Content-Length: ${bodyBytes.length}`);
  }
  reqLines.push("Connection: close", "", "");
  const headBytes = utf8(reqLines.join("\r\n"));
  const payload = bodyBytes && bodyBytes.length > 0 ? concat(headBytes, bodyBytes) : headBytes;

  const tlsOpts: TlsConnectionOptions = {
    host,
    port,
    servername: host,
    ALPNProtocols: ["http/1.1"],
    ...(useAppleCaOverride
      ? {
          ca: [derToPem(APPLE_ROOT_CA), derToPem(APPLE_ROOT_CA_G3)],
        }
      : {}),
  };

  return await new Promise<HttpResponseData>((resolve, reject) => {
    const chunks: Uint8Array[] = [];
    let settled = false;
    const socket = tlsConnect(tlsOpts);

    const onAbort = () => {
      finishErr(new TaskCancelledError());
    };

    const finishErr = (err: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    if (signal) {
      if (signal.aborted) {
        finishErr(new TaskCancelledError());
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }

    const timer = setTimeout(() => {
      finishErr(new Error(`HTTPS request to ${host} timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    socket.once("secureConnect", () => {
      socket.write(toNodeBuffer(payload));
    });

    const onDone = () => {
      if (settled) return;
      if (chunks.length === 0) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      try {
        resolve(parseHttp1Response(concat(...chunks), method));
      } catch (e) {
        reject(e);
      }
    };

    socket.on("data", (chunk: Uint8Array | string | { buffer: ArrayBufferLike; byteOffset: number; byteLength: number }) => {
      // 必须独立拷贝字节，切勿对共享 Buffer 创建子视图（避免多包响应底层缓冲池复用覆盖前序分块）
      if (typeof chunk === "string") {
        chunks.push(utf8(chunk));
      } else {
        chunks.push(bufferToBytes(chunk));
      }
      // 一旦 Content-Length 或 chunked 0\r\n\r\n 完整到达，立即结束并销毁连接，绝不苦等代理或 CDN 的延迟 FIN！
      if (!settled && isHttp1ResponseComplete(concat(...chunks), method)) {
        onDone();
      }
    });

    socket.once("end", onDone);
    socket.once("close", () => {
      if (!settled) {
        clearTimeout(timer);
        if (chunks.length > 0) {
          onDone();
        } else {
          finishErr(new Error(`HTTPS connection to ${host} closed before response`));
        }
      }
    });
    socket.once("error", (err: Error & { code?: string }) => {
      clearTimeout(timer);
      finishErr(err);
    });
  });
}

async function requestOverFetch(
  url: string,
  method: string,
  headerEntries: Array<[string, string]>,
  bodyBytes: Uint8Array | undefined,
  timeoutMs: number,
  signal?: TaskAbortSignal
): Promise<HttpResponseData> {
  if (signal?.aborted) {
    throw new TaskCancelledError();
  }
  const AbortCtor = (globalThis as unknown as { AbortController?: new () => { signal: unknown; abort(): void } }).AbortController;
  const controller = AbortCtor ? new AbortCtor() : null;
  const onExternalAbort = () => controller?.abort();
  signal?.addEventListener("abort", onExternalAbort, { once: true });
  const timer = setTimeout(() => controller?.abort(), timeoutMs);
  try {
    const headersObj: Record<string, string> = {};
    for (const [k, v] of headerEntries) headersObj[k] = v;
    const init: Record<string, unknown> = {
      method,
      headers: headersObj,
      ...(controller ? { signal: controller.signal } : {}),
    };
    if (url.startsWith("http://")) {
      init.allowInsecureRequest = true;
    }
    if (bodyBytes !== undefined && method !== "GET" && method !== "HEAD") {
      if (typeof Data !== "undefined" && Data !== null && typeof Data.fromUint8Array === "function") {
        init.body = Data.fromUint8Array(copyBytes(bodyBytes)) as BodyInit;
      } else {
        init.body = copyBytes(bodyBytes).buffer as ArrayBuffer;
      }
    }
    const resp = (await fetch(url, init as any)) as Response & {
      bytes?: () => Promise<Uint8Array>;
      data?: () => Promise<{ toUint8Array?: () => Uint8Array | null }>;
    };
    let rawBody: Uint8Array;
    if (typeof resp.bytes === "function") {
      rawBody = copyBytes(await resp.bytes());
    } else if (typeof resp.data === "function") {
      const d = await resp.data();
      const u8 = d && typeof d.toUint8Array === "function" ? d.toUint8Array() : null;
      rawBody = u8 ? copyBytes(u8) : new Uint8Array(await resp.arrayBuffer());
    } else {
      rawBody = new Uint8Array(await resp.arrayBuffer());
    }
    const headers: Record<string, string> = {};
    resp.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    const body = decompressBodyIfNeeded(rawBody, headers["content-encoding"]);
    return {
      status: resp.status,
      headers,
      body,
      text: () => fromUtf8(body),
      json: <T = unknown>() => JSON.parse(fromUtf8(body)) as T,
    };
  } catch (err) {
    if (signal?.aborted) {
      throw new TaskCancelledError();
    }
    throw err;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onExternalAbort);
  }
}

const fetchPreferredHostUntil = new Map<string, number>();

/**
 * 发起 HTTP/1.1 请求（支持重定向）。
 * 对 HTTPS Apple 域名优先走独立 `node:tls` 短连接，避免连接池污染与 Header 小写化；
 * 若遇到断流、证书或本地代理拦截异常，自动回退并短期记忆宿主原生 `fetch()`。
 */
export async function appleHttpRequest(
  url: string,
  options: AppleHttpRequestOptions = {}
): Promise<HttpResponseData> {
  const method = options.method ?? "GET";
  const timeoutMs = options.timeoutMs ?? 45_000;
  const headerEntries = normalizeHeaderEntries(options.headers);
  const bodyBytes =
    options.body === undefined
      ? undefined
      : typeof options.body === "string"
        ? utf8(options.body)
        : options.body;

  let currentUrl = url;
  let currentMethod = method;
  let currentBody = bodyBytes;

  for (let redirects = 0; redirects < 5; redirects++) {
    if (options.signal?.aborted) {
      throw new TaskCancelledError();
    }
    const parsed = new URL(currentUrl);
    let resp: HttpResponseData;
    const preferFetchUntil = fetchPreferredHostUntil.get(parsed.hostname) ?? 0;

    if (
      !options.forceFetch &&
      Date.now() >= preferFetchUntil &&
      parsed.protocol === "https:" &&
      typeof tlsConnect === "function"
    ) {
      try {
        resp = await requestOverNodeTls(
          parsed,
          currentMethod,
          headerEntries,
          currentBody,
          timeoutMs,
          false,
          options.signal
        );
      } catch (err: unknown) {
        if (options.signal?.aborted || isTaskCancelledError(err)) {
          throw new TaskCancelledError();
        }
        const msg = err instanceof Error ? `${(err as { code?: string }).code ?? ""} ${err.message}` : String(err);
        const useCa =
          msg.includes("CERT") || msg.includes("UNABLE_TO_VERIFY") || msg.includes("certificate");
        if (useCa) {
          try {
            resp = await requestOverNodeTls(
              parsed,
              currentMethod,
              headerEntries,
              currentBody,
              timeoutMs,
              true,
              options.signal
            );
          } catch (err2: unknown) {
            if (options.signal?.aborted || isTaskCancelledError(err2)) {
              throw new TaskCancelledError();
            }
            fetchPreferredHostUntil.set(parsed.hostname, Date.now() + 5 * 60_000);
            resp = await requestOverFetch(
              currentUrl,
              currentMethod,
              headerEntries,
              currentBody,
              timeoutMs,
              options.signal
            );
          }
        } else {
          // 非根证书原因失败（如本地 VPN / MITM 代理阻断裸 TLS），直接切 URLSession fetch 并在 5 分钟内免重试裸 TLS
          fetchPreferredHostUntil.set(parsed.hostname, Date.now() + 5 * 60_000);
          resp = await requestOverFetch(
            currentUrl,
            currentMethod,
            headerEntries,
            currentBody,
            timeoutMs,
            options.signal
          );
        }
      }
    } else {
      resp = await requestOverFetch(
        currentUrl,
        currentMethod,
        headerEntries,
        currentBody,
        timeoutMs,
        options.signal
      );
    }

    if (
      (resp.status === 301 || resp.status === 302 || resp.status === 303 || resp.status === 307 || resp.status === 308) &&
      resp.headers["location"]
    ) {
      currentUrl = new URL(resp.headers["location"], currentUrl).toString();
      if (resp.status === 303 || ((resp.status === 301 || resp.status === 302) && currentMethod === "POST")) {
        currentMethod = "GET";
        currentBody = undefined;
      }
      continue;
    }
    return resp;
  }
  throw new Error(`Too many redirects for ${url}`);
}
