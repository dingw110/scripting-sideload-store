// Anisette v3 客户端：
// - 仅向远端服务器发送随机 16 字节 keychain_identifier，绝不发送 Apple ID 或密码
// - 自动拒绝运行 Android ADI 库的服务端（避免 Apple 返回 -80046）
// - 支持 Claim::CurrentMac (`<MacBookPro18,3> <Mac OS X;26.6;25F84> ...`，注意必须是 `Mac OS X` 而非 `macOS`)
//   与 Claim::Advertised 双策略轮换
// - WebSocket `/v3/provisioning_session` 完成设备身份预配，并按 `(server, clientInfo)` 持久化到 Keychain
// - 支持 `hsc == 434` (`sim`) 重同步与 `-45061` 自动重置重预配

import { fromBase64, toBase64, toHex, utf8 } from "../core/bytes";
import { debugLog } from "../core/debug";
import { decodePlist, encodeXmlPlistString, isPlistDict, type PlistDict } from "../core/plist";
import { randomBytes, sha256, uuidFromBytes } from "../sign/crypto_pure";
import { appleHttpRequest } from "./http_apple";

declare const Keychain:
  | {
      set(key: string, value: string): boolean;
      get(key: string): string | null;
      remove(key: string): boolean;
    }
  | undefined;

declare const Storage:
  | {
      get<T = unknown>(key: string): T | null;
      set(key: string, value: unknown): void;
    }
  | undefined;

/** macOS ADI 库服务器优先，随后为 Windows ADI 库服务器（对齐 SideInstaller 2026-11 顺序）。 */
export const DEFAULT_ANISETTE_SERVERS: readonly string[] = [
  "https://new.ani.sidestore.io",
  "https://mac-ani.jkcoxson.com",
  "https://ani.iloader.app",
  "https://ani3.stikstore.app",
  "https://ani.jkcoxson.com",
  "https://ani2.stikstore.app",
  "https://win.ani.sidestore.io",
];

export const SIDESTORE_SERVER_LIST_URL = "https://servers.sidestore.io/servers.json";

const AKD_USER_AGENT = "akd/1.0 CFNetwork/808.1.4";
/** 必须写成 `Mac OS X` 而非 `macOS`；`macOS` 会被 Apple 前端直接返回 HTTP 503。 */
export const CURRENT_MAC_CLIENT_INFO =
  "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
export const CURRENT_MAC_USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)";

const STOCK_ANDROID_CLIENTS = [
  "<MacBookPro13,2> <macOS;13.1;22C65>",
  "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>",
];

export interface ClientInfo {
  clientInfo: string;
  userAgent: string;
}

export type AnisetteClaim = "current-mac" | "advertised";
export const ALL_CLAIMS: readonly AnisetteClaim[] = ["current-mac", "advertised"];

export function isAndroidAdi(info: ClientInfo): boolean {
  const c = info.clientInfo.trim();
  return STOCK_ANDROID_CLIENTS.some((s) => c.startsWith(s)) || c.includes("<Android;");
}

export function parseMacVersion(clientInfo: string): [number, number] | null {
  for (const marker of ["<macOS;", "<Mac OS X;"]) {
    const idx = clientInfo.indexOf(marker);
    if (idx >= 0) {
      const rest = clientInfo.slice(idx + marker.length);
      const verPart = rest.split(/[;>]/)[0]?.trim() ?? "";
      const segs = verPart.split(".");
      const major = parseInt(segs[0] ?? "", 10);
      if (!Number.isFinite(major)) return null;
      const minor = parseInt(segs[1] ?? "0", 10);
      return [major, Number.isFinite(minor) ? minor : 0];
    }
  }
  return null;
}

export function claimClientInfo(claim: AnisetteClaim, advertised: ClientInfo): ClientInfo {
  if (claim === "current-mac") {
    return {
      clientInfo: CURRENT_MAC_CLIENT_INFO,
      userAgent: CURRENT_MAC_USER_AGENT,
    };
  }
  const ua = advertised.userAgent.trim();
  return {
    clientInfo: advertised.clientInfo.trim(),
    userAgent: ua.length > 0 ? ua : AKD_USER_AGENT,
  };
}

export interface AnisetteHeaders {
  machineId: string;
  otp: string;
  routingInfo: string;
  deviceId: string;
}

export function headersToPairs(h: AnisetteHeaders): Array<[string, string]> {
  return [
    ["X-Mme-Device-Id", h.deviceId],
    ["X-Apple-I-MD", h.otp],
    ["X-Apple-I-MD-M", h.machineId],
  ];
}

export function headersToCpd(h: AnisetteHeaders): PlistDict {
  const d: PlistDict = {
    bootstrap: "true",
    icscrec: "true",
    loc: "en_US",
    pbe: "false",
    prkgen: "true",
    svct: "iCloud",
  };
  for (const [k, v] of headersToPairs(h)) {
    d[k] = v;
  }
  return d;
}

export interface ProvisioningBridge {
  url(key: string): string;
  plistPost(url: string, body: PlistDict, extraHeaders?: Array<[string, string]>): Promise<PlistDict>;
}

// ── 设置中的 Anisette 服务器管理 ────────────────────────────────────────────

const CHOSEN_SERVER_KEY = "localstore_anisette_chosen";
const ADDED_SERVERS_KEY = "localstore_anisette_added";
const memorySettings = new Map<string, unknown>();

function readSetting<T>(key: string): T | null {
  try {
    if (typeof Storage !== "undefined" && Storage !== null && typeof Storage.get === "function") {
      return Storage.get<T>(key);
    }
  } catch {
    // ignore
  }
  return (memorySettings.get(key) as T | undefined) ?? null;
}

function writeSetting(key: string, val: unknown): void {
  try {
    if (typeof Storage !== "undefined" && Storage !== null && typeof Storage.set === "function") {
      Storage.set(key, val);
      return;
    }
  } catch {
    // ignore
  }
  memorySettings.set(key, val);
}

export function getChosenAnisetteServer(): string | null {
  const raw = readSetting<string>(CHOSEN_SERVER_KEY);
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) {
    return trimmed;
  }
  return null;
}

export function setChosenAnisetteServer(url: string | null): void {
  writeSetting(CHOSEN_SERVER_KEY, url ? url.trim().replace(/\/+$/, "") : "");
}

export function getAddedAnisetteServers(): string[] {
  const arr = readSetting<string[]>(ADDED_SERVERS_KEY);
  const out = Array.isArray(arr)
    ? arr.filter((s) => typeof s === "string" && (s.startsWith("https://") || s.startsWith("http://")))
    : [];
  const chosen = getChosenAnisetteServer();
  if (chosen && !DEFAULT_ANISETTE_SERVERS.includes(chosen) && !out.includes(chosen)) {
    out.push(chosen);
  }
  return out;
}

export function addCustomAnisetteServer(url: string): string {
  const clean = url.trim().replace(/\/+$/, "");
  if (!clean.startsWith("https://") && !clean.startsWith("http://")) {
    throw new Error("Anisette 地址必须以 https:// 或 http:// 开头");
  }
  const current = getAddedAnisetteServers();
  if (!DEFAULT_ANISETTE_SERVERS.includes(clean) && !current.includes(clean)) {
    current.push(clean);
    writeSetting(ADDED_SERVERS_KEY, current);
  }
  return clean;
}

export function removeCustomAnisetteServer(url: string): void {
  const clean = url.trim().replace(/\/+$/, "");
  const current = getAddedAnisetteServers().filter((u) => u !== clean);
  writeSetting(ADDED_SERVERS_KEY, current);
  if (getChosenAnisetteServer() === clean) {
    setChosenAnisetteServer(null);
  }
}

// ── Keychain 持久化每个 (server, clientInfo) 的 ADI 状态 ────────────────────

const memoryAdiState = new Map<string, string>();

function stateKeyFor(server: string, info: ClientInfo): string {
  const host = server.replace(/^https?:\/\//, "").replace(/[/:]/g, "_");
  const kind = toHex(sha256(utf8(info.clientInfo)).subarray(0, 4));
  return `localstore_anisette_${host}_${kind}`;
}

function loadAdiState(key: string): { keychainId: Uint8Array; adiPb: Uint8Array } | null {
  try {
    const xml =
      typeof Keychain !== "undefined" && Keychain !== null && typeof Keychain.get === "function"
        ? Keychain.get(key)
        : (memoryAdiState.get(key) ?? null);
    if (!xml) return null;
    const node = decodePlist(xml);
    if (!isPlistDict(node)) return null;
    const id = node["keychain_identifier"];
    const pb = node["adi_pb"];
    if (id instanceof Uint8Array && id.length === 16 && pb instanceof Uint8Array && pb.length > 0) {
      return { keychainId: id, adiPb: pb };
    }
  } catch {
    return null;
  }
  return null;
}

function saveAdiState(key: string, keychainId: Uint8Array, adiPb: Uint8Array | null): void {
  const dict: PlistDict = {
    keychain_identifier: keychainId,
  };
  if (adiPb) dict["adi_pb"] = adiPb;
  const xml = encodeXmlPlistString(dict);
  if (typeof Keychain !== "undefined" && Keychain !== null && typeof Keychain.set === "function") {
    Keychain.set(key, xml);
  } else {
    memoryAdiState.set(key, xml);
  }
}

function deleteAdiState(key: string): void {
  if (typeof Keychain !== "undefined" && Keychain !== null && typeof Keychain.remove === "function") {
    Keychain.remove(key);
  } else {
    memoryAdiState.delete(key);
  }
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

export class AnisetteSession {
  readonly server: string;
  readonly info: ClientInfo;
  private keychainId: Uint8Array;
  private adiPb: Uint8Array | null;

  private constructor(server: string, info: ClientInfo) {
    this.server = server;
    this.info = info;
    const saved = loadAdiState(this.stateKey());
    if (saved) {
      this.keychainId = saved.keychainId;
      this.adiPb = saved.adiPb;
    } else {
      this.keychainId = randomBytes(16);
      this.adiPb = null;
    }
  }

  static async fetchAdvertised(server: string): Promise<ClientInfo> {
    const clean = server.trim().replace(/\/+$/, "");
    const resp = await appleHttpRequest(`${clean}/v3/client_info`, {
      method: "GET",
      timeoutMs: 20_000,
    });
    if (resp.status < 200 || resp.status >= 300) {
      throw new Error(`${clean}: HTTP ${resp.status}`);
    }
    const raw = resp.json<{ client_info?: string; user_agent?: string }>();
    const advertised: ClientInfo = {
      clientInfo: String(raw?.client_info ?? ""),
      userAgent: String(raw?.user_agent ?? ""),
    };
    if (!advertised.clientInfo.trim() || isAndroidAdi(advertised)) {
      throw new Error(`${clean} 运行 Android ADI 库，Apple 会拒绝其令牌 (-80046)`);
    }
    return advertised;
  }

  static create(server: string, advertised: ClientInfo, claim: AnisetteClaim): AnisetteSession | null {
    if (claim === "current-mac" && parseMacVersion(advertised.clientInfo) === null) {
      return null;
    }
    return new AnisetteSession(server.trim().replace(/\/+$/, ""), claimClientInfo(claim, advertised));
  }

  private stateKey(): string {
    return stateKeyFor(this.server, this.info);
  }

  deviceId(): string {
    return uuidFromBytes(this.keychainId);
  }

  localUser(): string {
    return toHex(sha256(this.keychainId));
  }

  hasProvisionedState(): boolean {
    return this.adiPb !== null && this.adiPb.length > 0;
  }

  forget(): void {
    this.keychainId = randomBytes(16);
    this.adiPb = null;
    deleteAdiState(this.stateKey());
  }

  private save(): void {
    saveAdiState(this.stateKey(), this.keychainId, this.adiPb);
  }

  async headers(gs: ProvisioningBridge, sim?: string): Promise<AnisetteHeaders> {
    for (let attempt = 0; attempt < 3; attempt++) {
      if (!this.adiPb) {
        await this.provision(gs);
      }
      const payload: Record<string, string> = {
        identifier: toBase64(this.keychainId),
        adi_pb: toBase64(this.adiPb!),
      };
      if (sim) {
        payload.sim = sim;
        payload.device_id = this.deviceId();
        payload.md_lu = this.localUser();
      }
      const reply = await this.postGetHeaders(payload);
      if (reply.result === "Headers") {
        return {
          machineId: String(reply["X-Apple-I-MD-M"] ?? ""),
          otp: String(reply["X-Apple-I-MD"] ?? ""),
          routingInfo: String(reply["X-Apple-I-MD-RINFO"] ?? "17106176"),
          deviceId: this.deviceId(),
        };
      }
      const msg = String(reply.message ?? JSON.stringify(reply));
      debugLog("anisette", `${this.server} get_headers failed: ${msg}`);
      if (msg.includes("-45061")) {
        this.forget();
        continue;
      }
      throw new Error(`Anisette 服务器拒绝生成请求头: ${msg}`);
    }
    throw new Error("Anisette 设备身份预配连续失败");
  }

  private async postGetHeaders(body: Record<string, string>): Promise<Record<string, unknown>> {
    for (let asked = 1; asked <= 3; asked++) {
      const resp = await appleHttpRequest(`${this.server}/v3/get_headers`, {
        method: "POST",
        headers: [
          ["Content-Type", "application/json"],
          ["Accept", "application/json"],
        ],
        body: JSON.stringify(body),
        timeoutMs: 20_000,
      });
      if (resp.status >= 500 && asked < 3) {
        debugLog("anisette", `${this.server} answered ${resp.status}; retrying`);
        await sleepMs(1000);
        continue;
      }
      if (resp.status < 200 || resp.status >= 300) {
        throw new Error(`${this.server}: HTTP ${resp.status}`);
      }
      return resp.json<Record<string, unknown>>();
    }
    throw new Error(`${this.server}: get_headers unreachable`);
  }

  private async provision(gs: ProvisioningBridge): Promise<void> {
    const startUrl = gs.url("midStartProvisioning");
    const finishUrl = gs.url("midFinishProvisioning");
    const wsUrl = `ws${this.server.replace(/^http/, "")}/v3/provisioning_session`;
    const extra: Array<[string, string]> = [
      ["X-Apple-I-MD-LU", this.localUser()],
      ["X-Mme-Device-Id", this.deviceId()],
    ];

    // 兼容 Scripting 全局 WebSocket (onmessage 参数直接是 string | Data) 与标准 WebSocket (MessageEvent)
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const ws = new WebSocket(wsUrl) as unknown as {
        send(msg: string): void;
        close(code?: number, reason?: string): void;
        addEventListener(event: string, fn: (arg?: unknown) => void): void;
      };

      const doneErr = (err: unknown) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          ws.close(1000, "done");
        } catch {
          // ignore
        }
        reject(err instanceof Error ? err : new Error(String(err)));
      };

      const timer = setTimeout(() => {
        doneErr(new Error(`Anisette 预配超时 (${this.server})`));
      }, 30_000);

      const extractText = (arg: unknown): string | null => {
        if (typeof arg === "string") return arg;
        if (arg && typeof arg === "object") {
          // 标准 WebSocket MessageEvent
          if ("data" in arg) {
            const d = (arg as { data: unknown }).data;
            if (typeof d === "string") return d;
          }
          // Scripting Data 实例
          if ("toRawString" in arg && typeof (arg as { toRawString: () => string | null }).toRawString === "function") {
            return (arg as { toRawString: () => string | null }).toRawString();
          }
        }
        return null;
      };

      ws.addEventListener("error", (err) => {
        doneErr(err ?? new Error("Anisette WebSocket error"));
      });

      ws.addEventListener("close", () => {
        if (!settled) {
          doneErr(new Error("Anisette 预配连接提前断开"));
        }
      });

      ws.addEventListener("message", (rawEvent) => {
        void (async () => {
          try {
            const text = extractText(rawEvent);
            if (!text) return;
            const m = JSON.parse(text) as Record<string, unknown>;
            const result = String(m.result ?? "");

            if (result === "GiveIdentifier") {
              ws.send(JSON.stringify({ identifier: toBase64(this.keychainId) }));
              return;
            }
            if (result === "GiveStartProvisioningData") {
              const r = await gs.plistPost(startUrl, { Header: {}, Request: {} }, extra);
              ws.send(JSON.stringify({ spim: typeof r.spim === "string" ? r.spim : "" }));
              return;
            }
            if (result === "GiveEndProvisioningData") {
              const cpim = String(m.cpim ?? "");
              const r = await gs.plistPost(finishUrl, { Header: {}, Request: { cpim } }, extra);
              ws.send(
                JSON.stringify({
                  ptm: typeof r.ptm === "string" ? r.ptm : "",
                  tk: typeof r.tk === "string" ? r.tk : "",
                })
              );
              return;
            }
            if (result === "ProvisioningSuccess") {
              const adiPbB64 = String(m.adi_pb ?? "");
              this.adiPb = fromBase64(adiPbB64);
              this.save();
              settled = true;
              clearTimeout(timer);
              try {
                ws.close(1000, "ok");
              } catch {
                // ignore
              }
              debugLog("anisette", `provisioned with ${this.server}`);
              resolve();
              return;
            }
            throw new Error(`Anisette 预配失败: ${result} ${String(m.message ?? "")}`);
          } catch (e) {
            doneErr(e);
          }
        })();
      });
    });
  }
}
