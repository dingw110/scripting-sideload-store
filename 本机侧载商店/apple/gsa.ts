// Apple GrandSlam (gsa.apple.com) 登录与会话续期：
// - URL Bag 获取、2048-bit SRP-6a (`s2k` / `s2k_fo`) 零知识口令证明
// - 双重认证：受信任设备验证码（含输入 `sms` 切换短信）与受信任手机号短信验证码（含 412 号码纠正、NoCode 自动切换 Claim）
// - `apptokens` (`com.apple.gs.xcode.auth`) 解密 `"XYZ"` + 16 字节 IV + AES-256-GCM 令牌
// - 账号会话仅将无密码令牌存入 Keychain；密码绝不落盘、绝不进日志、绝不接触 Anisette 服务器

import { fromBase64, toBase64, toHex, utf8 } from "../core/bytes";
import { debugLog } from "../core/debug";
import { asNumber, decodePlist, encodeXmlPlist, encodeXmlPlistString, isPlistDict, type PlistDict } from "../core/plist";
import {
  aesCbcDecryptPkcs7,
  aesGcmDecrypt,
  hmacSha256,
  pbkdf2HmacSha256,
  randomBytes,
  sha256,
} from "../sign/crypto_pure";
import {
  ALL_CLAIMS,
  AnisetteSession,
  DEFAULT_ANISETTE_SERVERS,
  SIDESTORE_SERVER_LIST_URL,
  getAddedAnisetteServers,
  getChosenAnisetteServer,
  headersToCpd,
  headersToPairs,
  type AnisetteClaim,
  type AnisetteHeaders,
  type ClientInfo,
  type ProvisioningBridge,
} from "./anisette";
import { appleHttpRequest } from "./http_apple";
import { SrpClient2048, xWithoutUser } from "./srp_gsa";

declare const Keychain:
  | {
      set(key: string, value: string): boolean;
      get(key: string): string | null;
      remove(key: string): boolean;
    }
  | undefined;

const URL_BAG = "https://gsa.apple.com/grandslam/GsService2/lookup";
const ACCOUNT_KEYCHAIN_ID = "localstore_apple_account_v1";
const ROUTE_KEYCHAIN_ID = "localstore_anisette_route_v1";

export type LoginErrorKind =
  | "WrongPassword"
  | "IdentityRefused"
  | "ServiceRefused"
  | "NoCode"
  | "Stop"
  | "Cancelled"
  | "Other";

export class LoginError extends Error {
  readonly kind: LoginErrorKind;
  readonly detail: string;

  constructor(kind: LoginErrorKind, detail: string) {
    super(LoginError.format(kind, detail));
    this.kind = kind;
    this.detail = detail;
  }

  private static format(kind: LoginErrorKind, why: string): string {
    switch (kind) {
      case "WrongPassword":
        return `Apple 拒绝了该账号或密码 (${why})。若确认密码无误，可能是登录频次受限，请稍候再试。`;
      case "ServiceRefused":
        return `Apple 登录前端拒绝了客户端标识 (${why})，请稍后重试或在设置中更换 Anisette 服务器。`;
      case "IdentityRefused":
        return `Apple 拒绝了当前设备身份数据 (${why})。`;
      case "NoCode":
        return `Apple 要求短信验证码但拒绝下发 (${why})。请稍后再试，或先在一台 iPhone/iPad/Mac 系统设置中登录一次该 Apple ID 以接收受信任设备弹窗验证码。`;
      case "Cancelled":
        return "已取消登录";
      case "Stop":
      case "Other":
        return why;
    }
  }
}

export type TwoFactorKind = "trustedDevice" | "sms";

/** 向用户弹窗询问 6 位验证码（在受信任设备模式下返回 `"sms"` 可主动改走短信验证码；返回 `null` 取消）。 */
export type CodeAsker = (kind: TwoFactorKind, hint?: string) => Promise<string | null>;

export interface AppleAccount {
  email: string;
  adsid: string;
  idmsToken: string;
  sessionKey: Uint8Array;
  c: Uint8Array;
  firstName: string;
  lastName: string;
  xcodeToken: string;
  xcodeExpiryMs: number;
}

let memoryAccountXml: string | null = null;
let memoryRouteStr: string | null = null;

export function saveAppleAccount(account: AppleAccount): void {
  // 严禁写入 password 字段！
  const dict: PlistDict = {
    email: account.email,
    adsid: account.adsid,
    GsIdmsToken: account.idmsToken,
    sk: account.sessionKey,
    c: account.c,
    firstName: account.firstName,
    lastName: account.lastName,
    xcodeToken: account.xcodeToken,
    xcodeExpiry: account.xcodeExpiryMs,
  };
  const xml = encodeXmlPlistString(dict);
  if (typeof Keychain !== "undefined" && Keychain !== null && typeof Keychain.set === "function") {
    Keychain.set(ACCOUNT_KEYCHAIN_ID, xml);
  } else {
    memoryAccountXml = xml;
  }
}

export function loadAppleAccount(): AppleAccount | null {
  try {
    const xml =
      typeof Keychain !== "undefined" && Keychain !== null && typeof Keychain.get === "function"
        ? Keychain.get(ACCOUNT_KEYCHAIN_ID)
        : memoryAccountXml;
    if (!xml) return null;
    const node = decodePlist(xml);
    if (!isPlistDict(node)) return null;
    const email = typeof node.email === "string" ? node.email : "";
    if (!email) return null;
    return {
      email,
      adsid: typeof node.adsid === "string" ? node.adsid : "",
      idmsToken: typeof node.GsIdmsToken === "string" ? node.GsIdmsToken : "",
      sessionKey: node.sk instanceof Uint8Array ? node.sk : new Uint8Array(0),
      c: node.c instanceof Uint8Array ? node.c : new Uint8Array(0),
      firstName: typeof node.firstName === "string" ? node.firstName : "",
      lastName: typeof node.lastName === "string" ? node.lastName : "",
      xcodeToken: typeof node.xcodeToken === "string" ? node.xcodeToken : "",
      xcodeExpiryMs: asNumber(node.xcodeExpiry) ?? 0,
    };
  } catch {
    return null;
  }
}

export function clearAppleAccount(): void {
  if (typeof Keychain !== "undefined" && Keychain !== null && typeof Keychain.remove === "function") {
    Keychain.remove(ACCOUNT_KEYCHAIN_ID);
  } else {
    memoryAccountXml = null;
  }
}

export function isAccountTokenFresh(account: AppleAccount): boolean {
  return account.xcodeExpiryMs > Date.now() + 10 * 60 * 1000 && account.xcodeToken.length > 0;
}

export interface AnisetteRoute {
  server: string;
  claim: AnisetteClaim;
  advertised?: ClientInfo;
}

export function saveRoute(route: AnisetteRoute): void {
  const lines = [route.server, route.claim];
  if (route.advertised?.clientInfo) {
    lines.push(route.advertised.clientInfo);
    lines.push(route.advertised.userAgent || "");
  }
  const val = lines.join("\n");
  if (typeof Keychain !== "undefined" && Keychain !== null && typeof Keychain.set === "function") {
    Keychain.set(ROUTE_KEYCHAIN_ID, val);
  } else {
    memoryRouteStr = val;
  }
}

export function loadSavedRoute(): AnisetteRoute | null {
  const raw =
    typeof Keychain !== "undefined" && Keychain !== null && typeof Keychain.get === "function"
      ? Keychain.get(ROUTE_KEYCHAIN_ID)
      : memoryRouteStr;
  if (!raw) return null;
  const lines = raw.split("\n").map((s) => s.trim());
  const server = lines[0];
  if (!server) return null;
  const claim: AnisetteClaim = lines[1] === "current-mac" ? "current-mac" : "advertised";
  const advertised =
    lines[2] && lines[2].length > 0
      ? { clientInfo: lines[2], userAgent: lines[3] ?? "" }
      : undefined;
  return { server, claim, advertised };
}

function checkStatusDict(response: PlistDict): void {
  const status = isPlistDict(response.Status) ? response.Status : undefined;
  const code = status ? (asNumber(status.ec) ?? 0) : 0;
  if (code === 0) return;
  const em = status && typeof status.em === "string" ? status.em : "";
  const what = `${code} ${em}`.trim();
  debugLog("gsa", `Apple answered ${what}`);
  if (code === -20101 || code === -20970 || code === -22406) {
    throw new LoginError("WrongPassword", what);
  }
  if (code === -80045 || code === -80046 || code === -23782 || code === -22410) {
    throw new LoginError("IdentityRefused", what);
  }
  if (code === -20209) {
    throw new LoginError(
      "Stop",
      `Apple 出于安全原因已锁定此账号 (${what})，请先前往 iforgot.apple.com 解锁。`
    );
  }
  throw new LoginError("Other", `Apple 返回错误 ${what}`);
}

function classifyGsaHttpError(msg: string): LoginError {
  if (msg.includes("HTTP 503")) {
    return new LoginError("ServiceRefused", "HTTP 503");
  }
  if (msg.includes("HTTP 429")) {
    return new LoginError("Stop", "Apple 当前正在限制该账号或网络的登录频率，请等待一段时间后再试。");
  }
  return new LoginError("Other", msg);
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

export class GrandSlamClient implements ProvisioningBridge {
  readonly anisette: AnisetteSession;
  readonly info: ClientInfo;
  private bag: PlistDict = {};
  private bagLoaded = false;
  private bagPromise: Promise<void> | null = null;
  private recentPortalHeaders: { atMs: number; headers: AnisetteHeaders } | null = null;
  private inflightPortalHeaders: Promise<AnisetteHeaders> | null = null;

  private constructor(anisette: AnisetteSession) {
    this.anisette = anisette;
    this.info = anisette.info;
  }

  baseHeaders(json: boolean): Array<[string, string]> {
    const kind = json ? "application/json" : "text/x-xml-plist";
    return [
      ["Content-Type", kind],
      ["Accept", kind],
      ["X-Mme-Client-Info", this.info.clientInfo],
      ["User-Agent", this.info.userAgent],
      ["X-Xcode-Version", "14.2 (14C18)"],
      ["X-Apple-App-Info", "com.apple.gs.xcode.auth"],
    ];
  }

  /** 构造延迟加载 URL Bag 的客户端：在 Xcode 令牌未过期时可完全省去访问 gsa.apple.com/lookup 的一次 TLS 往返。 */
  static createLazy(
    server: string,
    advertised: ClientInfo,
    claim: AnisetteClaim
  ): GrandSlamClient {
    const anisette = AnisetteSession.create(server, advertised, claim);
    if (!anisette) {
      throw new Error(`${server} 不支持以 ${claim} 身份登录`);
    }
    return new GrandSlamClient(anisette);
  }

  async ensureBag(): Promise<void> {
    if (this.bagLoaded) return;
    if (!this.bagPromise) {
      this.bagPromise = (async () => {
        const resp = await appleHttpRequest(URL_BAG, {
          method: "GET",
          headers: this.baseHeaders(false),
          timeoutMs: 30_000,
        });
        if (resp.status < 200 || resp.status >= 300) {
          throw new Error(`gsa.apple.com URL bag HTTP ${resp.status}`);
        }
        const root = decodePlist(resp.body);
        if (!isPlistDict(root) || !isPlistDict(root.urls)) {
          throw new Error("URL bag 缺少 urls 字典");
        }
        this.bag = root.urls;
        this.bagLoaded = true;
      })().finally(() => {
        this.bagPromise = null;
      });
    }
    await this.bagPromise;
  }

  static async connect(
    server: string,
    advertised: ClientInfo,
    claim: AnisetteClaim
  ): Promise<GrandSlamClient> {
    const gs = GrandSlamClient.createLazy(server, advertised, claim);
    await gs.ensureBag();
    return gs;
  }

  url(key: string): string {
    const u = this.bag[key];
    if (typeof u !== "string" || !u) {
      throw new Error(`Apple URL bag 缺少 ${key}`);
    }
    return u;
  }

  async plistPost(
    url: string,
    body: PlistDict,
    extraHeaders?: Array<[string, string]>
  ): Promise<PlistDict> {
    const headers = [...this.baseHeaders(false), ...(extraHeaders ?? [])];
    const xml = encodeXmlPlist(body);
    const retryDelays = [2000, 5000];
    let delayIdx = 0;

    while (true) {
      const resp = await appleHttpRequest(url, {
        method: "POST",
        headers,
        body: xml,
        timeoutMs: 45_000,
      });
      if (resp.status === 429 && delayIdx < retryDelays.length) {
        const wait = retryDelays[delayIdx++];
        debugLog("gsa", `HTTP 429 from Apple; retrying in ${wait}ms`);
        await sleepMs(wait);
        continue;
      }
      if (resp.status < 200 || resp.status >= 300) {
        try {
          const parsed = decodePlist(resp.body);
          if (isPlistDict(parsed) && isPlistDict(parsed.Response) && isPlistDict(parsed.Response.Status)) {
            return parsed.Response;
          }
        } catch {
          // fall through
        }
        throw new Error(`HTTP ${resp.status} from Apple: ${resp.text().slice(0, 200)}`);
      }
      let parsed: unknown;
      try {
        parsed = decodePlist(resp.body);
      } catch {
        throw new Error(`Apple 响应非有效 Plist: ${resp.text().slice(0, 200)}`);
      }
      if (!isPlistDict(parsed)) {
        throw new Error("Apple 响应顶层不是字典");
      }
      return isPlistDict(parsed.Response) ? parsed.Response : parsed;
    }
  }

  async headers(): Promise<AnisetteHeaders> {
    return await this.anisette.headers(this);
  }

  /** 开发者门户并发/批量请求在 30 秒内共享同一组 Anisette 头（含并发去重锁，避免 Promise.all 重复请求 /v3/get_headers）。 */
  async portalHeaders(): Promise<AnisetteHeaders> {
    if (this.recentPortalHeaders && Date.now() - this.recentPortalHeaders.atMs < 30_000) {
      return this.recentPortalHeaders.headers;
    }
    if (!this.inflightPortalHeaders) {
      this.inflightPortalHeaders = this.anisette
        .headers(this)
        .then((h) => {
          this.recentPortalHeaders = { atMs: Date.now(), headers: h };
          return h;
        })
        .finally(() => {
          this.inflightPortalHeaders = null;
        });
    }
    return await this.inflightPortalHeaders;
  }

  async resync(sim: string): Promise<AnisetteHeaders> {
    return await this.anisette.headers(this, sim);
  }
}

function wrapRequest(request: PlistDict): PlistDict {
  return {
    Header: { Version: "1.0.1" },
    Request: request,
  };
}

function extractResyncSim(response: PlistDict): string | null {
  const status = isPlistDict(response.Status) ? response.Status : null;
  if (!status || asNumber(status.hsc) !== 434) return null;
  const mdData = status["X-Apple-I-MD-DATA"];
  if (typeof mdData === "string" && mdData.length > 0) return mdData;
  if (mdData instanceof Uint8Array && mdData.length > 0) return toBase64(mdData);
  return null;
}

export function decryptSpdSessionData(premaster: Uint8Array, spdSealed: Uint8Array): PlistDict {
  const hashed = sha256(premaster);
  for (const base of [premaster, hashed]) {
    try {
      const key = hmacSha256(base, "extra data key:");
      const ivFull = hmacSha256(base, "extra data iv:");
      const raw = aesCbcDecryptPkcs7(key, ivFull.subarray(0, 16), spdSealed);
      const node = decodePlist(raw);
      if (isPlistDict(node)) return node;
    } catch {
      // try next base
    }
  }
  throw new LoginError("Other", "无法解密 Apple 会话数据 (spd)");
}

export function decryptXcodeAppToken(
  sessionKey: Uint8Array,
  sealedEt: Uint8Array
): { token: string; expiryMs: number } {
  if (sealedEt.length < 35 || sealedEt[0] !== 0x58 || sealedEt[1] !== 0x59 || sealedEt[2] !== 0x5a) {
    throw new LoginError("Other", "未知的 Apple 应用令牌加密格式");
  }
  const aad = sealedEt.subarray(0, 3); // "XYZ"
  const iv16 = sealedEt.subarray(3, 19); // 16-byte GCM IV
  const cipherAndTag = sealedEt.subarray(19);

  let opened: Uint8Array;
  try {
    opened = aesGcmDecrypt(sessionKey, iv16, cipherAndTag, aad);
  } catch {
    throw new LoginError("Other", "无法解密 Xcode 应用令牌");
  }
  const dict = decodePlist(opened);
  if (!isPlistDict(dict)) {
    throw new LoginError("Other", "解密后的应用令牌不是有效 Plist");
  }
  if (asNumber(dict["status-code"]) !== 200) {
    throw new LoginError("Other", `Apple 拒绝签发 Xcode 令牌 (status=${String(dict["status-code"])})`);
  }
  const tDict = isPlistDict(dict.t) ? dict.t : null;
  const entry = tDict && isPlistDict(tDict["com.apple.gs.xcode.auth"]) ? tDict["com.apple.gs.xcode.auth"] : null;
  if (!entry || typeof entry.token !== "string") {
    throw new LoginError("Other", "响应中未包含 com.apple.gs.xcode.auth 令牌");
  }
  const rawExpiry = asNumber(entry.expiry) ?? 0;
  const expiryMs = rawExpiry > 0 && rawExpiry < 100_000_000_000 ? rawExpiry * 1000 : rawExpiry;
  return {
    token: entry.token,
    expiryMs,
  };
}

type SrpStage =
  | { kind: "loggedIn"; spd: PlistDict }
  | { kind: "trustedDevice"; spd: PlistDict; sent: boolean }
  | { kind: "sms"; spd: PlistDict };

async function srpLogin(gs: GrandSlamClient, email: string, password: string): Promise<SrpStage> {
  await gs.ensureBag();
  const url = gs.url("gsService");
  let headers = await gs.headers().catch((e) => {
    throw new LoginError("Other", e instanceof Error ? e.message : String(e));
  });
  const client = SrpClient2048.create();

  const buildInit = (h: AnisetteHeaders): PlistDict =>
    wrapRequest({
      A2k: client.publicBytes(),
      cpd: headersToCpd(h),
      o: "init",
      ps: ["s2k", "s2k_fo"],
      u: email,
    });

  let r1 = await gs.plistPost(url, buildInit(headers)).catch((e) => {
    throw classifyGsaHttpError(e instanceof Error ? e.message : String(e));
  });

  const sim = extractResyncSim(r1);
  if (sim) {
    debugLog("gsa", "Apple requested anisette resync (hsc 434)");
    headers = await gs.resync(sim).catch((e) => {
      throw new LoginError("Other", e instanceof Error ? e.message : String(e));
    });
    r1 = await gs.plistPost(url, buildInit(headers)).catch((e) => {
      throw classifyGsaHttpError(e instanceof Error ? e.message : String(e));
    });
  }

  checkStatusDict(r1);

  const salt = r1.s instanceof Uint8Array ? r1.s : null;
  const bPub = r1.B instanceof Uint8Array ? r1.B : null;
  const iterations = asNumber(r1.i);
  const cVal = typeof r1.c === "string" ? r1.c : null;
  const protocol = typeof r1.sp === "string" ? r1.sp : "s2k";

  if (!salt || !bPub || !iterations || !cVal) {
    throw new LoginError("Other", "Apple SRP init 响应缺少关键参数");
  }
  if (protocol !== "s2k" && protocol !== "s2k_fo") {
    throw new LoginError("Other", `不支持的 SRP 协议类型: ${protocol}`);
  }

  const pwDigest = sha256(utf8(password));
  const pbkdfInput = protocol === "s2k_fo" ? utf8(toHex(pwDigest)) : pwDigest;
  const derived = pbkdf2HmacSha256(pbkdfInput, salt, iterations, 32);
  const x = xWithoutUser(salt, derived);
  const session = client.process(email, salt, bPub, x);

  const r2 = await gs
    .plistPost(
      url,
      wrapRequest({
        M1: session.proof,
        c: cVal,
        cpd: headersToCpd(headers),
        o: "complete",
        u: email,
      })
    )
    .catch((e) => {
      throw classifyGsaHttpError(e instanceof Error ? e.message : String(e));
    });

  checkStatusDict(r2);

  const m2 = r2.M2 instanceof Uint8Array ? r2.M2 : null;
  if (!m2 || !session.verifyServer(m2)) {
    throw new LoginError("Other", "Apple 服务器证明 (M2) 校验失败");
  }
  const spdSealed = r2.spd instanceof Uint8Array ? r2.spd : null;
  if (!spdSealed) {
    throw new LoginError("Other", "Apple 未返回会话数据 (spd)");
  }
  const spd = decryptSpdSessionData(session.premaster, spdSealed);

  const status = isPlistDict(r2.Status) ? r2.Status : {};
  const au = typeof status.au === "string" ? status.au : undefined;
  if (au === "trustedDeviceSecondaryAuth") {
    return { kind: "trustedDevice", spd, sent: false };
  }
  if (au === "secondaryAuth") {
    return { kind: "sms", spd };
  }
  if (asNumber(status.hsc) === 409) {
    return { kind: "trustedDevice", spd, sent: true };
  }
  return { kind: "loggedIn", spd };
}

async function secondFactorHeaders(
  gs: GrandSlamClient,
  spd: PlistDict,
  json: boolean
): Promise<Array<[string, string]>> {
  const a = await gs.headers();
  const h = [...gs.baseHeaders(json), ...headersToPairs(a)];
  const adsid = typeof spd.adsid === "string" ? spd.adsid : "";
  const token = typeof spd.GsIdmsToken === "string" ? spd.GsIdmsToken : "";
  h.push(["X-Apple-Identity-Token", toBase64(utf8(`${adsid}:${token}`))]);
  h.push(["X-Apple-I-MD-RINFO", a.routingInfo]);
  return h;
}

export function pickTrustedPhoneId(reply: unknown): number | undefined {
  if (!reply || typeof reply !== "object") return undefined;
  const list = (reply as { trustedPhoneNumbers?: unknown }).trustedPhoneNumbers;
  if (!Array.isArray(list) || list.length === 0) return undefined;
  const smsEntry =
    list.find(
      (n) => n && typeof n === "object" && (n as { pushMode?: unknown }).pushMode === "sms"
    ) ?? list[0];
  const id = smsEntry && typeof smsEntry === "object" ? (smsEntry as { id?: unknown }).id : undefined;
  return typeof id === "number" && Number.isInteger(id) ? id : undefined;
}

export function extractServiceError(reply: unknown): [string, string] | null {
  if (!reply || typeof reply !== "object") return null;
  const errs = (reply as { serviceErrors?: unknown }).serviceErrors;
  if (!Array.isArray(errs) || errs.length === 0) return null;
  const first = errs[0];
  if (!first || typeof first !== "object") return null;
  const code = String((first as { code?: unknown }).code ?? "");
  const title = String((first as { title?: unknown }).title ?? "");
  const message = String((first as { message?: unknown }).message ?? "");
  const words = [title, message].filter((x) => x.length > 0).join(": ");
  return [code, words];
}

async function verifyTrustedDevice(
  gs: GrandSlamClient,
  spd: PlistDict,
  alreadySent: boolean,
  ask: CodeAsker
): Promise<void> {
  await gs.ensureBag();
  const sendUrl = gs.url("trustedDeviceSecondaryAuth");
  const validateUrl = gs.url("validateCode");

  if (!alreadySent) {
    const resp = await appleHttpRequest(sendUrl, {
      method: "GET",
      headers: await secondFactorHeaders(gs, spd, false),
    });
    debugLog("gsa", `trusted-device code requested (${resp.status})`);
  }

  let hint: string | undefined;
  for (let i = 0; i < 5; i++) {
    const code = await ask("trustedDevice", hint);
    hint = undefined;
    if (code === null) throw new LoginError("Cancelled", "");
    if (code.trim().toLowerCase() === "sms") {
      await verifySms(gs, spd, ask);
      return;
    }
    const resp = await appleHttpRequest(validateUrl, {
      method: "GET",
      headers: [...(await secondFactorHeaders(gs, spd, false)), ["security-code", code.trim()]],
    });
    let reply: PlistDict = {};
    try {
      const node = decodePlist(resp.body);
      if (isPlistDict(node)) reply = node;
    } catch {
      reply = {};
    }
    try {
      checkStatusDict(reply);
      return;
    } catch (e) {
      if (e instanceof LoginError && e.kind === "Other" && e.detail.includes("-21669")) {
        hint = "验证码不正确，请重新输入。";
        continue;
      }
      throw e;
    }
  }
  throw new LoginError("Other", "验证码错误次数过多");
}

async function verifySms(gs: GrandSlamClient, spd: PlistDict, ask: CodeAsker): Promise<void> {
  const listResp = await appleHttpRequest("https://gsa.apple.com/auth", {
    method: "GET",
    headers: await secondFactorHeaders(gs, spd, true),
  });
  let listedJson: unknown = null;
  try {
    listedJson = listResp.json();
  } catch {
    listedJson = null;
  }
  let phoneId = pickTrustedPhoneId(listedJson) ?? 1;
  debugLog("gsa", `trusted phone numbers (${listResp.status}); texting id=${phoneId}`);

  for (const retried of [false, true]) {
    const putResp = await appleHttpRequest("https://gsa.apple.com/auth/verify/phone", {
      method: "PUT",
      headers: await secondFactorHeaders(gs, spd, true),
      body: JSON.stringify({ phoneNumber: { id: phoneId }, mode: "sms" }),
    });
    let replyJson: unknown = null;
    try {
      replyJson = putResp.json();
    } catch {
      replyJson = null;
    }
    const svcErr = extractServiceError(replyJson);
    if (putResp.status >= 200 && putResp.status < 300) {
      break;
    }
    if (putResp.status === 412) {
      const theirs = pickTrustedPhoneId(replyJson);
      if (theirs !== undefined && theirs !== phoneId && !retried) {
        phoneId = theirs;
        continue;
      }
      break;
    }
    if (svcErr && (svcErr[0] === "-22979" || svcErr[0] === "-22981")) {
      break;
    }
    if (svcErr) {
      throw new LoginError("NoCode", `${svcErr[0]} ${svcErr[1]}`.trim());
    }
    throw new LoginError("NoCode", `HTTP ${putResp.status}`);
  }

  let hint: string | undefined;
  for (let i = 0; i < 5; i++) {
    const code = await ask("sms", hint);
    hint = undefined;
    if (code === null) throw new LoginError("Cancelled", "");
    const postResp = await appleHttpRequest("https://gsa.apple.com/auth/verify/phone/securitycode", {
      method: "POST",
      headers: await secondFactorHeaders(gs, spd, true),
      body: JSON.stringify({
        securityCode: { code: code.trim() },
        phoneNumber: { id: phoneId },
        mode: "sms",
      }),
    });
    if (postResp.status >= 200 && postResp.status < 300) {
      return;
    }
    let errJson: unknown = null;
    try {
      errJson = postResp.json();
    } catch {
      errJson = null;
    }
    const svcErr = extractServiceError(errJson);
    if (svcErr && svcErr[0] !== "-21669") {
      throw new LoginError("Other", `Apple 拒绝了短信验证码: ${svcErr[0]} ${svcErr[1]}`);
    }
    hint = "短信验证码不正确，请重新输入。";
  }
  throw new LoginError("Other", "短信验证码错误次数过多");
}

export async function refreshXcodeAppToken(
  gs: GrandSlamClient,
  account: AppleAccount
): Promise<void> {
  await gs.ensureBag();
  const app = "com.apple.gs.xcode.auth";
  const headers = await gs.headers().catch((e) => {
    throw new LoginError("Other", e instanceof Error ? e.message : String(e));
  });
  const checksumMsg = new Uint8Array([
    ...utf8("apptokens"),
    ...utf8(account.adsid),
    ...utf8(app),
  ]);
  const checksum = hmacSha256(account.sessionKey, checksumMsg);

  const reply = await gs
    .plistPost(
      gs.url("gsService"),
      wrapRequest({
        app: [app],
        c: account.c,
        checksum,
        cpd: headersToCpd(headers),
        o: "apptokens",
        u: account.adsid,
        t: account.idmsToken,
      })
    )
    .catch((e) => {
      throw classifyGsaHttpError(e instanceof Error ? e.message : String(e));
    });

  checkStatusDict(reply);

  const et = reply.et instanceof Uint8Array ? reply.et : null;
  if (!et) throw new LoginError("Other", "Apple 未返回加密令牌 (et)");
  const { token, expiryMs } = decryptXcodeAppToken(account.sessionKey, et);
  account.xcodeToken = token;
  account.xcodeExpiryMs = expiryMs;
}

async function loginOnSingleRoute(
  gs: GrandSlamClient,
  email: string,
  password: string,
  ask: CodeAsker
): Promise<AppleAccount> {
  let stage = await srpLogin(gs, email, password);
  for (let round = 0; round < 2; round++) {
    if (stage.kind === "loggedIn") break;
    if (stage.kind === "trustedDevice") {
      await verifyTrustedDevice(gs, stage.spd, stage.sent, ask);
    } else {
      await verifySms(gs, stage.spd, ask);
    }
    stage = await srpLogin(gs, email, password);
  }
  if (stage.kind !== "loggedIn") {
    throw new LoginError("Other", "二次验证完成后 Apple 仍未放行会话");
  }
  const spd = stage.spd;
  const account: AppleAccount = {
    email,
    adsid: typeof spd.adsid === "string" ? spd.adsid : "",
    idmsToken: typeof spd.GsIdmsToken === "string" ? spd.GsIdmsToken : "",
    sessionKey: spd.sk instanceof Uint8Array ? spd.sk : new Uint8Array(0),
    c: spd.c instanceof Uint8Array ? spd.c : new Uint8Array(0),
    firstName: typeof spd.fn === "string" ? spd.fn : "",
    lastName: typeof spd.ln === "string" ? spd.ln : "",
    xcodeToken: "",
    xcodeExpiryMs: 0,
  };
  await refreshXcodeAppToken(gs, account);
  return account;
}

async function getCandidateAnisetteServers(): Promise<string[]> {
  const chosen = getChosenAnisetteServer();
  if (chosen) return [chosen];

  const list: string[] = [];
  const saved = loadSavedRoute();
  if (saved && !list.includes(saved.server)) {
    list.push(saved.server);
  }
  for (const custom of getAddedAnisetteServers()) {
    if (!list.includes(custom)) list.push(custom);
  }
  for (const s of DEFAULT_ANISETTE_SERVERS) {
    if (!list.includes(s)) list.push(s);
  }

  try {
    const resp = await appleHttpRequest(SIDESTORE_SERVER_LIST_URL, {
      method: "GET",
      timeoutMs: 8000,
    });
    if (resp.status >= 200 && resp.status < 300) {
      const data = resp.json<{ servers?: Array<{ kind?: number; address?: string }> }>();
      for (const item of data.servers ?? []) {
        if ((item.kind === 1 || item.kind === 2) && typeof item.address === "string") {
          const addr = item.address.trim().replace(/\/+$/, "");
          if (addr.startsWith("https://") && !list.includes(addr)) {
            list.push(addr);
          }
        }
      }
    }
  } catch {
    // 忽略远程服务器列表拉取失败，继续内置列表
  }
  return list;
}

/**
 * 执行完整 Apple ID 登录（自动轮换 Anisette 服务器与客户端身份 Claim，遇到密码错误立即终止防锁号）。
 * 登录成功后仅将无密码会话写入 Keychain。
 */
export async function loginAppleAccount(
  rawEmail: string,
  password: string,
  ask: CodeAsker,
  onStatus?: (msg: string) => void
): Promise<{ gs: GrandSlamClient; account: AppleAccount }> {
  const email = rawEmail.trim().toLowerCase();
  let lastError = new LoginError("Other", "没有可用的 Anisette 服务器响应");
  const refusedClaims: AnisetteClaim[] = [];
  const noCodeClaims = new Set<AnisetteClaim>();
  let attempts = 0;
  const savedRoute = loadSavedRoute();

  const servers = await getCandidateAnisetteServers();
  for (const server of servers) {
    let advertised: ClientInfo;
    try {
      advertised = await AnisetteSession.fetchAdvertised(server);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      debugLog("gsa", msg);
      lastError = new LoginError("Other", msg);
      continue;
    }

    const claims: AnisetteClaim[] = [...ALL_CLAIMS];
    if (savedRoute && savedRoute.server === server) {
      const idx = claims.indexOf(savedRoute.claim);
      if (idx > 0) {
        claims.splice(idx, 1);
        claims.unshift(savedRoute.claim);
      }
    }

    for (const claim of claims) {
      const refusedCount = refusedClaims.filter((c) => c === claim).length;
      if (refusedCount >= 2 || noCodeClaims.has(claim)) {
        continue;
      }
      let gs: GrandSlamClient;
      try {
        gs = await GrandSlamClient.connect(server, advertised, claim);
      } catch (e) {
        debugLog("gsa", e instanceof Error ? e.message : String(e));
        continue;
      }

      attempts++;
      onStatus?.(attempts === 1 ? "正在登录 Apple 账号…" : `正在登录 Apple 账号（尝试 ${attempts}）…`);
      const host = server.replace(/^https?:\/\//, "");
      debugLog("gsa", `trying ${host} as ${claim} (${gs.info.clientInfo})`);

      try {
        const account = await loginOnSingleRoute(gs, email, password, ask);
        saveRoute({ server, claim, advertised });
        saveAppleAccount(account);
        return { gs, account };
      } catch (err) {
        const le =
          err instanceof LoginError
            ? err
            : new LoginError("Other", err instanceof Error ? err.message : String(err));
        if (le.kind === "WrongPassword" || le.kind === "Stop" || le.kind === "Cancelled") {
          throw le;
        }
        if (le.kind === "ServiceRefused") {
          refusedClaims.push(claim);
          lastError = le;
        } else if (le.kind === "NoCode") {
          noCodeClaims.add(claim);
          lastError = le;
        } else if (le.kind === "IdentityRefused") {
          gs.anisette.forget();
          lastError = le;
        } else {
          lastError = le;
        }
      }
    }
  }
  throw lastError;
}

/** 免密恢复已保存的 Apple 会话（若令牌仍新鲜且已缓存客户端身份，省去 client_info 与 URL Bag 两次握手；若剩余有效期不足 10 分钟则自动续期）。 */
export async function resumeAppleSession(): Promise<{ gs: GrandSlamClient; account: AppleAccount }> {
  const account = loadAppleAccount();
  if (!account) {
    throw new Error("尚未登录 Apple 账号，请先在「设置 › Apple 账号」中登录。");
  }
  const chosen = getChosenAnisetteServer();
  const saved = loadSavedRoute();
  const route: AnisetteRoute =
    chosen && (!saved || saved.server !== chosen)
      ? { server: chosen, claim: saved?.claim ?? "advertised" }
      : (saved ?? {
          server: chosen ?? DEFAULT_ANISETTE_SERVERS[0],
          claim: "advertised" as AnisetteClaim,
        });

  let server = route.server;
  let advertised = route.advertised;
  if (!advertised) {
    try {
      advertised = await AnisetteSession.fetchAdvertised(server);
    } catch (err) {
      const fallback = DEFAULT_ANISETTE_SERVERS.find((s) => s !== server);
      if (!fallback || chosen) throw err;
      server = fallback;
      advertised = await AnisetteSession.fetchAdvertised(server);
    }
    saveRoute({ server, claim: route.claim, advertised });
  }
  const gs = GrandSlamClient.createLazy(server, advertised, route.claim);
  if (!isAccountTokenFresh(account)) {
    await refreshXcodeAppToken(gs, account);
    saveAppleAccount(account);
  }
  return { gs, account };
}

/** 使用随机虚构账号探测指定 Anisette 服务器与 Claim 是否被 Apple 接受（不涉及真实账号与密码）。 */
export async function probeAnisetteRoute(server: string, claim: AnisetteClaim): Promise<string> {
  try {
    const advertised = await AnisetteSession.fetchAdvertised(server);
    const gs = await GrandSlamClient.connect(server, advertised, claim);
    const fakeHex = toHex(randomBytes(4));
    const fakeEmail = `localstore.probe${fakeHex}@icloud.com`;
    await loginOnSingleRoute(gs, fakeEmail, "not-a-real-password", async () => null);
    return "意外通过";
  } catch (e) {
    if (e instanceof LoginError) {
      if (e.kind === "WrongPassword" && e.detail.startsWith("-20970")) {
        return "正常可用（Apple 已接受该身份）";
      }
      return `被拒绝 (${e.detail || e.message})`;
    }
    return e instanceof Error ? e.message : String(e);
  }
}
