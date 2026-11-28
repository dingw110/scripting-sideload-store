// 软件源与商店目录（精选开源 GitHub Releases + AltSources 兼容解析 + 本地 IPA 导入 + 后台断点下载）：
// - 内置 8 个常用开源 AltSources，支持添加/删除/恢复推荐源
// - 支持 AltSource 标准 `versions[]`、旧版扁平字段、以及 SideStore `releaseChannels` 测试通道（nightly/alpha/beta）
// - 支持 GitHub Releases 实时拉取 LiveContainer（推荐）、SideStore、LiveContainer+SideStore、AltStore Classic 的 stable 与 nightly
// - 下载大体积 IPA 优先使用 Scripting `DownloadManager` 后台队列（支持挂起恢复、SHA-256 完整性校验与本地完成通知）

import * as fs from "node:fs";
import * as path from "node:path";
import { appleHttpRequest } from "../apple/http_apple";
import { allocNodeBuffer, toHex, toNodeBuffer, utf8 } from "../core/bytes";
import { debugLog } from "../core/debug";
import { extractIpaIconPng, peekIpaFile, type IpaPeekInfo } from "../sign/bundle";
import { HashStream, randomBytes, sha256 } from "../sign/crypto_pure";
import {
  isTaskCancelledError,
  TaskCancelledError,
  type TaskController,
} from "../utils/task_control";
import { dataDir, dataPath, readJsonFile, replaceFileSync, writeJsonFile } from "./paths";

declare const DownloadManager:
  | {
      open(opts: { identifier: string; mode?: "background" | "foreground" }): Promise<{
        getTaskByURL(url: string): Promise<any>;
        download(opts: {
          url: string;
          destination?: string;
          checksum?: { algorithm: "sha256"; checksum: string };
          notifyOnFinished?: { success: string; failure: string };
        }): Promise<{
          onProgress?: ((p: { completedBytes: number | null; totalBytes: number | null }) => void) | null;
          suspend(): Promise<void>;
          resume(): Promise<void>;
          cancel(): Promise<void>;
          waitUntilFinished(): Promise<string>;
          remove(opts?: { deleteFile?: boolean }): Promise<void>;
        }>;
      }>;
    }
  | undefined;

export interface AltSourceEntry {
  url: string;
  name: string;
  /** 本次刷新失败原因（仅内存展示，不落盘以免下次启动误报旧错）。 */
  error?: string;
}

export const DEFAULT_ALT_SOURCES: ReadonlyArray<[string, string]> = [
  ["https://community-apps.sidestore.io/sidecommunity.json", "SideStore Community"],
  ["https://stikdebug.xyz/index.json", "StikDebug"],
  ["https://alt.getutm.app", "UTM"],
  ["https://provenance-emu.com/apps.json", "Provenance"],
  ["https://raw.githubusercontent.com/Aidoku/Aidoku/altstore/apps.json", "Aidoku"],
  ["https://xitrix.github.io/iTorrent/AltStore.json", "iTorrent"],
  ["https://raw.githubusercontent.com/chachillie/Flycast-iOS/main/flycast-ios.json", "Flycast"],
  ["https://raw.githubusercontent.com/Leviidev/Husk/main/altsource.json", "Leviidev"],
];

export interface StoreVersion {
  source: string;
  sourceUrl: string;
  channel: string; // "" | "stable" | "nightly" | "alpha" | "beta" ...
  version: string;
  date: string;
  url: string;
  size: number;
  sha256: string;
  minOs: string;
  notes: string;
  warning: string;
}

export interface StoreApp {
  key: string;
  bundleId: string;
  name: string;
  developer: string;
  subtitle: string;
  description: string;
  icon: string;
  tint: string;
  category: string;
  featured: boolean;
  recommended: boolean;
  screenshots: string[];
  versions: StoreVersion[];
}

export function loadSources(): AltSourceEntry[] {
  const sourcesFile = dataPath("sources.json");
  const seenFile = dataPath("defaults-seen.txt");
  const saved = readJsonFile<AltSourceEntry[] | null>(sourcesFile, null);
  if (!saved) {
    return DEFAULT_ALT_SOURCES.map(([url, name]) => ({ url, name }));
  }

  const list: AltSourceEntry[] = saved
    .filter((s) => s && typeof s.url === "string" && s.url.length > 0)
    .map((s) => ({ url: s.url, name: s.name || s.url }));

  let seenText = "";
  try {
    if (fs.existsSync(seenFile)) seenText = fs.readFileSync(seenFile, "utf8");
  } catch {
    seenText = "";
  }
  const seenSet = new Set(seenText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean));
  const unseen = DEFAULT_ALT_SOURCES.filter(([u]) => !seenSet.has(u));
  if (unseen.length > 0) {
    for (const [u, n] of unseen) {
      if (!list.some((s) => s.url === u)) {
        list.push({ url: u, name: n });
      }
    }
    saveSources(list);
  }
  return list;
}

export function saveSources(list: AltSourceEntry[]): void {
  const clean = list.map((s) => ({ url: s.url.trim(), name: s.name.trim() || s.url.trim() }));
  writeJsonFile(dataPath("sources.json"), clean);
  try {
    fs.writeFileSync(
      dataPath("defaults-seen.txt"),
      DEFAULT_ALT_SOURCES.map(([u]) => u).join("\n"),
      "utf8"
    );
  } catch {
    // ignore
  }
}

export function getSuggestedSources(current: AltSourceEntry[]): AltSourceEntry[] {
  return DEFAULT_ALT_SOURCES.filter(([u]) => !current.some((s) => s.url === u)).map(([url, name]) => ({
    url,
    name,
  }));
}

function strOf(obj: unknown, key: string): string {
  if (!obj || typeof obj !== "object") return "";
  const v = (obj as Record<string, unknown>)[key];
  if (typeof v === "string") return v;
  if (typeof v === "number") return String(v);
  return "";
}

function numOf(obj: unknown, key: string): number {
  if (!obj || typeof obj !== "object") return 0;
  const v = (obj as Record<string, unknown>)[key];
  return typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.trunc(v) : 0;
}

export function parseScreenshots(appJson: unknown): string[] {
  if (!appJson || typeof appJson !== "object") return [];
  const a = appJson as Record<string, unknown>;
  const extractUrl = (item: unknown): string | null => {
    if (typeof item === "string") return item;
    if (item && typeof item === "object" && typeof (item as { imageURL?: unknown }).imageURL === "string") {
      return (item as { imageURL: string }).imageURL;
    }
    return null;
  };
  const extractList = (arr: unknown): string[] =>
    Array.isArray(arr) ? arr.map(extractUrl).filter((u): u is string => Boolean(u)) : [];

  let urls: string[] = [];
  if (a.screenshots && typeof a.screenshots === "object" && !Array.isArray(a.screenshots)) {
    const sObj = a.screenshots as Record<string, unknown>;
    urls = [...extractList(sObj.iphone), ...extractList(sObj.ipad)];
  } else {
    urls = extractList(a.screenshots);
  }
  if (urls.length === 0) {
    urls = extractList(a.screenshotURLs);
  }
  return urls.filter((u) => u.startsWith("https://") || u.startsWith("http://")).slice(0, 6);
}

/** 解析 AltSource JSON（含 SideStore `releaseChannels` 测试通道与旧版扁平格式）。 */
export function parseAltSourceDocument(
  doc: unknown,
  source: AltSourceEntry
): { sourceName: string; apps: StoreApp[] } {
  const sourceName = strOf(doc, "name") || source.name;
  const makeVersion = (v: unknown, channel: string): StoreVersion => ({
    source: sourceName,
    sourceUrl: source.url,
    channel,
    version: strOf(v, "version"),
    date: strOf(v, "date"),
    url: strOf(v, "downloadURL"),
    size: numOf(v, "size"),
    sha256: strOf(v, "sha256"),
    minOs: strOf(v, "minOSVersion"),
    notes: strOf(v, "localizedDescription"),
    warning: channel ? `测试版通道 (${channel})：预发布构建可能不够稳定。` : "",
  });

  const appsRaw =
    doc && typeof doc === "object" && Array.isArray((doc as { apps?: unknown }).apps)
      ? ((doc as { apps: unknown[] }).apps)
      : [];

  const apps: StoreApp[] = [];
  for (const a of appsRaw) {
    const bundleId = strOf(a, "bundleIdentifier");
    if (!bundleId) continue;

    const channelsRaw =
      a && typeof a === "object" && Array.isArray((a as { releaseChannels?: unknown }).releaseChannels)
        ? ((a as { releaseChannels: unknown[] }).releaseChannels)
        : [];
    const tracks: Array<[string, unknown]> = [];
    for (const t of channelsRaw) {
      const trackName = strOf(t, "track").trim().toLowerCase();
      const releases =
        t && typeof t === "object" && Array.isArray((t as { releases?: unknown }).releases)
          ? ((t as { releases: unknown[] }).releases)
          : [];
      if (trackName && releases.length > 0) {
        tracks.push([trackName, releases[0]]);
      }
    }

    const versionsArr =
      a && typeof a === "object" && Array.isArray((a as { versions?: unknown }).versions)
        ? ((a as { versions: unknown[] }).versions)
        : [];

    const versions: StoreVersion[] = versionsArr.slice(0, 8).map((v) => makeVersion(v, ""));
    if (versions.length === 0) {
      for (const [trackName, rel] of tracks) {
        if (trackName === "stable") versions.push(makeVersion(rel, ""));
      }
    }
    if (versions.length === 0 && strOf(a, "downloadURL")) {
      versions.push({
        source: sourceName,
        sourceUrl: source.url,
        channel: "",
        version: strOf(a, "version"),
        date: strOf(a, "versionDate"),
        url: strOf(a, "downloadURL"),
        size: numOf(a, "size"),
        sha256: "",
        minOs: strOf(a, "minOSVersion"),
        notes: strOf(a, "versionDescription"),
        warning: "",
      });
    }
    for (const [trackName, rel] of tracks) {
      if (trackName !== "stable" && !versions.some((x) => x.channel === trackName)) {
        versions.push(makeVersion(rel, trackName));
      }
    }

    const validVersions = versions.filter((v) => v.url.length > 0);
    if (validVersions.length === 0) continue;

    apps.push({
      key: bundleId,
      bundleId,
      name: strOf(a, "name") || bundleId,
      developer: strOf(a, "developerName"),
      subtitle: strOf(a, "subtitle"),
      description: strOf(a, "localizedDescription"),
      icon: strOf(a, "iconURL"),
      tint: strOf(a, "tintColor"),
      category: strOf(a, "category").toLowerCase(),
      featured: false,
      recommended: false,
      screenshots: parseScreenshots(a),
      versions: validVersions,
    });
  }
  return { sourceName, apps };
}

interface CuratedPickSpec {
  name: string;
  bundleId: string;
  repo: string;
  asset: string;
  developer: string;
  subtitle: string;
  description: string;
  icon: string;
  nightly: boolean;
  recommended: boolean;
  category: string;
}

const CURATED_PICKS: readonly CuratedPickSpec[] = [
  {
    name: "LiveContainer",
    bundleId: "com.kdt.livecontainer",
    repo: "LiveContainer/LiveContainer",
    asset: "LiveContainer.ipa",
    developer: "LiveContainer",
    subtitle: "单容器运行多款应用，突破免费 Apple ID 的 3 应用与 10 App ID 限制",
    description:
      "在单个宿主容器内运行多款侧载应用，不再受免费账号 3 个同时安装应用上限约束。安装后可在「我的应用 › LiveContainer › 发送签名证书」一键开启免 JIT 模式。",
    icon: "https://raw.githubusercontent.com/LiveContainer/LiveContainer/main/screenshots/AppIcon1024.png",
    nightly: true,
    recommended: true,
    category: "utilities",
  },
  {
    name: "SideStore",
    bundleId: "com.SideStore.SideStore",
    repo: "SideStore/SideStore",
    asset: "SideStore.ipa",
    developer: "SideStore Team",
    subtitle: "本机回环侧载与续期应用商店（自动写入配对与证书）",
    description:
      "安装时自动注入 RemotePairing 配对文件与 ALTCertificate.p12 签名证书，开箱即可自刷新。",
    icon: "https://raw.githubusercontent.com/SideStore/SideStore/develop/AltStore/Resources/Icons.xcassets/AppIcon.appiconset/180.png",
    nightly: true,
    recommended: false,
    category: "stores",
  },
  {
    name: "LiveContainer + SideStore",
    bundleId: "com.kdt.livecontainer",
    repo: "LiveContainer/LiveContainer",
    asset: "LiveContainer+SideStore.ipa",
    developer: "LiveContainer",
    subtitle: "内置 SideStore 的多开容器版本",
    description:
      "内置 SideStore 的 LiveContainer 合体版，安装时自动向内置 SideStore 注入配对记录与开发证书。",
    icon: "https://raw.githubusercontent.com/LiveContainer/LiveContainer/main/screenshots/AppIcon1024.png",
    nightly: true,
    recommended: false,
    category: "stores",
  },
  {
    name: "AltStore Classic",
    bundleId: "com.rileytestut.AltStore",
    repo: "altstoreio/AltStore",
    asset: ".ipa",
    developer: "Riley Testut",
    subtitle: "经典侧载商店（2.3.1+ 支持本机配对文件）",
    description: "安装时自动写入配对文件、本机 UDID 与签名证书。",
    icon: "https://raw.githubusercontent.com/altstoreio/AltStore/252bea18795f8beef2e1ea5aa8ea4d36427f675c/AltStore/Resources/Assets.xcassets/AppIcon.appiconset/AltStore-180.png",
    nightly: false,
    recommended: false,
    category: "stores",
  },
];

function sleepMs(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function fetchJsonWithRetry(url: string, accept: string): Promise<unknown> {
  const waits = [1000, 3000];
  let idx = 0;
  while (true) {
    try {
      const resp = await appleHttpRequest(url, {
        method: "GET",
        headers: [
          ["Accept", accept],
          ["User-Agent", "LocalStore-Scripting/1.0"],
        ],
        timeoutMs: 25_000,
      });
      if (resp.status >= 500 && idx < waits.length) {
        await sleepMs(waits[idx++]);
        continue;
      }
      if (resp.status < 200 || resp.status >= 300) {
        throw new Error(`HTTP ${resp.status}`);
      }
      return resp.json();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (!msg.includes("timed out") && idx < waits.length) {
        await sleepMs(waits[idx++]);
        continue;
      }
      throw e;
    }
  }
}

function buildGithubReleaseVersion(
  rel: unknown,
  asset: unknown,
  channel: "stable" | "nightly",
  pick: CuratedPickSpec,
  preferredBecauseStableOutdated = false
): StoreVersion {
  const body = strOf(rel, "body");
  const title = strOf(rel, "name");
  const upper = `${title}\n${body}`.toUpperCase();
  let warning =
    channel === "nightly"
      ? preferredBecauseStableOutdated
        ? "上游官方推荐安装此 Nightly 通道（已包含最新 iOS 26/27 与新机型 arm64e_x1 共享缓存修复）。"
        : "Nightly 为每日构建版本，包含最新系统兼容性修复。"
      : "";
  if (channel === "stable" && upper.includes("OUTDATED")) {
    warning = "上游开发者已标记此旧稳定版过时（在新系统/新机型上启动容器内应用会闪退），请改选 Nightly 通道。";
  }
  const digest = strOf(asset, "digest");
  const updatedDate = strOf(asset, "updated_at").slice(0, 10);
  return {
    source: "精选推荐",
    sourceUrl: `https://github.com/${pick.repo}/releases`,
    channel,
    version: channel === "nightly" ? `nightly ${updatedDate}`.trim() : strOf(rel, "tag_name"),
    date: updatedDate,
    url: strOf(asset, "browser_download_url"),
    size: numOf(asset, "size"),
    sha256: digest.startsWith("sha256:") ? digest.slice("sha256:".length) : "",
    minOs: "",
    notes: body.slice(0, 1500),
    warning,
  };
}

async function fetchCuratedPicks(): Promise<StoreApp[]> {
  const out: StoreApp[] = [];
  const repoCache = new Map<string, unknown[]>();

  for (const pick of CURATED_PICKS) {
    if (!repoCache.has(pick.repo)) {
      try {
        const list = await fetchJsonWithRetry(
          `https://api.github.com/repos/${pick.repo}/releases?per_page=30`,
          "application/vnd.github+json"
        );
        repoCache.set(pick.repo, Array.isArray(list) ? list : []);
      } catch (e) {
        debugLog("store", `GitHub releases failed for ${pick.repo}: ${String(e)}`);
        repoCache.set(pick.repo, []);
      }
    }

    const releases = repoCache.get(pick.repo) ?? [];
    const findAsset = (rel: unknown): unknown | null => {
      if (!rel || typeof rel !== "object") return null;
      const assets = (rel as { assets?: unknown }).assets;
      if (!Array.isArray(assets)) return null;
      return (
        assets.find((a) => {
          const n = strOf(a, "name");
          return pick.asset.startsWith(".") ? n.endsWith(pick.asset) : n === pick.asset;
        }) ?? null
      );
    };

    const versions: StoreVersion[] = [];
    const stableRel = releases.find((r) => {
      if (!r || typeof r !== "object") return false;
      const ro = r as Record<string, unknown>;
      if (ro.draft === true || ro.prerelease === true) return false;
      const tag = strOf(r, "tag_name").toLowerCase();
      return !(tag.includes("alpha") || tag.includes("beta") || tag.includes("rc") || tag === "nightly");
    });

    let stableOutdated = false;
    if (stableRel) {
      const textUpper = `${strOf(stableRel, "name")}\n${strOf(stableRel, "body")}`.toUpperCase();
      const unusable = textUpper.includes("DO NOT USE") || textUpper.includes("SIGN-IN IS BROKEN");
      stableOutdated = textUpper.includes("OUTDATED");
      const asset = !unusable ? findAsset(stableRel) : null;
      if (asset) {
        versions.push(buildGithubReleaseVersion(stableRel, asset, "stable", pick));
      }
    }

    if (pick.nightly) {
      const nightlyRel = releases.find((r) => strOf(r, "tag_name") === "nightly");
      const asset = nightlyRel ? findAsset(nightlyRel) : null;
      if (asset) {
        const nightlyVer = buildGithubReleaseVersion(
          nightlyRel!,
          asset,
          "nightly",
          pick,
          stableOutdated
        );
        // 若上游已明确标记旧稳定版 OUTDATED（如 LiveContainer 3.8.0 缺少 iOS 27 / arm64e_x1 支持），默认首选 Nightly！
        if (stableOutdated) {
          versions.unshift(nightlyVer);
        } else {
          versions.push(nightlyVer);
        }
      }
    }

    if (versions.length > 0) {
      out.push({
        key: `${pick.bundleId}|${pick.asset}`,
        bundleId: pick.bundleId,
        name: pick.name,
        developer: pick.developer,
        subtitle: pick.subtitle,
        description: pick.description,
        icon: pick.icon,
        tint: "",
        category: pick.category,
        featured: true,
        recommended: pick.recommended,
        screenshots: [],
        versions,
      });
    }
  }
  return out;
}

export function loadCachedCatalog(): StoreApp[] {
  return readJsonFile<StoreApp[]>(dataPath("catalog.json"), []);
}

export async function refreshStoreCatalog(): Promise<{
  catalog: StoreApp[];
  sources: AltSourceEntry[];
}> {
  const sources = loadSources();
  const [picked, sourceResults] = await Promise.all([
    fetchCuratedPicks(),
    Promise.all(
      sources.map(async (src) => {
        try {
          const doc = await fetchJsonWithRetry(src.url, "application/json");
          return { src, ok: true as const, doc };
        } catch (e) {
          return {
            src,
            ok: false as const,
            error: e instanceof Error ? e.message : String(e),
          };
        }
      })
    ),
  ]);

  const cached = loadCachedCatalog();
  const merged = new Map<string, StoreApp>();

  for (const app of picked) {
    merged.set(app.key, app);
  }
  if (!Array.from(merged.values()).some((a) => a.featured)) {
    for (const app of cached.filter((a) => a.featured)) {
      merged.set(app.key, app);
    }
  }

  for (let i = 0; i < sourceResults.length; i++) {
    const res = sourceResults[i];
    let appsFromSource: StoreApp[];
    if (res.ok) {
      const parsed = parseAltSourceDocument(res.doc, res.src);
      sources[i] = { url: res.src.url, name: parsed.sourceName };
      appsFromSource = parsed.apps;
    } else {
      sources[i] = { ...res.src, error: res.error };
      appsFromSource = cached.filter((a) =>
        a.versions.some((v) => v.sourceUrl === res.src.url)
      );
    }

    for (const app of appsFromSource) {
      const existing = merged.get(app.key);
      if (!existing) {
        merged.set(app.key, { ...app, versions: [...app.versions] });
      } else if (!existing.featured) {
        for (const v of app.versions) {
          if (!existing.versions.some((x) => x.sourceUrl === v.sourceUrl && x.channel === v.channel)) {
            existing.versions.push(v);
          }
        }
        if (!existing.icon && app.icon) existing.icon = app.icon;
        if (existing.screenshots.length === 0 && app.screenshots.length > 0) {
          existing.screenshots = app.screenshots;
        }
        if (!existing.category && app.category) existing.category = app.category;
      }
    }
  }

  const catalog = Array.from(merged.values());
  writeJsonFile(dataPath("catalog.json"), catalog);
  saveSources(sources);
  return { catalog, sources };
}

/** 计算某个版本对应的本地缓存 IPA 路径。 */
export function getVersionCachedIpaPath(v: StoreVersion): string {
  const hash = toHex(sha256(utf8(`${v.url}|${v.version}|${v.date}`)).subarray(0, 12));
  return path.join(dataDir("ipas"), `${hash}.ipa`);
}

/** 流式计算本地文件的 SHA-256（1 MiB 分块，常数级内存）。 */
export async function computeFileSha256Hex(filePath: string): Promise<string> {
  const fh = await fs.promises.open(filePath, "r");
  const hasher = new HashStream("sha256");
  const buf = allocNodeBuffer(1024 * 1024);
  let pos = 0;
  try {
    while (true) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, pos);
      if (bytesRead <= 0) break;
      hasher.update(buf.subarray(0, bytesRead));
      pos += bytesRead;
    }
    return toHex(hasher.digest());
  } finally {
    await fh.close().catch(() => undefined);
  }
}

export async function isCachedIpaValid(
  filePath: string,
  expectedSize = 0,
  expectedSha256 = ""
): Promise<boolean> {
  try {
    if (!fs.existsSync(filePath)) return false;
    const st = await fs.promises.stat(filePath);
    if (st.size < 22) return false;
    if (expectedSize > 0 && st.size !== expectedSize) return false;
    const fh = await fs.promises.open(filePath, "r");
    const magic = allocNodeBuffer(2);
    try {
      const { bytesRead } = await fh.read(magic, 0, 2, 0);
      if (bytesRead < 2) return false;
    } finally {
      await fh.close().catch(() => undefined);
    }
    if (magic[0] !== 0x50 || magic[1] !== 0x4b) return false; // "PK"
    if (expectedSha256) {
      return (await computeFileSha256Hex(filePath)).toLowerCase() === expectedSha256.toLowerCase();
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * 下载指定版本的 IPA 到本地 `ipas/` 缓存：
 * - 已缓存且大小/SHA-256 校验通过时直接秒回
 * - 在 Scripting 环境下优先委托全局 `DownloadManager` 后台队列下载（不怕切后台暂停）
 */
export async function downloadVersionIpa(
  v: StoreVersion,
  appName: string,
  onProgress?: (doneBytes: number, totalBytes: number) => void,
  ctrl?: TaskController
): Promise<string> {
  await ctrl?.checkpoint();
  const destPath = getVersionCachedIpaPath(v);
  if (await isCachedIpaValid(destPath, v.size, v.sha256)) {
    return destPath;
  }
  try {
    if (fs.existsSync(destPath)) fs.unlinkSync(destPath);
  } catch {
    // ignore
  }

  if (typeof DownloadManager !== "undefined" && DownloadManager !== null) {
    let unbindPause: (() => void) | undefined;
    let unbindCancel: (() => void) | undefined;
    try {
      const queue = await DownloadManager.open({
        identifier: "localstore-ipa-downloads",
        mode: "background",
      });
      const existing = await queue.getTaskByURL(v.url);
      if (existing) {
        await existing.cancel?.().catch(() => undefined);
        await existing.remove({ deleteFile: true }).catch(() => undefined);
      }
      await ctrl?.checkpoint();
      const task = await queue.download({
        url: v.url,
        destination: destPath,
        ...(v.sha256
          ? { checksum: { algorithm: "sha256" as const, checksum: v.sha256.toLowerCase() } }
          : {}),
        notifyOnFinished: {
          success: `${appName} 安装包下载完成，返回脚本继续签名安装`,
          failure: `${appName} 下载未完成`,
        },
      });
      task.onProgress = (p) => {
        if (ctrl?.cancelled) return;
        onProgress?.(p.completedBytes ?? 0, p.totalBytes ?? v.size);
      };
      if (ctrl) {
        unbindPause = ctrl.setPauseHooks({
          onPause: async () => {
            await task.suspend().catch(() => undefined);
          },
          onResume: async () => {
            await task.resume().catch(() => undefined);
          },
        });
        unbindCancel = ctrl.addCancelCleanup(async () => {
          task.onProgress = null;
          await task.cancel().catch(() => undefined);
          await task.remove({ deleteFile: true }).catch(() => undefined);
          try {
            if (fs.existsSync(destPath)) fs.unlinkSync(destPath);
          } catch {
            // ignore
          }
        });
      }
      const finalPath = await task.waitUntilFinished();
      await ctrl?.checkpoint();
      await task.remove({ deleteFile: false }).catch(() => undefined);
      if (await isCachedIpaValid(finalPath, v.size, v.sha256)) {
        return finalPath;
      }
    } catch (e) {
      if (ctrl?.cancelled || isTaskCancelledError(e)) {
        try {
          if (fs.existsSync(destPath)) fs.unlinkSync(destPath);
        } catch {
          // ignore
        }
        throw new TaskCancelledError();
      }
      debugLog("download", `DownloadManager fallback to fetch: ${String(e)}`);
    } finally {
      unbindPause?.();
      unbindCancel?.();
    }
  }

  // 回退路径：直接 HTTP 下载并落盘校验
  await ctrl?.checkpoint();
  const partialPath = `${destPath}.part`;
  try {
    const resp = await appleHttpRequest(v.url, {
      method: "GET",
      headers: [["User-Agent", "LocalStore-Scripting/1.0"]],
      timeoutMs: 30 * 60 * 1000,
      signal: ctrl?.signal,
    });
    await ctrl?.checkpoint();
    if (resp.status < 200 || resp.status >= 300) {
      throw new Error(`下载 IPA 失败 (HTTP ${resp.status})`);
    }
    if (resp.body.length < 2 || resp.body[0] !== 0x50 || resp.body[1] !== 0x4b) {
      throw new Error("下载到的内容不是有效的 IPA 压缩包");
    }
    if (v.size > 0 && resp.body.length !== v.size) {
      throw new Error(`下载不完整（收到 ${resp.body.length} / ${v.size} 字节）`);
    }
    if (v.sha256 && toHex(sha256(resp.body)).toLowerCase() !== v.sha256.toLowerCase()) {
      throw new Error("下载文件与源发布的 SHA-256 校验值不一致");
    }
    fs.writeFileSync(partialPath, toNodeBuffer(resp.body));
    replaceFileSync(partialPath, destPath);
    onProgress?.(resp.body.length, resp.body.length);
    return destPath;
  } catch (err) {
    try {
      if (fs.existsSync(partialPath)) fs.unlinkSync(partialPath);
    } catch {
      // ignore
    }
    if (ctrl?.cancelled || isTaskCancelledError(err)) {
      throw new TaskCancelledError();
    }
    throw err;
  }
}

/** 导入用户通过「文件」选择的本地 `.ipa` 到 `ipas/` 缓存，自动解混淆提取应用真实图标并解析为 `StoreApp`。 */
export async function importUserIpaFile(pickedFilePath: string): Promise<{
  ipaPath: string;
  peek: IpaPeekInfo;
  app: StoreApp;
  version: StoreVersion;
}> {
  const peek = await peekIpaFile(pickedFilePath);
  const idHex = toHex(randomBytes(8));
  const destPath = path.join(dataDir("ipas"), `local-${idHex}.ipa`);
  if (path.resolve(pickedFilePath) !== path.resolve(destPath)) {
    if (fs.existsSync(destPath)) fs.unlinkSync(destPath);
    fs.copyFileSync(pickedFilePath, destPath);
  }
  let iconPath = "";
  try {
    const iconBytes = await extractIpaIconPng(destPath);
    if (iconBytes && iconBytes.length > 0) {
      const savedIcon = path.join(dataDir("icons"), `local-${idHex}.png`);
      fs.writeFileSync(savedIcon, toNodeBuffer(iconBytes));
      iconPath = savedIcon;
    }
  } catch {
    // ignore icon extraction failure
  }

  const st = fs.statSync(destPath);
  const version: StoreVersion = {
    source: "本地导入",
    sourceUrl: `file://${path.basename(destPath)}`,
    channel: "",
    version: peek.version,
    date: new Date().toISOString().slice(0, 10),
    url: `file://${destPath}`,
    size: st.size,
    sha256: "",
    minOs: "",
    notes: "",
    warning: "",
  };
  const app: StoreApp = {
    key: `local|${peek.id}|${idHex}`,
    bundleId: peek.id,
    name: peek.name,
    developer: peek.id,
    subtitle: `版本 ${peek.version}${peek.extensions > 0 ? ` · 含 ${peek.extensions} 个扩展` : ""}`,
    description: "从本地「文件」导入的 IPA 安装包。",
    icon: iconPath,
    tint: "",
    category: "local",
    featured: false,
    recommended: false,
    screenshots: [],
    versions: [version],
  };
  return { ipaPath: destPath, peek, app, version };
}
