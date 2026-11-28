// IPA 应用包发现、扩展裁剪、Info.plist / 自定义图标改写、由深到浅分层重签名与 CodeResources 封印。
// 全程保持流式有界内存。

import * as fs from "node:fs";
import { bytesEqual } from "./der";
import { fromUtf8 } from "../core/bytes";
import {
  decodePlist,
  encodeBinaryPlist,
  encodeXmlPlistBytes,
  extractProfilePlist,
  isBinaryPlist,
  isPlistDict,
  PlistFloat,
  type PlistDict,
  type PlistNode,
} from "../core/plist";
import {
  extractSignatureSlot,
  isMachO,
  machoUuid,
  signMachO,
  SLOT_CODEDIRECTORY,
  type SigningIdentity,
  type SignTarget,
} from "./codesign";
import { sha1, sha256 } from "./crypto_pure";
import { buildCustomIconFiles, uncrushCgbiPng } from "./icons";
import type { TaskController } from "../utils/task_control";
import {
  extractZipEntryBytes,
  readLocalZipDirectory,
  streamInspectOrHashEntry,
  writeStreamingZipAsync,
  type ZipCentralEntry,
  type ZipWriteItem,
} from "./zip_stream";

export type BundleKind = "app" | "extension" | "framework";

export interface AppBundleInfo {
  dir: string; // e.g. "Payload/Foo.app" or "Payload/Foo.app/PlugIns/Bar.appex"
  kind: BundleKind;
  id: string;
  name: string;
  version: string;
  executable: string;
  info: PlistDict;
  depth: number;
}

export interface BundleSigningSpec {
  newId: string;
  profile: Uint8Array;
  entitlements: PlistDict;
}

export interface SigningPlan {
  identity: SigningIdentity;
  /** Keyed by bundle `dir`; `.framework` 无需描述文件条目。 */
  bundles: Map<string, BundleSigningSpec>;
  /** 附加写入对应 bundle `Info.plist` 的键值（如 ALTAppGroups / ALTCertificateID / ALTDeviceID）。 */
  infoEdits: Map<string, PlistDict>;
  /** 附加写入包内的文件（如 `ALTCertificate.p12`）。 */
  addFiles: Array<[string, Uint8Array]>;
}

export interface IpaPeekInfo {
  name: string;
  id: string;
  version: string;
  /** 除主应用外需要独立 App ID 的扩展/Watch 应用总数。 */
  extensions: number;
  /** 开启「移除应用扩展」后可省下的扩展数量。 */
  removable: number;
}

function classifyBundleLeaf(leafName: string): BundleKind | null {
  if (leafName.endsWith(".app")) return "app";
  if (leafName.endsWith(".appex")) return "extension";
  if (leafName.endsWith(".framework")) return "framework";
  return null;
}

function countSlashes(s: string): number {
  let c = 0;
  for (let i = 0; i < s.length; i++) if (s[i] === "/") c++;
  return c;
}

/** 根据文件列表统计额外消耗 App ID 的扩展总数及可移除扩展数。 */
export function countBundleExtensions(fileNames: Iterable<string>): {
  extensions: number;
  removable: number;
} {
  const dirs = new Set<string>();
  for (const name of fileNames) {
    if (!name.endsWith("/Info.plist") || !name.startsWith("Payload/")) continue;
    const dir = name.slice(0, -"/Info.plist".length);
    const leaf = dir.split("/").pop() ?? "";
    const kind = classifyBundleLeaf(leaf);
    if (kind === "app" || kind === "extension") {
      dirs.add(dir);
    }
  }
  let mainDir: string | undefined;
  for (const d of dirs) {
    if (countSlashes(d) === 1) {
      mainDir = d;
      break;
    }
  }
  if (!mainDir) return { extensions: 0, removable: 0 };
  const pluginsPrefix = `${mainDir}/PlugIns/`;
  const extPrefix = `${mainDir}/Extensions/`;
  let removable = 0;
  for (const d of dirs) {
    if (d.startsWith(pluginsPrefix) || d.startsWith(extPrefix)) {
      removable++;
    }
  }
  return { extensions: Math.max(0, dirs.size - 1), removable };
}

/** 不解压整包，快速读取本地 IPA 的主应用元数据与扩展统计。 */
export async function peekIpaFile(ipaPath: string): Promise<IpaPeekInfo> {
  const entries = await readLocalZipDirectory(ipaPath);
  const { extensions, removable } = countBundleExtensions(entries.map((e) => e.name));
  const infoEntry = entries.find(
    (e) =>
      !e.isDirectory &&
      e.name.startsWith("Payload/") &&
      e.name.endsWith(".app/Info.plist") &&
      countSlashes(e.name) === 2
  );
  if (!infoEntry) {
    throw new Error("此 IPA 的 Payload/ 目录下没有找到主应用 (.app)。");
  }

  const fh = await fs.promises.open(ipaPath, "r");
  let infoBytes: Uint8Array;
  try {
    infoBytes = await extractZipEntryBytes(fh, infoEntry);
  } finally {
    await fh.close().catch(() => undefined);
  }

  const parsed = decodePlist(infoBytes);
  if (!isPlistDict(parsed)) {
    throw new Error("无法解析主应用的 Info.plist。");
  }
  const str = (k: string) => (typeof parsed[k] === "string" ? (parsed[k] as string) : "");
  const id = str("CFBundleIdentifier");
  if (!id) throw new Error("应用 Info.plist 缺少 CFBundleIdentifier。");
  const name =
    str("CFBundleDisplayName") || str("CFBundleName") || str("CFBundleExecutable") || id;
  return {
    name,
    id,
    version: str("CFBundleShortVersionString") || str("CFBundleVersion") || "1.0",
    extensions,
    removable,
  };
}

/** 从本地 IPA 中提取主应用图标并自动解除 Apple CgBI 混淆（供本地导入的 IPA 展示真实图标）。 */
export async function extractIpaIconPng(ipaPath: string): Promise<Uint8Array | null> {
  try {
    const entries = await readLocalZipDirectory(ipaPath);
    const infoEntry = entries.find(
      (e) =>
        !e.isDirectory &&
        e.name.startsWith("Payload/") &&
        e.name.endsWith(".app/Info.plist") &&
        countSlashes(e.name) === 2
    );
    if (!infoEntry) return null;
    const appDirPrefix = infoEntry.name.slice(0, -"Info.plist".length);

    const fh = await fs.promises.open(ipaPath, "r");
    try {
      const infoNode = decodePlist(await extractZipEntryBytes(fh, infoEntry));
      const info = isPlistDict(infoNode) ? infoNode : {};
      const iconBases: string[] = [];
      const collect = (v: PlistNode | undefined) => {
        if (typeof v === "string" && v) iconBases.push(v.replace(/\.png$/i, ""));
        else if (Array.isArray(v)) {
          for (const item of v) {
            if (typeof item === "string" && item) iconBases.push(item.replace(/\.png$/i, ""));
          }
        }
      };
      for (const k of ["CFBundleIcons", "CFBundleIcons~ipad"]) {
        const d = isPlistDict(info[k]) ? (info[k] as PlistDict) : null;
        const prim = d && isPlistDict(d.CFBundlePrimaryIcon) ? d.CFBundlePrimaryIcon : null;
        if (prim) {
          collect(prim.CFBundleIconFiles);
          collect(prim.CFBundleIconName);
        }
      }
      collect(info.CFBundleIconFiles);
      collect(info.CFBundleIconFile);

      const candidates = entries.filter((e) => {
        if (e.isDirectory || !e.name.startsWith(appDirPrefix)) return false;
        const rel = e.name.slice(appDirPrefix.length);
        return !rel.includes("/") && rel.toLowerCase().endsWith(".png") && e.uncompressedSize <= 2 * 1024 * 1024;
      });
      const leafOf = (n: string) => n.split("/").pop() ?? "";
      const named = candidates.filter((c) => iconBases.some((b) => leafOf(c.name).startsWith(b)));
      const guessed = candidates.filter((c) => {
        const l = leafOf(c.name);
        return l.startsWith("AppIcon") || l.startsWith("Icon");
      });
      const pool = named.length > 0 ? named : guessed;
      if (pool.length === 0) return null;
      pool.sort((a, b) => b.uncompressedSize - a.uncompressedSize);
      const rawPng = await extractZipEntryBytes(fh, pool[0]);
      return uncrushCgbiPng(rawPng);
    } finally {
      await fh.close().catch(() => undefined);
    }
  } catch {
    return null;
  }
}

interface ArchiveEntryRecord {
  data: Uint8Array;
  mode: number;
  symlink: boolean;
  sourceEntry: ZipCentralEntry | null;
  digests: [Uint8Array, Uint8Array] | null; // [sha1, sha256]
}

function getDigests(rec: ArchiveEntryRecord): [Uint8Array, Uint8Array] {
  if (!rec.digests) {
    rec.digests = [sha1(rec.data), sha256(rec.data)];
  }
  return rec.digests;
}

export class IpaArchive {
  readonly sourcePath: string;
  readonly files = new Map<string, ArchiveEntryRecord>();
  order: string[] = [];

  private constructor(sourcePath: string) {
    this.sourcePath = sourcePath;
  }

  static async open(
    ipaPath: string,
    onProgress?: (doneBytes: number, totalBytes: number) => void,
    ctrl?: TaskController
  ): Promise<IpaArchive> {
    await ctrl?.checkpoint();
    const archive = new IpaArchive(ipaPath);
    const cdEntries = await readLocalZipDirectory(ipaPath);
    const fileEntries = cdEntries.filter((e) => !e.isDirectory);
    let totalComp = 0;
    for (const e of fileEntries) {
      if (e.name.startsWith("/") || e.name.split("/").includes("..")) {
        throw new Error(`IPA 含不安全路径: ${e.name}`);
      }
      totalComp += e.compressedSize;
    }

    const fh = await fs.promises.open(ipaPath, "r");
    let doneComp = 0;
    try {
      for (let i = 0; i < fileEntries.length; i++) {
        const e = fileEntries[i];
        await ctrl?.checkpoint(i % 15 === 0);
        const mustKeepByExt =
          e.isSymlink || e.name.endsWith(".plist") || e.name.endsWith(".mobileprovision");
        const inspected = await streamInspectOrHashEntry(
          fh,
          e,
          (head4) => mustKeepByExt || isMachO(head4)
        );

        archive.order.push(e.name);
        if (inspected.keptBytes !== null) {
          archive.files.set(e.name, {
            data: inspected.keptBytes,
            mode: e.unixMode,
            symlink: e.isSymlink,
            sourceEntry: e,
            digests: [inspected.sha1, inspected.sha256],
          });
        } else {
          archive.files.set(e.name, {
            data: new Uint8Array(0),
            mode: e.unixMode,
            symlink: false,
            sourceEntry: e,
            digests: [inspected.sha1, inspected.sha256],
          });
        }

        doneComp += e.compressedSize;
        onProgress?.(doneComp, Math.max(1, totalComp));
      }
    } finally {
      await fh.close().catch(() => undefined);
    }
    return archive;
  }

  bundles(): AppBundleInfo[] {
    const dirSet = new Set<string>();
    const dirs: string[] = [];
    for (const p of Array.from(this.files.keys()).sort()) {
      const parts = p.split("/");
      let prefix = "";
      for (let i = 0; i < parts.length - 1; i++) {
        prefix = prefix ? `${prefix}/${parts[i]}` : parts[i];
        if (classifyBundleLeaf(parts[i]) !== null && !dirSet.has(prefix)) {
          dirSet.add(prefix);
          dirs.push(prefix);
        }
      }
    }

    const out: AppBundleInfo[] = [];
    for (const dir of dirs) {
      const infoRec = this.files.get(`${dir}/Info.plist`);
      if (!infoRec) continue;
      let info: PlistDict;
      try {
        const parsed = decodePlist(infoRec.data);
        if (!isPlistDict(parsed)) continue;
        info = parsed;
      } catch {
        continue;
      }
      const str = (k: string) => (typeof info[k] === "string" ? (info[k] as string) : "");
      const executable = str("CFBundleExecutable");
      if (!executable || !this.files.has(`${dir}/${executable}`)) continue;
      const leaf = dir.split("/").pop() ?? "";
      const kind = classifyBundleLeaf(leaf);
      if (!kind) continue;

      out.push({
        dir,
        kind,
        id: str("CFBundleIdentifier"),
        name: str("CFBundleDisplayName") || str("CFBundleName") || executable,
        version: str("CFBundleShortVersionString") || str("CFBundleVersion") || "1.0",
        executable,
        info,
        depth: countSlashes(dir),
      });
    }

    if (!out.some((b) => b.kind === "app" && b.dir.startsWith("Payload/") && b.depth === 1)) {
      throw new Error("Payload/ 目录下未找到有效主应用");
    }
    return out;
  }

  mainApp(): AppBundleInfo {
    const found = this.bundles().find((b) => b.kind === "app" && b.depth === 1);
    if (!found) throw new Error("Payload/ 目录下未找到有效主应用");
    return found;
  }

  dropExtensions(): number {
    const app = this.mainApp();
    const plugins = `${app.dir}/PlugIns/`;
    const exts = `${app.dir}/Extensions/`;
    let removed = 0;
    for (const key of Array.from(this.files.keys())) {
      if (key.startsWith(plugins) || key.startsWith(exts)) {
        this.files.delete(key);
        removed++;
      }
    }
    this.order = this.order.filter((p) => !p.startsWith(plugins) && !p.startsWith(exts));
    return removed;
  }

  putFile(path: string, data: Uint8Array, mode = 0o644, hashNow = true): void {
    if (!this.files.has(path)) {
      this.order.push(path);
    }
    this.files.set(path, {
      data,
      mode,
      symlink: false,
      sourceEntry: null,
      digests: hashNow ? [sha1(data), sha256(data)] : null,
    });
  }

  writeInfoPlist(dir: string, info: PlistDict): void {
    const path = `${dir}/Info.plist`;
    const prev = this.files.get(path);
    const wasBinary = prev ? isBinaryPlist(prev.data) : false;
    const encoded = wasBinary ? encodeBinaryPlist(info) : encodeXmlPlistBytes(info, false);
    const mode = prev?.mode ?? 0o644;
    this.putFile(path, encoded, mode, true);
  }

  replaceMainIcon(app: AppBundleInfo, pictureBytes: Uint8Array): void {
    const iconFiles = buildCustomIconFiles(pictureBytes);
    for (const [name, png] of iconFiles) {
      this.putFile(`${app.dir}/${name}`, png, 0o644, true);
    }
    const infoRec = this.files.get(`${app.dir}/Info.plist`);
    if (!infoRec) throw new Error("找不到主应用 Info.plist");
    const node = decodePlist(infoRec.data);
    if (!isPlistDict(node)) throw new Error("主应用 Info.plist 无法解析");

    const info: PlistDict = { ...node };
    const setPrimary = (key: string, names: string[]) => {
      const existing = isPlistDict(info[key]) ? { ...(info[key] as PlistDict) } : {};
      existing.CFBundlePrimaryIcon = { CFBundleIconFiles: names };
      info[key] = existing;
    };
    setPrimary("CFBundleIcons", ["LocalStoreIcon60x60"]);
    setPrimary("CFBundleIcons~ipad", [
      "LocalStoreIcon60x60",
      "LocalStoreIcon76x76",
      "LocalStoreIcon83.5x83.5",
    ]);
    delete info.CFBundleIconFiles;
    delete info.CFBundleIconFile;
    delete info.CFBundleIconName;
    this.writeInfoPlist(app.dir, info);
  }

  buildCodeResources(dir: string, executable: string): Uint8Array {
    const prefix = `${dir}/`;
    const files: PlistDict = {};
    const files2: PlistDict = {};

    const sortedPaths = Array.from(this.files.keys())
      .filter((p) => p.startsWith(prefix))
      .sort();

    for (const fullPath of sortedPaths) {
      const rel = fullPath.slice(prefix.length);
      if (rel.startsWith("_CodeSignature/") || rel === executable) continue;
      const entry = this.files.get(fullPath)!;
      const leaf = rel.split("/").pop() ?? rel;
      const omitBoth = leaf === ".DS_Store" || rel.endsWith(".lproj/locversion.plist");
      const omitV2 = rel === "Info.plist" || rel === "PkgInfo";

      if (entry.symlink) {
        if (!omitV2 && !omitBoth) {
          files2[rel] = { symlink: fromUtf8(entry.data) };
        }
        continue;
      }

      const [d1, d2] = getDigests(entry);
      if (!omitBoth) {
        files[rel] = d1;
      }
      if (!omitV2 && !omitBoth) {
        files2[rel] = { hash2: d2 };
      }
    }

    const w = (n: number) => new PlistFloat(n);
    const rules: PlistDict = {
      "^.*": true,
      "^.*\\.lproj/": { optional: true, weight: w(1000) },
      "^.*\\.lproj/locversion.plist$": { omit: true, weight: w(1100) },
      "^Base\\.lproj/": { weight: w(1010) },
      "^version.plist$": true,
    };
    const rules2: PlistDict = {
      ".*\\.dSYM($|/)": { weight: w(11) },
      "^(.*/)?\\.DS_Store$": { omit: true, weight: w(2000) },
      "^.*": true,
      "^.*\\.lproj/": { optional: true, weight: w(1000) },
      "^.*\\.lproj/locversion.plist$": { omit: true, weight: w(1100) },
      "^Base\\.lproj/": { weight: w(1010) },
      "^Info\\.plist$": { omit: true, weight: w(20) },
      "^PkgInfo$": { omit: true, weight: w(20) },
      "^embedded\\.provisionprofile$": { weight: w(20) },
      "^version\\.plist$": { weight: w(20) },
    };

    return encodeXmlPlistBytes({ files, files2, rules, rules2 }, true);
  }

  signAll(plan: SigningPlan, onProgress?: (doneBundles: number, totalBundles: number) => void): void {
    for (const [path, data] of plan.addFiles) {
      this.putFile(path, data, 0o644, true);
    }

    const bundles = this.bundles();
    // 第一步：先统一改写所有 Bundle 的 Info.plist（父 Bundle 封印时会把子 Bundle 的 Info.plist 纳入哈希）
    for (const b of bundles) {
      const info: PlistDict = { ...b.info };
      let changed = false;
      const spec = plan.bundles.get(b.dir);
      if (spec && b.id !== spec.newId) {
        const oldId = b.id;
        info.CFBundleIdentifier = spec.newId;
        if (Array.isArray(info.BGTaskSchedulerPermittedIdentifiers)) {
          info.BGTaskSchedulerPermittedIdentifiers = info.BGTaskSchedulerPermittedIdentifiers.map(
            (t) => (typeof t === "string" ? t.replace(oldId, spec.newId) : t)
          );
        }
        b.id = spec.newId;
        changed = true;
      }
      const extraEdits = plan.infoEdits.get(b.dir);
      if (extraEdits) {
        for (const [k, v] of Object.entries(extraEdits)) {
          info[k] = v;
        }
        changed = true;
      }
      if (changed) {
        this.writeInfoPlist(b.dir, info);
        b.info = info;
      }
    }

    const missing = bundles.find((b) => b.kind !== "framework" && !plan.bundles.has(b.dir));
    if (missing) {
      throw new Error(`未给组件 ${missing.name} (${missing.id}) 准备描述文件`);
    }

    const allBundleDirs = bundles.map((b) => b.dir);
    const depths = Array.from(new Set(bundles.map((b) => b.depth))).sort((a, b) => b - a);
    let doneCount = 0;

    // 第二步：由最深层子 Bundle 向外层主应用逐层签名
    for (const depth of depths) {
      const level = bundles.filter((b) => b.depth === depth);

      // 嵌入该层的描述文件
      for (const b of level) {
        const spec = plan.bundles.get(b.dir);
        if (spec) {
          this.putFile(`${b.dir}/embedded.mobileprovision`, spec.profile, 0o644, true);
        }
      }

      // 先签名该层内的独立 Mach-O（如 Frameworks/lib*.dylib、辅助二进制），不跨入子 Bundle
      for (const b of level) {
        const prefix = `${b.dir}/`;
        const mainExePath = `${b.dir}/${b.executable}`;
        const nestedPrefixes = allBundleDirs
          .filter((d) => d.startsWith(prefix))
          .map((d) => `${d}/`);

        for (const [path, rec] of this.files.entries()) {
          if (!path.startsWith(prefix) || path === mainExePath || rec.symlink) continue;
          if (nestedPrefixes.some((np) => path.startsWith(np))) continue;
          if (rec.data.length > 0 && isMachO(rec.data)) {
            const leaf = path.split("/").pop() ?? "dylib";
            const uuid = machoUuid(rec.data);
            const identifier = uuid ? `${leaf}-${uuid}` : leaf;
            const target: SignTarget = { identifier };
            const signed = signMachO(rec.data, target, plan.identity);
            this.putFile(path, signed, 0o755, true);
          }
        }
      }

      // 生成每层 Bundle 的 _CodeSignature/CodeResources 并签名其主可执行文件
      for (const b of level) {
        const resources = this.buildCodeResources(b.dir, b.executable);
        const crPath = `${b.dir}/_CodeSignature/CodeResources`;
        this.putFile(crPath, resources, 0o644, true);

        const infoRec = this.files.get(`${b.dir}/Info.plist`);
        const spec = plan.bundles.get(b.dir);
        const mainExePath = `${b.dir}/${b.executable}`;
        const exeRec = this.files.get(mainExePath);
        if (!exeRec) throw new Error(`找不到可执行文件: ${mainExePath}`);

        const target: SignTarget = {
          identifier: b.id,
          entitlements: spec?.entitlements,
          infoPlist: infoRec?.data,
          codeResources: resources,
        };
        const signedExe = signMachO(exeRec.data, target, plan.identity);
        // 顶层主应用 (depth === 1) 的可执行文件不会被更高层封印，免去多余哈希；嵌套组件可执行文件必须哈希供父层封印
        this.putFile(mainExePath, signedExe, 0o755, depth > 1);
      }

      doneCount += level.length;
      onProgress?.(doneCount, bundles.length);
    }

    this.verifySignedSlots();
  }

  /** 自检每个已签名 Bundle 的 Info.plist (-1) 与 CodeResources (-3) 特殊槽位摘要完全一致。 */
  verifySignedSlots(): void {
    for (const b of this.bundles()) {
      const mainExePath = `${b.dir}/${b.executable}`;
      const exeRec = this.files.get(mainExePath);
      if (!exeRec) throw new Error(`自检失败：缺少 ${mainExePath}`);
      const cd = extractSignatureSlot(exeRec.data, SLOT_CODEDIRECTORY);
      if (!cd || cd.length < 28) {
        throw new Error(`自检失败：${mainExePath} 缺少 arm64 CodeDirectory`);
      }
      const dv = new DataView(cd.buffer, cd.byteOffset, cd.byteLength);
      const hashOff = dv.getUint32(16, false);
      const nSpecial = dv.getUint32(24, false);
      const getSlot = (n: number): Uint8Array | null =>
        n <= nSpecial ? cd.subarray(hashOff - n * 32, hashOff - n * 32 + 32) : null;

      const slot1 = getSlot(1);
      const infoRec = this.files.get(`${b.dir}/Info.plist`);
      if (slot1 && infoRec && !bytesEqual(sha256(infoRec.data), slot1)) {
        throw new Error(`自检失败：${mainExePath} 的 Info.plist 签名槽位不匹配`);
      }
      const slot3 = getSlot(3);
      const resRec = this.files.get(`${b.dir}/_CodeSignature/CodeResources`);
      if (slot3 && resRec && !bytesEqual(sha256(resRec.data), slot3)) {
        throw new Error(`自检失败：${mainExePath} 的 CodeResources 签名槽位不匹配`);
      }
    }
  }

  async signAllAsync(
    plan: SigningPlan,
    onProgress?: (doneBundles: number, totalBundles: number) => void,
    ctrl?: TaskController
  ): Promise<void> {
    await ctrl?.checkpoint(true);
    for (const [path, data] of plan.addFiles) {
      this.putFile(path, data, 0o644, true);
    }

    const bundles = this.bundles();
    for (const b of bundles) {
      const info: PlistDict = { ...b.info };
      let changed = false;
      const spec = plan.bundles.get(b.dir);
      if (spec && b.id !== spec.newId) {
        const oldId = b.id;
        info.CFBundleIdentifier = spec.newId;
        if (Array.isArray(info.BGTaskSchedulerPermittedIdentifiers)) {
          info.BGTaskSchedulerPermittedIdentifiers = info.BGTaskSchedulerPermittedIdentifiers.map(
            (t) => (typeof t === "string" ? t.replace(oldId, spec.newId) : t)
          );
        }
        b.id = spec.newId;
        changed = true;
      }
      const extraEdits = plan.infoEdits.get(b.dir);
      if (extraEdits) {
        for (const [k, v] of Object.entries(extraEdits)) {
          info[k] = v;
        }
        changed = true;
      }
      if (changed) {
        this.writeInfoPlist(b.dir, info);
        b.info = info;
      }
    }

    const missing = bundles.find((b) => b.kind !== "framework" && !plan.bundles.has(b.dir));
    if (missing) {
      throw new Error(`未给组件 ${missing.name} (${missing.id}) 准备描述文件`);
    }

    const allBundleDirs = bundles.map((b) => b.dir);
    const depths = Array.from(new Set(bundles.map((b) => b.depth))).sort((a, b) => b - a);
    let doneCount = 0;

    for (const depth of depths) {
      await ctrl?.checkpoint(true);
      const level = bundles.filter((b) => b.depth === depth);

      for (const b of level) {
        const spec = plan.bundles.get(b.dir);
        if (spec) {
          this.putFile(`${b.dir}/embedded.mobileprovision`, spec.profile, 0o644, true);
        }
      }

      for (const b of level) {
        const prefix = `${b.dir}/`;
        const mainExePath = `${b.dir}/${b.executable}`;
        const nestedPrefixes = allBundleDirs
          .filter((d) => d.startsWith(prefix))
          .map((d) => `${d}/`);

        for (const [path, rec] of this.files.entries()) {
          if (!path.startsWith(prefix) || path === mainExePath || rec.symlink) continue;
          if (nestedPrefixes.some((np) => path.startsWith(np))) continue;
          if (rec.data.length > 0 && isMachO(rec.data)) {
            await ctrl?.checkpoint(true);
            const leaf = path.split("/").pop() ?? "dylib";
            const uuid = machoUuid(rec.data);
            const identifier = uuid ? `${leaf}-${uuid}` : leaf;
            const target: SignTarget = { identifier };
            const signed = signMachO(rec.data, target, plan.identity);
            this.putFile(path, signed, 0o755, true);
          }
        }
      }

      for (const b of level) {
        await ctrl?.checkpoint(true);
        const resources = this.buildCodeResources(b.dir, b.executable);
        const crPath = `${b.dir}/_CodeSignature/CodeResources`;
        this.putFile(crPath, resources, 0o644, true);

        const infoRec = this.files.get(`${b.dir}/Info.plist`);
        const spec = plan.bundles.get(b.dir);
        const mainExePath = `${b.dir}/${b.executable}`;
        const exeRec = this.files.get(mainExePath);
        if (!exeRec) throw new Error(`找不到可执行文件: ${mainExePath}`);

        const target: SignTarget = {
          identifier: b.id,
          entitlements: spec?.entitlements,
          infoPlist: infoRec?.data,
          codeResources: resources,
        };
        const signedExe = signMachO(exeRec.data, target, plan.identity);
        this.putFile(mainExePath, signedExe, 0o755, depth > 1);
      }

      doneCount += level.length;
      onProgress?.(doneCount, bundles.length);
    }

    await ctrl?.checkpoint();
    this.verifySignedSlots();
  }

  async writeSignedIpaAsync(
    outPath: string,
    ctrl?: TaskController,
    onProgress?: (doneItems: number, totalItems: number) => void
  ): Promise<number> {
    const items = this.collectWriteItems();
    return await writeStreamingZipAsync(this.sourcePath, outPath, items, ctrl, onProgress);
  }

  private collectWriteItems(): ZipWriteItem[] {
    const items: ZipWriteItem[] = [];
    for (const path of this.order) {
      const rec = this.files.get(path);
      if (!rec) continue;
      if (rec.sourceEntry !== null) {
        items.push({
          kind: "rawCopy",
          path,
          sourceEntry: rec.sourceEntry,
          unixMode: rec.mode,
        });
      } else {
        items.push({
          kind: "memory",
          path,
          data: rec.data,
          unixMode: rec.mode,
          isSymlink: rec.symlink,
        });
      }
    }
    return items;
  }
}

export { extractProfilePlist };
