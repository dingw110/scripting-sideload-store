// 后台保活辅助（尽力而为，不强依赖）。
// Scripting 没有 Open Minis 的静音语音守护进程；BackgroundKeeper 在前台申请后可争取后台音频租约，
// 但仍可能被系统电话/音频打断或挂起，因此业务侧必须配合断点状态机。

import { debugLog, describeError } from "../core/debug";

export type KeepAliveOwner = "pairing" | "install" | "jit";

const owners = new Set<KeepAliveOwner>();

export async function retainKeepAlive(owner: KeepAliveOwner): Promise<boolean> {
  if (typeof BackgroundKeeper === "undefined" || typeof BackgroundKeeper.keepAlive !== "function") {
    return false;
  }
  try {
    const ok = await BackgroundKeeper.keepAlive("audio");
    if (ok) owners.add(owner);
    debugLog("keepalive", `retain(${owner}) -> ${ok}`);
    return ok;
  } catch (error) {
    debugLog("keepalive", `retain(${owner}) 失败`, describeError(error));
    return false;
  }
}

export async function releaseKeepAlive(owner: KeepAliveOwner): Promise<void> {
  if (!owners.delete(owner)) return;
  if (owners.size > 0) return;
  if (typeof BackgroundKeeper === "undefined" || typeof BackgroundKeeper.stopKeepAlive !== "function") {
    return;
  }
  await BackgroundKeeper.stopKeepAlive().catch((error) => {
    debugLog("keepalive", "stopKeepAlive 失败", describeError(error));
  });
}

export async function withKeepAlive<T>(owner: KeepAliveOwner, fn: () => Promise<T>): Promise<T> {
  const kept = await retainKeepAlive(owner);
  try {
    return await fn();
  } finally {
    if (kept) await releaseKeepAlive(owner);
  }
}
