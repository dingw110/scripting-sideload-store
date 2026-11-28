// iOS「快捷指令 · 自动化」无人值守自动续期核心编排：
// 1. `evaluateAutoRefreshNeed` 在后台扩展进程通过 App Group 共享快照 1ms 判断是否达到续期阈值：
//    - 未达阈值（如免费账号还剩 > 3 天，或付费账号还剩数百天）时直接在后台静默结束，零弹窗、零切前台、零耗电。
// 2. 达到阈值（或传入 `force` 强制测试）时：
//    - 在主进程内调用 `refreshAppsOnDevice` 完成免重签秒级续期（遵守红线：绝不静默吊销任何开发证书）；
//    - 更新 App Group 状态摘要并发送本地结果通知。

import { debugLog } from "../core/debug";
import {
  formatRemainingExpiry,
  loadAutoRefreshSnapshot,
  loadInstalledRecords,
  refreshAppsOnDevice,
  syncAutoRefreshSnapshot,
  type AutoRefreshSharedSnapshot,
  type ChoiceAsker,
} from "../store/installer";

export interface AutoRefreshDecision {
  shouldRun: boolean;
  reason: string;
}

/** 根据 App Group 快照判断是否需要执行自动续期（可在后台 Intent 扩展内零开销运行）。 */
export function evaluateAutoRefreshNeed(
  snap: AutoRefreshSharedSnapshot,
  force = false,
  nowSec: number = Math.floor(Date.now() / 1000)
): AutoRefreshDecision {
  if (force) {
    return { shouldRun: true, reason: "手动或传入 force 强制触发续期" };
  }
  if (!snap.enabled) {
    return { shouldRun: false, reason: "自动续期开关已在设置中关闭" };
  }
  if (!snap.hasSetup) {
    return { shouldRun: false, reason: "尚未完成本机配对或 Apple ID 登录" };
  }
  if (snap.managedCount <= 0 || snap.earliestExpires <= 0) {
    return { shouldRun: false, reason: "当前没有需要续期的托管应用" };
  }

  const remainingSec = snap.earliestExpires - nowSec;
  const thresholdSec = Math.max(1, snap.thresholdDays) * 86400;
  if (remainingSec > thresholdSec) {
    const remLabel = formatRemainingExpiry(snap.earliestExpires).label;
    return {
      shouldRun: false,
      reason: `「${snap.earliestAppName || "已装应用"}」${remLabel}，未达 ≤ ${snap.thresholdDays} 天自动续期条件`,
    };
  }

  // 若刚刚尝试失败过（如暂时处于蜂窝移动网络），15 分钟内避免高频重试
  if (
    snap.lastAttemptAt > 0 &&
    snap.lastSuccessAt < snap.lastAttemptAt &&
    nowSec - snap.lastAttemptAt < 15 * 60
  ) {
    return {
      shouldRun: false,
      reason: "距上次自动尝试不足 15 分钟，等待下次网络就绪后再试",
    };
  }

  return {
    shouldRun: true,
    reason: `「${snap.earliestAppName || "已装应用"}」剩余不足 ${snap.thresholdDays} 天，准备自动续期`,
  };
}

async function scheduleLocalNotice(title: string, body: string): Promise<void> {
  try {
    const g = globalThis as Record<string, any>;
    if (g.Notification && typeof g.Notification.schedule === "function") {
      await g.Notification.schedule({
        title,
        body,
        threadIdentifier: "localstore-auto-refresh",
      });
    }
  } catch {
    // 通知未授权时忽略
  }
}

function formatStamp(unixSec: number): string {
  if (!unixSec) return "";
  const d = new Date(unixSec * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export interface AutoRefreshRunOutcome {
  ok: boolean;
  skipped: boolean;
  message: string;
}

/** 在 Scripting 主进程内执行静默续期（绝不静默吊销任何证书）。 */
export async function executeSilentAutoRefresh(options?: {
  force?: boolean;
  notifyOnSuccess?: boolean;
}): Promise<AutoRefreshRunOutcome> {
  const force = Boolean(options?.force);
  const notifyOnSuccess = options?.notifyOnSuccess ?? true;

  // 先刷新一次快照确保与当前主进程数据同步
  const snap = syncAutoRefreshSnapshot();
  const nowSec = Math.floor(Date.now() / 1000);
  const decision = evaluateAutoRefreshNeed(snap, force, nowSec);
  if (!decision.shouldRun) {
    syncAutoRefreshSnapshot({
      lastResultSummary: `${formatStamp(nowSec)} · 无需续期 (${decision.reason})`,
    });
    return {
      ok: true,
      skipped: true,
      message: `无需续期：${decision.reason}`,
    };
  }

  syncAutoRefreshSnapshot({ lastAttemptAt: nowSec });

  // 安全红线：无人值守续期绝不自动选择吊销任何已有证书；若需人工决策则取消并通知用户打开商店处理
  const nonDestructiveAsker: ChoiceAsker = async (title, _msg, choices) => {
    if (choices.includes("暂不换证，仅刷新描述文件")) {
      return "暂不换证，仅刷新描述文件";
    }
    debugLog("auto-refresh", `aborted interactive prompt in silent mode: ${title}`);
    return null;
  };

  try {
    const res = await refreshAppsOnDevice({
      askChoice: nonDestructiveAsker,
    });
    const doneSec = Math.floor(Date.now() / 1000);
    const updatedRecords = loadInstalledRecords().filter((r) => r.expires > 0);
    const minExp =
      updatedRecords.length > 0
        ? updatedRecords.reduce((acc, r) => (r.expires < acc ? r.expires : acc), updatedRecords[0].expires)
        : 0;
    const remStr = minExp > 0 ? formatRemainingExpiry(minExp).label : "有效";
    const totalDone = res.refreshedCount + res.fullResignedCount;

    const summary =
      totalDone > 0
        ? `${formatStamp(doneSec)} · 已续期 ${totalDone} 个应用（${remStr}）`
        : `${formatStamp(doneSec)} · 无可续期应用`;
    syncAutoRefreshSnapshot({
      lastAttemptAt: doneSec,
      lastSuccessAt: doneSec,
      lastResultSummary: summary,
    });

    const msg =
      totalDone > 0
        ? `自动续期成功：已刷新 ${totalDone} 个应用（当前最短${remStr}）`
        : res.warnings.length > 0
          ? `自动续期未完成：${res.warnings.join("；")}`
          : "当前没有需要续期的托管应用";

    if (notifyOnSuccess && totalDone > 0) {
      await scheduleLocalNotice("侧载应用已自动续期", `已续期 ${totalDone} 个应用，最短${remStr}。`);
    }
    return { ok: true, skipped: false, message: msg };
  } catch (err) {
    const failSec = Math.floor(Date.now() / 1000);
    const rawMsg = err instanceof Error ? err.message : String(err);
    const shortMsg = rawMsg.split(/\n/)[0]?.slice(0, 90) || "连接失败";
    syncAutoRefreshSnapshot({
      lastAttemptAt: failSec,
      lastResultSummary: `${formatStamp(failSec)} · 未完成 (${shortMsg})`,
    });

    // 仅当剩余有效期不足 36 小时（紧急）或手动强制测试时发送提醒通知，避免平时蜂窝网络下打扰用户
    const latestSnap = loadAutoRefreshSnapshot();
    const isUrgent =
      latestSnap.earliestExpires > 0 && latestSnap.earliestExpires - failSec < 36 * 3600;
    if (force || isUrgent) {
      await scheduleLocalNotice(
        "侧载自动续期提醒",
        `本次自动续期未完成（${shortMsg}），请在连接 Wi‑Fi 后打开本机侧载商店一键续期。`
      );
    }
    return {
      ok: false,
      skipped: false,
      message: `自动续期未完成：${rawMsg}`,
    };
  }
}
