// iOS「快捷指令 · 自动化」入口 (`intent.tsx`)：
// - 支持系统「快捷指令」中的「运行脚本 (Run Script)」与「在 App 中运行脚本 (Run Script in App)」两种动作：
//   1) 平时应用剩余天数充足（> 设定阈值，默认 3 天）时，直接在后台扩展内 1ms 静默返回，不切前台、不闪屏、零耗电；
//   2) 当检测到应用临近到期（≤ 阈值天数）或传入文本 `force` 强制测试时：
//      若当前在后台扩展环境，自动通过 iOS 26+ `Intent.continueInForeground` 切入 Scripting 主进程执行本机隧道免重签续期。

import { Intent, Script } from "scripting";
import { checkRuntimeApiSupport } from "./core/tunnel_session";
import { loadAutoRefreshSnapshot } from "./store/installer";
import {
  evaluateAutoRefreshNeed,
  executeSilentAutoRefresh,
} from "./utils/auto_refresh";

function readIntentCommand(): string {
  if (Intent.shortcutParameter && typeof Intent.shortcutParameter.value === "string") {
    return Intent.shortcutParameter.value.trim().toLowerCase();
  }
  const txt = Intent.textsParameter?.[0]?.trim().toLowerCase();
  if (txt) return txt;
  return "";
}

async function runShortcutIntent(): Promise<void> {
  const cmd = readIntentCommand();
  const force = cmd === "force" || cmd === "now" || cmd.includes("强制");

  if (cmd === "status" || cmd.includes("状态")) {
    const snap = loadAutoRefreshSnapshot();
    const decision = evaluateAutoRefreshNeed(snap, false);
    Script.exit(
      Intent.json({
        enabled: snap.enabled,
        thresholdDays: snap.thresholdDays,
        managedCount: snap.managedCount,
        earliestAppName: snap.earliestAppName,
        earliestExpires: snap.earliestExpires,
        shouldRefreshNow: decision.shouldRun,
        reason: decision.reason,
        lastResultSummary: snap.lastResultSummary,
      })
    );
    return;
  }

  // 第一步：先在当前环境（含后台 Intent 扩展）读取 App Group 快照快速判断是否需要续期
  const snap = loadAutoRefreshSnapshot();
  const decision = evaluateAutoRefreshNeed(snap, force);
  if (!decision.shouldRun) {
    Script.exit(Intent.text(`跳过续期：${decision.reason}`));
    return;
  }

  // 第二步：确实需要续期时，确保运行在拥有 DeviceServices 与 LocalDevVPN 权限的 Scripting 主进程
  const apiSupport = checkRuntimeApiSupport();
  if (!apiSupport.supported) {
    try {
      await Intent.continueInForeground(null, { alwaysConfirm: false });
    } catch {
      Script.exit(
        Intent.text(
          "已取消或当前锁屏状态无法唤起主进程续期，将在下次解锁连接 Wi‑Fi 时自动补续。"
        )
      );
      return;
    }
  }

  const outcome = await executeSilentAutoRefresh({
    force,
    notifyOnSuccess: true,
  });
  Script.exit(Intent.text(outcome.message));
}

void runShortcutIntent();
