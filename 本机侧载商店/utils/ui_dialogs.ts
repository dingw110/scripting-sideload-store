// Scripting 交互弹窗、本地通知（非远程推送！）与脱敏日志导出辅助工具。

import { Script } from "scripting";
import type { TwoFactorKind } from "../apple/gsa";
import { debugLogCount, debugLogText } from "../core/debug";
import type { ChoiceAsker } from "../store/installer";

export const askUserChoice: ChoiceAsker = async (title, message, options) => {
  const nonCancel = options.filter((o) => o !== "取消" && o !== "Cancel");
  const idx = await Dialog.actionSheet({
    title,
    message,
    cancelButton: true,
    actions: nonCancel.map((label) => ({
      label,
      destructive: label.startsWith("吊销 ") || label.startsWith("删除"),
    })),
  });
  if (idx === null || idx < 0 || idx >= nonCancel.length) return null;
  return nonCancel[idx];
};

export async function askTwoFactorCode(kind: TwoFactorKind, hint?: string): Promise<string | null> {
  const baseMsg =
    kind === "trustedDevice"
      ? "请输入受信任设备上弹出的 6 位 Apple ID 验证码（若收不到弹窗，可输入 sms 改发短信验证码）："
      : "请输入发送到受信任手机号的 6 位短信验证码：";
  const message = hint ? `${hint}\n\n${baseMsg}` : baseMsg;
  return await Dialog.prompt({
    title: kind === "trustedDevice" ? "双重认证（受信任设备）" : "双重认证（短信验证码）",
    message,
    placeholder: kind === "trustedDevice" ? "6 位数字 或 sms" : "6 位数字验证码",
    confirmLabel: "验证",
    cancelLabel: "取消",
  });
}

/** 仅使用 iOS 本地通知在用户在系统「设置」点击配对时弹出 PIN 提醒（绝不接入远程通知服务）。 */
export async function sendLocalPinNotification(pin: string): Promise<void> {
  try {
    const g = globalThis as Record<string, any>;
    if (g.Notification && typeof g.Notification.schedule === "function") {
      await g.Notification.schedule({
        title: `配对 PIN 码：${pin}`,
        body: "请在当前系统弹窗中输入此 6 位数字完成本机配对。",
      });
    }
  } catch {
    // 通知未授权时忽略，灵动岛与页面内仍会展示 PIN
  }
}

export async function exportRedactedDebugLog(): Promise<string> {
  const text = debugLogText();
  if (!text) return "当前暂无运行日志";

  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
  const header =
    `本机侧载商店 ${Script.metadata?.version ?? "1.0.0"} · ${Device.systemName} ${Device.systemVersion} · ${Device.model}\n` +
    `共 ${debugLogCount()} 条日志（敏感令牌、标识与地址已脱敏，Apple ID 密码从不记录）\n\n`;

  const outPath = `${FileManager.temporaryDirectory}/localstore-log-${stamp}.txt`;
  await FileManager.writeAsString(outPath, header + text);
  await ShareSheet.present([outPath]);
  return "已导出脱敏日志";
}
