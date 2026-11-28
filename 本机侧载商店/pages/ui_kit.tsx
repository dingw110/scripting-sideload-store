// 全局语义设计令牌与原生 iOS 组件原语（遵循 Apple HIG 与 UI/UX Pro Max 无障碍及触控热区规范）：
// - 零 Emoji / 零裸字符圆点充当图标，统一采用语义化 SF Symbols
// - 自适应明暗双色模式（Semantic System Colors + 动态半透明色阶）
// - 标准 iOS 连续曲率圆角（Continuous Squircle, r ≈ 0.225 × size）与 ≥ 44pt 触控热区

import * as fs from "node:fs";
import {
  Button,
  Capsule,
  Circle,
  GeometryReader,
  HStack,
  Image,
  ProgressView,
  RoundedRectangle,
  Spacer,
  Text,
  useState,
  VStack,
  ZStack,
  type Color,
} from "scripting";

export type SemanticTone = "accent" | "success" | "warning" | "danger" | "neutral" | "indigo" | "teal";

interface TonePalette {
  fg: Color;
  softBg: { light: Color; dark: Color };
}

export const TONE_PALETTE: Record<SemanticTone, TonePalette> = {
  accent: {
    fg: "systemBlue",
    softBg: { light: "rgba(0, 122, 255, 0.12)", dark: "rgba(10, 132, 255, 0.22)" },
  },
  success: {
    fg: "systemGreen",
    softBg: { light: "rgba(52, 199, 89, 0.14)", dark: "rgba(48, 209, 88, 0.22)" },
  },
  warning: {
    fg: "systemOrange",
    softBg: { light: "rgba(255, 149, 0, 0.14)", dark: "rgba(255, 159, 10, 0.24)" },
  },
  danger: {
    fg: "systemRed",
    softBg: { light: "rgba(255, 59, 48, 0.13)", dark: "rgba(255, 69, 58, 0.22)" },
  },
  indigo: {
    fg: "systemIndigo",
    softBg: { light: "rgba(88, 86, 214, 0.13)", dark: "rgba(94, 92, 230, 0.24)" },
  },
  teal: {
    fg: "systemTeal",
    softBg: { light: "rgba(48, 176, 199, 0.14)", dark: "rgba(64, 200, 224, 0.24)" },
  },
  neutral: {
    fg: "secondaryLabel",
    softBg: { light: "rgba(120, 120, 128, 0.12)", dark: "rgba(120, 128, 136, 0.24)" },
  },
};

const ICON_FALLBACK_COLORS: ReadonlyArray<[Color, Color]> = [
  ["rgba(10, 132, 255, 1)", "rgba(0, 85, 212, 1)"],
  ["rgba(88, 86, 214, 1)", "rgba(54, 52, 163, 1)"],
  ["rgba(48, 176, 199, 1)", "rgba(14, 116, 144, 1)"],
  ["rgba(52, 199, 89, 1)", "rgba(21, 128, 61, 1)"],
  ["rgba(255, 149, 0, 1)", "rgba(194, 65, 12, 1)"],
  ["rgba(175, 82, 222, 1)", "rgba(126, 34, 206, 1)"],
];

function hashName(name: string): number {
  let h = 0;
  for (let i = 0; i < name.length; i++) {
    h = (h * 31 + name.charCodeAt(i)) >>> 0;
  }
  return h;
}

export function appIconCornerRadius(size: number): number {
  return Math.max(8, Math.round(size * 0.225));
}

/** 紧凑格式化长版本号（如将 `"nightly 2026-10-27"` 缩短为 `"Nightly 10-27"`，避免卡片右缘半字截断）。 */
export function formatCompactVersion(ver?: string): string {
  if (!ver) return "最新版";
  const s = ver.trim();
  const nightlyMatch = /^nightly[\s_-]+(\d{4})-(\d{2}-\d{2})$/i.exec(s);
  if (nightlyMatch) {
    return `Nightly ${nightlyMatch[2]}`;
  }
  if (s.length > 16) {
    return `${s.slice(0, 14)}…`;
  }
  return s;
}

/** 格式化版本号前缀：仅对数字开头的版本号加 `v`（避免 `nightly 2026-11-27` 变成 `vnightly`）。 */
export function formatVersionTag(ver?: string): string {
  if (!ver) return "";
  const clean = ver.trim().replace(/^v(?=\d)/i, "");
  return /^\d/.test(clean) ? `v${clean}` : clean;
}

/**
 * 标准 iOS 应用图标组件：支持远程 URL / 本地解包 PNG 路径，加载中或失败时自动回退首字母渐变圆角图标。
 * 必须开启 `resizable={true}`，防止 1024px 高清图标突破 frame 遮挡右侧标题！
 */
export function AppIconView({
  iconUrl,
  name,
  size = 52,
}: {
  iconUrl?: string;
  name: string;
  size?: number;
}) {
  const [failed, setFailed] = useState(false);
  const radius = appIconCornerRadius(size);
  const [c1, c2] = ICON_FALLBACK_COLORS[hashName(name || "App") % ICON_FALLBACK_COLORS.length];
  const initial = (name.trim()[0] || "A").toUpperCase();

  const fallbackBadge = (
    <ZStack frame={{ width: size, height: size }}>
      <RoundedRectangle
        cornerRadius={radius}
        style="continuous"
        fill={{ colors: [c1, c2], startPoint: "topLeading", endPoint: "bottomTrailing" }}
        frame={{ width: size, height: size }}
      />
      <Text
        font={Math.max(15, Math.round(size * 0.44))}
        fontWeight="bold"
        fontDesign="rounded"
        foregroundStyle="white"
      >
        {initial}
      </Text>
    </ZStack>
  );

  const localPath =
    iconUrl && (iconUrl.startsWith("/") || iconUrl.startsWith("file://"))
      ? iconUrl.replace(/^file:\/\//, "")
      : "";

  if (!failed && localPath && fs.existsSync(localPath)) {
    return (
      <ZStack
        frame={{ width: size, height: size }}
        clipShape={{ type: "rect", cornerRadius: radius, style: "continuous" }}
        border={{ style: { light: "rgba(0,0,0,0.06)", dark: "rgba(255,255,255,0.08)" }, width: 0.5 }}
      >
        <Image
          filePath={localPath}
          resizable={true}
          scaleToFill
          frame={{ width: size, height: size }}
        />
      </ZStack>
    );
  }

  if (!failed && iconUrl && (iconUrl.startsWith("http://") || iconUrl.startsWith("https://"))) {
    return (
      <ZStack
        frame={{ width: size, height: size }}
        clipShape={{ type: "rect", cornerRadius: radius, style: "continuous" }}
        border={{ style: { light: "rgba(0,0,0,0.06)", dark: "rgba(255,255,255,0.08)" }, width: 0.5 }}
      >
        <Image
          imageUrl={iconUrl}
          resizable={true}
          scaleToFill
          placeholder={fallbackBadge}
          onError={() => setFailed(true)}
          frame={{ width: size, height: size }}
        />
      </ZStack>
    );
  }

  return fallbackBadge;
}

/**
 * 原生 iOS「设置」风格的圆角方形彩色 SF Symbol 图标徽章。
 */
export function SettingsIconBadge({
  systemName,
  tint = "systemBlue",
  size = 30,
}: {
  systemName: string;
  tint?: Color;
  size?: number;
}) {
  const r = Math.round(size * 0.24);
  return (
    <ZStack frame={{ width: size, height: size }}>
      <RoundedRectangle
        cornerRadius={r}
        style="continuous"
        fill={tint}
        frame={{ width: size, height: size }}
      />
      <Image
        systemName={systemName}
        foregroundStyle="white"
        font={Math.max(13, Math.round(size * 0.48))}
        fontWeight="semibold"
      />
    </ZStack>
  );
}

/**
 * 语义化状态小胶囊（如「推荐」「扩展内存」「剩余 6 天」「免费团队」）。
 */
export function StatusPill({
  label,
  systemImage,
  tone = "neutral",
}: {
  label: string;
  systemImage?: string;
  tone?: SemanticTone;
}) {
  const pal = TONE_PALETTE[tone];
  return (
    <HStack
      spacing={3}
      padding={{ horizontal: 7, vertical: 3 }}
      background={{ style: pal.softBg, shape: "capsule" }}
    >
      {systemImage ? (
        <Image systemName={systemImage} foregroundStyle={pal.fg} font={10} fontWeight="semibold" />
      ) : null}
      <Text font={11} fontWeight="semibold" foregroundStyle={pal.fg} lineLimit={1}>
        {label}
      </Text>
    </HStack>
  );
}

/**
 * App Store 风格胶囊操作视觉标签（外层配合 Button 使用，保证最小高度与易点区域）。
 */
export function StoreGetPill({
  label = "获取",
  prominent = false,
  tone = "accent",
}: {
  label?: string;
  prominent?: boolean;
  tone?: SemanticTone;
}) {
  const pal = TONE_PALETTE[tone];
  if (prominent) {
    return (
      <Text
        font="caption"
        fontWeight="bold"
        foregroundStyle="white"
        padding={{ horizontal: 16, vertical: 7 }}
        frame={{ minWidth: 64 }}
        multilineTextAlignment="center"
        background={{ style: pal.fg, shape: "capsule" }}
      >
        {label}
      </Text>
    );
  }
  return (
    <Text
      font="caption"
      fontWeight="bold"
      foregroundStyle={pal.fg}
      padding={{ horizontal: 15, vertical: 7 }}
      frame={{ minWidth: 64 }}
      multilineTextAlignment="center"
      background={{ style: pal.softBg, shape: "capsule" }}
    >
      {label}
    </Text>
  );
}

export type TaskMode = "install" | "refresh" | "utility";

export interface ActiveTaskMeta {
  appName: string;
  iconUrl?: string;
  mode?: TaskMode;
}

export interface ActiveTaskState {
  appName: string;
  iconUrl?: string;
  mode: TaskMode;
  stage: string;
  detail: string;
  overallPct: number;
  stepIndex: number; // 0..3
  subPct: number;
  paused?: boolean;
  cancelling?: boolean;
  canPause?: boolean;
  canCancel?: boolean;
}

interface PipelineNodeSpec {
  short: string;
  icon: string;
}

const INSTALL_NODES: readonly PipelineNodeSpec[] = [
  { short: "获取", icon: "arrow.down.circle.fill" },
  { short: "证书", icon: "checkmark.seal.fill" },
  { short: "重签", icon: "signature" },
  { short: "装机", icon: "iphone.and.arrow.forward" },
];

const REFRESH_NODES: readonly PipelineNodeSpec[] = [
  { short: "连接", icon: "dot.radiowaves.left.and.right" },
  { short: "核验", icon: "person.badge.shield.checkmark.fill" },
  { short: "描述", icon: "doc.badge.gearshape.fill" },
  { short: "续期", icon: "bolt.badge.checkmark.fill" },
];

const UTILITY_NODES: readonly PipelineNodeSpec[] = [
  { short: "连接", icon: "dot.radiowaves.left.and.right" },
  { short: "准备", icon: "gearshape.2.fill" },
  { short: "执行", icon: "bolt.fill" },
  { short: "就绪", icon: "checkmark.circle.fill" },
];

function clampPct(n: number, lo = 0, hi = 100): number {
  if (!Number.isFinite(n)) return lo;
  return Math.max(lo, Math.min(hi, Math.round(n)));
}

/**
 * 将底层多阶段散落的 (stage, rawPct) 统一映射为不回退的四段式总进度与子阶段进度。
 */
export function computeNextTaskState(
  prev: ActiveTaskState | null,
  meta: ActiveTaskMeta,
  stage: string,
  rawPct: number
): ActiveTaskState {
  const mode: TaskMode = meta.mode ?? "install";
  const r = clampPct(rawPct, 0, 100);
  let stepIndex = prev?.stepIndex ?? 0;
  let subPct = prev?.subPct ?? 5;
  let targetOverall = prev?.overallPct ?? 3;
  let detail = "";

  if (mode === "refresh") {
    detail = "免重签秒级更新 Provisioning Profile";
    if (stage.includes("完成")) {
      stepIndex = 3;
      subPct = 100;
      targetOverall = 100;
    } else if (stage.includes("misagent") || stage.includes("上传") || stage.includes("正在安装")) {
      stepIndex = 3;
      subPct = Math.max(45, r);
      targetOverall = 82 + Math.round(subPct * 0.16);
    } else if (stage.includes("描述文件") || stage.includes("Apple 获取") || stage.includes("重签名")) {
      stepIndex = 2;
      subPct = Math.max(35, r);
      targetOverall = 52 + Math.round(subPct * 0.25);
    } else if (stage.includes("团队") || stage.includes("证书") || stage.includes("注册")) {
      stepIndex = 1;
      subPct = 65;
      targetOverall = 34;
    } else {
      stepIndex = 0;
      subPct = 50;
      targetOverall = 14;
    }
  } else if (mode === "utility") {
    detail = "通过本机加密开发者通道执行";
    if (stage.includes("完成")) {
      stepIndex = 3;
      subPct = 100;
      targetOverall = 100;
    } else if (stage.includes("启动") || stage.includes("写入") || stage.includes("唤起") || r >= 50) {
      stepIndex = 2;
      subPct = Math.max(50, r);
      targetOverall = 68;
    } else if (stage.includes("对账") || stage.includes("准备") || r >= 25) {
      stepIndex = 1;
      subPct = Math.max(40, r);
      targetOverall = 38;
    } else {
      stepIndex = 0;
      subPct = 35;
      targetOverall = 16;
    }
  } else {
    // 完整安装 / 更新流水线：0 获取 -> 1 证书 -> 2 重签 -> 3 装机
    if (stage.includes("完成") || stage.includes("注入本机配对")) {
      stepIndex = 3;
      subPct = 100;
      targetOverall = 100;
      detail = "即将完成最后配置";
    } else if (stage.includes("校验签名并安装") || stage.includes("正在安装")) {
      stepIndex = 3;
      subPct = 55 + Math.round(clampPct(r, 5, 99) * 0.44);
      targetOverall = 90 + Math.round(clampPct(r, 0, 99) * 0.09);
      detail = "installation_proxy 正在校验签名并写入系统";
    } else if (stage.includes("上传安装包")) {
      stepIndex = 3;
      subPct = Math.max(8, Math.round(r * 0.55));
      targetOverall = 78 + Math.round(r * 0.12);
      detail = `AFC 高速流传输中 (${r}%)`;
    } else if (stage.includes("封包")) {
      stepIndex = 2;
      subPct = 95;
      targetOverall = 76;
      detail = "正在打包已签名应用归档";
    } else if (stage.includes("Mach-O") || stage.includes("签名组件")) {
      stepIndex = 2;
      subPct = stage.includes("Mach-O") ? 18 : clampPct(r, 18, 92);
      targetOverall = 51 + Math.round(subPct * 0.23);
      detail = "本机多线程页哈希与 CMS 代码签名";
    } else if (stage.includes("App ID") || stage.includes("描述文件") || stage.includes("Apple 获取")) {
      stepIndex = 1;
      subPct = Math.max(60, clampPct(r, 30, 98));
      targetOverall = 47;
      detail = "向 Apple 开发者门户同步签名描述文件";
    } else if (stage.includes("解析 IPA")) {
      stepIndex = 1;
      subPct = clampPct(r, 12, 99);
      targetOverall = 32 + Math.round(subPct * 0.10);
      detail = "流式扫描应用包结构与扩展组件";
    } else if (stage.includes("团队") || stage.includes("证书") || stage.includes("注册")) {
      stepIndex = 1;
      subPct = 25;
      targetOverall = 30;
      detail = "核验开发证书与本机设备 UDID";
    } else if (stage.includes("连接") || stage.includes("配对") || stage.includes("隧道")) {
      if (stepIndex === 0) {
        subPct = Math.max(subPct, 82);
        targetOverall = Math.max(targetOverall, 24);
      }
      detail = "正在建立本机 RemotePairing / RSD 通道";
    } else if (stage.includes("下载")) {
      stepIndex = 0;
      subPct = clampPct(r, 3, 99);
      targetOverall = 2 + Math.round(subPct * 0.21);
      detail = `正在拉取安装包 (${r}%) · 自动校验完整性`;
    } else {
      stepIndex = 0;
      subPct = 15;
      targetOverall = 5;
      detail = "正在初始化任务环境";
    }
  }

  const finalStep = Math.max(prev?.stepIndex ?? 0, stepIndex);
  const finalOverall = stage.includes("完成")
    ? 100
    : clampPct(Math.max(prev?.overallPct ?? 3, targetOverall), 3, 99);

  return {
    appName: meta.appName || "侧载任务",
    iconUrl: meta.iconUrl,
    mode,
    stage,
    detail,
    overallPct: finalOverall,
    stepIndex: finalStep,
    subPct: finalStep > stepIndex ? 99 : clampPct(subPct, 5, 100),
    paused: finalOverall >= 100 ? false : prev?.paused ?? false,
    cancelling: finalOverall >= 100 ? false : prev?.cancelling ?? false,
    canPause: prev?.canPause ?? true,
    canCancel: prev?.canCancel ?? true,
  };
}

/**
 * 外圈带环形动态进度光圈的应用图标徽章。
 */
export function RingAppBadge({
  appName,
  iconUrl,
  percent,
  done = false,
  paused = false,
  size = 52,
}: {
  appName: string;
  iconUrl?: string;
  percent: number;
  done?: boolean;
  paused?: boolean;
  size?: number;
}) {
  const frac = Math.max(0.04, Math.min(1, percent / 100));
  const iconSize = Math.max(20, size - 12);
  const strokeW = size <= 36 ? 2.8 : 3.5;
  const ringColors: Color[] = done
    ? ["rgba(52,199,89,1)", "rgba(48,209,88,1)"]
    : paused
      ? ["rgba(255,159,10,1)", "rgba(255,149,0,1)"]
      : ["rgba(10,132,255,1)", "rgba(94,92,230,1)"];

  return (
    <ZStack frame={{ width: size, height: size }}>
      <Circle
        stroke={{
          shapeStyle: { light: "rgba(120,120,128,0.16)", dark: "rgba(120,128,136,0.28)" },
          strokeStyle: { lineWidth: strokeW },
        }}
        frame={{ width: size, height: size }}
      />
      <Circle
        trim={{ from: 0, to: frac }}
        rotationEffect={-90}
        stroke={{
          shapeStyle: { colors: ringColors, startPoint: "topLeading", endPoint: "bottomTrailing" },
          strokeStyle: { lineWidth: strokeW, lineCap: "round" },
        }}
        frame={{ width: size, height: size }}
      />
      <AppIconView iconUrl={iconUrl} name={appName} size={iconSize} />
    </ZStack>
  );
}

function ThickGradientBar({
  percent,
  done,
  paused = false,
}: {
  percent: number;
  done: boolean;
  paused?: boolean;
}) {
  const clamped = clampPct(percent, 0, 100);
  const barColors: Color[] = done
    ? ["rgba(52,199,89,1)", "rgba(48,209,88,1)"]
    : paused
      ? ["rgba(255,159,10,1)", "rgba(255,149,0,1)"]
      : ["rgba(10,132,255,1)", "rgba(94,92,230,1)"];

  return (
    <ZStack frame={{ height: 10 }}>
      <GeometryReader>
        {(proxy) => {
          const totalW = Math.max(0, proxy.size.width);
          const fillW = Math.max(clamped > 0 ? 12 : 0, (totalW * clamped) / 100);
          return (
            <ZStack alignment="leading" frame={{ width: totalW, height: 10 }}>
              <Capsule
                fill={{ light: "rgba(120,120,128,0.14)", dark: "rgba(120,128,136,0.26)" }}
                frame={{ width: totalW, height: 10 }}
              />
              {clamped > 0 ? (
                <Capsule
                  fill={{ colors: barColors, startPoint: "leading", endPoint: "trailing" }}
                  frame={{ width: fillW, height: 10 }}
                />
              ) : null}
            </ZStack>
          );
        }}
      </GeometryReader>
    </ZStack>
  );
}

/**
 * 四段式流水线实时安装/续期进度主面板（支持暂停/继续与取消控制）。
 */
export function TaskProgressBanner({
  task,
  onTogglePause,
  onCancel,
}: {
  task: ActiveTaskState;
  onTogglePause?: () => void;
  onCancel?: () => void;
}) {
  const nodes =
    task.mode === "refresh"
      ? REFRESH_NODES
      : task.mode === "utility"
        ? UTILITY_NODES
        : INSTALL_NODES;
  const isDone = task.overallPct >= 100;
  const isPaused = !isDone && Boolean(task.paused);
  const isCancelling = !isDone && Boolean(task.cancelling);
  const canPause = task.canPause !== false;
  const canCancel = task.canCancel !== false;

  const accentFg: Color = isDone
    ? "systemGreen"
    : isCancelling
      ? "systemRed"
      : isPaused
        ? "systemOrange"
        : "systemBlue";
  const badgeBg = isDone
    ? TONE_PALETTE.success.softBg
    : isCancelling
      ? TONE_PALETTE.danger.softBg
      : isPaused
        ? TONE_PALETTE.warning.softBg
        : TONE_PALETTE.accent.softBg;
  const badgeText = isDone
    ? "已完成"
    : isCancelling
      ? "正在取消…"
      : isPaused
        ? "已暂停"
        : `第 ${task.stepIndex + 1}/4 步 · 本步 ${task.subPct}%`;

  const stageText = isCancelling
    ? "正在中断当前任务并清理临时文件…"
    : isPaused
      ? `已暂停 · ${task.stage}`
      : task.stage;
  const detailText = isCancelling
    ? "请稍候片刻，清理完成后自动关闭进度面板"
    : isPaused
      ? "当前进度已保留，点击下方「继续」即可接着执行"
      : task.detail;

  return (
    <VStack
      alignment="leading"
      spacing={12}
      padding={15}
      frame={{ maxWidth: "infinity" }}
      background={{
        style: "secondarySystemGroupedBackground",
        shape: { type: "rect", cornerRadius: 18, style: "continuous" },
      }}
    >
      <HStack spacing={12}>
        <RingAppBadge
          appName={task.appName}
          iconUrl={task.iconUrl}
          percent={task.overallPct}
          done={isDone}
          paused={isPaused}
          size={52}
        />

        <VStack alignment="leading" spacing={3}>
          <HStack spacing={6}>
            <Text font="subheadline" fontWeight="bold" foregroundStyle="label" lineLimit={1}>
              {task.appName}
            </Text>
            <Text
              font={10}
              fontWeight="semibold"
              foregroundStyle={accentFg}
              padding={{ horizontal: 6, vertical: 2 }}
              background={{
                style: badgeBg,
                shape: "capsule",
              }}
            >
              {badgeText}
            </Text>
          </HStack>

          <Text font="caption" fontWeight="medium" foregroundStyle="label" lineLimit={1}>
            {stageText}
          </Text>
          <Text font="caption2" foregroundStyle="secondaryLabel" lineLimit={1}>
            {detailText}
          </Text>
        </VStack>

        <Spacer />

        <HStack alignment="firstTextBaseline" spacing={1}>
          <Text
            font="title2"
            fontWeight="bold"
            fontDesign="rounded"
            monospacedDigit
            foregroundStyle={accentFg}
          >
            {task.overallPct}
          </Text>
          <Text font="caption" fontWeight="bold" foregroundStyle={accentFg}>
            %
          </Text>
        </HStack>
      </HStack>

      <ThickGradientBar percent={task.overallPct} done={isDone} paused={isPaused} />

      <HStack spacing={8} frame={{ maxWidth: "infinity" }}>
        {nodes.map((nd, idx) => {
          const completed = isDone || idx < task.stepIndex;
          const current = !isDone && idx === task.stepIndex;
          const fg: Color = completed
            ? "systemGreen"
            : current
              ? isPaused
                ? "systemOrange"
                : "systemBlue"
              : "tertiaryLabel";
          const pillBg: { light: Color; dark: Color } = completed
            ? TONE_PALETTE.success.softBg
            : current
              ? isPaused
                ? TONE_PALETTE.warning.softBg
                : TONE_PALETTE.accent.softBg
              : { light: "rgba(120,120,128,0.08)", dark: "rgba(120,128,136,0.16)" };

          return (
            <HStack
              key={nd.short}
              spacing={4}
              padding={{ horizontal: 6, vertical: 6 }}
              frame={{ maxWidth: "infinity" }}
              background={{
                style: pillBg,
                shape: { type: "rect", cornerRadius: 9, style: "continuous" },
              }}
            >
              <Image
                systemName={completed ? "checkmark.circle.fill" : nd.icon}
                foregroundStyle={fg}
                font={11}
                fontWeight="semibold"
              />
              <Text
                font={11}
                fontWeight={current ? "bold" : "semibold"}
                foregroundStyle={fg}
                lineLimit={1}
              >
                {nd.short}
              </Text>
            </HStack>
          );
        })}
      </HStack>

      {!isDone && (onTogglePause || onCancel) ? (
        <HStack spacing={10} frame={{ maxWidth: "infinity" }} padding={{ top: 2 }}>
          {onTogglePause ? (
            <Button
              buttonStyle="plain"
              disabled={isCancelling || (!isPaused && !canPause)}
              action={onTogglePause}
            >
              <HStack
                spacing={6}
                padding={{ horizontal: 12, vertical: 9 }}
                frame={{ maxWidth: "infinity" }}
                background={{
                  style: isPaused
                    ? "systemBlue"
                    : !canPause
                      ? { light: "rgba(120,120,128,0.10)", dark: "rgba(120,128,136,0.18)" }
                      : TONE_PALETTE.accent.softBg,
                  shape: { type: "rect", cornerRadius: 11, style: "continuous" },
                }}
              >
                <Image
                  systemName={
                    isPaused ? "play.fill" : canPause ? "pause.fill" : "lock.fill"
                  }
                  font={12}
                  fontWeight="semibold"
                  foregroundStyle={
                    isPaused ? "white" : !canPause ? "tertiaryLabel" : "systemBlue"
                  }
                />
                <Text
                  font="caption"
                  fontWeight="semibold"
                  foregroundStyle={
                    isPaused ? "white" : !canPause ? "tertiaryLabel" : "systemBlue"
                  }
                  lineLimit={1}
                >
                  {isPaused ? "继续任务" : canPause ? "暂停" : "系统写入中"}
                </Text>
              </HStack>
            </Button>
          ) : null}

          {onCancel && canCancel ? (
            <Button buttonStyle="plain" disabled={isCancelling} action={onCancel}>
              <HStack
                spacing={6}
                padding={{ horizontal: 14, vertical: 9 }}
                frame={{ maxWidth: "infinity" }}
                background={{
                  style: TONE_PALETTE.danger.softBg,
                  shape: { type: "rect", cornerRadius: 11, style: "continuous" },
                }}
              >
                <Image
                  systemName="xmark.circle.fill"
                  font={12}
                  fontWeight="semibold"
                  foregroundStyle="systemRed"
                />
                <Text
                  font="caption"
                  fontWeight="semibold"
                  foregroundStyle="systemRed"
                  lineLimit={1}
                >
                  {isCancelling ? "正在取消…" : "取消"}
                </Text>
              </HStack>
            </Button>
          ) : null}
        </HStack>
      ) : null}
    </VStack>
  );
}

/**
 * 切去其他页面时悬浮在底部导航栏上方的紧凑迷你进度胶囊（支持快捷暂停/继续与取消）。
 */
export function MiniTaskCapsule({
  task,
  onTap,
  onTogglePause,
  onCancel,
}: {
  task: ActiveTaskState;
  onTap?: () => void;
  onTogglePause?: () => void;
  onCancel?: () => void;
}) {
  const nodes =
    task.mode === "refresh"
      ? REFRESH_NODES
      : task.mode === "utility"
        ? UTILITY_NODES
        : INSTALL_NODES;
  const curNode = nodes[task.stepIndex] ?? nodes[0];
  const isDone = task.overallPct >= 100;
  const isPaused = !isDone && Boolean(task.paused);
  const isCancelling = !isDone && Boolean(task.cancelling);
  const canPause = task.canPause !== false;
  const accentFg: Color = isDone
    ? "systemGreen"
    : isCancelling
      ? "systemRed"
      : isPaused
        ? "systemOrange"
        : "systemBlue";

  const infoPart = (
    <HStack spacing={10} frame={{ maxWidth: "infinity", alignment: "leading" }}>
      <RingAppBadge
        appName={task.appName}
        iconUrl={task.iconUrl}
        percent={task.overallPct}
        done={isDone}
        paused={isPaused}
        size={30}
      />
      <VStack alignment="leading" spacing={1}>
        <Text font="caption" fontWeight="semibold" foregroundStyle="label" lineLimit={1}>
          {isPaused ? `${task.appName} · 已暂停` : `${task.appName} · ${task.stage}`}
        </Text>
        <Text font={10} foregroundStyle="secondaryLabel" lineLimit={1}>
          {isCancelling
            ? "正在取消并清理…"
            : isPaused
              ? `进度 ${task.overallPct}% · 点右侧继续`
              : `第 ${task.stepIndex + 1}/4 步 · ${curNode.short} · ${task.overallPct}%`}
        </Text>
      </VStack>
      <Spacer />
    </HStack>
  );

  return (
    <HStack
      spacing={8}
      padding={{ horizontal: 12, vertical: 8 }}
      frame={{ maxWidth: "infinity" }}
      background={{
        style: "secondarySystemGroupedBackground",
        shape: "capsule",
      }}
      overlay={
        <Capsule
          padding={1}
          stroke={{
            shapeStyle: isDone
              ? { light: "rgba(52,199,89,0.30)", dark: "rgba(48,209,88,0.40)" }
              : isPaused
                ? { light: "rgba(255,149,0,0.32)", dark: "rgba(255,159,10,0.44)" }
                : { light: "rgba(0,122,255,0.22)", dark: "rgba(10,132,255,0.36)" },
            strokeStyle: { lineWidth: 1 },
          }}
        />
      }
    >
      {onTap ? (
        <Button buttonStyle="plain" action={onTap}>
          {infoPart}
        </Button>
      ) : (
        infoPart
      )}

      {!isDone && onTogglePause ? (
        <Button
          buttonStyle="plain"
          disabled={isCancelling || (!isPaused && !canPause)}
          action={onTogglePause}
          accessibilityLabel={isPaused ? "继续任务" : "暂停任务"}
        >
          <ZStack
            frame={{ width: 30, height: 30 }}
            background={{
              style: isPaused ? "systemBlue" : TONE_PALETTE.accent.softBg,
              shape: "circle",
            }}
          >
            <Image
              systemName={isPaused ? "play.fill" : "pause.fill"}
              font={11}
              fontWeight="bold"
              foregroundStyle={isPaused ? "white" : !canPause ? "tertiaryLabel" : "systemBlue"}
            />
          </ZStack>
        </Button>
      ) : null}

      {!isDone && onCancel ? (
        <Button
          buttonStyle="plain"
          disabled={isCancelling}
          action={onCancel}
          accessibilityLabel="取消任务"
        >
          <ZStack
            frame={{ width: 30, height: 30 }}
            background={{
              style: TONE_PALETTE.danger.softBg,
              shape: "circle",
            }}
          >
            <Image systemName="xmark" font={11} fontWeight="bold" foregroundStyle="systemRed" />
          </ZStack>
        </Button>
      ) : (
        <Text
          font="subheadline"
          fontWeight="bold"
          fontDesign="rounded"
          monospacedDigit
          foregroundStyle={accentFg}
        >
          {task.overallPct}%
        </Text>
      )}
    </HStack>
  );
}

/**
 * 内联反馈提示条（自动识别错误 / 成功 / 进行中语义，杜绝裸字符图标）。
 */
export function InlineFeedbackBar({
  message,
  isError = false,
}: {
  message: string;
  isError?: boolean;
}) {
  const clean = message.replace(/^[✓✗●]\s*/, "");
  const isSuccess = !isError && (message.startsWith("✓") || message.includes("成功") || message.includes("已"));
  const tone: SemanticTone = isError ? "danger" : isSuccess ? "success" : "accent";
  const icon = isError
    ? "exclamationmark.circle.fill"
    : isSuccess
      ? "checkmark.circle.fill"
      : "info.circle.fill";
  const pal = TONE_PALETTE[tone];

  return (
    <HStack
      spacing={8}
      padding={{ horizontal: 12, vertical: 9 }}
      frame={{ maxWidth: "infinity", alignment: "leading" }}
      background={{
        style: pal.softBg,
        shape: { type: "rect", cornerRadius: 10, style: "continuous" },
      }}
    >
      <Image systemName={icon} foregroundStyle={pal.fg} font="subheadline" />
      <Text font="caption" foregroundStyle="label" fixedSize={{ horizontal: false, vertical: true }}>
        {clean}
      </Text>
    </HStack>
  );
}

/**
 * Bento 统计小磁贴（用于「我的应用」与「设置」概览面板）。
 */
export function BentoMetricTile({
  title,
  value,
  subtitle,
  systemName,
  tone = "accent",
}: {
  title: string;
  value: string;
  subtitle?: string;
  systemName: string;
  tone?: SemanticTone;
}) {
  const pal = TONE_PALETTE[tone];
  return (
    <VStack
      alignment="leading"
      spacing={6}
      padding={{ horizontal: 12, vertical: 11 }}
      frame={{ maxWidth: "infinity", alignment: "leading" }}
      background={{
        style: "secondarySystemGroupedBackground",
        shape: { type: "rect", cornerRadius: 14, style: "continuous" },
      }}
    >
      <HStack spacing={6}>
        <Image systemName={systemName} foregroundStyle={pal.fg} font="caption" fontWeight="semibold" />
        <Text font="caption2" foregroundStyle="secondaryLabel" lineLimit={1}>
          {title}
        </Text>
      </HStack>
      <Text font="title3" fontWeight="bold" fontDesign="rounded" monospacedDigit lineLimit={1}>
        {value}
      </Text>
      {subtitle ? (
        <Text font="caption2" foregroundStyle="tertiaryLabel" lineLimit={1}>
          {subtitle}
        </Text>
      ) : null}
    </VStack>
  );
}

/**
 * 6 位数字配对码独立方格展示组件。
 */
export function PinCodeBoxes({ pin }: { pin: string }) {
  const chars = (pin || "------").padEnd(6, "-").slice(0, 6).split("");
  return (
    <HStack spacing={8} frame={{ maxWidth: "infinity" }}>
      {chars.map((ch, idx) => (
        <VStack
          key={idx}
          padding={{ vertical: 10 }}
          frame={{ maxWidth: "infinity" }}
          background={{
            style: TONE_PALETTE.accent.softBg,
            shape: { type: "rect", cornerRadius: 10, style: "continuous" },
          }}
        >
          <Text
            font="title2"
            fontWeight="bold"
            fontDesign="monospaced"
            monospacedDigit
            foregroundStyle="systemBlue"
          >
            {ch}
          </Text>
        </VStack>
      ))}
    </HStack>
  );
}
