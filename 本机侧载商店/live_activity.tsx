// 锁屏与灵动岛实时活动卡片（单脚本仅注册一个 LiveActivity）：
// 在本机自配对期间展示高辨识度 6 位 PIN 码与系统设置操作路径，方便切到「设置」输码时随时查看。

import {
  HStack,
  Image,
  LiveActivity,
  LiveActivityUI,
  LiveActivityUIExpandedBottom,
  LiveActivityUIExpandedCenter,
  LiveActivityUIExpandedLeading,
  RoundedRectangle,
  Spacer,
  Text,
  VStack,
  ZStack,
  type LiveActivityUIBuilder,
} from "scripting";

export interface LocalStoreActivityState {
  pin: string;
  subtitle?: string;
}

function formatSpacedPin(raw: string): string {
  const clean = (raw || "------").padEnd(6, "-").slice(0, 6);
  return `${clean.slice(0, 3)} ${clean.slice(3, 6)}`;
}

const activityBuilder: LiveActivityUIBuilder<LocalStoreActivityState> = (state) => {
  const spacedPin = formatSpacedPin(state.pin);
  const sub =
    state.subtitle || "设置 → 隐私与安全性 → 开发者 → 配对 → Scripting LocalStore";

  return (
    <LiveActivityUI
      content={
        <VStack
          alignment="leading"
          spacing={8}
          padding={{ vertical: 14, leading: 16, trailing: 16 }}
          activityBackgroundTint={{ light: "clear", dark: "clear" }}
        >
          <HStack spacing={12}>
            <ZStack frame={{ width: 38, height: 38 }}>
              <RoundedRectangle
                cornerRadius={10}
                style="continuous"
                fill="systemBlue"
                frame={{ width: 38, height: 38 }}
              />
              <Image
                systemName="dot.radiowaves.left.and.right"
                foregroundStyle="white"
                font="body"
                fontWeight="semibold"
              />
            </ZStack>
            <VStack alignment="leading" spacing={2}>
              <Text font="caption2" foregroundStyle="secondaryLabel">
                本机配对 6 位验证码
              </Text>
              <Text
                font="title2"
                fontWeight="bold"
                fontDesign="monospaced"
                monospacedDigit
                foregroundStyle="systemBlue"
              >
                {spacedPin}
              </Text>
            </VStack>
            <Spacer />
          </HStack>
          <Text font="caption2" foregroundStyle="secondaryLabel">
            {sub}
          </Text>
        </VStack>
      }
      compactLeading={
        <Image systemName="dot.radiowaves.left.and.right" foregroundStyle="systemBlue" />
      }
      compactTrailing={
        <Text
          font="caption2"
          fontWeight="bold"
          fontDesign="monospaced"
          monospacedDigit
          foregroundStyle="systemBlue"
        >
          {state.pin || "------"}
        </Text>
      }
      minimal={<Image systemName="dot.radiowaves.left.and.right" foregroundStyle="systemBlue" />}
    >
      <LiveActivityUIExpandedLeading>
        <Image
          systemName="dot.radiowaves.left.and.right"
          foregroundStyle="systemBlue"
          font="title2"
        />
      </LiveActivityUIExpandedLeading>
      <LiveActivityUIExpandedCenter>
        <VStack alignment="leading" spacing={2}>
          <Text font="caption2" foregroundStyle="secondaryLabel">
            本机配对 6 位验证码
          </Text>
          <Text
            font="title3"
            fontWeight="bold"
            fontDesign="monospaced"
            monospacedDigit
            foregroundStyle="systemBlue"
          >
            {spacedPin}
          </Text>
        </VStack>
      </LiveActivityUIExpandedCenter>
      <LiveActivityUIExpandedBottom>
        <Text font="caption2" foregroundStyle="secondaryLabel">
          {sub}
        </Text>
      </LiveActivityUIExpandedBottom>
    </LiveActivityUI>
  );
};

export const LocalStoreLiveActivity = LiveActivity.register("LocalStorePairing", activityBuilder);
