// 可滚动半屏提示与确认浮层（避免多行配对/诊断引导在系统 Alert 中被截断）。

import {
  Button,
  Circle,
  Image,
  ScrollView,
  Spacer,
  Text,
  VStack,
  ZStack,
  type Color,
  type PresentationDetent,
} from "scripting";

export type MessageTone = "warning" | "info";

interface MessageSheetProps {
  message: string;
  tone?: MessageTone;
  confirm?: { label: string; onConfirm: () => void };
  dismissLabel?: string;
  onDismiss: () => void;
}

function splitMessage(message: string): { headline: string; body: string } {
  const lines = message.split("\n");
  return { headline: lines[0].trim(), body: lines.slice(1).join("\n").trim() };
}

export function MessageSheet({
  message,
  tone = "info",
  confirm,
  dismissLabel,
  onDismiss,
}: MessageSheetProps) {
  const { headline, body } = splitMessage(message);
  const iconColors: Color[] =
    tone === "warning"
      ? ["rgba(255, 159, 10, 1)", "rgba(235, 110, 10, 1)"]
      : ["rgba(10, 132, 255, 1)", "rgba(0, 88, 218, 1)"];
  const icon = tone === "warning" ? "exclamationmark.triangle.fill" : "dot.radiowaves.left.and.right";
  const detents: PresentationDetent[] = body ? ["medium", "large"] : [0.34];

  return (
    <VStack
      spacing={16}
      padding={{ top: 28, bottom: 20, leading: 22, trailing: 22 }}
      frame={{ maxWidth: "infinity", maxHeight: "infinity" }}
      presentationDetents={detents}
      presentationDragIndicator="visible"
    >
      <ZStack frame={{ width: 60, height: 60 }}>
        <Circle
          fill={{ colors: iconColors, startPoint: "topLeading", endPoint: "bottomTrailing" }}
          frame={{ width: 60, height: 60 }}
        />
        <Image systemName={icon} foregroundStyle="white" font="title2" fontWeight="semibold" />
      </ZStack>

      <Text
        font="title3"
        fontWeight="bold"
        foregroundStyle="label"
        multilineTextAlignment="center"
        fixedSize={{ horizontal: false, vertical: true }}
      >
        {headline}
      </Text>

      {body ? (
        <ScrollView frame={{ maxWidth: "infinity", maxHeight: "infinity" }}>
          <Text
            font="subheadline"
            foregroundStyle="secondaryLabel"
            lineSpacing={4}
            multilineTextAlignment="leading"
            padding={{ horizontal: 4 }}
            frame={{ maxWidth: "infinity", alignment: "leading" }}
          >
            {body}
          </Text>
        </ScrollView>
      ) : (
        <Spacer />
      )}

      {confirm ? (
        <Button action={confirm.onConfirm} buttonStyle="plain" frame={{ maxWidth: "infinity" }}>
          <Text
            font="body"
            fontWeight="bold"
            foregroundStyle="white"
            frame={{ maxWidth: "infinity" }}
            padding={{ vertical: 13 }}
            multilineTextAlignment="center"
            background={{
              style: "systemBlue",
              shape: { type: "rect", cornerRadius: 14, style: "continuous" },
            }}
          >
            {confirm.label}
          </Text>
        </Button>
      ) : null}

      <Button action={onDismiss} buttonStyle="plain" frame={{ maxWidth: "infinity" }}>
        {confirm ? (
          <Text font="subheadline" fontWeight="medium" foregroundStyle="secondaryLabel" padding={{ vertical: 8 }}>
            {dismissLabel ?? "取消"}
          </Text>
        ) : (
          <Text
            font="body"
            fontWeight="bold"
            foregroundStyle="white"
            frame={{ maxWidth: "infinity" }}
            padding={{ vertical: 13 }}
            multilineTextAlignment="center"
            background={{
              style: "systemBlue",
              shape: { type: "rect", cornerRadius: 14, style: "continuous" },
            }}
          >
            {dismissLabel ?? "知道了"}
          </Text>
        )}
      </Button>
    </VStack>
  );
}
