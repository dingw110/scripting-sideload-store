// 软件源管理页（AltSources / SideStore 源）：
// - 支持手动输入或一键从剪贴板粘贴添加源
// - 展示源同步状态徽章，支持左滑快速移除
// - 内置开源推荐源一键订阅

import {
  Button,
  ContentUnavailableView,
  HStack,
  Image,
  List,
  NavigationStack,
  Section,
  Spacer,
  Text,
  TextField,
  useState,
  VStack,
} from "scripting";
import {
  getSuggestedSources,
  saveSources,
  type AltSourceEntry,
} from "../store/catalog";
import {
  InlineFeedbackBar,
  MiniTaskCapsule,
  SettingsIconBadge,
  StatusPill,
  StoreGetPill,
  type ActiveTaskState,
} from "./ui_kit";

interface SourcesPageProps {
  sources: AltSourceEntry[];
  busy: boolean;
  activeTask?: ActiveTaskState | null;
  onTapActiveTask?: () => void;
  onTogglePauseTask?: () => void;
  onCancelTask?: () => void;
  onSourcesChanged: (next: AltSourceEntry[]) => void;
  onRefreshCatalog: () => void;
}

export function SourcesPage({
  sources,
  busy,
  activeTask,
  onTapActiveTask,
  onTogglePauseTask,
  onCancelTask,
  onSourcesChanged,
  onRefreshCatalog,
}: SourcesPageProps) {
  const [newUrl, setNewUrl] = useState("");
  const [tip, setTip] = useState("");
  const [tipErr, setTipErr] = useState(false);

  function addSourceClean(rawUrl: string) {
    const clean = rawUrl.trim();
    if (!clean.startsWith("https://") && !clean.startsWith("http://")) {
      setTipErr(true);
      setTip("软件源地址需以 https:// 或 http:// 开头");
      return;
    }
    if (sources.some((s) => s.url === clean)) {
      setTipErr(true);
      setTip("该软件源已在已启用列表中");
      return;
    }
    const host = clean.replace(/^https?:\/\//, "").split("/")[0] || clean;
    const next = [...sources, { url: clean, name: host }];
    saveSources(next);
    onSourcesChanged(next);
    setNewUrl("");
    setTipErr(false);
    setTip("已添加软件源，正在同步应用目录…");
    onRefreshCatalog();
  }

  async function handlePasteAndAdd() {
    const clip = await Pasteboard.getString();
    if (!clip || !clip.trim()) {
      setTipErr(true);
      setTip("剪贴板为空，请先复制软件源 JSON 链接");
      return;
    }
    addSourceClean(clip);
  }

  function handleRemoveSource(url: string) {
    const next = sources.filter((s) => s.url !== url);
    saveSources(next);
    onSourcesChanged(next);
    onRefreshCatalog();
  }

  function handleAddSuggested(entry: AltSourceEntry) {
    const next = [...sources, entry];
    saveSources(next);
    onSourcesChanged(next);
    setTipErr(false);
    setTip(`已订阅「${entry.name}」`);
    onRefreshCatalog();
  }

  const suggested = getSuggestedSources(sources);

  return (
    <NavigationStack>
      <List
        navigationTitle="软件源"
        listStyle="insetGroup"
        refreshable={async () => {
          onRefreshCatalog();
        }}
        safeAreaInset={
          activeTask
            ? {
                bottom: {
                  content: (
                    <VStack padding={{ horizontal: 16, bottom: 8 }}>
                      <MiniTaskCapsule
                        task={activeTask}
                        onTap={onTapActiveTask}
                        onTogglePause={onTogglePauseTask}
                        onCancel={onCancelTask}
                      />
                    </VStack>
                  ),
                },
              }
            : undefined
        }
        toolbar={{
          primaryAction: (
            <Button
              disabled={busy}
              action={onRefreshCatalog}
              accessibilityLabel="刷新全部软件源"
            >
              <Image systemName="arrow.clockwise" />
            </Button>
          ),
        }}
      >
        <Section
          header={<Text>添加软件源</Text>}
          footer={
            <Text font="caption2" foregroundStyle="tertiaryLabel">
              兼容 AltStore / SideStore 标准 JSON 软件源格式。下拉列表即可重新同步所有源。
            </Text>
          }
        >
          <HStack spacing={10}>
            <SettingsIconBadge systemName="link.badge.plus" tint="systemBlue" size={28} />
            <TextField
              title="https://example.com/apps.json"
              value={newUrl}
              onChanged={setNewUrl}
              keyboardType="URL"
              autocorrectionDisabled
              textInputAutocapitalization="never"
            />
          </HStack>

          <HStack spacing={12}>
            <Button
              action={() => addSourceClean(newUrl)}
              buttonStyle="plain"
              frame={{ maxWidth: "infinity" }}
            >
              <HStack
                spacing={6}
                padding={{ vertical: 9 }}
                frame={{ maxWidth: "infinity" }}
                background={{
                  style: "systemBlue",
                  shape: { type: "rect", cornerRadius: 10, style: "continuous" },
                }}
              >
                <Image systemName="plus.circle.fill" foregroundStyle="white" font="caption" />
                <Text font="caption" fontWeight="bold" foregroundStyle="white">
                  添加输入地址
                </Text>
              </HStack>
            </Button>

            <Button action={() => void handlePasteAndAdd()} buttonStyle="plain">
              <HStack
                spacing={5}
                padding={{ horizontal: 14, vertical: 9 }}
                background={{
                  style: { light: "rgba(0,122,255,0.12)", dark: "rgba(10,132,255,0.22)" },
                  shape: { type: "rect", cornerRadius: 10, style: "continuous" },
                }}
              >
                <Image systemName="doc.on.clipboard" foregroundStyle="systemBlue" font="caption" />
                <Text font="caption" fontWeight="semibold" foregroundStyle="systemBlue">
                  粘贴添加
                </Text>
              </HStack>
            </Button>
          </HStack>

          {tip ? <InlineFeedbackBar message={tip} isError={tipErr} /> : null}
        </Section>

        <Section
          header={<Text>已启用软件源 ({sources.length})</Text>}
          footer={
            sources.length > 0 ? (
              <Text font="caption2" foregroundStyle="tertiaryLabel">
                向左滑动任意软件源可快速取消订阅。
              </Text>
            ) : undefined
          }
        >
          {sources.length === 0 ? (
            <ContentUnavailableView
              title="暂未订阅外部软件源"
              systemImage="globe"
              description="商店仍会展示精选开源应用，也可从下方一键订阅常用软件源"
            />
          ) : (
            sources.map((src) => {
              const hasErr = Boolean(src.error) && !busy;
              return (
                <HStack
                  key={src.url}
                  spacing={12}
                  padding={{ vertical: 4 }}
                  trailingSwipeActions={{
                    allowsFullSwipe: true,
                    actions: [
                      <Button
                        key="rm"
                        title="移除"
                        systemImage="trash"
                        role="destructive"
                        action={() => handleRemoveSource(src.url)}
                      />,
                    ],
                  }}
                >
                  <SettingsIconBadge
                    systemName={hasErr ? "exclamationmark.icloud.fill" : "globe"}
                    tint={hasErr ? "systemOrange" : "systemBlue"}
                    size={34}
                  />
                  <VStack alignment="leading" spacing={3}>
                    <HStack spacing={6}>
                      <Text font="subheadline" fontWeight="semibold" foregroundStyle="label" lineLimit={1}>
                        {src.name}
                      </Text>
                      <StatusPill
                        label={busy ? "同步中" : hasErr ? "缓存回退" : "正常"}
                        tone={busy ? "accent" : hasErr ? "warning" : "success"}
                      />
                    </HStack>
                    <Text
                      font="caption2"
                      fontDesign="monospaced"
                      foregroundStyle="tertiaryLabel"
                      lineLimit={1}
                    >
                      {src.url}
                    </Text>
                    {hasErr ? (
                      <Text font="caption2" foregroundStyle="systemOrange" lineLimit={2}>
                        上次拉取异常：{src.error}
                      </Text>
                    ) : null}
                  </VStack>
                  <Spacer />
                  <Button
                    action={() => handleRemoveSource(src.url)}
                    accessibilityLabel={`移除 ${src.name}`}
                  >
                    <Image systemName="minus.circle.fill" foregroundStyle="systemRed" />
                  </Button>
                </HStack>
              );
            })
          )}
        </Section>

        {suggested.length > 0 ? (
          <Section header={<Text>推荐开源软件源 ({suggested.length})</Text>}>
            {suggested.map((s) => (
              <HStack key={s.url} spacing={12} padding={{ vertical: 3 }}>
                <SettingsIconBadge systemName="sparkles.rectangle.stack.fill" tint="systemTeal" size={32} />
                <VStack alignment="leading" spacing={2}>
                  <Text font="subheadline" fontWeight="medium" foregroundStyle="label" lineLimit={1}>
                    {s.name}
                  </Text>
                  <Text
                    font="caption2"
                    fontDesign="monospaced"
                    foregroundStyle="tertiaryLabel"
                    lineLimit={1}
                  >
                    {s.url}
                  </Text>
                </VStack>
                <Spacer />
                <Button buttonStyle="plain" action={() => handleAddSuggested(s)}>
                  <StoreGetPill label="订阅" tone="teal" />
                </Button>
              </HStack>
            ))}
          </Section>
        ) : null}
      </List>
    </NavigationStack>
  );
}
