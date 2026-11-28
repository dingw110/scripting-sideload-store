// 商店首页（精选横幅 / 原生导航搜索 / 横向分类胶囊 / 本地导入 IPA / 应用详情与签名配置抽屉）。

import {
  Button,
  ContentUnavailableView,
  HStack,
  Image,
  List,
  NavigationStack,
  Picker,
  ScrollView,
  Section,
  Spacer,
  Text,
  TextField,
  Toggle,
  useEffect,
  useState,
  VStack,
  ZStack,
} from "scripting";
import { countBundleExtensions, peekIpaFile } from "../sign/bundle";
import { fetchRemoteZipEntryNames } from "../sign/zip_stream";
import {
  importUserIpaFile,
  type StoreApp,
  type StoreVersion,
} from "../store/catalog";
import {
  appTakesLiveContainerCert,
  buildLiveContainerInstallUrl,
  installStoreOrLocalApp,
  loadStoreSettings,
  openInLiveContainer,
  openInstalledAppOnDevice,
  saveUserCustomIcon,
  sendCurrentCertificateToLiveContainer,
  validateCustomAppIdInput,
  type InstalledAppRecord,
  type SigningUserOptions,
} from "../store/installer";
import { formatByteSize } from "../store/paths";
import type { TaskController } from "../utils/task_control";
import { askUserChoice } from "../utils/ui_dialogs";
import {
  AppIconView,
  formatCompactVersion,
  formatVersionTag,
  InlineFeedbackBar,
  SettingsIconBadge,
  StatusPill,
  StoreGetPill,
  TaskProgressBanner,
  TONE_PALETTE,
  type ActiveTaskMeta,
  type ActiveTaskState,
} from "./ui_kit";

interface FeaturedPageProps {
  catalog: StoreApp[];
  installed: InstalledAppRecord[];
  loadingCatalog: boolean;
  hasPairing: boolean;
  hasAccount: boolean;
  activeTask: ActiveTaskState | null;
  onTogglePauseTask?: () => void;
  onCancelTask?: () => void;
  onOpenPairing: () => void;
  onOpenAccount: () => void;
  onRefreshCatalog: () => void;
  onRunTask: (
    work: (report: (stage: string, pct: number) => void, ctrl: TaskController) => Promise<void>,
    meta?: ActiveTaskMeta
  ) => Promise<void>;
  onInstalledChanged: () => void;
}

interface AppInstallSheetProps {
  app: StoreApp;
  installed: InstalledAppRecord[];
  localIpaPath?: string;
  onClose: () => void;
  onStartInstall: (
    version: StoreVersion,
    options: SigningUserOptions,
    existing?: InstalledAppRecord
  ) => void;
}

function AppInstallSheet({
  app,
  installed,
  localIpaPath,
  onClose,
  onStartInstall,
}: AppInstallSheetProps) {
  const defaults = loadStoreSettings();
  const [versionIdx, setVersionIdx] = useState("0");
  const [removeExtensions, setRemoveExtensions] = useState(defaults.defaultRemoveExtensions);
  const [increasedMemory, setIncreasedMemory] = useState(defaults.defaultIncreasedMemory);
  const [customIconFile, setCustomIconFile] = useState("");
  const [customIconLabel, setCustomIconLabel] = useState("保持原版图标");
  const [customAppIdInput, setCustomAppIdInput] = useState("");
  const [extInfo, setExtInfo] = useState<{ extensions: number; removable: number } | null>(null);
  const [sheetTip, setSheetTip] = useState("");

  const selectedVersion = app.versions[parseInt(versionIdx, 10) || 0] ?? app.versions[0];
  const existingRecord = installed.find((r) => r.originalId === app.bundleId);
  const isPaidTeam = defaults.selectedTeamFree === false;

  useEffect(() => {
    let cancelled = false;
    setExtInfo(null);
    if (localIpaPath) {
      void peekIpaFile(localIpaPath)
        .then((peek) => {
          if (!cancelled) {
            setExtInfo({ extensions: peek.extensions, removable: peek.removable });
          }
        })
        .catch(() => undefined);
      return () => {
        cancelled = true;
      };
    }
    if (selectedVersion?.url?.startsWith("https://")) {
      void fetchRemoteZipEntryNames(selectedVersion.url)
        .then((names) => {
          if (!cancelled) setExtInfo(countBundleExtensions(names));
        })
        .catch(() => undefined);
    }
    return () => {
      cancelled = true;
    };
  }, [versionIdx, localIpaPath]);

  async function handlePickCustomIcon() {
    try {
      const files = await DocumentPicker.pickFiles({
        types: ["public.image", "public.png", "public.jpeg"],
      });
      if (!files || files.length === 0) return;
      const bytes = FileManager.readAsBytesSync(files[0]);
      const savedName = saveUserCustomIcon(bytes);
      setCustomIconFile(savedName);
      setCustomIconLabel(`已选自定义图标`);
      setSheetTip("");
    } catch (err) {
      setSheetTip(`图标读取失败：${err instanceof Error ? err.message : String(err)}`);
    }
  }

  function handleConfirmInstall() {
    let reuseMainAppId: string | undefined;
    if (customAppIdInput.trim()) {
      const teamId = loadStoreSettings().selectedTeamId;
      try {
        reuseMainAppId = teamId
          ? validateCustomAppIdInput(customAppIdInput, teamId)
          : customAppIdInput.trim();
      } catch (err) {
        setSheetTip(err instanceof Error ? err.message : String(err));
        return;
      }
    }
    onStartInstall(
      selectedVersion,
      {
        removeExtensions,
        increasedMemory,
        customIconFile,
        reuseMainAppId,
      },
      existingRecord
    );
  }

  async function handleSendToLiveContainer() {
    if (!selectedVersion?.url?.startsWith("http")) {
      setSheetTip("仅网络源地址可直接通过 URL Scheme 发送到 LiveContainer");
      return;
    }
    try {
      await openInLiveContainer(buildLiveContainerInstallUrl(selectedVersion.url));
      onClose();
    } catch (err) {
      setSheetTip(err instanceof Error ? err.message : String(err));
    }
  }

  const neededIds =
    extInfo !== null
      ? removeExtensions
        ? 1 + Math.max(0, extInfo.extensions - extInfo.removable)
        : 1 + extInfo.extensions
      : null;

  return (
    <NavigationStack>
      <List
        navigationTitle="安装配置"
        navigationBarTitleDisplayMode="inline"
        listStyle="insetGroup"
        toolbar={{
          cancellationAction: <Button title="取消" action={onClose} />,
          confirmationAction: (
            <Button
              title={existingRecord ? "更新" : "安装"}
              action={handleConfirmInstall}
            />
          ),
        }}
      >
        <Section>
          <VStack alignment="leading" spacing={14} padding={{ vertical: 6 }}>
            <HStack spacing={14}>
              <AppIconView iconUrl={app.icon} name={app.name} size={64} />
              <VStack alignment="leading" spacing={4}>
                <Text font="title3" fontWeight="bold" foregroundStyle="label" lineLimit={2}>
                  {app.name}
                </Text>
                <Text font="subheadline" foregroundStyle="secondaryLabel" lineLimit={1}>
                  {app.developer || "开源开发者"}
                </Text>
                <Text font="caption2" fontDesign="monospaced" foregroundStyle="tertiaryLabel" lineLimit={1}>
                  {app.bundleId}
                </Text>
              </VStack>
            </HStack>

            <ScrollView axes="horizontal" scrollIndicator="hidden">
              <HStack spacing={6}>
                {selectedVersion?.version ? (
                  <StatusPill
                    label={formatVersionTag(selectedVersion.version)}
                    systemImage="tag.fill"
                    tone="accent"
                  />
                ) : null}
                {selectedVersion?.size ? (
                  <StatusPill
                    label={formatByteSize(selectedVersion.size)}
                    systemImage="internaldrive"
                    tone="neutral"
                  />
                ) : null}
                {selectedVersion?.minOs ? (
                  <StatusPill
                    label={`iOS ${selectedVersion.minOs}+`}
                    systemImage="iphone"
                    tone="neutral"
                  />
                ) : null}
                {neededIds !== null ? (
                  isPaidTeam ? (
                    <StatusPill
                      label={neededIds > 1 ? `含 ${neededIds - 1} 个扩展 · 免配额` : "付费团队 · 免配额"}
                      systemImage="checkmark.seal.fill"
                      tone="success"
                    />
                  ) : (
                    <StatusPill
                      label={`占用 ${neededIds} 个 App ID`}
                      systemImage="number.square.fill"
                      tone={neededIds > 1 ? "warning" : "success"}
                    />
                  )
                ) : null}
                {existingRecord ? (
                  <StatusPill label="本机已装" systemImage="checkmark.seal.fill" tone="teal" />
                ) : null}
              </HStack>
            </ScrollView>

            {app.subtitle ? (
              <Text font="subheadline" foregroundStyle="secondaryLabel">
                {app.subtitle}
              </Text>
            ) : null}

            <VStack spacing={8}>
              <Button action={handleConfirmInstall} buttonStyle="plain" frame={{ maxWidth: "infinity" }}>
                <HStack
                  spacing={8}
                  padding={{ vertical: 12 }}
                  frame={{ maxWidth: "infinity" }}
                  background={{
                    style: "systemBlue",
                    shape: { type: "rect", cornerRadius: 12, style: "continuous" },
                  }}
                >
                  <Image
                    systemName={existingRecord ? "arrow.triangle.2.circlepath" : "arrow.down.app.fill"}
                    foregroundStyle="white"
                    font="subheadline"
                    fontWeight="semibold"
                  />
                  <Text font="subheadline" fontWeight="bold" foregroundStyle="white">
                    {existingRecord ? "重签名并覆盖更新到本机" : "签名并安装到本机"}
                  </Text>
                </HStack>
              </Button>

              {existingRecord ? (
                <Button
                  action={() => {
                    const targetId = existingRecord.bundleId;
                    onClose();
                    void openInstalledAppOnDevice(targetId).catch((err) => {
                      void Dialog.alert({
                        title: "无法打开应用",
                        message: err instanceof Error ? err.message : String(err),
                      });
                    });
                  }}
                  buttonStyle="plain"
                  frame={{ maxWidth: "infinity" }}
                >
                  <HStack
                    spacing={8}
                    padding={{ vertical: 10 }}
                    frame={{ maxWidth: "infinity" }}
                    background={{
                      style: TONE_PALETTE.teal.softBg,
                      shape: { type: "rect", cornerRadius: 12, style: "continuous" },
                    }}
                  >
                    <Image
                      systemName="arrow.up.forward.app.fill"
                      foregroundStyle="systemTeal"
                      font="caption"
                      fontWeight="semibold"
                    />
                    <Text font="caption" fontWeight="semibold" foregroundStyle="systemTeal">
                      直接打开已安装应用
                    </Text>
                  </HStack>
                </Button>
              ) : null}

              {selectedVersion?.url?.startsWith("http") &&
              !app.bundleId.toLowerCase().includes("livecontainer") ? (
                <Button
                  action={() => void handleSendToLiveContainer()}
                  buttonStyle="plain"
                  frame={{ maxWidth: "infinity" }}
                >
                  <HStack
                    spacing={8}
                    padding={{ vertical: 10 }}
                    frame={{ maxWidth: "infinity" }}
                    background={{
                      style: TONE_PALETTE.indigo.softBg,
                      shape: { type: "rect", cornerRadius: 12, style: "continuous" },
                    }}
                  >
                    <Image
                      systemName="shippingbox.fill"
                      foregroundStyle="systemIndigo"
                      font="caption"
                      fontWeight="semibold"
                    />
                    <Text font="caption" fontWeight="semibold" foregroundStyle="systemIndigo">
                      {isPaidTeam
                        ? "发送到 LiveContainer 免重签运行"
                        : "发送到 LiveContainer 安装（免占 3 应用槽位）"}
                    </Text>
                  </HStack>
                </Button>
              ) : null}
            </VStack>

            {sheetTip ? <InlineFeedbackBar message={sheetTip} isError /> : null}
          </VStack>
        </Section>

        {app.screenshots.length > 0 ? (
          <Section header={<Text>界面预览</Text>}>
            <ScrollView axes="horizontal" scrollIndicator="hidden">
              <HStack spacing={10} padding={{ vertical: 4 }}>
                {app.screenshots.slice(0, 8).map((shotUrl, idx) => (
                  <ZStack
                    key={`${shotUrl}-${idx}`}
                    frame={{ width: 148, height: 268 }}
                    clipShape={{ type: "rect", cornerRadius: 14, style: "continuous" }}
                    border={{
                      style: { light: "rgba(0,0,0,0.08)", dark: "rgba(255,255,255,0.10)" },
                      width: 0.5,
                    }}
                  >
                    <Image
                      imageUrl={shotUrl}
                      resizable={true}
                      scaleToFill
                      frame={{ width: 148, height: 268 }}
                    />
                  </ZStack>
                ))}
              </HStack>
            </ScrollView>
          </Section>
        ) : null}

        <Section
          header={<Text>版本与来源通道</Text>}
          footer={
            selectedVersion?.warning ? (
              <Text font="caption2" foregroundStyle="systemOrange">
                {selectedVersion.warning}
              </Text>
            ) : undefined
          }
        >
          {app.versions.length > 1 ? (
            <Picker title="发布通道" value={versionIdx} onChanged={setVersionIdx}>
              {app.versions.map((v, i) => (
                <Text key={`${v.sourceUrl}|${v.channel}|${i}`} tag={String(i)}>
                  {`${v.source}${v.channel ? ` · ${v.channel}` : ""} (${v.version})`}
                </Text>
              ))}
            </Picker>
          ) : (
            <HStack spacing={10}>
              <SettingsIconBadge systemName="cube.box.fill" tint="systemBlue" size={28} />
              <Text>当前版本</Text>
              <Spacer />
              <Text font="subheadline" foregroundStyle="secondaryLabel">
                {selectedVersion?.version || "未知"}
              </Text>
            </HStack>
          )}
        </Section>

        <Section
          header={<Text>重签名与能力选项</Text>}
          footer={
            <Text font="caption2" foregroundStyle="tertiaryLabel">
              {isPaidTeam
                ? "当前使用付费开发者团队，不受每周 10 个 App ID、3 应用上限与 7 天过期限制；按需开启「移除应用扩展」可精简包体，扩展内存上限适合模拟器与大型游戏。"
                : "免费个人账号每 7 天最多注册 10 个 App ID；开启「移除应用扩展」可省去小组件与通知扩展占用的配额。扩展内存上限适合模拟器与大型游戏。"}
            </Text>
          }
        >
          <HStack spacing={10}>
            <SettingsIconBadge systemName="puzzlepiece.extension.fill" tint="systemOrange" size={28} />
            <Toggle
              title="移除应用扩展 (PlugIns)"
              value={removeExtensions}
              onChanged={setRemoveExtensions}
            />
          </HStack>
          <HStack spacing={10}>
            <SettingsIconBadge systemName="memorychip.fill" tint="systemIndigo" size={28} />
            <Toggle
              title="扩展内存上限 (Increased Memory)"
              value={increasedMemory}
              onChanged={setIncreasedMemory}
            />
          </HStack>
          <Button action={() => void handlePickCustomIcon()}>
            <HStack spacing={10}>
              <SettingsIconBadge systemName="photo.badge.plus" tint="systemTeal" size={28} />
              <Text foregroundStyle="label">自定义桌面图标</Text>
              <Spacer />
              <Text font="caption" foregroundStyle={customIconFile ? "systemTeal" : "secondaryLabel"}>
                {customIconLabel}
              </Text>
            </HStack>
          </Button>
          {customIconFile ? (
            <Button
              title="恢复应用原版图标"
              action={() => {
                setCustomIconFile("");
                setCustomIconLabel("保持原版图标");
              }}
            />
          ) : null}
          <VStack alignment="leading" spacing={4} padding={{ vertical: 2 }}>
            <Text font="caption" foregroundStyle="secondaryLabel">
              指定或复用主 App ID（选填）
            </Text>
            <TextField
              title="留空则自动使用应用默认标识"
              value={customAppIdInput}
              onChanged={setCustomAppIdInput}
            />
          </VStack>
        </Section>

        {selectedVersion?.notes || app.description ? (
          <Section header={<Text>版本说明</Text>}>
            <Text font="caption" foregroundStyle="secondaryLabel" lineSpacing={3}>
              {selectedVersion?.notes || app.description}
            </Text>
          </Section>
        ) : null}
      </List>
    </NavigationStack>
  );
}

const CATEGORIES: ReadonlyArray<{ id: string; label: string; icon: string }> = [
  { id: "all", label: "全部", icon: "square.grid.2x2.fill" },
  { id: "recommended", label: "精选", icon: "sparkles" },
  { id: "utilities", label: "工具", icon: "wrench.and.screwdriver.fill" },
  { id: "stores", label: "容器与商店", icon: "shippingbox.fill" },
  { id: "games", label: "模拟器与游戏", icon: "gamecontroller.fill" },
];

export function FeaturedPage({
  catalog,
  installed,
  loadingCatalog,
  hasPairing,
  hasAccount,
  activeTask,
  onTogglePauseTask,
  onCancelTask,
  onOpenPairing,
  onOpenAccount,
  onRefreshCatalog,
  onRunTask,
  onInstalledChanged,
}: FeaturedPageProps) {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("all");
  const [selectedApp, setSelectedApp] = useState<{
    app: StoreApp;
    localIpaPath?: string;
  } | null>(null);

  const installedIds = new Set(installed.map((r) => r.originalId));

  async function handleImportLocalIpa() {
    try {
      const files = await DocumentPicker.pickFiles({
        types: ["public.zip-archive", "public.data", "public.item"],
      });
      if (!files || files.length === 0) return;
      const imported = await importUserIpaFile(files[0]);
      setSelectedApp({ app: imported.app, localIpaPath: imported.ipaPath });
    } catch (err) {
      await Dialog.alert({
        title: "读取 IPA 失败",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  function startInstallFlow(
    targetApp: StoreApp,
    localIpaPath: string | undefined,
    version: StoreVersion,
    options: SigningUserOptions,
    existing?: InstalledAppRecord
  ) {
    setSelectedApp(null);
    if (!hasPairing) {
      onOpenPairing();
      return;
    }
    if (!hasAccount) {
      onOpenAccount();
      return;
    }

    void onRunTask(
      async (report, ctrl) => {
        const installed = await installStoreOrLocalApp({
          app: targetApp,
          version,
          localIpaPath,
          options,
          existingRecord: existing,
          askChoice: askUserChoice,
          onProgress: report,
          ctrl,
        });
        onInstalledChanged();
        if (appTakesLiveContainerCert(installed.kind)) {
          const syncNow = await Dialog.confirm({
            title: "LiveContainer 安装完成",
            message:
              "iOS 26+ 要求 LiveContainer 导入本机签名证书以启用免 JIT（JITLess）模式。\n\n若你已在「设置 → 通用 → VPN 与设备管理」信任过当前开发者证书，点「立即导入」即可一键配置；若尚未信任，请先去系统设置点信任，再回「我的应用」点「激活免 JIT」。",
            confirmLabel: "立即导入证书",
            cancelLabel: "稍后在我的应用导入",
          });
          if (syncNow) {
            await sendCurrentCertificateToLiveContainer(askUserChoice);
            onInstalledChanged();
          }
        } else {
          await Dialog.alert({
            title: "安装完成",
            message: `「${installed.name}」(${installed.version}) 已签名安装到本机！`,
            buttonLabel: "好",
          });
        }
      },
      {
        appName: targetApp.name,
        iconUrl: targetApp.icon,
        mode: "install",
      }
    );
  }

  const q = query.trim().toLowerCase();
  const spotlightApps = catalog.filter((a) => a.recommended || a.featured).slice(0, 6);
  const filtered = catalog.filter((app) => {
    if (category === "recommended" && !app.recommended && !app.featured) return false;
    if (
      category !== "all" &&
      category !== "recommended" &&
      !app.category.includes(category)
    ) {
      return false;
    }
    if (!q) return true;
    return (
      app.name.toLowerCase().includes(q) ||
      app.bundleId.toLowerCase().includes(q) ||
      app.subtitle.toLowerCase().includes(q) ||
      app.developer.toLowerCase().includes(q)
    );
  });

  const showSpotlight = category === "all" && !q && spotlightApps.length > 0;

  return (
    <NavigationStack>
      <List
        navigationTitle="探索商店"
        listStyle="insetGroup"
        searchable={{
          value: query,
          onChanged: setQuery,
          prompt: "搜索应用、开发者或 Bundle ID",
        }}
        refreshable={async () => {
          onRefreshCatalog();
        }}
        toolbar={{
          primaryAction: (
            <HStack spacing={14}>
              <Button action={() => void handleImportLocalIpa()} accessibilityLabel="导入本地 IPA">
                <Image systemName="doc.badge.plus" />
              </Button>
              <Button
                action={onRefreshCatalog}
                disabled={loadingCatalog}
                accessibilityLabel="刷新商店目录"
              >
                <Image systemName="arrow.clockwise" />
              </Button>
            </HStack>
          ),
        }}
        sheet={{
          isPresented: selectedApp !== null,
          onChanged: (open: boolean) => {
            if (!open) setSelectedApp(null);
          },
          content: selectedApp ? (
            <AppInstallSheet
              app={selectedApp.app}
              installed={installed}
              localIpaPath={selectedApp.localIpaPath}
              onClose={() => setSelectedApp(null)}
              onStartInstall={(ver, opts, existing) =>
                startInstallFlow(selectedApp.app, selectedApp.localIpaPath, ver, opts, existing)
              }
            />
          ) : (
            <VStack />
          ),
        }}
      >
        {activeTask ? (
          <Section
            listRowInsets={{ top: 4, bottom: 8, leading: 0, trailing: 0 }}
            listRowBackground={<VStack />}
          >
            <TaskProgressBanner
              task={activeTask}
              onTogglePause={onTogglePauseTask}
              onCancel={onCancelTask}
            />
          </Section>
        ) : null}

        {!hasPairing || !hasAccount ? (
          <Section
            header={<Text>快速就绪向导</Text>}
            footer={
              <Text font="caption2" foregroundStyle="tertiaryLabel">
                全流程在本机完成：Apple ID 密码仅用于单次零知识验证，绝不保存或上传。
              </Text>
            }
          >
            <Button action={onOpenPairing}>
              <HStack spacing={12} padding={{ vertical: 4 }}>
                <SettingsIconBadge
                  systemName={hasPairing ? "checkmark.shield.fill" : "link"}
                  tint={hasPairing ? "systemGreen" : "systemOrange"}
                  size={32}
                />
                <VStack alignment="leading" spacing={2}>
                  <Text font="subheadline" fontWeight="semibold" foregroundStyle="label">
                    1. 本机配对连接
                  </Text>
                  <Text font="caption2" foregroundStyle="secondaryLabel">
                    {hasPairing ? "已就绪 · 点击可查看或切换" : "支持直接复用已配对记录或 PIN 自配对"}
                  </Text>
                </VStack>
                <Spacer />
                <StatusPill
                  label={hasPairing ? "已就绪" : "去配置"}
                  tone={hasPairing ? "success" : "warning"}
                />
              </HStack>
            </Button>

            <Button action={onOpenAccount}>
              <HStack spacing={12} padding={{ vertical: 4 }}>
                <SettingsIconBadge
                  systemName={hasAccount ? "person.crop.circle.badge.checkmark" : "person.fill"}
                  tint={hasAccount ? "systemGreen" : "systemBlue"}
                  size={32}
                />
                <VStack alignment="leading" spacing={2}>
                  <Text font="subheadline" fontWeight="semibold" foregroundStyle="label">
                    2. 登录 Apple 账号
                  </Text>
                  <Text font="caption2" foregroundStyle="secondaryLabel">
                    {hasAccount ? "已登录 · 点击可管理证书" : "免费个人 Apple ID 即可申请签名证书"}
                  </Text>
                </VStack>
                <Spacer />
                <StatusPill
                  label={hasAccount ? "已登录" : "去登录"}
                  tone={hasAccount ? "success" : "accent"}
                />
              </HStack>
            </Button>
          </Section>
        ) : null}

        <Section>
          <ScrollView axes="horizontal" scrollIndicator="hidden">
            <HStack spacing={8} padding={{ vertical: 4 }}>
              {CATEGORIES.map((cat) => {
                const active = category === cat.id;
                return (
                  <Button
                    key={cat.id}
                    buttonStyle="plain"
                    action={() => setCategory(cat.id)}
                  >
                    <HStack
                      spacing={5}
                      padding={{ horizontal: 13, vertical: 7 }}
                      background={{
                        style: active ? "systemBlue" : TONE_PALETTE.neutral.softBg,
                        shape: "capsule",
                      }}
                    >
                      <Image
                        systemName={cat.icon}
                        font={12}
                        fontWeight="semibold"
                        foregroundStyle={active ? "white" : "secondaryLabel"}
                      />
                      <Text
                        font="caption"
                        fontWeight="semibold"
                        foregroundStyle={active ? "white" : "label"}
                      >
                        {cat.label}
                      </Text>
                    </HStack>
                  </Button>
                );
              })}
            </HStack>
          </ScrollView>

          <Button action={() => void handleImportLocalIpa()}>
            <HStack spacing={12} padding={{ vertical: 3 }}>
              <SettingsIconBadge systemName="doc.zipper" tint="systemIndigo" size={30} />
              <VStack alignment="leading" spacing={2}>
                <Text font="subheadline" fontWeight="medium" foregroundStyle="label">
                  从「文件」安装本地 IPA
                </Text>
                <Text font="caption2" foregroundStyle="secondaryLabel">
                  选择任意安装包本机重签名、改图标或转入 LiveContainer
                </Text>
              </VStack>
              <Spacer />
              <Image systemName="chevron.right" font="caption" foregroundStyle="tertiaryLabel" />
            </HStack>
          </Button>
        </Section>

        {showSpotlight ? (
          <Section
            header={<Text>精选必备</Text>}
            listRowInsets={{ top: 4, bottom: 8, leading: 0, trailing: 0 }}
            listRowBackground={<VStack />}
          >
            <ScrollView axes="horizontal" scrollIndicator="hidden">
              <HStack spacing={12} padding={{ vertical: 2, horizontal: 4 }}>
                {spotlightApps.map((app) => {
                  const firstVer = app.versions[0];
                  const isInstalled = installedIds.has(app.bundleId);
                  return (
                    <Button
                      key={`spot-${app.key}`}
                      buttonStyle="plain"
                      action={() => setSelectedApp({ app })}
                    >
                      <VStack
                        alignment="leading"
                        spacing={10}
                        padding={14}
                        frame={{ width: 232, alignment: "leading" }}
                        background={{
                          style: "secondarySystemGroupedBackground",
                          shape: { type: "rect", cornerRadius: 18, style: "continuous" },
                        }}
                      >
                        <HStack spacing={10}>
                          <AppIconView iconUrl={app.icon} name={app.name} size={50} />
                          <Spacer />
                          <VStack alignment="trailing" spacing={5}>
                            <StoreGetPill
                              label={isInstalled ? "已装" : "获取"}
                              tone={isInstalled ? "teal" : "accent"}
                            />
                            <Text font="caption2" foregroundStyle="tertiaryLabel" lineLimit={1}>
                              {formatCompactVersion(firstVer?.version)}
                            </Text>
                          </VStack>
                        </HStack>

                        <VStack alignment="leading" spacing={4}>
                          <HStack spacing={6}>
                            <Text font="subheadline" fontWeight="bold" foregroundStyle="label" lineLimit={1}>
                              {app.name}
                            </Text>
                            <StatusPill
                              label={app.recommended ? "首选" : "精选"}
                              systemImage="sparkles"
                              tone={app.recommended ? "success" : "accent"}
                            />
                          </HStack>
                          <Text
                            font="caption"
                            foregroundStyle="secondaryLabel"
                            lineLimit={{ min: 2, max: 2, reservesSpace: true }}
                          >
                            {app.subtitle || app.developer || app.bundleId}
                          </Text>
                        </VStack>
                      </VStack>
                    </Button>
                  );
                })}
              </HStack>
            </ScrollView>
          </Section>
        ) : null}

        <Section
          header={
            <HStack>
              <Text>
                {loadingCatalog && filtered.length === 0
                  ? "正在同步软件源…"
                  : `全部应用 (${filtered.length})`}
              </Text>
              <Spacer />
              {q || category !== "all" ? (
                <Button
                  title="重置筛选"
                  action={() => {
                    setQuery("");
                    setCategory("all");
                  }}
                />
              ) : null}
            </HStack>
          }
        >
          {filtered.length === 0 ? (
            <ContentUnavailableView
              title={loadingCatalog ? "正在拉取应用目录" : "未找到匹配应用"}
              systemImage={loadingCatalog ? "arrow.triangle.2.circlepath" : "magnifyingglass"}
              description={
                loadingCatalog
                  ? "正在同步精选列表与已启用的软件源，请稍候…"
                  : "尝试更换搜索关键词，或在「软件源」页面添加更多开源源"
              }
            />
          ) : (
            filtered.map((app) => {
              const firstVer = app.versions[0];
              const isInstalled = installedIds.has(app.bundleId);
              return (
                <Button key={app.key} buttonStyle="plain" action={() => setSelectedApp({ app })}>
                  <HStack spacing={12} padding={{ vertical: 5 }}>
                    <AppIconView iconUrl={app.icon} name={app.name} size={52} />
                    <VStack alignment="leading" spacing={3}>
                      <HStack spacing={6}>
                        <Text font="subheadline" fontWeight="semibold" foregroundStyle="label" lineLimit={1}>
                          {app.name}
                        </Text>
                        {app.recommended ? (
                          <StatusPill label="推荐" tone="success" />
                        ) : null}
                      </HStack>
                      <Text font="caption" foregroundStyle="secondaryLabel" lineLimit={1}>
                        {app.subtitle || app.developer || app.bundleId}
                      </Text>
                      <Text font="caption2" foregroundStyle="tertiaryLabel" lineLimit={1}>
                        {[
                          firstVer?.version,
                          firstVer?.size ? formatByteSize(firstVer.size) : "",
                          app.versions.length > 1
                            ? `${app.versions.length} 个通道`
                            : firstVer?.source,
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                      </Text>
                    </VStack>
                    <Spacer />
                    <StoreGetPill
                      label={isInstalled ? "已装" : "获取"}
                      tone={isInstalled ? "teal" : "accent"}
                    />
                  </HStack>
                </Button>
              );
            })
          )}
        </Section>
      </List>
    </NavigationStack>
  );
}
