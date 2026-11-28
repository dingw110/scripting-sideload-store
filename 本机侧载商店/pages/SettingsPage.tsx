// 设置与诊断页：
// - 原生 iOS「设置」风格分组列表与彩色圆角图标徽章
// - 本机配对与 Apple 账号状态胶囊直达
// - 反射隧道模式配置（`auto` 自动检测外部反射绝不顶掉代理 / `builtIn` 内置反射 / `proxyApp` 仅用外部隧道）
// - 存储空间双栏统计与分项安全清理
// - 一键环境与开发者模式自检 + 脱敏日志导出

import {
  Button,
  HStack,
  Image,
  List,
  NavigationStack,
  Picker,
  Section,
  Spacer,
  Text,
  TextField,
  Toggle,
  useState,
  VStack,
} from "scripting";
import type { AppleAccount } from "../apple/gsa";
import { clearDebugLog, debugLogCount } from "../core/debug";
import type { PairingRecord } from "../core/pairing";
import {
  checkRuntimeApiSupport,
  validateReflectHost,
  type TunnelMode,
} from "../core/tunnel_session";
import { getDeviceBasicInfo } from "../device/services";
import {
  loadStoreSettings,
  saveStoreSettings,
  withDefaultTunnel,
  type StoreSettings,
} from "../store/installer";
import {
  clearStoredIpas,
  clearTemporaryCache,
  formatByteSize,
  getStorageBreakdown,
} from "../store/paths";
import { exportRedactedDebugLog } from "../utils/ui_dialogs";
import {
  applyRemoteHotUpdate,
  checkRemoteScriptUpdate,
  getCurrentStoreVersion,
  getOneTapImportUrl,
  GITHUB_REPO_URL,
  REMOTE_ZIP_URL,
} from "../utils/version";
import { MessageSheet } from "./MessageSheet";
import {
  BentoMetricTile,
  InlineFeedbackBar,
  MiniTaskCapsule,
  SettingsIconBadge,
  StatusPill,
  type ActiveTaskState,
} from "./ui_kit";

interface SettingsPageProps {
  pairing: PairingRecord | null;
  account: AppleAccount | null;
  activeTask?: ActiveTaskState | null;
  onTapActiveTask?: () => void;
  onTogglePauseTask?: () => void;
  onCancelTask?: () => void;
  onOpenPairing: () => void;
  onOpenAccount: () => void;
  onCloseScript?: () => void;
}

export function SettingsPage({
  pairing,
  account,
  activeTask,
  onTapActiveTask,
  onTogglePauseTask,
  onCancelTask,
  onOpenPairing,
  onOpenAccount,
  onCloseScript,
}: SettingsPageProps) {
  const [settings, setSettings] = useState<StoreSettings>(() => loadStoreSettings());
  const [hostDraft, setHostDraft] = useState(settings.reflectHost);
  const [breakdown, setBreakdown] = useState(() => getStorageBreakdown());
  const [diagMessage, setDiagMessage] = useState<string | null>(null);
  const [busyDiag, setBusyDiag] = useState(false);
  const [busyUpdate, setBusyUpdate] = useState(false);
  const [latestRemoteVer, setLatestRemoteVer] = useState<string | null>(null);
  const [hasRemoteUpdate, setHasRemoteUpdate] = useState(false);
  const [tip, setTip] = useState("");
  const [tipErr, setTipErr] = useState(false);

  const currentVersion = getCurrentStoreVersion();
  const apiSupport = checkRuntimeApiSupport();

  async function handleCheckScriptUpdate() {
    if (busyUpdate) return;
    setBusyUpdate(true);
    try {
      const res = await checkRemoteScriptUpdate();
      setLatestRemoteVer(res.latestVersion);
      setHasRemoteUpdate(res.hasUpdate);
      if (!res.hasUpdate) {
        setTipErr(false);
        setTip(`当前已是最新版本 v${res.currentVersion}（已开启每小时自动更新）`);
        return;
      }

      const changelogBlock = res.info.changelog
        ? `\n\n更新内容：\n${res.info.changelog}`
        : "";
      const choice = await Dialog.actionSheet({
        title: `发现新版本 v${res.latestVersion}`,
        message: `当前版本 v${res.currentVersion}${changelogBlock}`,
        cancelButton: true,
        actions: [
          { label: "立即静默热更新（推荐）" },
          { label: "通过 Scripting 导入器更新" },
          { label: "打开 GitHub 发布页" },
        ],
      });

      if (choice === 0) {
        setTipErr(false);
        setTip(`正在下载并校验 v${res.latestVersion} 更新包…`);
        await applyRemoteHotUpdate(res.info);
        setHasRemoteUpdate(false);
        setTip(`已更新至 v${res.latestVersion}，重开脚本即生效`);
        const reopenNow = await Dialog.confirm({
          title: `已升级至 v${res.latestVersion}`,
          message: "新版本脚本文件已校验写入完成（账号、证书与配对数据完整保留）。是否立即关闭当前页面，重新打开以加载新版本？",
          confirmLabel: "关闭并重开",
          cancelLabel: "稍后",
        });
        if (reopenNow && onCloseScript) {
          onCloseScript();
        }
      } else if (choice === 1) {
        await Safari.openURL(getOneTapImportUrl(res.info.downloadUrl));
      } else if (choice === 2) {
        await Safari.openURL(res.info.releaseUrl || GITHUB_REPO_URL);
      }
    } catch (err) {
      setTipErr(true);
      setTip(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyUpdate(false);
    }
  }

  async function handleShareRemoteLink() {
    const idx = await Dialog.actionSheet({
      title: "远程获取与开源仓库",
      message: "源码与最新版本已同步托管于 GitHub，新设备可通过链接直接远程导入并自动保持最新。",
      cancelButton: true,
      actions: [
        { label: "复制 Scripting 一键导入链接 (scripting://)" },
        { label: "复制远程安装包直链 (https://)" },
        { label: "打开 GitHub 开源仓库" },
      ],
    });
    if (idx === 0) {
      Pasteboard.setString(getOneTapImportUrl());
      setTipErr(false);
      setTip("已复制 Scripting 一键导入链接到剪贴板");
    } else if (idx === 1) {
      Pasteboard.setString(REMOTE_ZIP_URL);
      setTipErr(false);
      setTip("已复制远程安装包直链（可在 Scripting 从 URL 导入）");
    } else if (idx === 2) {
      await Safari.openURL(GITHUB_REPO_URL);
    }
  }

  function updateSetting(patch: Partial<StoreSettings>) {
    const next = saveStoreSettings(patch);
    setSettings(next);
  }

  function handleSaveHost() {
    try {
      const valid = validateReflectHost(hostDraft);
      updateSetting({ reflectHost: valid });
      setTipErr(false);
      setTip(`已保存反射地址 ${valid}`);
    } catch (err) {
      setTipErr(true);
      setTip(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleRunDiagnostics() {
    setBusyDiag(true);
    try {
      const lines: string[] = ["本机环境与通道诊断报告"];
      lines.push(
        `1. 运行接口支持：${
          apiSupport.supported ? "完整支持" : `缺少 ${apiSupport.missing.join(", ")}`
        }`
      );
      lines.push(`2. 本机配对记录：${pairing ? `已加载 (${pairing.identifier})` : "未配对"}`);
      lines.push(`3. Apple ID 会话：${account ? `已登录 (${account.email})` : "未登录"}`);
      lines.push(`4. 隧道策略：${settings.tunnelMode}（反射地址 ${settings.reflectHost}）`);

      if (apiSupport.supported && pairing) {
        const info = await withDefaultTunnel(async (tunnel) => {
          const services = await tunnel.listServices(false);
          const basic = await getDeviceBasicInfo(tunnel);
          return {
            source: tunnel.effectiveSource,
            serviceCount: services.size,
            basic,
          };
        });
        lines.push(`5. RSD 隧道连通：已建立（来源 ${info.source}，共 ${info.serviceCount} 项设备服务）`);
        lines.push(`6. 设备机型版本：${info.basic.deviceName} · iOS ${info.basic.productVersion} (${info.basic.buildVersion})`);
        lines.push(
          `7. 开发者模式状态：${
            info.basic.developerMode === true
              ? "已开启"
              : info.basic.developerMode === false
                ? "未开启（请前往系统设置开启后再安装）"
                : "未知"
          }`
        );
      }
      setDiagMessage(lines.join("\n"));
    } catch (err) {
      setDiagMessage(
        `通道自检未通过\n${err instanceof Error ? err.message : String(err)}\n\n` +
          "排查建议：\n• 确认设备已连接 Wi‑Fi（蜂窝移动网络无法建立无线调试连接）\n• 确认已开启「设置 → 隐私与安全性 → 开发者模式」\n• 若使用外部代理软件反射，请确认已配置 10.7.0.1 回环映射"
      );
    } finally {
      setBusyDiag(false);
    }
  }

  return (
    <NavigationStack>
      <List
        navigationTitle="设置"
        listStyle="insetGroup"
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
        toolbar={
          onCloseScript
            ? {
                cancellationAction: <Button title="关闭" action={onCloseScript} />,
              }
            : undefined
        }
        sheet={{
          isPresented: diagMessage !== null,
          onChanged: (open: boolean) => {
            if (!open) setDiagMessage(null);
          },
          content: diagMessage ? (
            <MessageSheet
              tone={diagMessage.startsWith("通道自检未通过") ? "warning" : "info"}
              message={diagMessage}
              onDismiss={() => setDiagMessage(null)}
            />
          ) : (
            <VStack />
          ),
        }}
      >
        {!apiSupport.supported ? (
          <Section header={<Text>运行环境提示</Text>}>
            <InlineFeedbackBar
              message={`当前环境缺少开发者接口：${apiSupport.missing.join("、")}。请确保在前台主脚本中运行。`}
              isError
            />
          </Section>
        ) : null}

        {tip ? (
          <Section>
            <InlineFeedbackBar message={tip} isError={tipErr} />
          </Section>
        ) : null}

        <Section header={<Text>连接与开发者身份</Text>}>
          <Button action={onOpenPairing}>
            <HStack spacing={12} padding={{ vertical: 3 }}>
              <SettingsIconBadge
                systemName="link"
                tint={pairing ? "systemGreen" : "systemOrange"}
                size={30}
              />
              <VStack alignment="leading" spacing={2}>
                <Text font="subheadline" fontWeight="medium" foregroundStyle="label">
                  本机配对管理
                </Text>
                <Text font="caption2" foregroundStyle="secondaryLabel">
                  {pairing ? pairing.deviceName || "RemotePairing 已配置" : "点击完成配对或复用已配对"}
                </Text>
              </VStack>
              <Spacer />
              <StatusPill
                label={pairing ? "已配对" : "未配对"}
                tone={pairing ? "success" : "warning"}
              />
              <Image systemName="chevron.right" font="caption" foregroundStyle="tertiaryLabel" />
            </HStack>
          </Button>

          <Button action={onOpenAccount}>
            <HStack spacing={12} padding={{ vertical: 3 }}>
              <SettingsIconBadge
                systemName="person.fill"
                tint={account ? "systemBlue" : "systemOrange"}
                size={30}
              />
              <VStack alignment="leading" spacing={2}>
                <Text font="subheadline" fontWeight="medium" foregroundStyle="label">
                  Apple 账号与开发证书
                </Text>
                <Text font="caption2" foregroundStyle="secondaryLabel" lineLimit={1}>
                  {account
                    ? settings.selectedTeamName
                      ? `${account.email} · ${settings.selectedTeamName}`
                      : account.email
                    : "免费个人 Apple ID 即可登录签名"}
                </Text>
              </VStack>
              <Spacer />
              <StatusPill
                label={
                  !account
                    ? "未登录"
                    : settings.selectedTeamFree === false
                      ? "付费团队"
                      : "已登录"
                }
                tone={
                  !account
                    ? "warning"
                    : settings.selectedTeamFree === false
                      ? "success"
                      : "accent"
                }
              />
              <Image systemName="chevron.right" font="caption" foregroundStyle="tertiaryLabel" />
            </HStack>
          </Button>
        </Section>

        <Section
          header={<Text>本机反射隧道 (LocalDevVPN)</Text>}
          footer={
            <Text font="caption2" foregroundStyle="tertiaryLabel">
              iOS 同时仅允许一条 VPN 隧道生效。「自动识别」会先探测外部回环反射是否已接通——若已接通绝不调用 VPN.start()，避免顶掉正在运行的代理隧道。
            </Text>
          }
        >
          <HStack spacing={10}>
            <SettingsIconBadge systemName="network" tint="systemBlue" size={28} />
            <Picker
              title="隧道策略"
              value={settings.tunnelMode}
              onChanged={(mode: string) => updateSetting({ tunnelMode: mode as TunnelMode })}
            >
              <Text tag="auto">自动识别（推荐）</Text>
              <Text tag="builtIn">Scripting 内置反射 VPN</Text>
              <Text tag="proxyApp">仅用外部反射</Text>
            </Picker>
          </HStack>

          <HStack spacing={10}>
            <SettingsIconBadge systemName="point.3.connected.trianglepath.dotted" tint="systemTeal" size={28} />
            <Text foregroundStyle="label">反射地址</Text>
            <Spacer />
            <TextField
              title="10.7.0.1"
              value={hostDraft}
              onChanged={setHostDraft}
              keyboardType="numbersAndPunctuation"
              multilineTextAlignment="trailing"
              frame={{ maxWidth: 145 }}
            />
            <Button title="保存" action={handleSaveHost} />
          </HStack>
        </Section>

        <Section header={<Text>默认重签名偏好</Text>}>
          <HStack spacing={10}>
            <SettingsIconBadge systemName="puzzlepiece.extension.fill" tint="systemOrange" size={28} />
            <Toggle
              title={
                settings.selectedTeamFree === false
                  ? "默认移除应用扩展（精简包体）"
                  : "默认移除应用扩展（省 App ID）"
              }
              value={settings.defaultRemoveExtensions}
              onChanged={(v) => updateSetting({ defaultRemoveExtensions: v })}
            />
          </HStack>
          <HStack spacing={10}>
            <SettingsIconBadge systemName="memorychip.fill" tint="systemIndigo" size={28} />
            <Toggle
              title="默认开启扩展内存上限"
              value={settings.defaultIncreasedMemory}
              onChanged={(v) => updateSetting({ defaultIncreasedMemory: v })}
            />
          </HStack>
          <HStack spacing={10}>
            <SettingsIconBadge systemName="arrow.triangle.branch" tint="systemGreen" size={28} />
            <Toggle
              title="扩展优先复用空闲子 App ID"
              value={settings.reuseExtensionAppIds}
              onChanged={(v) => updateSetting({ reuseExtensionAppIds: v })}
            />
          </HStack>
        </Section>

        <Section
          header={<Text>存储与缓存空间</Text>}
          footer={
            <Text font="caption2" foregroundStyle="tertiaryLabel">
              「清理临时缓存」仅释放图标缩略图、DDI 开发者镜像与残留临时包；「清理已缓存 IPA」会删除本地保留的原始安装包（不影响已装应用及秒级续期）。
            </Text>
          }
        >
          <HStack spacing={10} padding={{ vertical: 4 }}>
            <BentoMetricTile
              title="临时与镜像缓存"
              value={formatByteSize(breakdown.tempCacheBytes)}
              subtitle="安全释放"
              systemName="sparkles"
              tone="teal"
            />
            <BentoMetricTile
              title="已缓存原始 IPA"
              value={formatByteSize(breakdown.storedIpasBytes)}
              subtitle="重签免重下"
              systemName="doc.zipper"
              tone="indigo"
            />
          </HStack>

          <Button
            action={() => {
              const freed = clearTemporaryCache();
              setBreakdown(getStorageBreakdown());
              setTipErr(false);
              setTip(`已清理临时缓存 (${formatByteSize(freed)})`);
            }}
          >
            <HStack spacing={12}>
              <SettingsIconBadge systemName="paintbrush.fill" tint="systemTeal" size={28} />
              <Text foregroundStyle="label">清理临时与 DDI 镜像缓存</Text>
            </HStack>
          </Button>

          <Button
            role="destructive"
            action={() => {
              void (async () => {
                const ok = await Dialog.confirm({
                  title: "清理已缓存 IPA",
                  message: "确定删除本地保留的所有原始 IPA 安装包吗？",
                  confirmLabel: "删除",
                  cancelLabel: "取消",
                });
                if (!ok) return;
                const freed = clearStoredIpas();
                setBreakdown(getStorageBreakdown());
                setTipErr(false);
                setTip(`已清理原始 IPA (${formatByteSize(freed)})`);
              })();
            }}
          >
            <HStack spacing={12}>
              <SettingsIconBadge systemName="trash.fill" tint="systemRed" size={28} />
              <Text foregroundStyle="systemRed">清理已缓存的原始 IPA</Text>
            </HStack>
          </Button>
        </Section>

        <Section header={<Text>通道自检与日志</Text>}>
          <Button
            disabled={busyDiag}
            action={() => void handleRunDiagnostics()}
          >
            <HStack spacing={12}>
              <SettingsIconBadge systemName="stethoscope" tint="systemBlue" size={28} />
              <Text foregroundStyle="label">
                {busyDiag ? "正在检测本机通道…" : "一键连接与开发者模式自检"}
              </Text>
            </HStack>
          </Button>

          <Button
            action={() => {
              void exportRedactedDebugLog().then((msg) => {
                setTipErr(false);
                setTip(msg);
              });
            }}
          >
            <HStack spacing={12}>
              <SettingsIconBadge systemName="doc.text.magnifyingglass" tint="systemIndigo" size={28} />
              <Text foregroundStyle="label">导出脱敏运行日志</Text>
              <Spacer />
              <StatusPill label={`${debugLogCount()} 条`} tone="neutral" />
            </HStack>
          </Button>

          <Button
            action={() => {
              clearDebugLog();
              setTipErr(false);
              setTip("已清空内存日志");
            }}
          >
            <HStack spacing={12}>
              <SettingsIconBadge systemName="xmark.bin.fill" tint="systemGray" size={28} />
              <Text foregroundStyle="label">清空内存运行日志</Text>
            </HStack>
          </Button>
        </Section>

        <Section
          header={<Text>关于与版本更新</Text>}
          footer={
            <Text font="caption2" foregroundStyle="secondaryLabel">
              已绑定 GitHub 远程自动更新通道（每小时静默同步）；更新脚本不会影响已登录的 Apple ID、开发证书、配对文件与本地缓存 IPA。
            </Text>
          }
        >
          <Button
            action={() => {
              const infoLine = `本机侧载商店 v${currentVersion} · ${Device.systemName} ${Device.systemVersion} · ${Device.model}`;
              Pasteboard.setString(infoLine);
              setTipErr(false);
              setTip(`已复制版本信息：v${currentVersion}`);
            }}
          >
            <HStack spacing={12} padding={{ vertical: 2 }}>
              <SettingsIconBadge systemName="bag.fill" tint="systemBlue" size={28} />
              <VStack alignment="leading" spacing={2}>
                <Text font="subheadline" fontWeight="medium" foregroundStyle="label">
                  本机侧载商店
                </Text>
                <Text font="caption2" foregroundStyle="secondaryLabel">
                  {Device.systemName} {Device.systemVersion} · {Device.model}
                </Text>
              </VStack>
              <Spacer />
              <StatusPill label={`v${currentVersion}`} tone="accent" />
            </HStack>
          </Button>

          <Button
            disabled={busyUpdate}
            action={() => void handleCheckScriptUpdate()}
          >
            <HStack spacing={12}>
              <SettingsIconBadge
                systemName="arrow.triangle.2.circlepath"
                tint={hasRemoteUpdate ? "systemOrange" : "systemGreen"}
                size={28}
              />
              <Text foregroundStyle="label">
                {busyUpdate ? "正在检查 GitHub 远程版本…" : "检查脚本更新"}
              </Text>
              <Spacer />
              {hasRemoteUpdate && latestRemoteVer ? (
                <StatusPill label={`可升 v${latestRemoteVer}`} tone="warning" />
              ) : latestRemoteVer ? (
                <StatusPill label="最新" tone="success" />
              ) : null}
              <Image systemName="chevron.right" font="caption" foregroundStyle="tertiaryLabel" />
            </HStack>
          </Button>

          <Button action={() => void handleShareRemoteLink()}>
            <HStack spacing={12}>
              <SettingsIconBadge systemName="link.badge.plus" tint="systemPurple" size={28} />
              <Text foregroundStyle="label">获取远程安装链接与仓库</Text>
              <Spacer />
              <Image systemName="square.and.arrow.up" font="caption" foregroundStyle="tertiaryLabel" />
            </HStack>
          </Button>
        </Section>
      </List>
    </NavigationStack>
  );
}
