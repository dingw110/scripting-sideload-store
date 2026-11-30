// 设置子页：对端地址与代理工具的回环模块（对齐 WLOC 虚拟定位连接设置体验）。
// 隧道来源选「代理工具提供」（或「自动识别」配合代理常驻）时，让代理工具把 10.7.0.1 反射回本机。

import {
  Button,
  DisclosureGroup,
  HStack,
  Image,
  List,
  Section,
  Spacer,
  Text,
  TextField,
  useState,
} from "scripting";
import { validateReflectHost } from "../core/tunnel_session";

export const DEFAULT_DEVICE_HOST = "10.7.0.1";

export const LOOPBACK_MODULE_LOON =
  "https://raw.githubusercontent.com/ios151/Scripting/main/dev-loopback/modules/dev-loopback.lpx";
export const LOOPBACK_MODULE_SURGE =
  "https://raw.githubusercontent.com/ios151/Scripting/main/dev-loopback/modules/dev-loopback.sgmodule";

export function SettingsConnection({
  currentHost,
  onUpdateHost,
}: {
  currentHost: string;
  onUpdateHost: (host: string) => void;
}) {
  const [draft, setDraft] = useState(currentHost || DEFAULT_DEVICE_HOST);
  const [hostError, setHostError] = useState("");
  const [moduleOpen, setModuleOpen] = useState(false);
  const [copied, setCopied] = useState("");

  function handleHostChanged(value: string) {
    setDraft(value);
    const trimmed = value.trim();
    if (!trimmed) {
      setHostError("");
      onUpdateHost(DEFAULT_DEVICE_HOST);
      return;
    }
    try {
      const valid = validateReflectHost(trimmed);
      setHostError("");
      onUpdateHost(valid);
    } catch (err) {
      setHostError(err instanceof Error ? err.message : String(err));
    }
  }

  function copyRow(title: string, url: string, systemImage: string) {
    return (
      <Button
        buttonStyle="borderless"
        action={() => {
          Pasteboard.setString(url);
          setCopied(`✓ 已复制 ${title} 的地址，去代理工具里新建模块粘贴即可`);
        }}
      >
        <HStack frame={{ maxWidth: "infinity" }} spacing={10} padding={{ vertical: 2 }}>
          <Image systemName={systemImage} foregroundStyle="systemBlue" frame={{ width: 22 }} />
          <Text foregroundStyle="label">{title}</Text>
          <Spacer />
          <Image systemName="doc.on.doc" foregroundStyle="tertiaryLabel" font="caption" />
        </HStack>
      </Button>
    );
  }

  return (
    <List navigationTitle="连接设置" navigationBarTitleDisplayMode="inline" listStyle="insetGroup">
      <Section
        header={<Text>对端地址</Text>}
        footer={
          <Text foregroundStyle={hostError ? "systemRed" : "tertiaryLabel"}>
            {hostError
              ? hostError
              : `设备配对服务所在的回环地址，需与隧道提供方的配置一致。默认 ${DEFAULT_DEVICE_HOST}，与 LocalDevVPN 的约定相同；代理工具这边把 tun 的 loopback-address 配成同一个值即可。`}
          </Text>
        }
      >
        <TextField
          title=""
          value={draft}
          onChanged={handleHostChanged}
          prompt={DEFAULT_DEVICE_HOST}
          keyboardType="numbersAndPunctuation"
        />
      </Section>

      <Section
        header={<Text>代理工具的回环模块</Text>}
        footer={
          <Text foregroundStyle="tertiaryLabel">
            隧道来源选「代理工具提供」（或「自动识别」配合代理常驻）时，需要让代理工具把{" "}
            {DEFAULT_DEVICE_HOST} 的流量反射回本机。上面两个是现成模块，装上即可。
            {"\n\n"}
            Egern 也支持同样的能力，写法见它自己的文档。
            {"\n"}
            Quantumult X 据称也可以，但具体写法未经验证，这里不提供模块。
            {"\n\n"}
            自己写的话要点有两个：把 {DEFAULT_DEVICE_HOST}/32 划进 TUN 的包含路由，再把该地址设为 reflect（回环到本机）。
            {copied ? `\n\n${copied}` : ""}
          </Text>
        }
      >
        <DisclosureGroup
          title="模块地址"
          isExpanded={moduleOpen}
          onChanged={(value: boolean) => setModuleOpen(value)}
        >
          {copyRow("Loon 模块（.lpx）", LOOPBACK_MODULE_LOON, "l.circle")}
          {copyRow("Surge 模块（.sgmodule）", LOOPBACK_MODULE_SURGE, "s.circle")}
        </DisclosureGroup>
      </Section>
    </List>
  );
}
