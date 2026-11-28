# 本机侧载商店 (Local Sideload Store)

![Version](https://img.shields.io/badge/version-v1.1.0-2a55c6)
![Platform](https://img.shields.io/badge/Scripting-iOS%20%2F%20iPadOS-007aff)

基于苹果官方本机开发者通道（RemotePairing / RSD）实现的纯本机 iOS / iPadOS **Scripting** 侧载商店，完整开源全部协议层、流式重签名层与原生界面代码。

---

## 一键远程安装

确保设备已安装 **Scripting**，任选以下一种方式导入：

### 方式 1：Safari 浏览器一键唤起导入
在 iPhone / iPad 浏览器打开以下链接自动拉起 Scripting 导入：

```text
scripting://import_scripts?urls=%5B%22https%3A%2F%2Fraw.githubusercontent.com%2Fdingw110%2Fscripting-sideload-store%2Fmain%2Fdist%2FLocalSideloadStore.zip%22%5D
```

### 方式 2：Scripting 内通过固定直链导入
打开 **Scripting** → 点击右上角 `+` → 选择 **从 URL 导入**，粘贴以下固定直链：

```text
https://raw.githubusercontent.com/dingw110/scripting-sideload-store/main/dist/LocalSideloadStore.zip
```

### 方式 3：下载 Release `.scripting` 包导入
前往 [Releases](https://github.com/dingw110/scripting-sideload-store/releases/latest) 下载最新的 `本机侧载商店.scripting` 文件，通过系统分享菜单选择 **Scripting** 打开。

---

## 核心特性

- **纯本机无线开发者通道**：内置 RemotePairing 本机自配对（支持锁屏/灵动岛实时展示 6 位 PIN 码）、TLS-PSK 隧道、RSD 服务发现与 `auto` 回环隧道保护（不抢占外部代理 VPN）。
- **Apple ID 与开发者门户管理**：纯端内实现 GSA SRP-6a 登录与双重认证，同时支持苹果**免费个人账号**与**付费开发者团队**，自动管理开发证书、设备注册、App ID、App Group 与关联描述文件。
- **有界内存流式 IPA 重签名**：支持大型 IPA 低内存流式解包、WebCrypto 硬加速密钥生成、Mach-O 64 位 CMS / DER v0x20400 代码签名、扩展裁剪、自定义图标与名称改写。
- **生态协同与免重签秒刷**：
  - 支持通过 `misagent` 秒级刷新描述文件，无需重签重装。
  - 原生适配 **LiveContainer**（自动首选兼容 iOS 26/27 `arm64e_x1` 的最新通道、自动签满 128 个钥匙串隔离组并一键导入免 JIT 证书）、**SideStore** 与 **StikDebug** 配对文件注入。
- **本机 JIT 与开发者镜像挂载**：支持自动个性化签名挂载 Developer Disk Image Cryptex 并通过 `debugproxy` 开启应用 JIT。
- **双通道自动更新**：内置 Scripting `remoteResource`（每小时自动检测同步），并在「设置 → 关于与版本更新」提供带 SHA-256 校验的一键就地热更新（升级绝不影响 `Documents/LocalStore` 中的账号、证书与配对记录）。

---

## 仓库目录结构

```text
├── 本机侧载商店/              # 完整 TypeScript / TSX 脚本源码
│   ├── apple/                 # Apple GSA SRP-6a 认证、Anisette 隐私隔离与开发者门户接口
│   ├── core/                  # RemotePairing、OPACK、bplist、HTTP/2、RSD 与隧道会话
│   ├── device/                # lockdownd、afc、installation_proxy、misagent、RemoteXPC 与 JIT
│   ├── sign/                  # 纯 TS 流式 ZIP、RSA/PKCS#12、X.509/CMS 与 Mach-O 64 代码签名
│   ├── store/                 # 软件源聚合、安装器状态机、断点续装与沙盒存储管理
│   ├── pages/                 # 原生 SwiftUI 风格四大页面与通用组件库
│   ├── utils/                 # 任务暂停/取消控制、版本热更新与脱敏日志导出
│   ├── index.tsx              # 主应用入口
│   ├── live_activity.tsx      # 灵动岛配对 PIN 实时活动
│   └── script.json            # Scripting 脚本元数据与自动更新配置
└── dist/
    ├── LocalSideloadStore.zip # 供 Scripting 远程导入与自动更新的打包产物
    └── version.json           # 最新版本号、SHA-256 与更新日志清单
```

---

## 当前版本：`v1.1.0`

- **发布时间**：`2026-11-28`
- **安装包大小**：`243.9 KB`
- **SHA-256**：`cbd59ca91d58b297dda04d5a29bec61c35de42145269c6c56b94cf5ae36b4b49`

### 更新记录
- LiveContainer 默认首选最新 Nightly 通道，修复 iOS 26/27 新机型 arm64e_x1 共享缓存启动闪退，支持旧版一键无损覆盖升级
- 完整适配苹果付费与免费开发者账号、流式 IPA 重签名、秒级免重签刷新与 JIT 开启
- 大幅优化 IPA 解包速度、苹果开发者门户并发响应与真机侧载应用自动同步
- 新增 v1.1.0 版本号标识、Scripting 原生每小时远程静默更新与设置页一键热更新，并同步开放完整 TypeScript 源码
