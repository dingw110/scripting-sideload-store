# 本机侧载商店 (Local Sideload Store)

![Version](https://img.shields.io/badge/version-v1.1.0-2a55c6)
![Platform](https://img.shields.io/badge/Scripting-iOS%20%2F%20iPadOS-007aff)

基于苹果官方本机开发者通道（RemotePairing / RSD）运行的 Scripting 纯本机侧载商店分发仓库（仅托管编译发布包，不含源码）。

---

## 一键远程安装

确保手机已安装 **Scripting**，任选以下一种方式获取：

### 方式 1：Safari 浏览器跳转一键导入
在 iPhone / iPad 浏览器打开以下链接自动拉起 Scripting 导入：

```text
scripting://import_scripts?urls=%5B%22https%3A%2F%2Fraw.githubusercontent.com%2Fdingw110%2Fscripting-sideload-store%2Fmain%2Fdist%2FLocalSideloadStore.zip%22%5D
```

### 方式 2：Scripting 内通过直链导入
打开 **Scripting** → 点击右上角 `+` → 选择 **从 URL 导入**，粘贴以下固定直链：

```text
https://raw.githubusercontent.com/dingw110/scripting-sideload-store/main/dist/LocalSideloadStore.zip
```

### 方式 3：下载 `.scripting` 安装包导入
前往 [Releases](https://github.com/dingw110/scripting-sideload-store/releases/latest) 下载最新的 `本机侧载商店.scripting` 文件，通过系统分享菜单使用 **Scripting** 打开即可。

---

## 自动更新与无损升级

- **Scripting 原生静默更新**：内置 `remoteResource`（每小时自动检测同步最新构建包）。
- **脚本内一键热更新**：可在「设置 → 关于与版本更新 → 检查脚本更新」中随时校验 SHA-256 并热更新。
- **数据完全隔离**：升级脚本仅替换运行包，已配置的本机配对文件、Apple ID 会话、开发证书及缓存 IPA 均独立保存在本机沙盒 `Documents/LocalStore` 中，升级绝不丢失数据。

---

## 当前版本：`v1.1.0`

- **发布时间**：`2026-11-28`
- **安装包大小**：`117.0 KB`
- **SHA-256**：`ca13209d93380269f4eae0d767ccc42df9b5a29374767b2553389762f75d28b4`

### 更新记录
- LiveContainer 默认首选最新 Nightly 通道，修复 iOS 26/27 新机型 arm64e_x1 共享缓存启动闪退，支持旧版一键无损覆盖升级
- 完整适配苹果付费与免费开发者账号、流式 IPA 重签名、秒级免重签刷新与 JIT 开启
- 大幅优化 IPA 解包速度、苹果开发者门户并发响应与真机侧载应用自动同步
- 新增 v1.1.0 版本号标识、Scripting 原生每小时远程静默更新与设置页一键热更新
