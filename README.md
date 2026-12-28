# UniXNU Updater

> **本软件完全免费开源，请勿付费购买，谨防上当受骗。**

面向 **UniXNU (macOS on ARM64)** 设备的原生 macOS 图形化更新器，采用原生 AppKit / macOS 系统设置「软件更新」风格设计，支持 **个人 Fork GitHub Actions 云构建 Artifact OTA**、**A/B 双槽安全切槽与历史回退**、以及 **用户态组件免重启热更新**。

---

## 核心特性

- **零公开二进制分发（个人 Fork 云构建模式）**：
  - 只需配置你自己的设备仓库 Fork 与 Fine-Grained PAT（优先 Data Protection Keychain，其次调用本地 `MinimalAppleSEP` AppVault `UXP3` 按 UID 硬件绑定密封，未启用 `sep=3` 时回退 `UXP2` AES-256-CBC + 随机 IV + HMAC-SHA256，不上传任何第三方）；
  - **Ed25519 供应链签名校验（零外部依赖 RFC 8032）**：支持在设置中配置受信任的 Ed25519 公钥（`uxed1:...`，同样由 `UXP3`/`UXP2` 密封防本地篡改）并可选开启「强制签名」模式；自动校验官方自更新 `.zip.sig`、上游 `ota-changelog.json.sig`、`userland_updates` 单项签名与 OTA 产物 `.sig`，签发脚本见 `scripts/sign-ota.py`；
  - 自动识别 `8 GB / 12 GB` 内存规格并透传 `ram_sku` 至云端构建；
  - 自动检测上游仓库最新提交（`commits/main`）、`ota-changelog.json` 与最新 Release 说明；
  - 一键同步上游（`merge-upstream`）并触发个人仓库 GitHub Actions 云端构建，实时展示步骤级构建进度、编译机排队状态与失败步骤诊断；
  - 兼容完整 OTA 镜像（`ota-image` / `images-*`）与组件包模式（`uke-kernel-min` 校验暂存 + `uke-nativemetal-v2` GPU 驱动自动识别）。
- **6 线程断点续传 + A/B 双槽安全更新**：
  - 支持 HTTP Range 6 线程分块下载与退出后断点续传；
  - 支持 UFS LUN 4 非活动备用槽写入 + 回读 SHA-256 核验 + 原子切槽（无内核写盘接口时自动保持「安全演练模式」）；
  - 支持 **「历史回退…」**：从个人仓库最近成功构建的任意历史版本一键切换/回退。
- **「其他可用更新」（App 自更新 + 用户态套件热更 + GPU 驱动包校验暂存）**：
  - 使用 macOS 原生 SF Symbols 与应用图标按类别区分视觉（软件更新 / Vulkan·Turnip / GPU 驱动 / 显示与旋转 / Gunyah 虚拟化 / NPU·ANE / 安全伴生 / 系统服务）；
  - 支持 `UniXNU Updater.app` 自动检测官方 Release 新版，校验 `.sha256`、ARM64 Mach-O 与签名后原子替换并自动重启；
  - 精确白名单维护必须运行于用户态的开源组件（TurnipDarwinWSI `libvulkan_uke_wsi.dylib`/`libvulkan_freedreno_16k.dylib`/ICD JSON、`uke-rotationsync`、Gunyah `uke-vmm`/`uke-linux`/`uke-docker`/`gunyah-*`、NPU `x1e-*`、`uke-sep-*` 等），自动区分 `#!` 脚本与 Mach-O/dylib 二进制校验，授权后原子安装并免重启热生效；
  - 发现个人 CI 产出的 `uke-nativemetal-v2`（`NativeAdrenoMetalV2.bundle`）时，免提权下载并强制校验 `.sha256`、Mach-O 与签名后暂存至用户私有目录，供 `gpuaddon` + `trustcache` 配套打包使用。
- **原生体验细节**：
  - 原生 Markdown 富文本渲染更新日志；
  - 顶部 `ⓘ` 按钮弹出毛玻璃卡片式当前版本详情 Sheet；
  - 菜单栏原生 SF Symbols 状态指示。

## 安全设计

- **零 Shell 注入面**：提权安装用户态组件时直接通过 `argv[]` 调用 `/usr/bin/install` 与 `/bin/launchctl`，严禁调用 `/bin/sh -c`；
- **精确路径与服务白名单**：仅允许预审核的精确目标路径、权限位（`0755`/`0644`）与服务名；
- **强制完整性、结构与签名校验**：强制要求 64 位 SHA-256 校验通过，可执行文件与 `.bundle` 安装/暂存前强制通过 `codesign --verify --strict` 及 ARM64 Mach-O / 启动镜像头部结构校验；
- **脱敏一键诊断**：支持从菜单栏一键导出脱敏诊断报告（`⌘D`），自动收集系统版本、槽位状态、已加载 GPU 驱动与暂存文件哈希，绝不导出 PAT 或私钥；
- **私有暂存目录防竞态**：使用用户独占 `0700` 缓存目录 + 随机 UUID 子目录，并拒绝向符号链接目标写入；
- **云端传输隔离**：GitHub Actions 模式下仅允许 `https://` 下载。

## 本地编译（macOS）

```bash
chmod +x scripts/build-macos.sh
./scripts/build-macos.sh 0.3.5
open "build/UniXNU Updater.app"
```

## 致谢（Acknowledgements）

- 感谢 [@zus12873](https://github.com/zus12873) 及其开源项目 [zus12873/UniXNU-Updater](https://github.com/zus12873/UniXNU-Updater) 在二进制头部前置结构校验、严格安全边界与一键脱敏诊断设计方面带来的宝贵启发。
- 感谢 [UniXNU](https://github.com/UniXNU) 社区与所有贡献者。

## 开源协议

本项目基于 [BSD-2-Clause-Patent](LICENSE) 协议开源。
