# Esim-Manager

**通用 Android Root 模块（APatch / KernelSU / Magisk）—— 纯 Go 静态编译的全功能 OpenEUICC (GSMA SGP.22) eSIM 管理、短信收发、远程通话控制与 WebUI 守护进程**

[简体中文](#项目简介) | [English Quick-Start](#english-quick-start)

---
<img width="1470" height="919" alt="image" src="https://github.com/user-attachments/assets/8c1e81de-348b-4379-b3b1-6131d9eeb096" />
<img width="1470" height="919" alt="image" src="https://github.com/user-attachments/assets/3516dc0b-8b18-486e-8ae7-c612ed0e6b9a" />


## 目录

- [项目简介](#项目简介)
- [系统架构与代码结构](#系统架构与代码结构)
- [完整功能矩阵](#完整功能矩阵)
  - [1. eSIM 管理（OpenEUICC 完整对等能力）](#1-esim-管理openeuicc-完整对等能力)
  - [2. 多卡槽、可插拔 eSIM 实体卡与外置读卡器支持](#2-多卡槽可插拔-esim-实体卡与外置读卡器支持)
  - [3. 短信管理（SMS Manager）](#3-短信管理sms-manager)
  - [4. 通话控制与远程语音通道（Call & Voice Audio HAL）](#4-通话控制与远程语音通道call--voice-audio-hal)
  - [5. 双入口 WebUI 与安全架构](#5-双入口-webui-与安全架构)
- [编译与打包指南](#编译与打包指南)
- [刷入与使用指南（APatch / KernelSU / Magisk）](#刷入与使用指南apatch--kernelsu--magisk)
  - [1. 模块刷入与管理器兼容性](#1-模块刷入与管理器兼容性)
  - [2. 使用 `action.sh` 控制服务](#2-使用-actionsh-控制服务)
  - [3. 获取初始登录密码（Bootstrap Password）](#3-获取初始登录密码bootstrap-password)
  - [4. 配置文件详解（`/data/adb/esim_manager/config.json`）](#4-配置文件详解dataadbesim_managerconfigjson)
  - [5. 安全配置远程访问（LAN / Tailscale / WireGuard + TLS）](#5-安全配置远程访问lan--tailscale--wireguard--tls)
  - [6. 自定义语音 HAL 与 TinyALSA 混音器配置](#6-自定义语音-hal-与-tinyalsa-混音器配置)
- [CLI 参数与 API 概览](#cli-参数与-api-概览)
- [English Quick-Start](#english-quick-start)

---

## 项目简介

**Esim-Manager**（模块 ID：`esim_manager`）是一个面向 **Android 9 – Android 16（API 28–36）** 的通用系统级无挂载（`skip_mount`）Root 模块，原生兼容 **APatch**、**KernelSU (KSU)** 与 **Magisk (v24–v28+)**。

核心后端 **`esim-managerd`** 采用 **纯 Go 标准库（`CGO_ENABLED=0`）** 静态编译为单文件 ELF 守护进程，不依赖 Android NDK、JNI 动态库或修改 `/system` 分区，即可在一套统一的 **双入口 WebUI**（管理器内置 `webroot/` WebView + 独立远程 HTTPS/HTTP 浏览器）中提供：

1. **完整对标 OpenEUICC 的 GSMA SGP.22 LPA 引擎**：纯 Go 实现 ASN.1 DER / BER-TLV 编解码与 `ES9+`、`ES10a`、`ES10b`、`ES10c`、`ES11` 协议栈，支持内置 eUICC、可插拔实体 eSIM 卡（5ber / eSIM.me / estk.me / 9eSIM）及 OTG 外置 USB CCID 智能卡读卡器。
2. **多卡短信收发与会话管理**：支持双卡/多 eSIM `subId` 识别、会话流与系统信箱过滤、GSM-7 / UCS-2 编码自动检测与长短信分段预览、实时来信 WebSocket 推送及 Direct Boot SQLite 兜底读取。
3. **远程通话控制与低延迟 PCM 语音桥接**：支持实时来电振铃告警、远程拨号/接听/挂断/DTMF 双音多频/静音/免提/保持、通话记录管理，以及基于 WebSocket 二进制帧（16 kHz 16-bit 单声道 PCM）与 TinyALSA 的双向语音流和明确的硬件语音隔离降级契约（`HAL_VOICE_PATH_ISOLATED`）。
4. **开箱即用的本地安全与远程自托管能力**：默认仅绑定回环地址 `127.0.0.1:8765`，在 KernelSU / APatch 内通过 `window.ksu` 单次令牌免密直连；远程暴露至局域网或 Tailscale / WireGuard 时强制要求初始化高强度密码哈希，支持内置自签名或自定义证书 HTTPS/TLS、HMAC 会话吊销、CSRF 校验与防暴力破解速率限制。

---

## 系统架构与代码结构

```text
┌───────────────────────────────────────────────────────────────────────────┐
│                远程桌面/手机浏览器  或  KernelSU / APatch webroot           │
│     TypeScript + Vite SPA（零外部 CDN · 中英双语 · 深浅色 · WebAudio/QR）   │
└───────────────────────────────┬───────────────────────────────────────────┘
                                │ HTTPS/HTTP REST + WebSocket (/api/v1/ws)
                                │ + Binary PCM WS (/api/v1/calls/:id/audio)
┌───────────────────────────────▼───────────────────────────────────────────┐
│                     esim-managerd（纯 Go 静态编译 ELF）                     │
│  ┌──────────────┐ ┌──────────────────┐ ┌───────────────┐ ┌─────────────┐  │
│  │ server/      │ │ sgp22/ + apdu/   │ │ sms/          │ │ call/       │  │
│  │ Auth/TLS/CSRF│ │ ES9+/ES10a/b/c   │ │ content://sms │ │ telecom/log │  │
│  │ REST+WS+SSE  │ │ USB CCID / QMI / │ │ isms / DB     │ │ AudioBridge │  │
│  │ go:embed SPA │ │ AT / OMAPI /Mock │ │ Watcher       │ │ ALSA / Mock │  │
│  └──────┬───────┘ └────────┬─────────┘ └───────┬───────┘ └──────┬──────┘  │
│         └──────────────────┴───────────────────┴────────────────┘         │
│         internal/android（Android DNS、系统+GSMA 根证书池、CmdExec）        │
└───────────────────────────────────────────────────────────────────────────┘
```

### 纯 Go Android 运行时特性

Android 系统没有传统的 `/etc/resolv.conf` 与标准 Linux CA 路径，`esim-managerd` 在 `internal/android` 中专门针对 Android 环境构建了纯静态运行时：

- **Android 原生 DNS 解析**：优先通过 Android `netd` (`dnsproxyd`) 或系统属性（`getprop net.dns1`..`net.dns4`）解析 SM-DP+ / SM-DS 域名，避免 `CGO_ENABLED=0` 下 `127.0.0.1:53` 解析失败的问题。
- **多源证书信任链 + GSMA CI 识别与自定义 CA 目录**：自动加载 `/apex/com.android.conscrypt/cacerts`（Android 10+）、`/system/etc/security/cacerts`、`/data/misc/keychain/certs-added`（兼容 PEM、OpenSSL `TRUSTED CERTIFICATE` 与 DER 格式），内置 GSMA RSP Root CI PKID 元数据注册表，并支持将私有/测试环境 SM-DP+ 或 GSMA-PKI 根证书直接放入 `/data/adb/esim_manager/certs/` 自动加载信任。
- **四架构全覆盖**：单次构建即可生成 `arm64-v8a` (`arm64`)、`armeabi-v7a` (`arm` `GOARM=7`)、`x86_64` (`amd64`)、`x86` (`386`) 四个静态二进制并打入同一通用刷机包，安装时由 `customize.sh` 自动裁剪仅保留当前设备 ABI。

### 目录结构

```text
Esim-Manager/
├── Makefile                      # 构建、跨架构编译、测试、Shell 静态检查与模块打包入口
├── cmd/esim-managerd/            # 守护进程主程序入口（--config, --listen, --mock, auth-nonce 等）
├── internal/
│   ├── domain/                   # 领域模型 DTO、统一错误码、事件总线与服务接口契约
│   ├── config/                   # JSON/YAML 配置、PBKDF2 密码哈希、HMAC 会话、CSRF、限流、TLS、Nonce
│   ├── android/                  # Android DNS、Conscrypt/System + GSMA 证书加载、Root Shell 执行器
│   ├── apdu/                     # 可插拔 APDU 驱动（usbfs CCID、QRTR QMI、AT 串口、OMAPI 桥接）与卡槽探测
│   ├── sgp22/                    # 纯 Go GSMA SGP.22 LPA（BER-TLV/DER、ES10a/b/c、ES9+、ES11、激活码解析）
│   ├── sms/                      # Android 短信后端（content://sms、mmssms.db 兜底、ISms 发送、GSM-7/UCS-2）
│   ├── call/                     # 通话控制状态机、通话记录与 TinyALSA 语音桥接（AudioBridge）
│   ├── mock/                     # 确定性内存级全套模拟器（Mock eUICC、SM-DP+/SM-DS、SMS、Call、PCM 音频）
│   └── server/                   # HTTP/HTTPS 服务端、安全中间件、REST 路由、RFC 6455 WS/SSE 与内嵌 SPA
├── web/                          # TypeScript + Vite 单页应用源码（构建同步至 server/dist 与 module/webroot）
├── module/                       # APatch / KernelSU / Magisk 通用模块模板与生命周期脚本
├── scripts/                      # build_web.sh、package_module.sh、validate_module.sh
└── tests/e2e/                    # 黑盒端到端自动化测试套件
```

---

## 完整功能矩阵

### 1. eSIM 管理（OpenEUICC 完整对等能力）

| 功能分类 | 具体能力 | SGP.22 接口 / 标签 | 说明 |
|---|---|---|---|
| **芯片信息读取** | 读取 EID、`EUICCInfo1`、`EUICCInfo2` | `ES10a`/`ES10b` (`BF3E`/`5A`, `BF20`, `BF22`) | 展示 32 位十六进制 EID、SVN 版本、固件版本、剩余 NVRAM/RAM 容量、SAS 认证号、CI 公钥列表及 ATR |
| **服务器地址配置** | 读取 / 修改默认 SM-DP+ 与读取 Root SM-DS | `ES10a`/`ES10c` (`BF3C`, `BF3F`) | 支持在线查看并持久化修改芯片默认 SM-DP+ FQDN |
| **配置文件列表** | 列出已安装 Profile 及完整元数据 | `ES10c` (`BF2D`) | 包含 ICCID、ISD-P AID、状态、运营商名 (SPN)、Profile 名称、图标、类型 (`operational`/`test`/`provisioning`) 及“显示未过滤配置”开关 |
| **PPR 策略解析与保护** | 解析并执行 Profile Policy Rules | `PPR1` / `PPR2` / `PPR3` | 自动标记禁止禁用 (`PPR1`)、禁止删除 (`PPR2`)、禁用即删除 (`PPR3`) 徽章，下载与操作前强制二次确认 |
| **激活码与二维码解析** | 支持粘贴、上传二维码图片、摄像头扫码、手动填写 | `LPA:1$<smdp>$<id>[$<oid>[$<cc>]]` | 兼容大小写 `LPA:`/`lpa:` 协议头、可选 OID 及确认码标志；纯 HTTP 非加密环境下仍可通过上传二维码图片本地解码 |
| **双向认证与分片安装** | 完整 `ES9+` + `ES10b` 下载写入与进度流 | `BF2E`, `BF38`, `BF21`, `BF36`, `BF37`, `BF41` | 支持确认码双重 SHA-256 计算 (`hashCc`)、IMEI 传递、`STORE DATA` (`80 E2`) 分片写入、实时 WebSocket 阶段进度条、会话取消 (`CancelSession`) 与标准 SM-DP+ `subjectCode`/`reasonCode` 错误映射 |
| **SM-DS 事件发现** | 轮询根或指定 SM-DS 获取待下载配置 | `ES11` / `ES9+` | 根据芯片 EID 检索待处理的推送 Profile 记录并一键触发下载 |
| **生命周期操作** | 启用、禁用、删除、重命名昵称 | `BF31`, `BF32`, `BF33`, `BF29` | 支持 **MEP (Multi-Enabled Profiles)** 端口选择、切换时自动停用同端口旧配置、删除前强制要求已禁用状态、UTF-8 昵称（最长 64 字节） |
| **eUICC 通知管理** | 列出、单条/批量上报与清理通知 | `BF28`, `BF2B` + `ES9+`, `BF30` | 支持按 `install`/`enable`/`disable`/`delete` 过滤，支持操作后自动发送通知 (`autoSendNotifications`) 与发送后自动移除 |
| **诊断与芯片重置** | 兼容性自检、自定义 ISD-R AID、APDU 日志、内存重置 | `BF34` + Ring Buffer | 实时查看 APDU 收发十六进制报文与 `SW1/SW2` 状态字、一键导出脱敏诊断包 JSON；工厂级重置 (`EuiccMemoryReset`) 要求手动输入芯片 EID 末尾字符防误触 |

### 2. 多卡槽、可插拔 eSIM 实体卡与外置读卡器支持

`esim-managerd` 内置多通道并发枚举与可插拔 APDU 传输层（`internal/apdu`），单个卡槽无卡或无 ISD-R 不会阻塞其他通道：

| 硬件形态 | 典型设备 / 卡种 | 使用的 APDU 驱动后端 | 备注 |
|---|---|---|---|
| **手机内置 eUICC** | Pixel、Samsung、Xiaomi、OnePlus 等内置 eSIM 芯片 | Qualcomm `AF_QIPCRTR` QMI UIM / Android Framework & OMAPI 桥接 / AT 串口 | 支持 SGP.22 v3.x MEP 多端口映射 |
| **可插拔实体 eSIM 卡** | **5ber**、**eSIM.me**、**estk.me**、**9eSIM** 等插入 SIM 1 / SIM 2 卡槽 | OMAPI / Telephony 逻辑通道 / QMI UIM / AT (`+CCHO`/`+CGLA`/`+CCHC`) | 支持配置自定义 ISD-R AID 列表（`customIsdrAids`）以兼容定制固件卡 |
| **OTG 外置智能卡读卡器** | 标准 **USB CCID** 读卡器（ACR38/ACR39、Identiv 等）+ 实体可写 eSIM 卡 | 纯 Go Linux `usbfs` USB CCID 批量传输驱动（直接通过 `/dev/bus/usb/*` ioctl 通信） | 无需在 Android 上编译部署 `pcscd` 或 `libusb` |
| **开发测试模拟芯片** | `--mock` 内存模拟器 | `internal/mock/euicc` 确定性 APDU 响应器 | 预置多卡槽、MEP 双端口、PPR 策略卡与本地模拟 SM-DP+/SM-DS |

### 3. 短信管理（SMS Manager）

| 功能项 | 支持详情 |
|---|---|
| **多卡 / eSIM 订阅识别** | 读取 `content://telephony/siminfo`，展示卡槽、运营商名称、号码与激活状态，收发短信均可按 `subId` 过滤或指定发送卡 |
| **会话列表与系统信箱** | 支持会话聚合视图（未读角标、最新摘要）与按信箱切换（`all`、`inbox`、`sent`、`draft`、`outbox`、`failed`、`queued`）、全文关键字搜索及分页 |
| **双通道数据库读取** | 优先通过 Android `content://sms` 与 `content://mms-sms/conversations` 读写；开机早期或 Provider 不可用时自动回退至 `/data/user_de/0/com.android.providers.telephony/databases/mmssms.db` SQLite 查询 |
| **编码计算与长短信发送** | 自动识别 **GSM-7**（含扩展表字符 `^{}\[~]\|€`，单条 160 / 分段 153 septets）与 **UCS-2**（中文/Emoji，单条 70 / 分段 67 UTF-16 码元），发送前实时显示字符数与分段数；通过 `cmd isms` / `service call isms`（及 AT `+CMGS` 兜底）发送并推送状态 |
| **实时收信与状态管理** | 后台 Watcher 实时监听新入站短信并通过 WebSocket/SSE 推送 `sms.received` 全局弹窗提醒；支持单条或整段会话标为已读/未读及删除 |
| **企业微信群机器人推送** | 支持将入站新短信实时推送至企业微信群机器人 Webhook（`markdown` / `text` 模式、支持 `@all`/指定成员提醒、关键字过滤、自动附带 SIM 卡与设备标识、失败重试与在线测试推送），修改后即时热生效 |

### 4. 通话控制与远程语音通道（Call & Voice Audio HAL）

| 功能项 | 支持详情 |
|---|---|
| **实时通话状态机** | 解析 `dumpsys telecom` 与 `telephony.registry`，实时追踪 `IDLE`、`RINGING_INCOMING`、`DIALING_OUTGOING`、`ACTIVE`、`HOLDING`、`DISCONNECTED` 并向 WebUI 顶栏推送全局来电/通话控制条 |
| **远程信令控制** | 支持指定 `subId` 发起拨号（`Dial`）、接听来电（`Answer`）、幂等挂断/拒接（`Hangup`）、通话中发送 DTMF 按键音（`0-9`、`*`、`#`、`A-D`），以及切换麦克风静音、扬声器免提与通话保持 |
| **通话记录管理** | 读取 `content://call_log/calls`（含 `calllog.db` 兜底），支持按来电/去电/未接/拒接类型、SIM 卡及号码搜索过滤、一键回拨与单条删除 |
| **WebSocket 双向 PCM 语音桥接** | 通话接通后可通过二进制 WebSocket（`/api/v1/calls/:callId/audio`）以 9 字节小端帧头 `type(1B) \| seq(4B) \| timestamp(4B) \| pcm_s16le` 传输 **16 kHz / 16-bit / 单声道 / 20ms (640B)** 双向实时语音流，WebUI 内置 WebAudio 采样与播放电平表 |
| **硬件语音隔离自动降级契约** | **重要硬件说明**：多数 Android 10+ 高通（ADSP/AFE）与联发科（CCIF）机型在基带 DSP 内部直连路由通话语音，未配置专用 ALSA 混音路由时内核不向常规 PCM 节点暴露上下行音频。`esim-managerd` 启动及通话前会自动探测 `/dev/snd/pcmC*D*` 与 `tinycap`/`tinyplay`；若检测到硬件隔离或未启用自定义混音配置，`/api/v1/calls/audio/capabilities` 将明确返回 `controlOnly: true`（`reason: "HAL_VOICE_PATH_ISOLATED"`），WebUI 自动提示**“通话信令控制已就绪 · 当前设备语音 DSP 隔离，音频保留在手机端”**，拨号、来电提醒、接听、挂断与 DTMF 依然 100% 可用 |

### 5. 双入口 WebUI 与安全架构

- **双入口无缝体验**：同一套前端产物同时服务于 **KernelSU / APatch 模块卡片 WebUI 按钮**（`module/webroot/`）和 **独立浏览器访问**（`go:embed` 内嵌于 `esim-managerd`）。
- **零外部依赖离线可用**：所有字体、图标、二维码解析器（`BarcodeDetector` + 本地 JS 解码器）与音频处理逻辑全部本地打包，在无公网的内网、飞行模式 Wi-Fi 或纯 WireGuard/Tailscale 隧道内均可完整运行。
- **纵深防御认证体系**：
  - 密码采用 **PBKDF2-HMAC-SHA256（600,000 次迭代 + 16 字节随机盐）** 存储于 `0600` 权限配置文件中，常量时间比对。
  - 登录签发 `HttpOnly; SameSite=Strict`（HTTPS 下自动附加 `Secure`）的 `esim_session` Cookie 与 API `Bearer` 令牌；修改密码会立即轮换会话签名密钥，强制吊销所有旧会话。
  - 所有 Cookie 认证的状态变更请求（`POST`/`PUT`/`PATCH`/`DELETE`）强制校验 `Origin`/`Referer` 与 `X-CSRF-Token`。
  - 登录接口内置按客户端 IP 的滑动窗口指数退避限流（5 分钟内失败 5 次锁定 60s～900s，返回 `429 Too Many Requests` 与 `Retry-After`）。

---

## 编译与打包指南

### 环境依赖

构建过程完全在宿主机（macOS / Linux）完成，**不需要安装 Android SDK 或 Android NDK**：

- **Go**：`1.27.1` 或更高版本（纯标准库编译，`CGO_ENABLED=0`）
- **Node.js & pnpm**：Node.js 20+ 与 `pnpm`（用于编译 `web/` TypeScript SPA）
- **Shell & 打包工具**：POSIX `dash`（用于验证 Android `ash` 兼容性）、`zip`、`unzip`、`python3`（用于校验 ELF 架构头与刷机包结构）

### 常用 Make 目标

```sh
# 1. 编译前端 WebUI 并同步静态产物至 module/webroot/ 与 internal/server/dist/
make build-web

# 2. 编译当前宿主机架构的 esim-managerd 二进制（输出至 dist/esim-managerd，便于本地 --mock 调试）
make build

# 3. 交叉编译全部 4 个 Android ABI 静态 ELF 二进制（输出至 dist/bin/<abi>/esim-managerd）
#    包含: arm64-v8a (arm64), armeabi-v7a (arm GOARM=7), x86_64 (amd64), x86 (386)
make build-all-arch

# 4. 一键完整构建并生成通用刷机包 dist/esim-manager-<version>-universal.zip
#    自动依次执行 build-all-arch -> build-web -> package_module.sh -> validate_module.sh --zip
make package

# 5. 运行全部 Go 单元测试
make test

# 6. 检查所有模块与构建脚本的 POSIX ash 语法（dash -n）、LF 换行符、无 bashism 及安装生命周期沙箱模拟
make lint-sh
```

### 在电脑端使用 `--mock` 模式本地预览与联调

无需真机即可在电脑上完整体验全部 WebUI 功能（含模拟多卡槽 eUICC、确认码/PPR Profile 下载、收发短信与双向通话音频流）：

```sh
make build-web build
./dist/esim-managerd \
  --mock \
  --config /tmp/esim-mock/config.json \
  --listen 127.0.0.1:8765 \
  --bootstrap-password "dev-password-123"
```

启动后在浏览器访问 `http://127.0.0.1:8765`，使用密码 `dev-password-123` 登录，还可在系统页面的 **Mock 模拟器面板** 一键注入模拟来信与来电。

---

## 刷入与使用指南（APatch / KernelSU / Magisk）

### 1. 模块刷入与管理器兼容性

1. 获取构建生成的 `dist/esim-manager-v0.1.0-universal.zip` 并传输至手机（满足 **Android 9 / API 28 及以上**）。
2. 打开对应的 Root 管理器刷入模块压缩包并重启设备：
   - **APatch（0.10+）**：进入 **APM 模块** 页面 -> 点击右下角安装 -> 选择刷机包 -> 重启。重启后模块卡片将同时显示 **WebUI** 按钮与 **操作（Action）** 按钮。
   - **KernelSU（v0.7 – v1.x+）**：进入 **模块** 页面 -> 点击安装 -> 选择刷机包 -> 重启。重启后可直接点击模块卡片上的 **WebUI** 按钮免密进入管理界面，或点击 **Action** 查看运行状态。
   - **Magisk（v24 – v28+）**：进入 **模块** -> **从本地安装** -> 选择刷机包 -> 重启。
     - **Magisk v28.0+** 原生支持模块卡片上的 **操作（Action）** 按钮，点击即可查看守护进程 PID、配置文件路径与当前 WebUI 访问地址（默认 `http://127.0.0.1:8765`）。
     - 若需要在应用内以 WebView 形式打开，也可搭配开源的 `KsuWebUI` / `WebUI-X` 应用，或直接在手机 Chrome/Firefox 浏览器中访问 `http://127.0.0.1:8765`。
3. **升级保留配置**：后续覆盖刷入新版本时，`customize.sh` 会自动保留 `/data/adb/esim_manager/config.json` 与证书数据，不会重置已修改的密码或网络配置。

### 2. 使用 `action.sh` 控制服务

开机后，`service.sh` 会在后台等待系统 `sys.boot_completed=1`，随后启动 `esim-managerd` 并提供崩溃指数退避守护与日志轮转（单文件上限 1 MB）。

除了在管理器界面点击 **Action** 按钮外，你也可以在 `adb shell su -c` 终端中直接调用 `action.sh`：

```sh
# 查看运行状态、PID、日志路径与当前监听 URL（若未运行会自动拉起：不带参数等同于 auto）
su -c '/data/adb/modules/esim_manager/action.sh status'

# 重启守护进程（修改 config.json 的监听地址或 TLS 配置后执行）
su -c '/data/adb/modules/esim_manager/action.sh restart'

# 停止 / 启动守护进程
su -c '/data/adb/modules/esim_manager/action.sh stop'
su -c '/data/adb/modules/esim_manager/action.sh start'
```

**常用日志与运行文件路径**：
- 守护进程运行日志：`/data/adb/esim_manager/logs/esim-managerd.log`
- 看门狗监控日志：`/data/adb/esim_manager/logs/service.log`
- 完全卸载清理：默认卸载模块会停止进程并保留 `/data/adb/esim_manager/config.json`；若希望卸载时彻底删除所有配置与证书，可在卸载前创建标记文件 `su -c 'touch /data/adb/esim_manager/purge_on_uninstall'`（或以 `ESIM_PURGE=1` 运行 `uninstall.sh`）。

### 3. 获取初始登录密码（Bootstrap Password）

出于安全考虑，`esim-managerd` **绝不使用弱默认密码**。

- **方式一：KernelSU / APatch 内置 WebUI 免密登录（推荐）**
  在 KernelSU 或 APatch 管理器中直接点击模块卡片上的 **WebUI** 按钮。前端检测到受信的 `window.ksu` 桥接后，会自动在本机调用 `esim-managerd auth-nonce` 生成 60 秒有效的一次性哈希随机数，并通过仅限 `127.0.0.1` 访问的 `/api/v1/auth/local-exchange` 自动建立登录会话。进入界面后可在 **系统与安全 -> 修改密码** 中设置你自己的远程登录密码。
- **方式二：Root 终端读取初始随机密码（适用于 Magisk 或独立浏览器首次登录）**
  首次启动且尚未配置密码时，`esim-managerd` 会自动生成 24 位高熵随机初始密码（哈希写入 `config.json`），你可以通过 Root Shell 查看初始密码：
  ```sh
  # 读取首次生成的初始密码文件（权限 0600，修改密码后将自动清理）或启动日志
  su -c 'cat /data/adb/esim_manager/data/bootstrap_password.txt 2>/dev/null || grep -i "bootstrap" /data/adb/esim_manager/logs/esim-managerd.log'
  ```
  你也可以在首次初始化或需要重置密码时，停止服务后通过命令行显式指定新密码：
  ```sh
  su -c '/data/adb/modules/esim_manager/action.sh stop'
  su -c '/data/adb/modules/esim_manager/bin/esim-managerd --config /data/adb/esim_manager/config.json --bootstrap-password "Your-Strong-New-Password!" --print-bootstrap'
  su -c '/data/adb/modules/esim_manager/action.sh start'
  ```

### 4. 配置文件详解（`/data/adb/esim_manager/config.json`）

默认配置文件位于 `/data/adb/esim_manager/config.json`（文件权限强制 `0600`，同样支持通过 `--config` 指定 `.yaml` / `.yml` 格式文件）。绝大多数参数均可直接在 WebUI 的 **系统设置** 页面可视化修改：

```json
{
  "listenAddr": "127.0.0.1:8765",
  "runtimeDir": "/data/adb/esim_manager",
  "tls": {
    "enabled": false,
    "autoSelfSigned": true,
    "certFile": "/data/adb/esim_manager/data/server.crt",
    "keyFile": "/data/adb/esim_manager/data/server.key",
    "sanHosts": []
  },
  "auth": {
    "passwordHash": "$pbkdf2-sha256$i=600000$...",
    "sessionSecret": "...",
    "sessionTtlMinutes": 1440
  },
  "trustedProxies": [],
  "allowedOrigins": [],
  "autoSendNotifications": true,
  "autoDeleteNotificationsAfterSend": false,
  "customIsdrAids": [
    "A0000005591010FFFFFFFF8900000100"
  ],
  "uiPrefs": {
    "theme": "system",
    "language": "zh-CN"
  },
  "audioConfig": {
    "enabled": false,
    "driver": "auto",
    "device": "",
    "captureCard": 0,
    "playbackCard": 0,
    "sampleRateHz": 16000,
    "channels": 1,
    "bitDepth": 16,
    "frameDurationMs": 20
  },
  "wecomPush": {
    "enabled": false,
    "webhookUrl": "",
    "msgType": "markdown",
    "includeSimInfo": true,
    "deviceName": "",
    "mentionedList": [],
    "mentionedMobileList": [],
    "filterKeywords": [],
    "retryCount": 3
  }
}
```

### 5. 安全配置远程访问（LAN / Tailscale / WireGuard + TLS）

`esim-managerd` 默认仅监听本机回环 `127.0.0.1:8765`。若尝试绑定非回环地址但 `auth.passwordHash` 为空，配置校验器会拒绝启动（防止无密码暴露 eSIM 与短信权限）。

#### 推荐方案 A：通过 Tailscale / WireGuard 组建私有加密网访问（最安全）

1. 在手机和电脑上登录同一 Tailscale 或 WireGuard 网络（假设手机分配到的虚拟网卡 IP 为 `100.101.102.103`）。
2. 先确保已完成初始密码初始化（并建议修改为你自己的强密码）。
3. 在 WebUI **系统与安全设置**（或编辑 `/data/adb/esim_manager/config.json`）中配置：
   - 将 `listenAddr` 设为虚拟网卡地址（例如 `"100.101.102.103:8443"`；若需同时兼顾局域网可设为 `"0.0.0.0:8443"`）。
   - 开启 **TLS / HTTPS**：现代浏览器要求非 `localhost` 域名必须处于 **HTTPS 安全上下文（Secure Context）** 才能调用摄像头扫描 eSIM 二维码（`navigator.mediaDevices.getUserMedia`）以及采集麦克风通话音频：
     - **一键自签名证书**：设置 `"tls": { "enabled": true, "autoSelfSigned": true, "sanHosts": ["100.101.102.103", "192.168.1.50", "phone.tailnet.ts.net"] }`，守护进程会自动生成有效期 825 天的 ECDSA P-256 证书并写入 `sanHosts` IP/域名。
     - **使用自有/Tailscale HTTPS 证书**：将证书与私钥放入 `/data/adb/esim_manager/certs/`，设置 `"enabled": true, "autoSelfSigned": false` 并填写 `"certFile"` 与 `"keyFile"`。
4. 执行重启使新监听地址与 TLS 生效：
   ```sh
   su -c '/data/adb/modules/esim_manager/action.sh restart'
   ```
5. 在远端浏览器访问 `https://100.101.102.103:8443` 即可安全管理 eSIM、收发短信与控制通话。（即使在未启用 TLS 的纯 HTTP 内网环境下，WebUI 也会优雅降级支持上传二维码截图文件或粘贴 `LPA:1$...` 字符串添加 eSIM。）

#### 推荐方案 B：配合 Caddy / Nginx 反向代理

保持 `listenAddr` 为 `"127.0.0.1:8765"`（或局域网内网端口），在反代配置转发 HTTP 与 WebSocket Upgrade 头，并在 `config.json` 中配置：
- `"trustedProxies": ["127.0.0.1/32"]`：仅当直连对端命中受信代理 CIDR 时才解析 `X-Forwarded-For` 用于真实客户端 IP 限流。
- `"allowedOrigins": ["https://esim.example.com"]`：允许反向代理外部域名通过严格 CSRF `Origin` 校验。

### 6. 自定义语音 HAL 与 TinyALSA 混音器配置

默认情况下，`audioConfig.enabled` 为 `false`，通话功能工作在 **纯信令控制模式**（远程拨号、来电弹窗、接听、挂断、DTMF、静音/免提切换均直接可用，通话声音保留在手机听筒/扬声器/蓝牙耳机）。

若你的设备内核与 SoC 声卡支持通过 ALSA PCM 节点采集与注入通话上下行语音（并安装了 `tinycap` / `tinyplay` / `tinymix`），可按以下步骤启用远程浏览器实时通话语音：

1. **探测手机声卡与 PCM 节点**：
   在通话状态下通过 Root Shell 查看可用声卡与 PCM 设备号：
   ```sh
   su -c 'cat /proc/asound/cards && ls -l /dev/snd/pcmC*D*'
   ```
2. **配置机型专属 `tinymix` 语音通路（视机型 SoC 而定）**：
   不同芯片平台（如 Qualcomm `MultiMedia1` <-> `VoiceMMode1`、三星/Exynos 或定制 AOSP ROM）的混音器开关名称各不相同，可通过 `su -c 'tinymix'` 查阅声卡控件，并在 `/data/adb/esim_manager/voice_mixer.json`（或通话前脚本）中保存路由控件与 PCM 设备参数。
3. **修改 `config.json` 中的 `audioConfig`**：
   ```json
   "audioConfig": {
     "enabled": true,
     "driver": "tinyalsa",
     "device": "hw:0,0",
     "captureCard": 0,
     "playbackCard": 0,
     "sampleRateHz": 16000,
     "channels": 1,
     "bitDepth": 16,
     "frameDurationMs": 20
   }
   ```
4. 重启服务后，在 WebUI **系统状态** 或请求 `GET /api/v1/calls/audio/capabilities` 即可确认 `supported: true`。若当前设备底层基带 DSP 强隔离导致无法打开有效 PCM 通路，守护进程会自动安全回退至 `HAL_VOICE_PATH_ISOLATED` 控制模式，绝不会影响正常接打电话。

---

## CLI 参数与 API 概览

### `esim-managerd` 命令行用法

```text
esim-managerd [flags]
esim-managerd auth-nonce [--config <path>]
esim-managerd version

Flags:
  --config <path>              配置文件路径（默认: /data/adb/esim_manager/config.json，支持 .json/.yaml/.yml）
  --listen <host:port>         覆盖配置文件中的监听地址（例如 127.0.0.1:8765 或 0.0.0.0:8443）
  --mock                       启用全内存确定性 Mock 模式（模拟 eUICC、SM-DP+/SM-DS、短信、通话与 PCM 音频流）
  --bootstrap-password <pw>    非交互式初始化或重置管理员登录密码
  --print-bootstrap            首次生成或指定初始密码时在标准输出打印明文初始密码并退出/启动
```

### REST & WebSocket API 路由分组（`/api/v1`）

| 模块 | 主要端点 | 说明 |
|---|---|---|
| **系统与认证** | `GET /health`, `GET /system/status`, `POST /auth/{login,logout,change-password,local-exchange}`, `GET\|PUT /settings` | 健康检查、设备与驱动状态、密码/本机 Nonce 登录、系统参数在线热更新 |
| **eSIM (OpenEUICC)** | `GET /euicc/{channels,compatibility}`, `GET /euicc/channels/:id/{info,profiles,notifications,apdu-log,diagnostics/export}`, `POST /euicc/channels/:id/download/initiate`, `POST /euicc/download/:sid/{confirm,cancel}`, `POST /euicc/channels/:id/profiles/:iccid/{enable,disable}`, `DELETE .../profiles/:iccid`, `PATCH .../nickname`, `POST .../smds/discover`, `POST .../memory-reset`, `GET\|PUT /euicc/isdr-aids` | 完整 SGP.22 多卡槽芯片、Profile 下载/启停/删除/改名、通知与诊断接口 |
| **短信 (SMS)** | `GET /sms/{sims,conversations,messages}`, `GET /sms/threads/:id`, `POST /sms/{segments/preview,send}`, `PATCH /sms/{messages/:id,threads/:id}/read`, `DELETE /sms/{messages/:id,threads/:id}`, `GET /sms/push/wecom/status`, `POST /sms/push/wecom/test` | SIM 订阅查询、会话与信箱分页检索、GSM-7/UCS-2 分段预览、短信发送与状态管理、企业微信机器人实时推送 |
| **通话与语音** | `GET /calls/{active,history,audio/capabilities}`, `DELETE /calls/history/:id`, `POST /calls/dial`, `POST /calls/:id/{answer,hangup,dtmf,control}`, `GET /calls/:id/audio` (Binary WS) | 实时通话信令控制、通话记录管理与双向 16 kHz PCM 二进制音频流 |
| **实时事件总线** | `GET /ws` (WebSocket JSON), `GET /events` (SSE) | 实时推送下载进度 (`euicc.*`)、新短信 (`sms.*`) 与来电/状态变更 (`call.*`) |

---

## English Quick-Start

**Esim-Manager** (`esim_manager`) is a universal systemless (`skip_mount`) Android Root module for **APatch**, **KernelSU (KSU)**, and **Magisk (v24–v28+)** on **Android 9 – 16 (API 28–36)**. Powered by a zero-CGO pure-Go static daemon (`esim-managerd`) and a zero-CDN bilingual TypeScript SPA, it brings full **OpenEUICC-parity eSIM management**, **SMS messaging**, and **remote call control + optional PCM voice streaming** to both your root manager's built-in WebView and any remote browser.

### Key Highlights

- **OpenEUICC-Complete Pure-Go SGP.22 LPA**: Full ASN.1 BER-TLV/DER `ES9+`, `ES10a/b/c`, and `ES11` implementation supporting internal eUICCs (including SGP.22 v3.x MEP ports), removable physical eSIM cards (**5ber**, **eSIM.me**, **estk.me**, **9eSIM**), and external OTG **USB CCID** smartcard readers via pure-Go Linux `usbfs`, Qualcomm `AF_QIPCRTR` QMI UIM, AT serial, and OMAPI/Framework drivers.
- **Complete Multi-SIM SMS & Call Center**: Read/search/delete SMS conversations & boxes (`content://sms` + Direct Boot `mmssms.db` fallback), live GSM-7 vs UCS-2 multipart calculator, multi-SIM `subId` sending, real-time incoming SMS/call WebSocket alerts, remote Dial/Answer/Hangup/DTMF/Mute/Speaker/Hold, and TinyALSA 16 kHz PCM WebSocket voice streaming with explicit `HAL_VOICE_PATH_ISOLATED` control-only fallback.
- **Dual-Entry Hardened WebUI**: Seamless zero-password loopback login inside KernelSU/APatch (`window.ksu` single-use `auth-nonce`), plus PBKDF2-HMAC-SHA256 (600k iterations), `HttpOnly; SameSite=Strict` HMAC sessions, strict CSRF validation, login rate-limiting, and native ECDSA/custom TLS for remote access.

### Build & Package (Zero Android SDK/NDK Required)

Prerequisites: **Go 1.27.1+**, **Node.js 20+ & `pnpm`**, **POSIX `dash`**, **`zip`**, and **`python3`**.

```sh
# Build SPA assets, cross-compile static Linux ELFs (arm64-v8a, armeabi-v7a, x86_64, x86),
# package universal flashable ZIP, and run structural + POSIX ash installer validations:
make package
# Output: dist/esim-manager-v0.1.0-universal.zip

# Individual build & verification targets:
make build-web        # Build TypeScript SPA and sync to module/webroot & internal/server/dist
make build-all-arch   # Cross-compile static CGO_ENABLED=0 binaries for all 4 Android ABIs
make build            # Build host binary (dist/esim-managerd) for local --mock testing
make test             # Run Go test suite
make lint-sh          # Run dash -n & simulated APatch/KSU/Magisk dry-run lifecycle checks
```

### Flashing, Bootstrap Password & Remote Setup

1. **Flash & Reboot**: Install `dist/esim-manager-*-universal.zip` in **APatch**, **KernelSU**, or **Magisk**, then reboot. `service.sh` automatically launches and supervises `esim-managerd` once `sys.boot_completed=1`.
2. **Open WebUI & Authenticate**:
   - **KernelSU / APatch**: Tap the **WebUI** button on the module card — `window.ksu` automatically exchanges a single-use loopback nonce without typing a password.
   - **Magisk / Standalone Browser**: Open `http://127.0.0.1:8765` (tap **Action** in Magisk v28+ or run `su -c '/data/adb/modules/esim_manager/action.sh status'` to check status/URL). Retrieve the auto-generated 24-character initial password via root shell:
     ```sh
     su -c 'cat /data/adb/esim_manager/data/bootstrap_password.txt 2>/dev/null || grep -i "bootstrap" /data/adb/esim_manager/logs/esim-managerd.log'
     ```
     Change your password right away in **Settings -> Security**.
3. **Safe Remote Access (Tailscale / WireGuard / LAN + TLS)**:
   - Edit `/data/adb/esim_manager/config.json` (mode `0600`) or use the WebUI Settings tab: set `"listenAddr"` to your Tailscale/WireGuard IP (e.g. `"100.x.y.z:8443"`) or `"0.0.0.0:8443"`, and set `"tls": { "enabled": true, "autoSelfSigned": true, "sanHosts": ["100.x.y.z"] }` (HTTPS is required by browsers on non-localhost origins for camera QR scanning and WebAudio mic access).
   - Restart the daemon: `su -c '/data/adb/modules/esim_manager/action.sh restart'`.
4. **Custom Voice Audio HAL**: By default `audioConfig.enabled` is `false` (or gracefully reports `HAL_VOICE_PATH_ISOLATED` on DSP-isolated SoCs while keeping full call signaling/DTMF active). On devices with accessible ALSA voice PCM routes, configure `audioConfig` (`enabled: true`, `driver: "tinyalsa"`, `device`, `captureCard`, `playbackCard`) in `/data/adb/esim_manager/config.json` alongside your device's `tinymix` voice path setup.
