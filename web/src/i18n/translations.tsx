import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';

export type Locale = 'zh-CN' | 'en-US';
export type ThemeMode = 'dark' | 'light' | 'system';

const zhCN = {
  appTitle: 'Esim-Manager',
  appSubtitle: 'OpenEUICC eSIM · 短信 · 远程通话控制台',
  navEuicc: 'eSIM 管理',
  navSms: '短信中心',
  navCalls: '通话与语音',
  navSystem: '系统与安全',

  // Auth & Connection
  loginTitle: '远程管理认证',
  loginSubtitle: '请输入守护进程密码，或在 KernelSU / APatch 管理器内免密登录',
  loginPasswordLabel: '管理员访问密码',
  loginPasswordPlaceholder: '输入初始化密码或自定义密码…',
  loginSubmit: '安全登录',
  loginLoggingIn: '正在验证…',
  loginKsuAutoTrying: '检测到 KernelSU / APatch 环境，正在执行本地免密认证…',
  loginKsuRetry: '使用 Root 管理器免密登录',
  loginRateLimited: '密码尝试过多，请在 {sec} 秒后重试',
  logout: '退出登录',
  wsConnected: '实时通道在线 (WS)',
  sseConnected: '实时通道在线 (SSE)',
  wsConnecting: '实时通道重连中…',
  wsDisconnected: '实时通道离线',
  ksuModeBadge: 'KSU/APatch 本地桥接',
  mockModeBadge: '模拟演练模式 (MOCK)',

  // Common actions
  refresh: '刷新',
  cancel: '取消',
  confirm: '确认',
  save: '保存',
  saving: '保存中…',
  delete: '删除',
  edit: '编辑',
  close: '关闭',
  copy: '复制',
  copied: '已复制到剪贴板',
  search: '搜索…',
  loading: '加载中…',
  empty: '暂无数据',
  prevPage: '上一页',
  nextPage: '下一页',
  allSims: '全部 SIM 卡',
  simInactiveLabel: '历史卡',
  smsHistoricalSims: '历史 SIM 卡 ({count})',

  // eSIM Console
  euiccChannelsTitle: 'eUICC 芯片与读卡器通道',
  euiccNoChannels: '未检测到可用的 eUICC 槽位或外置读卡器，请运行兼容性检测或插入 5ber / CCID 读卡器',
  euiccCompatBtn: '兼容性检测',
  euiccChipInfoBtn: '芯片详情 (EID/Info2)',
  euiccAddProfileBtn: '下载 / 添加配置',
  euiccTabProfiles: '已装配置',
  euiccTabNotifications: '通知队列',
  euiccTabDiagnostics: '高级与诊断',
  euiccShowUnfiltered: '显示测试/预置配置 (Unfiltered)',
  euiccInternalBadge: '内置 eUICC',
  euiccRemovableBadge: '可插拔 eSIM',
  euiccUsbBadge: 'USB CCID',
  euiccMepBadge: 'MEP 多端口',
  euiccAvailable: '就绪',
  euiccUnavailable: '不可用',
  euiccShowUnavailable: '显示不可用通道 ({count})',
  euiccHideUnavailable: '隐藏不可用通道',
  euiccChannelUnavailableHint: '当前通道暂不可用（空卡槽或未检测到 ISD-R），请切换至绿色“就绪”通道或点击刷新重新探测。',

  // Chip Info Drawer
  chipEid: '芯片 EID',
  chipAtr: '复位应答 (ATR)',
  chipDefaultSmdp: '默认 SM-DP+ 服务器',
  chipDefaultSmdpPlaceholder: '例如 smdp.gsma.com',
  chipSaveSmdp: '更新地址',
  chipSmdpSaved: '默认 SM-DP+ 地址已更新',
  chipRootSmds: '根发现服务器 (Root SM-DS)',
  chipSvn: 'SGP.22 规范版本 (SVN)',
  chipFirmware: '芯片固件版本',
  chipFreeNvram: '可用非易失存储 (NVRAM)',
  chipFreeRam: '可用易失内存 (RAM)',
  chipInstalledApps: '已安装应用数',
  chipSas: 'SAS 安全认证号',
  chipPpVersion: '保护轮廓版本 (PP)',
  chipGpVersion: 'GlobalPlatform 版本',
  chipLpaMode: 'LPA / MEP 模式',
  chipCapabilities: 'RSP 与 UICC 能力集',
  chipCiPkIds: '受信根证书标识 (CI PKID)',
  chipPortsTitle: 'MEP 逻辑端口映射',

  // Profiles
  profileEnabled: '已启用',
  profileDisabled: '已停用',
  profileClassOperational: '正式运营',
  profileClassTest: '测试卡',
  profileClassProvisioning: '预置引导',
  profileEnable: '启用',
  profileDisable: '停用',
  profileDelete: '删除',
  profileEditNickname: '修改备注名',
  profileNicknamePlaceholder: '输入备注名（最多 64 UTF-8 字节）',
  profileNicknameBytes: '{used}/64 字节',
  profileNicknameTooLong: '备注名超出 64 UTF-8 字节限制',
  profileSelectPort: '选择启用目标 MEP 端口',
  profilePpr1Badge: 'PPR1 禁止停用',
  profilePpr2Badge: 'PPR2 禁止删除',
  profilePpr3Badge: 'PPR3 停用即删',
  profileDeleteDisabledHint: '请先停用该配置文件后再执行删除',
  profileConfirmDelete: '确定永久删除配置文件 {name} ({iccid}) 吗？此操作不可恢复！',
  profileDeletedToast: '配置文件已永久删除',
  profilePpr2DeleteWarn: '警告：该配置带有 PPR2（策略禁止删除）标记，芯片可能会拒绝删除请求。仍要尝试吗？',
  profileForceDisableTitle: '强制停用确认',
  profileForceDisableDesc: '该配置包含 PPR1 策略限制或是最后一张启用的正式配置。停用可能导致设备失去蜂窝数据连接，是否强制停用？',
  profileForceDisableConfirm: '强制停用',
  profileEmpty: '当前 eUICC 通道尚无配置文件，点击右上角「下载 / 添加配置」开始安装',

  // Compatibility Modal
  compatModalTitle: 'OpenEUICC 硬件与通道兼容性检测',
  compatSupported: '完全支持',
  compatUnsupported: '受限 / 不可用',

  // Download Wizard
  wizardTitle: '下载并安装 eSIM 配置文件',
  wizardTabPaste: '激活码粘贴',
  wizardTabQr: '二维码扫描 / 图片',
  wizardTabManual: '手动 SM-DP+',
  wizardTabSmds: 'SM-DS 发现',
  wizardAcLabel: 'GSMA 激活码字符串 (LPA:1$...)',
  wizardAcPlaceholder: 'LPA:1$smdp.example.com$MATCHING-ID$OID$1',
  wizardParsedPreview: '激活码实时解析预览',
  wizardSmdpAddr: 'SM-DP+ 地址',
  wizardMatchingId: '匹配标识 (Matching ID)',
  wizardOid: 'OID 对象标识 (可选)',
  wizardImei: '绑定设备 IMEI (可选)',
  wizardCcRequired: '需要确认码 (Confirmation Code)',
  wizardQrUploadTitle: '上传或粘贴二维码图片',
  wizardQrUploadHint: '支持 PNG / JPG / WebP 截图（内置 BarcodeDetector + jsQR 双引擎离线解码）',
  wizardQrSelectFile: '选择二维码图片',
  wizardQrCameraStart: '启动摄像头扫码',
  wizardQrCameraStop: '停止摄像头',
  wizardQrInsecureHint: '当前通过非加密 HTTP 远程访问，浏览器限制摄像头调用；请使用上方「选择二维码图片」上传，或在「系统与安全」开启 HTTPS/TLS。',
  wizardQrDecoded: '成功解析二维码：{raw}',
  wizardQrFailed: '未在图片中识别到有效的二维码，请确保图片清晰完整',
  wizardSmdsAddrLabel: 'SM-DS 服务器地址（留空使用芯片默认 Root SM-DS）',
  wizardSmdsQueryBtn: '检索待下载配置',
  wizardSmdsEmpty: '当前 EID 在 SM-DS 服务器上暂无挂起的配置推送事件',
  wizardSmdsDownloadBtn: '一键拉取',
  wizardInitiateBtn: '连接 SM-DP+ 并验证芯片',
  wizardInitiating: '正在执行 ES10b/ES9+ 双向认证…',
  wizardStep2Title: '确认配置文件元数据与策略',
  wizardTxId: '事务编号 (Transaction ID)',
  wizardPprWarnTitle: '检测到运营商策略规则 (PPR) 限制',
  wizardCcInputLabel: '运营商确认码 (Confirmation Code)',
  wizardCcInputPlaceholder: '请输入运营商提供的确认码 / PIN',
  wizardConfirmInstallBtn: '确认下载并写入 eUICC',
  wizardInstalling: '正在分段写入 Bound Profile Package…',
  wizardCancelSessionBtn: '取消并释放会话',
  wizardSuccessTitle: 'eSIM 配置文件安装成功！',

  // Notifications
  notifFilterAll: '全部操作',
  notifOpInstall: '安装 (install)',
  notifOpEnable: '启用 (enable)',
  notifOpDisable: '停用 (disable)',
  notifOpDelete: '删除 (delete)',
  notifRemoveAfter: '成功上报后从芯片闪存移除通知',
  notifProcessAll: '批量上报全部',
  notifProcessSingle: '上报 SM-DP+',
  notifDeleteSingle: '直接移除',
  notifEmpty: '当前芯片无挂起的通知记录',
  notifBatchDone: '批量处理完成：成功 {ok} 条，失败 {fail} 条',

  // Diagnostics & Memory Reset
  diagApduTitle: '实时 APDU 指令追踪日志',
  diagExportBtn: '一键导出诊断包 JSON',
  diagIsdrTitle: '自定义 ISD-R AID 列表',
  diagIsdrDesc: '针对非标可插拔 eSIM（如定制 5ber / estk.me / 9eSIM 固件）按顺序回退选择 ISD-R AID（每行一个偶数字节十六进制 AID）',
  diagIsdrResetDefault: '恢复 GSMA 标准 AID',
  diagIsdrSaved: '自定义 ISD-R AID 列表已保存',
  diagResetTitle: '危险区域：eUICC 芯片内存重置 (BF34)',
  diagResetDesc: '此操作将向 eUICC 发送工厂级擦除指令，所选类型的全部 eSIM 配置将被永久清除且无法找回！',
  diagResetOptOperational: '擦除所有正式运营配置文件 (Operational)',
  diagResetOptTest: '擦除所有测试配置文件 (Field-Loaded Test)',
  diagResetOptDefaultDp: '重置默认 SM-DP+ 服务器地址',
  diagResetConfirmLabel: '安全验证：请输入当前芯片 EID 的最后 4 位或更多字符 ({eidTail})',
  diagResetExecuteBtn: '确认执行芯片重置',
  diagResetDone: 'eUICC 内存重置已完成',

  // SMS Manager
  smsModeThreads: '会话列表',
  smsModeBoxes: '系统信箱',
  smsNewBtn: '新建短信',
  smsBoxAll: '全部短信',
  smsBoxInbox: '收件箱',
  smsBoxSent: '已发送',
  smsBoxDraft: '草稿箱',
  smsBoxOutbox: '发件箱',
  smsBoxFailed: '发送失败',
  smsBoxQueued: '队列中',
  smsSearchThreads: '搜索号码或短信内容…',
  smsMarkRead: '标为已读',
  smsMarkUnread: '标为未读',
  smsDeleteThread: '删除会话',
  smsConfirmDeleteThread: '确定删除与 {addr} 的整个会话吗？此操作将永久删除该会话下的所有短信。',
  smsThreadDeletedToast: '会话已删除',
  smsSelectThreadHint: '从左侧选择一个会话查看聊天记录，或点击「新建短信」发起发送',
  smsRecipientLabel: '收件人号码',
  smsRecipientPlaceholder: '输入手机号或服务号，例如 +8613800138000',
  smsSimSelectLabel: '发送卡槽 / 订阅 (subId)',
  smsDeliveryReport: '请求送达回执 (Delivery Report)',
  smsBodyPlaceholder: '输入短信内容（自动计算 GSM-7 / UCS-2 编码与分段）…',
  smsSendBtn: '发送短信',
  smsSending: '发送中…',
  smsSendingBadge: '发送中…',
  smsSentToast: '短信已发送',
  smsQueuedToast: '已提交运营商发送中，等待网络确认…',
  smsFailedToast: '短信发送失败',
  smsIncomingToast: '收到来自 {from} 的新短信',
  smsSegmentIndicator: '{enc} 编码 · {chars} 字符 · {segs} 条分段（本段剩余 {rem}）',

  // Calls & Voice Audio
  callStateIdle: '空闲',
  callStateRinging: '来电振铃中',
  callStateDialing: '正在呼叫…',
  callStateActive: '通话中',
  callStateHolding: '通话保持',
  callStateDisconnected: '通话已结束',
  callIncomingToast: '来电振铃：{number}',
  callAnswer: '接听',
  callHangup: '挂断',
  callReject: '拒接',
  callMute: '静音',
  callUnmute: '取消静音',
  callSpeaker: '免提扬声器',
  callHold: '保持',
  callUnhold: '恢复通话',
  callKeypadToggle: 'DTMF 拨号盘',
  callDialBtn: '发起呼叫',
  callNumberPlaceholder: '输入电话号码或 USSD (*#06#)…',
  callAudioTitle: '浏览器远程实时语音桥接 (WebSocket PCM)',
  callAudioIsolatedBanner: '通话信令控制已就绪 · 当前设备语音DSP隔离，音频保留在手机端',
  callAudioConnect: '接入实时语音通道',
  callAudioDisconnect: '断开浏览器语音',
  callAudioStreaming: '双向 16kHz PCM 实时通话音频传输中',
  callAudioMicLevel: '麦克风上行 (0x02)',
  callAudioSpkLevel: '听筒下行 (0x01)',
  callHistoryTitle: '通话记录',
  callFilterAll: '全部',
  callFilterIncoming: '呼入',
  callFilterOutgoing: '呼出',
  callFilterMissed: '未接',
  callFilterRejected: '拒接',
  callClickToDial: '点击回拨',

  // System, Security & Mock
  sysStatusTitle: '守护进程与硬件环境状态',
  sysRootManager: 'Root 管理器',
  sysArchAbi: 'CPU 架构 / ABI',
  sysAndroidApi: 'Android API 级别',
  sysUptime: '守护进程运行时间',
  sysActiveDrivers: '已激活底层驱动',
  sysAudioHal: '语音音频 HAL 能力',
  sysRemoteTitle: '远程访问与安全配置',
  sysRemoteTipTitle: '远程访问说明（电脑 / 局域网 / Tailscale / WireGuard）',
  sysRemoteTipBody:
    '默认监听 127.0.0.1:8765 仅限手机本机访问（APatch / KernelSU WebView）。如需从电脑或局域网/VPN 远程访问：1）先在右侧设置强密码；2）将监听地址修改为 0.0.0.0（端口 8765，可同时开启 HTTPS/TLS）；3）保存后在 Root 管理器点击模块 Action 重启服务即可生效。',
  sysCurrentListenAddr: '当前生效监听地址：{addr}',
  sysBindAddress: '监听绑定地址 (Bind IP)',
  sysPort: '监听端口 (Port)',
  sysNonLoopbackWarn: '注意：绑定到 0.0.0.0 或局域网/VPN 地址将允许网络访问，强烈建议同时开启内置 HTTPS/TLS 并使用强密码！',
  sysTlsEnabled: '启用内置 HTTPS / TLS 加密（远程摄像头扫码与麦克风语音必需）',
  sysTlsAutoSelfSigned: '自动生成 ECDSA P-256 自签名证书',
  sysTlsCertFile: 'TLS 证书路径 (certFile)',
  sysTlsKeyFile: 'TLS 私钥路径 (keyFile)',
  sysSessionTtl: '会话有效期（分钟）',
  sysAutoSendNotif: 'eSIM 操作后自动上报通知至 SM-DP+',
  sysAutoDelNotif: '通知上报成功后自动从芯片删除',
  sysSaveSettings: '保存系统配置',
  sysSettingsSaved: '系统安全配置已保存（监听地址/TLS 变更将在守护进程重启后生效）',
  sysPasswordTitle: '修改管理员访问密码',
  sysCurPassword: '当前密码',
  sysNewPassword: '新密码（至少 8 位）',
  sysConfirmPassword: '确认新密码',
  sysPasswordMismatch: '两次输入的新密码不一致',
  sysChangePwBtn: '更新密码并轮换会话密钥',
  sysPasswordChanged: '密码已更新，旧会话已失效，请使用新密码重新登录',

  // WeCom Bot SMS Push
  wecomTitle: '企业微信机器人短信推送',
  wecomSubtitle: '收到新短信时自动通过企业微信群机器人 Webhook 实时推送（保存后立即生效，无需重启）',
  wecomEnabled: '启用企业微信机器人自动推送',
  wecomWebhookLabel: '机器人 Webhook 地址',
  wecomWebhookPlaceholder: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...',
  wecomWebhookMaskedHint: '已配置：{masked}（留空将保留现有密钥）',
  wecomWebhookClearPending: '已标记清除当前 Webhook（点击保存后生效）',
  wecomClearWebhook: '清除',
  wecomUndoClear: '撤销清除',
  wecomMsgTypeLabel: '消息格式',
  wecomMsgMarkdown: 'Markdown 卡片（推荐）',
  wecomMsgText: '纯文本 Text（支持 @提醒）',
  wecomDeviceNameLabel: '设备标识名称（可选）',
  wecomDeviceNamePlaceholder: '例如：Meizu 18 Pro / 英国保号机',
  wecomIncludeSimInfo: '推送消息中附带接收 SIM 卡与号码信息',
  wecomKeywordsLabel: '关键词过滤（可选，逗号分隔；留空则推送全部短信）',
  wecomKeywordsPlaceholder: '例如：验证码, OTP, 银行, 10086',
  wecomMentionedListLabel: '提及成员 UserID（Text 模式生效，逗号分隔，支持 @all）',
  wecomMentionedMobileLabel: '提及手机号（Text 模式生效，逗号分隔）',
  wecomRetryLabel: '失败重试次数 (0–5)',
  wecomStatusOn: '企微推送: 已启用',
  wecomStatusOff: '企微推送: 未启用',
  wecomStatusConfigured: 'Webhook 已配置',
  wecomStatusUnconfigured: '未配置 Webhook',
  wecomStatusSent: '已推送 {count}',
  wecomStatusFailed: '失败 {count}',
  wecomStatusLastOk: '最近成功：{time}',
  wecomStatusLastErr: '最近错误：{err}',
  wecomTestBtn: '发送测试消息',
  wecomTesting: '测试发送中…',
  wecomTestOk: '测试消息已发送至企业微信 ({ms}ms)',
  wecomSaveBtn: '保存推送设置',
  wecomSavedToast: '企业微信推送设置已保存并立即生效',

  // Mock Simulator
  mockTitle: '开发者模拟演练台 (--mock 模式专属)',
  mockSubtitle: '当前运行于确定性内存模拟环境，可一键注入来电、远端接听/挂断与收到短信事件以测试全链路实时推送',
  mockSmsTitle: '模拟收到新短信',
  mockSmsFrom: '模拟发送方号码',
  mockSmsBody: '模拟短信正文',
  mockSmsTrigger: '注入来信 (POST /mock/sms/receive)',
  mockCallTitle: '模拟来电与远端通话状态',
  mockCallNumber: '模拟主叫号码',
  mockCallIncomingBtn: '触发模拟来电振铃',
  mockCallRemoteAnswerBtn: '模拟对方接听',
  mockCallRemoteHangupBtn: '模拟对方挂断',
};

const enUS: typeof zhCN = {
  appTitle: 'Esim-Manager',
  appSubtitle: 'OpenEUICC eSIM · SMS · Remote Voice Console',
  navEuicc: 'eSIM Console',
  navSms: 'SMS Manager',
  navCalls: 'Phone & Voice',
  navSystem: 'System & Security',

  loginTitle: 'Remote Access Authentication',
  loginSubtitle: 'Sign in with daemon password or zero-password KernelSU / APatch local bridge',
  loginPasswordLabel: 'Administrator Password',
  loginPasswordPlaceholder: 'Enter bootstrap or custom password…',
  loginSubmit: 'Sign In',
  loginLoggingIn: 'Signing in…',
  loginKsuAutoTrying: 'KernelSU / APatch WebView detected — exchanging loopback nonce…',
  loginKsuRetry: 'Zero-Password Login via Root Manager',
  loginRateLimited: 'Too many login attempts. Retry in {sec}s',
  logout: 'Sign Out',
  wsConnected: 'Live WS Connected',
  sseConnected: 'Live SSE Connected',
  wsConnecting: 'Reconnecting…',
  wsDisconnected: 'Offline',
  ksuModeBadge: 'KSU/APatch Bridge',
  mockModeBadge: 'MOCK MODE',

  refresh: 'Refresh',
  cancel: 'Cancel',
  confirm: 'Confirm',
  save: 'Save',
  saving: 'Saving…',
  delete: 'Delete',
  edit: 'Edit',
  close: 'Close',
  copy: 'Copy',
  copied: 'Copied to clipboard',
  search: 'Search…',
  loading: 'Loading…',
  empty: 'No items found',
  prevPage: 'Prev',
  nextPage: 'Next',
  allSims: 'All SIMs',
  simInactiveLabel: 'Inactive',
  smsHistoricalSims: 'Historical SIMs ({count})',

  euiccChannelsTitle: 'eUICC Slots & Smartcard Channels',
  euiccNoChannels: 'No eUICC slots or USB CCID readers detected. Run Compatibility Check or connect a reader.',
  euiccCompatBtn: 'Compatibility Check',
  euiccChipInfoBtn: 'Chip Info (EID/Info2)',
  euiccAddProfileBtn: 'Add / Download Profile',
  euiccTabProfiles: 'Profiles',
  euiccTabNotifications: 'Notifications',
  euiccTabDiagnostics: 'Advanced & Diagnostics',
  euiccShowUnfiltered: 'Show Unfiltered Profiles (Test/Provisioning)',
  euiccInternalBadge: 'Internal eUICC',
  euiccRemovableBadge: 'Removable eSIM',
  euiccUsbBadge: 'USB CCID',
  euiccMepBadge: 'MEP Ports',
  euiccAvailable: 'Ready',
  euiccUnavailable: 'Unavailable',
  euiccShowUnavailable: 'Show unavailable ({count})',
  euiccHideUnavailable: 'Hide unavailable',
  euiccChannelUnavailableHint: 'This channel is currently unavailable (empty slot or no ISD-R detected). Select a green Ready channel or click Refresh.',

  chipEid: 'Chip EID',
  chipAtr: 'Answer To Reset (ATR)',
  chipDefaultSmdp: 'Default SM-DP+ Address',
  chipDefaultSmdpPlaceholder: 'e.g. smdp.gsma.com',
  chipSaveSmdp: 'Save DP+',
  chipSmdpSaved: 'Default SM-DP+ address updated',
  chipRootSmds: 'Root SM-DS Address',
  chipSvn: 'SGP.22 Spec Version (SVN)',
  chipFirmware: 'Firmware Version',
  chipFreeNvram: 'Free Non-Volatile Memory (NVRAM)',
  chipFreeRam: 'Free Volatile Memory (RAM)',
  chipInstalledApps: 'Installed Applications',
  chipSas: 'SAS Accreditation',
  chipPpVersion: 'Protection Profile (PP)',
  chipGpVersion: 'GlobalPlatform Version',
  chipLpaMode: 'LPA / MEP Mode',
  chipCapabilities: 'RSP & UICC Capabilities',
  chipCiPkIds: 'Trusted CI PKIDs',
  chipPortsTitle: 'MEP Logical Port Mapping',

  profileEnabled: 'Enabled',
  profileDisabled: 'Disabled',
  profileClassOperational: 'Operational',
  profileClassTest: 'Test',
  profileClassProvisioning: 'Provisioning',
  profileEnable: 'Enable',
  profileDisable: 'Disable',
  profileDelete: 'Delete',
  profileEditNickname: 'Edit Nickname',
  profileNicknamePlaceholder: 'Nickname (max 64 UTF-8 bytes)',
  profileNicknameBytes: '{used}/64 bytes',
  profileNicknameTooLong: 'Nickname exceeds 64 UTF-8 bytes',
  profileSelectPort: 'Select Target MEP Port',
  profilePpr1Badge: 'PPR1 No-Disable',
  profilePpr2Badge: 'PPR2 No-Delete',
  profilePpr3Badge: 'PPR3 Auto-Delete',
  profileDeleteDisabledHint: 'Disable this profile before deleting it',
  profileConfirmDelete: 'Permanently delete profile {name} ({iccid})? This cannot be undone!',
  profileDeletedToast: 'Profile permanently deleted',
  profilePpr2DeleteWarn: 'Warning: This profile sets PPR2 (delete disallowed). The eUICC may refuse deletion. Proceed anyway?',
  profileForceDisableTitle: 'Force Disable Confirmation',
  profileForceDisableDesc: 'This profile carries PPR1 restrictions or is the last active operational profile. Disabling may drop cellular connectivity. Force disable?',
  profileForceDisableConfirm: 'Force Disable',
  profileEmpty: 'No profiles installed on this eUICC channel. Click "Add / Download Profile" to install one.',

  compatModalTitle: 'OpenEUICC Hardware & Transport Compatibility',
  compatSupported: 'Supported',
  compatUnsupported: 'Unavailable',

  wizardTitle: 'Download & Install eSIM Profile',
  wizardTabPaste: 'Paste Code',
  wizardTabQr: 'QR Image / Camera',
  wizardTabManual: 'Manual SM-DP+',
  wizardTabSmds: 'SM-DS Discovery',
  wizardAcLabel: 'GSMA Activation Code (LPA:1$...)',
  wizardAcPlaceholder: 'LPA:1$smdp.example.com$MATCHING-ID$OID$1',
  wizardParsedPreview: 'Live Activation Code Preview',
  wizardSmdpAddr: 'SM-DP+ Address',
  wizardMatchingId: 'Matching ID',
  wizardOid: 'OID (Optional)',
  wizardImei: 'IMEI (Optional)',
  wizardCcRequired: 'Confirmation Code Required',
  wizardQrUploadTitle: 'Upload or Paste QR Code Image',
  wizardQrUploadHint: 'Supports PNG / JPG / WebP screenshots (offline BarcodeDetector + jsQR engine)',
  wizardQrSelectFile: 'Choose QR Image',
  wizardQrCameraStart: 'Start Camera Scan',
  wizardQrCameraStop: 'Stop Camera',
  wizardQrInsecureHint: 'Camera access requires HTTPS or localhost. Upload a QR image above or enable TLS in System Settings.',
  wizardQrDecoded: 'Decoded QR: {raw}',
  wizardQrFailed: 'No valid QR code detected in image. Try a clearer crop.',
  wizardSmdsAddrLabel: 'SM-DS Server Address (blank for chip Root SM-DS)',
  wizardSmdsQueryBtn: 'Discover Pending Events',
  wizardSmdsEmpty: 'No pending profile events found on SM-DS for this EID',
  wizardSmdsDownloadBtn: 'Download',
  wizardInitiateBtn: 'Authenticate with SM-DP+',
  wizardInitiating: 'Running ES10b/ES9+ mutual authentication…',
  wizardStep2Title: 'Review Profile Metadata & Policy Rules',
  wizardTxId: 'Transaction ID',
  wizardPprWarnTitle: 'Profile Policy Rules (PPR) Warning',
  wizardCcInputLabel: 'Confirmation Code',
  wizardCcInputPlaceholder: 'Enter carrier confirmation code',
  wizardConfirmInstallBtn: 'Confirm & Install to eUICC',
  wizardInstalling: 'Loading segmented Bound Profile Package…',
  wizardCancelSessionBtn: 'Cancel Session',
  wizardSuccessTitle: 'Profile Installed Successfully!',

  notifFilterAll: 'All Operations',
  notifOpInstall: 'Install',
  notifOpEnable: 'Enable',
  notifOpDisable: 'Disable',
  notifOpDelete: 'Delete',
  notifRemoveAfter: 'Remove notification from eUICC NVRAM after send',
  notifProcessAll: 'Process All',
  notifProcessSingle: 'Process',
  notifDeleteSingle: 'Delete',
  notifEmpty: 'No pending notifications on this eUICC',
  notifBatchDone: 'Processed notifications: {ok} succeeded, {fail} failed',

  diagApduTitle: 'Live APDU Trace Log',
  diagExportBtn: 'Export Diagnostics JSON',
  diagIsdrTitle: 'Custom ISD-R AID Fallback List',
  diagIsdrDesc: 'Fallback ISD-R AIDs probed sequentially for removable eSIM cards (5ber / estk.me / 9eSIM), one hex AID per line',
  diagIsdrResetDefault: 'Reset to GSMA Default',
  diagIsdrSaved: 'Custom ISD-R AIDs updated',
  diagResetTitle: 'Danger Zone: Guarded eUICC Memory Reset (BF34)',
  diagResetDesc: 'Sends ES10c EuiccMemoryReset to permanently wipe selected profile classes from chip NVRAM.',
  diagResetOptOperational: 'Delete Operational Profiles',
  diagResetOptTest: 'Delete Field-Loaded Test Profiles',
  diagResetOptDefaultDp: 'Reset Default SM-DP+ Address',
  diagResetConfirmLabel: 'Type at least the last 4 digits of chip EID ({eidTail}) to unlock',
  diagResetExecuteBtn: 'Execute Memory Reset',
  diagResetDone: 'eUICC Memory Reset completed',

  smsModeThreads: 'Conversations',
  smsModeBoxes: 'System Boxes',
  smsNewBtn: 'Compose SMS',
  smsBoxAll: 'All Messages',
  smsBoxInbox: 'Inbox',
  smsBoxSent: 'Sent',
  smsBoxDraft: 'Drafts',
  smsBoxOutbox: 'Outbox',
  smsBoxFailed: 'Failed',
  smsBoxQueued: 'Queued',
  smsSearchThreads: 'Search number or message text…',
  smsMarkRead: 'Mark Read',
  smsMarkUnread: 'Mark Unread',
  smsDeleteThread: 'Delete Thread',
  smsConfirmDeleteThread: 'Delete entire conversation with {addr}? All messages in this thread will be permanently removed.',
  smsThreadDeletedToast: 'Conversation deleted',
  smsSelectThreadHint: 'Select a conversation on the left or click Compose SMS',
  smsRecipientLabel: 'Recipient Number',
  smsRecipientPlaceholder: 'e.g. +14155550100',
  smsSimSelectLabel: 'SIM Subscription (subId)',
  smsDeliveryReport: 'Request Delivery Report',
  smsBodyPlaceholder: 'Type message (live GSM-7 / UCS-2 & multipart counter)…',
  smsSendBtn: 'Send SMS',
  smsSending: 'Sending…',
  smsSendingBadge: 'Sending…',
  smsSentToast: 'SMS sent',
  smsQueuedToast: 'Queued with carrier, waiting for network confirmation…',
  smsFailedToast: 'SMS failed to send',
  smsIncomingToast: 'New SMS from {from}',
  smsSegmentIndicator: '{enc} · {chars} chars · {segs} segment(s) ({rem} left in segment)',

  callStateIdle: 'Idle',
  callStateRinging: 'Incoming Call',
  callStateDialing: 'Dialing…',
  callStateActive: 'In Call',
  callStateHolding: 'On Hold',
  callStateDisconnected: 'Ended',
  callIncomingToast: 'Incoming call: {number}',
  callAnswer: 'Answer',
  callHangup: 'Hang Up',
  callReject: 'Decline',
  callMute: 'Mute',
  callUnmute: 'Unmute',
  callSpeaker: 'Speaker',
  callHold: 'Hold',
  callUnhold: 'Resume',
  callKeypadToggle: 'DTMF Keypad',
  callDialBtn: 'Place Call',
  callNumberPlaceholder: 'Enter phone number or *# code…',
  callAudioTitle: 'Live Browser Voice Audio Bridge (WebSocket PCM)',
  callAudioIsolatedBanner:
    '通话信令控制已就绪 · 当前设备语音DSP隔离，音频保留在手机端 (Call signaling ready · Voice DSP path isolated)',
  callAudioConnect: 'Start Browser Audio',
  callAudioDisconnect: 'Stop Browser Audio',
  callAudioStreaming: 'Streaming bidirectional 16kHz 16-bit PCM voice audio',
  callAudioMicLevel: 'Mic Uplink (0x02)',
  callAudioSpkLevel: 'Speaker Downlink (0x01)',
  callHistoryTitle: 'Call History',
  callFilterAll: 'All',
  callFilterIncoming: 'Incoming',
  callFilterOutgoing: 'Outgoing',
  callFilterMissed: 'Missed',
  callFilterRejected: 'Rejected',
  callClickToDial: 'Click to dial',

  sysStatusTitle: 'Daemon & Android Runtime Status',
  sysRootManager: 'Root Manager',
  sysArchAbi: 'CPU Arch / ABI',
  sysAndroidApi: 'Android SDK API',
  sysUptime: 'Daemon Uptime',
  sysActiveDrivers: 'Active Transports',
  sysAudioHal: 'Voice Audio HAL',
  sysRemoteTitle: 'Remote Access & Security Settings',
  sysRemoteTipTitle: 'Remote Access Guide (PC / LAN / Tailscale / WireGuard)',
  sysRemoteTipBody:
    'The default 127.0.0.1:8765 bind is local-only (for APatch / KernelSU WebView). To access from a PC, LAN, or VPN: 1) change to a strong password on the right; 2) set Bind Address to 0.0.0.0 (port 8765, optionally enable HTTPS/TLS); 3) save settings and restart the module via Action in your root manager.',
  sysCurrentListenAddr: 'Active listen address: {addr}',
  sysBindAddress: 'Bind IP Address',
  sysPort: 'Listen Port',
  sysNonLoopbackWarn: 'Binding to 0.0.0.0 or LAN/VPN exposes the console over the network. Enable HTTPS/TLS and keep a strong password!',
  sysTlsEnabled: 'Enable Native HTTPS / TLS (required for remote camera QR & WebAudio mic)',
  sysTlsAutoSelfSigned: 'Auto-generate Self-Signed ECDSA P-256 Certificate',
  sysTlsCertFile: 'TLS Certificate Path',
  sysTlsKeyFile: 'TLS Private Key Path',
  sysSessionTtl: 'Session TTL (minutes)',
  sysAutoSendNotif: 'Auto-process eUICC notifications after profile actions',
  sysAutoDelNotif: 'Auto-delete notifications from eUICC after successful delivery',
  sysSaveSettings: 'Save Settings',
  sysSettingsSaved: 'Settings saved (bind/TLS changes apply on next daemon restart)',
  sysPasswordTitle: 'Change Administrator Password',
  sysCurPassword: 'Current Password',
  sysNewPassword: 'New Password (min 8 chars)',
  sysConfirmPassword: 'Confirm New Password',
  sysPasswordMismatch: 'New passwords do not match',
  sysChangePwBtn: 'Update Password & Rotate Sessions',
  sysPasswordChanged: 'Password updated and sessions rotated. Please sign in again.',

  // WeCom Bot SMS Push
  wecomTitle: 'WeCom Bot SMS Push',
  wecomSubtitle: 'Automatically forward incoming SMS to a WeCom (企业微信) group robot webhook (applies live without restart)',
  wecomEnabled: 'Enable automatic WeCom SMS forwarding',
  wecomWebhookLabel: 'Bot Webhook URL',
  wecomWebhookPlaceholder: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...',
  wecomWebhookMaskedHint: 'Configured: {masked} (leave blank to keep saved secret)',
  wecomWebhookClearPending: 'Scheduled to clear saved webhook on Save',
  wecomClearWebhook: 'Clear',
  wecomUndoClear: 'Undo',
  wecomMsgTypeLabel: 'Message Format',
  wecomMsgMarkdown: 'Markdown Card (Recommended)',
  wecomMsgText: 'Plain Text (Supports @mentions)',
  wecomDeviceNameLabel: 'Device Label (Optional)',
  wecomDeviceNamePlaceholder: 'e.g. Meizu 18 Pro / UK SIM Phone',
  wecomIncludeSimInfo: 'Include receiving SIM slot & carrier info',
  wecomKeywordsLabel: 'Keyword Filter (Optional, comma-separated; blank = forward all)',
  wecomKeywordsPlaceholder: 'e.g. OTP, verification, bank, code',
  wecomMentionedListLabel: 'Mention UserIDs (Text mode, comma-separated, supports @all)',
  wecomMentionedMobileLabel: 'Mention Mobiles (Text mode, comma-separated)',
  wecomRetryLabel: 'Retry Count (0–5)',
  wecomStatusOn: 'WeCom Push: On',
  wecomStatusOff: 'WeCom Push: Off',
  wecomStatusConfigured: 'Webhook Ready',
  wecomStatusUnconfigured: 'No Webhook',
  wecomStatusSent: 'Sent {count}',
  wecomStatusFailed: 'Failed {count}',
  wecomStatusLastOk: 'Last success: {time}',
  wecomStatusLastErr: 'Last error: {err}',
  wecomTestBtn: 'Send Test Push',
  wecomTesting: 'Sending test…',
  wecomTestOk: 'Test message delivered to WeCom ({ms}ms)',
  wecomSaveBtn: 'Save Push Settings',
  wecomSavedToast: 'WeCom push settings saved and applied live',

  mockTitle: 'Developer Mock Simulator (--mock active)',
  mockSubtitle: 'Deterministic in-memory simulator active. Trigger live incoming SMS and call transitions over WebSocket.',
  mockSmsTitle: 'Simulate Incoming SMS',
  mockSmsFrom: 'Sender Number',
  mockSmsBody: 'Message Body',
  mockSmsTrigger: 'Inject SMS (POST /mock/sms/receive)',
  mockCallTitle: 'Simulate Call Signaling',
  mockCallNumber: 'Caller Number',
  mockCallIncomingBtn: 'Trigger Incoming Ring',
  mockCallRemoteAnswerBtn: 'Remote Party Answer',
  mockCallRemoteHangupBtn: 'Remote Party Hangup',
};

export type TranslationKey = keyof typeof zhCN;

function detectInitialLocale(): Locale {
  try {
    const params = new URLSearchParams(window.location.search);
    const qLang = params.get('lang');
    if (qLang === 'en' || qLang === 'en-US') return 'en-US';
    if (qLang === 'zh' || qLang === 'zh-CN') return 'zh-CN';

    const saved = localStorage.getItem('esim_locale');
    if (saved === 'en-US' || saved === 'zh-CN') return saved;

    if (typeof navigator !== 'undefined' && navigator.language) {
      if (navigator.language.toLowerCase().startsWith('zh')) {
        return 'zh-CN';
      }
    }
  } catch {
    // ignore storage errors in restricted webviews
  }
  return 'zh-CN';
}

function detectInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem('esim_theme');
    if (saved === 'dark' || saved === 'light' || saved === 'system') return saved;
  } catch {
    // ignore
  }
  return 'dark';
}

interface I18nContextValue {
  locale: Locale;
  setLocale: (loc: Locale) => void;
  t: (key: TranslationKey, vars?: Record<string, string | number>) => string;
  theme: ThemeMode;
  resolvedTheme: 'dark' | 'light';
  setTheme: (mode: ThemeMode) => void;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [locale, setLocaleState] = useState<Locale>(detectInitialLocale);
  const [theme, setThemeState] = useState<ThemeMode>(detectInitialTheme);
  const [systemDark, setSystemDark] = useState<boolean>(() =>
    typeof window !== 'undefined' && window.matchMedia
      ? window.matchMedia('(prefers-color-scheme: dark)').matches
      : true
  );

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const handler = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, []);

  const resolvedTheme: 'dark' | 'light' =
    theme === 'system' ? (systemDark ? 'dark' : 'light') : theme;

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', resolvedTheme);
    document.documentElement.lang = locale;
  }, [resolvedTheme, locale]);

  const setLocale = useCallback((loc: Locale) => {
    setLocaleState(loc);
    try {
      localStorage.setItem('esim_locale', loc);
    } catch {
      // ignore
    }
  }, []);

  const setTheme = useCallback((mode: ThemeMode) => {
    setThemeState(mode);
    try {
      localStorage.setItem('esim_theme', mode);
    } catch {
      // ignore
    }
  }, []);

  const t = useCallback(
    (key: TranslationKey, vars?: Record<string, string | number>): string => {
      const dict = locale === 'en-US' ? enUS : zhCN;
      let raw = dict[key] ?? zhCN[key] ?? key;
      if (vars) {
        for (const [k, v] of Object.entries(vars)) {
          raw = raw.replaceAll(`{${k}}`, String(v));
        }
      }
      return raw;
    },
    [locale]
  );

  return (
    <I18nContext.Provider value={{ locale, setLocale, t, theme, resolvedTheme, setTheme }}>
      {children}
    </I18nContext.Provider>
  );
};

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error('useI18n must be used inside I18nProvider');
  return ctx;
}
