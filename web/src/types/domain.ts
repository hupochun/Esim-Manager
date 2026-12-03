export type ProfileState = 'enabled' | 'disabled';
export type ProfileClass = 'test' | 'provisioning' | 'operational';
export type IconType = 'jpeg' | 'png';

export interface EuiccChannel {
  channelId: string;
  label: string;
  driver: string;
  slotId: number;
  portId: number;
  isInternal: boolean;
  isRemovable: boolean;
  mepSupported: boolean;
  eid?: string;
  atr?: string;
  isdrAid?: string;
  available: boolean;
  statusMessage?: string;
  subId?: number;
  type?: string;
}

export interface CompatibilityCheckItem {
  name: string;
  passed: boolean;
  detail?: string;
}

export interface CompatibilityReport {
  driver: string;
  target: string;
  available: boolean;
  supported: boolean;
  channelId?: string;
  eid?: string;
  atr?: string;
  reason?: string;
  checks?: CompatibilityCheckItem[];
}

export interface EUICCInfo1 {
  svn: string;
  ciPkIdsForVerification?: string[];
  ciPkIdsForSigning?: string[];
}

export interface ExtCardResource {
  installedApplication: number;
  freeNonVolatileMemory: number;
  freeVolatileMemory: number;
}

export interface CertificationData {
  platformLabel?: string;
  discoveryBaseUrl?: string;
}

export interface EUICCInfo2 {
  profileVersion: string;
  svn: string;
  firmwareVersion: string;
  extCardResource: ExtCardResource;
  uiccCapability?: string[];
  ts102241Version?: string;
  globalPlatformVersion?: string;
  rspCapability?: string[];
  ciPkIdsForVerification?: string[];
  ciPkIdsForSigning?: string[];
  euiccCategory?: string;
  forbiddenProfilePolicyRules?: string[];
  ppVersion?: string;
  sasAccreditationNumber?: string;
  certificationData?: CertificationData;
  treProperties?: string[];
  lpaMode?: string;
  availablePortCount?: number;
}

export interface EuiccPortInfo {
  portId: number;
  active: boolean;
  enabledIccid?: string;
  slotIndex: number;
}

export interface ChipInfo {
  channelId: string;
  eid: string;
  atr?: string;
  defaultDpAddress?: string;
  rootDsAddress?: string;
  euiccInfo1?: EUICCInfo1;
  euiccInfo2?: EUICCInfo2;
  ports?: EuiccPortInfo[];
  mepSupported?: boolean;
}

export interface ProfilePolicyRules {
  ppr1DisableDisallowed: boolean;
  ppr2DeleteDisallowed: boolean;
  ppr3DeleteOnDisable: boolean;
  rawMask: number;
}

export interface NotificationConfigurationInfo {
  profileManagementOperation: string;
  notificationAddress: string;
}

export interface ProfileOwner {
  mccMnc: string;
  gid1?: string;
  gid2?: string;
}

export interface ProfileInfo {
  iccid: string;
  isdpAid: string;
  profileState: ProfileState;
  profileNickname?: string;
  serviceProviderName?: string;
  profileName?: string;
  iconType?: IconType;
  icon?: string;
  profileClass: ProfileClass;
  notificationConfig?: NotificationConfigurationInfo[];
  profileOwner?: ProfileOwner;
  policyRules: ProfilePolicyRules;
  portId: number;
}

export interface ActivationCode {
  raw: string;
  format: string;
  smdpAddress: string;
  matchingId?: string;
  oid?: string;
  confirmationCodeRequired: boolean;
  isSmds: boolean;
}

export interface DownloadStartRequest {
  activationCode?: string;
  smdpAddress?: string;
  matchingId?: string;
  oid?: string;
  imei?: string;
  confirmationCodeRequired?: boolean;
}

export interface ProfileMetadata {
  iccid: string;
  serviceProviderName?: string;
  profileName?: string;
  iconType?: IconType;
  icon?: string;
  profileClass?: ProfileClass;
  policyRules: ProfilePolicyRules;
  notificationConfig?: NotificationConfigurationInfo[];
  profileOwner?: ProfileOwner;
}

export interface DownloadSession {
  sessionId: string;
  channelId: string;
  transactionId: string;
  smdpAddress: string;
  matchingId?: string;
  profileMetadata?: ProfileMetadata;
  pprWarning?: string[];
  ccRequired: boolean;
  state: string;
  createdAt?: string;
  expiresAt?: string;
}

export interface DownloadConfirmRequest {
  confirm: boolean;
  confirmationCode?: string;
}

export interface DownloadResult {
  sessionId: string;
  channelId?: string;
  iccid: string;
  profile?: ProfileInfo;
  notificationSeq?: number;
  notificationSent?: boolean;
  status: string;
}

export interface SMDSEvent {
  eventId: string;
  rspServerAddress: string;
  matchingId?: string;
  activationCode?: string;
  serviceProviderName?: string;
  profileName?: string;
}

export interface NotificationMeta {
  seqNumber: number;
  profileManagementOperation: string;
  notificationAddress: string;
  iccid?: string;
}

export interface NotificationProcessItem {
  seqNumber: number;
  success: boolean;
  removed: boolean;
  error?: string;
}

export interface BatchNotificationResult {
  total: number;
  succeeded: number;
  failed: number;
  removed: number;
  results?: NotificationProcessItem[];
}

export interface MemoryResetOptions {
  deleteOperationalProfiles: boolean;
  deleteFieldLoadedTestProfiles: boolean;
  resetDefaultSmdpAddress: boolean;
}

export interface MemoryResetRequest {
  resetOptions: MemoryResetOptions;
  confirmEidSuffix: string;
}

export interface APDUTraceEntry {
  timestamp: string;
  channelId: string;
  label?: string;
  commandHex: string;
  responseHex: string;
  sw1: number;
  sw2: number;
  sw: string;
  durationMs: number;
  error?: string;
}

export interface DiagnosticBundle {
  generatedAt?: string;
  exportedAt?: string;
  channel?: EuiccChannel;
  chipInfo?: ChipInfo;
  profiles?: ProfileInfo[];
  notifications?: NotificationMeta[];
  apduLog?: APDUTraceEntry[];
  compatibility?: CompatibilityReport[];
  [key: string]: unknown;
}

// SMS DTOs
export type SMSBox = 'all' | 'inbox' | 'sent' | 'draft' | 'outbox' | 'failed' | 'queued';

export interface SIMSubscription {
  subId: number;
  slotIndex: number;
  displayName: string;
  carrierName: string;
  number?: string;
  iccid?: string;
  mccMnc?: string;
  isEmbedded: boolean;
  isActive: boolean;
}

export interface SMSConversation {
  threadId: number;
  address: string;
  contactName?: string;
  snippet: string;
  date: number;
  messageCount: number;
  unreadCount: number;
  subId: number;
}

export interface SMSMessage {
  id: number;
  threadId: number;
  address: string;
  date: number;
  dateSent: number;
  read: boolean;
  seen: boolean;
  type: number;
  box: SMSBox;
  status: number;
  body: string;
  subject?: string;
  serviceCenter?: string;
  subId: number;
  locked: boolean;
  errorCode?: number;
}

export interface ConversationPage {
  items: SMSConversation[];
  total: number;
  limit: number;
  offset: number;
}

export interface MessagePage {
  items: SMSMessage[];
  total: number;
  limit: number;
  offset: number;
}

export interface SMSSegmentInfo {
  encoding: 'GSM7' | 'UCS2' | string;
  charCount: number;
  segmentCount: number;
  perSegmentLimit: number;
  singleLimit: number;
  remaining: number;
}

export interface SendSMSRequest {
  to: string;
  body: string;
  subId?: number;
  requestDeliveryReport?: boolean;
}

// Call & Audio DTOs
export type CallState =
  | 'IDLE'
  | 'RINGING_INCOMING'
  | 'DIALING_OUTGOING'
  | 'ACTIVE'
  | 'HOLDING'
  | 'DISCONNECTED';

export type CallDirection = 'incoming' | 'outgoing';

export interface CallInfo {
  callId: string;
  direction: CallDirection;
  number: string;
  contactName?: string;
  state: CallState;
  subId: number;
  phoneAccountId?: string;
  startedAt: string | number;
  connectedAt?: string | number | null;
  endedAt?: string | number | null;
  durationSec: number;
  muted: boolean;
  speakerOn: boolean;
  onHold: boolean;
  disconnectCause?: string;
}

export interface CallHistoryEntry {
  id: number;
  number: string;
  name?: string;
  type: number;
  typeLabel: string;
  date: number;
  duration: number;
  new: boolean;
  subId: number;
  phoneAccountId?: string;
  geocodedLocation?: string;
}

export interface CallHistoryPage {
  items: CallHistoryEntry[];
  total: number;
  limit: number;
  offset: number;
}

export interface CallControlRequest {
  muted?: boolean;
  speakerOn?: boolean;
  onHold?: boolean;
}

export interface AudioCapabilities {
  supported: boolean;
  driver: string;
  reason?: string;
  controlOnly: boolean;
  sampleRateHz: number;
  channels: number;
  bitDepth: number;
  frameDurationMs: number;
  codec: string;
}

// System, Auth & Settings DTOs
export type RootManager = 'APatch' | 'KernelSU' | 'Magisk' | 'None' | string;

export interface HealthStatus {
  status: string;
  version: string;
  mockMode: boolean;
}

export interface SystemStatus {
  version: string;
  mockMode: boolean;
  rootManager: RootManager;
  arch: string;
  androidAbi: string;
  androidApi: number;
  uptimeSec: number;
  activeDrivers: string[];
  audioCapabilities?: AudioCapabilities;
}

export interface AuthResponse {
  token: string;
  csrfToken: string;
  expiresAt: string;
}

export interface TLSConfig {
  enabled: boolean;
  autoSelfSigned: boolean;
  certFile?: string;
  keyFile?: string;
  sanHosts?: string[];
}

export interface UIPrefs {
  theme: 'dark' | 'light' | 'system' | string;
  language: 'zh-CN' | 'en-US' | string;
}

export interface AudioConfig {
  enabled: boolean;
  driver: string;
  device?: string;
  captureCard: number;
  playbackCard: number;
  sampleRateHz: number;
  channels: number;
  bitDepth: number;
  frameDurationMs: number;
}

export type WeComMsgType = 'markdown' | 'text';

export interface WeComPushView {
  enabled: boolean;
  webhookConfigured: boolean;
  webhookUrlMasked?: string;
  msgType: WeComMsgType | string;
  includeSimInfo: boolean;
  deviceName?: string;
  mentionedList?: string[];
  mentionedMobileList?: string[];
  filterKeywords?: string[];
  retryCount: number;
}

export interface WeComPushUpdate {
  enabled?: boolean;
  webhookUrl?: string;
  clearWebhook?: boolean;
  msgType?: WeComMsgType;
  includeSimInfo?: boolean;
  deviceName?: string;
  mentionedList?: string[];
  mentionedMobileList?: string[];
  filterKeywords?: string[];
  retryCount?: number;
}

export interface WeComPushStatus {
  enabled: boolean;
  webhookConfigured: boolean;
  sentCount: number;
  failedCount: number;
  lastSuccessAt?: string;
  lastError?: string;
  lastErrorAt?: string;
}

export interface WeComPushTestRequest {
  webhookUrl?: string;
  msgType?: WeComMsgType;
  deviceName?: string;
  mentionedList?: string[];
  mentionedMobileList?: string[];
}

export interface WeComPushTestResponse {
  ok: boolean;
  errcode: number;
  errmsg: string;
  latencyMs: number;
}

export interface SettingsView {
  listenAddr: string;
  runtimeDir: string;
  tls: TLSConfig;
  sessionTtlMinutes: number;
  passwordInitialized: boolean;
  trustedProxies?: string[];
  allowedOrigins?: string[];
  autoSendNotifications: boolean;
  autoDeleteNotificationsAfterSend: boolean;
  customIsdrAids?: string[];
  uiPrefs: UIPrefs;
  audioConfig?: AudioConfig;
  wecomPush?: WeComPushView;
}

export interface SettingsUpdate {
  listenAddr?: string;
  tls?: TLSConfig;
  sessionTtlMinutes?: number;
  trustedProxies?: string[];
  allowedOrigins?: string[];
  autoSendNotifications?: boolean;
  autoDeleteNotificationsAfterSend?: boolean;
  customIsdrAids?: string[];
  uiPrefs?: UIPrefs;
  audioConfig?: AudioConfig;
  wecomPush?: WeComPushUpdate;
}

// Realtime Events
export interface DownloadProgressEvent {
  sessionId: string;
  channelId: string;
  stage: string;
  progress: number;
  message?: string;
  iccid?: string;
  error?: string;
}

export interface RealtimeEvent<T = unknown> {
  id: string;
  topic: string;
  timestamp: string;
  data: T;
}

// KernelSU / APatch JS Bridge
export interface KsuExecResult {
  errno: number;
  stdout: string;
  stderr: string;
}

export interface KsuBridge {
  exec: (
    cmd: string,
    optionsOrCallback?: Record<string, unknown> | string,
    callbackName?: string
  ) => Promise<KsuExecResult | string> | void;
  toast?: (message: string) => void;
  moduleInfo?: () => string;
  fullScreen?: (enable: boolean) => void;
}

declare global {
  interface Window {
    ksu?: KsuBridge;
    [key: string]: unknown;
  }
}
