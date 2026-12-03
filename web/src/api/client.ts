import type {
  ActivationCode,
  APDUTraceEntry,
  AudioCapabilities,
  AuthResponse,
  BatchNotificationResult,
  CallControlRequest,
  CallHistoryEntry,
  CallHistoryPage,
  CallInfo,
  ChipInfo,
  CompatibilityReport,
  ConversationPage,
  DiagnosticBundle,
  DownloadConfirmRequest,
  DownloadResult,
  DownloadSession,
  DownloadStartRequest,
  EuiccChannel,
  EuiccPortInfo,
  HealthStatus,
  KsuExecResult,
  MemoryResetRequest,
  MessagePage,
  NotificationMeta,
  ProfileInfo,
  ProfilePolicyRules,
  SendSMSRequest,
  SettingsUpdate,
  SettingsView,
  SIMSubscription,
  SMDSEvent,
  SMSBox,
  SMSConversation,
  SMSMessage,
  SMSSegmentInfo,
  SystemStatus,
  WeComPushStatus,
  WeComPushTestRequest,
  WeComPushTestResponse,
  WeComPushView,
} from '../types/domain';

export class ApiError extends Error {
  status: number;
  code: string;
  detail?: string;
  retryAfterSec?: number;
  subjectCode?: string;
  reasonCode?: string;
  sw1?: number;
  sw2?: number;

  constructor(opts: {
    status: number;
    code: string;
    message: string;
    detail?: string;
    retryAfterSec?: number;
    subjectCode?: string;
    reasonCode?: string;
    sw1?: number;
    sw2?: number;
  }) {
    super(opts.message);
    this.name = 'ApiError';
    this.status = opts.status;
    this.code = opts.code;
    this.detail = opts.detail;
    this.retryAfterSec = opts.retryAfterSec;
    this.subjectCode = opts.subjectCode;
    this.reasonCode = opts.reasonCode;
    this.sw1 = opts.sw1;
    this.sw2 = opts.sw2;
  }
}

const STORAGE_TOKEN_KEY = 'esim_auth_token';
const STORAGE_CSRF_KEY = 'esim_csrf_token';

let bearerToken: string | null = null;
let csrfToken: string | null = null;
let onUnauthorizedCallback: (() => void) | null = null;

try {
  bearerToken = sessionStorage.getItem(STORAGE_TOKEN_KEY);
  csrfToken = sessionStorage.getItem(STORAGE_CSRF_KEY);
} catch {
  // ignore restricted storage
}

export function setUnauthorizedHandler(fn: (() => void) | null): void {
  onUnauthorizedCallback = fn;
}

export function getAuthToken(): string | null {
  return bearerToken;
}

export function getCsrfToken(): string | null {
  return csrfToken;
}

export function getApiBaseUrl(): string {
  return '';
}

export function setAuthState(auth: { token?: string | null; csrfToken?: string | null }): void {
  bearerToken = auth.token ?? null;
  csrfToken = auth.csrfToken ?? null;
  try {
    if (bearerToken) sessionStorage.setItem(STORAGE_TOKEN_KEY, bearerToken);
    else sessionStorage.removeItem(STORAGE_TOKEN_KEY);
    if (csrfToken) sessionStorage.setItem(STORAGE_CSRF_KEY, csrfToken);
    else sessionStorage.removeItem(STORAGE_CSRF_KEY);
  } catch {
    // ignore
  }
}

export function clearAuthState(): void {
  setAuthState({ token: null, csrfToken: null });
}

export function isLoopbackHost(hostname: string = window.location.hostname): boolean {
  const h = hostname.trim().toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]';
}

export function isManagerWebviewOrigin(): boolean {
  if (typeof window === 'undefined') return false;
  const proto = window.location.protocol;
  const host = window.location.hostname.toLowerCase();
  return (
    proto === 'ksu:' ||
    proto === 'file:' ||
    host.endsWith('kernelsu.org') ||
    host.endsWith('apatch.dev')
  );
}

export function hasKsuBridge(): boolean {
  return typeof window !== 'undefined' && typeof window.ksu?.exec === 'function';
}

function shellSingleQuote(arg: string): string {
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

function extractAndStripHashNonce(): string | null {
  if (typeof window === 'undefined') return null;
  const rawHash = window.location.hash;
  if (!rawHash || rawHash.length <= 1) return null;

  const hashBody = rawHash.slice(1);
  const params = new URLSearchParams(hashBody);
  const nonce = params.get('ksu_nonce')?.trim() ?? '';
  if (!nonce) return null;

  params.delete('ksu_nonce');
  const remaining = params.toString();
  const cleanUrl = `${window.location.pathname}${window.location.search}${remaining ? `#${remaining}` : ''}`;
  try {
    window.history.replaceState(null, '', cleanUrl);
  } catch {
    window.location.hash = remaining;
  }
  return nonce;
}

let ksuCallbackSeq = 0;

export async function execKsuCommand(command: string): Promise<KsuExecResult> {
  if (!hasKsuBridge() || !window.ksu) {
    throw new Error('KernelSU / APatch JS bridge not available');
  }

  return new Promise<KsuExecResult>((resolve, reject) => {
    const cbName = `__esim_ksu_cb_${Date.now()}_${++ksuCallbackSeq}`;
    let settled = false;

    const timer = window.setTimeout(() => {
      if (!settled) {
        settled = true;
        delete window[cbName];
        reject(new Error('ksu.exec timed out'));
      }
    }, 8000);

    window[cbName] = (errno: number, stdout: string, stderr: string) => {
      if (settled) return;
      settled = true;
      window.clearTimeout(timer);
      delete window[cbName];
      resolve({
        errno: Number(errno ?? 0),
        stdout: String(stdout ?? ''),
        stderr: String(stderr ?? ''),
      });
    };

    try {
      const ret = window.ksu!.exec(command, '{}', cbName);
      if (ret && typeof (ret as Promise<unknown>).then === 'function') {
        (ret as Promise<KsuExecResult | string>).then(
          (res) => {
            if (settled) return;
            settled = true;
            window.clearTimeout(timer);
            delete window[cbName];
            if (typeof res === 'string') {
              resolve({ errno: 0, stdout: res, stderr: '' });
            } else {
              resolve({
                errno: Number(res?.errno ?? 0),
                stdout: String(res?.stdout ?? ''),
                stderr: String(res?.stderr ?? ''),
              });
            }
          },
          (err) => {
            if (settled) return;
            settled = true;
            window.clearTimeout(timer);
            delete window[cbName];
            reject(err instanceof Error ? err : new Error(String(err)));
          }
        );
      }
    } catch (err) {
      if (!settled) {
        settled = true;
        window.clearTimeout(timer);
        delete window[cbName];
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    }
  });
}

function buildUrl(path: string, query?: Record<string, string | number | boolean | undefined | null>): string {
  const cleanPath = path.startsWith('/') ? path : `/${path}`;
  const base = getApiBaseUrl().replace(/\/+$/, '');
  let full = `${base}${cleanPath}`;
  if (query) {
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === '') continue;
      sp.append(k, String(v));
    }
    const qs = sp.toString();
    if (qs) full += (full.includes('?') ? '&' : '?') + qs;
  }
  return full;
}

function parseErrorPayload(status: number, data: unknown, retryAfterHeader: string | null): ApiError {
  const headerRetry = retryAfterHeader ? Number.parseInt(retryAfterHeader, 10) : undefined;

  if (data && typeof data === 'object') {
    const obj = data as Record<string, unknown>;
    const inner = obj.error;
    if (inner && typeof inner === 'object') {
      const errObj = inner as Record<string, unknown>;
      const code = String(errObj.code ?? obj.code ?? `HTTP_${status}`);
      const message = String(errObj.message ?? obj.message ?? code);
      const detail = errObj.detail ? String(errObj.detail) : undefined;
      const retryAfterSec =
        typeof errObj.retryAfterSec === 'number'
          ? errObj.retryAfterSec
          : Number.isFinite(headerRetry)
            ? headerRetry
            : undefined;
      return new ApiError({
        status,
        code,
        message,
        detail,
        retryAfterSec,
        subjectCode: errObj.subjectCode ? String(errObj.subjectCode) : undefined,
        reasonCode: errObj.reasonCode ? String(errObj.reasonCode) : undefined,
        sw1: typeof errObj.sw1 === 'number' ? errObj.sw1 : undefined,
        sw2: typeof errObj.sw2 === 'number' ? errObj.sw2 : undefined,
      });
    }

    const code = String(
      typeof obj.code === 'string' || typeof obj.code === 'number'
        ? obj.code
        : typeof inner === 'string'
          ? inner
          : `HTTP_${status}`
    );
    const message = String(
      typeof obj.message === 'string'
        ? obj.message
        : typeof inner === 'string'
          ? inner
          : `Request failed (${status})`
    );
    const retryAfterSec =
      typeof obj.retryAfterSec === 'number'
        ? obj.retryAfterSec
        : Number.isFinite(headerRetry)
          ? headerRetry
          : undefined;
    return new ApiError({
      status,
      code,
      message,
      detail: typeof obj.detail === 'string' ? obj.detail : undefined,
      retryAfterSec,
      subjectCode: typeof obj.subjectCode === 'string' ? obj.subjectCode : undefined,
      reasonCode: typeof obj.reasonCode === 'string' ? obj.reasonCode : undefined,
      sw1: typeof obj.sw1 === 'number' ? obj.sw1 : undefined,
      sw2: typeof obj.sw2 === 'number' ? obj.sw2 : undefined,
    });
  }

  return new ApiError({
    status,
    code: `HTTP_${status}`,
    message: typeof data === 'string' && data.trim() ? data.trim() : `HTTP ${status}`,
    retryAfterSec: Number.isFinite(headerRetry) ? headerRetry : undefined,
  });
}

async function request<T>(
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  path: string,
  options?: {
    query?: Record<string, string | number | boolean | undefined | null>;
    body?: unknown;
    skipAuth?: boolean;
    skipUnauthorizedTrigger?: boolean;
  }
): Promise<T> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };

  if (options?.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  if (!options?.skipAuth && bearerToken) {
    headers['Authorization'] = `Bearer ${bearerToken}`;
  }

  const isMutation = method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
  if (isMutation && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }

  const res = await fetch(buildUrl(path, options?.query), {
    method,
    headers,
    credentials: 'include',
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }

  if (!res.ok) {
    const apiErr = parseErrorPayload(res.status, parsed, res.headers.get('Retry-After'));
    if (res.status === 401 && !options?.skipAuth && !options?.skipUnauthorizedTrigger) {
      clearAuthState();
      onUnauthorizedCallback?.();
    }
    throw apiErr;
  }

  return (parsed ?? {}) as T;
}

// Normalizers so both raw Go domain slices and wrapped JSON objects work seamlessly
function normalizePolicyRules(raw: unknown): ProfilePolicyRules {
  if (!raw || typeof raw !== 'object') {
    return {
      ppr1DisableDisallowed: false,
      ppr2DeleteDisallowed: false,
      ppr3DeleteOnDisable: false,
      rawMask: 0,
    };
  }
  const r = raw as Record<string, unknown>;
  const ppr1 = Boolean(r.ppr1DisableDisallowed ?? r.ppr1 ?? false);
  const ppr2 = Boolean(r.ppr2DeleteDisallowed ?? r.ppr2 ?? false);
  const ppr3 = Boolean(r.ppr3DeleteOnDisable ?? r.ppr3 ?? false);
  const rawMask =
    typeof r.rawMask === 'number'
      ? r.rawMask
      : (ppr1 ? 1 : 0) | (ppr2 ? 2 : 0) | (ppr3 ? 4 : 0);
  return {
    ppr1DisableDisallowed: ppr1,
    ppr2DeleteDisallowed: ppr2,
    ppr3DeleteOnDisable: ppr3,
    rawMask,
  };
}

function normalizeProfile(p: Record<string, unknown>): ProfileInfo {
  return {
    iccid: String(p.iccid ?? ''),
    isdpAid: String(p.isdpAid ?? ''),
    profileState: p.profileState === 'enabled' ? 'enabled' : 'disabled',
    profileNickname: p.profileNickname ? String(p.profileNickname) : undefined,
    serviceProviderName: p.serviceProviderName ? String(p.serviceProviderName) : undefined,
    profileName: p.profileName ? String(p.profileName) : undefined,
    iconType: p.iconType === 'jpeg' || p.iconType === 'png' ? p.iconType : undefined,
    icon: p.icon ? String(p.icon) : undefined,
    profileClass:
      p.profileClass === 'test' || p.profileClass === 'provisioning'
        ? p.profileClass
        : 'operational',
    notificationConfig: Array.isArray(p.notificationConfig)
      ? (p.notificationConfig as ProfileInfo['notificationConfig'])
      : undefined,
    profileOwner: p.profileOwner as ProfileInfo['profileOwner'],
    policyRules: normalizePolicyRules(p.policyRules ?? p.profilePolicyRules),
    portId: Number(p.portId ?? p.port ?? 0),
  };
}

function normalizePorts(ports: unknown): EuiccPortInfo[] | undefined {
  if (!Array.isArray(ports)) return undefined;
  return ports.map((item, idx) => {
    if (typeof item === 'number') {
      return { portId: item, active: idx === 0, slotIndex: 0 };
    }
    const o = item as Record<string, unknown>;
    return {
      portId: Number(o.portId ?? idx),
      active: Boolean(o.active ?? true),
      enabledIccid: o.enabledIccid ? String(o.enabledIccid) : undefined,
      slotIndex: Number(o.slotIndex ?? 0),
    };
  });
}

// ---------------------------------------------------------------------------
// GSM-7 (3GPP TS 23.038) vs UCS-2 Local Segment Calculator
// ---------------------------------------------------------------------------
const GSM7_BASIC = new Set<string>([
  '@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å',
  'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', 'Æ', 'æ', 'ß', 'É',
  ' ', '!', '"', '#', '¤', '%', '&', "'", '(', ')', '*', '+', ',', '-', '.', '/',
  '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', '<', '=', '>', '?',
  '¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
  'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'Ä', 'Ö', 'Ñ', 'Ü', '§',
  '¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
  'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à',
]);

const GSM7_EXT = new Set<string>(['^', '{', '}', '\\', '[', '~', ']', '|', '€', '\f']);

export function computeLocalSegments(body: string): SMSSegmentInfo {
  if (!body) {
    return {
      encoding: 'GSM7',
      charCount: 0,
      segmentCount: 0,
      perSegmentLimit: 160,
      singleLimit: 160,
      remaining: 160,
    };
  }

  let isGsm7 = true;
  let septets = 0;
  for (const ch of body) {
    if (GSM7_BASIC.has(ch)) {
      septets += 1;
    } else if (GSM7_EXT.has(ch)) {
      septets += 2;
    } else {
      isGsm7 = false;
      break;
    }
  }

  if (isGsm7) {
    const singleLimit = 160;
    const multiLimit = 153;
    if (septets <= singleLimit) {
      return {
        encoding: 'GSM7',
        charCount: septets,
        segmentCount: 1,
        perSegmentLimit: singleLimit,
        singleLimit,
        remaining: singleLimit - septets,
      };
    }
    const segs = Math.ceil(septets / multiLimit);
    return {
      encoding: 'GSM7',
      charCount: septets,
      segmentCount: segs,
      perSegmentLimit: multiLimit,
      singleLimit,
      remaining: segs * multiLimit - septets,
    };
  }

  // UCS-2 counts UTF-16 code units (JS string .length)
  const units = body.length;
  const singleLimit = 70;
  const multiLimit = 67;
  if (units <= singleLimit) {
    return {
      encoding: 'UCS2',
      charCount: units,
      segmentCount: 1,
      perSegmentLimit: singleLimit,
      singleLimit,
      remaining: singleLimit - units,
    };
  }
  const segs = Math.ceil(units / multiLimit);
  return {
    encoding: 'UCS2',
    charCount: units,
    segmentCount: segs,
    perSegmentLimit: multiLimit,
    singleLimit,
    remaining: segs * multiLimit - units,
  };
}

// ---------------------------------------------------------------------------
// API Surface (PROJECT.md §2)
// ---------------------------------------------------------------------------
export const api = {
  // Health & System
  getHealth: () => request<HealthStatus>('GET', '/api/v1/health', { skipAuth: true }),

  getSystemStatus: (skipUnauthorizedTrigger = false) =>
    request<SystemStatus>('GET', '/api/v1/system/status', { skipUnauthorizedTrigger }),

  // Authentication & Dual-Entry KSU Local Exchange
  async login(password: string): Promise<AuthResponse> {
    const res = await request<AuthResponse>('POST', '/api/v1/auth/login', {
      body: { password },
      skipAuth: true,
    });
    setAuthState({ token: res.token, csrfToken: res.csrfToken });
    return res;
  },

  async localExchange(nonce: string): Promise<AuthResponse> {
    const res = await request<AuthResponse>('POST', '/api/v1/auth/local-exchange', {
      body: { nonce },
      skipAuth: true,
    });
    setAuthState({ token: res.token, csrfToken: res.csrfToken });
    return res;
  },

  async consumeLoopbackHashNonce(): Promise<boolean> {
    const nonce = extractAndStripHashNonce();
    if (!nonce || !isLoopbackHost()) {
      return false;
    }
    try {
      await api.localExchange(nonce);
      return true;
    } catch {
      return false;
    }
  },

  async tryKsuAutoLogin(): Promise<'authenticated' | 'redirecting' | 'failed'> {
    if (!hasKsuBridge()) return 'failed';

    const onLoopback = isLoopbackHost();
    const inManagerWebview = isManagerWebviewOrigin();

    if (!onLoopback && !inManagerWebview) {
      return 'failed';
    }

    try {
      let customBin = '/data/adb/modules/esim_manager/bin/esim-managerd';
      try {
        const modRaw = window.ksu?.moduleInfo?.();
        if (modRaw) {
          const modInfo = JSON.parse(modRaw) as { moduleDir?: string };
          if (modInfo.moduleDir && modInfo.moduleDir.trim()) {
            customBin = `${modInfo.moduleDir.trim().replace(/\/+$/, '')}/bin/esim-managerd`;
          }
        }
      } catch {
        // ignore moduleInfo parse errors
      }

      const nonceCmd = `${shellSingleQuote(customBin)} --config /data/adb/esim_manager/config.json auth-nonce 2>/dev/null || esim-managerd auth-nonce 2>/dev/null`;
      const out = await execKsuCommand(nonceCmd);
      const nonce = out.stdout.trim().split(/\s+/)[0] ?? '';
      if (!nonce) return 'failed';

      // Inside isolated KSU/APatch WebView origin (e.g. mui.kernelsu.org, ksu://, file://),
      // redirect to the daemon's same-origin loopback SPA with #ksu_nonce= so SameSite=Strict
      // cookies, CSRF checks, WS/SSE, and getUserMedia all operate natively same-origin.
      if (inManagerWebview && !onLoopback) {
        const probeCmd =
          `if [ -f /data/adb/esim_manager/config.json ]; then ` +
          `_flat=$(tr -d '\\r\\n' < /data/adb/esim_manager/config.json); ` +
          `_addr=$(printf '%s' "$_flat" | sed -n 's/.*"listenAddr"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p'); ` +
          `[ -z "$_addr" ] && _addr=$(printf '%s' "$_flat" | sed -n 's/.*"listen"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p'); ` +
          `_tls=$(printf '%s' "$_flat" | sed -n 's/.*"tls"[[:space:]]*:[[:space:]]*{[^}]*"enabled"[[:space:]]*:[[:space:]]*true.*/true/p'); ` +
          `printf '%s\\n%s\\n' "$_addr" "$_tls"; fi`;
        const probe = await execKsuCommand(probeCmd);
        const lines = probe.stdout.split(/\r?\n/);
        const addrLine = (lines[0] ?? '').trim();
        const tlsLine = (lines[1] ?? '').trim();

        const rawPort = addrLine.includes(':') ? addrLine.slice(addrLine.lastIndexOf(':') + 1) : '';
        const parsedPort = Number.parseInt(rawPort, 10);
        const port = Number.isFinite(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : 8765;
        const scheme = tlsLine === 'true' ? 'https' : 'http';

        window.location.replace(
          `${scheme}://127.0.0.1:${port}/#ksu_nonce=${encodeURIComponent(nonce)}`
        );
        return 'redirecting';
      }

      await api.localExchange(nonce);
      return 'authenticated';
    } catch {
      return 'failed';
    }
  },

  async logout(): Promise<void> {
    try {
      await request('POST', '/api/v1/auth/logout', { body: {} });
    } finally {
      clearAuthState();
    }
  },

  async changePassword(currentPassword: string, newPassword: string): Promise<void> {
    const res = await request<Partial<AuthResponse>>('POST', '/api/v1/auth/change-password', {
      body: { currentPassword, newPassword },
    });
    if (res && res.token && res.csrfToken) {
      setAuthState({ token: res.token, csrfToken: res.csrfToken });
    } else {
      clearAuthState();
    }
  },

  async getSettings(): Promise<SettingsView> {
    const raw = await request<Record<string, unknown>>('GET', '/api/v1/settings');
    const listenAddr =
      typeof raw.listenAddr === 'string' && raw.listenAddr
        ? raw.listenAddr
        : `${String(raw.bindAddress ?? '127.0.0.1')}:${Number(raw.port ?? 8765)}`;
    const tlsRaw = (raw.tls ?? {}) as Record<string, unknown>;
    const uiRaw = (raw.uiPrefs ?? {}) as Record<string, unknown>;
    const wecomRaw = (raw.wecomPush ?? {}) as Record<string, unknown>;
    const wecomPush: WeComPushView = {
      enabled: Boolean(wecomRaw.enabled ?? false),
      webhookConfigured: Boolean(wecomRaw.webhookConfigured ?? false),
      webhookUrlMasked: wecomRaw.webhookUrlMasked ? String(wecomRaw.webhookUrlMasked) : undefined,
      msgType: wecomRaw.msgType === 'text' ? 'text' : 'markdown',
      includeSimInfo:
        wecomRaw.includeSimInfo !== undefined ? Boolean(wecomRaw.includeSimInfo) : true,
      deviceName: wecomRaw.deviceName ? String(wecomRaw.deviceName) : undefined,
      mentionedList: Array.isArray(wecomRaw.mentionedList)
        ? wecomRaw.mentionedList.map(String)
        : undefined,
      mentionedMobileList: Array.isArray(wecomRaw.mentionedMobileList)
        ? wecomRaw.mentionedMobileList.map(String)
        : undefined,
      filterKeywords: Array.isArray(wecomRaw.filterKeywords)
        ? wecomRaw.filterKeywords.map(String)
        : undefined,
      retryCount:
        typeof wecomRaw.retryCount === 'number' && Number.isFinite(wecomRaw.retryCount)
          ? wecomRaw.retryCount
          : 3,
    };
    return {
      listenAddr,
      runtimeDir: String(raw.runtimeDir ?? '/data/adb/esim_manager'),
      tls: {
        enabled: Boolean(tlsRaw.enabled ?? false),
        autoSelfSigned: Boolean(tlsRaw.autoSelfSigned ?? true),
        certFile: tlsRaw.certFile ? String(tlsRaw.certFile) : undefined,
        keyFile: tlsRaw.keyFile ? String(tlsRaw.keyFile) : undefined,
        sanHosts: Array.isArray(tlsRaw.sanHosts) ? (tlsRaw.sanHosts as string[]) : undefined,
      },
      sessionTtlMinutes: Number(raw.sessionTtlMinutes ?? 1440),
      passwordInitialized: Boolean(raw.passwordInitialized ?? true),
      trustedProxies: Array.isArray(raw.trustedProxies) ? (raw.trustedProxies as string[]) : undefined,
      allowedOrigins: Array.isArray(raw.allowedOrigins) ? (raw.allowedOrigins as string[]) : undefined,
      autoSendNotifications: Boolean(raw.autoSendNotifications ?? true),
      autoDeleteNotificationsAfterSend: Boolean(
        raw.autoDeleteNotificationsAfterSend ?? raw.autoDeleteAfterSend ?? false
      ),
      customIsdrAids: Array.isArray(raw.customIsdrAids) ? (raw.customIsdrAids as string[]) : undefined,
      uiPrefs: {
        theme: String(uiRaw.theme ?? 'dark'),
        language: String(uiRaw.language ?? 'zh-CN'),
      },
      audioConfig: raw.audioConfig as SettingsView['audioConfig'],
      wecomPush,
    };
  },

  updateSettings: (upd: SettingsUpdate) =>
    request<SettingsView>('PUT', '/api/v1/settings', { body: upd }),

  getWeComPushStatus: () => request<WeComPushStatus>('GET', '/api/v1/sms/push/wecom/status'),

  testWeComPush: (req?: WeComPushTestRequest) =>
    request<WeComPushTestResponse>('POST', '/api/v1/sms/push/wecom/test', { body: req ?? {} }),

  // eSIM / OpenEUICC
  async listChannels(): Promise<EuiccChannel[]> {
    const raw = await request<unknown>('GET', '/api/v1/euicc/channels');
    const arr = Array.isArray(raw)
      ? raw
      : Array.isArray((raw as Record<string, unknown>)?.channels)
        ? ((raw as Record<string, unknown>).channels as unknown[])
        : Array.isArray((raw as Record<string, unknown>)?.items)
          ? ((raw as Record<string, unknown>).items as unknown[])
          : [];
    return arr.map((item) => {
      const c = item as Record<string, unknown>;
      const typeStr = String(c.type ?? '').toLowerCase();
      return {
        channelId: String(c.channelId ?? ''),
        label: String(c.label ?? c.channelId ?? ''),
        driver: String(c.driver ?? ''),
        slotId: Number(c.slotId ?? 0),
        portId: Number(c.portId ?? 0),
        isInternal: Boolean(c.isInternal ?? typeStr === 'internal'),
        isRemovable: Boolean(c.isRemovable ?? typeStr === 'removable'),
        mepSupported: Boolean(c.mepSupported ?? false),
        eid: c.eid ? String(c.eid) : undefined,
        atr: c.atr ? String(c.atr) : undefined,
        isdrAid: c.isdrAid ? String(c.isdrAid) : undefined,
        available: c.available !== undefined ? Boolean(c.available) : true,
        statusMessage: c.statusMessage ? String(c.statusMessage) : undefined,
        subId: typeof c.subId === 'number' ? c.subId : undefined,
        type: c.type ? String(c.type) : undefined,
      };
    });
  },

  async checkCompatibility(): Promise<CompatibilityReport[]> {
    const raw = await request<unknown>('GET', '/api/v1/euicc/compatibility');
    const arr = Array.isArray(raw)
      ? raw
      : Array.isArray((raw as Record<string, unknown>)?.reports)
        ? ((raw as Record<string, unknown>).reports as unknown[])
        : Array.isArray((raw as Record<string, unknown>)?.compatibility)
          ? ((raw as Record<string, unknown>).compatibility as unknown[])
          : [];
    return arr.map((item) => {
      const r = item as Record<string, unknown>;
      return {
        driver: String(r.driver ?? ''),
        target: String(r.target ?? r.channelId ?? ''),
        available: Boolean(r.available ?? r.compatible ?? false),
        supported: Boolean(r.supported ?? r.compatible ?? false),
        channelId: r.channelId ? String(r.channelId) : undefined,
        eid: r.eid ? String(r.eid) : undefined,
        atr: r.atr ? String(r.atr) : undefined,
        reason: r.reason ? String(r.reason) : undefined,
        checks: Array.isArray(r.checks) ? (r.checks as CompatibilityReport['checks']) : undefined,
      };
    });
  },

  async getChipInfo(channelId: string): Promise<ChipInfo> {
    const raw = await request<Record<string, unknown>>(
      'GET',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/info`
    );
    return {
      channelId: String(raw.channelId ?? channelId),
      eid: String(raw.eid ?? ''),
      atr: raw.atr ? String(raw.atr) : undefined,
      defaultDpAddress: raw.defaultDpAddress ? String(raw.defaultDpAddress) : undefined,
      rootDsAddress: raw.rootDsAddress ? String(raw.rootDsAddress) : undefined,
      euiccInfo1: raw.euiccInfo1 as ChipInfo['euiccInfo1'],
      euiccInfo2: raw.euiccInfo2 as ChipInfo['euiccInfo2'],
      ports: normalizePorts(raw.ports),
      mepSupported: typeof raw.mepSupported === 'boolean' ? raw.mepSupported : undefined,
    };
  },

  setDefaultDpAddress: (channelId: string, smdpAddress: string) =>
    request('PUT', `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/default-dp`, {
      body: { smdpAddress },
    }),

  async listProfiles(channelId: string, unfiltered = false): Promise<ProfileInfo[]> {
    const raw = await request<unknown>(
      'GET',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/profiles`,
      { query: { unfiltered } }
    );
    const arr = Array.isArray(raw)
      ? raw
      : Array.isArray((raw as Record<string, unknown>)?.profiles)
        ? ((raw as Record<string, unknown>).profiles as unknown[])
        : Array.isArray((raw as Record<string, unknown>)?.items)
          ? ((raw as Record<string, unknown>).items as unknown[])
          : [];
    return arr.map((p) => normalizeProfile(p as Record<string, unknown>));
  },

  async parseActivationCode(rawStr: string): Promise<ActivationCode> {
    const res = await request<Record<string, unknown>>('POST', '/api/v1/euicc/activation-code/parse', {
      body: { raw: rawStr },
    });
    return {
      raw: String(res.raw ?? rawStr),
      format: String(res.format ?? '1'),
      smdpAddress: String(res.smdpAddress ?? ''),
      matchingId: res.matchingId ? String(res.matchingId) : undefined,
      oid: res.oid ? String(res.oid) : undefined,
      confirmationCodeRequired: Boolean(
        res.confirmationCodeRequired ?? res.confCodeRequired ?? false
      ),
      isSmds: Boolean(res.isSmds ?? false),
    };
  },

  async initiateDownload(channelId: string, req: DownloadStartRequest): Promise<DownloadSession> {
    const res = await request<Record<string, unknown>>(
      'POST',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/download/initiate`,
      { body: req }
    );
    const metaRaw = res.profileMetadata as Record<string, unknown> | undefined;
    const pprWarnRaw = res.pprWarning;
    let pprWarning: string[] | undefined;
    if (Array.isArray(pprWarnRaw)) {
      pprWarning = pprWarnRaw.map(String);
    } else if (pprWarnRaw === true) {
      pprWarning = ['PPR policy restriction active on target profile'];
    }
    return {
      sessionId: String(res.sessionId ?? ''),
      channelId: String(res.channelId ?? channelId),
      transactionId: String(res.transactionId ?? ''),
      smdpAddress: String(res.smdpAddress ?? ''),
      matchingId: res.matchingId ? String(res.matchingId) : undefined,
      profileMetadata: metaRaw
        ? {
            iccid: String(metaRaw.iccid ?? ''),
            serviceProviderName: metaRaw.serviceProviderName
              ? String(metaRaw.serviceProviderName)
              : undefined,
            profileName: metaRaw.profileName ? String(metaRaw.profileName) : undefined,
            iconType:
              metaRaw.iconType === 'jpeg' || metaRaw.iconType === 'png'
                ? metaRaw.iconType
                : undefined,
            icon: metaRaw.icon ? String(metaRaw.icon) : undefined,
            profileClass: metaRaw.profileClass as ProfileInfo['profileClass'],
            policyRules: normalizePolicyRules(metaRaw.policyRules ?? metaRaw.profilePolicyRules),
            notificationConfig: metaRaw.notificationConfig as ProfileInfo['notificationConfig'],
            profileOwner: metaRaw.profileOwner as ProfileInfo['profileOwner'],
          }
        : undefined,
      pprWarning,
      ccRequired: Boolean(res.ccRequired ?? false),
      state: String(res.state ?? res.status ?? 'awaiting_confirmation'),
      createdAt: res.createdAt ? String(res.createdAt) : undefined,
      expiresAt: res.expiresAt ? String(res.expiresAt) : undefined,
    };
  },

  confirmDownload: (sessionId: string, req: DownloadConfirmRequest) =>
    request<DownloadResult>(
      'POST',
      `/api/v1/euicc/download/${encodeURIComponent(sessionId)}/confirm`,
      { body: req }
    ),

  cancelDownload: (sessionId: string, reason = 0) =>
    request('POST', `/api/v1/euicc/download/${encodeURIComponent(sessionId)}/cancel`, {
      body: { reason },
    }),

  async discoverSmds(channelId: string, smdsAddress?: string): Promise<SMDSEvent[]> {
    const raw = await request<unknown>(
      'POST',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/smds/discover`,
      { body: smdsAddress ? { smdsAddress } : {} }
    );
    if (Array.isArray(raw)) return raw as SMDSEvent[];
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj?.events)) return obj.events as SMDSEvent[];
    if (Array.isArray(obj?.items)) return obj.items as SMDSEvent[];
    return [];
  },

  enableProfile: (channelId: string, iccid: string, portId?: number, refreshFlag = true) =>
    request(
      'POST',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/profiles/${encodeURIComponent(iccid)}/enable`,
      { body: portId !== undefined ? { refreshFlag, portId } : { refreshFlag } }
    ),

  disableProfile: (channelId: string, iccid: string, force = false, refreshFlag = true) =>
    request(
      'POST',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/profiles/${encodeURIComponent(iccid)}/disable`,
      { body: { refreshFlag, force } }
    ),

  deleteProfile: (channelId: string, iccid: string) =>
    request(
      'DELETE',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/profiles/${encodeURIComponent(iccid)}`
    ),

  setNickname: (channelId: string, iccid: string, nickname: string) =>
    request(
      'PATCH',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/profiles/${encodeURIComponent(iccid)}/nickname`,
      { body: { nickname } }
    ),

  async listNotifications(channelId: string, op?: string): Promise<NotificationMeta[]> {
    const raw = await request<unknown>(
      'GET',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/notifications`,
      { query: { op: op && op !== 'all' ? op : undefined } }
    );
    if (Array.isArray(raw)) return raw as NotificationMeta[];
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj?.notifications)) return obj.notifications as NotificationMeta[];
    if (Array.isArray(obj?.items)) return obj.items as NotificationMeta[];
    return [];
  },

  processNotification: (channelId: string, seqNumber: number, removeAfter = true) =>
    request(
      'POST',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/notifications/${seqNumber}/process`,
      { body: { removeAfter } }
    ),

  async processAllNotifications(
    channelId: string,
    removeAfter = true
  ): Promise<BatchNotificationResult> {
    const raw = await request<Record<string, unknown>>(
      'POST',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/notifications/process-all`,
      { body: { removeAfter } }
    );
    return {
      total: Number(raw.total ?? raw.processed ?? 0),
      succeeded: Number(raw.succeeded ?? raw.processed ?? 0),
      failed: Number(raw.failed ?? 0),
      removed: Number(raw.removed ?? 0),
      results: Array.isArray(raw.results)
        ? (raw.results as BatchNotificationResult['results'])
        : undefined,
    };
  },

  deleteNotification: (channelId: string, seqNumber: number) =>
    request(
      'DELETE',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/notifications/${seqNumber}`
    ),

  memoryReset: (channelId: string, req: MemoryResetRequest) =>
    request('POST', `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/memory-reset`, {
      body: req,
    }),

  async getApduLog(channelId: string, limit = 200): Promise<APDUTraceEntry[]> {
    const raw = await request<unknown>(
      'GET',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/apdu-log`,
      { query: { limit } }
    );
    const arr = Array.isArray(raw)
      ? raw
      : Array.isArray((raw as Record<string, unknown>)?.entries)
        ? ((raw as Record<string, unknown>).entries as unknown[])
        : Array.isArray((raw as Record<string, unknown>)?.apduLog)
          ? ((raw as Record<string, unknown>).apduLog as unknown[])
          : [];
    return arr.map((e) => {
      const o = e as Record<string, unknown>;
      const sw = String(o.sw ?? '9000');
      return {
        timestamp: String(o.timestamp ?? o.ts ?? ''),
        channelId: String(o.channelId ?? channelId),
        label: o.label ? String(o.label) : o.tag ? String(o.tag) : undefined,
        commandHex: String(o.commandHex ?? o.tx ?? ''),
        responseHex: String(o.responseHex ?? o.rx ?? ''),
        sw1: typeof o.sw1 === 'number' ? o.sw1 : Number.parseInt(sw.slice(0, 2), 16) || 0x90,
        sw2: typeof o.sw2 === 'number' ? o.sw2 : Number.parseInt(sw.slice(2, 4), 16) || 0x00,
        sw,
        durationMs: Number(o.durationMs ?? 0),
        error: o.error ? String(o.error) : undefined,
      };
    });
  },

  exportDiagnostics: (channelId: string) =>
    request<DiagnosticBundle>(
      'GET',
      `/api/v1/euicc/channels/${encodeURIComponent(channelId)}/diagnostics/export`
    ),

  async getCustomIsdrAids(): Promise<string[]> {
    const raw = await request<unknown>('GET', '/api/v1/euicc/isdr-aids');
    if (Array.isArray(raw)) return raw.map(String);
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj?.aids)) return obj.aids.map(String);
    if (Array.isArray(obj?.customIsdrAids)) return obj.customIsdrAids.map(String);
    return [];
  },

  async setCustomIsdrAids(aids: string[]): Promise<string[]> {
    const raw = await request<unknown>('PUT', '/api/v1/euicc/isdr-aids', {
      body: { aids },
    });
    if (Array.isArray(raw)) return raw.map(String);
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj?.aids)) return obj.aids.map(String);
    return aids;
  },

  // SMS Management
  async listSmsSims(): Promise<SIMSubscription[]> {
    const raw = await request<unknown>('GET', '/api/v1/sms/sims');
    if (Array.isArray(raw)) return raw as SIMSubscription[];
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj?.sims)) return obj.sims as SIMSubscription[];
    if (Array.isArray(obj?.items)) return obj.items as SIMSubscription[];
    return [];
  },

  async listConversations(params?: {
    q?: string;
    subId?: number;
    limit?: number;
    offset?: number;
  }): Promise<ConversationPage> {
    const raw = await request<Record<string, unknown>>('GET', '/api/v1/sms/conversations', {
      query: params,
    });
    const items = Array.isArray(raw)
      ? (raw as SMSConversation[])
      : ((raw.items ?? raw.conversations ?? []) as SMSConversation[]);
    return {
      items,
      total: Number(raw.total ?? items.length),
      limit: Number(raw.limit ?? params?.limit ?? 50),
      offset: Number(raw.offset ?? params?.offset ?? 0),
    };
  },

  async getThreadMessages(threadId: number, limit = 100, offset = 0): Promise<MessagePage> {
    const raw = await request<Record<string, unknown>>('GET', `/api/v1/sms/threads/${threadId}`, {
      query: { limit, offset },
    });
    const items = Array.isArray(raw)
      ? (raw as SMSMessage[])
      : ((raw.items ?? raw.messages ?? []) as SMSMessage[]);
    return {
      items,
      total: Number(raw.total ?? items.length),
      limit: Number(raw.limit ?? limit),
      offset: Number(raw.offset ?? offset),
    };
  },

  async listMessages(params?: {
    box?: SMSBox;
    subId?: number;
    read?: boolean;
    q?: string;
    limit?: number;
    offset?: number;
  }): Promise<MessagePage> {
    const raw = await request<Record<string, unknown>>('GET', '/api/v1/sms/messages', {
      query: params,
    });
    const items = Array.isArray(raw)
      ? (raw as SMSMessage[])
      : ((raw.items ?? raw.messages ?? []) as SMSMessage[]);
    return {
      items,
      total: Number(raw.total ?? items.length),
      limit: Number(raw.limit ?? params?.limit ?? 50),
      offset: Number(raw.offset ?? params?.offset ?? 0),
    };
  },

  previewSmsSegments: (body: string) =>
    request<SMSSegmentInfo>('POST', '/api/v1/sms/segments/preview', { body: { body } }),

  sendSms: (req: SendSMSRequest) =>
    request<SMSMessage>('POST', '/api/v1/sms/send', { body: req }),

  markMessageRead: (id: number, read: boolean) =>
    request('PATCH', `/api/v1/sms/messages/${id}/read`, { body: { read } }),

  markThreadRead: (threadId: number, read: boolean) =>
    request('PATCH', `/api/v1/sms/threads/${threadId}/read`, { body: { read } }),

  deleteMessage: (id: number) => request('DELETE', `/api/v1/sms/messages/${id}`),

  deleteThread: (threadId: number) => request('DELETE', `/api/v1/sms/threads/${threadId}`),

  // Calls & Voice Audio
  async getActiveCalls(): Promise<CallInfo[]> {
    const raw = await request<unknown>('GET', '/api/v1/calls/active');
    if (Array.isArray(raw)) return raw as CallInfo[];
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj?.calls)) return obj.calls as CallInfo[];
    if (Array.isArray(obj?.items)) return obj.items as CallInfo[];
    return [];
  },

  async getCallHistory(params?: {
    type?: number;
    subId?: number;
    q?: string;
    limit?: number;
    offset?: number;
  }): Promise<CallHistoryPage> {
    const raw = await request<Record<string, unknown>>('GET', '/api/v1/calls/history', {
      query: params,
    });
    const rawItems = Array.isArray(raw)
      ? (raw as Record<string, unknown>[])
      : ((raw.items ?? raw.history ?? []) as Record<string, unknown>[]);
    const items: CallHistoryEntry[] = rawItems.map((h) => {
      const tNum = Number(h.type ?? 1);
      const label =
        typeof h.typeLabel === 'string' && h.typeLabel
          ? h.typeLabel
          : tNum === 1
            ? 'incoming'
            : tNum === 2
              ? 'outgoing'
              : tNum === 3
                ? 'missed'
                : tNum === 5
                  ? 'rejected'
                  : 'other';
      return {
        id: Number(h.id ?? 0),
        number: String(h.number ?? ''),
        name: h.name ? String(h.name) : undefined,
        type: tNum,
        typeLabel: label,
        date: Number(h.date ?? 0),
        duration: Number(h.duration ?? 0),
        new: Boolean(h.new ?? false),
        subId: Number(h.subId ?? 0),
        phoneAccountId: h.phoneAccountId ? String(h.phoneAccountId) : undefined,
        geocodedLocation: h.geocodedLocation ? String(h.geocodedLocation) : undefined,
      };
    });
    return {
      items,
      total: Number(raw.total ?? items.length),
      limit: Number(raw.limit ?? params?.limit ?? 50),
      offset: Number(raw.offset ?? params?.offset ?? 0),
    };
  },

  deleteCallHistory: (id: number) => request('DELETE', `/api/v1/calls/history/${id}`),

  dialCall: (number: string, subId?: number) =>
    request<CallInfo>('POST', '/api/v1/calls/dial', {
      body: subId !== undefined ? { number, subId } : { number },
    }),

  answerCall: (callId: string) =>
    request('POST', `/api/v1/calls/${encodeURIComponent(callId)}/answer`, { body: {} }),

  hangupCall: (callId: string) =>
    request('POST', `/api/v1/calls/${encodeURIComponent(callId)}/hangup`, { body: {} }),

  sendDtmf: (callId: string, digit: string) =>
    request('POST', `/api/v1/calls/${encodeURIComponent(callId)}/dtmf`, { body: { digit } }),

  controlCall: (callId: string, req: CallControlRequest) =>
    request<CallInfo>('POST', `/api/v1/calls/${encodeURIComponent(callId)}/control`, { body: req }),

  getAudioCapabilities: () =>
    request<AudioCapabilities>('GET', '/api/v1/calls/audio/capabilities'),

  // Mock Control Endpoints (--mock only)
  mockReceiveSms: (from: string, body: string, subId?: number) =>
    request<SMSMessage>('POST', '/api/v1/mock/sms/receive', {
      body: subId !== undefined ? { from, body, subId } : { from, body },
    }),

  mockIncomingCall: (number: string, subId?: number) =>
    request<CallInfo>('POST', '/api/v1/mock/calls/incoming', {
      body: subId !== undefined ? { number, subId } : { number },
    }),

  mockRemoteAnswer: (callId: string) =>
    request<CallInfo>('POST', `/api/v1/mock/calls/${encodeURIComponent(callId)}/remote-answer`, {
      body: {},
    }),

  mockRemoteHangup: (callId: string) =>
    request<CallInfo>('POST', `/api/v1/mock/calls/${encodeURIComponent(callId)}/remote-hangup`, {
      body: {},
    }),
};

export function buildWsUrl(path: string): string {
  const base = getApiBaseUrl();
  const tok = getAuthToken();
  let urlStr: string;
  if (base) {
    const u = new URL(path, base);
    u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:';
    if (tok) u.searchParams.set('token', tok);
    urlStr = u.toString();
  } else {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const u = new URL(`${proto}//${window.location.host}${path}`);
    if (tok) u.searchParams.set('token', tok);
    urlStr = u.toString();
  }
  return urlStr;
}

export function buildSseUrl(path: string): string {
  const base = getApiBaseUrl();
  const tok = getAuthToken();
  const prefix = base ? base.replace(/\/+$/, '') : '';
  const u = new URL(`${prefix}${path}`, window.location.origin);
  if (tok) u.searchParams.set('token', tok);
  return u.toString();
}
