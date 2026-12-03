import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BellRing,
  Cpu,
  FlaskConical,
  Globe,
  KeyRound,
  Lock,
  MessageSquarePlus,
  PhoneIncoming,
  PhoneOff,
  RefreshCw,
  Save,
  Send,
  Server,
  Shield,
  Trash2,
} from 'lucide-react';
import { api, ApiError, isLoopbackHost } from '../api/client';
import { useI18n } from '../i18n/translations';
import type {
  CallInfo,
  HealthStatus,
  SettingsView,
  SystemStatus,
  WeComMsgType,
  WeComPushStatus,
} from '../types/domain';
import { formatDateTime, formatUptime } from '../utils/qrDecoder';
import { useToast } from '../components/ToastHost';

function parseCommaList(input: string): string[] {
  return input
    .split(/[,，\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function splitHostPort(listenAddr: string): { host: string; port: number } {
  const trimmed = listenAddr.trim();
  if (!trimmed) return { host: '127.0.0.1', port: 8765 };
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx > 0) {
      const host = trimmed.slice(1, closeIdx);
      const portPart = trimmed.slice(closeIdx + 2);
      return { host, port: Number.parseInt(portPart, 10) || 8765 };
    }
  }
  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon > 0) {
    const host = trimmed.slice(0, lastColon) || '0.0.0.0';
    const port = Number.parseInt(trimmed.slice(lastColon + 1), 10) || 8765;
    return { host, port };
  }
  return { host: trimmed, port: 8765 };
}

function joinHostPort(host: string, port: number): string {
  const h = host.trim() || '127.0.0.1';
  if (h.includes(':') && !h.startsWith('[')) {
    return `[${h}]:${port}`;
  }
  return `${h}:${port}`;
}

interface SystemViewProps {
  health: HealthStatus | null;
  systemStatus: SystemStatus | null;
  activeCall: CallInfo | null;
  onRefreshSystem: () => void;
  onSessionInvalidated: () => void;
}

export const SystemView: React.FC<SystemViewProps> = ({
  health,
  systemStatus,
  activeCall,
  onRefreshSystem,
  onSessionInvalidated,
}) => {
  const { t, locale, theme } = useI18n();
  const { pushToast } = useToast();

  // Settings form state
  const [settings, setSettings] = useState<SettingsView | null>(null);
  const [bindAddress, setBindAddress] = useState('127.0.0.1');
  const [port, setPort] = useState(8765);
  const [tlsEnabled, setTlsEnabled] = useState(false);
  const [tlsAutoSelfSigned, setTlsAutoSelfSigned] = useState(true);
  const [tlsCertFile, setTlsCertFile] = useState('');
  const [tlsKeyFile, setTlsKeyFile] = useState('');
  const [sessionTtl, setSessionTtl] = useState(1440);
  const [autoSendNotif, setAutoSendNotif] = useState(true);
  const [autoDelNotif, setAutoDelNotif] = useState(false);
  const [savingSettings, setSavingSettings] = useState(false);

  // WeCom Bot SMS Push state
  const [wecomEnabled, setWecomEnabled] = useState(false);
  const [wecomWebhookInput, setWecomWebhookInput] = useState('');
  const [wecomClearWebhook, setWecomClearWebhook] = useState(false);
  const [wecomMsgType, setWecomMsgType] = useState<WeComMsgType>('markdown');
  const [wecomDeviceName, setWecomDeviceName] = useState('');
  const [wecomIncludeSimInfo, setWecomIncludeSimInfo] = useState(true);
  const [wecomKeywordsInput, setWecomKeywordsInput] = useState('');
  const [wecomMentionedInput, setWecomMentionedInput] = useState('');
  const [wecomMentionedMobileInput, setWecomMentionedMobileInput] = useState('');
  const [wecomRetryCount, setWecomRetryCount] = useState(3);
  const [wecomStatus, setWecomStatus] = useState<WeComPushStatus | null>(null);
  const [loadingWecomStatus, setLoadingWecomStatus] = useState(false);
  const [savingWecom, setSavingWecom] = useState(false);
  const [testingWecom, setTestingWecom] = useState(false);

  // Change password state
  const [curPassword, setCurPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [changingPw, setChangingPw] = useState(false);

  // Mock simulator state
  const [mockSmsFrom, setMockSmsFrom] = useState('+8610690001234');
  const [mockSmsBody, setMockSmsBody] = useState('【Esim-Manager】您的动态验证码为 839201，5分钟内有效。');
  const [mockSmsSubId, setMockSmsSubId] = useState<number>(1);
  const [mockCallNum, setMockCallNum] = useState('+14155550199');
  const [mockCallSubId, setMockCallSubId] = useState<number>(1);
  const [mockCallIdInput, setMockCallIdInput] = useState('');
  const [mockBusy, setMockBusy] = useState(false);

  const isMockMode = Boolean(health?.mockMode || systemStatus?.mockMode);

  const loadWecomStatus = useCallback(async () => {
    setLoadingWecomStatus(true);
    try {
      const st = await api.getWeComPushStatus();
      setWecomStatus(st);
    } catch {
      // endpoint may be unavailable on older daemons
    } finally {
      setLoadingWecomStatus(false);
    }
  }, []);

  const loadSettings = useCallback(async () => {
    try {
      const s = await api.getSettings();
      setSettings(s);
      const hp = splitHostPort(s.listenAddr);
      setBindAddress(hp.host);
      setPort(hp.port);
      setTlsEnabled(s.tls.enabled);
      setTlsAutoSelfSigned(s.tls.autoSelfSigned);
      setTlsCertFile(s.tls.certFile ?? '');
      setTlsKeyFile(s.tls.keyFile ?? '');
      setSessionTtl(s.sessionTtlMinutes || 1440);
      setAutoSendNotif(s.autoSendNotifications);
      setAutoDelNotif(s.autoDeleteNotificationsAfterSend);

      if (s.wecomPush) {
        setWecomEnabled(s.wecomPush.enabled);
        setWecomWebhookInput('');
        setWecomClearWebhook(false);
        setWecomMsgType(s.wecomPush.msgType === 'text' ? 'text' : 'markdown');
        setWecomDeviceName(s.wecomPush.deviceName ?? '');
        setWecomIncludeSimInfo(s.wecomPush.includeSimInfo);
        setWecomKeywordsInput((s.wecomPush.filterKeywords ?? []).join(', '));
        setWecomMentionedInput((s.wecomPush.mentionedList ?? []).join(', '));
        setWecomMentionedMobileInput((s.wecomPush.mentionedMobileList ?? []).join(', '));
        setWecomRetryCount(s.wecomPush.retryCount ?? 3);
      }
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  }, [pushToast]);

  useEffect(() => {
    void loadSettings();
    void loadWecomStatus();
  }, [loadSettings, loadWecomStatus]);

  useEffect(() => {
    if (activeCall?.callId) {
      setMockCallIdInput(activeCall.callId);
    }
  }, [activeCall]);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSettings(true);
    try {
      const listenAddr = joinHostPort(bindAddress, port);
      const updated = await api.updateSettings({
        listenAddr,
        tls: {
          enabled: tlsEnabled,
          autoSelfSigned: tlsAutoSelfSigned,
          certFile: tlsCertFile.trim() || undefined,
          keyFile: tlsKeyFile.trim() || undefined,
          sanHosts: settings?.tls.sanHosts,
        },
        sessionTtlMinutes: sessionTtl,
        autoSendNotifications: autoSendNotif,
        autoDeleteNotificationsAfterSend: autoDelNotif,
        uiPrefs: {
          theme,
          language: locale,
        },
      });
      setSettings(updated);
      pushToast({ kind: 'success', title: t('sysSettingsSaved') });
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setSavingSettings(false);
    }
  };

  const handleSaveWecom = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingWecom(true);
    try {
      const trimmedUrl = wecomWebhookInput.trim();
      const clampedRetry = Math.max(0, Math.min(5, Math.round(wecomRetryCount)));
      const updated = await api.updateSettings({
        wecomPush: {
          enabled: wecomEnabled,
          ...(trimmedUrl ? { webhookUrl: trimmedUrl } : {}),
          ...(wecomClearWebhook && !trimmedUrl ? { clearWebhook: true } : {}),
          msgType: wecomMsgType,
          includeSimInfo: wecomIncludeSimInfo,
          deviceName: wecomDeviceName.trim(),
          filterKeywords: parseCommaList(wecomKeywordsInput),
          mentionedList: parseCommaList(wecomMentionedInput),
          mentionedMobileList: parseCommaList(wecomMentionedMobileInput),
          retryCount: clampedRetry,
        },
      });
      setSettings(updated);
      setWecomWebhookInput('');
      setWecomClearWebhook(false);
      pushToast({ kind: 'success', title: t('wecomSavedToast') });
      await loadWecomStatus();
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : undefined;
      pushToast({
        kind: 'error',
        title: err instanceof Error ? err.message : String(err),
        detail,
      });
    } finally {
      setSavingWecom(false);
    }
  };

  const handleTestWecom = async () => {
    setTestingWecom(true);
    try {
      const trimmedUrl = wecomWebhookInput.trim();
      const mentioned = parseCommaList(wecomMentionedInput);
      const mobiles = parseCommaList(wecomMentionedMobileInput);
      const res = await api.testWeComPush({
        ...(trimmedUrl ? { webhookUrl: trimmedUrl } : {}),
        msgType: wecomMsgType,
        deviceName: wecomDeviceName.trim() || undefined,
        ...(mentioned.length > 0 ? { mentionedList: mentioned } : {}),
        ...(mobiles.length > 0 ? { mentionedMobileList: mobiles } : {}),
      });
      pushToast({
        kind: 'success',
        title: t('wecomTestOk', { ms: res.latencyMs ?? 0 }),
        detail: res.errmsg ? `errcode=${res.errcode} (${res.errmsg})` : undefined,
      });
      await loadWecomStatus();
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : undefined;
      pushToast({
        kind: 'error',
        title: err instanceof Error ? err.message : String(err),
        detail,
      });
      await loadWecomStatus();
    } finally {
      setTestingWecom(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!curPassword || !newPassword) return;
    if (newPassword !== confirmPassword) {
      pushToast({ kind: 'error', title: t('sysPasswordMismatch') });
      return;
    }
    setChangingPw(true);
    try {
      await api.changePassword(curPassword, newPassword);
      setCurPassword('');
      setNewPassword('');
      setConfirmPassword('');
      pushToast({ kind: 'success', title: t('sysPasswordChanged') });
      onSessionInvalidated();
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setChangingPw(false);
    }
  };

  const triggerMockSms = async () => {
    setMockBusy(true);
    try {
      await api.mockReceiveSms(mockSmsFrom.trim(), mockSmsBody, mockSmsSubId);
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setMockBusy(false);
    }
  };

  const triggerMockIncomingCall = async () => {
    setMockBusy(true);
    try {
      const call = await api.mockIncomingCall(mockCallNum.trim(), mockCallSubId);
      setMockCallIdInput(call.callId);
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setMockBusy(false);
    }
  };

  const triggerMockRemoteAnswer = async () => {
    const cid = activeCall?.callId || mockCallIdInput.trim();
    if (!cid) return;
    setMockBusy(true);
    try {
      await api.mockRemoteAnswer(cid);
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setMockBusy(false);
    }
  };

  const triggerMockRemoteHangup = async () => {
    const cid = activeCall?.callId || mockCallIdInput.trim();
    if (!cid) return;
    setMockBusy(true);
    try {
      await api.mockRemoteHangup(cid);
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setMockBusy(false);
    }
  };

  const nonLoopbackBind = !isLoopbackHost(bindAddress);

  return (
    <div className="stack-lg">
      {/* System Status Cards */}
      <section className="card stack-md">
        <div className="row-between wrap-gap">
          <div className="row-gap-xs">
            <Activity size={18} className="accent-icon" />
            <h2 className="card-title">{t('sysStatusTitle')}</h2>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onRefreshSystem}>
            <RefreshCw size={14} />
            <span>{t('refresh')}</span>
          </button>
        </div>

        <div className="stat-cards-grid">
          <div className="stat-card">
            <span className="muted-sm">{t('sysRootManager')}</span>
            <div className="stat-value">{systemStatus?.rootManager || '—'}</div>
            <span className="muted-xs mono">{health?.version || systemStatus?.version || 'v1.0.0'}</span>
          </div>

          <div className="stat-card">
            <span className="muted-sm">{t('sysArchAbi')}</span>
            <div className="stat-value mono">
              {systemStatus?.androidAbi || systemStatus?.arch || '—'}
            </div>
            <span className="muted-xs mono">{systemStatus?.arch || ''}</span>
          </div>

          <div className="stat-card">
            <span className="muted-sm">{t('sysAndroidApi')}</span>
            <div className="stat-value mono">
              {systemStatus?.androidApi ? `API ${systemStatus.androidApi}` : '—'}
            </div>
            <span className="muted-xs">Android 9–16</span>
          </div>

          <div className="stat-card">
            <span className="muted-sm">{t('sysUptime')}</span>
            <div className="stat-value mono">
              {systemStatus ? formatUptime(systemStatus.uptimeSec) : '—'}
            </div>
            <span className="muted-xs">{settings?.listenAddr || '127.0.0.1:8765'}</span>
          </div>
        </div>

        <div className="row-between wrap-gap">
          <div>
            <div className="muted-sm mb-xs">{t('sysActiveDrivers')}</div>
            <div className="badge-row">
              {(systemStatus?.activeDrivers ?? []).length === 0 ? (
                <span className="muted-sm">—</span>
              ) : (
                systemStatus?.activeDrivers.map((drv) => (
                  <span key={drv} className="badge badge-info mono">
                    <Cpu size={12} />
                    <span>{drv}</span>
                  </span>
                ))
              )}
            </div>
          </div>

          {systemStatus?.audioCapabilities && (
            <div>
              <div className="muted-sm mb-xs">{t('sysAudioHal')}</div>
              <span
                className={`badge mono ${
                  systemStatus.audioCapabilities.supported &&
                  !systemStatus.audioCapabilities.controlOnly
                    ? 'badge-success'
                    : 'badge-warn'
                }`}
              >
                {systemStatus.audioCapabilities.driver || 'hal'} ·{' '}
                {systemStatus.audioCapabilities.supported &&
                !systemStatus.audioCapabilities.controlOnly
                  ? 'PCM Ready'
                  : systemStatus.audioCapabilities.reason || 'CONTROL_ONLY'}
              </span>
            </div>
          )}
        </div>
      </section>

      <div className="form-grid-2 align-start">
        {/* Remote Access & Security Settings */}
        <section className="card stack-md">
          <div className="row-gap-xs">
            <Shield size={18} className="accent-icon" />
            <h2 className="card-title">{t('sysRemoteTitle')}</h2>
          </div>

          <div className="banner banner-info">
            <Globe size={18} />
            <div className="stack-xs">
              <strong>{t('sysRemoteTipTitle')}</strong>
              <div className="text-xs">{t('sysRemoteTipBody')}</div>
              <div className="mono text-xs">
                {t('sysCurrentListenAddr', { addr: settings?.listenAddr || '127.0.0.1:8765' })}
              </div>
            </div>
          </div>

          <form onSubmit={handleSaveSettings} className="stack-sm">
            <div className="form-grid-2">
              <div>
                <label className="field-label">{t('sysBindAddress')}</label>
                <input
                  type="text"
                  className="text-input mono"
                  value={bindAddress}
                  onChange={(e) => setBindAddress(e.target.value)}
                  placeholder="127.0.0.1 / 0.0.0.0"
                />
                <div className="row-gap-xs mt-xs">
                  <button
                    type="button"
                    className="chip-btn"
                    onClick={() => setBindAddress('127.0.0.1')}
                  >
                    127.0.0.1
                  </button>
                  <button
                    type="button"
                    className="chip-btn"
                    onClick={() => setBindAddress('0.0.0.0')}
                  >
                    0.0.0.0 (LAN/VPN)
                  </button>
                </div>
              </div>

              <div>
                <label className="field-label">{t('sysPort')}</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  className="text-input mono"
                  value={port}
                  onChange={(e) => setPort(Number(e.target.value))}
                />
              </div>
            </div>

            {nonLoopbackBind && (
              <div className="banner banner-warn text-xs">
                <AlertTriangle size={16} />
                <span>{t('sysNonLoopbackWarn')}</span>
              </div>
            )}

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={tlsEnabled}
                onChange={(e) => setTlsEnabled(e.target.checked)}
              />
              <span>{t('sysTlsEnabled')}</span>
            </label>

            {tlsEnabled && (
              <div className="subcard stack-xs">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={tlsAutoSelfSigned}
                    onChange={(e) => setTlsAutoSelfSigned(e.target.checked)}
                  />
                  <span>{t('sysTlsAutoSelfSigned')}</span>
                </label>
                {!tlsAutoSelfSigned && (
                  <>
                    <label className="field-label">{t('sysTlsCertFile')}</label>
                    <input
                      type="text"
                      className="text-input mono"
                      value={tlsCertFile}
                      onChange={(e) => setTlsCertFile(e.target.value)}
                    />
                    <label className="field-label">{t('sysTlsKeyFile')}</label>
                    <input
                      type="text"
                      className="text-input mono"
                      value={tlsKeyFile}
                      onChange={(e) => setTlsKeyFile(e.target.value)}
                    />
                  </>
                )}
              </div>
            )}

            <div>
              <label className="field-label">{t('sysSessionTtl')}</label>
              <input
                type="number"
                min={5}
                max={43200}
                className="text-input mono"
                value={sessionTtl}
                onChange={(e) => setSessionTtl(Number(e.target.value))}
              />
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={autoSendNotif}
                onChange={(e) => setAutoSendNotif(e.target.checked)}
              />
              <span>{t('sysAutoSendNotif')}</span>
            </label>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={autoDelNotif}
                onChange={(e) => setAutoDelNotif(e.target.checked)}
              />
              <span>{t('sysAutoDelNotif')}</span>
            </label>

            <div className="row-end pt-xs">
              <button type="submit" className="btn btn-primary" disabled={savingSettings}>
                <Save size={15} />
                <span>{savingSettings ? t('saving') : t('sysSaveSettings')}</span>
              </button>
            </div>
          </form>
        </section>

        {/* Change Password Card */}
        <section className="card stack-md">
          <div className="row-gap-xs">
            <Lock size={18} className="accent-icon" />
            <h2 className="card-title">{t('sysPasswordTitle')}</h2>
          </div>

          <form onSubmit={handleChangePassword} className="stack-sm">
            <div>
              <label className="field-label">{t('sysCurPassword')}</label>
              <input
                type="password"
                className="text-input"
                value={curPassword}
                onChange={(e) => setCurPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </div>

            <div>
              <label className="field-label">{t('sysNewPassword')}</label>
              <input
                type="password"
                className="text-input"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
                minLength={4}
                required
              />
            </div>

            <div>
              <label className="field-label">{t('sysConfirmPassword')}</label>
              <input
                type="password"
                className="text-input"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
                minLength={4}
                required
              />
            </div>

            <div className="row-end pt-xs">
              <button type="submit" className="btn btn-secondary" disabled={changingPw}>
                <KeyRound size={15} />
                <span>{t('sysChangePwBtn')}</span>
              </button>
            </div>
          </form>
        </section>
      </div>

      {/* WeCom Group Robot Webhook SMS Push Card */}
      <section className="card stack-md">
        <div className="row-between wrap-gap">
          <div className="row-gap-xs">
            <BellRing size={19} className="accent-icon" />
            <div>
              <h2 className="card-title">{t('wecomTitle')}</h2>
              <div className="muted-sm">{t('wecomSubtitle')}</div>
            </div>
          </div>

          <div className="row-gap-xs wrap-gap">
            <span
              className={`badge ${
                wecomStatus?.enabled ?? settings?.wecomPush?.enabled
                  ? 'badge-success'
                  : 'badge-neutral'
              }`}
            >
              {wecomStatus?.enabled ?? settings?.wecomPush?.enabled
                ? t('wecomStatusOn')
                : t('wecomStatusOff')}
            </span>
            <span
              className={`badge ${
                wecomStatus?.webhookConfigured ?? settings?.wecomPush?.webhookConfigured
                  ? 'badge-info'
                  : 'badge-neutral'
              }`}
            >
              {wecomStatus?.webhookConfigured ?? settings?.wecomPush?.webhookConfigured
                ? t('wecomStatusConfigured')
                : t('wecomStatusUnconfigured')}
            </span>
            {wecomStatus && (
              <>
                <span className="badge badge-neutral mono">
                  {t('wecomStatusSent', { count: wecomStatus.sentCount })}
                </span>
                <span
                  className={`badge mono ${
                    wecomStatus.failedCount > 0 ? 'badge-danger' : 'badge-neutral'
                  }`}
                >
                  {t('wecomStatusFailed', { count: wecomStatus.failedCount })}
                </span>
              </>
            )}
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => void loadWecomStatus()}
              disabled={loadingWecomStatus}
              title={t('refresh')}
            >
              <RefreshCw size={14} className={loadingWecomStatus ? 'spin' : ''} />
            </button>
          </div>
        </div>

        {(wecomStatus?.lastSuccessAt || wecomStatus?.lastError) && (
          <div className="stack-xs">
            {wecomStatus.lastSuccessAt && (
              <div className="muted-xs mono">
                {t('wecomStatusLastOk', { time: formatDateTime(wecomStatus.lastSuccessAt) })}
              </div>
            )}
            {wecomStatus.lastError && (
              <div className="banner banner-danger text-xs">
                <AlertTriangle size={15} />
                <div>
                  <div>{t('wecomStatusLastErr', { err: wecomStatus.lastError })}</div>
                  {wecomStatus.lastErrorAt && (
                    <div className="mono opacity-80">
                      {formatDateTime(wecomStatus.lastErrorAt)}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        <form onSubmit={handleSaveWecom} className="stack-md">
          <label className="checkbox-row font-medium">
            <input
              type="checkbox"
              checked={wecomEnabled}
              onChange={(e) => setWecomEnabled(e.target.checked)}
            />
            <span>{t('wecomEnabled')}</span>
          </label>

          <div className="stack-xs">
            <label className="field-label">{t('wecomWebhookLabel')}</label>
            <div className="row-gap-xs wrap-gap">
              <input
                type="url"
                className="text-input mono flex-1"
                value={wecomWebhookInput}
                onChange={(e) => {
                  setWecomWebhookInput(e.target.value);
                  if (e.target.value.trim()) setWecomClearWebhook(false);
                }}
                placeholder={
                  settings?.wecomPush?.webhookUrlMasked || t('wecomWebhookPlaceholder')
                }
              />
              {settings?.wecomPush?.webhookConfigured && !wecomWebhookInput.trim() && (
                <button
                  type="button"
                  className={`btn btn-sm ${
                    wecomClearWebhook ? 'btn-secondary' : 'btn-danger-outline'
                  }`}
                  onClick={() => setWecomClearWebhook((v) => !v)}
                >
                  <Trash2 size={14} />
                  <span>
                    {wecomClearWebhook ? t('wecomUndoClear') : t('wecomClearWebhook')}
                  </span>
                </button>
              )}
            </div>
            {wecomClearWebhook ? (
              <div className="text-warn text-xs">{t('wecomWebhookClearPending')}</div>
            ) : (
              settings?.wecomPush?.webhookConfigured &&
              settings.wecomPush.webhookUrlMasked && (
                <div className="muted-xs mono">
                  {t('wecomWebhookMaskedHint', {
                    masked: settings.wecomPush.webhookUrlMasked,
                  })}
                </div>
              )
            )}
          </div>

          <div className="form-grid-2">
            <div>
              <label className="field-label">{t('wecomMsgTypeLabel')}</label>
              <select
                className="select-input"
                value={wecomMsgType}
                onChange={(e) =>
                  setWecomMsgType(e.target.value === 'text' ? 'text' : 'markdown')
                }
              >
                <option value="markdown">{t('wecomMsgMarkdown')}</option>
                <option value="text">{t('wecomMsgText')}</option>
              </select>
            </div>

            <div>
              <label className="field-label">{t('wecomDeviceNameLabel')}</label>
              <input
                type="text"
                className="text-input"
                value={wecomDeviceName}
                onChange={(e) => setWecomDeviceName(e.target.value)}
                placeholder={t('wecomDeviceNamePlaceholder')}
              />
            </div>

            <div>
              <label className="field-label">{t('wecomKeywordsLabel')}</label>
              <input
                type="text"
                className="text-input"
                value={wecomKeywordsInput}
                onChange={(e) => setWecomKeywordsInput(e.target.value)}
                placeholder={t('wecomKeywordsPlaceholder')}
              />
            </div>

            <div>
              <label className="field-label">{t('wecomRetryLabel')}</label>
              <input
                type="number"
                min={0}
                max={5}
                className="text-input mono"
                value={wecomRetryCount}
                onChange={(e) => setWecomRetryCount(Number(e.target.value))}
              />
            </div>
          </div>

          {wecomMsgType === 'text' && (
            <div className="form-grid-2">
              <div>
                <label className="field-label">{t('wecomMentionedListLabel')}</label>
                <input
                  type="text"
                  className="text-input mono"
                  value={wecomMentionedInput}
                  onChange={(e) => setWecomMentionedInput(e.target.value)}
                  placeholder="@all"
                />
              </div>
              <div>
                <label className="field-label">{t('wecomMentionedMobileLabel')}</label>
                <input
                  type="text"
                  className="text-input mono"
                  value={wecomMentionedMobileInput}
                  onChange={(e) => setWecomMentionedMobileInput(e.target.value)}
                  placeholder="13800138000"
                />
              </div>
            </div>
          )}

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={wecomIncludeSimInfo}
              onChange={(e) => setWecomIncludeSimInfo(e.target.checked)}
            />
            <span>{t('wecomIncludeSimInfo')}</span>
          </label>

          <div className="row-end wrap-gap pt-xs border-top">
            <button
              type="button"
              className="btn btn-secondary"
              disabled={
                testingWecom ||
                (!wecomWebhookInput.trim() && !settings?.wecomPush?.webhookConfigured)
              }
              onClick={() => void handleTestWecom()}
            >
              <Send size={15} />
              <span>{testingWecom ? t('wecomTesting') : t('wecomTestBtn')}</span>
            </button>

            <button type="submit" className="btn btn-primary" disabled={savingWecom}>
              <Save size={15} />
              <span>{savingWecom ? t('saving') : t('wecomSaveBtn')}</span>
            </button>
          </div>
        </form>
      </section>

      {/* Developer / Mock Simulator Panel (ONLY rendered when mockMode === true) */}
      {isMockMode && (
        <section className="card mock-panel stack-md">
          <div className="row-between wrap-gap">
            <div className="row-gap-xs">
              <FlaskConical size={20} className="text-warn" />
              <div>
                <h2 className="card-title">{t('mockTitle')}</h2>
                <div className="muted-sm">{t('mockSubtitle')}</div>
              </div>
            </div>
            <span className="badge badge-warn">{t('mockModeBadge')}</span>
          </div>

          <div className="form-grid-2 align-start">
            {/* Simulate Incoming SMS */}
            <div className="subcard stack-sm">
              <div className="section-subtitle">{t('mockSmsTitle')}</div>
              <div className="form-grid-2">
                <div>
                  <label className="field-label">{t('mockSmsFrom')}</label>
                  <input
                    type="text"
                    className="text-input mono"
                    value={mockSmsFrom}
                    onChange={(e) => setMockSmsFrom(e.target.value)}
                  />
                </div>
                <div>
                  <label className="field-label">SIM subId</label>
                  <input
                    type="number"
                    min={1}
                    className="text-input mono"
                    value={mockSmsSubId}
                    onChange={(e) => setMockSmsSubId(Number(e.target.value) || 1)}
                  />
                </div>
              </div>
              <div>
                <label className="field-label">{t('mockSmsBody')}</label>
                <textarea
                  className="text-input"
                  rows={2}
                  value={mockSmsBody}
                  onChange={(e) => setMockSmsBody(e.target.value)}
                />
              </div>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={mockBusy || !mockSmsFrom.trim() || !mockSmsBody.trim()}
                onClick={() => void triggerMockSms()}
              >
                <MessageSquarePlus size={15} />
                <span>{t('mockSmsTrigger')}</span>
              </button>
            </div>

            {/* Simulate Incoming / Remote Call Transitions */}
            <div className="subcard stack-sm">
              <div className="section-subtitle">{t('mockCallTitle')}</div>
              <div className="form-grid-2">
                <div>
                  <label className="field-label">{t('mockCallNumber')}</label>
                  <input
                    type="text"
                    className="text-input mono"
                    value={mockCallNum}
                    onChange={(e) => setMockCallNum(e.target.value)}
                  />
                </div>
                <div>
                  <label className="field-label">SIM subId</label>
                  <input
                    type="number"
                    min={1}
                    className="text-input mono"
                    value={mockCallSubId}
                    onChange={(e) => setMockCallSubId(Number(e.target.value) || 1)}
                  />
                </div>
              </div>

              <div>
                <label className="field-label">Target callId</label>
                <input
                  type="text"
                  className="text-input mono"
                  value={activeCall?.callId ?? mockCallIdInput}
                  onChange={(e) => setMockCallIdInput(e.target.value)}
                  placeholder="Auto-filled from active call"
                />
              </div>

              <div className="row-gap-xs wrap-gap">
                <button
                  type="button"
                  className="btn btn-success btn-sm"
                  disabled={mockBusy || !mockCallNum.trim()}
                  onClick={() => void triggerMockIncomingCall()}
                >
                  <PhoneIncoming size={14} />
                  <span>{t('mockCallIncomingBtn')}</span>
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={mockBusy || !(activeCall?.callId || mockCallIdInput.trim())}
                  onClick={() => void triggerMockRemoteAnswer()}
                >
                  <Server size={14} />
                  <span>{t('mockCallRemoteAnswerBtn')}</span>
                </button>
                <button
                  type="button"
                  className="btn btn-danger-outline btn-sm"
                  disabled={mockBusy || !(activeCall?.callId || mockCallIdInput.trim())}
                  onClick={() => void triggerMockRemoteHangup()}
                >
                  <PhoneOff size={14} />
                  <span>{t('mockCallRemoteHangupBtn')}</span>
                </button>
              </div>
            </div>
          </div>
        </section>
      )}
    </div>
  );
};
