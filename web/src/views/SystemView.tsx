import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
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
  Server,
  Shield,
} from 'lucide-react';
import { api, isLoopbackHost } from '../api/client';
import { useI18n } from '../i18n/translations';
import type { CallInfo, HealthStatus, SettingsView, SystemStatus } from '../types/domain';
import { formatUptime } from '../utils/qrDecoder';
import { useToast } from '../components/ToastHost';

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
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  }, [pushToast]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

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
