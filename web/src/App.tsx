import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Cpu,
  Globe,
  LogOut,
  MessageSquare,
  Moon,
  Phone,
  Settings,
  Sun,
  Wifi,
  WifiOff,
} from 'lucide-react';
import { api, getAuthToken, hasKsuBridge, setUnauthorizedHandler } from './api/client';
import { realtime, type RealtimeStatus } from './api/realtime';
import { GlobalCallBar } from './components/GlobalCallBar';
import { LoginScreen } from './components/LoginScreen';
import { useToast } from './components/ToastHost';
import { useI18n } from './i18n/translations';
import type {
  AudioCapabilities,
  CallInfo,
  HealthStatus,
  SMSMessage,
  SystemStatus,
} from './types/domain';
import { CallVoiceSession, type AudioBridgeStats } from './utils/pcmAudio';
import { CallsView } from './views/CallsView';
import { EuiccView } from './views/EuiccView';
import { SmsView } from './views/SmsView';
import { SystemView } from './views/SystemView';

type MainTab = 'euicc' | 'sms' | 'calls' | 'system';

const INITIAL_AUDIO_STATS: AudioBridgeStats = {
  connected: false,
  micLevel: 0,
  speakerLevel: 0,
  txFrames: 0,
  rxFrames: 0,
};

export const App: React.FC = () => {
  const { t, locale, setLocale, resolvedTheme, setTheme } = useI18n();
  const { pushToast } = useToast();

  const [booting, setBooting] = useState(true);
  const [ksuAttempting, setKsuAttempting] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [activeTab, setActiveTab] = useState<MainTab>('euicc');

  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [rtStatus, setRtStatus] = useState<RealtimeStatus>('disconnected');

  // Shared global active call + voice audio bridge state
  const [activeCalls, setActiveCalls] = useState<CallInfo[]>([]);
  const [audioCaps, setAudioCaps] = useState<AudioCapabilities | null>(null);
  const [audioStats, setAudioStats] = useState<AudioBridgeStats>(INITIAL_AUDIO_STATS);
  const voiceSessionRef = useRef<CallVoiceSession | null>(null);

  const primaryCall: CallInfo | null =
    activeCalls.find(
      (c) =>
        c.state === 'RINGING_INCOMING' ||
        c.state === 'ACTIVE' ||
        c.state === 'DIALING_OUTGOING' ||
        c.state === 'HOLDING'
    ) ?? null;

  const stopVoiceBridge = useCallback(() => {
    if (voiceSessionRef.current) {
      voiceSessionRef.current.stop();
      voiceSessionRef.current = null;
    }
    setAudioStats(INITIAL_AUDIO_STATS);
  }, []);

  const loadAuthenticatedGlobals = useCallback(async () => {
    const [sys, calls, caps] = await Promise.all([
      api.getSystemStatus().catch(() => null),
      api.getActiveCalls().catch(() => []),
      api.getAudioCapabilities().catch(() => null),
    ]);
    if (sys) setSystemStatus(sys);
    setActiveCalls(calls);
    if (caps) setAudioCaps(caps);
    else if (sys?.audioCapabilities) setAudioCaps(sys.audioCapabilities);
  }, []);

  // Register 401 handler
  useEffect(() => {
    setUnauthorizedHandler(() => {
      stopVoiceBridge();
      realtime.stop();
      setAuthenticated(false);
    });
    return () => setUnauthorizedHandler(null);
  }, [stopVoiceBridge]);

  // Boot & Dual-Entry Auth Check
  useEffect(() => {
    let cancelled = false;
    const init = async () => {
      try {
        const h = await api.getHealth();
        if (!cancelled) setHealth(h);
      } catch {
        // daemon health check non-fatal
      }

      // 1. Same-origin loopback handoff from KSU/APatch WebView (#ksu_nonce=...)
      const exchangedFromHash = await api.consumeLoopbackHashNonce();
      if (exchangedFromHash) {
        if (!cancelled) {
          setAuthenticated(true);
          setBooting(false);
        }
        return;
      }

      // 2. Check existing cookie / stored bearer session
      try {
        const sys = await api.getSystemStatus(true);
        if (!cancelled) {
          setSystemStatus(sys);
          setAuthenticated(true);
          setBooting(false);
          return;
        }
      } catch {
        // Not yet authenticated
      }

      // 3. If inside KernelSU / APatch WebView, attempt seamless zero-password nonce exchange
      if (hasKsuBridge() && !getAuthToken()) {
        if (!cancelled) setKsuAttempting(true);
        const outcome = await api.tryKsuAutoLogin();
        if (!cancelled) {
          if (outcome === 'redirecting') {
            setBooting(false);
            return;
          }
          setKsuAttempting(false);
          if (outcome === 'authenticated') {
            setAuthenticated(true);
            setBooting(false);
            return;
          }
        }
      }

      if (!cancelled) {
        setBooting(false);
      }
    };
    void init();
    return () => {
      cancelled = true;
    };
  }, []);

  // Start realtime WS/SSE & load globals once authenticated
  useEffect(() => {
    if (!authenticated) {
      realtime.stop();
      return;
    }

    void loadAuthenticatedGlobals();
    realtime.start();

    const unsubStatus = realtime.onStatus(setRtStatus);
    const unsubEvent = realtime.onEvent((evt) => {
      if (evt.topic === 'sms.received' && evt.data && typeof evt.data === 'object') {
        const msg = evt.data as Partial<SMSMessage> & { from?: string };
        const from = msg.address || msg.from || 'SMS';
        pushToast({
          kind: 'sms',
          title: t('smsIncomingToast', { from }),
          detail: msg.body ? String(msg.body).slice(0, 90) : undefined,
          onClick: () => setActiveTab('sms'),
        });
      } else if (evt.topic === 'call.incoming' || evt.topic === 'call.state') {
        const raw = evt.data as Record<string, unknown>;
        const callObj = ((raw?.call ?? raw) as CallInfo) || null;
        if (callObj && callObj.callId) {
          setActiveCalls((prev) => {
            if (callObj.state === 'DISCONNECTED' || callObj.state === 'IDLE') {
              return prev.filter((c) => c.callId !== callObj.callId);
            }
            const exists = prev.some((c) => c.callId === callObj.callId);
            return exists
              ? prev.map((c) => (c.callId === callObj.callId ? callObj : c))
              : [callObj, ...prev];
          });

          if (evt.topic === 'call.incoming' || callObj.state === 'RINGING_INCOMING') {
            pushToast({
              kind: 'call',
              title: t('callIncomingToast', { number: callObj.contactName || callObj.number }),
              onClick: () => setActiveTab('calls'),
            });
          }

          if (callObj.state === 'DISCONNECTED' || callObj.state === 'IDLE') {
            stopVoiceBridge();
          }
        } else {
          void api.getActiveCalls().then(setActiveCalls).catch(() => {});
        }
      }
    });

    return () => {
      unsubStatus();
      unsubEvent();
    };
  }, [authenticated, loadAuthenticatedGlobals, pushToast, stopVoiceBridge, t]);

  // Stop voice bridge automatically if primaryCall ends
  useEffect(() => {
    if (!primaryCall || (primaryCall.state !== 'ACTIVE' && primaryCall.state !== 'HOLDING')) {
      if (audioStats.connected) {
        stopVoiceBridge();
      }
    }
  }, [primaryCall, audioStats.connected, stopVoiceBridge]);

  const handleAnswer = async (callId: string) => {
    try {
      await api.answerCall(callId);
      const calls = await api.getActiveCalls();
      setActiveCalls(calls);
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleHangup = async (callId: string) => {
    stopVoiceBridge();
    try {
      await api.hangupCall(callId);
      const calls = await api.getActiveCalls();
      setActiveCalls(calls);
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleToggleMute = async (call: CallInfo) => {
    try {
      const nextMuted = !call.muted;
      const updated = await api.controlCall(call.callId, { muted: nextMuted });
      voiceSessionRef.current?.setLocalMuted(nextMuted);
      setActiveCalls((prev) => prev.map((c) => (c.callId === call.callId ? updated : c)));
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleToggleSpeaker = async (call: CallInfo) => {
    try {
      const updated = await api.controlCall(call.callId, { speakerOn: !call.speakerOn });
      setActiveCalls((prev) => prev.map((c) => (c.callId === call.callId ? updated : c)));
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleToggleHold = async (call: CallInfo) => {
    try {
      const updated = await api.controlCall(call.callId, { onHold: !call.onHold });
      setActiveCalls((prev) => prev.map((c) => (c.callId === call.callId ? updated : c)));
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleToggleVoiceBridge = async (call: CallInfo) => {
    if (audioStats.connected) {
      stopVoiceBridge();
      return;
    }
    const sess = new CallVoiceSession(setAudioStats, audioCaps?.sampleRateHz || 16000);
    sess.setLocalMuted(call.muted);
    voiceSessionRef.current = sess;
    try {
      await sess.start(call.callId);
    } catch (err) {
      stopVoiceBridge();
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleLogout = async () => {
    stopVoiceBridge();
    realtime.stop();
    await api.logout();
    setAuthenticated(false);
  };

  if (booting) {
    return (
      <div className="login-shell">
        <div className="empty-state">{t('loading')}</div>
      </div>
    );
  }

  if (!authenticated) {
    return (
      <LoginScreen
        health={health}
        ksuAutoAttempting={ksuAttempting}
        onAuthenticated={() => setAuthenticated(true)}
      />
    );
  }

  const rtBadgeText =
    rtStatus === 'connected-ws'
      ? t('wsConnected')
      : rtStatus === 'connected-sse'
        ? t('sseConnected')
        : rtStatus === 'connecting'
          ? t('wsConnecting')
          : t('wsDisconnected');

  return (
    <div className="app-layout">
      {/* Desktop Sidebar */}
      <aside className="app-sidebar">
        <div className="sidebar-brand">
          <div className="brand-logo">
            <Cpu size={20} />
          </div>
          <div>
            <div className="brand-title">{t('appTitle')}</div>
            <div className="muted-xs">{health?.version || systemStatus?.version || 'v1.0.0'}</div>
          </div>
        </div>

        <nav className="sidebar-nav">
          <button
            type="button"
            className={`nav-item ${activeTab === 'euicc' ? 'active' : ''}`}
            onClick={() => setActiveTab('euicc')}
          >
            <Cpu size={18} />
            <span>{t('navEuicc')}</span>
          </button>
          <button
            type="button"
            className={`nav-item ${activeTab === 'sms' ? 'active' : ''}`}
            onClick={() => setActiveTab('sms')}
          >
            <MessageSquare size={18} />
            <span>{t('navSms')}</span>
          </button>
          <button
            type="button"
            className={`nav-item ${activeTab === 'calls' ? 'active' : ''}`}
            onClick={() => setActiveTab('calls')}
          >
            <Phone size={18} />
            <span>{t('navCalls')}</span>
            {primaryCall && <span className="status-dot online" />}
          </button>
          <button
            type="button"
            className={`nav-item ${activeTab === 'system' ? 'active' : ''}`}
            onClick={() => setActiveTab('system')}
          >
            <Settings size={18} />
            <span>{t('navSystem')}</span>
          </button>
        </nav>

        <div className="sidebar-footer stack-xs">
          {(health?.mockMode || systemStatus?.mockMode) && (
            <span className="badge badge-warn">{t('mockModeBadge')}</span>
          )}
          {hasKsuBridge() && <span className="badge badge-info">{t('ksuModeBadge')}</span>}
          <div className="row-gap-xs muted-xs">
            {rtStatus === 'connected-ws' || rtStatus === 'connected-sse' ? (
              <Wifi size={13} className="text-success" />
            ) : (
              <WifiOff size={13} className="text-danger" />
            )}
            <span>{rtBadgeText}</span>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="app-main-wrap">
        <header className="app-topbar">
          <div>
            <div className="topbar-title">{t('appTitle')}</div>
            <div className="muted-xs hide-mobile">{t('appSubtitle')}</div>
          </div>

          <div className="row-gap-xs">
            <span
              className={`badge hide-mobile ${
                rtStatus === 'connected-ws' || rtStatus === 'connected-sse'
                  ? 'badge-success'
                  : 'badge-neutral'
              }`}
            >
              {rtBadgeText}
            </span>

            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setLocale(locale === 'zh-CN' ? 'en-US' : 'zh-CN')}
              title="Switch Language"
            >
              <Globe size={15} />
              <span>{locale === 'zh-CN' ? 'EN' : '中文'}</span>
            </button>

            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setTheme(resolvedTheme === 'dark' ? 'light' : 'dark')}
              title="Toggle Theme"
            >
              {resolvedTheme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
            </button>

            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => void handleLogout()}
              title={t('logout')}
            >
              <LogOut size={15} />
              <span className="hide-mobile">{t('logout')}</span>
            </button>
          </div>
        </header>

        {/* Global Persistent Call Bar across ALL tabs */}
        <GlobalCallBar
          call={primaryCall}
          audioCaps={audioCaps}
          audioStats={audioStats}
          onAnswer={(id) => void handleAnswer(id)}
          onHangup={(id) => void handleHangup(id)}
          onToggleMute={(c) => void handleToggleMute(c)}
          onToggleHold={(c) => void handleToggleHold(c)}
          onToggleVoiceBridge={(c) => void handleToggleVoiceBridge(c)}
          onOpenCallsTab={() => setActiveTab('calls')}
        />

        <main className="app-content">
          {activeTab === 'euicc' && <EuiccView />}
          {activeTab === 'sms' && (
            <SmsView onOpenSystemSettings={() => setActiveTab('system')} />
          )}
          {activeTab === 'calls' && (
            <CallsView
              activeCall={primaryCall}
              audioCaps={audioCaps}
              audioStats={audioStats}
              onAnswer={(id) => void handleAnswer(id)}
              onHangup={(id) => void handleHangup(id)}
              onToggleMute={(c) => void handleToggleMute(c)}
              onToggleSpeaker={(c) => void handleToggleSpeaker(c)}
              onToggleHold={(c) => void handleToggleHold(c)}
              onToggleVoiceBridge={(c) => void handleToggleVoiceBridge(c)}
              onRefreshActiveCalls={() => void loadAuthenticatedGlobals()}
            />
          )}
          {activeTab === 'system' && (
            <SystemView
              health={health}
              systemStatus={systemStatus}
              activeCall={primaryCall}
              onRefreshSystem={() => void loadAuthenticatedGlobals()}
              onSessionInvalidated={() => {
                stopVoiceBridge();
                realtime.stop();
                setAuthenticated(false);
              }}
            />
          )}
        </main>

        {/* Mobile Bottom Tab Bar */}
        <nav className="mobile-bottom-nav">
          <button
            type="button"
            className={`mob-nav-btn ${activeTab === 'euicc' ? 'active' : ''}`}
            onClick={() => setActiveTab('euicc')}
          >
            <Cpu size={19} />
            <span>{t('navEuicc')}</span>
          </button>
          <button
            type="button"
            className={`mob-nav-btn ${activeTab === 'sms' ? 'active' : ''}`}
            onClick={() => setActiveTab('sms')}
          >
            <MessageSquare size={19} />
            <span>{t('navSms')}</span>
          </button>
          <button
            type="button"
            className={`mob-nav-btn ${activeTab === 'calls' ? 'active' : ''}`}
            onClick={() => setActiveTab('calls')}
          >
            <Phone size={19} />
            <span>{t('navCalls')}</span>
          </button>
          <button
            type="button"
            className={`mob-nav-btn ${activeTab === 'system' ? 'active' : ''}`}
            onClick={() => setActiveTab('system')}
          >
            <Settings size={19} />
            <span>{t('navSystem')}</span>
          </button>
        </nav>
      </div>
    </div>
  );
};
