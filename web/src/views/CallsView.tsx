import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Delete,
  Grid,
  Headphones,
  History,
  Mic,
  MicOff,
  Pause,
  Phone,
  PhoneCall,
  PhoneIncoming,
  PhoneMissed,
  PhoneOff,
  PhoneOutgoing,
  Play,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Volume2,
} from 'lucide-react';
import { api } from '../api/client';
import { realtime } from '../api/realtime';
import { useI18n } from '../i18n/translations';
import type {
  AudioCapabilities,
  CallHistoryEntry,
  CallInfo,
  SIMSubscription,
} from '../types/domain';
import type { AudioBridgeStats } from '../utils/pcmAudio';
import { formatCallDuration, formatDateTime } from '../utils/qrDecoder';
import {
  formatSimLabel,
  getSelectableSims,
  resolvePreferredActiveSubId,
} from '../utils/simFormat';
import { useToast } from '../components/ToastHost';

const DIAL_KEYS = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '*', '0', '#'];
const DTMF_EXTRA_KEYS = ['A', 'B', 'C', 'D'];

interface CallsViewProps {
  activeCall: CallInfo | null;
  audioCaps: AudioCapabilities | null;
  audioStats: AudioBridgeStats;
  onAnswer: (callId: string) => void;
  onHangup: (callId: string) => void;
  onToggleMute: (call: CallInfo) => void;
  onToggleSpeaker: (call: CallInfo) => void;
  onToggleHold: (call: CallInfo) => void;
  onToggleVoiceBridge: (call: CallInfo) => void;
  onRefreshActiveCalls: () => void;
}

export const CallsView: React.FC<CallsViewProps> = ({
  activeCall,
  audioCaps,
  audioStats,
  onAnswer,
  onHangup,
  onToggleMute,
  onToggleSpeaker,
  onToggleHold,
  onToggleVoiceBridge,
  onRefreshActiveCalls,
}) => {
  const { t } = useI18n();
  const { pushToast } = useToast();

  const [sims, setSims] = useState<SIMSubscription[]>([]);
  const [dialSubId, setDialSubId] = useState<number | ''>('');
  const [dialNumber, setDialNumber] = useState('');
  const [dialing, setDialing] = useState(false);
  const [showDtmfPad, setShowDtmfPad] = useState(false);

  const selectableSims = useMemo(() => getSelectableSims(sims), [sims]);

  // History state
  const [typeFilter, setTypeFilter] = useState<number | undefined>(undefined);
  const [historyQuery, setHistoryQuery] = useState('');
  const [historyItems, setHistoryItems] = useState<CallHistoryEntry[]>([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historyOffset, setHistoryOffset] = useState(0);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const historyLimit = 30;

  const loadSims = useCallback(async () => {
    try {
      const list = await api.listSmsSims();
      setSims(list);
      setDialSubId((prev) =>
        resolvePreferredActiveSubId(list, prev !== '' ? Number(prev) : undefined)
      );
    } catch {
      // ignore
    }
  }, []);

  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    try {
      const page = await api.getCallHistory({
        type: typeFilter,
        q: historyQuery.trim() || undefined,
        limit: historyLimit,
        offset: historyOffset,
      });
      setHistoryItems(page.items);
      setHistoryTotal(page.total);
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setLoadingHistory(false);
    }
  }, [typeFilter, historyQuery, historyOffset, pushToast]);

  useEffect(() => {
    void loadSims();
  }, [loadSims]);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadHistory(), 180);
    return () => window.clearTimeout(timer);
  }, [loadHistory]);

  useEffect(() => {
    return realtime.onEvent((evt) => {
      if (evt.topic === 'call.history.changed' || evt.topic === 'call.state') {
        void loadHistory();
      }
    });
  }, [loadHistory]);

  const handleDial = async (overrideNum?: string) => {
    const num = (overrideNum ?? dialNumber).trim();
    if (!num || dialing) return;
    setDialing(true);
    try {
      await api.dialCall(num, dialSubId !== '' ? Number(dialSubId) : undefined);
      if (!overrideNum) setDialNumber('');
      onRefreshActiveCalls();
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setDialing(false);
    }
  };

  const handleDigitPress = async (digit: string) => {
    if (activeCall && activeCall.state === 'ACTIVE') {
      try {
        await api.sendDtmf(activeCall.callId, digit);
      } catch (err) {
        pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
      }
    }
    setDialNumber((prev) => prev + digit);
  };

  const handleDeleteHistoryEntry = async (id: number) => {
    try {
      await api.deleteCallHistory(id);
      await loadHistory();
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  };

  const isIsolatedHal =
    !audioCaps ||
    audioCaps.controlOnly ||
    !audioCaps.supported ||
    audioCaps.reason === 'HAL_VOICE_PATH_ISOLATED';

  return (
    <div className="calls-grid">
      {/* Left Column: Dialpad + Active Call Control + Voice Audio Bridge */}
      <div className="stack-lg">
        {/* Active Call Card (if active) */}
        {activeCall && activeCall.state !== 'IDLE' && activeCall.state !== 'DISCONNECTED' && (
          <section className="card active-call-card stack-md">
            <div className="row-between">
              <div>
                <div className="muted-sm uppercase">{activeCall.direction}</div>
                <h2 className="mono call-big-number">
                  {activeCall.contactName || activeCall.number}
                </h2>
              </div>
              <span className="badge badge-info">{activeCall.state}</span>
            </div>

            <div className="call-controls-grid">
              {activeCall.state === 'RINGING_INCOMING' && (
                <button
                  type="button"
                  className="btn btn-success"
                  onClick={() => onAnswer(activeCall.callId)}
                >
                  <Phone size={16} />
                  <span>{t('callAnswer')}</span>
                </button>
              )}

              <button
                type="button"
                className={`btn ${activeCall.muted ? 'btn-warn' : 'btn-secondary'}`}
                onClick={() => onToggleMute(activeCall)}
              >
                {activeCall.muted ? <MicOff size={16} /> : <Mic size={16} />}
                <span>{activeCall.muted ? t('callUnmute') : t('callMute')}</span>
              </button>

              <button
                type="button"
                className={`btn ${activeCall.speakerOn ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => onToggleSpeaker(activeCall)}
              >
                <Volume2 size={16} />
                <span>{t('callSpeaker')}</span>
              </button>

              <button
                type="button"
                className={`btn ${activeCall.onHold ? 'btn-warn' : 'btn-secondary'}`}
                onClick={() => onToggleHold(activeCall)}
              >
                {activeCall.onHold ? <Play size={16} /> : <Pause size={16} />}
                <span>{activeCall.onHold ? t('callUnhold') : t('callHold')}</span>
              </button>

              <button
                type="button"
                className={`btn ${showDtmfPad ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => setShowDtmfPad((v) => !v)}
              >
                <Grid size={16} />
                <span>{t('callKeypadToggle')}</span>
              </button>

              <button
                type="button"
                className="btn btn-danger"
                onClick={() => onHangup(activeCall.callId)}
              >
                <PhoneOff size={16} />
                <span>
                  {activeCall.state === 'RINGING_INCOMING' ? t('callReject') : t('callHangup')}
                </span>
              </button>
            </div>

            {showDtmfPad && (
              <div className="dtmf-extra-row">
                {DTMF_EXTRA_KEYS.map((k) => (
                  <button
                    key={k}
                    type="button"
                    className="btn btn-secondary btn-sm mono"
                    onClick={() => void handleDigitPress(k)}
                  >
                    {k}
                  </button>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Dialpad Card */}
        <section className="card stack-md">
          <div className="input-with-action">
            <input
              type="tel"
              className="text-input dial-input mono"
              value={dialNumber}
              onChange={(e) => setDialNumber(e.target.value)}
              placeholder={t('callNumberPlaceholder')}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  void handleDial();
                }
              }}
            />
            {dialNumber && (
              <button
                type="button"
                className="icon-btn"
                onClick={() => setDialNumber((prev) => prev.slice(0, -1))}
                aria-label="Backspace"
              >
                <Delete size={18} />
              </button>
            )}
          </div>

          <div className="dialpad-grid">
            {DIAL_KEYS.map((key) => (
              <button
                key={key}
                type="button"
                className="dial-key"
                onClick={() => void handleDigitPress(key)}
              >
                <span className="dial-digit">{key}</span>
                {key === '0' && <span className="dial-sub">+</span>}
              </button>
            ))}
          </div>

          <div className="row-gap-xs">
            <button
              type="button"
              className="btn btn-secondary btn-sm mono"
              onClick={() => setDialNumber((prev) => (prev.endsWith('+') ? prev : `${prev}+`))}
            >
              +
            </button>
            <select
              className="select-input flex-1"
              value={dialSubId}
              onChange={(e) => setDialSubId(e.target.value ? Number(e.target.value) : '')}
            >
              {selectableSims.length === 0 && <option value="">Default Voice SIM</option>}
              {selectableSims.map((s) => (
                <option key={s.subId} value={s.subId}>
                  {formatSimLabel(s, t('simInactiveLabel'), true)}
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            className="btn btn-success btn-block"
            disabled={!dialNumber.trim() || dialing}
            onClick={() => void handleDial()}
          >
            <PhoneCall size={18} />
            <span>{t('callDialBtn')}</span>
          </button>
        </section>

        {/* Live Browser Voice Audio Bridge Card */}
        <section className="card stack-sm">
          <div className="row-between wrap-gap">
            <div className="row-gap-xs">
              <Headphones size={18} className="accent-icon" />
              <h3 className="card-title">{t('callAudioTitle')}</h3>
            </div>
            {audioCaps && (
              <span className="badge badge-neutral mono">
                {audioCaps.driver || 'hal'} · {audioCaps.sampleRateHz || 16000}Hz
              </span>
            )}
          </div>

          {isIsolatedHal ? (
            <div className="banner banner-warn">
              <ShieldAlert size={18} />
              <div>
                <div className="font-medium">{t('callAudioIsolatedBanner')}</div>
                {audioCaps?.reason && (
                  <div className="mono text-xs mt-xs">Reason: {audioCaps.reason}</div>
                )}
              </div>
            </div>
          ) : (
            <div className="stack-sm">
              <div className="muted-sm">
                {audioCaps.codec || 'pcm_s16le'} · {audioCaps.sampleRateHz}Hz ·{' '}
                {audioCaps.bitDepth}-bit · {audioCaps.frameDurationMs}ms (9B header + PCM16LE)
              </div>

              <div className="meter-stack">
                <div className="meter-row">
                  <span className="mono text-xs">{t('callAudioMicLevel')}</span>
                  <div className="meter-bar">
                    <div
                      className="meter-fill"
                      style={{ width: `${audioStats.micLevel}%` }}
                    />
                  </div>
                  <span className="mono text-xs">TX {audioStats.txFrames}</span>
                </div>
                <div className="meter-row">
                  <span className="mono text-xs">{t('callAudioSpkLevel')}</span>
                  <div className="meter-bar">
                    <div
                      className="meter-fill spk"
                      style={{ width: `${audioStats.speakerLevel}%` }}
                    />
                  </div>
                  <span className="mono text-xs">RX {audioStats.rxFrames}</span>
                </div>
              </div>

              {audioStats.error && (
                <div className="text-danger text-xs">{audioStats.error}</div>
              )}

              {activeCall && activeCall.state === 'ACTIVE' && (
                <button
                  type="button"
                  className={`btn btn-sm ${
                    audioStats.connected ? 'btn-danger' : 'btn-primary'
                  }`}
                  onClick={() => onToggleVoiceBridge(activeCall)}
                >
                  <Headphones size={15} />
                  <span>
                    {audioStats.connected ? t('callAudioDisconnect') : t('callAudioConnect')}
                  </span>
                </button>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Right Column: Call History */}
      <section className="card stack-md">
        <div className="row-between wrap-gap">
          <div className="row-gap-xs">
            <History size={18} className="accent-icon" />
            <h2 className="card-title">{t('callHistoryTitle')}</h2>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => void loadHistory()}
            disabled={loadingHistory}
          >
            <RefreshCw size={14} className={loadingHistory ? 'spin' : ''} />
          </button>
        </div>

        <div className="row-between wrap-gap">
          <div className="row-gap-xs wrap-gap">
            {(
              [
                { val: undefined, label: t('callFilterAll') },
                { val: 1, label: t('callFilterIncoming') },
                { val: 2, label: t('callFilterOutgoing') },
                { val: 3, label: t('callFilterMissed') },
                { val: 5, label: t('callFilterRejected') },
              ] as const
            ).map((opt) => (
              <button
                key={String(opt.val)}
                type="button"
                className={`chip-btn ${typeFilter === opt.val ? 'active' : ''}`}
                onClick={() => {
                  setHistoryOffset(0);
                  setTypeFilter(opt.val);
                }}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <input
            type="text"
            className="text-input input-sm"
            value={historyQuery}
            onChange={(e) => {
              setHistoryOffset(0);
              setHistoryQuery(e.target.value);
            }}
            placeholder={t('search')}
          />
        </div>

        {historyItems.length === 0 ? (
          <div className="empty-state">{t('empty')}</div>
        ) : (
          <div className="stack-xs">
            {historyItems.map((item) => {
              const isMissed = item.type === 3 || item.type === 5;
              return (
                <div key={item.id} className="subcard row-between wrap-gap">
                  <div className="row-gap-sm">
                    <div className={isMissed ? 'text-danger' : 'text-accent'}>
                      {item.type === 1 && <PhoneIncoming size={17} />}
                      {item.type === 2 && <PhoneOutgoing size={17} />}
                      {item.type !== 1 && item.type !== 2 && <PhoneMissed size={17} />}
                    </div>
                    <div>
                      <div className="row-gap-xs">
                        <strong className="mono">{item.name || item.number}</strong>
                        <span
                          className={`badge ${
                            isMissed ? 'badge-danger' : 'badge-neutral'
                          }`}
                        >
                          {item.typeLabel}
                        </span>
                      </div>
                      <div className="muted-sm">
                        {formatDateTime(item.date)} · {formatCallDuration(item.duration)} · SIM #
                        {item.subId}
                        {item.geocodedLocation ? ` · ${item.geocodedLocation}` : ''}
                      </div>
                    </div>
                  </div>

                  <div className="row-gap-xs">
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      title={t('callClickToDial')}
                      onClick={() => void handleDial(item.number)}
                    >
                      <PhoneCall size={13} />
                      <span>{t('callClickToDial')}</span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger-outline btn-xs"
                      title={t('delete')}
                      onClick={() => void handleDeleteHistoryEntry(item.id)}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {historyTotal > historyLimit && (
          <div className="row-between pt-xs">
            <span className="muted-sm">
              {historyOffset + 1}–{Math.min(historyTotal, historyOffset + historyItems.length)} /{' '}
              {historyTotal}
            </span>
            <div className="row-gap-xs">
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={historyOffset === 0}
                onClick={() => setHistoryOffset((o) => Math.max(0, o - historyLimit))}
              >
                {t('prevPage')}
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={historyOffset + historyLimit >= historyTotal}
                onClick={() => setHistoryOffset((o) => o + historyLimit)}
              >
                {t('nextPage')}
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
};
