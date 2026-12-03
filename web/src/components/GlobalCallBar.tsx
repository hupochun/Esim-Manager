import React, { useEffect, useState } from 'react';
import {
  Headphones,
  Mic,
  MicOff,
  Pause,
  Phone,
  PhoneIncoming,
  PhoneOff,
  Play,
  Volume2,
} from 'lucide-react';
import { useI18n } from '../i18n/translations';
import type { AudioCapabilities, CallInfo } from '../types/domain';
import type { AudioBridgeStats } from '../utils/pcmAudio';
import { formatCallDuration, parseTimestampMs } from '../utils/qrDecoder';

interface GlobalCallBarProps {
  call: CallInfo | null;
  audioCaps: AudioCapabilities | null;
  audioStats: AudioBridgeStats;
  onAnswer: (callId: string) => void;
  onHangup: (callId: string) => void;
  onToggleMute: (call: CallInfo) => void;
  onToggleHold: (call: CallInfo) => void;
  onToggleVoiceBridge: (call: CallInfo) => void;
  onOpenCallsTab: () => void;
}

export const GlobalCallBar: React.FC<GlobalCallBarProps> = ({
  call,
  audioCaps,
  audioStats,
  onAnswer,
  onHangup,
  onToggleMute,
  onToggleHold,
  onToggleVoiceBridge,
  onOpenCallsTab,
}) => {
  const { t } = useI18n();
  const [elapsedSec, setElapsedSec] = useState<number>(0);

  useEffect(() => {
    if (!call || (call.state !== 'ACTIVE' && call.state !== 'HOLDING')) {
      setElapsedSec(0);
      return;
    }
    const baseMs = parseTimestampMs(call.connectedAt) || parseTimestampMs(call.startedAt);
    const update = () => {
      if (baseMs > 0) {
        setElapsedSec(Math.max(0, Math.floor((Date.now() - baseMs) / 1000)));
      } else {
        setElapsedSec((s) => s + 1);
      }
    };
    update();
    const id = window.setInterval(update, 1000);
    return () => window.clearInterval(id);
  }, [call]);

  if (
    !call ||
    (call.state !== 'RINGING_INCOMING' &&
      call.state !== 'DIALING_OUTGOING' &&
      call.state !== 'ACTIVE' &&
      call.state !== 'HOLDING')
  ) {
    return null;
  }

  const stateLabel =
    call.state === 'RINGING_INCOMING'
      ? t('callStateRinging')
      : call.state === 'DIALING_OUTGOING'
        ? t('callStateDialing')
        : call.state === 'HOLDING'
          ? t('callStateHolding')
          : t('callStateActive');

  const canBridgeVoice = Boolean(audioCaps?.supported && !audioCaps?.controlOnly);

  return (
    <div className={`global-call-bar state-${call.state.toLowerCase()}`}>
      <div className="row-gap-sm cursor-pointer" onClick={onOpenCallsTab}>
        <div className="call-pulse-icon">
          {call.state === 'RINGING_INCOMING' ? <PhoneIncoming size={18} /> : <Phone size={18} />}
        </div>
        <div>
          <div className="row-gap-xs">
            <strong className="mono">{call.contactName || call.number}</strong>
            <span className="badge badge-info">{stateLabel}</span>
            {(call.state === 'ACTIVE' || call.state === 'HOLDING') && (
              <span className="mono text-sm">{formatCallDuration(elapsedSec)}</span>
            )}
          </div>
          {audioStats.connected && (
            <div className="mini-meters">
              <span>MIC</span>
              <div className="mini-meter-track">
                <div className="mini-meter-fill" style={{ width: `${audioStats.micLevel}%` }} />
              </div>
              <Volume2 size={12} />
              <div className="mini-meter-track">
                <div
                  className="mini-meter-fill spk"
                  style={{ width: `${audioStats.speakerLevel}%` }}
                />
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="row-gap-xs wrap-gap">
        {call.state === 'RINGING_INCOMING' && (
          <button
            type="button"
            className="btn btn-success btn-sm"
            onClick={() => onAnswer(call.callId)}
          >
            <Phone size={15} />
            <span>{t('callAnswer')}</span>
          </button>
        )}

        {(call.state === 'ACTIVE' || call.state === 'HOLDING') && (
          <>
            <button
              type="button"
              className={`btn btn-sm ${call.muted ? 'btn-warn' : 'btn-secondary'}`}
              onClick={() => onToggleMute(call)}
            >
              {call.muted ? <MicOff size={15} /> : <Mic size={15} />}
              <span>{call.muted ? t('callUnmute') : t('callMute')}</span>
            </button>

            <button
              type="button"
              className={`btn btn-sm ${call.onHold ? 'btn-warn' : 'btn-secondary'}`}
              onClick={() => onToggleHold(call)}
            >
              {call.onHold ? <Play size={15} /> : <Pause size={15} />}
              <span>{call.onHold ? t('callUnhold') : t('callHold')}</span>
            </button>

            {canBridgeVoice && (
              <button
                type="button"
                className={`btn btn-sm ${
                  audioStats.connected ? 'btn-primary' : 'btn-secondary'
                }`}
                onClick={() => onToggleVoiceBridge(call)}
              >
                <Headphones size={15} />
                <span>
                  {audioStats.connected ? t('callAudioDisconnect') : t('callAudioConnect')}
                </span>
              </button>
            )}
          </>
        )}

        <button
          type="button"
          className="btn btn-danger btn-sm"
          onClick={() => onHangup(call.callId)}
        >
          <PhoneOff size={15} />
          <span>{call.state === 'RINGING_INCOMING' ? t('callReject') : t('callHangup')}</span>
        </button>
      </div>
    </div>
  );
};
