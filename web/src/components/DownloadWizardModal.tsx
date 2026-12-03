import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Camera,
  CameraOff,
  CheckCircle2,
  Download,
  FileUp,
  QrCode,
  Radio,
  Server,
  Sliders,
  X,
} from 'lucide-react';
import { api, ApiError } from '../api/client';
import { realtime } from '../api/realtime';
import { useI18n } from '../i18n/translations';
import type {
  ActivationCode,
  DownloadProgressEvent,
  DownloadResult,
  DownloadSession,
  SMDSEvent,
} from '../types/domain';
import { decodeQrFromCanvasSource, decodeQrFromFile } from '../utils/qrDecoder';

interface DownloadWizardModalProps {
  open: boolean;
  channelId: string;
  defaultSmds?: string;
  onClose: () => void;
  onInstalled: () => void;
}

type WizardTab = 'paste' | 'qr' | 'manual' | 'smds';

export const DownloadWizardModal: React.FC<DownloadWizardModalProps> = ({
  open,
  channelId,
  defaultSmds,
  onClose,
  onInstalled,
}) => {
  const { t } = useI18n();

  const [tab, setTab] = useState<WizardTab>('paste');

  // Step 1 inputs
  const [rawAc, setRawAc] = useState('');
  const [parsedAc, setParsedAc] = useState<ActivationCode | null>(null);
  const [parseErr, setParseErr] = useState<string | null>(null);

  const [manualSmdp, setManualSmdp] = useState('');
  const [manualMatchingId, setManualMatchingId] = useState('');
  const [manualOid, setManualOid] = useState('');
  const [imei, setImei] = useState('');
  const [manualCcReq, setManualCcReq] = useState(false);

  // QR state
  const [qrStatus, setQrStatus] = useState<string | null>(null);
  const [qrError, setQrError] = useState<string | null>(null);
  const [cameraActive, setCameraActive] = useState(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanRafRef = useRef<number | null>(null);

  // SM-DS state
  const [smdsAddress, setSmdsAddress] = useState(defaultSmds ?? '');
  const [smdsEvents, setSmdsEvents] = useState<SMDSEvent[]>([]);
  const [smdsLoading, setSmdsLoading] = useState(false);
  const [smdsQueried, setSmdsQueried] = useState(false);

  // Step 2 & 3 session state
  const [initiating, setInitiating] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [session, setSession] = useState<DownloadSession | null>(null);
  const [confirmationCode, setConfirmationCode] = useState('');
  const [progressEvt, setProgressEvt] = useState<DownloadProgressEvent | null>(null);
  const [installResult, setInstallResult] = useState<DownloadResult | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const stopCamera = useCallback(() => {
    if (scanRafRef.current !== null) {
      window.cancelAnimationFrame(scanRafRef.current);
      scanRafRef.current = null;
    }
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
  }, []);

  useEffect(() => {
    if (!open) {
      stopCamera();
      setSession(null);
      setInstallResult(null);
      setProgressEvt(null);
      setActionError(null);
      setConfirmationCode('');
    }
  }, [open, stopCamera]);

  useEffect(() => {
    return () => stopCamera();
  }, [stopCamera]);

  // Live subscribe to euicc.download.progress
  useEffect(() => {
    if (!open) return;
    return realtime.onEvent((evt) => {
      if (evt.topic === 'euicc.download.progress' && evt.data && typeof evt.data === 'object') {
        const d = evt.data as DownloadProgressEvent;
        if (!session || !d.sessionId || d.sessionId === session.sessionId || d.channelId === channelId) {
          setProgressEvt(d);
        }
      }
    });
  }, [open, session, channelId]);

  // Debounced live Activation Code preview
  useEffect(() => {
    const trimmed = rawAc.trim();
    if (!trimmed) {
      setParsedAc(null);
      setParseErr(null);
      return;
    }
    const timer = window.setTimeout(async () => {
      try {
        const res = await api.parseActivationCode(trimmed);
        setParsedAc(res);
        setParseErr(null);
      } catch (err) {
        setParsedAc(null);
        setParseErr(err instanceof Error ? err.message : String(err));
      }
    }, 260);
    return () => window.clearTimeout(timer);
  }, [rawAc]);

  const formatErr = (err: unknown): string => {
    if (err instanceof ApiError) {
      const codes =
        err.subjectCode || err.reasonCode
          ? ` [SM-DP+ ${err.subjectCode ?? ''}/${err.reasonCode ?? ''}]`
          : '';
      return `${err.message}${codes}`;
    }
    return err instanceof Error ? err.message : String(err);
  };

  const handleQrFile = async (file: File) => {
    setQrError(null);
    setQrStatus(null);
    try {
      const decoded = await decodeQrFromFile(file);
      if (!decoded) {
        setQrError(t('wizardQrFailed'));
        return;
      }
      setRawAc(decoded);
      setQrStatus(t('wizardQrDecoded', { raw: decoded }));
      stopCamera();
    } catch (err) {
      setQrError(formatErr(err));
    }
  };

  const startCamera = async () => {
    setQrError(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setQrError(t('wizardQrInsecureHint'));
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' } },
        audio: false,
      });
      streamRef.current = stream;
      setCameraActive(true);

      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
      }

      let busy = false;
      const tick = async () => {
        if (!streamRef.current || !videoRef.current) return;
        const vid = videoRef.current;
        if (!busy && vid.readyState >= 2 && vid.videoWidth > 0) {
          busy = true;
          try {
            const val = await decodeQrFromCanvasSource(vid, vid.videoWidth, vid.videoHeight);
            if (val) {
              setRawAc(val);
              setQrStatus(t('wizardQrDecoded', { raw: val }));
              stopCamera();
              return;
            }
          } finally {
            busy = false;
          }
        }
        scanRafRef.current = window.requestAnimationFrame(() => {
          void tick();
        });
      };
      scanRafRef.current = window.requestAnimationFrame(() => {
        void tick();
      });
    } catch (err) {
      setQrError(formatErr(err));
      stopCamera();
    }
  };

  const handleDiscoverSmds = async () => {
    setSmdsLoading(true);
    setActionError(null);
    try {
      const evts = await api.discoverSmds(channelId, smdsAddress.trim() || undefined);
      setSmdsEvents(evts);
      setSmdsQueried(true);
    } catch (err) {
      setActionError(formatErr(err));
    } finally {
      setSmdsLoading(false);
    }
  };

  const startInitiate = async (overrideReq?: {
    activationCode?: string;
    smdpAddress?: string;
    matchingId?: string;
  }) => {
    setInitiating(true);
    setActionError(null);
    setProgressEvt({
      sessionId: '',
      channelId,
      stage: 'initiating',
      progress: 15,
      message: t('wizardInitiating'),
    });
    stopCamera();

    try {
      const req = overrideReq
        ? {
            ...overrideReq,
            imei: imei.trim() || undefined,
          }
        : tab === 'manual'
          ? {
              smdpAddress: manualSmdp.trim(),
              matchingId: manualMatchingId.trim(),
              oid: manualOid.trim() || undefined,
              imei: imei.trim() || undefined,
              confirmationCodeRequired: manualCcReq,
            }
          : {
              activationCode: rawAc.trim(),
              imei: imei.trim() || undefined,
            };

      const sess = await api.initiateDownload(channelId, req);
      setSession(sess);
    } catch (err) {
      setActionError(formatErr(err));
      setProgressEvt(null);
    } finally {
      setInitiating(false);
    }
  };

  const handleConfirm = async () => {
    if (!session) return;
    setConfirming(true);
    setActionError(null);
    setProgressEvt({
      sessionId: session.sessionId,
      channelId,
      stage: 'downloading_bpp',
      progress: 55,
      message: t('wizardInstalling'),
    });

    try {
      const res = await api.confirmDownload(session.sessionId, {
        confirm: true,
        confirmationCode: confirmationCode.trim() || undefined,
      });
      setInstallResult(res);
      onInstalled();
    } catch (err) {
      setActionError(formatErr(err));
    } finally {
      setConfirming(false);
    }
  };

  const handleCancelSession = async () => {
    if (!session) {
      onClose();
      return;
    }
    setConfirming(true);
    try {
      const reason = session.pprWarning && session.pprWarning.length > 0 ? 3 : 0;
      await api.cancelDownload(session.sessionId, reason);
    } catch {
      // best effort
    } finally {
      setConfirming(false);
      setSession(null);
      setProgressEvt(null);
      setActionError(null);
    }
  };

  if (!open) return null;

  const canInitiate =
    tab === 'manual'
      ? Boolean(manualSmdp.trim() && manualMatchingId.trim())
      : Boolean(rawAc.trim());

  const secureCameraContext =
    typeof window !== 'undefined' &&
    (window.isSecureContext ||
      window.location.hostname === '127.0.0.1' ||
      window.location.hostname === 'localhost');

  return (
    <div className="modal-backdrop" onClick={() => !confirming && !initiating && onClose()}>
      <div
        className="modal-panel modal-lg"
        onClick={(e) => e.stopPropagation()}
        onPaste={(e) => {
          if (tab !== 'qr' || session) return;
          const file = Array.from(e.clipboardData.files).find((f) => f.type.startsWith('image/'));
          if (file) void handleQrFile(file);
        }}
      >
        <div className="modal-header">
          <div className="row-gap-sm">
            <Download size={20} className="accent-icon" />
            <h3>{t('wizardTitle')}</h3>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={() => (session && !installResult ? void handleCancelSession() : onClose())}
            aria-label={t('close')}
          >
            <X size={18} />
          </button>
        </div>

        <div className="modal-body stack-md">
          {actionError && (
            <div className="banner banner-danger">
              <AlertTriangle size={17} />
              <span>{actionError}</span>
            </div>
          )}

          {progressEvt && !installResult && (
            <div className="progress-card">
              <div className="row-between">
                <span className="mono text-xs">{progressEvt.stage}</span>
                <span className="mono text-xs">{progressEvt.progress}%</span>
              </div>
              <div className="progress-track">
                <div
                  className="progress-fill"
                  style={{ width: `${Math.min(100, Math.max(5, progressEvt.progress))}%` }}
                />
              </div>
              {progressEvt.message && <div className="muted-sm">{progressEvt.message}</div>}
            </div>
          )}

          {installResult ? (
            <div className="stack-md center-box">
              <CheckCircle2 size={44} className="text-success" />
              <h4>{t('wizardSuccessTitle')}</h4>
              <div className="subcard mono text-sm">
                <div>ICCID: {installResult.iccid}</div>
                {installResult.profile?.serviceProviderName && (
                  <div>SPN: {installResult.profile.serviceProviderName}</div>
                )}
                {installResult.profile?.profileName && (
                  <div>Name: {installResult.profile.profileName}</div>
                )}
                {installResult.notificationSeq !== undefined && (
                  <div>Notification Seq: #{installResult.notificationSeq}</div>
                )}
              </div>
              <button type="button" className="btn btn-primary" onClick={onClose}>
                {t('confirm')}
              </button>
            </div>
          ) : session ? (
            /* STEP 2: Review Metadata, PPR Warning & Confirmation Code */
            <div className="stack-md">
              <div className="subcard stack-sm">
                <div className="section-subtitle">{t('wizardStep2Title')}</div>
                <div className="kv-grid">
                  <div>
                    <span className="muted-sm">{t('wizardSmdpAddr')}</span>
                    <div className="mono">{session.smdpAddress}</div>
                  </div>
                  {session.transactionId && (
                    <div>
                      <span className="muted-sm">{t('wizardTxId')}</span>
                      <div className="mono">{session.transactionId}</div>
                    </div>
                  )}
                  {session.profileMetadata?.serviceProviderName && (
                    <div>
                      <span className="muted-sm">SPN</span>
                      <div>{session.profileMetadata.serviceProviderName}</div>
                    </div>
                  )}
                  {session.profileMetadata?.profileName && (
                    <div>
                      <span className="muted-sm">Profile</span>
                      <div>{session.profileMetadata.profileName}</div>
                    </div>
                  )}
                  {session.profileMetadata?.iccid && (
                    <div>
                      <span className="muted-sm">ICCID</span>
                      <div className="mono">{session.profileMetadata.iccid}</div>
                    </div>
                  )}
                </div>

                {session.profileMetadata?.policyRules && (
                  <div className="badge-row">
                    {session.profileMetadata.policyRules.ppr1DisableDisallowed && (
                      <span className="badge badge-warn">{t('profilePpr1Badge')}</span>
                    )}
                    {session.profileMetadata.policyRules.ppr2DeleteDisallowed && (
                      <span className="badge badge-danger">{t('profilePpr2Badge')}</span>
                    )}
                    {session.profileMetadata.policyRules.ppr3DeleteOnDisable && (
                      <span className="badge badge-info">{t('profilePpr3Badge')}</span>
                    )}
                  </div>
                )}
              </div>

              {session.pprWarning && session.pprWarning.length > 0 && (
                <div className="banner banner-warn">
                  <AlertTriangle size={18} />
                  <div>
                    <strong>{t('wizardPprWarnTitle')}</strong>
                    <ul className="compact-list">
                      {session.pprWarning.map((w, i) => (
                        <li key={i}>{w}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}

              {(session.ccRequired || parsedAc?.confirmationCodeRequired || manualCcReq) && (
                <div>
                  <label className="field-label">{t('wizardCcInputLabel')} *</label>
                  <input
                    type="text"
                    className="text-input mono"
                    value={confirmationCode}
                    onChange={(e) => setConfirmationCode(e.target.value)}
                    placeholder={t('wizardCcInputPlaceholder')}
                    autoFocus
                  />
                </div>
              )}

              <div className="row-end">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void handleCancelSession()}
                  disabled={confirming}
                >
                  {t('wizardCancelSessionBtn')}
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void handleConfirm()}
                  disabled={
                    confirming ||
                    (session.ccRequired && !confirmationCode.trim())
                  }
                >
                  <Download size={16} />
                  <span>
                    {confirming ? t('wizardInstalling') : t('wizardConfirmInstallBtn')}
                  </span>
                </button>
              </div>
            </div>
          ) : (
            /* STEP 1: 4 Input Tabs */
            <>
              <div className="seg-tabs">
                <button
                  type="button"
                  className={`seg-tab ${tab === 'paste' ? 'active' : ''}`}
                  onClick={() => {
                    stopCamera();
                    setTab('paste');
                  }}
                >
                  <Server size={15} />
                  <span>{t('wizardTabPaste')}</span>
                </button>
                <button
                  type="button"
                  className={`seg-tab ${tab === 'qr' ? 'active' : ''}`}
                  onClick={() => setTab('qr')}
                >
                  <QrCode size={15} />
                  <span>{t('wizardTabQr')}</span>
                </button>
                <button
                  type="button"
                  className={`seg-tab ${tab === 'manual' ? 'active' : ''}`}
                  onClick={() => {
                    stopCamera();
                    setTab('manual');
                  }}
                >
                  <Sliders size={15} />
                  <span>{t('wizardTabManual')}</span>
                </button>
                <button
                  type="button"
                  className={`seg-tab ${tab === 'smds' ? 'active' : ''}`}
                  onClick={() => {
                    stopCamera();
                    setTab('smds');
                  }}
                >
                  <Radio size={15} />
                  <span>{t('wizardTabSmds')}</span>
                </button>
              </div>

              {tab === 'paste' && (
                <div className="stack-sm">
                  <label className="field-label">{t('wizardAcLabel')}</label>
                  <textarea
                    className="text-input mono"
                    rows={3}
                    value={rawAc}
                    onChange={(e) => setRawAc(e.target.value)}
                    placeholder={t('wizardAcPlaceholder')}
                  />
                  {parsedAc && (
                    <div className="subcard stack-xs">
                      <div className="muted-sm">{t('wizardParsedPreview')}</div>
                      <div className="kv-grid">
                        <div>
                          <span className="muted-sm">{t('wizardSmdpAddr')}</span>
                          <div className="mono">{parsedAc.smdpAddress || '—'}</div>
                        </div>
                        <div>
                          <span className="muted-sm">{t('wizardMatchingId')}</span>
                          <div className="mono">{parsedAc.matchingId || '—'}</div>
                        </div>
                        {parsedAc.oid && (
                          <div>
                            <span className="muted-sm">OID</span>
                            <div className="mono">{parsedAc.oid}</div>
                          </div>
                        )}
                      </div>
                      <div className="badge-row">
                        {parsedAc.confirmationCodeRequired && (
                          <span className="badge badge-warn">{t('wizardCcRequired')}</span>
                        )}
                        {parsedAc.isSmds && <span className="badge badge-info">SM-DS</span>}
                      </div>
                    </div>
                  )}
                  {parseErr && <div className="text-danger text-sm">{parseErr}</div>}

                  <label className="field-label">{t('wizardImei')}</label>
                  <input
                    type="text"
                    className="text-input mono"
                    value={imei}
                    onChange={(e) => setImei(e.target.value)}
                    placeholder="35xxxxxxxxxxxxx"
                  />
                </div>
              )}

              {tab === 'qr' && (
                <div className="stack-sm">
                  <div className="qr-dropzone">
                    <QrCode size={28} className="accent-icon" />
                    <div className="font-medium">{t('wizardQrUploadTitle')}</div>
                    <div className="muted-sm">{t('wizardQrUploadHint')}</div>
                    <div className="row-gap-sm wrap-gap center mt-xs">
                      <label className="btn btn-secondary btn-sm cursor-pointer">
                        <FileUp size={15} />
                        <span>{t('wizardQrSelectFile')}</span>
                        <input
                          type="file"
                          accept="image/*"
                          hidden
                          onChange={(e) => {
                            const f = e.target.files?.[0];
                            if (f) void handleQrFile(f);
                            e.target.value = '';
                          }}
                        />
                      </label>

                      {cameraActive ? (
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={stopCamera}
                        >
                          <CameraOff size={15} />
                          <span>{t('wizardQrCameraStop')}</span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => void startCamera()}
                        >
                          <Camera size={15} />
                          <span>{t('wizardQrCameraStart')}</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {!secureCameraContext && (
                    <div className="banner banner-info text-sm">{t('wizardQrInsecureHint')}</div>
                  )}

                  {cameraActive && (
                    <div className="camera-box">
                      <video ref={videoRef} playsInline muted className="camera-video" />
                    </div>
                  )}

                  {qrStatus && (
                    <div className="banner banner-success mono text-sm">{qrStatus}</div>
                  )}
                  {qrError && <div className="banner banner-danger text-sm">{qrError}</div>}

                  {rawAc && parsedAc && (
                    <div className="subcard mono text-xs">
                      SM-DP+: {parsedAc.smdpAddress} | MatchingID: {parsedAc.matchingId || '—'}
                    </div>
                  )}
                </div>
              )}

              {tab === 'manual' && (
                <div className="stack-sm">
                  <div className="form-grid-2">
                    <div>
                      <label className="field-label">{t('wizardSmdpAddr')} *</label>
                      <input
                        type="text"
                        className="text-input mono"
                        value={manualSmdp}
                        onChange={(e) => setManualSmdp(e.target.value)}
                        placeholder="smdp.example.com"
                      />
                    </div>
                    <div>
                      <label className="field-label">{t('wizardMatchingId')} *</label>
                      <input
                        type="text"
                        className="text-input mono"
                        value={manualMatchingId}
                        onChange={(e) => setManualMatchingId(e.target.value)}
                        placeholder="MATCH-12345"
                      />
                    </div>
                    <div>
                      <label className="field-label">{t('wizardOid')}</label>
                      <input
                        type="text"
                        className="text-input mono"
                        value={manualOid}
                        onChange={(e) => setManualOid(e.target.value)}
                        placeholder="1.3.6.1.4.1..."
                      />
                    </div>
                    <div>
                      <label className="field-label">{t('wizardImei')}</label>
                      <input
                        type="text"
                        className="text-input mono"
                        value={imei}
                        onChange={(e) => setImei(e.target.value)}
                        placeholder="35xxxxxxxxxxxxx"
                      />
                    </div>
                  </div>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={manualCcReq}
                      onChange={(e) => setManualCcReq(e.target.checked)}
                    />
                    <span>{t('wizardCcRequired')}</span>
                  </label>
                </div>
              )}

              {tab === 'smds' && (
                <div className="stack-sm">
                  <label className="field-label">{t('wizardSmdsAddrLabel')}</label>
                  <div className="row-gap-sm">
                    <input
                      type="text"
                      className="text-input mono flex-1"
                      value={smdsAddress}
                      onChange={(e) => setSmdsAddress(e.target.value)}
                      placeholder="lpa.ds.gsma.com"
                    />
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => void handleDiscoverSmds()}
                      disabled={smdsLoading}
                    >
                      <Radio size={15} />
                      <span>{smdsLoading ? t('loading') : t('wizardSmdsQueryBtn')}</span>
                    </button>
                  </div>

                  {smdsQueried && smdsEvents.length === 0 && (
                    <div className="empty-state">{t('wizardSmdsEmpty')}</div>
                  )}

                  {smdsEvents.map((ev) => (
                    <div key={ev.eventId} className="subcard row-between wrap-gap">
                      <div>
                        <div className="font-medium">
                          {ev.serviceProviderName || ev.profileName || ev.eventId}
                        </div>
                        <div className="muted-sm mono">
                          {ev.rspServerAddress} · {ev.matchingId || ev.eventId}
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={initiating}
                        onClick={() =>
                          void startInitiate(
                            ev.activationCode
                              ? { activationCode: ev.activationCode }
                              : {
                                  smdpAddress: ev.rspServerAddress,
                                  matchingId: ev.matchingId || ev.eventId,
                                }
                          )
                        }
                      >
                        <Download size={14} />
                        <span>{t('wizardSmdsDownloadBtn')}</span>
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {tab !== 'smds' && (
                <div className="row-end">
                  <button type="button" className="btn btn-secondary" onClick={onClose}>
                    {t('cancel')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!canInitiate || initiating}
                    onClick={() => void startInitiate()}
                  >
                    <Download size={16} />
                    <span>{initiating ? t('wizardInitiating') : t('wizardInitiateBtn')}</span>
                  </button>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
