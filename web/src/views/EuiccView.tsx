import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileJson,
  HardDrive,
  Plus,
  Power,
  PowerOff,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldAlert,
  Smartphone,
  Trash2,
  Usb,
  X,
} from 'lucide-react';
import { api, ApiError } from '../api/client';
import { realtime } from '../api/realtime';
import { useI18n } from '../i18n/translations';
import type {
  APDUTraceEntry,
  ChipInfo,
  CompatibilityReport,
  EuiccChannel,
  EuiccPortInfo,
  NotificationMeta,
  ProfileInfo,
} from '../types/domain';
import { formatBytes, formatDateTime, utf8ByteLength } from '../utils/qrDecoder';
import { CompatibilityModal } from '../components/CompatibilityModal';
import { ConfirmModal } from '../components/ConfirmModal';
import { DownloadWizardModal } from '../components/DownloadWizardModal';
import { useToast } from '../components/ToastHost';

const STANDARD_GSMA_ISDR_AID = 'A0000005591010FFFFFFFF8900000100';

type EuiccSubTab = 'profiles' | 'notifications' | 'diagnostics';

export const EuiccView: React.FC = () => {
  const { t } = useI18n();
  const { pushToast } = useToast();

  const [channels, setChannels] = useState<EuiccChannel[]>([]);
  const [selectedChannelId, setSelectedChannelId] = useState<string>('');
  const [loadingChannels, setLoadingChannels] = useState(false);
  const [showUnavailableChannels, setShowUnavailableChannels] = useState(false);

  const [subTab, setSubTab] = useState<EuiccSubTab>('profiles');
  const [showChipDrawer, setShowChipDrawer] = useState(false);
  const [chipInfo, setChipInfo] = useState<ChipInfo | null>(null);
  const [defaultDpInput, setDefaultDpInput] = useState('');
  const [savingDp, setSavingDp] = useState(false);

  // Profiles state
  const [unfiltered, setUnfiltered] = useState(false);
  const [profiles, setProfiles] = useState<ProfileInfo[]>([]);
  const [loadingProfiles, setLoadingProfiles] = useState(false);
  const [busyIccid, setBusyIccid] = useState<string | null>(null);

  // Inline nickname editor
  const [editingIccid, setEditingIccid] = useState<string | null>(null);
  const [nicknameDraft, setNicknameDraft] = useState('');

  // MEP port picker, Force disable & Delete confirmation modals
  const [portPickerProfile, setPortPickerProfile] = useState<ProfileInfo | null>(null);
  const [selectedPortId, setSelectedPortId] = useState<number>(0);
  const [forceDisableTarget, setForceDisableTarget] = useState<ProfileInfo | null>(null);
  const [deleteProfileTarget, setDeleteProfileTarget] = useState<ProfileInfo | null>(null);

  // Modals
  const [wizardOpen, setWizardOpen] = useState(false);
  const [compatOpen, setCompatOpen] = useState(false);
  const [compatLoading, setCompatLoading] = useState(false);
  const [compatReports, setCompatReports] = useState<CompatibilityReport[]>([]);

  // Notifications state
  const [notifOpFilter, setNotifOpFilter] = useState<string>('all');
  const [removeAfterSend, setRemoveAfterSend] = useState<boolean>(true);
  const [notifications, setNotifications] = useState<NotificationMeta[]>([]);
  const [loadingNotifs, setLoadingNotifs] = useState(false);
  const [processingNotif, setProcessingNotif] = useState(false);

  // Diagnostics & Memory Reset state
  const [apduLimit, setApduLimit] = useState<number>(200);
  const [apduFilter, setApduFilter] = useState('');
  const [apduEntries, setApduEntries] = useState<APDUTraceEntry[]>([]);
  const [loadingApdu, setLoadingApdu] = useState(false);
  const [isdrText, setIsdrText] = useState(STANDARD_GSMA_ISDR_AID);
  const [savingIsdr, setSavingIsdr] = useState(false);

  const [resetOperational, setResetOperational] = useState(true);
  const [resetTest, setResetTest] = useState(false);
  const [resetDefaultDp, setResetDefaultDp] = useState(false);
  const [confirmEidSuffix, setConfirmEidSuffix] = useState('');
  const [resettingMemory, setResettingMemory] = useState(false);

  const selectedChannel = useMemo(
    () => channels.find((c) => c.channelId === selectedChannelId) ?? null,
    [channels, selectedChannelId]
  );

  const availableChannels = useMemo(
    () => channels.filter((c) => c.available === true),
    [channels]
  );

  const unavailableChannelCount = channels.length - availableChannels.length;

  const visibleChannels = useMemo(() => {
    if (availableChannels.length === 0 || showUnavailableChannels) {
      return channels;
    }
    return availableChannels;
  }, [channels, availableChannels, showUnavailableChannels]);

  const reportError = useCallback(
    (err: unknown) => {
      const msg =
        err instanceof ApiError
          ? `${err.message}${err.sw1 ? ` (SW=${err.sw1.toString(16).toUpperCase()}${err.sw2?.toString(16).toUpperCase()})` : ''}`
          : err instanceof Error
            ? err.message
            : String(err);
      pushToast({ kind: 'error', title: msg });
    },
    [pushToast]
  );

  const loadChannels = useCallback(async () => {
    setLoadingChannels(true);
    try {
      const rawList = await api.listChannels();
      // Keep available channels first while preserving relative slot order
      const list = [...rawList].sort((a, b) => Number(b.available === true) - Number(a.available === true));
      setChannels(list);
      setSelectedChannelId((prev) => {
        const firstReady = list.find((c) => c.available === true);
        if (prev) {
          const prevChannel = list.find((c) => c.channelId === prev);
          if (prevChannel && (prevChannel.available === true || !firstReady)) {
            return prev;
          }
        }
        return (firstReady ?? list[0])?.channelId ?? '';
      });
    } catch (err) {
      reportError(err);
    } finally {
      setLoadingChannels(false);
    }
  }, [reportError]);

  const loadChannelData = useCallback(
    async (cid: string, includeUnfiltered: boolean) => {
      if (!cid) return;
      setLoadingProfiles(true);
      try {
        const [info, profs, notifs] = await Promise.all([
          api.getChipInfo(cid).catch(() => null),
          api.listProfiles(cid, includeUnfiltered),
          api.listNotifications(cid, notifOpFilter).catch(() => []),
        ]);
        setChipInfo(info);
        setDefaultDpInput(info?.defaultDpAddress ?? '');
        setProfiles(profs);
        setNotifications(notifs);
      } catch (err) {
        setChipInfo(null);
        setProfiles([]);
        setNotifications([]);
        reportError(err);
      } finally {
        setLoadingProfiles(false);
      }
    },
    [notifOpFilter, reportError]
  );

  const loadNotifications = useCallback(async () => {
    if (!selectedChannelId) return;
    setLoadingNotifs(true);
    try {
      const list = await api.listNotifications(selectedChannelId, notifOpFilter);
      setNotifications(list);
    } catch (err) {
      reportError(err);
    } finally {
      setLoadingNotifs(false);
    }
  }, [selectedChannelId, notifOpFilter, reportError]);

  const loadDiagnostics = useCallback(async () => {
    if (!selectedChannelId) return;
    setLoadingApdu(true);
    try {
      const [log, aids] = await Promise.all([
        api.getApduLog(selectedChannelId, apduLimit),
        api.getCustomIsdrAids().catch(() => [STANDARD_GSMA_ISDR_AID]),
      ]);
      setApduEntries(log);
      if (aids.length > 0) {
        setIsdrText(aids.join('\n'));
      }
    } catch (err) {
      reportError(err);
    } finally {
      setLoadingApdu(false);
    }
  }, [selectedChannelId, apduLimit, reportError]);

  useEffect(() => {
    void loadChannels();
  }, [loadChannels]);

  useEffect(() => {
    if (!selectedChannelId) return;
    if (selectedChannel && selectedChannel.available === false) {
      setChipInfo(null);
      setProfiles([]);
      setNotifications([]);
      return;
    }
    void loadChannelData(selectedChannelId, unfiltered);
  }, [selectedChannelId, selectedChannel, unfiltered, loadChannelData]);

  useEffect(() => {
    if (subTab === 'notifications' && selectedChannelId) {
      void loadNotifications();
    } else if (subTab === 'diagnostics' && selectedChannelId) {
      void loadDiagnostics();
    }
  }, [subTab, selectedChannelId, notifOpFilter, apduLimit, loadNotifications, loadDiagnostics]);

  // Live WebSocket updates
  useEffect(() => {
    return realtime.onEvent((evt) => {
      if (evt.topic === 'euicc.profiles.changed') {
        if (selectedChannelId) void loadChannelData(selectedChannelId, unfiltered);
      } else if (evt.topic === 'euicc.notifications.changed') {
        if (selectedChannelId) void loadNotifications();
      }
    });
  }, [selectedChannelId, unfiltered, loadChannelData, loadNotifications]);

  const copyText = (val: string) => {
    void navigator.clipboard?.writeText(val);
    pushToast({ kind: 'info', title: t('copied'), detail: val }, 2200);
  };

  const handleOpenCompat = async () => {
    setCompatOpen(true);
    setCompatLoading(true);
    try {
      const reps = await api.checkCompatibility();
      setCompatReports(reps);
    } catch (err) {
      reportError(err);
    } finally {
      setCompatLoading(false);
    }
  };

  const handleSaveDefaultDp = async () => {
    if (!selectedChannelId || !defaultDpInput.trim()) return;
    setSavingDp(true);
    try {
      await api.setDefaultDpAddress(selectedChannelId, defaultDpInput.trim());
      pushToast({ kind: 'success', title: t('chipSmdpSaved') });
      const info = await api.getChipInfo(selectedChannelId);
      setChipInfo(info);
    } catch (err) {
      reportError(err);
    } finally {
      setSavingDp(false);
    }
  };

  const availablePorts = useMemo<EuiccPortInfo[]>(() => {
    if (chipInfo?.ports && chipInfo.ports.length > 0) {
      return chipInfo.ports;
    }
    const count = chipInfo?.euiccInfo2?.availablePortCount ?? (selectedChannel?.mepSupported ? 2 : 1);
    return Array.from({ length: Math.max(1, count) }, (_, idx) => ({
      portId: idx,
      active: idx === 0,
      slotIndex: selectedChannel?.slotId ?? 0,
    }));
  }, [chipInfo, selectedChannel]);

  const executeEnable = async (profile: ProfileInfo, portId?: number) => {
    if (!selectedChannelId) return;
    setBusyIccid(profile.iccid);
    setPortPickerProfile(null);
    try {
      await api.enableProfile(selectedChannelId, profile.iccid, portId, true);
      await loadChannelData(selectedChannelId, unfiltered);
    } catch (err) {
      reportError(err);
    } finally {
      setBusyIccid(null);
    }
  };

  const handleEnableClick = (profile: ProfileInfo) => {
    if ((selectedChannel?.mepSupported || availablePorts.length > 1) && availablePorts.length > 1) {
      setSelectedPortId(profile.portId ?? 0);
      setPortPickerProfile(profile);
    } else {
      void executeEnable(profile, undefined);
    }
  };

  const executeDisable = async (profile: ProfileInfo, force: boolean) => {
    if (!selectedChannelId) return;
    setBusyIccid(profile.iccid);
    setForceDisableTarget(null);
    try {
      await api.disableProfile(selectedChannelId, profile.iccid, force, true);
      await loadChannelData(selectedChannelId, unfiltered);
    } catch (err) {
      if (
        !force &&
        err instanceof ApiError &&
        (err.status === 409 || err.status === 422 || err.code === 'PPR_DISALLOWED')
      ) {
        setForceDisableTarget(profile);
      } else {
        reportError(err);
      }
    } finally {
      setBusyIccid(null);
    }
  };

  const handleDisableClick = (profile: ProfileInfo) => {
    const enabledOpCount = profiles.filter(
      (p) => p.profileState === 'enabled' && p.profileClass === 'operational'
    ).length;
    if (
      profile.policyRules.ppr1DisableDisallowed ||
      (profile.profileClass === 'operational' && enabledOpCount <= 1)
    ) {
      setForceDisableTarget(profile);
      return;
    }
    void executeDisable(profile, false);
  };

  const handleDeleteProfile = (profile: ProfileInfo) => {
    if (!selectedChannelId || profile.profileState !== 'disabled') return;
    setDeleteProfileTarget(profile);
  };

  const executeDeleteProfile = async () => {
    if (!selectedChannelId || !deleteProfileTarget) return;
    const profile = deleteProfileTarget;
    setBusyIccid(profile.iccid);
    try {
      await api.deleteProfile(selectedChannelId, profile.iccid);
      setDeleteProfileTarget(null);
      pushToast({ kind: 'success', title: t('profileDeletedToast'), detail: profile.iccid });
      await loadChannelData(selectedChannelId, unfiltered);
    } catch (err) {
      reportError(err);
    } finally {
      setBusyIccid(null);
    }
  };

  const handleSaveNickname = async (iccid: string) => {
    if (!selectedChannelId) return;
    if (utf8ByteLength(nicknameDraft) > 64) {
      pushToast({ kind: 'error', title: t('profileNicknameTooLong') });
      return;
    }
    setBusyIccid(iccid);
    try {
      await api.setNickname(selectedChannelId, iccid, nicknameDraft);
      setEditingIccid(null);
      await loadChannelData(selectedChannelId, unfiltered);
    } catch (err) {
      reportError(err);
    } finally {
      setBusyIccid(null);
    }
  };

  const handleProcessSingleNotif = async (seq: number) => {
    if (!selectedChannelId) return;
    setProcessingNotif(true);
    try {
      await api.processNotification(selectedChannelId, seq, removeAfterSend);
      await loadNotifications();
    } catch (err) {
      reportError(err);
    } finally {
      setProcessingNotif(false);
    }
  };

  const handleProcessAllNotifs = async () => {
    if (!selectedChannelId) return;
    setProcessingNotif(true);
    try {
      const res = await api.processAllNotifications(selectedChannelId, removeAfterSend);
      pushToast({
        kind: 'success',
        title: t('notifBatchDone', { ok: res.succeeded, fail: res.failed }),
      });
      await loadNotifications();
    } catch (err) {
      reportError(err);
    } finally {
      setProcessingNotif(false);
    }
  };

  const handleDeleteNotif = async (seq: number) => {
    if (!selectedChannelId) return;
    setProcessingNotif(true);
    try {
      await api.deleteNotification(selectedChannelId, seq);
      await loadNotifications();
    } catch (err) {
      reportError(err);
    } finally {
      setProcessingNotif(false);
    }
  };

  const handleExportDiagnostics = async () => {
    if (!selectedChannelId) return;
    try {
      const bundle = await api.exportDiagnostics(selectedChannelId);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `esim-diagnostics-${selectedChannelId}-${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      reportError(err);
    }
  };

  const handleSaveIsdr = async () => {
    const aids = isdrText
      .split(/[\r\n,;\s]+/)
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean);
    setSavingIsdr(true);
    try {
      const saved = await api.setCustomIsdrAids(aids);
      setIsdrText(saved.join('\n'));
      pushToast({ kind: 'success', title: t('diagIsdrSaved') });
    } catch (err) {
      reportError(err);
    } finally {
      setSavingIsdr(false);
    }
  };

  const currentEid = chipInfo?.eid || selectedChannel?.eid || '';
  const eidTailHint = currentEid.length >= 4 ? currentEid.slice(-4) : 'XXXX';
  const suffixClean = confirmEidSuffix.trim().toUpperCase();
  const canExecuteReset =
    suffixClean.length >= 4 &&
    (currentEid ? currentEid.toUpperCase().endsWith(suffixClean) : true) &&
    (resetOperational || resetTest || resetDefaultDp);

  const handleMemoryReset = async () => {
    if (!selectedChannelId || !canExecuteReset) return;
    setResettingMemory(true);
    try {
      await api.memoryReset(selectedChannelId, {
        resetOptions: {
          deleteOperationalProfiles: resetOperational,
          deleteFieldLoadedTestProfiles: resetTest,
          resetDefaultSmdpAddress: resetDefaultDp,
        },
        confirmEidSuffix: suffixClean,
      });
      setConfirmEidSuffix('');
      pushToast({ kind: 'success', title: t('diagResetDone') });
      await loadChannelData(selectedChannelId, unfiltered);
    } catch (err) {
      reportError(err);
    } finally {
      setResettingMemory(false);
    }
  };

  const filteredApdu = useMemo(() => {
    const q = apduFilter.trim().toLowerCase();
    if (!q) return apduEntries;
    return apduEntries.filter(
      (e) =>
        e.sw.toLowerCase().includes(q) ||
        (e.label ?? '').toLowerCase().includes(q) ||
        e.commandHex.toLowerCase().includes(q) ||
        e.responseHex.toLowerCase().includes(q)
    );
  }, [apduEntries, apduFilter]);

  return (
    <div className="stack-lg">
      {/* Channel Selector Header Card */}
      <section className="card stack-md">
        <div className="row-between wrap-gap">
          <div className="row-gap-sm">
            <Cpu size={20} className="accent-icon" />
            <h2 className="card-title">{t('euiccChannelsTitle')}</h2>
          </div>
          <div className="row-gap-xs wrap-gap">
            {availableChannels.length > 0 && unavailableChannelCount > 0 && (
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => {
                  const next = !showUnavailableChannels;
                  setShowUnavailableChannels(next);
                  if (!next && selectedChannel && selectedChannel.available === false) {
                    setSelectedChannelId(availableChannels[0].channelId);
                  }
                }}
              >
                {showUnavailableChannels ? <EyeOff size={15} /> : <Eye size={15} />}
                <span>
                  {showUnavailableChannels
                    ? t('euiccHideUnavailable')
                    : t('euiccShowUnavailable', { count: unavailableChannelCount })}
                </span>
              </button>
            )}

            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                void loadChannels();
                if (selectedChannelId && selectedChannel?.available !== false) {
                  void loadChannelData(selectedChannelId, unfiltered);
                }
              }}
              disabled={loadingChannels || loadingProfiles}
            >
              <RefreshCw
                size={15}
                className={loadingChannels || loadingProfiles ? 'spin' : ''}
              />
              <span>{t('refresh')}</span>
            </button>

            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void handleOpenCompat()}
            >
              <ShieldAlert size={15} />
              <span>{t('euiccCompatBtn')}</span>
            </button>

            {selectedChannelId && (
              <>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setShowChipDrawer((v) => !v)}
                >
                  <HardDrive size={15} />
                  <span>{t('euiccChipInfoBtn')}</span>
                  {showChipDrawer ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                </button>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => setWizardOpen(true)}
                >
                  <Plus size={15} />
                  <span>{t('euiccAddProfileBtn')}</span>
                </button>
              </>
            )}
          </div>
        </div>

        {channels.length === 0 ? (
          <div className="empty-state">{t('euiccNoChannels')}</div>
        ) : (
          <div className="channel-grid">
            {visibleChannels.map((ch) => {
              const isSelected = ch.channelId === selectedChannelId;
              const isUsb = ch.driver.toLowerCase().includes('ccid') || ch.driver.toLowerCase().includes('usb');
              return (
                <button
                  key={ch.channelId}
                  type="button"
                  className={`channel-pill ${isSelected ? 'selected' : ''}`}
                  onClick={() => setSelectedChannelId(ch.channelId)}
                >
                  <div className="row-between">
                    <div className="row-gap-xs">
                      {isUsb ? <Usb size={16} /> : <Smartphone size={16} />}
                      <strong>{ch.label}</strong>
                    </div>
                    <span
                      className={`status-dot ${ch.available ? 'online' : 'offline'}`}
                      title={ch.available ? t('euiccAvailable') : t('euiccUnavailable')}
                    />
                  </div>
                  <div className="badge-row mt-xs">
                    <span className="badge badge-neutral mono">{ch.driver}</span>
                    {ch.isInternal && (
                      <span className="badge badge-info">{t('euiccInternalBadge')}</span>
                    )}
                    {ch.isRemovable && (
                      <span className="badge badge-neutral">{t('euiccRemovableBadge')}</span>
                    )}
                    {isUsb && <span className="badge badge-info">{t('euiccUsbBadge')}</span>}
                    {ch.mepSupported && (
                      <span className="badge badge-success">{t('euiccMepBadge')}</span>
                    )}
                  </div>
                  {ch.eid && (
                    <div className="muted-sm mono truncate mt-xs">EID: {ch.eid}</div>
                  )}
                </button>
              );
            })}
          </div>
        )}

        {/* Expandable Chip Info Panel (EID, ATR, Default SM-DP+, Info1/Info2, MEP Ports) */}
        {selectedChannel && selectedChannel.available === false && (
          <div className="banner banner-info text-sm">
            <AlertTriangle size={16} />
            <div>
              <div>{t('euiccChannelUnavailableHint')}</div>
              {selectedChannel.statusMessage && (
                <div className="mono text-xs mt-xs">{selectedChannel.statusMessage}</div>
              )}
            </div>
          </div>
        )}

        {showChipDrawer && chipInfo && (
          <div className="chip-drawer stack-md">
            <div className="kv-grid">
              <div>
                <span className="muted-sm">{t('chipEid')}</span>
                <div className="row-gap-xs">
                  <span className="mono break-all font-medium">{chipInfo.eid || '—'}</span>
                  {chipInfo.eid && (
                    <button
                      type="button"
                      className="icon-btn-sm"
                      onClick={() => copyText(chipInfo.eid)}
                      title={t('copy')}
                    >
                      <Copy size={14} />
                    </button>
                  )}
                </div>
              </div>
              <div>
                <span className="muted-sm">{t('chipAtr')}</span>
                <div className="mono break-all">{chipInfo.atr || selectedChannel?.atr || '—'}</div>
              </div>
              <div>
                <span className="muted-sm">{t('chipRootSmds')}</span>
                <div className="mono">{chipInfo.rootDsAddress || 'lpa.ds.gsma.com'}</div>
              </div>
              <div>
                <span className="muted-sm">{t('chipSvn')}</span>
                <div className="mono">
                  {chipInfo.euiccInfo2?.svn || chipInfo.euiccInfo1?.svn || '—'}
                </div>
              </div>
              <div>
                <span className="muted-sm">{t('chipFirmware')}</span>
                <div className="mono">{chipInfo.euiccInfo2?.firmwareVersion || '—'}</div>
              </div>
              <div>
                <span className="muted-sm">{t('chipFreeNvram')}</span>
                <div className="mono font-medium">
                  {formatBytes(chipInfo.euiccInfo2?.extCardResource?.freeNonVolatileMemory)}
                </div>
              </div>
              <div>
                <span className="muted-sm">{t('chipFreeRam')}</span>
                <div className="mono">
                  {formatBytes(chipInfo.euiccInfo2?.extCardResource?.freeVolatileMemory)}
                </div>
              </div>
              <div>
                <span className="muted-sm">{t('chipInstalledApps')}</span>
                <div className="mono">
                  {chipInfo.euiccInfo2?.extCardResource?.installedApplication ?? '—'}
                </div>
              </div>
              <div>
                <span className="muted-sm">{t('chipSas')}</span>
                <div className="mono">
                  {chipInfo.euiccInfo2?.sasAccreditationNumber || '—'}
                </div>
              </div>
              <div>
                <span className="muted-sm">{t('chipGpVersion')}</span>
                <div className="mono">
                  {chipInfo.euiccInfo2?.globalPlatformVersion || '—'}
                </div>
              </div>
              <div>
                <span className="muted-sm">{t('chipPpVersion')}</span>
                <div className="mono">{chipInfo.euiccInfo2?.ppVersion || '—'}</div>
              </div>
              <div>
                <span className="muted-sm">{t('chipLpaMode')}</span>
                <div className="mono">{chipInfo.euiccInfo2?.lpaMode || '—'}</div>
              </div>
            </div>

            <div className="form-inline-row">
              <div className="flex-1">
                <label className="field-label">{t('chipDefaultSmdp')}</label>
                <input
                  type="text"
                  className="text-input mono"
                  value={defaultDpInput}
                  onChange={(e) => setDefaultDpInput(e.target.value)}
                  placeholder={t('chipDefaultSmdpPlaceholder')}
                />
              </div>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => void handleSaveDefaultDp()}
                disabled={savingDp || !defaultDpInput.trim()}
              >
                <Save size={15} />
                <span>{savingDp ? t('saving') : t('chipSaveSmdp')}</span>
              </button>
            </div>

            {(chipInfo.euiccInfo2?.rspCapability?.length ||
              chipInfo.euiccInfo2?.uiccCapability?.length) && (
              <div>
                <div className="muted-sm mb-xs">{t('chipCapabilities')}</div>
                <div className="badge-row">
                  {chipInfo.euiccInfo2?.rspCapability?.map((cap) => (
                    <span key={`rsp-${cap}`} className="badge badge-info mono">
                      RSP:{cap}
                    </span>
                  ))}
                  {chipInfo.euiccInfo2?.uiccCapability?.map((cap) => (
                    <span key={`uicc-${cap}`} className="badge badge-neutral mono">
                      {cap}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {availablePorts.length > 0 && (
              <div>
                <div className="muted-sm mb-xs">{t('chipPortsTitle')}</div>
                <div className="badge-row">
                  {availablePorts.map((pt) => (
                    <span
                      key={pt.portId}
                      className={`badge ${pt.active ? 'badge-success' : 'badge-neutral'} mono`}
                    >
                      Port {pt.portId} (Slot {pt.slotIndex})
                      {pt.enabledIccid ? ` -> ${pt.enabledIccid.slice(-6)}` : ''}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Main Sub-Navigation */}
      {selectedChannelId && (
        <section className="card stack-md">
          <div className="row-between wrap-gap border-bottom pb-sm">
            <div className="seg-tabs">
              <button
                type="button"
                className={`seg-tab ${subTab === 'profiles' ? 'active' : ''}`}
                onClick={() => setSubTab('profiles')}
              >
                <Smartphone size={15} />
                <span>
                  {t('euiccTabProfiles')} ({profiles.length})
                </span>
              </button>
              <button
                type="button"
                className={`seg-tab ${subTab === 'notifications' ? 'active' : ''}`}
                onClick={() => setSubTab('notifications')}
              >
                <Bell size={15} />
                <span>
                  {t('euiccTabNotifications')} ({notifications.length})
                </span>
              </button>
              <button
                type="button"
                className={`seg-tab ${subTab === 'diagnostics' ? 'active' : ''}`}
                onClick={() => setSubTab('diagnostics')}
              >
                <Activity size={15} />
                <span>{t('euiccTabDiagnostics')}</span>
              </button>
            </div>

            {subTab === 'profiles' && (
              <label className="checkbox-row text-sm">
                <input
                  type="checkbox"
                  checked={unfiltered}
                  onChange={(e) => setUnfiltered(e.target.checked)}
                />
                <span>{t('euiccShowUnfiltered')}</span>
              </label>
            )}
          </div>

          {/* SUB-TAB 1: PROFILES */}
          {subTab === 'profiles' && (
            <>
              {profiles.length === 0 ? (
                <div className="empty-state">{t('profileEmpty')}</div>
              ) : (
                <div className="profile-grid">
                  {profiles.map((prof) => {
                    const isEnabled = prof.profileState === 'enabled';
                    const isBusy = busyIccid === prof.iccid;
                    const isEditing = editingIccid === prof.iccid;
                    const title =
                      prof.profileNickname ||
                      prof.serviceProviderName ||
                      prof.profileName ||
                      prof.iccid;

                    return (
                      <div
                        key={prof.iccid}
                        className={`profile-card ${isEnabled ? 'enabled-card' : ''}`}
                      >
                        <div className="row-between align-start">
                          <div className="row-gap-sm">
                            {prof.icon ? (
                              <img
                                src={`data:image/${prof.iconType || 'png'};base64,${prof.icon}`}
                                alt=""
                                className="profile-avatar"
                              />
                            ) : (
                              <div className="profile-avatar-fallback">
                                {(prof.serviceProviderName || 'E').slice(0, 2).toUpperCase()}
                              </div>
                            )}
                            <div>
                              <div className="profile-title">{title}</div>
                              <div className="muted-sm">
                                {prof.serviceProviderName || '—'}
                                {prof.profileName ? ` · ${prof.profileName}` : ''}
                              </div>
                            </div>
                          </div>

                          <span
                            className={`badge ${
                              isEnabled ? 'badge-success' : 'badge-neutral'
                            }`}
                          >
                            {isEnabled ? t('profileEnabled') : t('profileDisabled')}
                          </span>
                        </div>

                        {/* Inline Nickname Editor */}
                        {isEditing ? (
                          <div className="stack-xs">
                            <div className="row-gap-xs">
                              <input
                                type="text"
                                className="text-input flex-1"
                                value={nicknameDraft}
                                onChange={(e) => setNicknameDraft(e.target.value)}
                                placeholder={t('profileNicknamePlaceholder')}
                                autoFocus
                              />
                              <button
                                type="button"
                                className="icon-btn"
                                onClick={() => void handleSaveNickname(prof.iccid)}
                                disabled={isBusy || utf8ByteLength(nicknameDraft) > 64}
                                title={t('save')}
                              >
                                <Check size={16} />
                              </button>
                              <button
                                type="button"
                                className="icon-btn"
                                onClick={() => setEditingIccid(null)}
                                title={t('cancel')}
                              >
                                <X size={16} />
                              </button>
                            </div>
                            <div
                              className={`text-xs ${
                                utf8ByteLength(nicknameDraft) > 64
                                  ? 'text-danger'
                                  : 'muted-sm'
                              }`}
                            >
                              {t('profileNicknameBytes', {
                                used: utf8ByteLength(nicknameDraft),
                              })}
                            </div>
                          </div>
                        ) : (
                          <div className="row-between">
                            <div className="row-gap-xs mono text-xs">
                              <span>ICCID: {prof.iccid}</span>
                              <button
                                type="button"
                                className="icon-btn-sm"
                                onClick={() => copyText(prof.iccid)}
                                title={t('copy')}
                              >
                                <Copy size={13} />
                              </button>
                            </div>
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() => {
                                setEditingIccid(prof.iccid);
                                setNicknameDraft(prof.profileNickname ?? '');
                              }}
                            >
                              <Edit3 size={13} />
                              <span>{t('profileEditNickname')}</span>
                            </button>
                          </div>
                        )}

                        <div className="badge-row">
                          <span className="badge badge-neutral">
                            {prof.profileClass === 'test'
                              ? t('profileClassTest')
                              : prof.profileClass === 'provisioning'
                                ? t('profileClassProvisioning')
                                : t('profileClassOperational')}
                          </span>
                          <span className="badge badge-neutral mono">Port {prof.portId}</span>
                          {prof.profileOwner?.mccMnc && (
                            <span className="badge badge-neutral mono">
                              PLMN {prof.profileOwner.mccMnc}
                            </span>
                          )}
                          {prof.policyRules.ppr1DisableDisallowed && (
                            <span className="badge badge-warn">{t('profilePpr1Badge')}</span>
                          )}
                          {prof.policyRules.ppr2DeleteDisallowed && (
                            <span className="badge badge-danger">{t('profilePpr2Badge')}</span>
                          )}
                          {prof.policyRules.ppr3DeleteOnDisable && (
                            <span className="badge badge-info">{t('profilePpr3Badge')}</span>
                          )}
                        </div>

                        <div className="row-end pt-xs border-top">
                          {isEnabled ? (
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => handleDisableClick(prof)}
                              disabled={isBusy}
                            >
                              <PowerOff size={14} />
                              <span>{t('profileDisable')}</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              onClick={() => handleEnableClick(prof)}
                              disabled={isBusy}
                            >
                              <Power size={14} />
                              <span>{t('profileEnable')}</span>
                            </button>
                          )}

                          <button
                            type="button"
                            className="btn btn-danger-outline btn-sm"
                            disabled={isEnabled || isBusy}
                            title={isEnabled ? t('profileDeleteDisabledHint') : t('profileDelete')}
                            onClick={() => handleDeleteProfile(prof)}
                          >
                            <Trash2 size={14} />
                            <span>{t('profileDelete')}</span>
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </>
          )}

          {/* SUB-TAB 2: NOTIFICATIONS */}
          {subTab === 'notifications' && (
            <div className="stack-md">
              <div className="row-between wrap-gap">
                <div className="row-gap-xs wrap-gap">
                  {(['all', 'install', 'enable', 'disable', 'delete'] as const).map((op) => (
                    <button
                      key={op}
                      type="button"
                      className={`chip-btn ${notifOpFilter === op ? 'active' : ''}`}
                      onClick={() => setNotifOpFilter(op)}
                    >
                      {op === 'all'
                        ? t('notifFilterAll')
                        : op === 'install'
                          ? t('notifOpInstall')
                          : op === 'enable'
                            ? t('notifOpEnable')
                            : op === 'disable'
                              ? t('notifOpDisable')
                              : t('notifOpDelete')}
                    </button>
                  ))}
                </div>

                <div className="row-gap-sm wrap-gap">
                  <label className="checkbox-row text-sm">
                    <input
                      type="checkbox"
                      checked={removeAfterSend}
                      onChange={(e) => setRemoveAfterSend(e.target.checked)}
                    />
                    <span>{t('notifRemoveAfter')}</span>
                  </label>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={notifications.length === 0 || processingNotif || loadingNotifs}
                    onClick={() => void handleProcessAllNotifs()}
                  >
                    <Download size={14} />
                    <span>{t('notifProcessAll')}</span>
                  </button>
                </div>
              </div>

              {notifications.length === 0 ? (
                <div className="empty-state">{t('notifEmpty')}</div>
              ) : (
                <div className="stack-xs">
                  {notifications.map((n) => (
                    <div key={n.seqNumber} className="subcard row-between wrap-gap">
                      <div>
                        <div className="row-gap-xs">
                          <span className="badge badge-neutral mono">#{n.seqNumber}</span>
                          <span className="badge badge-info uppercase">
                            {n.profileManagementOperation}
                          </span>
                          <span className="mono font-medium">{n.notificationAddress}</span>
                        </div>
                        {n.iccid && <div className="muted-sm mono mt-xs">ICCID: {n.iccid}</div>}
                      </div>

                      <div className="row-gap-xs">
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={processingNotif}
                          onClick={() => void handleProcessSingleNotif(n.seqNumber)}
                        >
                          {t('notifProcessSingle')}
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger-outline btn-sm"
                          disabled={processingNotif}
                          onClick={() => void handleDeleteNotif(n.seqNumber)}
                        >
                          <Trash2 size={14} />
                          <span>{t('notifDeleteSingle')}</span>
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* SUB-TAB 3: DIAGNOSTICS, APDU LOG, CUSTOM ISD-R AIDS, MEMORY RESET */}
          {subTab === 'diagnostics' && (
            <div className="stack-lg">
              {/* APDU Trace Log & Export */}
              <div className="subcard stack-sm">
                <div className="row-between wrap-gap">
                  <div className="section-subtitle">{t('diagApduTitle')}</div>
                  <div className="row-gap-xs wrap-gap">
                    <input
                      type="text"
                      className="text-input input-sm"
                      value={apduFilter}
                      onChange={(e) => setApduFilter(e.target.value)}
                      placeholder="SW / Tag / Hex…"
                    />
                    <select
                      className="select-input input-sm"
                      value={apduLimit}
                      onChange={(e) => setApduLimit(Number(e.target.value))}
                    >
                      <option value={50}>50</option>
                      <option value={200}>200</option>
                      <option value={500}>500</option>
                    </select>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => void loadDiagnostics()}
                      disabled={loadingApdu}
                    >
                      <RefreshCw size={14} className={loadingApdu ? 'spin' : ''} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => void handleExportDiagnostics()}
                    >
                      <FileJson size={14} />
                      <span>{t('diagExportBtn')}</span>
                    </button>
                  </div>
                </div>

                <div className="apdu-log-box">
                  {filteredApdu.length === 0 ? (
                    <div className="empty-state">{t('empty')}</div>
                  ) : (
                    filteredApdu.map((entry, idx) => {
                      const okSw = entry.sw.toUpperCase() === '9000';
                      return (
                        <div key={idx} className="apdu-entry">
                          <div className="row-between wrap-gap">
                            <div className="row-gap-xs">
                              <span className="muted-sm mono">
                                {formatDateTime(entry.timestamp)}
                              </span>
                              {entry.label && (
                                <span className="badge badge-neutral mono">{entry.label}</span>
                              )}
                            </div>
                            <div className="row-gap-xs">
                              <span className="muted-sm mono">{entry.durationMs}ms</span>
                              <span
                                className={`badge mono ${
                                  okSw ? 'badge-success' : 'badge-danger'
                                }`}
                              >
                                SW {entry.sw}
                              </span>
                            </div>
                          </div>
                          <div className="mono text-xs break-all mt-xs">
                            <span className="text-accent">TX:</span> {entry.commandHex}
                          </div>
                          <div className="mono text-xs break-all">
                            <span className="text-success">RX:</span> {entry.responseHex || '—'}
                          </div>
                          {entry.error && (
                            <div className="text-danger text-xs">{entry.error}</div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              {/* Custom ISD-R AID List Editor */}
              <div className="subcard stack-sm">
                <div className="row-between wrap-gap">
                  <div>
                    <div className="section-subtitle">{t('diagIsdrTitle')}</div>
                    <div className="muted-sm">{t('diagIsdrDesc')}</div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setIsdrText(STANDARD_GSMA_ISDR_AID)}
                  >
                    <RotateCcw size={14} />
                    <span>{t('diagIsdrResetDefault')}</span>
                  </button>
                </div>
                <textarea
                  className="text-input mono"
                  rows={3}
                  value={isdrText}
                  onChange={(e) => setIsdrText(e.target.value)}
                />
                <div className="row-end">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void handleSaveIsdr()}
                    disabled={savingIsdr}
                  >
                    <Save size={14} />
                    <span>{savingIsdr ? t('saving') : t('save')}</span>
                  </button>
                </div>
              </div>

              {/* Guarded eUICC Memory Reset */}
              <div className="subcard danger-zone stack-sm">
                <div className="row-gap-xs text-danger">
                  <AlertTriangle size={18} />
                  <strong className="section-subtitle">{t('diagResetTitle')}</strong>
                </div>
                <div className="muted-sm">{t('diagResetDesc')}</div>

                <div className="stack-xs">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={resetOperational}
                      onChange={(e) => setResetOperational(e.target.checked)}
                    />
                    <span>{t('diagResetOptOperational')}</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={resetTest}
                      onChange={(e) => setResetTest(e.target.checked)}
                    />
                    <span>{t('diagResetOptTest')}</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={resetDefaultDp}
                      onChange={(e) => setResetDefaultDp(e.target.checked)}
                    />
                    <span>{t('diagResetOptDefaultDp')}</span>
                  </label>
                </div>

                <div>
                  <label className="field-label">
                    {t('diagResetConfirmLabel', { eidTail: eidTailHint })}
                  </label>
                  <div className="row-gap-sm wrap-gap">
                    <input
                      type="text"
                      className="text-input mono flex-1"
                      value={confirmEidSuffix}
                      onChange={(e) => setConfirmEidSuffix(e.target.value)}
                      placeholder={eidTailHint}
                    />
                    <button
                      type="button"
                      className="btn btn-danger"
                      disabled={!canExecuteReset || resettingMemory}
                      onClick={() => void handleMemoryReset()}
                    >
                      <Trash2 size={15} />
                      <span>{t('diagResetExecuteBtn')}</span>
                    </button>
                  </div>
                </div>
              </div>
            </div>
          )}
        </section>
      )}

      {/* MEP Port Picker Modal */}
      {portPickerProfile && (
        <div className="modal-backdrop" onClick={() => setPortPickerProfile(null)}>
          <div className="modal-panel modal-sm" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{t('profileSelectPort')}</h3>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setPortPickerProfile(null)}
              >
                <X size={18} />
              </button>
            </div>
            <div className="modal-body stack-md">
              <div className="stack-xs">
                {availablePorts.map((pt) => (
                  <label key={pt.portId} className="radio-card">
                    <input
                      type="radio"
                      name="mepPort"
                      checked={selectedPortId === pt.portId}
                      onChange={() => setSelectedPortId(pt.portId)}
                    />
                    <span className="mono">
                      Port {pt.portId} (Slot {pt.slotIndex})
                    </span>
                  </label>
                ))}
              </div>
              <div className="row-end">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => setPortPickerProfile(null)}
                >
                  {t('cancel')}
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void executeEnable(portPickerProfile, selectedPortId)}
                >
                  {t('profileEnable')}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Force Disable Confirmation Modal */}
      {forceDisableTarget && (
        <div className="modal-backdrop" onClick={() => setForceDisableTarget(null)}>
          <div className="modal-panel modal-sm" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div className="row-gap-xs text-warn">
                <AlertTriangle size={18} />
                <h3>{t('profileForceDisableTitle')}</h3>
              </div>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setForceDisableTarget(null)}
              >
                <X size={18} />
              </button>
            </div>
            <div className="modal-body stack-md">
              <p className="muted-sm">{t('profileForceDisableDesc')}</p>
              <div className="row-end">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => setForceDisableTarget(null)}
                >
                  {t('cancel')}
                </button>
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => void executeDisable(forceDisableTarget, true)}
                >
                  {t('profileForceDisableConfirm')}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      <ConfirmModal
        open={deleteProfileTarget !== null}
        variant="danger"
        title={t('profileDelete')}
        message={(() => {
          if (!deleteProfileTarget) return '';
          const displayName =
            deleteProfileTarget.profileNickname ||
            deleteProfileTarget.serviceProviderName ||
            deleteProfileTarget.profileName ||
            deleteProfileTarget.iccid;
          const base = t('profileConfirmDelete', {
            name: displayName,
            iccid: deleteProfileTarget.iccid,
          });
          return deleteProfileTarget.policyRules.ppr2DeleteDisallowed
            ? `${t('profilePpr2DeleteWarn')}\n\n${base}`
            : base;
        })()}
        confirmLabel={t('profileDelete')}
        busy={deleteProfileTarget !== null && busyIccid === deleteProfileTarget.iccid}
        onConfirm={() => void executeDeleteProfile()}
        onCancel={() => setDeleteProfileTarget(null)}
      />

      <CompatibilityModal
        open={compatOpen}
        loading={compatLoading}
        reports={compatReports}
        onRefresh={() => void handleOpenCompat()}
        onClose={() => setCompatOpen(false)}
      />

      <DownloadWizardModal
        open={wizardOpen}
        channelId={selectedChannelId}
        defaultSmds={chipInfo?.rootDsAddress}
        onClose={() => setWizardOpen(false)}
        onInstalled={() => {
          if (selectedChannelId) void loadChannelData(selectedChannelId, unfiltered);
        }}
      />
    </div>
  );
};
