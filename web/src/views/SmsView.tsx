import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  BellRing,
  CheckCheck,
  Inbox,
  Loader2,
  Mail,
  MailOpen,
  MessageSquare,
  Plus,
  RefreshCw,
  Search,
  Send,
  Smartphone,
  Trash2,
  X,
} from 'lucide-react';
import { api, computeLocalSegments } from '../api/client';
import { realtime } from '../api/realtime';
import { useI18n } from '../i18n/translations';
import type {
  SIMSubscription,
  SMSBox,
  SMSConversation,
  SMSMessage,
  SMSSegmentInfo,
  WeComPushStatus,
} from '../types/domain';
import { formatDateTime } from '../utils/qrDecoder';
import {
  formatSimLabel,
  getSelectableSims,
  resolvePreferredActiveSubId,
} from '../utils/simFormat';
import { ConfirmModal } from '../components/ConfirmModal';
import { useToast } from '../components/ToastHost';

const SYSTEM_BOXES: SMSBox[] = ['all', 'inbox', 'sent', 'draft', 'outbox', 'failed', 'queued'];

interface PendingSmsItem {
  tempId: string;
  threadId: number;
  address: string;
  body: string;
  subId: number;
  createdAt: number;
}

function normalizePhoneMatch(addr: string): string {
  return addr.replace(/[\s\-()]/g, '').toLowerCase();
}

interface SmsComposerProps {
  sims: SIMSubscription[];
  defaultSubId?: number;
  fixedRecipient?: string;
  onSent: (msg: SMSMessage) => void;
}

const SmsComposer: React.FC<SmsComposerProps> = ({
  sims,
  defaultSubId,
  fixedRecipient,
  onSent,
}) => {
  const { t } = useI18n();
  const { pushToast } = useToast();

  const selectableSims = useMemo(() => getSelectableSims(sims), [sims]);

  const [to, setTo] = useState(fixedRecipient ?? '');
  const [subId, setSubId] = useState<number | ''>(() =>
    resolvePreferredActiveSubId(sims, defaultSubId)
  );
  const [deliveryReport, setDeliveryReport] = useState(false);
  const [body, setBody] = useState('');
  const [segInfo, setSegInfo] = useState<SMSSegmentInfo>(() => computeLocalSegments(''));
  const [sending, setSending] = useState(false);

  useEffect(() => {
    if (fixedRecipient !== undefined) {
      setTo(fixedRecipient);
    }
  }, [fixedRecipient]);

  // Adopt thread/filter defaultSubId ONLY if it is currently active; never keep an inactive SIM selected
  useEffect(() => {
    setSubId(resolvePreferredActiveSubId(sims, defaultSubId));
  }, [sims, defaultSubId]);

  // Instant local segment calculation + debounced server verification
  useEffect(() => {
    setSegInfo(computeLocalSegments(body));
    if (!body) return;
    const timer = window.setTimeout(async () => {
      try {
        const remote = await api.previewSmsSegments(body);
        setSegInfo(remote);
      } catch {
        // local fallback already displayed
      }
    }, 300);
    return () => window.clearTimeout(timer);
  }, [body]);

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetTo = (fixedRecipient ?? to).trim();
    if (!targetTo || !body.trim() || sending) return;

    setSending(true);
    try {
      const msg = await api.sendSms({
        to: targetTo,
        body,
        subId: subId !== '' ? Number(subId) : undefined,
        requestDeliveryReport: deliveryReport,
      });
      setBody('');
      if (msg.box === 'queued' || msg.box === 'outbox' || msg.id === 0) {
        pushToast({ kind: 'info', title: t('smsQueuedToast'), detail: targetTo });
      } else if (msg.box === 'failed') {
        pushToast({ kind: 'error', title: t('smsFailedToast'), detail: targetTo });
      } else {
        pushToast({ kind: 'success', title: t('smsSentToast'), detail: targetTo });
      }
      onSent(msg);
    } catch (err) {
      pushToast({
        kind: 'error',
        title: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setSending(false);
    }
  };

  return (
    <form onSubmit={handleSend} className="composer-box stack-sm">
      {fixedRecipient === undefined && (
        <div className="form-grid-2">
          <div>
            <label className="field-label">{t('smsRecipientLabel')}</label>
            <input
              type="text"
              className="text-input mono"
              value={to}
              onChange={(e) => setTo(e.target.value)}
              placeholder={t('smsRecipientPlaceholder')}
              required
            />
          </div>
          <div>
            <label className="field-label">{t('smsSimSelectLabel')}</label>
            <select
              className="select-input"
              value={subId}
              onChange={(e) => setSubId(e.target.value ? Number(e.target.value) : '')}
            >
              {selectableSims.length === 0 && <option value="">Default SIM</option>}
              {selectableSims.map((s) => (
                <option key={s.subId} value={s.subId}>
                  {formatSimLabel(s, t('simInactiveLabel'), true)}
                </option>
              ))}
            </select>
          </div>
        </div>
      )}

      {fixedRecipient !== undefined && selectableSims.length > 0 && (
        <div className="row-between wrap-gap">
          <select
            className="select-input input-sm"
            value={subId}
            onChange={(e) => setSubId(e.target.value ? Number(e.target.value) : '')}
          >
            {selectableSims.map((s) => (
              <option key={s.subId} value={s.subId}>
                {formatSimLabel(s, t('simInactiveLabel'), true)}
              </option>
            ))}
          </select>

          <label className="checkbox-row text-xs">
            <input
              type="checkbox"
              checked={deliveryReport}
              onChange={(e) => setDeliveryReport(e.target.checked)}
            />
            <span>{t('smsDeliveryReport')}</span>
          </label>
        </div>
      )}

      {fixedRecipient === undefined && (
        <label className="checkbox-row text-xs">
          <input
            type="checkbox"
            checked={deliveryReport}
            onChange={(e) => setDeliveryReport(e.target.checked)}
          />
          <span>{t('smsDeliveryReport')}</span>
        </label>
      )}

      <textarea
        className="text-input"
        rows={fixedRecipient !== undefined ? 2 : 4}
        value={body}
        onChange={(e) => setBody(e.target.value)}
        placeholder={t('smsBodyPlaceholder')}
      />

      <div className="row-between wrap-gap">
        <span
          className={`badge mono ${
            segInfo.encoding === 'UCS2' ? 'badge-warn' : 'badge-neutral'
          }`}
        >
          {t('smsSegmentIndicator', {
            enc: segInfo.encoding,
            chars: segInfo.charCount,
            segs: segInfo.segmentCount,
            rem: segInfo.remaining,
          })}
        </span>

        <button
          type="submit"
          className="btn btn-primary btn-sm"
          disabled={sending || !(fixedRecipient ?? to).trim() || !body.trim()}
        >
          <Send size={14} />
          <span>{sending ? t('smsSending') : t('smsSendBtn')}</span>
        </button>
      </div>
    </form>
  );
};

interface SmsViewProps {
  onOpenSystemSettings?: () => void;
}

export const SmsView: React.FC<SmsViewProps> = ({ onOpenSystemSettings }) => {
  const { t } = useI18n();
  const { pushToast } = useToast();

  const [sims, setSims] = useState<SIMSubscription[]>([]);
  const [wecomStatus, setWecomStatus] = useState<WeComPushStatus | null>(null);
  const [simFilter, setSimFilter] = useState<number | undefined>(undefined);
  const [viewMode, setViewMode] = useState<'threads' | 'boxes'>('threads');

  const activeSims = useMemo(
    () =>
      sims
        .filter((s) => s.isActive)
        .sort((a, b) => {
          const aSlot = a.slotIndex >= 0 ? a.slotIndex : 999;
          const bSlot = b.slotIndex >= 0 ? b.slotIndex : 999;
          return aSlot - bSlot || a.subId - b.subId;
        }),
    [sims]
  );

  const inactiveSims = useMemo(
    () => sims.filter((s) => !s.isActive).sort((a, b) => b.subId - a.subId),
    [sims]
  );

  // Threads state
  const [threadQuery, setThreadQuery] = useState('');
  const [conversations, setConversations] = useState<SMSConversation[]>([]);
  const [selectedThread, setSelectedThread] = useState<SMSConversation | null>(null);
  const [threadMessages, setThreadMessages] = useState<SMSMessage[]>([]);
  const [loadingThreads, setLoadingThreads] = useState(false);

  // System box state
  const [activeBox, setActiveBox] = useState<SMSBox>('all');
  const [boxQuery, setBoxQuery] = useState('');
  const [readFilter, setReadFilter] = useState<'all' | 'unread' | 'read'>('all');
  const [boxMessages, setBoxMessages] = useState<SMSMessage[]>([]);
  const [boxTotal, setBoxTotal] = useState(0);
  const [boxOffset, setBoxOffset] = useState(0);
  const boxLimit = 30;

  // Compose & Delete Confirm modals + Optimistic pending outbound messages
  const [composeModalOpen, setComposeModalOpen] = useState(false);
  const [deleteThreadTarget, setDeleteThreadTarget] = useState<SMSConversation | null>(null);
  const [deletingThread, setDeletingThread] = useState(false);
  const [pendingOutbound, setPendingOutbound] = useState<PendingSmsItem[]>([]);
  const pendingOutboundRef = useRef<PendingSmsItem[]>([]);
  pendingOutboundRef.current = pendingOutbound;

  const loadSims = useCallback(async () => {
    try {
      const list = await api.listSmsSims();
      setSims(list);
    } catch {
      // non-fatal
    }
  }, []);

  const loadWecomStatus = useCallback(async () => {
    try {
      const st = await api.getWeComPushStatus();
      setWecomStatus(st);
    } catch {
      // non-fatal
    }
  }, []);

  const loadConversations = useCallback(async () => {
    setLoadingThreads(true);
    try {
      const page = await api.listConversations({
        q: threadQuery.trim() || undefined,
        subId: simFilter,
        limit: 100,
        offset: 0,
      });
      setConversations(page.items);
      setSelectedThread((prev) => {
        if (!prev) return page.items[0] ?? null;
        return page.items.find((c) => c.threadId === prev.threadId) ?? page.items[0] ?? null;
      });
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setLoadingThreads(false);
    }
  }, [threadQuery, simFilter, pushToast]);

  const loadThreadDetail = useCallback(
    async (threadId: number) => {
      if (threadId <= 0) return;
      try {
        const page = await api.getThreadMessages(threadId, 200, 0);
        setThreadMessages(page.items);
        // Prune optimistic pending bubbles once the persisted row appears in mmssms.db
        setPendingOutbound((prev) => {
          if (prev.length === 0) return prev;
          const now = Date.now();
          return prev.filter((p) => {
            if (now - p.createdAt > 90_000) return false;
            const matchedPersisted = page.items.some(
              (m) =>
                m.box !== 'inbox' &&
                m.type !== 1 &&
                m.body === p.body &&
                m.date >= p.createdAt - 15_000 &&
                (p.threadId === 0 || m.threadId === p.threadId)
            );
            return !matchedPersisted;
          });
        });
      } catch (err) {
        pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
      }
    },
    [pushToast]
  );

  const loadBoxMessages = useCallback(async () => {
    setLoadingThreads(true);
    try {
      const page = await api.listMessages({
        box: activeBox,
        subId: simFilter,
        read: readFilter === 'all' ? undefined : readFilter === 'read',
        q: boxQuery.trim() || undefined,
        limit: boxLimit,
        offset: boxOffset,
      });
      setBoxMessages(page.items);
      setBoxTotal(page.total);
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setLoadingThreads(false);
    }
  }, [activeBox, simFilter, readFilter, boxQuery, boxOffset, pushToast]);

  useEffect(() => {
    void loadSims();
    void loadWecomStatus();
  }, [loadSims, loadWecomStatus]);

  useEffect(() => {
    if (viewMode === 'threads') {
      const timer = window.setTimeout(() => void loadConversations(), 180);
      return () => window.clearTimeout(timer);
    } else {
      const timer = window.setTimeout(() => void loadBoxMessages(), 180);
      return () => window.clearTimeout(timer);
    }
  }, [viewMode, loadConversations, loadBoxMessages]);

  useEffect(() => {
    if (selectedThread) {
      void loadThreadDetail(selectedThread.threadId);
    } else {
      setThreadMessages([]);
    }
  }, [selectedThread, loadThreadDetail]);

  // Realtime SMS updates
  useEffect(() => {
    return realtime.onEvent((evt) => {
      if (evt.topic === 'sms.received') {
        if (viewMode === 'threads') {
          void loadConversations();
          if (selectedThread) void loadThreadDetail(selectedThread.threadId);
        } else {
          void loadBoxMessages();
        }
      } else if (evt.topic === 'sms.status') {
        const d = (evt.data ?? {}) as {
          status?: string;
          threadId?: number;
          errorCode?: number;
          message?: string;
        };
        const st = String(d.status ?? '').toLowerCase();

        if (st === 'failed') {
          pushToast({
            kind: 'error',
            title: t('smsFailedToast'),
            detail: d.message || (d.errorCode ? `Error ${d.errorCode}` : undefined),
          });
          setPendingOutbound((prev) =>
            d.threadId && d.threadId > 0
              ? prev.filter((p) => p.threadId !== d.threadId && p.threadId !== 0)
              : []
          );
        } else if (st === 'sent' || st === 'delivered') {
          const hadPending =
            pendingOutboundRef.current.length > 0 &&
            (!d.threadId ||
              d.threadId <= 0 ||
              pendingOutboundRef.current.some(
                (p) => p.threadId === d.threadId || p.threadId === 0
              ));
          if (hadPending) {
            pushToast({ kind: 'success', title: t('smsSentToast') });
            setPendingOutbound((prev) =>
              d.threadId && d.threadId > 0
                ? prev.filter((p) => p.threadId !== d.threadId && p.threadId !== 0)
                : []
            );
          }
        }

        if (st === 'sent' || st === 'delivered' || st === 'failed' || st === 'queued') {
          if (viewMode === 'threads') {
            void loadConversations();
            if (selectedThread) void loadThreadDetail(selectedThread.threadId);
          } else {
            void loadBoxMessages();
          }
        }
      }
    });
  }, [viewMode, selectedThread, loadConversations, loadThreadDetail, loadBoxMessages, pushToast, t]);

  const recordPendingIfQueued = useCallback(
    (msg: SMSMessage, fallbackThreadId?: number) => {
      if (msg.box === 'queued' || msg.box === 'outbox' || msg.id === 0) {
        setPendingOutbound((prev) => [
          ...prev,
          {
            tempId: `pending_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
            threadId: msg.threadId > 0 ? msg.threadId : (fallbackThreadId ?? 0),
            address: msg.address,
            body: msg.body,
            subId: msg.subId,
            createdAt: msg.date > 0 ? msg.date : Date.now(),
          },
        ]);
      }
    },
    []
  );

  const handleToggleThreadRead = async (conv: SMSConversation, read: boolean) => {
    try {
      await api.markThreadRead(conv.threadId, read);
      await loadConversations();
      if (selectedThread?.threadId === conv.threadId) {
        await loadThreadDetail(conv.threadId);
      }
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleDeleteThread = (conv: SMSConversation) => {
    setDeleteThreadTarget(conv);
  };

  const executeDeleteThread = async () => {
    if (!deleteThreadTarget || deletingThread) return;
    const conv = deleteThreadTarget;
    setDeletingThread(true);
    try {
      await api.deleteThread(conv.threadId);
      setDeleteThreadTarget(null);
      if (selectedThread?.threadId === conv.threadId) {
        setSelectedThread(null);
        setThreadMessages([]);
      }
      pushToast({
        kind: 'success',
        title: t('smsThreadDeletedToast'),
        detail: conv.contactName || conv.address,
      });
      await loadConversations();
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    } finally {
      setDeletingThread(false);
    }
  };

  const handleToggleMsgRead = async (msg: SMSMessage) => {
    try {
      await api.markMessageRead(msg.id, !msg.read);
      if (viewMode === 'threads' && selectedThread) {
        await loadThreadDetail(selectedThread.threadId);
        await loadConversations();
      } else {
        await loadBoxMessages();
      }
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleDeleteMsg = async (msg: SMSMessage) => {
    try {
      await api.deleteMessage(msg.id);
      if (viewMode === 'threads' && selectedThread) {
        await loadThreadDetail(selectedThread.threadId);
        await loadConversations();
      } else {
        await loadBoxMessages();
      }
    } catch (err) {
      pushToast({ kind: 'error', title: err instanceof Error ? err.message : String(err) });
    }
  };

  const boxLabel = (b: SMSBox): string => {
    switch (b) {
      case 'all':
        return t('smsBoxAll');
      case 'inbox':
        return t('smsBoxInbox');
      case 'sent':
        return t('smsBoxSent');
      case 'draft':
        return t('smsBoxDraft');
      case 'outbox':
        return t('smsBoxOutbox');
      case 'failed':
        return t('smsBoxFailed');
      case 'queued':
        return t('smsBoxQueued');
    }
  };

  return (
    <div className="stack-lg">
      {/* SIM Filter & Action Bar */}
      <section className="card stack-sm">
        <div className="row-between wrap-gap">
          <div className="row-gap-xs wrap-gap">
            <button
              type="button"
              className={`chip-btn ${simFilter === undefined ? 'active' : ''}`}
              onClick={() => setSimFilter(undefined)}
            >
              <Smartphone size={14} />
              <span>{t('allSims')}</span>
            </button>
            {activeSims.map((sim) => (
              <button
                key={sim.subId}
                type="button"
                className={`chip-btn ${simFilter === sim.subId ? 'active' : ''}`}
                onClick={() => setSimFilter(sim.subId)}
              >
                <span className="status-dot online" />
                <span>{formatSimLabel(sim, t('simInactiveLabel'), false)}</span>
                {sim.isEmbedded && <span className="badge badge-info">eSIM</span>}
              </button>
            ))}
            {inactiveSims.length > 0 && (
              <select
                className="select-input input-sm"
                aria-label={t('smsHistoricalSims', { count: inactiveSims.length })}
                value={
                  inactiveSims.some((s) => s.subId === simFilter) ? String(simFilter) : ''
                }
                onChange={(e) =>
                  setSimFilter(e.target.value ? Number(e.target.value) : undefined)
                }
              >
                <option value="">
                  {t('smsHistoricalSims', { count: inactiveSims.length })}
                </option>
                {inactiveSims.map((sim) => (
                  <option key={sim.subId} value={sim.subId}>
                    {formatSimLabel(sim, t('simInactiveLabel'), true)}
                  </option>
                ))}
              </select>
            )}
          </div>

          <div className="row-gap-xs wrap-gap">
            <button
              type="button"
              className={`chip-btn ${wecomStatus?.enabled ? 'active' : ''}`}
              onClick={() => {
                if (onOpenSystemSettings) {
                  onOpenSystemSettings();
                } else {
                  void loadWecomStatus();
                }
              }}
              title={
                wecomStatus
                  ? `${t('wecomStatusSent', { count: wecomStatus.sentCount })} / ${t('wecomStatusFailed', { count: wecomStatus.failedCount })}`
                  : t('wecomTitle')
              }
            >
              <BellRing size={13} />
              <span>{wecomStatus?.enabled ? t('wecomStatusOn') : t('wecomStatusOff')}</span>
            </button>

            <div className="seg-tabs">
              <button
                type="button"
                className={`seg-tab ${viewMode === 'threads' ? 'active' : ''}`}
                onClick={() => setViewMode('threads')}
              >
                <MessageSquare size={14} />
                <span>{t('smsModeThreads')}</span>
              </button>
              <button
                type="button"
                className={`seg-tab ${viewMode === 'boxes' ? 'active' : ''}`}
                onClick={() => setViewMode('boxes')}
              >
                <Inbox size={14} />
                <span>{t('smsModeBoxes')}</span>
              </button>
            </div>

            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() =>
                viewMode === 'threads' ? void loadConversations() : void loadBoxMessages()
              }
            >
              <RefreshCw size={14} className={loadingThreads ? 'spin' : ''} />
            </button>

            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setComposeModalOpen(true)}
            >
              <Plus size={15} />
              <span>{t('smsNewBtn')}</span>
            </button>
          </div>
        </div>
      </section>

      {/* Master-Detail Conversations View */}
      {viewMode === 'threads' ? (
        <div className="sms-master-detail">
          {/* Left: Thread List */}
          <div className="card sms-thread-list stack-sm">
            <div className="input-with-icon">
              <Search size={15} className="input-icon" />
              <input
                type="text"
                className="text-input"
                value={threadQuery}
                onChange={(e) => setThreadQuery(e.target.value)}
                placeholder={t('smsSearchThreads')}
              />
            </div>

            <div className="thread-scroll">
              {conversations.length === 0 ? (
                <div className="empty-state">{t('empty')}</div>
              ) : (
                conversations.map((conv) => {
                  const active = selectedThread?.threadId === conv.threadId;
                  return (
                    <div
                      key={conv.threadId}
                      className={`thread-item ${active ? 'active' : ''}`}
                      onClick={() => setSelectedThread(conv)}
                    >
                      <div className="row-between">
                        <strong className="truncate">
                          {conv.contactName || conv.address}
                        </strong>
                        <div className="row-gap-xs">
                          {conv.unreadCount > 0 && (
                            <span className="badge badge-primary">{conv.unreadCount}</span>
                          )}
                          <span className="muted-xs">{formatDateTime(conv.date)}</span>
                        </div>
                      </div>
                      <div className="muted-sm truncate mt-xs">{conv.snippet}</div>
                      <div
                        className="row-between mt-xs"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <span className="badge badge-neutral mono">subId #{conv.subId}</span>
                        <div className="row-gap-xs">
                          <button
                            type="button"
                            className="icon-btn-sm"
                            title={conv.unreadCount > 0 ? t('smsMarkRead') : t('smsMarkUnread')}
                            onClick={() =>
                              void handleToggleThreadRead(conv, conv.unreadCount > 0)
                            }
                          >
                            <CheckCheck size={14} />
                          </button>
                          <button
                            type="button"
                            className="icon-btn-sm text-danger"
                            title={t('smsDeleteThread')}
                            onClick={() => handleDeleteThread(conv)}
                          >
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Right: Chat Timeline + Reply Composer */}
          <div className="card sms-chat-pane">
            {!selectedThread ? (
              <div className="empty-state">{t('smsSelectThreadHint')}</div>
            ) : (
              <>
                <div className="chat-header row-between border-bottom pb-sm">
                  <div>
                    <h3 className="card-title">
                      {selectedThread.contactName || selectedThread.address}
                    </h3>
                    <span className="muted-sm mono">{selectedThread.address}</span>
                  </div>
                  <div className="row-gap-xs">
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      onClick={() =>
                        void handleToggleThreadRead(
                          selectedThread,
                          selectedThread.unreadCount > 0
                        )
                      }
                    >
                      {selectedThread.unreadCount > 0 ? t('smsMarkRead') : t('smsMarkUnread')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger-outline btn-xs"
                      onClick={() => handleDeleteThread(selectedThread)}
                    >
                      <Trash2 size={13} />
                      <span>{t('smsDeleteThread')}</span>
                    </button>
                  </div>
                </div>

                <div className="chat-messages">
                  {threadMessages.map((m) => {
                    const isInbound = m.box === 'inbox' || m.type === 1;
                    return (
                      <div
                        key={m.id}
                        className={`chat-bubble-row ${isInbound ? 'inbound' : 'outbound'}`}
                      >
                        <div className={`chat-bubble ${isInbound ? 'in' : 'out'}`}>
                          <div className="chat-text">{m.body}</div>
                          <div className="chat-meta row-between gap-sm">
                            <span>
                              {formatDateTime(m.date)} · SIM #{m.subId}
                              {!isInbound && ` · ${m.box}`}
                            </span>
                            <div className="row-gap-xs">
                              <button
                                type="button"
                                className="icon-btn-sm"
                                title={m.read ? t('smsMarkUnread') : t('smsMarkRead')}
                                onClick={() => void handleToggleMsgRead(m)}
                              >
                                {m.read ? <MailOpen size={13} /> : <Mail size={13} />}
                              </button>
                              <button
                                type="button"
                                className="icon-btn-sm text-danger"
                                title={t('delete')}
                                onClick={() => void handleDeleteMsg(m)}
                              >
                                <Trash2 size={13} />
                              </button>
                            </div>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                  {pendingOutbound
                    .filter(
                      (p) =>
                        (p.threadId > 0 && p.threadId === selectedThread.threadId) ||
                        normalizePhoneMatch(p.address) ===
                          normalizePhoneMatch(selectedThread.address)
                    )
                    .map((p) => (
                      <div key={p.tempId} className="chat-bubble-row outbound">
                        <div className="chat-bubble out pending">
                          <div className="chat-text">{p.body}</div>
                          <div className="chat-meta row-between gap-sm">
                            <span className="row-gap-xs">
                              <Loader2 size={12} className="spin" />
                              <span>
                                {t('smsSendingBadge')} · SIM #{p.subId}
                              </span>
                            </span>
                          </div>
                        </div>
                      </div>
                    ))}
                </div>

                <div className="border-top pt-sm">
                  <SmsComposer
                    sims={sims}
                    defaultSubId={selectedThread.subId}
                    fixedRecipient={selectedThread.address}
                    onSent={(msg) => {
                      recordPendingIfQueued(msg, selectedThread.threadId);
                      void loadThreadDetail(selectedThread.threadId);
                      void loadConversations();
                    }}
                  />
                </div>
              </>
            )}
          </div>
        </div>
      ) : (
        /* System Boxes View */
        <section className="card stack-md">
          <div className="row-between wrap-gap">
            <div className="row-gap-xs wrap-gap">
              {SYSTEM_BOXES.map((b) => (
                <button
                  key={b}
                  type="button"
                  className={`chip-btn ${activeBox === b ? 'active' : ''}`}
                  onClick={() => {
                    setBoxOffset(0);
                    setActiveBox(b);
                  }}
                >
                  {boxLabel(b)}
                </button>
              ))}
            </div>

            <div className="row-gap-xs wrap-gap">
              <select
                className="select-input input-sm"
                value={readFilter}
                onChange={(e) => {
                  setBoxOffset(0);
                  setReadFilter(e.target.value as 'all' | 'unread' | 'read');
                }}
              >
                <option value="all">{t('callFilterAll')}</option>
                <option value="unread">{t('smsMarkUnread')}</option>
                <option value="read">{t('smsMarkRead')}</option>
              </select>
              <input
                type="text"
                className="text-input input-sm"
                value={boxQuery}
                onChange={(e) => {
                  setBoxOffset(0);
                  setBoxQuery(e.target.value);
                }}
                placeholder={t('smsSearchThreads')}
              />
            </div>
          </div>

          {boxMessages.length === 0 ? (
            <div className="empty-state">{t('empty')}</div>
          ) : (
            <div className="stack-xs">
              {boxMessages.map((msg) => (
                <div key={msg.id} className="subcard row-between align-start wrap-gap">
                  <div className="flex-1">
                    <div className="row-gap-xs wrap-gap">
                      <strong className="mono">{msg.address}</strong>
                      <span className="badge badge-neutral uppercase">{msg.box}</span>
                      <span className="badge badge-neutral mono">SIM #{msg.subId}</span>
                      {!msg.read && <span className="badge badge-primary">NEW</span>}
                      <span className="muted-sm">{formatDateTime(msg.date)}</span>
                    </div>
                    <div className="mt-xs pre-wrap">{msg.body}</div>
                  </div>
                  <div className="row-gap-xs">
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      onClick={() => void handleToggleMsgRead(msg)}
                    >
                      {msg.read ? t('smsMarkUnread') : t('smsMarkRead')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger-outline btn-xs"
                      onClick={() => void handleDeleteMsg(msg)}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {boxTotal > boxLimit && (
            <div className="row-between pt-xs">
              <span className="muted-sm">
                {boxOffset + 1}–{Math.min(boxTotal, boxOffset + boxMessages.length)} / {boxTotal}
              </span>
              <div className="row-gap-xs">
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  disabled={boxOffset === 0}
                  onClick={() => setBoxOffset((o) => Math.max(0, o - boxLimit))}
                >
                  {t('prevPage')}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  disabled={boxOffset + boxLimit >= boxTotal}
                  onClick={() => setBoxOffset((o) => o + boxLimit)}
                >
                  {t('nextPage')}
                </button>
              </div>
            </div>
          )}
        </section>
      )}

      {/* New SMS Modal */}
      {composeModalOpen && (
        <div className="modal-backdrop" onClick={() => setComposeModalOpen(false)}>
          <div className="modal-panel modal-md" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{t('smsNewBtn')}</h3>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setComposeModalOpen(false)}
              >
                <X size={18} />
              </button>
            </div>
            <div className="modal-body">
              <SmsComposer
                sims={sims}
                defaultSubId={simFilter}
                onSent={(msg) => {
                  setComposeModalOpen(false);
                  recordPendingIfQueued(msg);
                  void loadConversations();
                  void loadBoxMessages();
                  if (msg.threadId > 0) {
                    setSelectedThread({
                      threadId: msg.threadId,
                      address: msg.address,
                      snippet: msg.body,
                      date: msg.date,
                      messageCount: 1,
                      unreadCount: 0,
                      subId: msg.subId,
                    });
                  }
                }}
              />
            </div>
          </div>
        </div>
      )}
      {/* Delete Thread Confirmation Modal */}
      <ConfirmModal
        open={deleteThreadTarget !== null}
        variant="danger"
        title={t('smsDeleteThread')}
        message={
          deleteThreadTarget
            ? t('smsConfirmDeleteThread', {
                addr: deleteThreadTarget.contactName || deleteThreadTarget.address,
              })
            : ''
        }
        confirmLabel={t('delete')}
        busy={deletingThread}
        onConfirm={() => void executeDeleteThread()}
        onCancel={() => setDeleteThreadTarget(null)}
      />
    </div>
  );
};
