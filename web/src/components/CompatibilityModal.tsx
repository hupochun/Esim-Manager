import React from 'react';
import { CheckCircle2, RefreshCw, ShieldAlert, X, XCircle } from 'lucide-react';
import { useI18n } from '../i18n/translations';
import type { CompatibilityReport } from '../types/domain';

interface CompatibilityModalProps {
  open: boolean;
  loading: boolean;
  reports: CompatibilityReport[];
  onRefresh: () => void;
  onClose: () => void;
}

export const CompatibilityModal: React.FC<CompatibilityModalProps> = ({
  open,
  loading,
  reports,
  onRefresh,
  onClose,
}) => {
  const { t } = useI18n();
  if (!open) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-panel modal-lg" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div className="row-gap-sm">
            <ShieldAlert size={20} className="accent-icon" />
            <h3>{t('compatModalTitle')}</h3>
          </div>
          <div className="row-gap-xs">
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={onRefresh}
              disabled={loading}
            >
              <RefreshCw size={15} className={loading ? 'spin' : ''} />
              <span>{t('refresh')}</span>
            </button>
            <button type="button" className="icon-btn" onClick={onClose} aria-label={t('close')}>
              <X size={18} />
            </button>
          </div>
        </div>

        <div className="modal-body">
          {loading && reports.length === 0 ? (
            <div className="empty-state">{t('loading')}</div>
          ) : reports.length === 0 ? (
            <div className="empty-state">{t('empty')}</div>
          ) : (
            <div className="stack-md">
              {reports.map((rep, idx) => (
                <div key={`${rep.driver}-${rep.target}-${idx}`} className="subcard">
                  <div className="row-between wrap-gap">
                    <div>
                      <div className="row-gap-xs">
                        <strong>{rep.target || rep.channelId || rep.driver}</strong>
                        <span className="badge badge-neutral mono">{rep.driver}</span>
                      </div>
                      {rep.eid && (
                        <div className="muted-sm mono">EID: {rep.eid}</div>
                      )}
                      {rep.atr && (
                        <div className="muted-sm mono">ATR: {rep.atr}</div>
                      )}
                    </div>
                    <span
                      className={`badge ${
                        rep.supported && rep.available ? 'badge-success' : 'badge-warn'
                      }`}
                    >
                      {rep.supported && rep.available
                        ? t('compatSupported')
                        : t('compatUnsupported')}
                    </span>
                  </div>

                  {rep.reason && <div className="muted-sm mt-xs">{rep.reason}</div>}

                  {rep.checks && rep.checks.length > 0 && (
                    <div className="checks-grid mt-sm">
                      {rep.checks.map((chk, cIdx) => (
                        <div key={cIdx} className="check-row">
                          {chk.passed ? (
                            <CheckCircle2 size={15} className="text-success" />
                          ) : (
                            <XCircle size={15} className="text-danger" />
                          )}
                          <span className="check-name">{chk.name}</span>
                          {chk.detail && <span className="muted-sm">— {chk.detail}</span>}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
