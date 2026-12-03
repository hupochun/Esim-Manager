import React, { useEffect } from 'react';
import { AlertTriangle, X } from 'lucide-react';
import { useI18n } from '../i18n/translations';

export interface ConfirmModalProps {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: 'danger' | 'primary';
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export const ConfirmModal: React.FC<ConfirmModalProps> = ({
  open,
  title,
  message,
  confirmLabel,
  cancelLabel,
  variant = 'primary',
  busy = false,
  onConfirm,
  onCancel,
}) => {
  const { t } = useI18n();

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) {
        onCancel();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, busy, onCancel]);

  if (!open) return null;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-modal-title"
      onClick={() => {
        if (!busy) onCancel();
      }}
    >
      <div className="modal-panel modal-sm" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div className={`row-gap-xs ${variant === 'danger' ? 'text-danger' : ''}`}>
            {variant === 'danger' && <AlertTriangle size={18} />}
            <h3 id="confirm-modal-title">{title}</h3>
          </div>
          <button
            type="button"
            className="icon-btn"
            aria-label={t('close')}
            disabled={busy}
            onClick={onCancel}
          >
            <X size={18} />
          </button>
        </div>

        <div className="modal-body stack-md">
          <p className="muted-sm pre-wrap">{message}</p>
          <div className="row-end">
            <button
              type="button"
              className="btn btn-secondary"
              disabled={busy}
              onClick={onCancel}
            >
              {cancelLabel ?? t('cancel')}
            </button>
            <button
              type="button"
              className={`btn ${variant === 'danger' ? 'btn-danger' : 'btn-primary'}`}
              disabled={busy}
              onClick={onConfirm}
            >
              {confirmLabel ?? t('confirm')}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
