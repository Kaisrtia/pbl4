import { useEffect } from 'react';
import { AlertTriangle, X } from 'lucide-react';

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  onConfirm: () => Promise<void> | void;
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCancel();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onCancel]);

  if (!open) return null;

  return (
    <div
      className="gv-modal-backdrop"
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="gv-confirm-title"
      onClick={onCancel}
    >
      <div className="gv-modal" style={{ maxWidth: 420 }} onClick={(e) => e.stopPropagation()}>
        <div className="gv-modal-head">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--danger-text)', fontWeight: 700 }}>
            <AlertTriangle size={16} aria-hidden="true" />
            <span id="gv-confirm-title">{title}</span>
          </div>
          <button type="button" className="gv-btn gv-btn-icon" onClick={onCancel} aria-label="Đóng">
            <X size={14} aria-hidden="true" />
          </button>
        </div>
        <div className="gv-modal-body">
          <p style={{ margin: '0 0 14px', fontSize: 12.5, color: 'var(--text-secondary)' }}>
            {description}
          </p>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="gv-btn" onClick={onCancel}>
              Hủy
            </button>
            <button type="button" className="gv-btn gv-btn-danger" onClick={() => void onConfirm()}>
              {confirmLabel}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
