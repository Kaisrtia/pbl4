import { useEffect } from 'react';
import { X } from 'lucide-react';
import type { CapturedPacketEvent, TelemetryLog } from '../types/telemetry';
import { formatInspectorDetails } from '../lib/format';

interface PacketInspectorModalProps {
  entry: TelemetryLog | CapturedPacketEvent | null;
  onClose: () => void;
}

export function PacketInspectorModal({ entry, onClose }: PacketInspectorModalProps) {
  useEffect(() => {
    if (!entry) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [entry, onClose]);

  if (!entry) return null;

  return (
    <div
      className="gv-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="pkt-inspector-title"
      onClick={onClose}
    >
      <div className="gv-modal" onClick={(e) => e.stopPropagation()}>
        <div className="gv-modal-head">
          <h2 id="pkt-inspector-title" style={{ margin: 0, fontSize: 13.5, color: 'var(--cobalt)' }}>
            PACKET DETAILS
          </h2>
          <button
            type="button"
            className="gv-btn gv-btn-icon"
            onClick={onClose}
            aria-label="Đóng chi tiết gói tin"
          >
            <X size={14} aria-hidden="true" />
          </button>
        </div>
        <div className="gv-modal-body">
          <pre className="gv-pre">{formatInspectorDetails(entry)}</pre>
        </div>
      </div>
    </div>
  );
}
