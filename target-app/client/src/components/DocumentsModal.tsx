import { useEffect, useState } from 'react';
import { Download, FileText, FolderOpen, X } from 'lucide-react';
import type { DocumentItem } from '../types/shop';
import { shopApi } from '../lib/api';

interface DocumentsModalProps {
  open: boolean;
  onClose: () => void;
}

export function DocumentsModal({ open, onClose }: DocumentsModalProps) {
  const [docs, setDocs] = useState<DocumentItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    shopApi.getDocuments().then((res) => {
      if (cancelled) return;
      if (!res.ok || !res.data) {
        setError('Không thể nạp danh sách tài liệu.');
      } else {
        setDocs((res.data.data || []).filter((d) => !d.is_confidential));
      }
      setLoading(false);
    });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      cancelled = true;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/45 backdrop-blur-sm overscroll-contain"
      role="dialog"
      aria-modal="true"
      aria-labelledby="documents-modal-title"
      onClick={onClose}
    >
      <div
        className="relative w-full max-w-xl max-h-[85vh] flex flex-col bg-white rounded-2xl shadow-2xl border border-[#e2e8f0] p-6 sm:p-7"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={onClose}
          aria-label="Đóng kho tài liệu"
          className="absolute top-4 right-4 w-8 h-8 rounded-full bg-slate-100 hover:bg-slate-200 text-slate-500 hover:text-slate-800 flex items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>

        <div className="space-y-1 mb-4 shrink-0 pr-8">
          <div className="flex items-center gap-2">
            <FolderOpen className="w-5 h-5 text-slate-900" aria-hidden="true" />
            <h2 id="documents-modal-title" className="text-lg font-bold text-slate-900">
              Tài Liệu Kỹ Thuật &amp; Datasheets
            </h2>
          </div>
          <p className="text-[12.5px] text-slate-500">
            Tải sơ đồ chân vi điều khiển, mạch nguồn và tài liệu hướng dẫn kỹ thuật công khai
          </p>
        </div>

        <div className="space-y-2.5 flex-1 min-h-0 overflow-y-auto overscroll-contain pr-1">
          {loading ? (
            <p className="text-center py-8 text-slate-500 font-mono text-xs">
              Đang tải danh sách tài liệu kỹ thuật…
            </p>
          ) : error ? (
            <p role="alert" className="text-center py-8 text-rose-600 font-mono text-xs">
              {error}
            </p>
          ) : docs.length === 0 ? (
            <p className="text-center py-8 text-slate-500 text-xs">
              Chưa có tài liệu kỹ thuật công khai.
            </p>
          ) : (
            docs.map((doc) => (
              <div
                key={doc.id}
                className="p-3.5 rounded-xl border bg-slate-50 border-[#e2e8f0] text-slate-800 flex items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3 min-w-0">
                  <div className="w-9 h-9 rounded-lg bg-slate-900 text-white flex items-center justify-center shrink-0">
                    <FileText className="w-4 h-4" aria-hidden="true" />
                  </div>
                  <div className="min-w-0">
                    <h3 className="text-[13px] font-semibold truncate">{doc.title}</h3>
                    <p
                      translate="no"
                      className="text-[11px] text-slate-500 font-mono mt-0.5 tabular-nums truncate"
                    >
                      {doc.file_name} • {doc.file_size_kb}&nbsp;KB
                    </p>
                  </div>
                </div>
                <a
                  href={shopApi.documentDownloadUrl(doc.id)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-[12px] font-medium transition-colors shadow-sm flex items-center gap-1 shrink-0 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Tải về</span>
                </a>
              </div>
            ))
          )}
        </div>

        <div className="mt-4 pt-3.5 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-500 shrink-0">
          <span>Tài liệu kỹ thuật &amp; datasheet chính hãng</span>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-700 hover:text-slate-900 underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 rounded"
          >
            Đóng
          </button>
        </div>
      </div>
    </div>
  );
}
