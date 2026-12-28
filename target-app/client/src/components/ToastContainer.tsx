import { AlertTriangle, Check, Info, XCircle } from 'lucide-react';
import type { ToastMessage } from '../types/shop';

interface ToastContainerProps {
  toast: ToastMessage | null;
}

export function ToastContainer({ toast }: ToastContainerProps) {
  if (!toast) return null;

  const iconWrap =
    toast.variant === 'error'
      ? 'bg-rose-500/20 text-rose-400'
      : toast.variant === 'warning'
        ? 'bg-amber-500/20 text-amber-400'
        : toast.variant === 'info'
          ? 'bg-sky-500/20 text-sky-400'
          : 'bg-emerald-500/20 text-emerald-400';

  const Icon =
    toast.variant === 'error'
      ? XCircle
      : toast.variant === 'warning'
        ? AlertTriangle
        : toast.variant === 'info'
          ? Info
          : Check;

  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed bottom-5 left-5 right-5 sm:right-auto z-50 max-w-sm bg-slate-900 text-white px-4 py-3 rounded-2xl border border-slate-700/80 shadow-2xl flex items-center gap-3"
    >
      <div className={`w-7 h-7 rounded-full flex items-center justify-center shrink-0 ${iconWrap}`}>
        <Icon className="w-4 h-4" aria-hidden="true" />
      </div>
      <div className="min-w-0">
        <p className="text-[13px] font-semibold text-white truncate">{toast.title}</p>
        <p className="text-[11px] text-slate-300 line-clamp-2">{toast.subtitle}</p>
      </div>
    </div>
  );
}
