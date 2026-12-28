import { useEffect, useState } from 'react';
import { ArrowRight, KeyRound, LockOpen, User, X } from 'lucide-react';
import type { AuthUser } from '../types/shop';
import { shopApi } from '../lib/api';

interface AuthModalProps {
  open: boolean;
  onClose: () => void;
  onSuccess: (token: string, user: AuthUser) => void;
  onNotify: (title: string, subtitle: string, variant?: 'success' | 'error' | 'warning') => void;
}

export function AuthModal({ open, onClose, onSuccess, onNotify }: AuthModalProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [remember, setRemember] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<{
    variant: 'error' | 'warning';
    title: string;
    detail: string;
  } | null>(null);

  useEffect(() => {
    if (!open) return;
    setFeedback(null);
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !submitting) onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, submitting, onClose]);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setFeedback(null);
    try {
      const res = await shopApi.login(username.trim(), password);
      if (res.ok && res.data?.access_token && res.data.user) {
        onSuccess(res.data.access_token, res.data.user);
        setPassword('');
        onClose();
        return;
      }

      if (res.status === 503) {
        setFeedback({
          variant: 'error',
          title: `HTTP 503 — Máy chủ quá tải tạm thời (${res.durationMs}ms)`,
          detail: res.error || 'Dịch vụ xác thực đang bị nghẽn do máy chủ quá tải tài nguyên.',
        });
        onNotify('503 · Máy chủ quá tải', 'Dịch vụ đăng nhập tạm thời gián đoạn', 'error');
      } else if (res.status === 403) {
        setFeedback({
          variant: 'error',
          title: 'Truy cập tạm thời bị hạn chế',
          detail: 'Phiên đăng nhập từ thiết bị này đang tạm bị hạn chế. Vui lòng thử lại sau.',
        });
        onNotify('Truy cập bị hạn chế', 'Vui lòng thử lại sau ít phút', 'error');
      } else if (res.status === 401 || res.status === 400) {
        setFeedback({
          variant: 'error',
          title: 'Đăng nhập không thành công',
          detail: 'Tên đăng nhập hoặc mật khẩu không chính xác. Vui lòng kiểm tra lại.',
        });
        onNotify('Đăng nhập thất bại', 'Sai tài khoản hoặc mật khẩu', 'error');
      } else if (res.status === 429) {
        setFeedback({
          variant: 'warning',
          title: 'Thao tác quá nhanh',
          detail: 'Bạn đã thử đăng nhập nhiều lần liên tiếp. Vui lòng đợi một lát rồi thử lại.',
        });
        onNotify('Thao tác quá nhanh', 'Vui lòng chờ giây lát rồi thử lại', 'warning');
      } else {
        setFeedback({
          variant: 'error',
          title: 'Không thể kết nối máy chủ',
          detail: res.error || 'Vui lòng kiểm tra mạng và thử lại sau.',
        });
        onNotify('Lỗi đăng nhập', res.error || 'Không thể đăng nhập', 'error');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/45 backdrop-blur-sm overscroll-contain"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-modal-title"
      onClick={() => !submitting && onClose()}
    >
      <div
        className="relative w-full max-w-md max-h-[85vh] overflow-y-auto overscroll-contain bg-white rounded-2xl shadow-2xl border border-[#e2e8f0] p-6 sm:p-7"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={onClose}
          disabled={submitting}
          aria-label="Đóng cửa sổ đăng nhập"
          className="absolute top-4 right-4 w-8 h-8 rounded-full bg-slate-100 hover:bg-slate-200 text-slate-500 hover:text-slate-800 flex items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>

        <div className="space-y-1 mb-4">
          <div className="w-9 h-9 rounded-xl bg-slate-900 text-white flex items-center justify-center mb-2.5">
            <LockOpen className="w-4 h-4" aria-hidden="true" />
          </div>
          <h2 id="auth-modal-title" className="text-lg font-bold tracking-tight text-slate-900">
            Đăng nhập tài khoản
          </h2>
          <p className="text-[12.5px] text-slate-600">
            Dành cho kỹ sư B2B và thành viên phòng nghiên cứu
          </p>
        </div>

        <form className="space-y-3.5" onSubmit={handleSubmit}>
          <div>
            <label
              className="block text-[12.5px] font-medium text-slate-700 mb-1"
              htmlFor="auth-username"
            >
              Tên đăng nhập hoặc Email
            </label>
            <div className="relative">
              <input
                id="auth-username"
                name="username"
                type="text"
                required
                autoComplete="username"
                spellCheck={false}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Ví dụ: engineer_user…"
                className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-3.5 pr-10 py-2 text-[13.5px] text-slate-900 placeholder:text-slate-400 focus:bg-white focus:outline-none focus:ring-2 focus:ring-slate-900 focus:border-slate-900 transition-colors font-mono"
              />
              <User
                className="w-4 h-4 text-slate-400 absolute right-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
            </div>
          </div>

          <div>
            <label
              className="block text-[12.5px] font-medium text-slate-700 mb-1"
              htmlFor="auth-password"
            >
              Mật khẩu
            </label>
            <div className="relative">
              <input
                id="auth-password"
                name="password"
                type="password"
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Nhập mật khẩu…"
                className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-3.5 pr-10 py-2 text-[13.5px] text-slate-900 placeholder:text-slate-400 focus:bg-white focus:outline-none focus:ring-2 focus:ring-slate-900 focus:border-slate-900 transition-colors font-mono"
              />
              <KeyRound
                className="w-4 h-4 text-slate-400 absolute right-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
            </div>
          </div>

          <div className="flex items-center justify-between pt-0.5">
            <label className="flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={remember}
                onChange={(e) => setRemember(e.target.checked)}
                className="w-4 h-4 rounded text-slate-900 border-slate-300 focus:ring-slate-900"
              />
              <span className="text-[12.5px] text-slate-600">Ghi nhớ đăng nhập</span>
            </label>
            <span className="text-[11px] font-medium text-emerald-600">
              Phiên đăng nhập bảo mật
            </span>
          </div>

          <div className="pt-1">
            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 px-4 rounded-xl bg-slate-900 hover:bg-slate-800 active:scale-[0.99] text-white text-[13.5px] font-semibold transition-colors transition-transform shadow-sm flex items-center justify-center gap-2 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
            >
              <span>{submitting ? 'Đang xác thực…' : 'Đăng nhập'}</span>
              <ArrowRight className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>

          {feedback && (
            <div
              role="alert"
              aria-live="polite"
              className={`rounded-xl border p-3 text-[12px] leading-relaxed space-y-1 ${
                feedback.variant === 'warning'
                  ? 'bg-amber-50 border-amber-200 text-amber-900'
                  : 'bg-rose-50 border-rose-200 text-rose-800'
              }`}
            >
              <div className="font-semibold">{feedback.title}</div>
              <p className="text-[11.5px]">{feedback.detail}</p>
            </div>
          )}
        </form>
      </div>
    </div>
  );
}
