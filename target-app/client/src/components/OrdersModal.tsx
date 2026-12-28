import { useEffect, useState } from 'react';
import { MapPin, ReceiptText, X } from 'lucide-react';
import type { OrderRecord } from '../types/shop';
import { shopApi } from '../lib/api';
import { formatDateTime, formatVnd } from '../lib/format';

interface OrdersModalProps {
  open: boolean;
  onClose: () => void;
}

export function OrdersModal({ open, onClose }: OrdersModalProps) {
  const [orders, setOrders] = useState<OrderRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    shopApi.getOrders().then((res) => {
      if (cancelled) return;
      if (!res.ok || !res.data) {
        setError(
          res.status === 401
            ? 'Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.'
            : 'Không thể tải danh sách đơn hàng.',
        );
      } else {
        setOrders(res.data.data || []);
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
      aria-labelledby="orders-modal-title"
      onClick={onClose}
    >
      <div
        className="relative w-full max-w-xl max-h-[85vh] flex flex-col bg-white rounded-2xl shadow-2xl border border-[#e2e8f0] p-6 sm:p-7"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={onClose}
          aria-label="Đóng lịch sử đơn hàng"
          className="absolute top-4 right-4 w-8 h-8 rounded-full bg-slate-100 hover:bg-slate-200 text-slate-500 hover:text-slate-800 flex items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>

        <div className="space-y-1 mb-4 shrink-0 pr-8">
          <div className="flex items-center gap-2">
            <ReceiptText className="w-5 h-5 text-slate-900" aria-hidden="true" />
            <h2 id="orders-modal-title" className="text-lg font-bold text-slate-900">
              Lịch Sử Đơn Hàng Đã Đặt
            </h2>
          </div>
          <p className="text-[12.5px] text-slate-500">
            Các hóa đơn linh kiện đã thanh toán thành công
          </p>
        </div>

        <div className="space-y-3 flex-1 min-h-0 overflow-y-auto overscroll-contain pr-1">
          {loading ? (
            <p className="text-center py-8 text-slate-500 text-xs font-mono">
              Đang tải lịch sử đơn hàng…
            </p>
          ) : error ? (
            <p role="alert" className="text-center py-8 text-rose-600 text-xs">
              {error}
            </p>
          ) : orders.length === 0 ? (
            <div className="py-12 text-center text-slate-400">
              <ReceiptText className="w-10 h-10 mx-auto mb-2 text-slate-300" aria-hidden="true" />
              <p className="font-medium text-slate-700">Chưa có đơn hàng nào</p>
              <p className="text-[12px] text-slate-500 mt-1">
                Thêm linh kiện vào giỏ và thanh toán để tạo hóa đơn đầu tiên.
              </p>
            </div>
          ) : (
            orders.map((ord) => (
              <div
                key={ord.id}
                className="p-3.5 rounded-xl bg-slate-50 border border-[#e2e8f0] space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      translate="no"
                      className="font-mono font-bold text-slate-900 text-[13px] tabular-nums truncate"
                    >
                      {ord.order_code}
                    </span>
                    <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-bold font-mono shrink-0">
                      HOÀN TẤT
                    </span>
                  </div>
                  <span className="text-[11px] text-slate-500 font-mono tabular-nums shrink-0">
                    {formatDateTime(ord.created_at)}
                  </span>
                </div>

                {ord.shipping_address && (
                  <p className="flex items-center gap-1.5 text-[11.5px] text-slate-600">
                    <MapPin className="w-3.5 h-3.5 text-slate-400 shrink-0" aria-hidden="true" />
                    <span className="truncate">{ord.shipping_address}</span>
                  </p>
                )}

                <div className="bg-white p-2.5 rounded-lg border border-slate-100">
                  {ord.items.map((item) => (
                    <div
                      key={item.id}
                      className="flex items-center justify-between gap-2 text-[12px] text-slate-600 py-1 border-b border-slate-100 last:border-none"
                    >
                      <span className="font-medium truncate">
                        {item.product_name}{' '}
                        <span className="font-mono text-slate-400 tabular-nums">
                          ×{item.quantity}
                        </span>
                      </span>
                      <span className="font-mono text-slate-900 font-semibold tabular-nums shrink-0">
                        {formatVnd(item.subtotal)}
                      </span>
                    </div>
                  ))}
                </div>

                <div className="flex items-center justify-between pt-0.5 text-[13px]">
                  <span className="text-slate-500">Tổng thanh toán:</span>
                  <span className="font-bold text-slate-900 text-[15px] font-mono tabular-nums">
                    {formatVnd(ord.total_amount)}
                  </span>
                </div>
              </div>
            ))
          )}
        </div>

        <div className="mt-4 pt-3.5 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-500 shrink-0">
          <span>Hỗ trợ xuất hóa đơn VAT theo yêu cầu</span>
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
