import { useEffect, useState } from 'react';
import { Lock, MapPin, Minus, Plus, ShoppingBag, Trash2, X } from 'lucide-react';
import type { CartSummary } from '../types/shop';
import { formatVnd } from '../lib/format';
import { ProductVisual } from './ProductIllustration';
import { ConfirmDialog } from './ConfirmDialog';

interface CartDrawerProps {
  open: boolean;
  cart: CartSummary;
  isAuthenticated: boolean;
  checkingOut: boolean;
  onClose: () => void;
  onUpdateQty: (itemId: number, qty: number) => void;
  onRemoveItem: (itemId: number) => void;
  onClearCart: () => Promise<void>;
  onCheckout: (shippingAddress: string) => Promise<void>;
}

const SHIPPING_STORAGE_KEY = 'es_shipping_address';

export function CartDrawer({
  open,
  cart,
  isAuthenticated,
  checkingOut,
  onClose,
  onUpdateQty,
  onRemoveItem,
  onClearCart,
  onCheckout,
}: CartDrawerProps) {
  const [shippingAddress, setShippingAddress] = useState(
    () => localStorage.getItem(SHIPPING_STORAGE_KEY) || '',
  );
  const [addressError, setAddressError] = useState('');
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [clearing, setClearing] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !confirmClearOpen) onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, confirmClearOpen, onClose]);

  if (!open) return null;

  const handleCheckoutSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAuthenticated) {
      await onCheckout('');
      return;
    }
    const trimmed = shippingAddress.trim();
    if (trimmed.length < 5) {
      setAddressError('Vui lòng nhập địa chỉ giao hàng cụ thể (ít nhất 5 ký tự).');
      return;
    }
    setAddressError('');
    localStorage.setItem(SHIPPING_STORAGE_KEY, trimmed);
    await onCheckout(trimmed);
  };

  return (
    <>
      <div
        className="fixed inset-0 z-50 bg-slate-950/35 backdrop-blur-sm overscroll-contain"
        role="dialog"
        aria-modal="true"
        aria-labelledby="cart-drawer-title"
        onClick={onClose}
      >
        <div
          className="fixed top-0 right-0 bottom-0 z-50 w-full max-w-md bg-white text-slate-900 shadow-2xl border-l border-[#e2e8f0] flex flex-col justify-between overscroll-contain"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="p-5 border-b border-slate-100 flex items-center justify-between shrink-0">
            <div className="flex items-center gap-2.5">
              <ShoppingBag className="w-5 h-5 text-slate-900" aria-hidden="true" />
              <h2 id="cart-drawer-title" className="text-[16px] font-bold text-slate-900 tracking-tight">
                Giỏ Hàng ElectroShop
              </h2>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Đóng giỏ hàng"
              className="w-8 h-8 rounded-full bg-slate-100 hover:bg-slate-200 text-slate-600 flex items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>

          <div className="p-5 overflow-y-auto overscroll-contain space-y-3 flex-1 min-h-0">
            {cart.items.length === 0 ? (
              <div className="py-16 text-center text-slate-500">
                <ShoppingBag className="w-10 h-10 text-slate-300 mx-auto mb-2" aria-hidden="true" />
                <p className="font-medium text-slate-700">Giỏ hàng đang trống</p>
                <p className="text-[12px] text-slate-500 mt-1">
                  Chọn linh kiện từ danh mục để bắt đầu.
                </p>
              </div>
            ) : (
              cart.items.map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between gap-3 p-3 bg-slate-50 rounded-xl border border-[#e2e8f0]"
                >
                  <div className="w-14 h-14 rounded-lg overflow-hidden bg-white border border-slate-200/70 shrink-0">
                    <ProductVisual
                      src={item.image_url}
                      alt={item.name}
                      sku={item.sku}
                      width={80}
                      height={80}
                    />
                  </div>
                  <div className="flex-1 min-w-0">
                    <h3 className="text-[13px] font-semibold text-slate-900 truncate">{item.name}</h3>
                    <span translate="no" className="text-[11px] font-mono text-slate-500 tabular-nums">
                      {item.sku}
                    </span>
                    <div className="text-[13px] font-bold text-slate-900 mt-0.5 tabular-nums">
                      {formatVnd(item.subtotal)}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      aria-label={`Giảm số lượng ${item.name}`}
                      onClick={() => onUpdateQty(item.id, item.quantity - 1)}
                      className="w-7 h-7 rounded-lg bg-white border border-slate-200 text-slate-700 hover:bg-slate-100 flex items-center justify-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
                    >
                      <Minus className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                    <span className="font-mono text-xs font-semibold w-6 text-center tabular-nums">
                      {item.quantity}
                    </span>
                    <button
                      type="button"
                      aria-label={`Tăng số lượng ${item.name}`}
                      onClick={() => onUpdateQty(item.id, item.quantity + 1)}
                      className="w-7 h-7 rounded-lg bg-white border border-slate-200 text-slate-700 hover:bg-slate-100 flex items-center justify-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
                    >
                      <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Xóa ${item.name} khỏi giỏ`}
                      onClick={() => onRemoveItem(item.id)}
                      className="w-7 h-7 rounded-lg text-rose-500 hover:bg-rose-50 flex items-center justify-center ml-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500"
                    >
                      <Trash2 className="w-4 h-4" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>

          <form
            onSubmit={handleCheckoutSubmit}
            className="p-5 border-t border-slate-100 bg-slate-50 space-y-3 shrink-0"
          >
            {cart.items.length > 0 && (
              <div>
                <label
                  htmlFor="cart-shipping-address"
                  className="flex items-center gap-1.5 text-[12px] font-semibold text-slate-700 mb-1"
                >
                  <MapPin className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                  <span>Địa chỉ giao hàng</span>
                </label>
                <input
                  id="cart-shipping-address"
                  name="shippingAddress"
                  type="text"
                  autoComplete="street-address"
                  value={shippingAddress}
                  onChange={(e) => {
                    setShippingAddress(e.target.value);
                    if (addressError) setAddressError('');
                  }}
                  placeholder="Ví dụ: 54 Nguyễn Lương Bằng, Liên Chiểu, Đà Nẵng…"
                  className="w-full bg-white border border-slate-200 rounded-xl px-3 py-2 text-[13px] text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-emerald-600 focus:border-emerald-600"
                />
                {addressError && (
                  <p role="alert" className="text-[11.5px] text-rose-600 mt-1">
                    {addressError}
                  </p>
                )}
              </div>
            )}

            <div className="flex items-center justify-between text-[14px]">
              <span className="text-slate-500">Tổng thanh toán:</span>
              <span className="text-lg font-bold text-slate-900 tabular-nums">
                {formatVnd(cart.total_price)}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2 pt-1">
              <button
                type="button"
                disabled={cart.items.length === 0 || checkingOut}
                onClick={() => setConfirmClearOpen(true)}
                className="py-2.5 px-3 rounded-xl border border-[#e2e8f0] bg-white hover:bg-slate-100 text-slate-700 text-[13px] font-medium transition-colors disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
              >
                Xóa sạch giỏ
              </button>
              <button
                type="submit"
                disabled={cart.items.length === 0 || checkingOut}
                className="py-2.5 px-3 rounded-xl bg-slate-900 hover:bg-slate-800 text-white text-[13px] font-semibold transition-colors shadow-sm flex items-center justify-center gap-1.5 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
              >
                <Lock className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{checkingOut ? 'Đang xử lý…' : 'Thanh toán ngay'}</span>
              </button>
            </div>
          </form>
        </div>
      </div>

      <ConfirmDialog
        open={confirmClearOpen}
        title="Xóa toàn bộ giỏ hàng?"
        description={`Bạn sắp xóa ${cart.total_items} linh kiện trong giỏ hàng hiện tại. Hành động này không thể hoàn tác.`}
        confirmLabel="Xóa giỏ hàng"
        busy={clearing}
        onCancel={() => setConfirmClearOpen(false)}
        onConfirm={async () => {
          setClearing(true);
          try {
            await onClearCart();
            setConfirmClearOpen(false);
          } finally {
            setClearing(false);
          }
        }}
      />
    </>
  );
}
