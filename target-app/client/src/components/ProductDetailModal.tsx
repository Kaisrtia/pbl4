import { useEffect, useState } from 'react';
import { Minus, Plus, ShoppingCart, X } from 'lucide-react';
import type { ProductItem } from '../types/shop';
import { formatVnd } from '../lib/format';
import { ProductVisual } from './ProductIllustration';

interface ProductDetailModalProps {
  product: ProductItem | null;
  loading?: boolean;
  onClose: () => void;
  onAddToCart: (product: ProductItem, quantity: number) => Promise<void>;
}

export function ProductDetailModal({
  product,
  loading = false,
  onClose,
  onAddToCart,
}: ProductDetailModalProps) {
  const [quantity, setQuantity] = useState(1);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    setQuantity(1);
  }, [product?.id]);

  useEffect(() => {
    if (!product && !loading) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [product, loading, onClose]);

  if (!product && !loading) return null;

  const maxQty = Math.max(1, product?.stock || 1);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/45 backdrop-blur-sm overscroll-contain"
      role="dialog"
      aria-modal="true"
      aria-labelledby="product-detail-title"
      onClick={onClose}
    >
      <div
        className="relative w-full max-w-2xl max-h-[88vh] overflow-y-auto overscroll-contain bg-white rounded-2xl shadow-2xl border border-slate-200 p-5 sm:p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={onClose}
          aria-label="Đóng chi tiết sản phẩm"
          className="absolute top-4 right-4 w-8 h-8 rounded-full bg-slate-100 hover:bg-slate-200 text-slate-600 flex items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>

        {loading || !product ? (
          <div className="py-16 text-center text-sm text-slate-500 font-mono">
            Đang tải thông số linh kiện…
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-5 items-start">
            <div className="md:col-span-5">
              <div className="relative w-full aspect-[4/3] rounded-xl overflow-hidden bg-slate-50 border border-slate-200">
                <ProductVisual
                  src={product.image_url}
                  alt={product.name}
                  sku={product.sku}
                  categorySlug={product.category_slug}
                  priority
                />
                <span
                  translate="no"
                  className="absolute top-2.5 left-2.5 px-2 py-0.5 rounded-md bg-slate-900/85 text-white font-mono text-[10.5px] font-semibold"
                >
                  {product.sku}
                </span>
              </div>
            </div>

            <div className="md:col-span-7 space-y-3.5 min-w-0 pr-2">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                  <span className="font-semibold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded-md border border-emerald-200/70">
                    {product.category_name}
                  </span>
                  <span>•</span>
                  <span>{product.brand}</span>
                </div>
                <h2
                  id="product-detail-title"
                  className="text-xl font-bold text-slate-900 mt-1.5 leading-snug"
                >
                  {product.name}
                </h2>
              </div>

              <p className="text-[13.5px] text-slate-600 leading-relaxed">{product.description}</p>

              {product.specs.length > 0 && (
                <div>
                  <h3 className="text-[11px] font-bold uppercase tracking-wider text-slate-400 mb-1.5">
                    Thông số kỹ thuật chính
                  </h3>
                  <div className="flex flex-wrap gap-1.5">
                    {product.specs.map((spec) => (
                      <span
                        key={spec}
                        className="px-2.5 py-1 rounded-lg bg-slate-100 text-slate-700 font-mono text-[11.5px]"
                      >
                        {spec}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              <div className="pt-3 border-t border-slate-100 flex flex-wrap items-end justify-between gap-3">
                <div>
                  <span className="block text-[11px] text-slate-500 uppercase tracking-wider">
                    Giá bán lẻ
                  </span>
                  <span className="text-2xl font-bold text-slate-900 tabular-nums">
                    {formatVnd(product.price)}
                  </span>
                </div>
                <span
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium tabular-nums ${
                    product.stock > 0
                      ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                      : 'bg-rose-50 text-rose-700 border border-rose-200'
                  }`}
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${product.stock > 0 ? 'bg-emerald-500' : 'bg-rose-500'}`}
                    aria-hidden="true"
                  />
                  {product.stock > 0 ? `Còn ${product.stock} sản phẩm` : 'Tạm hết hàng'}
                </span>
              </div>

              <div className="pt-2 flex flex-wrap items-center gap-3">
                <div className="inline-flex items-center rounded-xl border border-slate-200 bg-slate-50 p-1">
                  <button
                    type="button"
                    aria-label="Giảm số lượng"
                    disabled={quantity <= 1}
                    onClick={() => setQuantity((q) => Math.max(1, q - 1))}
                    className="w-8 h-8 rounded-lg hover:bg-white text-slate-700 flex items-center justify-center disabled:opacity-40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
                  >
                    <Minus className="w-4 h-4" aria-hidden="true" />
                  </button>
                  <span className="w-10 text-center font-mono text-sm font-semibold tabular-nums">
                    {quantity}
                  </span>
                  <button
                    type="button"
                    aria-label="Tăng số lượng"
                    disabled={quantity >= maxQty}
                    onClick={() => setQuantity((q) => Math.min(maxQty, q + 1))}
                    className="w-8 h-8 rounded-lg hover:bg-white text-slate-700 flex items-center justify-center disabled:opacity-40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
                  >
                    <Plus className="w-4 h-4" aria-hidden="true" />
                  </button>
                </div>

                <button
                  type="button"
                  disabled={submitting || product.stock <= 0}
                  onClick={async () => {
                    setSubmitting(true);
                    try {
                      await onAddToCart(product, quantity);
                      onClose();
                    } finally {
                      setSubmitting(false);
                    }
                  }}
                  className="flex-1 min-w-[160px] inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#0F172A] hover:bg-[#10B981] text-white text-[13.5px] font-semibold transition-colors shadow-sm disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600"
                >
                  <ShoppingCart className="w-4 h-4" aria-hidden="true" />
                  <span>{submitting ? 'Đang thêm…' : `Thêm ${quantity} vào giỏ`}</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
