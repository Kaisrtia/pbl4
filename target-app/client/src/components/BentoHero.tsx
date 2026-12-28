import { ArrowRight, BookOpen, FileText, ReceiptText, ShoppingBag } from 'lucide-react';
import type { CategoryItem, ProductItem } from '../types/shop';
import { formatVnd } from '../lib/format';
import { ProductVisual } from './ProductIllustration';

interface BentoHeroProps {
  categories: CategoryItem[];
  totalProducts: number;
  featuredProducts: ProductItem[];
  activeCategory: string;
  onSelectCategory: (slug: string, scrollToCatalog?: boolean) => void;
  onSelectProduct: (product: ProductItem) => void;
  onOpenDocuments: () => void;
  onOpenOrders: () => void;
  onOpenCart: () => void;
}

export function BentoHero({
  categories,
  totalProducts,
  featuredProducts,
  activeCategory,
  onSelectCategory,
  onSelectProduct,
  onOpenDocuments,
  onOpenOrders,
  onOpenCart,
}: BentoHeroProps) {
  const primaryProduct = featuredProducts[0] ?? null;
  const secondaryProduct = featuredProducts[1] ?? null;
  const sensorProduct =
    featuredProducts.find((p) => p.category_slug === 'cam-bien') ?? featuredProducts[2] ?? null;
  const lowestFeaturedPrice = featuredProducts.length
    ? Math.min(...featuredProducts.map((p) => p.price))
    : null;

  return (
    <section
      aria-label="Sản phẩm nổi bật và điều hướng nhanh"
      className="grid grid-cols-12 gap-3.5"
    >
      {/* Left Column (2 cols): Dynamic Category Sidebar */}
      <aside className="hidden lg:flex lg:col-span-2 bg-white rounded-2xl border border-slate-200/80 shadow-sm p-3 flex-col justify-between gap-3">
        <div className="space-y-1">
          <div className="px-2 pb-1 text-[10.5px] font-bold uppercase tracking-wider text-slate-400">
            Danh mục
          </div>
          <button
            type="button"
            onClick={() => onSelectCategory('all', true)}
            className={`w-full flex items-center justify-between gap-1.5 px-2.5 py-1.5 rounded-lg text-[12.5px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 ${
              activeCategory === 'all'
                ? 'font-semibold bg-emerald-50 text-emerald-700'
                : 'font-medium text-slate-600 hover:bg-slate-50 hover:text-slate-900'
            }`}
          >
            <span className="truncate">Tất cả</span>
            <span className="text-[11px] font-mono tabular-nums shrink-0">({totalProducts})</span>
          </button>

          {categories.map((cat) => {
            const isActive = activeCategory === cat.slug;
            return (
              <button
                key={cat.slug}
                type="button"
                onClick={() => onSelectCategory(cat.slug, true)}
                className={`w-full flex items-center justify-between gap-1.5 px-2.5 py-1.5 rounded-lg text-[12.5px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 ${
                  isActive
                    ? 'font-semibold bg-emerald-50 text-emerald-700'
                    : 'font-medium text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                }`}
              >
                <span className="truncate">{cat.name}</span>
                <span className="text-[11px] font-mono tabular-nums shrink-0">({cat.count})</span>
              </button>
            );
          })}
        </div>

        <div className="border-t border-slate-100 pt-2 space-y-1">
          <button
            type="button"
            onClick={onOpenDocuments}
            className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-[12px] font-medium text-slate-600 hover:bg-slate-50 hover:text-slate-900 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600"
          >
            <BookOpen className="w-4 h-4 text-[#059669] shrink-0" aria-hidden="true" />
            <span className="truncate">Tài liệu kỹ thuật</span>
          </button>
          <button
            type="button"
            onClick={onOpenOrders}
            className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-[12px] font-medium text-slate-600 hover:bg-slate-50 hover:text-slate-900 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600"
          >
            <ReceiptText className="w-4 h-4 text-slate-500 shrink-0" aria-hidden="true" />
            <span className="truncate">Lịch sử đơn hàng</span>
          </button>
          <button
            type="button"
            onClick={onOpenCart}
            className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-[12px] font-medium text-slate-600 hover:bg-slate-50 hover:text-slate-900 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600"
          >
            <ShoppingBag className="w-4 h-4 text-slate-500 shrink-0" aria-hidden="true" />
            <span className="truncate">Giỏ hàng</span>
          </button>
        </div>
      </aside>

      {/* Center Column (7 cols): Dynamic Flagship Hero Banner (flexible height, no clipping) */}
      <div className="col-span-12 lg:col-span-7 relative overflow-hidden rounded-2xl bg-gradient-to-br from-[#0F172A] via-[#1E293B] to-[#0D4A3E] border border-slate-800/80 shadow-sm p-5 sm:p-6 flex flex-col sm:flex-row items-center justify-between gap-5 min-h-[280px]">
        <div className="absolute -top-16 -right-12 w-56 h-56 rounded-full bg-emerald-500/20 blur-2xl pointer-events-none" aria-hidden="true" />
        <div className="absolute -bottom-16 left-1/3 w-48 h-48 rounded-full bg-sky-500/10 blur-2xl pointer-events-none" aria-hidden="true" />

        <div className="relative z-10 flex flex-col justify-between gap-4 min-w-0 flex-1 w-full">
          <div className="space-y-2.5">
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-400/30 text-emerald-300 text-[11px] font-semibold tracking-wide w-fit">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" aria-hidden="true" />
              <span>
                {primaryProduct
                  ? `${primaryProduct.category_name} • Sẵn kho (${primaryProduct.stock})`
                  : 'Linh kiện R&D • Sẵn kho'}
              </span>
            </div>
            <h1 className="text-2xl xl:text-[26px] font-bold tracking-tight text-white leading-[1.2]">
              {primaryProduct ? primaryProduct.name : 'Kho Linh Kiện Phần Cứng'}
            </h1>
            <p className="text-[13px] text-slate-300 leading-relaxed max-w-md line-clamp-3">
              {primaryProduct
                ? primaryProduct.description
                : 'Hệ sinh thái vi điều khiển, cảm biến và module nguồn chuẩn kỹ thuật cho phòng nghiên cứu và dự án IoT.'}
            </p>
            {primaryProduct && primaryProduct.specs.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                {primaryProduct.specs.slice(0, 3).map((spec) => (
                  <span
                    key={spec}
                    className="px-2 py-0.5 rounded-md bg-white/10 border border-white/10 font-mono text-[10.5px] text-slate-200"
                  >
                    {spec}
                  </span>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="button"
              onClick={() => {
                if (primaryProduct) {
                  onSelectProduct(primaryProduct);
                } else {
                  onSelectCategory('all', true);
                }
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#10B981] hover:bg-[#059669] active:scale-95 text-white text-[13px] font-semibold shadow-sm transition-transform transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white"
            >
              <span>{primaryProduct ? 'Xem chi tiết sản phẩm' : 'Khám phá danh mục'}</span>
              <ArrowRight className="w-4 h-4" aria-hidden="true" />
            </button>
            {lowestFeaturedPrice !== null && (
              <div className="leading-tight">
                <span className="block text-[10px] uppercase tracking-wider text-slate-400">
                  Giá từ
                </span>
                <span className="block text-[15px] font-bold text-emerald-300 tabular-nums">
                  {formatVnd(lowestFeaturedPrice)}
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Dynamic Product Visual Showcase */}
        <div className="relative z-10 w-full sm:w-[225px] xl:w-[250px] shrink-0">
          <div className="bg-white/10 backdrop-blur-sm border border-white/15 rounded-2xl p-2.5 shadow-lg space-y-2">
            <button
              type="button"
              onClick={() => primaryProduct && onSelectProduct(primaryProduct)}
              className="block relative w-full aspect-[4/3] rounded-xl overflow-hidden bg-white text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              aria-label={primaryProduct ? `Xem chi tiết ${primaryProduct.name}` : 'Sản phẩm nổi bật'}
            >
              <ProductVisual
                src={primaryProduct?.image_url}
                alt={primaryProduct?.name || 'Linh kiện nổi bật'}
                sku={primaryProduct?.sku}
                categorySlug={primaryProduct?.category_slug}
                priority
              />
              {primaryProduct && (
                <span className="absolute top-2 left-2 px-2 py-0.5 rounded-md bg-slate-900/85 text-white font-mono text-[10px] font-semibold">
                  {primaryProduct.sku}
                </span>
              )}
            </button>

            {secondaryProduct && (
              <button
                type="button"
                onClick={() => onSelectProduct(secondaryProduct)}
                className="w-full flex items-center gap-2 bg-slate-950/55 hover:bg-slate-950/75 border border-white/10 rounded-xl px-2.5 py-1.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                <div className="w-9 h-9 rounded-lg overflow-hidden bg-white shrink-0">
                  <ProductVisual
                    src={secondaryProduct.image_url}
                    alt={secondaryProduct.name}
                    sku={secondaryProduct.sku}
                    categorySlug={secondaryProduct.category_slug}
                    width={64}
                    height={64}
                  />
                </div>
                <div className="min-w-0 flex-1 leading-tight">
                  <p className="text-[11px] font-semibold text-white truncate">
                    {secondaryProduct.name}
                  </p>
                  <p className="text-[10.5px] font-mono text-emerald-300 tabular-nums">
                    {formatVnd(secondaryProduct.price)} • {secondaryProduct.stock > 0 ? 'Sẵn kho' : 'Tạm hết'}
                  </p>
                </div>
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Right Column (3 cols): Dynamic Sensor Highlight + R&D Docs Card */}
      <div className="col-span-12 lg:col-span-3 flex flex-col sm:flex-row lg:flex-col gap-3">
        <div className="flex-1 bg-gradient-to-br from-emerald-50/90 via-white to-slate-50 rounded-2xl border border-slate-200/80 shadow-sm p-4 flex items-center justify-between gap-3">
          <div className="min-w-0 flex flex-col justify-between gap-2">
            <div>
              <span className="inline-block text-[10px] font-bold uppercase tracking-wider text-emerald-700">
                {sensorProduct?.category_name || 'Cảm biến & IoT'}
              </span>
              <h2 className="text-[15px] font-bold text-slate-900 leading-snug mt-0.5 line-clamp-2">
                {sensorProduct?.name || 'Cảm biến đo lường'}
              </h2>
              <p className="text-[11.5px] text-slate-600 leading-snug mt-0.5 line-clamp-2">
                {sensorProduct?.description || 'Cảm biến độ chính xác cao cho hệ thống nhúng.'}
              </p>
            </div>
            <button
              type="button"
              onClick={() =>
                sensorProduct
                  ? onSelectCategory(sensorProduct.category_slug, true)
                  : onSelectCategory('all', true)
              }
              className="inline-flex items-center gap-1 text-[12px] font-semibold text-emerald-700 hover:text-emerald-800 transition-colors w-fit whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 rounded"
            >
              <span>Xem {sensorProduct?.category_name?.toLowerCase() || 'sản phẩm'}</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
          <div className="w-[78px] h-[78px] rounded-xl overflow-hidden bg-white border border-slate-200/80 shadow-sm shrink-0">
            <ProductVisual
              src={sensorProduct?.image_url}
              alt={sensorProduct?.name || 'Cảm biến'}
              sku={sensorProduct?.sku}
              categorySlug={sensorProduct?.category_slug || 'cam-bien'}
              width={120}
              height={120}
            />
          </div>
        </div>

        <div className="flex-1 relative overflow-hidden bg-[#0F172A] rounded-2xl border border-slate-800 shadow-sm p-4 flex flex-col justify-between gap-3">
          <div className="absolute -top-8 -right-8 w-28 h-28 rounded-full bg-emerald-500/20 blur-xl pointer-events-none" aria-hidden="true" />
          <div className="relative z-10 flex items-start justify-between gap-2">
            <div className="min-w-0">
              <span className="inline-block text-[10px] font-bold uppercase tracking-wider text-emerald-400">
                R&amp;D Datasheets
              </span>
              <h2 className="text-[15px] font-bold text-white leading-snug mt-0.5">
                Tài liệu Kỹ thuật R&amp;D
              </h2>
              <p className="text-[11.5px] text-slate-400 leading-snug mt-0.5">
                Datasheet &amp; sơ đồ chân linh kiện
              </p>
            </div>
            <div className="w-9 h-9 rounded-xl bg-emerald-500/15 border border-emerald-400/25 text-emerald-400 flex items-center justify-center shrink-0">
              <FileText className="w-5 h-5" aria-hidden="true" />
            </div>
          </div>
          <button
            type="button"
            onClick={onOpenDocuments}
            className="relative z-10 inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#10B981] hover:bg-[#059669] active:scale-95 text-white text-[12px] font-semibold transition-colors transition-transform w-fit whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white"
          >
            <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Mở kho tài liệu</span>
          </button>
        </div>
      </div>
    </section>
  );
}
