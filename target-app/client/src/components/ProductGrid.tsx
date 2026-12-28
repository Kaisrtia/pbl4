import { ChevronDown, CloudOff, SearchX, ShieldAlert, ShoppingCart } from 'lucide-react';
import type { CategoryItem, ProductItem, SortOption } from '../types/shop';
import { formatVnd } from '../lib/format';
import { ProductVisual } from './ProductIllustration';

interface ProductGridProps {
  categories: CategoryItem[];
  totalProducts: number;
  activeCategory: string;
  sort: SortOption;
  products: ProductItem[];
  loading: boolean;
  errorStatus: number | null;
  addingProductId: number | null;
  onSelectCategory: (slug: string) => void;
  onSortChange: (sort: SortOption) => void;
  onClearFilters: () => void;
  onRetry: () => void;
  onSelectProduct: (product: ProductItem) => void;
  onAddToCart: (product: ProductItem) => void;
}

export function ProductGrid({
  categories,
  totalProducts,
  activeCategory,
  sort,
  products,
  loading,
  errorStatus,
  addingProductId,
  onSelectCategory,
  onSortChange,
  onClearFilters,
  onRetry,
  onSelectProduct,
  onAddToCart,
}: ProductGridProps) {
  return (
    <section
      id="product-catalog"
      aria-label="Danh sách sản phẩm"
      className="bg-white rounded-2xl border border-slate-200/80 shadow-sm p-4 sm:p-5 space-y-4 scroll-mt-32"
    >
      {/* Catalog Header + Filter Pills + Sort */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-100 pb-3.5">
        <div className="flex flex-col sm:flex-row sm:items-center gap-2.5 sm:gap-3 min-w-0 flex-1">
          <div className="flex items-center gap-2 shrink-0">
            <span className="w-1.5 h-5 rounded-full bg-[#10B981]" aria-hidden="true" />
            <h2 className="text-[16px] font-bold tracking-tight text-slate-900 whitespace-nowrap">
              Sản phẩm nổi bật
            </h2>
          </div>
          <div className="hidden sm:block w-px h-5 bg-slate-200 shrink-0" aria-hidden="true" />

          <div
            role="tablist"
            aria-label="Lọc theo danh mục"
            className="no-scrollbar flex items-center flex-nowrap gap-1.5 sm:gap-2 overflow-x-auto min-w-0 flex-1 py-0.5"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeCategory === 'all'}
              onClick={() => onSelectCategory('all')}
              className={`px-3.5 py-1.5 rounded-full text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 ${
                activeCategory === 'all'
                  ? 'bg-slate-900 text-white shadow-sm'
                  : 'bg-slate-100 text-slate-600 hover:text-slate-900 hover:bg-slate-200/80'
              }`}
            >
              Tất cả ({totalProducts})
            </button>
            {categories.map((cat) => {
              const isActive = activeCategory === cat.slug;
              return (
                <button
                  key={cat.slug}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => onSelectCategory(cat.slug)}
                  className={`px-3.5 py-1.5 rounded-full text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 ${
                    isActive
                      ? 'bg-slate-900 text-white shadow-sm'
                      : 'bg-slate-100 text-slate-600 hover:text-slate-900 hover:bg-slate-200/80'
                  }`}
                >
                  {cat.name} ({cat.count})
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <label
            htmlFor="catalog-sort-select"
            className="hidden sm:inline text-[11px] font-medium text-slate-500 uppercase tracking-wider whitespace-nowrap"
          >
            Sắp xếp:
          </label>
          <div className="relative">
            <select
              id="catalog-sort-select"
              name="sort"
              value={sort}
              onChange={(e) => onSortChange(e.target.value as SortOption)}
              className="appearance-none bg-none bg-white text-[13px] font-medium text-slate-800 border border-[#E2E8F0] rounded-lg pl-3 pr-8 py-1.5 leading-5 focus:outline-none focus:ring-2 focus:ring-[#10B981] focus:border-[#10B981] cursor-pointer shadow-sm"
            >
              <option value="">Phổ biến nhất</option>
              <option value="price_asc">Giá: Thấp đến Cao</option>
              <option value="price_desc">Giá: Cao đến Thấp</option>
            </select>
            <ChevronDown
              className="w-4 h-4 text-slate-500 absolute right-2 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
          </div>
        </div>
      </div>

      {/* Product Grid Body */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {loading ? (
          Array.from({ length: 6 }).map((_, idx) => (
            <div
              key={idx}
              className="bg-white rounded-xl border border-[#E2E8F0] p-3.5 flex flex-col h-full animate-pulse"
              aria-hidden="true"
            >
              <div className="w-full aspect-[4/3] max-h-[180px] bg-[#F8FAFC] border border-slate-100 rounded-lg mb-2.5" />
              <div className="flex-1 space-y-2 pb-2.5">
                <div className="h-3.5 bg-slate-100 rounded w-1/3" />
                <div className="h-5 bg-slate-100 rounded w-3/4" />
                <div className="h-3.5 bg-slate-100 rounded w-full" />
                <div className="flex items-center gap-1 pt-1">
                  <div className="h-5 bg-slate-100 rounded w-16" />
                  <div className="h-5 bg-slate-100 rounded w-16" />
                </div>
              </div>
              <div className="mt-auto pt-2.5 border-t border-slate-100 flex items-center justify-between gap-2">
                <div className="h-7 bg-slate-100 rounded w-24" />
                <div className="h-9 bg-slate-100 rounded-lg w-28" />
              </div>
            </div>
          ))
        ) : errorStatus === 403 ? (
          <div className="col-span-full py-14 px-6 text-center rounded-2xl border border-rose-200 bg-rose-50/70 text-rose-900">
            <ShieldAlert className="w-10 h-10 text-rose-500 mx-auto mb-2" aria-hidden="true" />
            <p className="font-bold text-rose-900">Truy cập tạm thời bị hạn chế (HTTP 403)</p>
            <p className="text-[13px] text-rose-700 mt-1">
              Phiên kết nối từ địa chỉ này đang nằm trong danh sách giới hạn. Vui lòng thử lại sau.
            </p>
          </div>
        ) : errorStatus !== null ? (
          <div className="col-span-full py-16 text-center text-slate-500">
            <CloudOff className="w-10 h-10 text-rose-400 mx-auto mb-2" aria-hidden="true" />
            <p className="font-medium text-slate-700">Không thể kết nối đến máy chủ cửa hàng</p>
            <p className="text-[12px] text-slate-500 mt-1">
              Kiểm tra kết nối mạng và thử tải lại danh mục.
            </p>
            <button
              type="button"
              onClick={onRetry}
              className="mt-4 px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-white text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
            >
              Thử lại
            </button>
          </div>
        ) : products.length === 0 ? (
          <div className="col-span-full py-16 text-center text-slate-500">
            <SearchX className="w-10 h-10 text-slate-300 mx-auto mb-2" aria-hidden="true" />
            <p className="font-medium text-slate-700">Không tìm thấy linh kiện phù hợp</p>
            <p className="text-[12px] text-slate-500 mt-1">
              Thử đổi từ khóa tìm kiếm hoặc chọn lại tất cả danh mục.
            </p>
            <button
              type="button"
              onClick={onClearFilters}
              className="mt-4 px-4 py-2 rounded-xl border border-slate-200 hover:bg-slate-50 text-slate-700 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
            >
              Xóa bộ lọc
            </button>
          </div>
        ) : (
          products.map((prod) => {
            const isAdding = addingProductId === prod.id;
            return (
              <article
                key={prod.id}
                className="group bg-white rounded-xl border border-[#E2E8F0] p-3.5 flex flex-col h-full hover:-translate-y-0.5 hover:shadow-md hover:border-emerald-300 transition-transform transition-shadow transition-colors duration-200"
              >
                <button
                  type="button"
                  onClick={() => onSelectProduct(prod)}
                  className="text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 rounded-lg"
                >
                  <div className="relative w-full aspect-[4/3] max-h-[180px] rounded-lg overflow-hidden bg-[#F8FAFC] border border-slate-100 mb-2.5 flex items-center justify-center shrink-0">
                    <ProductVisual
                      src={prod.image_url}
                      alt={prod.name}
                      sku={prod.sku}
                      categorySlug={prod.category_slug}
                      className="group-hover:scale-105 transition-transform duration-500 ease-out"
                    />
                    <div className="absolute top-2.5 left-2.5 flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-white/95 backdrop-blur-sm border border-slate-200/80 text-[11px] font-medium text-slate-700 shadow-sm tabular-nums">
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${prod.stock > 0 ? 'bg-emerald-500' : 'bg-rose-500'}`}
                        aria-hidden="true"
                      />
                      <span>{prod.stock > 0 ? `Sẵn hàng (${prod.stock})` : 'Tạm hết'}</span>
                    </div>
                    <div
                      translate="no"
                      className="absolute top-2.5 right-2.5 px-2 py-0.5 rounded-md bg-white/90 backdrop-blur-sm font-mono text-[10px] text-slate-600 font-semibold border border-slate-200/80 tabular-nums"
                    >
                      {prod.sku}
                    </div>
                  </div>
                </button>

                <div className="flex flex-col flex-1 pb-2.5 min-w-0">
                  <span className="text-[11px] font-medium text-slate-500 leading-4 block truncate">
                    {prod.brand}
                  </span>
                  <h3 className="mt-0.5">
                    <button
                      type="button"
                      onClick={() => onSelectProduct(prod)}
                      className="text-left text-[15px] font-semibold text-slate-900 group-hover:text-[#059669] transition-colors leading-snug line-clamp-2 min-h-[2.5rem] focus-visible:outline-none focus-visible:underline"
                    >
                      {prod.name}
                    </button>
                  </h3>
                  <p className="text-[12px] text-slate-600 line-clamp-2 min-h-[2.1rem] leading-[1.4] mt-1">
                    {prod.description}
                  </p>
                  <div className="flex items-center gap-1 overflow-hidden whitespace-nowrap pt-2">
                    {prod.specs.slice(0, 3).map((spec) => (
                      <span
                        key={spec}
                        className="shrink-0 px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 font-mono text-[10.5px] leading-4"
                      >
                        {spec}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="mt-auto pt-2.5 border-t border-slate-100 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <span className="block text-[10px] text-slate-500 uppercase tracking-wider font-medium leading-3">
                      Giá bán lẻ
                    </span>
                    <span className="block text-[16px] font-bold text-slate-900 tabular-nums leading-tight mt-0.5">
                      {formatVnd(prod.price)}
                    </span>
                  </div>
                  <button
                    type="button"
                    disabled={isAdding || prod.stock <= 0}
                    onClick={() => onAddToCart(prod)}
                    className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#0F172A] hover:bg-[#10B981] active:scale-95 text-white text-[12.5px] font-semibold transition-colors transition-transform shadow-sm shrink-0 whitespace-nowrap disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600"
                  >
                    <ShoppingCart className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{isAdding ? 'Đang thêm…' : 'Thêm giỏ'}</span>
                  </button>
                </div>
              </article>
            );
          })
        )}
      </div>
    </section>
  );
}
