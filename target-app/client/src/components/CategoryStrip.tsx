import { BookOpen } from 'lucide-react';
import type { CategoryItem, ProductItem } from '../types/shop';
import { ProductVisual } from './ProductIllustration';

interface CategoryStripProps {
  categories: CategoryItem[];
  allProducts: ProductItem[];
  activeCategory: string;
  onSelectCategory: (slug: string, scrollToCatalog?: boolean) => void;
  onOpenDocuments: () => void;
}

export function CategoryStrip({
  categories,
  allProducts,
  activeCategory,
  onSelectCategory,
  onOpenDocuments,
}: CategoryStripProps) {
  const brands = Array.from(new Set(allProducts.map((p) => p.brand.split(' ')[0]).filter(Boolean))).slice(0, 5);

  return (
    <section
      aria-label="Danh mục linh kiện"
      className="bg-white rounded-2xl border border-slate-200/80 shadow-sm p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div className="flex items-center gap-2">
          <span className="w-1.5 h-4 rounded-full bg-[#10B981]" aria-hidden="true" />
          <h2 className="text-[13px] font-bold uppercase tracking-wider text-slate-900">
            Danh mục linh kiện
          </h2>
        </div>
        {brands.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 text-[11.5px] font-semibold text-slate-500">
            {brands.map((brand) => (
              <span
                key={brand}
                translate="no"
                className="px-2 py-0.5 rounded-md bg-slate-50 border border-slate-200/70 text-slate-700"
              >
                {brand}
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {categories.map((cat) => {
          const sample = allProducts.find((p) => p.category_slug === cat.slug);
          const isActive = activeCategory === cat.slug;
          return (
            <button
              key={cat.slug}
              type="button"
              onClick={() => onSelectCategory(cat.slug, true)}
              className={`group flex items-center gap-3 p-2.5 rounded-xl border transition-colors text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 ${
                isActive
                  ? 'bg-emerald-50/70 border-emerald-300'
                  : 'bg-[#F8FAFC] hover:bg-emerald-50/60 border-slate-200/80 hover:border-emerald-300'
              }`}
            >
              <div className="w-14 h-14 rounded-lg overflow-hidden bg-white border border-slate-200/70 shrink-0">
                <ProductVisual
                  src={sample?.image_url}
                  alt={cat.name}
                  sku={sample?.sku}
                  categorySlug={cat.slug}
                  width={96}
                  height={96}
                  className="group-hover:scale-105 transition-transform duration-300"
                />
              </div>
              <div className="min-w-0">
                <span className="block text-[13.5px] font-bold text-slate-900 group-hover:text-[#059669] transition-colors truncate">
                  {cat.name}
                </span>
                <span className="block text-[11.5px] text-slate-500 mt-0.5 tabular-nums">
                  {cat.count} sản phẩm
                </span>
              </div>
            </button>
          );
        })}

        <button
          type="button"
          onClick={onOpenDocuments}
          className="group flex items-center gap-3 p-2.5 rounded-xl bg-[#F8FAFC] hover:bg-emerald-50/60 border border-slate-200/80 hover:border-emerald-300 transition-colors text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600"
        >
          <div className="w-14 h-14 rounded-lg bg-emerald-50 border border-emerald-200/70 text-[#059669] flex items-center justify-center shrink-0 group-hover:bg-[#10B981] group-hover:text-white transition-colors">
            <BookOpen className="w-6 h-6" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <span className="block text-[13.5px] font-bold text-slate-900 group-hover:text-[#059669] transition-colors truncate">
              Tài liệu R&amp;D
            </span>
            <span className="block text-[11.5px] text-slate-500 mt-0.5">Datasheets</span>
          </div>
        </button>
      </div>
    </section>
  );
}
