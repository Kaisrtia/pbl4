import { Cpu, Headphones, ShieldCheck, Truck } from 'lucide-react';
import type { CategoryItem } from '../types/shop';

interface FooterProps {
  categories: CategoryItem[];
  onSelectCategory: (slug: string, scrollToCatalog?: boolean) => void;
  onOpenDocuments: () => void;
}

export function Footer({ categories, onSelectCategory, onOpenDocuments }: FooterProps) {
  return (
    <>
      {/* Assurance Highlights */}
      <section
        aria-label="Cam kết dịch vụ"
        className="w-full max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pb-10"
      >
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm p-4 flex items-start gap-3.5">
            <div className="w-10 h-10 rounded-xl bg-emerald-50 border border-emerald-100 flex items-center justify-center text-[#059669] shrink-0">
              <ShieldCheck className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h3 className="text-[14px] font-semibold text-slate-900">100% Linh Kiện Chuẩn</h3>
              <p className="text-[12.5px] text-slate-600 mt-0.5 leading-relaxed">
                Xuất xứ rõ ràng từ các nhà sản xuất bán dẫn: Arduino, Espressif, Aosong, Songle.
              </p>
            </div>
          </div>

          <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm p-4 flex items-start gap-3.5">
            <div className="w-10 h-10 rounded-xl bg-emerald-50 border border-emerald-100 flex items-center justify-center text-[#059669] shrink-0">
              <Truck className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h3 className="text-[14px] font-semibold text-slate-900">Giao Hỏa Tốc Trong Ngày</h3>
              <p className="text-[12.5px] text-slate-600 mt-0.5 leading-relaxed">
                Đóng gói chống tĩnh điện tiêu chuẩn ESD cho kỹ sư R&amp;D và dự án cấp tốc.
              </p>
            </div>
          </div>

          <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm p-4 flex items-start gap-3.5">
            <div className="w-10 h-10 rounded-xl bg-emerald-50 border border-emerald-100 flex items-center justify-center text-[#059669] shrink-0">
              <Headphones className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h3 className="text-[14px] font-semibold text-slate-900">
                Hỗ Trợ Kỹ Thuật Chuyên Sâu
              </h3>
              <p className="text-[12.5px] text-slate-600 mt-0.5 leading-relaxed">
                Sẵn sàng tài liệu Datasheet, sơ đồ chân và thư viện mẫu Arduino / ESP-IDF.
              </p>
            </div>
          </div>
        </div>
      </section>

      <footer className="mt-auto border-t border-slate-200/80 bg-white">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-10 pb-10">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-8">
            <div className="space-y-3">
              <div className="flex items-center gap-2">
                <div className="w-6 h-6 rounded-lg bg-slate-900 flex items-center justify-center text-white">
                  <Cpu className="w-3.5 h-3.5" aria-hidden="true" />
                </div>
                <span translate="no" className="font-bold text-[15px] text-slate-900 tracking-tight">
                  ElectroShop
                </span>
              </div>
              <p className="text-[13px] text-slate-600 leading-relaxed">
                Hệ sinh thái cung ứng linh kiện phần cứng, vi điều khiển và giải pháp mạch điện tử
                cho kỹ sư và phòng nghiên cứu.
              </p>
            </div>

            <div className="space-y-2.5 text-[13px]">
              <h3 className="font-semibold text-slate-900">Danh Mục Sản Phẩm</h3>
              <ul className="space-y-1.5 text-slate-600">
                {categories.map((cat) => (
                  <li key={cat.slug}>
                    <button
                      type="button"
                      onClick={() => onSelectCategory(cat.slug, true)}
                      className="hover:text-slate-900 transition-colors text-left focus-visible:outline-none focus-visible:underline"
                    >
                      {cat.name}
                    </button>
                  </li>
                ))}
                <li>
                  <button
                    type="button"
                    onClick={onOpenDocuments}
                    className="hover:text-slate-900 transition-colors text-left focus-visible:outline-none focus-visible:underline"
                  >
                    Datasheets Kỹ thuật
                  </button>
                </li>
              </ul>
            </div>

            <div className="space-y-2.5 text-[13px]">
              <h3 className="font-semibold text-slate-900">Hỗ Trợ &amp; Liên Hệ</h3>
              <ul className="space-y-1.5 text-slate-600">
                <li>Bảo hành 1 đổi 1 trong 30 ngày</li>
                <li>Đóng gói chống tĩnh điện ESD</li>
                <li>
                  <a
                    href="tel:+842873008820"
                    className="hover:text-slate-900 transition-colors focus-visible:outline-none focus-visible:underline"
                  >
                    Hotline kỹ thuật: (+84)&nbsp;28&nbsp;7300&nbsp;8820
                  </a>
                </li>
                <li>
                  <a
                    href="mailto:support@electroshop.vn"
                    className="hover:text-slate-900 transition-colors focus-visible:outline-none focus-visible:underline"
                  >
                    Email: support@electroshop.vn
                  </a>
                </li>
              </ul>
            </div>

            <div className="space-y-2.5 text-[13px]">
              <h3 className="font-semibold text-slate-900">Thông Tin Cửa Hàng</h3>
              <p className="text-slate-600 leading-relaxed text-[12px]">
                Cung cấp linh kiện điện tử, module nhúng và cảm biến chính hãng cho doanh nghiệp,
                kỹ sư R&amp;D và sinh viên kỹ thuật. Làm việc: Thứ 2 – Thứ 7 (08:00 – 18:00).
              </p>
            </div>
          </div>

          <div className="pt-8 mt-8 border-t border-slate-100 flex flex-col sm:flex-row items-center justify-between gap-4 text-[12px] text-slate-500">
            <p>© 2026 ElectroShop Hardware Hub · PBL4 Target Storefront.</p>
            <span className="font-mono text-[11px] text-slate-400">API Docs: /api/docs</span>
          </div>
        </div>
      </footer>
    </>
  );
}
