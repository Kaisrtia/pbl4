import { useEffect, useRef, useState } from 'react';
import {
  BookOpen,
  ChevronDown,
  Cpu,
  LogOut,
  Menu,
  ReceiptText,
  Search,
  ShieldCheck,
  ShoppingBag,
  Truck,
  User,
  X,
} from 'lucide-react';
import type { AuthUser, CategoryItem } from '../types/shop';

interface HeaderProps {
  categories: CategoryItem[];
  totalProducts: number;
  activeCategory: string;
  searchQuery: string;
  cartCount: number;
  user: AuthUser | null;
  onSelectCategory: (slug: string, scrollToCatalog?: boolean) => void;
  onSearchChange: (q: string) => void;
  onSearchSubmit: () => void;
  onOpenDocuments: () => void;
  onOpenCart: () => void;
  onOpenAuth: () => void;
  onOpenOrders: () => void;
  onLogout: () => void;
}

export function Header({
  categories,
  totalProducts,
  activeCategory,
  searchQuery,
  cartCount,
  user,
  onSelectCategory,
  onSearchChange,
  onSearchSubmit,
  onOpenDocuments,
  onOpenCart,
  onOpenAuth,
  onOpenOrders,
  onLogout,
}: HeaderProps) {
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const dropdownRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setUserMenuOpen(false);
        setMobileNavOpen(false);
      }
    };
    document.addEventListener('click', onDocClick);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('click', onDocClick);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, []);

  const navLinkClass = (isActive: boolean) =>
    `h-full inline-flex items-center relative whitespace-nowrap shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 rounded-sm after:content-[''] after:absolute after:bottom-0 after:left-0 after:right-0 after:h-[2px] after:bg-[#10B981] after:transition-opacity ${
      isActive
        ? 'text-slate-900 font-semibold after:opacity-100'
        : 'text-slate-600 hover:text-slate-900 after:opacity-0'
    }`;

  return (
    <header className="sticky top-0 z-40 w-full shadow-sm">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-4 focus:py-2 focus:rounded-lg focus:bg-slate-900 focus:text-white focus:text-sm focus:font-semibold"
      >
        Chuyển tới nội dung chính
      </a>

      {/* Tier 1: White Main Bar */}
      <div className="bg-white/95 backdrop-blur-md border-b border-slate-200/80">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex items-center justify-between h-16 gap-3 lg:gap-4">
            <div className="flex items-center gap-2 min-w-0">
              {/* Mobile Nav Trigger */}
              <button
                type="button"
                aria-label={mobileNavOpen ? 'Đóng danh mục' : 'Mở danh mục'}
                aria-expanded={mobileNavOpen}
                aria-controls="mobile-nav-drawer"
                onClick={() => setMobileNavOpen((prev) => !prev)}
                className="md:hidden inline-flex items-center justify-center w-9 h-9 rounded-xl border border-slate-200 text-slate-700 hover:bg-slate-100 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 shrink-0"
              >
                {mobileNavOpen ? (
                  <X className="w-5 h-5" aria-hidden="true" />
                ) : (
                  <Menu className="w-5 h-5" aria-hidden="true" />
                )}
              </button>

              {/* Brand Logo */}
              <a
                href="#main-content"
                translate="no"
                onClick={(e) => {
                  e.preventDefault();
                  onSelectCategory('all', false);
                  window.scrollTo({ top: 0, behavior: 'smooth' });
                }}
                className="flex items-center gap-2.5 group shrink-0 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 rounded-xl"
              >
                <div className="w-9 h-9 rounded-xl bg-[#0F172A] group-hover:bg-[#10B981] transition-colors flex items-center justify-center text-white shadow-sm shrink-0">
                  <Cpu className="w-5 h-5" aria-hidden="true" />
                </div>
                <div className="flex flex-col leading-none">
                  <span className="text-[16px] font-bold tracking-tight text-slate-900 group-hover:text-[#059669] transition-colors">
                    ElectroShop
                  </span>
                  <span className="text-[10px] font-medium tracking-wide text-slate-500 uppercase mt-1">
                    Linh Kiện Phần Cứng
                  </span>
                </div>
              </a>
            </div>

            {/* Center Nav Links — 100% data-driven from /api/products/categories */}
            <nav
              aria-label="Danh mục linh kiện"
              className="hidden md:flex items-center h-full gap-4 xl:gap-6 text-[13.5px] font-medium overflow-x-auto no-scrollbar"
            >
              <button
                type="button"
                onClick={() => onSelectCategory('all', false)}
                className={navLinkClass(activeCategory === 'all')}
              >
                Trang chủ
              </button>
              {categories.map((cat) => (
                <button
                  key={cat.slug}
                  type="button"
                  onClick={() => onSelectCategory(cat.slug, true)}
                  className={navLinkClass(activeCategory === cat.slug)}
                >
                  {cat.name}
                </button>
              ))}
            </nav>

            {/* Right Actions */}
            <div className="flex items-center justify-end gap-2 shrink-0">
              <button
                type="button"
                onClick={onOpenDocuments}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-emerald-50 hover:bg-emerald-100/80 text-emerald-700 border border-emerald-200/70 text-[12.5px] font-semibold transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600"
              >
                <BookOpen className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="hidden sm:inline">Tài liệu kỹ thuật</span>
              </button>

              <button
                type="button"
                onClick={onOpenCart}
                aria-label={`Mở giỏ hàng (${cartCount} sản phẩm)`}
                className="inline-flex items-center gap-1.5 py-1.5 px-3 rounded-full bg-slate-100 hover:bg-slate-200/80 text-slate-800 transition-colors text-[13px] font-medium shrink-0 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
              >
                <ShoppingBag className="w-4 h-4 text-slate-700 shrink-0" aria-hidden="true" />
                <span className="font-semibold text-slate-900 tabular-nums">{cartCount}</span>
              </button>

              {/* Auth / User Dropdown */}
              <div className="relative shrink-0" ref={dropdownRef}>
                <button
                  type="button"
                  aria-haspopup={user ? 'menu' : 'dialog'}
                  aria-expanded={user ? userMenuOpen : undefined}
                  onClick={() => {
                    if (!user) {
                      onOpenAuth();
                    } else {
                      setUserMenuOpen((prev) => !prev);
                    }
                  }}
                  className="group text-[13px] font-semibold text-slate-900 hover:text-white bg-white hover:bg-slate-900 border border-slate-300 hover:border-slate-900 px-3 sm:px-3.5 py-1.5 rounded-full transition-colors duration-150 shadow-sm inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
                >
                  {user ? (
                    <>
                      <span className="w-2 h-2 rounded-full bg-emerald-500 shrink-0" aria-hidden="true" />
                      <span className="font-semibold max-w-[96px] sm:max-w-[120px] truncate">
                        {user.fullName || user.username}
                      </span>
                      <span className="hidden sm:inline px-1.5 py-0.5 rounded-full bg-slate-100 group-hover:bg-slate-800 text-[10px] font-mono font-bold text-slate-600 group-hover:text-slate-200 uppercase shrink-0">
                        {user.role}
                      </span>
                      <ChevronDown className="w-4 h-4 text-slate-400 group-hover:text-slate-300 shrink-0" aria-hidden="true" />
                    </>
                  ) : (
                    <>
                      <User className="w-4 h-4 shrink-0" aria-hidden="true" />
                      <span className="hidden sm:inline">Đăng nhập</span>
                    </>
                  )}
                </button>

                {user && userMenuOpen && (
                  <div
                    role="menu"
                    className="absolute right-0 mt-2 w-64 bg-white rounded-2xl shadow-2xl border border-slate-200/90 p-2 z-50 text-[13px]"
                  >
                    <div className="p-3 bg-slate-50 rounded-xl mb-1.5 border border-slate-100">
                      <div className="flex items-center gap-2.5">
                        <div className="w-8 h-8 rounded-full bg-slate-900 text-white flex items-center justify-center font-bold text-xs shrink-0">
                          {(user.username || 'U').charAt(0).toUpperCase()}
                        </div>
                        <div className="min-w-0">
                          <p className="font-semibold text-slate-900 leading-tight truncate">
                            {user.fullName || user.username}
                          </p>
                          <p className="text-[11px] text-slate-500 font-mono mt-0.5 truncate">
                            Vai trò: {user.role} (ID: {user.id ?? user.sub ?? '—'})
                          </p>
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setUserMenuOpen(false);
                        onOpenOrders();
                      }}
                      className="w-full text-left px-3 py-2.5 rounded-xl hover:bg-slate-100 flex items-center gap-2.5 text-slate-700 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
                    >
                      <ReceiptText className="w-4 h-4 text-slate-500 shrink-0" aria-hidden="true" />
                      <span className="font-medium">Lịch sử đơn hàng</span>
                    </button>
                    <div className="border-t border-slate-100 my-1" />
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setUserMenuOpen(false);
                        onLogout();
                      }}
                      className="w-full text-left px-3 py-2.5 rounded-xl hover:bg-rose-50 text-rose-600 flex items-center gap-2.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500"
                    >
                      <LogOut className="w-4 h-4 shrink-0" aria-hidden="true" />
                      <span className="font-medium">Đăng xuất</span>
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Mobile Drawer Navigation */}
        {mobileNavOpen && (
          <nav
            id="mobile-nav-drawer"
            aria-label="Danh mục di động"
            className="md:hidden border-t border-slate-200 bg-white px-4 py-3 space-y-1 shadow-lg"
          >
            <button
              type="button"
              onClick={() => {
                onSelectCategory('all', true);
                setMobileNavOpen(false);
              }}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-[13.5px] font-medium transition-colors ${
                activeCategory === 'all'
                  ? 'bg-emerald-50 text-emerald-700 font-semibold'
                  : 'text-slate-700 hover:bg-slate-50'
              }`}
            >
              <span>Tất cả linh kiện</span>
              <span className="text-xs font-mono tabular-nums text-slate-500">({totalProducts})</span>
            </button>
            {categories.map((cat) => (
              <button
                key={cat.slug}
                type="button"
                onClick={() => {
                  onSelectCategory(cat.slug, true);
                  setMobileNavOpen(false);
                }}
                className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-[13.5px] font-medium transition-colors ${
                  activeCategory === cat.slug
                    ? 'bg-emerald-50 text-emerald-700 font-semibold'
                    : 'text-slate-700 hover:bg-slate-50'
                }`}
              >
                <span>{cat.name}</span>
                <span className="text-xs font-mono tabular-nums text-slate-500">({cat.count})</span>
              </button>
            ))}
            <div className="border-t border-slate-100 pt-2 mt-2 flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setMobileNavOpen(false);
                  onOpenDocuments();
                }}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-emerald-50 text-emerald-700 text-xs font-semibold"
              >
                <BookOpen className="w-4 h-4" aria-hidden="true" />
                <span>Tài liệu R&amp;D</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setMobileNavOpen(false);
                  onOpenOrders();
                }}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-slate-100 text-slate-700 text-xs font-semibold"
              >
                <ReceiptText className="w-4 h-4" aria-hidden="true" />
                <span>Đơn hàng</span>
              </button>
            </div>
          </nav>
        )}
      </div>

      {/* Tier 2: Emerald Search & Trust Bar */}
      <div className="bg-[#10B981]">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-2">
          <div className="flex items-center justify-between gap-4">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                onSearchSubmit();
              }}
              className="flex items-center flex-1 max-w-[620px] h-9 bg-white rounded-full shadow-sm overflow-hidden focus-within:ring-2 focus-within:ring-white/70"
            >
              <div className="relative hidden sm:flex items-center shrink-0">
                <select
                  id="header-category-select"
                  name="category"
                  aria-label="Chọn danh mục linh kiện"
                  value={activeCategory}
                  onChange={(e) => onSelectCategory(e.target.value, false)}
                  className="appearance-none bg-none bg-transparent border-0 text-[12.5px] font-semibold text-slate-700 pl-3.5 pr-7 py-1.5 leading-5 focus:outline-none focus:ring-0 cursor-pointer"
                >
                  <option value="all">Tất cả ({totalProducts})</option>
                  {categories.map((cat) => (
                    <option key={cat.slug} value={cat.slug}>
                      {cat.name}
                    </option>
                  ))}
                </select>
                <ChevronDown
                  className="w-3.5 h-3.5 text-slate-400 absolute right-2 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
              </div>
              <div className="hidden sm:block w-px h-4 bg-slate-200 shrink-0" aria-hidden="true" />
              <label htmlFor="header-search-input" className="sr-only">
                Tìm kiếm linh kiện
              </label>
              <input
                id="header-search-input"
                name="q"
                type="search"
                autoComplete="off"
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                placeholder="Tìm linh kiện, cảm biến, Arduino, ESP32, SKU…"
                className="flex-1 min-w-0 bg-transparent border-0 text-[13px] text-slate-900 placeholder:text-slate-400 px-3.5 py-1.5 focus:outline-none focus:ring-0"
              />
              <button
                type="submit"
                aria-label="Tìm kiếm linh kiện"
                className="h-full px-3.5 inline-flex items-center justify-center text-slate-500 hover:text-[#059669] transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-emerald-600"
              >
                <Search className="w-4 h-4" aria-hidden="true" />
              </button>
            </form>

            <div className="hidden lg:flex items-center gap-5 text-[11.5px] font-semibold tracking-wide text-white/95 whitespace-nowrap shrink-0">
              <span className="inline-flex items-center gap-1.5">
                <Truck className="w-4 h-4" aria-hidden="true" />
                <span>GIAO NHANH 24H</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                <span>LINH KIỆN CHÍNH HÃNG</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <BookOpen className="w-4 h-4" aria-hidden="true" />
                <span>DATASHEET R&amp;D MIỄN PHÍ</span>
              </span>
            </div>
          </div>
        </div>
      </div>
    </header>
  );
}
