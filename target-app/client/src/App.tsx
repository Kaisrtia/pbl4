import { useCallback, useEffect, useRef, useState } from 'react';
import type { AuthUser, CartSummary, CategoryItem, ProductItem, ToastMessage } from './types/shop';
import {
  clearAuthSession,
  getAuthToken,
  getCachedUser,
  registerOverloadHandler,
  setAuthSession,
  shopApi,
} from './lib/api';
import { formatVnd } from './lib/format';
import { useUrlFilters } from './hooks/useUrlFilters';
import { Header } from './components/Header';
import { BentoHero } from './components/BentoHero';
import { CategoryStrip } from './components/CategoryStrip';
import { ProductGrid } from './components/ProductGrid';
import { ProductDetailModal } from './components/ProductDetailModal';
import { CartDrawer } from './components/CartDrawer';
import { AuthModal } from './components/AuthModal';
import { OrdersModal } from './components/OrdersModal';
import { DocumentsModal } from './components/DocumentsModal';
import { Footer } from './components/Footer';
import { ToastContainer } from './components/ToastContainer';
import { ServiceUnavailableView } from './components/ServiceUnavailableView';

const EMPTY_CART: CartSummary = { total_items: 0, total_price: 0, items: [] };

export function App() {
  const { filters, updateFilters } = useUrlFilters();

  const [serverOverloaded, setServerOverloaded] = useState(false);
  const [categories, setCategories] = useState<CategoryItem[]>([]);
  const [totalProducts, setTotalProducts] = useState(0);
  const [allProducts, setAllProducts] = useState<ProductItem[]>([]);
  const [products, setProducts] = useState<ProductItem[]>([]);
  const [productsLoading, setProductsLoading] = useState(true);
  const [productsErrorStatus, setProductsErrorStatus] = useState<number | null>(null);

  const [searchInput, setSearchInput] = useState(filters.search);
  const [cart, setCart] = useState<CartSummary>(EMPTY_CART);
  const [addingProductId, setAddingProductId] = useState<number | null>(null);
  const [checkingOut, setCheckingOut] = useState(false);

  const [user, setUser] = useState<AuthUser | null>(getCachedUser);
  const [cartOpen, setCartOpen] = useState(false);
  const [authOpen, setAuthOpen] = useState(false);
  const [ordersOpen, setOrdersOpen] = useState(false);
  const [docsOpen, setDocsOpen] = useState(false);

  const [selectedProduct, setSelectedProduct] = useState<ProductItem | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const [toast, setToast] = useState<ToastMessage | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const searchDebounceRef = useRef<number | null>(null);

  const notify = useCallback(
    (title: string, subtitle: string, variant: ToastMessage['variant'] = 'success') => {
      setToast({ id: Date.now(), title, subtitle, variant });
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
      toastTimerRef.current = window.setTimeout(() => setToast(null), 3200);
    },
    [],
  );

  useEffect(() => {
    registerOverloadHandler(() => {
      document.title = '503 Service Unavailable';
      setServerOverloaded(true);
    });
  }, []);

  // Sync local search input when URL changes via browser history
  useEffect(() => {
    setSearchInput(filters.search);
  }, [filters.search]);

  const loadCart = useCallback(async () => {
    const res = await shopApi.getCart();
    if (res.ok && res.data?.data) {
      setCart(res.data.data);
    }
  }, []);

  // Initial bootstrap: profile validation, categories, baseline catalog, cart
  useEffect(() => {
    const token = getAuthToken();
    if (token) {
      shopApi.getProfile().then((res) => {
        if (res.ok && res.data?.user) {
          setUser(res.data.user);
          setAuthSession(token, res.data.user);
        } else if (res.status === 401) {
          clearAuthSession();
          setUser(null);
          notify('Phiên hết hạn', 'Phiên làm việc trước đó đã hết hạn, vui lòng đăng nhập lại.', 'warning');
        }
      });
    }

    shopApi.getCategories().then((res) => {
      if (res.ok && res.data?.data) {
        setCategories(res.data.data.categories || []);
        setTotalProducts(
          res.data.data.total_products ??
            (res.data.data.categories || []).reduce((sum, c) => sum + (c.count || 0), 0),
        );
      }
    });

    shopApi.getProducts({}).then((res) => {
      if (res.ok && res.data?.data) {
        setAllProducts(res.data.data);
      }
    });

    void loadCart();
  }, [loadCart, notify]);

  // Load filtered product catalog whenever URL filter state changes
  const fetchFilteredProducts = useCallback(
    async (signal?: AbortSignal) => {
      setProductsLoading(true);
      setProductsErrorStatus(null);
      const res = await shopApi.getProducts(
        {
          category: filters.category,
          search: filters.search,
          sort: filters.sort,
        },
        signal,
      );
      if (signal?.aborted) return;

      if (!res.ok || !res.data) {
        if (res.status !== 503 && res.status !== 0) {
          setProductsErrorStatus(res.status || 500);
        }
        setProductsLoading(false);
        return;
      }

      setProducts(res.data.data || []);
      setProductsLoading(false);
    },
    [filters.category, filters.search, filters.sort],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void fetchFilteredProducts(ctrl.signal);
    return () => ctrl.abort();
  }, [fetchFilteredProducts]);

  // Sync deep-linked ?product=<id> into ProductDetailModal
  useEffect(() => {
    if (!filters.productId) {
      setSelectedProduct(null);
      setDetailLoading(false);
      return;
    }
    const fromCache =
      products.find((p) => p.id === filters.productId) ||
      allProducts.find((p) => p.id === filters.productId);
    if (fromCache) {
      setSelectedProduct(fromCache);
    }
    let cancelled = false;
    setDetailLoading(!fromCache);
    shopApi.getProductById(filters.productId).then((res) => {
      if (cancelled) return;
      if (res.ok && res.data?.data) {
        setSelectedProduct(res.data.data);
      } else if (!fromCache) {
        updateFilters({ productId: null });
      }
      setDetailLoading(false);
    });
    return () => {
      cancelled = true;
    };
  }, [filters.productId, products, allProducts, updateFilters]);

  const handleSelectCategory = useCallback(
    (slug: string, scrollToCatalog = false) => {
      updateFilters({ category: slug });
      if (scrollToCatalog) {
        document.getElementById('product-catalog')?.scrollIntoView({
          behavior: 'smooth',
          block: 'start',
        });
      }
    },
    [updateFilters],
  );

  const handleSearchChange = useCallback(
    (value: string) => {
      setSearchInput(value);
      if (searchDebounceRef.current) window.clearTimeout(searchDebounceRef.current);
      searchDebounceRef.current = window.setTimeout(() => {
        updateFilters({ search: value });
      }, 280);
    },
    [updateFilters],
  );

  const handleSearchSubmit = useCallback(() => {
    if (searchDebounceRef.current) window.clearTimeout(searchDebounceRef.current);
    updateFilters({ search: searchInput });
    document.getElementById('product-catalog')?.scrollIntoView({
      behavior: 'smooth',
      block: 'start',
    });
  }, [searchInput, updateFilters]);

  const handleAddToCart = useCallback(
    async (product: ProductItem, quantity = 1) => {
      setAddingProductId(product.id);
      try {
        const res = await shopApi.addToCart(product.id, quantity);
        if (res.ok && res.data?.data) {
          setCart(res.data.data);
          notify(
            'Đã thêm vào giỏ hàng',
            `${product.name} (×${quantity}) • ${formatVnd(product.price * quantity)}`,
            'success',
          );
        } else if (res.status === 503) {
          notify(
            '503 · Máy chủ quá tải',
            `Không thể cập nhật giỏ hàng sau ${res.durationMs}ms chờ xử lý`,
            'error',
          );
        } else if (res.status === 403) {
          notify('Truy cập bị hạn chế', 'Phiên truy cập tạm thời bị hạn chế, vui lòng thử lại sau', 'error');
        } else if (res.status === 429) {
          notify('Thao tác quá nhanh', 'Vui lòng chờ giây lát trước khi tiếp tục', 'warning');
        } else {
          notify('Không thể thêm sản phẩm', res.error || 'Lỗi kết nối máy chủ', 'error');
        }
      } finally {
        setAddingProductId(null);
      }
    },
    [notify],
  );

  const handleUpdateCartQty = useCallback(
    async (itemId: number, qty: number) => {
      if (qty < 1) {
        const res = await shopApi.removeCartItem(itemId);
        if (res.ok && res.data?.data) {
          setCart(res.data.data);
          notify('Đã xóa linh kiện', 'Đã cập nhật lại giỏ hàng', 'info');
        }
        return;
      }
      const res = await shopApi.updateCartItem(itemId, qty);
      if (res.ok && res.data?.data) {
        setCart(res.data.data);
      }
    },
    [notify],
  );

  const handleRemoveCartItem = useCallback(
    async (itemId: number) => {
      const res = await shopApi.removeCartItem(itemId);
      if (res.ok && res.data?.data) {
        setCart(res.data.data);
        notify('Đã xóa linh kiện', 'Đã cập nhật lại giỏ hàng', 'info');
      }
    },
    [notify],
  );

  const handleClearCart = useCallback(async () => {
    const res = await shopApi.clearCart();
    if (res.ok) {
      setCart(EMPTY_CART);
      notify('Đã làm trống giỏ hàng', 'Toàn bộ linh kiện đã được xóa', 'info');
    }
  }, [notify]);

  const handleOpenOrders = useCallback(() => {
    if (!user || !getAuthToken()) {
      notify('Yêu cầu đăng nhập', 'Vui lòng đăng nhập tài khoản để xem lịch sử đơn hàng.', 'warning');
      setAuthOpen(true);
      return;
    }
    setOrdersOpen(true);
  }, [user, notify]);

  const handleCheckout = useCallback(
    async (shippingAddress: string) => {
      if (!user || !getAuthToken()) {
        notify('Yêu cầu đăng nhập', 'Vui lòng đăng nhập tài khoản để tiến hành thanh toán.', 'warning');
        setCartOpen(false);
        setAuthOpen(true);
        return;
      }
      if (cart.items.length === 0) {
        notify('Giỏ hàng trống', 'Vui lòng chọn linh kiện trước khi thanh toán.', 'warning');
        return;
      }
      setCheckingOut(true);
      try {
        const res = await shopApi.checkout(shippingAddress);
        if (res.ok && res.data) {
          notify(
            'Thanh toán thành công',
            res.data.message || `Mã đơn: ${res.data.order.order_code}`,
            'success',
          );
          setCart(EMPTY_CART);
          setCartOpen(false);
          window.setTimeout(() => setOrdersOpen(true), 400);
        } else if (res.status === 401) {
          clearAuthSession();
          setUser(null);
          notify('Phiên hết hạn', 'Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.', 'warning');
          setAuthOpen(true);
        } else {
          notify('Lỗi thanh toán', res.error || 'Không thể tạo đơn hàng', 'error');
        }
      } finally {
        setCheckingOut(false);
      }
    },
    [user, cart.items.length, notify],
  );

  const handleLogout = useCallback(() => {
    clearAuthSession();
    setUser(null);
    notify('Đã đăng xuất', 'Hẹn gặp lại bạn!', 'info');
    void loadCart();
  }, [loadCart, notify]);

  if (serverOverloaded) {
    return <ServiceUnavailableView />;
  }

  return (
    <div className="min-h-screen flex flex-col bg-[#EEF2F6]">
      <Header
        categories={categories}
        totalProducts={totalProducts}
        activeCategory={filters.category}
        searchQuery={searchInput}
        cartCount={cart.total_items}
        user={user}
        onSelectCategory={handleSelectCategory}
        onSearchChange={handleSearchChange}
        onSearchSubmit={handleSearchSubmit}
        onOpenDocuments={() => setDocsOpen(true)}
        onOpenCart={() => setCartOpen(true)}
        onOpenAuth={() => setAuthOpen(true)}
        onOpenOrders={handleOpenOrders}
        onLogout={handleLogout}
      />

      <main
        id="main-content"
        className="flex-1 w-full max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-4 pb-8 space-y-4"
      >
        <BentoHero
          categories={categories}
          totalProducts={totalProducts}
          featuredProducts={allProducts}
          activeCategory={filters.category}
          onSelectCategory={handleSelectCategory}
          onSelectProduct={(prod) => updateFilters({ productId: prod.id })}
          onOpenDocuments={() => setDocsOpen(true)}
          onOpenOrders={handleOpenOrders}
          onOpenCart={() => setCartOpen(true)}
        />

        <CategoryStrip
          categories={categories}
          allProducts={allProducts}
          activeCategory={filters.category}
          onSelectCategory={handleSelectCategory}
          onOpenDocuments={() => setDocsOpen(true)}
        />

        <ProductGrid
          categories={categories}
          totalProducts={totalProducts}
          activeCategory={filters.category}
          sort={filters.sort}
          products={products}
          loading={productsLoading}
          errorStatus={productsErrorStatus}
          addingProductId={addingProductId}
          onSelectCategory={(slug) => handleSelectCategory(slug, false)}
          onSortChange={(sort) => updateFilters({ sort })}
          onClearFilters={() => {
            setSearchInput('');
            updateFilters({ category: 'all', search: '', sort: '' });
          }}
          onRetry={() => void fetchFilteredProducts()}
          onSelectProduct={(prod) => updateFilters({ productId: prod.id })}
          onAddToCart={(prod) => void handleAddToCart(prod, 1)}
        />
      </main>

      <Footer
        categories={categories}
        onSelectCategory={handleSelectCategory}
        onOpenDocuments={() => setDocsOpen(true)}
      />

      <ProductDetailModal
        product={selectedProduct}
        loading={detailLoading}
        onClose={() => updateFilters({ productId: null })}
        onAddToCart={handleAddToCart}
      />

      <CartDrawer
        open={cartOpen}
        cart={cart}
        isAuthenticated={Boolean(user && getAuthToken())}
        checkingOut={checkingOut}
        onClose={() => setCartOpen(false)}
        onUpdateQty={(id, qty) => void handleUpdateCartQty(id, qty)}
        onRemoveItem={(id) => void handleRemoveCartItem(id)}
        onClearCart={handleClearCart}
        onCheckout={handleCheckout}
      />

      <AuthModal
        open={authOpen}
        onClose={() => setAuthOpen(false)}
        onSuccess={(token, nextUser) => {
          setAuthSession(token, nextUser);
          setUser(nextUser);
          notify('Đăng nhập thành công', `Chào mừng ${nextUser.fullName || nextUser.username}`, 'success');
          void loadCart();
        }}
        onNotify={(title, subtitle, variant) => notify(title, subtitle, variant)}
      />

      <OrdersModal open={ordersOpen} onClose={() => setOrdersOpen(false)} />

      <DocumentsModal open={docsOpen} onClose={() => setDocsOpen(false)} />

      <ToastContainer toast={toast} />
    </div>
  );
}
