// ==============================================================================
// ElectroShop - Storefront Client Controller
// ==============================================================================

const API_BASE = window.API_BASE_URL || '/api';

// Product Image Mappings (High-resolution assets)
const PRODUCT_IMAGES = {
  'MCU-ARD-R4':
    'https://lh3.googleusercontent.com/aida-public/AB6AXuChuccybepULQ9tp5GLZODL-2QlIZmEw4dIMHHUqbJBuwl2vJ_dLRFTMzuVwpCYWVUG0xD34XJE-UrOh2-EqUv0zqYbXcKy2Cf5LyP2gFPXJpLa0DShLDdNzeqeC8MB3jeUzbDq5bBoRvUqrD5DFYnNZhq4fZ-zJNmD9lL7KJ8yITPj2t2AF20d3QilC6kxici_7gukoBTYIXYqf1b50xWn9ecgUAnPe9DMQlbiTD-yO34_kr2kI-j9',
  'MCU-ESP-32D':
    'https://lh3.googleusercontent.com/aida-public/AB6AXuDY1bC4I9h8H0jaKj6mc7bafN7-29X1mL1mdiAJpR9yX_bNUC8-uoiwn5kKqoDNCvqxtrU7o8pmrGmfVm31jjGZpCqZ66W1SBcSOr14lSo8rHeAg8Fv446VGW2rQ-DjjujUZL9_ygwspQeAarrtF5ZgN65VpqcOxac3XfBHvsYaHCEFM0-4CxbsaJHocNCVaZYObQg-hfuQ66L49yHbKyj155Fn2_Mz6CBmROtxKBsY2hf5-uk2ZEo4',
  'SEN-UC-SR04':
    'https://lh3.googleusercontent.com/aida-public/AB6AXuA5wasAV4ye6VnArPp0fKN4wqAalG9lCgZ4gWO6hzpYvITjhAxo0nWFVwTjKkdFzDPggm4qzlT-mH0gF56rfHs5trYd2RPtzdlvsD43Pwq4yuMx4hnVJRpufnlt6Xy3Ehy-2hnfE3iqCBbfYdxQy69XyVI4PD2x1Asn4G6C-zNL6t-w-NViCQP2F5MZiXZ5Yri5Y8OSfLvSnNxlpnmyfMwBrqMXHMSdmBB0bI7LIN6NfjFqIZvoAbRF',
  'PWR-LM-2596':
    'https://lh3.googleusercontent.com/aida-public/AB6AXuCsL-DvxrSEwrqr8bmuyfINzqEg7lvNAXP5yj3RQEGlfjzLAQr20_du_6aZyGAHImOV5sEhSMdXntke4bZUTv-3XtWHl1NC-gUhCIuXtyymIU8ySmqWqpdBcV_ucSZpG1xHg35n22V3U4vBFZpVLuqJL9JW_yngRyAI4FCJhlv6ZBazq_yekr5GAQCGaNKwnbW0JChxrEKtLhKeigq11Pyss-pWjxckjVyYcx8M2-h8GdDy3KCoIgUf',
  'SEN-DHT-22':
    'https://lh3.googleusercontent.com/aida-public/AB6AXuCLhXO1pOPLztRCbbOiiKK3PbqQRwGaCRPb5TBXHhPbIZXd75Zk6erRiHRipxkqFIH2_K2V_ZoAheoZsm3QgwMKFBQM39BL8R_gW_NWcMc4IC9QbUxDhlnxvRqQCilZejwuZOO7UohZk8EOySnPYBLxbVAGHrbmNRNMn_Yhn_vCE3rMUP4RJE9sDeAnMsHzBybvkNUeOcBxczLClGmWOSj798as2ArCwWwA7JDzmtCvlrjHF2JvhIMv',
  'MOD-RLY-4CH':
    'https://lh3.googleusercontent.com/aida-public/AB6AXuAlue1QWOPut50HJxfUSiJkK4z6gWj-5CC-ByJlhMV3tKEcjd10RVGOMNV98koiPdz_GC7-nP_gZ2gSkHLTnPOukdVjcmaLLhPMTs74yPJ-B-ZPpw7cXZADNVvAYHk5fqq5FBTj_Z3cp_2H36wc0ztOSCTXHf6r4WWwebDW3T3PO7o6fw-_WxrlblqRq_Gb-owG1DVoVptr06NOiKdbBs4xpWp0C90BDolb39LKK7RJ0Rt0443_6oZ6',
};

// Global Application State
let appState = {
  currentCategory: 'all',
  currentSearch: '',
  currentSort: '',
  cart: { total_items: 0, total_price: 0, items: [] },
  currentUser: null,
  serverOverloaded: false,
  inFlightRequests: 0,
};

function updateServerHealthUI(mode, durationMs, detailMessage) {
  const pill = document.getElementById('server-health-pill');
  const dot = document.getElementById('server-health-dot');
  const text = document.getElementById('server-health-text');
  const banner = document.getElementById('server-overload-banner');
  const latencyBadge = document.getElementById('overload-latency-badge');
  const detailEl = document.getElementById('overload-detail-text');

  if (pill && dot && text) {
    if (mode === 'overloaded') {
      pill.className =
        'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-rose-600 border border-rose-300 text-white text-[11px] font-mono font-bold tabular-nums whitespace-nowrap shadow-sm animate-pulse';
      dot.className = 'w-2 h-2 rounded-full bg-white shrink-0';
      text.textContent = `503 QUÁ TẢI · ${durationMs}ms`;
    } else if (mode === 'slow') {
      pill.className =
        'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-amber-500 border border-amber-200 text-slate-950 text-[11px] font-mono font-bold tabular-nums whitespace-nowrap shadow-sm animate-pulse';
      dot.className = 'w-2 h-2 rounded-full bg-slate-950 shrink-0';
      text.textContent = durationMs ? `CHẬM · ${durationMs}ms` : 'PHẢN HỒI CHẬM...';
    } else {
      pill.className =
        'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900/25 border border-white/25 text-white text-[11px] font-mono font-semibold tabular-nums whitespace-nowrap transition-all';
      dot.className = 'w-2 h-2 rounded-full bg-emerald-300 shrink-0';
      text.textContent = durationMs ? `ONLINE · ${durationMs}ms` : 'ONLINE';
    }
  }

  if (mode === 'overloaded') {
    appState.serverOverloaded = true;
    if (banner) banner.classList.remove('hidden');
    if (latencyBadge) latencyBadge.textContent = `Độ trễ: ${durationMs} ms (Timeout / Queue Full)`;
    if (detailEl && detailMessage) {
      detailEl.textContent = detailMessage;
    }
  } else if (mode === 'healthy') {
    const wasOverloaded = appState.serverOverloaded;
    appState.serverOverloaded = false;
    if (banner) banner.classList.add('hidden');
    if (wasOverloaded) {
      showToast('Máy chủ đã phục hồi', `Phản hồi ổn định trở lại (${durationMs}ms)`);
    }
  }
}

async function retryStorefrontConnection() {
  const btn = document.getElementById('btn-retry-storefront');
  if (btn) {
    btn.disabled = true;
    btn.classList.add('opacity-75');
  }
  try {
    await Promise.all([fetchCategories(), fetchProducts(), fetchCart()]);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.classList.remove('opacity-75');
    }
  }
}

// ------------------------------------------------------------------------------
// 1. HTTP API WRAPPER
// ------------------------------------------------------------------------------
function getSessionId() {
  let sid = localStorage.getItem('es_session_id');
  if (!sid || sid === 'demo-guest-session-pbl4') {
    sid = 'guest-' + Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
    localStorage.setItem('es_session_id', sid);
  }
  return sid;
}

function getAuthToken() {
  return localStorage.getItem('es_access_token');
}

/**
 * Universal Storefront API Fetcher
 */
async function apiFetch(endpoint, options = {}) {
  const url = endpoint.startsWith('http') ? endpoint : `${API_BASE}${endpoint}`;
  const timeoutMs = options.timeoutMs || 8000;
  const fetchOptions = { ...options };
  delete fetchOptions.timeoutMs;

  const headers = {
    'Accept': 'application/json, text/plain, */*',
    'x-session-id': getSessionId(),
    ...(fetchOptions.headers || {}),
  };

  const token = getAuthToken();
  if (token && !headers['Authorization']) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  if (
    fetchOptions.body &&
    typeof fetchOptions.body === 'object' &&
    !(fetchOptions.body instanceof FormData)
  ) {
    headers['Content-Type'] = 'application/json';
    fetchOptions.body = JSON.stringify(fetchOptions.body);
  }

  const startTime = performance.now();
  let status = 0;
  let responseData = null;
  appState.inFlightRequests += 1;
  const slowTimer = setTimeout(() => {
    if (!appState.serverOverloaded) {
      updateServerHealthUI('slow');
    }
  }, 420);

  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(timeoutMs),
      ...fetchOptions,
      headers,
    });
    clearTimeout(slowTimer);
    status = res.status;
    const durationMs = Math.round(performance.now() - startTime);

    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      responseData = await res.json();
    } else {
      responseData = await res.text();
    }

    if (!res.ok) {
      const errorMsg =
        (responseData && responseData.message) ||
        (responseData && responseData.error) ||
        `HTTP ${status}`;
      if (status === 503) {
        updateServerHealthUI('overloaded', durationMs, errorMsg);
      } else if (!appState.serverOverloaded) {
        updateServerHealthUI(durationMs > 800 ? 'slow' : 'healthy', durationMs);
      }
      return {
        ok: false,
        status,
        data: responseData,
        error: errorMsg,
        durationMs,
      };
    }

    updateServerHealthUI(durationMs > 800 ? 'slow' : 'healthy', durationMs);
    return {
      ok: true,
      status,
      data: responseData,
      durationMs,
    };
  } catch (err) {
    clearTimeout(slowTimer);
    const durationMs = Math.round(performance.now() - startTime);
    updateServerHealthUI(
      'overloaded',
      durationMs,
      'Máy chủ không phản hồi hoặc kết nối đã hết thời gian chờ (Timeout).',
    );
    return {
      ok: false,
      status: 0,
      error: err.message,
      durationMs,
    };
  } finally {
    appState.inFlightRequests = Math.max(0, appState.inFlightRequests - 1);
  }
}

/**
 * Escapes HTML special characters for safe DOM rendering
 */
function escapeText(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[c]);
}

// ------------------------------------------------------------------------------
// 2. PRODUCTS & CATEGORIES CONTROLLER
// ------------------------------------------------------------------------------
async function fetchCategories(options = {}) {
  const res = await apiFetch('/products/categories', options);
  if (!res.ok || !res.data) return;

  const categories = res.data.data?.categories || [];
  const container = document.getElementById('filter-container');
  const totalCount = res.data.data?.total_products ?? categories.reduce((sum, c) => sum + (c.count || 0), 0);

  // 1. Render Filter Pills in #filter-container
  if (container) {
    let html = `
      <button
        data-cat="all"
        class="category-pill ${appState.currentCategory === 'all' ? 'active-pill bg-slate-900 text-white shadow-sm' : 'bg-slate-100 text-slate-600 hover:text-slate-900 hover:bg-slate-200/80'} px-3.5 py-1.5 rounded-full text-[13px] font-medium transition-all whitespace-nowrap shrink-0 tabular-nums"
        onclick="filterItems('all', this)">
        Tất cả (${totalCount})
      </button>
    `;

    categories.forEach((cat) => {
      const isActive = appState.currentCategory === cat.slug;
      html += `
        <button
          data-cat="${cat.slug}"
          class="category-pill ${isActive ? 'active-pill bg-slate-900 text-white shadow-sm' : 'bg-slate-100 text-slate-600 hover:text-slate-900 hover:bg-slate-200/80'} px-3.5 py-1.5 rounded-full text-[13px] font-medium transition-all whitespace-nowrap shrink-0 tabular-nums"
          onclick="filterItems('${cat.slug}', this)">
          ${cat.name} (${cat.count || 0})
        </button>
      `;
    });

    container.innerHTML = html;
  }

  // 2. Sync Header Tier-2 #category-select options
  const catSelect = document.getElementById('category-select');
  if (catSelect) {
    let optionsHtml = `<option value="all">Tất cả (${totalCount})</option>`;
    categories.forEach((cat) => {
      optionsHtml += `<option value="${cat.slug}">${cat.name}</option>`;
    });
    catSelect.innerHTML = optionsHtml;
    catSelect.value = appState.currentCategory || 'all';
  }

  // 3. Sync Bento Sidebar dynamic counts ([data-cat-count]) & Category Tiles ([data-tile-count])
  const allCountEl = document.querySelector('[data-cat-count="all"]');
  if (allCountEl) allCountEl.textContent = `(${totalCount})`;

  categories.forEach((cat) => {
    const count = cat.count || 0;
    const sidebarCountEl = document.querySelector(`[data-cat-count="${cat.slug}"]`);
    if (sidebarCountEl) sidebarCountEl.textContent = `(${count})`;

    const tileCountEl = document.querySelector(`[data-tile-count="${cat.slug}"]`);
    if (tileCountEl) tileCountEl.textContent = `${count} sản phẩm`;
  });
}

async function fetchProducts(options = {}) {
  const grid = document.getElementById('product-grid');
  if (!grid) return;

  // Render loading skeleton
  grid.innerHTML = Array(6)
    .fill(0)
    .map(
      () => `
      <div class="bg-white rounded-xl border border-[#E2E8F0] p-3.5 flex flex-col h-full animate-pulse">
        <div class="w-full aspect-[4/3] max-h-[180px] bg-[#F8FAFC] border border-slate-100 rounded-lg mb-2.5"></div>
        <div class="flex-1 space-y-2 pb-2.5">
          <div class="h-3.5 bg-slate-100 rounded w-1/3"></div>
          <div class="h-5 bg-slate-100 rounded w-3/4"></div>
          <div class="h-3.5 bg-slate-100 rounded w-full"></div>
          <div class="flex items-center gap-1 pt-1 overflow-hidden">
            <div class="h-5 bg-slate-100 rounded w-16 shrink-0"></div>
            <div class="h-5 bg-slate-100 rounded w-16 shrink-0"></div>
            <div class="h-5 bg-slate-100 rounded w-14 shrink-0"></div>
          </div>
        </div>
        <div class="mt-auto pt-2.5 border-t border-slate-100 flex items-center justify-between gap-2">
          <div class="h-7 bg-slate-100 rounded w-24"></div>
          <div class="h-9 bg-slate-100 rounded-lg w-28"></div>
        </div>
      </div>
    `,
    )
    .join('');

  const params = new URLSearchParams();
  if (appState.currentCategory && appState.currentCategory !== 'all') {
    params.set('category', appState.currentCategory);
  }
  if (appState.currentSearch.trim()) {
    params.set('search', appState.currentSearch.trim());
  }
  if (appState.currentSort) {
    params.set('sort', appState.currentSort);
  }

  const queryStr = params.toString() ? `?${params.toString()}` : '';
  const res = await apiFetch(`/products${queryStr}`, options);

  if (!res.ok || !res.data) {
    if (res.status === 503 || res.status === 0) {
      grid.innerHTML = `
        <div class="col-span-full py-12 px-6 text-center rounded-2xl border-2 border-rose-300 bg-rose-50/90 text-rose-950 shadow-sm space-y-3">
          <div class="w-14 h-14 mx-auto rounded-2xl bg-rose-600 text-white flex items-center justify-center shadow-sm">
            <span class="material-symbols-outlined text-3xl">cloud_off</span>
          </div>
          <div class="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-rose-200/80 text-rose-900 font-mono text-[11.5px] font-bold tabular-nums">
            <span>${res.status === 503 ? 'HTTP 503 · SERVICE UNAVAILABLE' : 'CONNECTION TIMEOUT'}</span>
            <span>•</span>
            <span>${res.durationMs} ms</span>
          </div>
          <h3 class="text-[17px] font-bold text-rose-950">Máy chủ cửa hàng tạm thời ngưng phản hồi</h3>
          <p class="text-[13px] text-rose-800 max-w-xl mx-auto leading-relaxed">
            ${escapeText(res.error || 'Tài nguyên xử lý của máy chủ đang bị quá tải nghiêm trọng. Không thể truy xuất danh mục linh kiện lúc này.')}
          </p>
          <div class="pt-1">
            <button
              type="button"
              onclick="retryStorefrontConnection()"
              class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 active:scale-95 text-white text-[13px] font-semibold shadow-sm transition-all cursor-pointer">
              <span class="material-symbols-outlined text-[17px]">refresh</span>
              <span>Thử tải lại cửa hàng</span>
            </button>
          </div>
        </div>
      `;
      return;
    }
    if (res.status === 403) {
      grid.innerHTML = `
        <div class="col-span-full py-14 px-6 text-center rounded-2xl border border-rose-200 bg-rose-50/70 text-rose-900">
          <span class="material-symbols-outlined text-4xl text-rose-500 mb-2">block</span>
          <p class="font-bold text-rose-900">Truy cập tạm thời bị hạn chế</p>
          <p class="text-[13px] text-rose-700 mt-1">Vui lòng thử tải lại trang sau ít phút.</p>
        </div>
      `;
      return;
    }
    grid.innerHTML = `
      <div class="col-span-full py-16 text-center text-slate-500">
        <span class="material-symbols-outlined text-4xl text-rose-400 mb-2">cloud_off</span>
        <p class="font-medium text-slate-700">Không thể kết nối đến máy chủ cửa hàng</p>
        <p class="text-[12px] text-slate-500 mt-1">Vui lòng kiểm tra kết nối mạng và thử lại.</p>
      </div>
    `;
    return;
  }

  const products = res.data.data || [];
  if (products.length === 0) {
    grid.innerHTML = `
      <div class="col-span-full py-16 text-center text-slate-500">
        <span class="material-symbols-outlined text-4xl text-slate-300 mb-2">search_off</span>
        <p class="font-medium text-slate-700">Không tìm thấy linh kiện phù hợp</p>
        <p class="text-[12px] text-slate-500 mt-1">Thử đổi từ khóa tìm kiếm hoặc chọn danh mục khác</p>
      </div>
    `;
    return;
  }

  grid.innerHTML = products
    .map((prod) => {
      const imgSrc = PRODUCT_IMAGES[prod.sku] || prod.image_url || '/assets/product-placeholder.svg';
      const formattedPrice = new Intl.NumberFormat('vi-VN').format(prod.price) + ' ₫';
      const specs = Array.isArray(prod.specs) ? prod.specs.slice(0, 3) : [];

      return `
      <article
        class="product-item group bg-white rounded-xl border border-[#E2E8F0] p-3.5 flex flex-col h-full hover:-translate-y-0.5 hover:shadow-md hover:border-emerald-300 transition-all duration-200"
        data-id="${prod.id}"
        data-cat="${prod.category_slug}">
        <!-- Thumbnail Container -->
        <div class="relative w-full aspect-[4/3] max-h-[180px] rounded-lg overflow-hidden bg-[#F8FAFC] border border-slate-100 mb-2.5 flex items-center justify-center shrink-0">
          <img alt="${prod.name}"
            class="w-full h-full object-cover group-hover:scale-105 transition-transform duration-500 ease-out"
            src="${imgSrc}" onerror="this.onerror=null;this.src='/assets/product-placeholder.svg'">
          <div class="absolute top-2.5 left-2.5 flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-white/95 backdrop-blur-sm border border-slate-200/80 text-[11px] font-medium text-slate-700 shadow-sm tabular-nums">
            <span class="w-1.5 h-1.5 rounded-full ${prod.stock > 0 ? 'bg-emerald-500' : 'bg-rose-500'}"></span>
            <span>${prod.stock > 0 ? `Sẵn hàng (${prod.stock})` : 'Tạm hết'}</span>
          </div>
          <div class="absolute top-2.5 right-2.5 px-2 py-0.5 rounded-md bg-white/90 backdrop-blur-sm font-mono text-[10px] text-slate-600 font-semibold border border-slate-200/80 tabular-nums">
            ${prod.sku}
          </div>
        </div>
        <!-- Product Details -->
        <div class="flex flex-col flex-1 pb-2.5">
          <span class="text-[11px] font-medium text-slate-500 leading-4 block truncate">${prod.brand}</span>
          <h3 class="text-[15px] font-semibold text-slate-900 group-hover:text-[#059669] transition-colors leading-snug line-clamp-2 min-h-[2.5rem] mt-0.5">
            ${prod.name}
          </h3>
          <p class="text-[12px] text-slate-600 line-clamp-2 min-h-[2.1rem] leading-[1.4] mt-1">
            ${prod.description}
          </p>
          <!-- Technical Specs Tags (Strict 1-line row, max 3 specs) -->
          <div class="flex items-center gap-1 overflow-hidden whitespace-nowrap pt-2">
            ${specs.map((s) => `<span class="shrink-0 px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 font-mono text-[10.5px] leading-4">${s}</span>`).join('')}
          </div>
        </div>
        <!-- Card Footer -->
        <div class="mt-auto pt-2.5 border-t border-slate-100 flex items-center justify-between gap-2">
          <div class="min-w-0">
            <span class="block text-[10px] text-slate-500 uppercase tracking-wider font-medium leading-3">Giá bán lẻ</span>
            <span class="block text-[16px] font-bold text-slate-900 tabular-nums leading-tight mt-0.5">${formattedPrice}</span>
          </div>
          <button
            class="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#0F172A] hover:bg-[#10B981] active:scale-95 text-white text-[12.5px] font-semibold transition-all shadow-sm shrink-0 whitespace-nowrap cursor-pointer"
            onclick="handleAddToCart(${prod.id}, '${prod.name.replace(/'/g, "\\'")}', ${prod.price})">
            <span class="material-symbols-outlined text-[16px]">add_shopping_cart</span>
            <span>Thêm giỏ</span>
          </button>
        </div>
      </article>
    `;
    })
    .join('');
}

function filterItems(category, btnElement) {
  appState.currentCategory = category;

  // 1. Sync Filter Pills (.category-pill)
  document.querySelectorAll('.category-pill').forEach((btn) => {
    btn.classList.remove('bg-slate-900', 'text-white', 'shadow-sm', 'active-pill');
    btn.classList.add('bg-slate-100', 'text-slate-600', 'hover:text-slate-900', 'hover:bg-slate-200/80');
  });
  const targetPill = btnElement || document.querySelector(`.category-pill[data-cat="${category}"]`);
  if (targetPill) {
    targetPill.classList.remove('bg-slate-100', 'text-slate-600', 'hover:text-slate-900', 'hover:bg-slate-200/80');
    targetPill.classList.add('bg-slate-900', 'text-white', 'shadow-sm', 'active-pill');
  }

  // 2. Sync Header Tier-1 Nav Links (.nav-cat-link)
  document.querySelectorAll('.nav-cat-link').forEach((link) => {
    const isMatch = link.getAttribute('data-nav-cat') === category;
    link.classList.toggle('text-slate-900', isMatch);
    link.classList.toggle('font-semibold', isMatch);
    link.classList.toggle('after:opacity-100', isMatch);
    link.classList.toggle('text-slate-600', !isMatch);
    link.classList.toggle('hover:text-slate-900', !isMatch);
    link.classList.toggle('after:opacity-0', !isMatch);
  });

  // 3. Sync Header Tier-2 Category Select (#category-select)
  const catSelect = document.getElementById('category-select');
  if (catSelect && catSelect.value !== category) {
    catSelect.value = category;
  }

  // 4. Sync Bento Hero Left Sidebar (.sidebar-cat-link)
  document.querySelectorAll('.sidebar-cat-link').forEach((btn) => {
    const isMatch = btn.getAttribute('data-cat') === category;
    btn.classList.toggle('bg-emerald-50', isMatch);
    btn.classList.toggle('text-emerald-700', isMatch);
    btn.classList.toggle('font-semibold', isMatch);
    btn.classList.toggle('text-slate-600', !isMatch);
    btn.classList.toggle('font-medium', !isMatch);
    btn.classList.toggle('hover:bg-slate-50', !isMatch);
    btn.classList.toggle('hover:text-slate-900', !isMatch);
  });

  fetchProducts();
}

let searchDebounceTimer = null;
function handleSearchInput(value) {
  appState.currentSearch = value;
  clearTimeout(searchDebounceTimer);
  searchDebounceTimer = setTimeout(() => {
    fetchProducts();
  }, 300);
}

function handleSortChange(sortValue) {
  appState.currentSort = sortValue;
  fetchProducts();
}

// ------------------------------------------------------------------------------
// 3. CART API OPERATIONS & CART DRAWER
// ------------------------------------------------------------------------------
async function fetchCart(options = {}) {
  const res = await apiFetch('/cart', options);
  if (res.ok && res.data && res.data.data) {
    appState.cart = res.data.data;
    updateCartBadge(appState.cart.total_items || 0);
  }
}

function updateCartBadge(count) {
  const badge = document.getElementById('header-cart-count');
  if (badge) badge.textContent = count;
}

async function handleAddToCart(productId, name, price) {
  const res = await apiFetch('/cart', {
    method: 'POST',
    body: { productId, quantity: 1 },
  });

  if (res.ok && res.data && res.data.data) {
    appState.cart = res.data.data;
    updateCartBadge(appState.cart.total_items || 0);
    const formatted = new Intl.NumberFormat('vi-VN').format(price) + ' ₫';
    showToast('Đã thêm vào giỏ hàng', `${name} • ${formatted}`);
  } else if (res.status === 503) {
    showToast('503 · Máy chủ quá tải', `Không thể cập nhật giỏ hàng sau ${res.durationMs}ms chờ xử lý`);
  } else if (res.status === 403) {
    showToast('Truy cập bị hạn chế', 'Phiên truy cập tạm thời bị hạn chế, vui lòng thử lại sau');
  } else if (res.status === 429) {
    showToast('Thao tác quá nhanh', 'Vui lòng chờ giây lát trước khi tiếp tục');
  } else {
    showToast('Không thể thêm sản phẩm', res.error || 'Lỗi kết nối máy chủ');
  }
}

async function updateCartItemQuantity(itemId, quantity) {
  if (quantity < 1) {
    return removeCartItem(itemId);
  }
  const res = await apiFetch(`/cart/items/${itemId}`, {
    method: 'PATCH',
    body: { quantity },
  });
  if (res.ok && res.data && res.data.data) {
    appState.cart = res.data.data;
    updateCartBadge(appState.cart.total_items || 0);
    renderCartModal();
  }
}

async function removeCartItem(itemId) {
  const res = await apiFetch(`/cart/items/${itemId}`, { method: 'DELETE' });
  if (res.ok && res.data && res.data.data) {
    appState.cart = res.data.data;
    updateCartBadge(appState.cart.total_items || 0);
    renderCartModal();
    showToast('Đã xóa linh kiện', 'Đã cập nhật lại giỏ hàng');
  }
}

async function clearEntireCart() {
  const res = await apiFetch('/cart', { method: 'DELETE' });
  if (res.ok) {
    appState.cart = { total_items: 0, total_price: 0, items: [] };
    updateCartBadge(0);
    renderCartModal();
    showToast('Đã làm trống giỏ hàng', 'Toàn bộ linh kiện đã được xóa');
  }
}

function openCartModal() {
  renderCartModal();
  const modal = document.getElementById('cart-modal');
  const card = document.getElementById('cart-modal-card');
  if (modal && card) {
    modal.classList.remove('opacity-0', 'pointer-events-none');
    card.classList.remove('translate-x-full');
  }
}

function closeCartModal() {
  const modal = document.getElementById('cart-modal');
  const card = document.getElementById('cart-modal-card');
  if (modal && card) {
    card.classList.add('translate-x-full');
    modal.classList.add('opacity-0', 'pointer-events-none');
  }
}

function renderCartModal() {
  const container = document.getElementById('cart-items-container');
  const totalElem = document.getElementById('cart-total-price');
  if (!container || !totalElem) return;

  const items = appState.cart.items || [];
  totalElem.textContent = new Intl.NumberFormat('vi-VN').format(appState.cart.total_price || 0) + ' ₫';

  if (items.length === 0) {
    container.innerHTML = `
      <div class="py-16 text-center text-slate-500">
        <span class="material-symbols-outlined text-4xl text-slate-300 mb-2">shopping_bag</span>
        <p class="font-medium text-slate-700">Giỏ hàng đang trống</p>
        <p class="text-[12px] text-slate-500 mt-1">Chọn linh kiện từ danh mục để bắt đầu</p>
      </div>
    `;
    return;
  }

  container.innerHTML = items
    .map((item) => {
      const imgSrc = PRODUCT_IMAGES[item.sku] || item.image_url || 'https://placehold.co/100x100';
      const formattedSubtotal = new Intl.NumberFormat('vi-VN').format(item.subtotal) + ' ₫';

      return `
      <div class="flex items-center justify-between gap-3 p-3 bg-slate-50 rounded-xl border border-[#e2e8f0]">
        <div class="w-14 h-14 rounded-lg overflow-hidden bg-white border border-slate-200/70 shrink-0">
          <img src="${imgSrc}" onerror="this.onerror=null;this.src='/assets/product-placeholder.svg'" alt="${item.name}" class="w-full h-full object-cover">
        </div>
        <div class="flex-1 min-w-0">
          <h4 class="text-[13px] font-semibold text-slate-900 truncate">${item.name}</h4>
          <span class="text-[11px] font-mono text-slate-500 tabular-nums">${item.sku}</span>
          <div class="text-[13px] font-bold text-slate-900 mt-0.5 tabular-nums">${formattedSubtotal}</div>
        </div>
        <div class="flex items-center gap-1.5 shrink-0">
          <button class="w-7 h-7 rounded-lg bg-white border border-slate-200 text-slate-700 hover:bg-slate-100 flex items-center justify-center font-bold text-sm cursor-pointer"
            onclick="updateCartItemQuantity(${item.id}, ${item.quantity - 1})">-</button>
          <span class="font-mono text-xs font-semibold w-5 text-center tabular-nums">${item.quantity}</span>
          <button class="w-7 h-7 rounded-lg bg-white border border-slate-200 text-slate-700 hover:bg-slate-100 flex items-center justify-center font-bold text-sm cursor-pointer"
            onclick="updateCartItemQuantity(${item.id}, ${item.quantity + 1})">+</button>
          <button class="w-7 h-7 rounded-lg text-rose-500 hover:bg-rose-50 flex items-center justify-center ml-0.5 cursor-pointer"
            onclick="removeCartItem(${item.id})">
            <span class="material-symbols-outlined text-[17px]">delete</span>
          </button>
        </div>
      </div>
    `;
    })
    .join('');
}

// ------------------------------------------------------------------------------
// 4. AUTHENTICATION & USER PROFILE CONTROLLER (JWT AUTHORIZATION)
// ------------------------------------------------------------------------------
function clearAuthFeedback() {
  const box = document.getElementById('auth-feedback-box');
  if (box) {
    box.classList.add('hidden');
    box.innerHTML = '';
  }
}

function renderAuthFeedback(variant, title, detailsHtml) {
  const box = document.getElementById('auth-feedback-box');
  if (!box) return;
  const styles = {
    error: 'bg-rose-50 border-rose-200 text-rose-800',
    warning: 'bg-amber-50 border-amber-200 text-amber-900',
  };
  box.className = `rounded-xl border p-3 text-[12px] leading-relaxed space-y-1 ${styles[variant] || styles.error}`;
  box.innerHTML = `
    <div class="font-semibold text-[12px]">${escapeText(title)}</div>
    <div class="text-[11.5px] space-y-0.5">${detailsHtml}</div>
  `;
}

function openAuthModal() {
  clearAuthFeedback();
  const modal = document.getElementById('auth-modal');
  const card = document.getElementById('auth-modal-card');
  if (modal && card) {
    modal.classList.remove('opacity-0', 'pointer-events-none');
    card.classList.remove('scale-95');
    card.classList.add('scale-100');
  }
}

function closeAuthModal() {
  const modal = document.getElementById('auth-modal');
  const card = document.getElementById('auth-modal-card');
  if (modal && card) {
    card.classList.remove('scale-100');
    card.classList.add('scale-95');
    modal.classList.add('opacity-0', 'pointer-events-none');
  }
}

function toggleUserMenuOrOpenAuth() {
  if (!appState.currentUser) {
    openAuthModal();
    return;
  }
  const dropdown = document.getElementById('user-dropdown-menu');
  if (dropdown) {
    dropdown.classList.toggle('hidden');
  }
}

// Global click listener to close dropdown when clicking outside
document.addEventListener('click', (e) => {
  const wrapper = document.getElementById('auth-dropdown-wrapper');
  const dropdown = document.getElementById('user-dropdown-menu');
  if (dropdown && wrapper && !wrapper.contains(e.target)) {
    dropdown.classList.add('hidden');
  }
});

async function handleAuthSubmit(e) {
  e.preventDefault();
  const username = document.getElementById('modal-username').value;
  const password = document.getElementById('modal-password').value;

  const res = await apiFetch('/auth/login', {
    method: 'POST',
    body: { username, password },
  });

  if (res.ok && res.data) {
    const payload = res.data;
    localStorage.setItem('es_access_token', payload.access_token);
    localStorage.setItem('es_user', JSON.stringify(payload.user));
    appState.currentUser = payload.user;

    updateHeaderAuthUI();
    closeAuthModal();
    showToast(
      'Đăng nhập thành công',
      `Chào mừng ${payload.user.fullName || payload.user.username}`,
    );

    fetchCart();
  } else if (res.status === 503) {
    renderAuthFeedback(
      'error',
      `HTTP 503 — Máy chủ quá tải tạm thời (${res.durationMs}ms)`,
      `<p>${escapeText(res.error || 'Dịch vụ xác thực đang bị nghẽn do máy chủ quá tải tài nguyên.')}</p>`,
    );
    showToast('503 · Máy chủ quá tải', 'Dịch vụ đăng nhập tạm thời gián đoạn');
  } else if (res.status === 403) {
    renderAuthFeedback(
      'error',
      'Truy cập tạm thời bị hạn chế',
      '<p>Phiên đăng nhập từ thiết bị này đang tạm bị hạn chế. Vui lòng thử lại sau.</p>',
    );
    showToast('Truy cập bị hạn chế', 'Vui lòng thử lại sau ít phút');
  } else if (res.status === 401 || res.status === 400) {
    renderAuthFeedback(
      'error',
      'Đăng nhập không thành công',
      '<p>Tên đăng nhập hoặc mật khẩu không chính xác. Vui lòng kiểm tra lại.</p>',
    );
    showToast('Đăng nhập thất bại', 'Sai tài khoản hoặc mật khẩu');
  } else if (res.status === 429) {
    renderAuthFeedback(
      'warning',
      'Thao tác quá nhanh',
      '<p>Bạn đã thử đăng nhập nhiều lần liên tiếp. Vui lòng đợi một lát rồi thử lại.</p>',
    );
    showToast('Thao tác quá nhanh', 'Vui lòng chờ giây lát rồi thử lại');
  } else {
    renderAuthFeedback(
      'error',
      'Không thể kết nối máy chủ',
      `<p>${escapeText(res.error || 'Vui lòng thử lại sau.')}</p>`,
    );
    showToast('Lỗi đăng nhập', res.error || 'Không thể đăng nhập');
  }
}

function handleLogout() {
  localStorage.removeItem('es_access_token');
  localStorage.removeItem('es_user');
  appState.currentUser = null;

  const dropdown = document.getElementById('user-dropdown-menu');
  if (dropdown) dropdown.classList.add('hidden');

  updateHeaderAuthUI();
  showToast('Đã đăng xuất', 'Hẹn gặp lại bạn!');
  fetchCart();
}

function updateHeaderAuthUI() {
  const authBtn = document.getElementById('header-auth-btn');
  const dropdown = document.getElementById('user-dropdown-menu');
  const nameElem = document.getElementById('user-menu-fullname');
  const roleElem = document.getElementById('user-menu-role');
  const avatarElem = document.getElementById('user-avatar-initials');

  if (!authBtn) return;

  if (appState.currentUser) {
    const user = appState.currentUser;
    const initial = (user.username || 'U').charAt(0).toUpperCase();

    authBtn.innerHTML = `
      <span class="w-2 h-2 rounded-full bg-emerald-500 shrink-0"></span>
      <span class="font-semibold max-w-[112px] truncate">${user.fullName || user.username}</span>
      <span class="px-1.5 py-0.5 rounded-full bg-slate-100 group-hover:bg-slate-800 text-[10px] font-mono font-bold text-slate-600 group-hover:text-slate-200 uppercase shrink-0">${user.role}</span>
      <span class="material-symbols-outlined text-[16px] text-slate-400 group-hover:text-slate-300 shrink-0">expand_more</span>
    `;

    if (nameElem) nameElem.textContent = user.fullName || user.username;
    if (roleElem) roleElem.textContent = `Vai trò: ${user.role} (ID: ${user.id || user.sub})`;
    if (avatarElem) avatarElem.textContent = initial;
  } else {
    if (dropdown) dropdown.classList.add('hidden');
    authBtn.innerHTML = `
      <span class="material-symbols-outlined text-[17px]">person</span>
      <span>Đăng nhập</span>
    `;
  }
}

/**
 * Xử lý thanh toán đơn hàng
 */
async function handleCheckout() {
  // 1. Kiểm tra trạng thái đăng nhập
  if (!appState.currentUser || !getAuthToken()) {
    showToast('Yêu cầu đăng nhập', 'Vui lòng đăng nhập tài khoản để tiến hành thanh toán.');
    closeCartModal();
    openAuthModal();
    return;
  }

  const items = appState.cart.items || [];
  if (items.length === 0) {
    showToast('Giỏ hàng trống', 'Vui lòng chọn linh kiện trước khi tiến hành thanh toán!');
    return;
  }

  showToast('Đang xử lý', 'Đang khởi tạo đơn hàng của bạn...');

  const res = await apiFetch('/cart/checkout', {
    method: 'POST',
    body: {
      shippingAddress: '54 Nguyễn Lương Bằng, Liên Chiểu, Đà Nẵng',
    },
  });

  if (res.ok && res.data) {
    const order = res.data.order;
    showToast(
      'Thanh toán thành công',
      res.data.message || `Mã đơn: ${order.order_code}`,
    );

    // Xóa sạch giỏ hàng trên UI
    appState.cart = { total_items: 0, total_price: 0, items: [] };
    updateCartBadge(0);
    renderCartModal();
    closeCartModal();

    // Tự động mở xem hóa đơn vừa tạo
    setTimeout(() => {
      openOrdersModal();
    }, 600);
  } else if (res.status === 401) {
    showToast('Phiên hết hạn', 'Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại!');
    handleLogout();
    openAuthModal();
  } else {
    showToast('Lỗi thanh toán', res.error || 'Không thể tạo đơn hàng');
  }
}

/**
 * Mở modal lịch sử đơn hàng của người dùng (Bảo vệ bởi JWT)
 */
async function openOrdersModal() {
  const dropdown = document.getElementById('user-dropdown-menu');
  if (dropdown) dropdown.classList.add('hidden');

  if (!appState.currentUser || !getAuthToken()) {
    showToast('🔒 Yêu cầu đăng nhập', 'Vui lòng đăng nhập tài khoản để xem lịch sử đơn hàng!');
    openAuthModal();
    return;
  }

  const modal = document.getElementById('orders-modal');
  const card = document.getElementById('orders-modal-card');
  const container = document.getElementById('orders-list-container');
  if (!modal || !card) return;

  modal.classList.remove('opacity-0', 'pointer-events-none');
  card.classList.remove('scale-95');
  card.classList.add('scale-100');

  if (container) {
    container.innerHTML = '<p class="text-center py-6 text-slate-500 text-xs">Đang tải lịch sử đơn hàng...</p>';

    const res = await apiFetch('/cart/orders');
    if (!res.ok || !res.data) {
      if (res.status === 401) {
        container.innerHTML = '<p class="text-center py-6 text-rose-500 text-xs">Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.</p>';
      } else {
        container.innerHTML = '<p class="text-center py-6 text-slate-500 text-xs">Không thể tải danh sách đơn hàng.</p>';
      }
      return;
    }

    const orders = res.data.data || [];
    if (orders.length === 0) {
      container.innerHTML = `
        <div class="py-12 text-center text-slate-400">
          <span class="material-symbols-outlined text-4xl mb-2 text-slate-300">receipt_long</span>
          <p class="font-medium text-slate-700">Chưa có đơn hàng nào</p>
          <p class="text-[12px] text-slate-500 mt-1">Thêm linh kiện vào giỏ và thanh toán để tạo hóa đơn đầu tiên</p>
        </div>
      `;
      return;
    }

    container.innerHTML = orders
      .map((ord) => {
        const formattedTotal = new Intl.NumberFormat('vi-VN').format(ord.total_amount) + ' ₫';
        const formattedDate = new Date(ord.created_at).toLocaleString('vi-VN');
        const itemsHtml = (ord.items || [])
          .map(
            (i) => `
            <div class="flex items-center justify-between gap-2 text-[12px] text-slate-600 py-1 border-b border-slate-100 last:border-none">
              <span class="font-medium truncate">${i.product_name} <span class="font-mono text-slate-400 tabular-nums">x${i.quantity}</span></span>
              <span class="font-mono text-slate-900 font-semibold tabular-nums shrink-0">${new Intl.NumberFormat('vi-VN').format(i.subtotal)} ₫</span>
            </div>
          `,
          )
          .join('');

        return `
        <div class="p-3.5 rounded-xl bg-slate-50 border border-[#e2e8f0] space-y-2">
          <div class="flex items-center justify-between gap-2">
            <div class="flex items-center gap-2 min-w-0">
              <span class="font-mono font-bold text-slate-900 text-[13px] tabular-nums truncate">${ord.order_code}</span>
              <span class="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-bold font-mono shrink-0">HOÀN TẤT</span>
            </div>
            <span class="text-[11px] text-slate-400 font-mono tabular-nums shrink-0">${formattedDate}</span>
          </div>
          <div class="bg-white p-2.5 rounded-lg border border-slate-100">
            ${itemsHtml}
          </div>
          <div class="flex items-center justify-between pt-0.5 text-[13px]">
            <span class="text-slate-500">Tổng thanh toán:</span>
            <span class="font-bold text-slate-900 text-[15px] font-mono tabular-nums">${formattedTotal}</span>
          </div>
        </div>
      `;
      })
      .join('');
  }
}

function closeOrdersModal() {
  const modal = document.getElementById('orders-modal');
  const card = document.getElementById('orders-modal-card');
  if (modal && card) {
    card.classList.remove('scale-100');
    card.classList.add('scale-95');
    modal.classList.add('opacity-0', 'pointer-events-none');
  }
}

// ------------------------------------------------------------------------------
// 5. TECHNICAL DOCUMENTS MODAL (PUBLIC DATASHEETS)
// ------------------------------------------------------------------------------
async function openDocumentsModal() {
  const modal = document.getElementById('documents-modal');
  const card = document.getElementById('documents-modal-card');
  if (!modal || !card) return;

  modal.classList.remove('opacity-0', 'pointer-events-none');
  card.classList.remove('scale-95');
  card.classList.add('scale-100');

  const container = document.getElementById('documents-list-container');
  if (container) {
    container.innerHTML =
      '<p class="text-center py-6 text-slate-500 font-mono text-xs">Đang tải danh sách tài liệu kỹ thuật...</p>';
    // Chỉ hiển thị tài liệu kỹ thuật công khai cho khách hàng
    const res = await apiFetch('/documents');

    if (!res.ok || !res.data) {
      container.innerHTML =
        '<p class="text-center py-6 text-rose-500 font-mono text-xs">Không thể nạp danh sách tài liệu.</p>';
      return;
    }

    const docs = (res.data.data || []).filter((doc) => !doc.is_confidential);
    container.innerHTML = docs
      .map(
        (doc) => `
        <div class="p-3.5 rounded-xl border bg-slate-50 border-[#e2e8f0] text-slate-800 flex items-center justify-between gap-3">
          <div class="flex items-start gap-3 min-w-0">
            <div class="w-9 h-9 rounded-lg bg-slate-900 text-white flex items-center justify-center shrink-0">
              <span class="material-symbols-outlined text-[19px]">description</span>
            </div>
            <div class="min-w-0">
              <h4 class="text-[13px] font-semibold truncate">${escapeText(doc.title)}</h4>
              <p class="text-[11px] text-slate-500 font-mono mt-0.5 tabular-nums truncate">${escapeText(doc.file_name)} • ${escapeText(doc.file_size_kb)} KB</p>
            </div>
          </div>
          <button
            class="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-[12px] font-medium transition-all shadow-sm flex items-center gap-1 shrink-0 whitespace-nowrap cursor-pointer"
            onclick="downloadDocument(${doc.id})">
            <span class="material-symbols-outlined text-[15px]">download</span>
            <span>Tải về</span>
          </button>
        </div>
      `,
      )
      .join('');
  }
}

function closeDocumentsModal() {
  const modal = document.getElementById('documents-modal');
  const card = document.getElementById('documents-modal-card');
  if (modal && card) {
    card.classList.remove('scale-100');
    card.classList.add('scale-95');
    modal.classList.add('opacity-0', 'pointer-events-none');
  }
}

async function downloadDocument(id) {
  const downloadUrl = `${API_BASE}/documents/${id}/download`;
  window.open(downloadUrl, '_blank');
}

// ------------------------------------------------------------------------------
// 6. UI HELPERS
// ------------------------------------------------------------------------------
let toastTimer = null;
function showToast(title, subtitle) {
  const toast = document.getElementById('quick-toast');
  const tTitle = document.getElementById('toast-title');
  const tSub = document.getElementById('toast-subtitle');
  if (!toast || !tTitle || !tSub) return;

  tTitle.textContent = title;
  tSub.textContent = subtitle;

  toast.classList.remove('translate-y-8', 'opacity-0');
  toast.classList.add('translate-y-0', 'opacity-100');

  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toast.classList.remove('translate-y-0', 'opacity-100');
    toast.classList.add('translate-y-8', 'opacity-0', 'pointer-events-none');
  }, 3200);
}

// ------------------------------------------------------------------------------
// 7. APP INITIALIZATION ON DOM READY
// ------------------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', () => {
  const token = localStorage.getItem('es_access_token');
  if (token) {
    try {
      const cachedUser = localStorage.getItem('es_user');
      if (cachedUser) {
        appState.currentUser = JSON.parse(cachedUser);
        updateHeaderAuthUI();
      }
    } catch {}

    apiFetch('/auth/profile').then((res) => {
      if (res.ok && res.data && res.data.user) {
        appState.currentUser = res.data.user;
        localStorage.setItem('es_user', JSON.stringify(res.data.user));
        updateHeaderAuthUI();
      } else if (res.status === 401) {
        localStorage.removeItem('es_access_token');
        localStorage.removeItem('es_user');
        appState.currentUser = null;
        updateHeaderAuthUI();
        showToast('Phiên hết hạn', 'Phiên làm việc trước đó đã hết hạn, vui lòng đăng nhập lại.');
      }
    });
  } else {
    updateHeaderAuthUI();
  }

  fetchCategories();
  fetchProducts();
  fetchCart();
});
