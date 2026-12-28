import type {
  AuthUser,
  CartSummary,
  CategoriesPayload,
  DocumentItem,
  OrderRecord,
  ProductItem,
  SortOption,
} from '../types/shop';

const API_BASE =
  (typeof window !== 'undefined' && (window as unknown as { API_BASE_URL?: string }).API_BASE_URL) ||
  '/api';

const SESSION_KEY = 'es_session_id';
const TOKEN_KEY = 'es_access_token';
const USER_KEY = 'es_user';

let onOverloadCallback: (() => void) | null = null;

export function registerOverloadHandler(cb: () => void) {
  onOverloadCallback = cb;
}

export function getSessionId(): string {
  let sid = localStorage.getItem(SESSION_KEY);
  if (!sid || sid === 'demo-guest-session-pbl4') {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    sid = 'guest-' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    localStorage.setItem(SESSION_KEY, sid);
  }
  return sid;
}

export function getAuthToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setAuthSession(token: string, user: AuthUser) {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearAuthSession() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

export function getCachedUser(): AuthUser | null {
  try {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? (JSON.parse(raw) as AuthUser) : null;
  } catch {
    return null;
  }
}

export interface ApiResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  error?: string;
  durationMs: number;
}

interface ApiFetchOptions extends Omit<RequestInit, 'body'> {
  body?: unknown;
  timeoutMs?: number;
}

export async function apiFetch<T = unknown>(
  endpoint: string,
  options: ApiFetchOptions = {},
): Promise<ApiResult<T>> {
  const url = endpoint.startsWith('http') ? endpoint : `${API_BASE}${endpoint}`;
  const { timeoutMs = 8000, body, headers: customHeaders, ...rest } = options;

  const headers: Record<string, string> = {
    Accept: 'application/json, text/plain, */*',
    'x-session-id': getSessionId(),
    ...(customHeaders as Record<string, string> | undefined),
  };

  const token = getAuthToken();
  if (token && !headers.Authorization) {
    headers.Authorization = `Bearer ${token}`;
  }

  let serializedBody: BodyInit | undefined;
  if (body !== undefined && body !== null) {
    if (body instanceof FormData || typeof body === 'string') {
      serializedBody = body;
    } else {
      headers['Content-Type'] = 'application/json';
      serializedBody = JSON.stringify(body);
    }
  }

  const start = performance.now();
  try {
    const res = await fetch(url, {
      ...rest,
      headers,
      body: serializedBody,
      signal: rest.signal ?? AbortSignal.timeout(timeoutMs),
    });
    const durationMs = Math.round(performance.now() - start);
    const contentType = res.headers.get('content-type') || '';
    const payload = contentType.includes('application/json')
      ? ((await res.json()) as unknown)
      : await res.text();

    if (!res.ok) {
      const errorObj = payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : null;
      const errorMsg =
        (typeof errorObj?.message === 'string' && errorObj.message) ||
        (typeof errorObj?.error === 'string' && errorObj.error) ||
        `HTTP ${res.status}`;
      if (res.status === 503) {
        onOverloadCallback?.();
      }
      return { ok: false, status: res.status, data: payload as T, error: errorMsg, durationMs };
    }

    return { ok: true, status: res.status, data: payload as T, durationMs };
  } catch (err) {
    const durationMs = Math.round(performance.now() - start);
    if (err instanceof DOMException && err.name === 'AbortError' && rest.signal?.aborted) {
      return { ok: false, status: 0, error: 'Aborted', durationMs };
    }
    onOverloadCallback?.();
    return {
      ok: false,
      status: 0,
      error: err instanceof Error ? err.message : 'Network error',
      durationMs,
    };
  }
}

export const shopApi = {
  getCategories: () => apiFetch<{ status: string; data: CategoriesPayload }>('/products/categories'),

  getProducts: (
    params: { category?: string; search?: string; sort?: SortOption },
    signal?: AbortSignal,
  ) => {
    const sp = new URLSearchParams();
    if (params.category && params.category !== 'all') sp.set('category', params.category);
    if (params.search?.trim()) sp.set('search', params.search.trim());
    if (params.sort) sp.set('sort', params.sort);
    const qs = sp.toString() ? `?${sp.toString()}` : '';
    return apiFetch<{ status: string; total: number; data: ProductItem[] }>(`/products${qs}`, {
      signal,
    });
  },

  getProductById: (id: number) =>
    apiFetch<{ status: string; data: ProductItem }>(`/products/${id}`),

  getCart: () => apiFetch<{ status: string; data: CartSummary }>('/cart'),

  addToCart: (productId: number, quantity = 1) =>
    apiFetch<{ status: string; data: CartSummary }>('/cart', {
      method: 'POST',
      body: { productId, quantity },
    }),

  updateCartItem: (itemId: number, quantity: number) =>
    apiFetch<{ status: string; data: CartSummary }>(`/cart/items/${itemId}`, {
      method: 'PATCH',
      body: { quantity },
    }),

  removeCartItem: (itemId: number) =>
    apiFetch<{ status: string; data: CartSummary }>(`/cart/items/${itemId}`, {
      method: 'DELETE',
    }),

  clearCart: () => apiFetch<{ status: string; message: string }>('/cart', { method: 'DELETE' }),

  checkout: (shippingAddress: string) =>
    apiFetch<{ status: string; message: string; order: OrderRecord }>('/cart/checkout', {
      method: 'POST',
      body: { shippingAddress },
    }),

  getOrders: () => apiFetch<{ status: string; total: number; data: OrderRecord[] }>('/cart/orders'),

  login: (username: string, password: string) =>
    apiFetch<{ access_token: string; user: AuthUser }>('/auth/login', {
      method: 'POST',
      body: { username, password },
    }),

  getProfile: () => apiFetch<{ status: string; user: AuthUser }>('/auth/profile'),

  getDocuments: () => apiFetch<{ status: string; data: DocumentItem[] }>('/documents'),

  documentDownloadUrl: (id: number) => `${API_BASE}/documents/${id}/download`,
};
