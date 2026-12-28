import { useCallback, useEffect, useState } from 'react';
import type { SortOption } from '../types/shop';

export interface UrlFilterState {
  category: string;
  search: string;
  sort: SortOption;
  productId: number | null;
}

function readFiltersFromUrl(): UrlFilterState {
  const sp = new URLSearchParams(window.location.search);
  const rawSort = sp.get('sort') || '';
  const sort: SortOption =
    rawSort === 'price_asc' || rawSort === 'price_desc' ? rawSort : '';
  const rawPid = sp.get('product');
  const parsedPid = rawPid ? Number.parseInt(rawPid, 10) : NaN;

  return {
    category: sp.get('category') || 'all',
    search: sp.get('q') || '',
    sort,
    productId: Number.isInteger(parsedPid) && parsedPid > 0 ? parsedPid : null,
  };
}

function writeFiltersToUrl(next: UrlFilterState) {
  const sp = new URLSearchParams();
  if (next.category && next.category !== 'all') sp.set('category', next.category);
  if (next.search.trim()) sp.set('q', next.search.trim());
  if (next.sort) sp.set('sort', next.sort);
  if (next.productId) sp.set('product', String(next.productId));

  const query = sp.toString();
  const nextUrl = `${window.location.pathname}${query ? `?${query}` : ''}${window.location.hash}`;
  if (nextUrl !== `${window.location.pathname}${window.location.search}${window.location.hash}`) {
    window.history.replaceState(null, '', nextUrl);
  }
}

export function useUrlFilters() {
  const [filters, setFilters] = useState<UrlFilterState>(readFiltersFromUrl);

  useEffect(() => {
    const onPopState = () => setFilters(readFiltersFromUrl());
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const updateFilters = useCallback((patch: Partial<UrlFilterState>) => {
    setFilters((prev) => {
      const next = { ...prev, ...patch };
      writeFiltersToUrl(next);
      return next;
    });
  }, []);

  return { filters, updateFilters };
}
