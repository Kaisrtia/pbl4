export interface CategoryItem {
  id: number;
  slug: string;
  name: string;
  description?: string;
  count: number;
}

export interface CategoriesPayload {
  total_products: number;
  categories: CategoryItem[];
}

export interface ProductItem {
  id: number;
  category_id: number;
  category_name: string;
  category_slug: string;
  sku: string;
  name: string;
  brand: string;
  description: string;
  price: number;
  stock: number;
  image_url?: string | null;
  specs: string[];
  created_at?: string;
}

export interface CartItem {
  id: number;
  product_id: number;
  sku: string;
  name: string;
  brand: string;
  price: number;
  stock: number;
  image_url?: string | null;
  quantity: number;
  subtotal: number;
}

export interface CartSummary {
  total_items: number;
  total_price: number;
  items: CartItem[];
}

export interface AuthUser {
  id?: number;
  sub?: number;
  username: string;
  fullName?: string;
  role: string;
}

export interface OrderItem {
  id: number;
  product_id: number;
  product_name: string;
  product_sku: string;
  price: number;
  quantity: number;
  subtotal: number;
}

export interface OrderRecord {
  id: number;
  order_code: string;
  user_id: number;
  total_amount: number;
  total_items: number;
  shipping_address: string;
  status: string;
  created_at: string;
  items: OrderItem[];
}

export interface DocumentItem {
  id: number;
  product_id?: number;
  product_name?: string;
  product_sku?: string;
  title: string;
  file_name: string;
  file_size_kb: number;
  is_confidential: boolean;
  download_url: string;
  created_at?: string;
}

export type SortOption = '' | 'price_asc' | 'price_desc';

export interface ToastMessage {
  id: number;
  title: string;
  subtitle: string;
  variant: 'success' | 'error' | 'warning' | 'info';
}
