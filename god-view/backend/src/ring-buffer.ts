/**
 * Ring Buffer (Bộ đệm vòng FIFO cố định dung lượng trong RAM — O(1) push)
 * Lưu trữ tối đa N phần tử gần nhất bằng mảng cố định và con trỏ vòng.
 * Khi đầy, phần tử cũ nhất sẽ bị ghi đè trực tiếp trong O(1) (không dùng Array.shift()).
 */
export class RingBuffer<T> {
  private readonly buffer: Array<T | undefined>;
  private readonly capacity: number;
  private writeIdx: number = 0;
  private count: number = 0;

  constructor(capacity: number = 300) {
    const safeCapacity = Number.isFinite(capacity) ? Math.max(0, Math.floor(capacity)) : 0;
    this.capacity = safeCapacity;
    this.buffer = new Array<T | undefined>(safeCapacity);
  }

  /**
   * Đẩy một phần tử mới vào bộ đệm FIFO — O(1), ghi đè phần tử cũ nhất khi đầy
   */
  public push(item: T): void {
    if (this.capacity <= 0) return;

    this.buffer[this.writeIdx] = item;
    this.writeIdx = (this.writeIdx + 1) % this.capacity;
    if (this.count < this.capacity) {
      this.count += 1;
    }
  }

  /**
   * Lấy toàn bộ danh sách phần tử hiện có theo thứ tự từ cũ đến mới
   */
  public getAll(): T[] {
    if (this.count === 0) return [];

    const result = new Array<T>(this.count);
    const start = this.count < this.capacity ? 0 : this.writeIdx;
    for (let i = 0; i < this.count; i++) {
      result[i] = this.buffer[(start + i) % this.capacity] as T;
    }
    return result;
  }

  /**
   * Lấy danh sách phần tử mới nhất xếp trước (từ mới đến cũ, phục vụ bảng logs)
   */
  public getRecentFirst(): T[] {
    if (this.count === 0) return [];

    const result = new Array<T>(this.count);
    for (let i = 0; i < this.count; i++) {
      const idx = (this.writeIdx - 1 - i + this.capacity) % this.capacity;
      result[i] = this.buffer[idx] as T;
    }
    return result;
  }

  /**
   * Xóa rỗng toàn bộ bộ đệm và giải phóng tham chiếu để tránh memory leak
   */
  public clear(): void {
    this.buffer.fill(undefined);
    this.writeIdx = 0;
    this.count = 0;
  }

  /**
   * Số lượng phần tử hiện có trong bộ đệm
   */
  public size(): number {
    return this.count;
  }

  /**
   * Dung lượng tối đa
   */
  public getCapacity(): number {
    return this.capacity;
  }
}
