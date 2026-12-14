// Isolated teaching UI. No controller, receiver, credentials or worker imports.
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { isIPv4 } from 'node:net';
import { pathToFileURL } from 'node:url';

const scenes = [
  ['S1', 'Phiên SSH', 'Quan sát đăng nhập', 'L2 · Kiểm tra tài khoản dịch vụ và shell nologin'],
  ['S2', 'Lưu lượng SYN', 'Số SYN tăng trong cửa sổ quan sát', 'L1 · Đối chiếu bộ đếm lọc SYN và L2 · syncookies'],
  ['S3', 'File descriptor', 'Tiến trình tiến gần giới hạn tệp mở', 'L2 · Đối chiếu số FD, nofile và cgroup của Node'],
  ['S4', 'Tệp mẫu', 'Ghi nhận sự kiện truyền tệp giả lập', 'Đối chiếu nhật ký giao dịch, không đọc nội dung tệp'],
  ['S5', 'Ánh xạ ARP', 'Địa chỉ MAC khác giá trị đã biết', 'L1 · Kiểm tra bảng láng giềng trước và sau khôi phục'],
  ['S6', 'Phiên TCP', 'Ghi nhận cờ RST', 'Cần bằng chứng từ hai đầu kết nối để kết luận phiên bị ngắt'],
];

export class Replay {
  private start = 0;
  private offset = 0;
  private speed = 1;
  private running = false;
  constructor(private now = () => performance.now()) {}

  private elapsed() {
    return this.offset + (this.running ? (this.now() - this.start) * this.speed : 0);
  }

  control(action: string) {
    if (!['start', 'pause', 'reset', '0.5', '1', '2', '4'].includes(action)) return false;
    this.offset = this.elapsed();
    this.start = this.now();
    if (action === 'reset') {
      this.running = false;
      this.offset = 0;
      this.speed = 1;
    } else if (action === 'start' || action === 'pause') this.running = action === 'start';
    else this.speed = Number(action);
    return true;
  }

  state() {
    const elapsed = this.elapsed();
    const step = Math.floor(elapsed / 6000);
    return { execution_mode: 'simulated', running: this.running, speed: this.speed,
      round: 1 + Math.floor(step / scenes.length), progress: (elapsed % 6000) / 6000,
      scene: scenes[step % scenes.length], titles: scenes.map(([id, title]) => id + ' · ' + title) };
  }
}

export function demoServer(host: string, monitor: string) {
  if (!isIPv4(host) || !isIPv4(monitor) || [host, monitor].includes('0.0.0.0'))
    throw new Error('Cần IPv4 cụ thể cho Máy 2 và Máy 3');
  const replay = new Replay();
  const html = readFileSync(new URL('../public/demo.html', import.meta.url));
  return createServer((req, res) => {
    const path = req.url;
    const local = req.socket.remoteAddress === host;
    const hub = req.socket.remoteAddress === monitor;
    const reply = (code: number, value: unknown) => {
      res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(value));
    };
    if (!hub && !local) return reply(403, { success: false });
    if (req.method === 'GET' && path === '/health')
      return reply(200, { service: 'attacker', status: 'ok', execution_mode: 'simulated' });
    if (req.method === 'POST' && path === '/api/runs/stop-all' && hub && !req.headers.origin) {
      replay.control('reset');
      return reply(200, { success: true, execution_mode: 'simulated' });
    }
    if (req.method === 'GET' && path === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY' });
      return res.end(html);
    }
    if (req.method === 'GET' && path === '/demo') return reply(200, { ...replay.state(), local_control: local });
    const action = /^\/demo\/([^/]+)$/.exec(path || '')?.[1];
    if (action && req.method === 'POST') {
      // The F4 verifier runs on the pinned Monitor. Only start is delegated.
      const allowed = local || (hub && action === 'start');
      if (!allowed || req.headers.origin !== `http://${host}:${req.socket.localPort}`)
        return reply(403, { success: false });
      if (replay.control(action)) return reply(200, { ...replay.state(), local_control: local });
    }
    reply(404, { success: false });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const host = process.env.DEMO_IP || '127.0.0.1';
  const monitor = process.env.GODVIEW_IP || '127.0.0.1';
  demoServer(host, monitor).listen(19090, host, () => console.log(`Mô phỏng S1–S6 · http://${host}:19090`));
}
