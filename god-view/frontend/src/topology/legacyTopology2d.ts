import type { ReverseShellState, TelemetryLog } from '../types/telemetry';
import type { LegacyShieldMatch } from './legacyTopology3d';

export interface Topology2DState {
  defenseL1Active: boolean;
  defenseL2Active: boolean;
  defenseL3Active: boolean;
  defenseL3Subflags: { rate_limit?: boolean };
  mitmActive: boolean;
  reverseShell: ReverseShellState | null;
  isSshChain: boolean;
}

interface Topology2DHooks {
  getState: () => Topology2DState;
  resolveBlockingShieldLayer: (tag: string) => LegacyShieldMatch | null;
  isVisibleAttackTag: (tag?: string) => boolean;
  triggerServerCompromisedVisual: () => void;
  pulseHackerAlert: () => void;
}

interface Point2D {
  x: number;
  y: number;
}

interface CachedLayout {
  clientPos: Point2D;
  serverPos: Point2D;
  hackerPos: Point2D;
  wallX: number;
}

interface Particle2D {
  x: number;
  y: number;
  startX: number;
  startY: number;
  targetX: number;
  targetY: number;
  finalTargetX?: number;
  finalTargetY?: number;
  mitmRelay?: boolean;
  capturedReal?: boolean;
  hasCredentials?: boolean;
  leg?: 1 | 2;
  recoil?: boolean;
  progress: number;
  speed: number;
  type: 'NORMAL' | 'ATTACK' | 'ARP_SPOOF' | 'REVERSE_SHELL' | 'RECOIL';
  color: string;
  size: number;
  tag: string;
  spread: number;
}

interface Spark2D {
  x: number;
  y: number;
  vx: number;
  vy: number;
  color: string;
  alpha: number;
  size: number;
}

interface FloatingLabel2D {
  x: number;
  y: number;
  text: string;
  alpha: number;
  color: string;
}

export const SHIELD_RADII = {
  L1_NETWORK: 148,
  L2_OS: 115,
  L3_APP: 84,
} as const;

const MAX_ACTIVE_PARTICLES = 140;
const MAX_SPARKS = 90;
const MAX_FLOATING_LABELS = 14;

function getIsoShieldMetrics(h: number) {
  const safeH = h || 360;
  const scale = Math.min(1, Math.max(0.72, (safeH * 0.41) / 84));
  return {
    L1: {
      rx: Math.round(SHIELD_RADII.L1_NETWORK * scale),
      ry: Math.round(78 * scale),
      color: '#10B981',
      fill: 'rgba(16, 185, 129, 0.075)',
      offStroke: 'rgba(16, 185, 129, 0.22)',
      pillAngle: Math.PI * 1.18,
      tag: 'L1',
    },
    L2: {
      rx: Math.round(SHIELD_RADII.L2_OS * scale),
      ry: Math.round(61 * scale),
      color: '#D97706',
      fill: 'rgba(217, 119, 6, 0.08)',
      offStroke: 'rgba(217, 119, 6, 0.22)',
      pillAngle: Math.PI * 1.02,
      tag: 'L2',
    },
    L3: {
      rx: Math.round(SHIELD_RADII.L3_APP * scale),
      ry: Math.round(45 * scale),
      color: '#0B3AA8',
      fill: 'rgba(11, 58, 168, 0.085)',
      offStroke: 'rgba(11, 58, 168, 0.22)',
      pillAngle: Math.PI * 0.85,
      tag: 'L3',
    },
  };
}

export class Topology2DEngine {
  private wrapper: HTMLElement;
  private canvas: HTMLCanvasElement;
  private ctx: CanvasRenderingContext2D | null;
  private hooks: Topology2DHooks;

  private active = false;
  private rafId: number | null = null;
  private bgCacheCanvas: HTMLCanvasElement | null = null;
  private cachedLayout: CachedLayout | null = null;
  private logicalW = 0;
  private logicalH = 0;
  private dpr = 1;

  private particles: Particle2D[] = [];
  private sparks: Spark2D[] = [];
  private floatingLabels: FloatingLabel2D[] = [];

  constructor(wrapper: HTMLElement, canvas: HTMLCanvasElement, hooks: Topology2DHooks) {
    this.wrapper = wrapper;
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.hooks = hooks;
  }

  setActive(enable: boolean): void {
    const next = Boolean(enable);
    if (this.active === next) {
      if (next) this.resize();
      return;
    }
    this.active = next;
    if (next) {
      this.resize();
      this.startLoop();
    } else {
      this.stopLoop();
      this.clearParticles();
    }
  }

  resize(): void {
    if (!this.ctx) return;
    const nextW = this.wrapper.clientWidth;
    const nextH = this.wrapper.clientHeight;
    this.dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.logicalW = nextW;
    this.logicalH = nextH;
    this.canvas.width = Math.round(nextW * this.dpr);
    this.canvas.height = Math.round(nextH * this.dpr);
    this.ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    if (nextW > 0 && nextH > 0) {
      this.rebuildBlueprintBackgroundCache(nextW, nextH);
      if (this.active) {
        this.refreshLayoutCache();
      }
    } else {
      this.cachedLayout = null;
    }
  }

  clearParticles(): void {
    this.particles = [];
    this.sparks = [];
    this.floatingLabels = [];
  }

  purgeReverseShellParticles(): void {
    for (let i = this.particles.length - 1; i >= 0; i--) {
      if (this.particles[i].type === 'REVERSE_SHELL') {
        this.particles.splice(i, 1);
      }
    }
  }

  purgeMitmParticles(): void {
    for (let i = this.particles.length - 1; i >= 0; i--) {
      if (this.particles[i].mitmRelay) {
        this.particles.splice(i, 1);
      }
    }
  }

  spawnPacketParticles(log: TelemetryLog): void {
    if (!this.active || document.hidden || this.canvas.width === 0 || this.canvas.height === 0) {
      return;
    }
    const layout = this.cachedLayout || this.refreshLayoutCache();
    if (!layout) return;

    const snap = this.hooks.getState();
    const isAttack = Boolean(log.is_suspicious || (log.attack_tag && log.attack_tag !== 'NORMAL'));
    const { clientPos, serverPos, hackerPos } = layout;

    if (log.attack_tag === 'ARP_SPOOF') {
      const targetScope = (log as unknown as Record<string, unknown>).target_scope;
      const targets = targetScope === 'BOTH' ? [clientPos, serverPos] : [serverPos];
      for (const tPos of targets) {
        for (let i = 0; i < 6; i++) {
          this.particles.push({
            x: hackerPos.x,
            y: hackerPos.y,
            targetX: tPos.x,
            targetY: tPos.y,
            startX: hackerPos.x,
            startY: hackerPos.y,
            progress: 0,
            speed: 0.018 + Math.random() * 0.012,
            type: 'ARP_SPOOF',
            color: '#EF4444',
            size: 3.5 + Math.random() * 1.8,
            tag: 'ARP_SPOOF',
            spread: (Math.random() - 0.5) * 25,
          });
        }
      }
      this.floatingLabels.push({
        x: hackerPos.x - 75,
        y: hackerPos.y - 25,
        text: snap.defenseL1Active
          ? '🛡️ ARP SPOOF -> BLOCKED BY L1 STATIC ARP!'
          : '⚠️ ARP REPLY: SPOOFED MAC!',
        alpha: 1,
        color: snap.defenseL1Active ? '#1D4ED8' : '#D97706',
      });
      return;
    }

    if (!this.hooks.isVisibleAttackTag(log.attack_tag)) return;

    if (isAttack) {
      const particleCount = log.attack_tag === 'HEAVY_DOS' ? 18 : 8;
      for (let i = 0; i < particleCount; i++) {
        this.particles.push({
          x: hackerPos.x,
          y: hackerPos.y + (Math.random() * 20 - 10),
          targetX: serverPos.x,
          targetY: serverPos.y + (Math.random() * 20 - 10),
          startX: hackerPos.x,
          startY: hackerPos.y,
          progress: 0,
          speed: 0.015 + Math.random() * 0.018,
          type: 'ATTACK',
          color: '#EF4444',
          size: 3.2 + Math.random() * 2.0,
          tag: log.attack_tag || 'ATTACK',
          spread: (Math.random() - 0.5) * 45,
        });
      }
      this.hooks.pulseHackerAlert();
    } else if (snap.mitmActive && !snap.defenseL1Active) {
      this.spawnMitmBentParticles(clientPos, hackerPos, serverPos, {
        count: 3,
        hasCredentials: Boolean((log as unknown as Record<string, unknown>).has_credentials),
      });
    } else {
      for (let i = 0; i < 4; i++) {
        this.particles.push({
          x: clientPos.x,
          y: clientPos.y + (Math.random() * 16 - 8),
          targetX: serverPos.x,
          targetY: serverPos.y + (Math.random() * 16 - 8),
          startX: clientPos.x,
          startY: clientPos.y,
          progress: 0,
          speed: 0.012 + Math.random() * 0.01,
          type: 'NORMAL',
          color: '#10B981',
          size: 3.2 + Math.random() * 1.6,
          tag: 'NORMAL',
          spread: (Math.random() - 0.5) * 24,
        });
      }
    }
  }

  dispose(): void {
    this.stopLoop();
    this.clearParticles();
    this.bgCacheCanvas = null;
    this.cachedLayout = null;
  }

  private startLoop(): void {
    if (this.rafId !== null) return;
    const tick = () => {
      if (!this.active) {
        this.rafId = null;
        return;
      }
      this.renderFrame();
      this.rafId = requestAnimationFrame(tick);
    };
    this.rafId = requestAnimationFrame(tick);
  }

  private stopLoop(): void {
    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
  }

  private refreshLayoutCache(): CachedLayout | null {
    const clientNode = document.getElementById('node-client');
    const serverNode = document.getElementById('node-server');
    const hackerNode = document.getElementById('node-hacker');
    if (!clientNode || !serverNode || !hackerNode) return null;

    const wrapRect = this.wrapper.getBoundingClientRect();
    if (wrapRect.width === 0 || wrapRect.height === 0) {
      this.cachedLayout = null;
      return null;
    }
    const cR = clientNode.getBoundingClientRect();
    const sR = serverNode.getBoundingClientRect();
    const hR = hackerNode.getBoundingClientRect();
    this.cachedLayout = {
      clientPos: {
        x: cR.left - wrapRect.left + cR.width / 2,
        y: cR.top - wrapRect.top + cR.height / 2,
      },
      serverPos: {
        x: sR.left - wrapRect.left + sR.width / 2,
        y: sR.top - wrapRect.top + sR.height / 2,
      },
      hackerPos: {
        x: hR.left - wrapRect.left + hR.width / 2,
        y: hR.top - wrapRect.top + hR.height / 2,
      },
      wallX: sR.left - wrapRect.left - 18,
    };
    return this.cachedLayout;
  }

  private rebuildBlueprintBackgroundCache(w: number, h: number): void {
    if (!w || !h) return;
    if (!this.bgCacheCanvas) {
      this.bgCacheCanvas = document.createElement('canvas');
    }
    this.bgCacheCanvas.width = Math.round(w * this.dpr);
    this.bgCacheCanvas.height = Math.round(h * this.dpr);
    const bctx = this.bgCacheCanvas.getContext('2d');
    if (!bctx) return;
    bctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);

    bctx.save();
    bctx.fillStyle = '#F8FAFC';
    bctx.fillRect(0, 0, w, h);

    const centerGlow = bctx.createRadialGradient(
      w * 0.5,
      h * 0.48,
      12,
      w * 0.5,
      h * 0.48,
      Math.max(w, h) * 0.6,
    );
    centerGlow.addColorStop(0, 'rgba(255, 255, 255, 0.90)');
    centerGlow.addColorStop(0.65, 'rgba(255, 255, 255, 0.45)');
    centerGlow.addColorStop(1, 'rgba(248, 250, 252, 0)');
    bctx.fillStyle = centerGlow;
    bctx.fillRect(0, 0, w, h);

    const isoW = 56;
    const isoH = 28;
    bctx.beginPath();
    bctx.strokeStyle = 'rgba(203, 213, 225, 0.34)';
    bctx.lineWidth = 0.9;
    const cols = Math.ceil(w / isoW) + 3;
    const rows = Math.ceil(h / isoH) + 3;
    for (let r = -2; r < rows; r++) {
      for (let c = -2; c < cols; c++) {
        const x0 = c * isoW;
        const y0 = r * isoH;
        bctx.moveTo(x0, y0);
        bctx.lineTo(x0 + isoW, y0 + isoH);
        bctx.moveTo(x0 + isoW, y0);
        bctx.lineTo(x0, y0 + isoH);
      }
    }
    bctx.stroke();

    const edgeFade = bctx.createRadialGradient(
      w * 0.5,
      h * 0.5,
      Math.min(w, h) * 0.28,
      w * 0.5,
      h * 0.5,
      Math.max(w, h) * 0.72,
    );
    edgeFade.addColorStop(0, 'rgba(248, 250, 252, 0)');
    edgeFade.addColorStop(0.72, 'rgba(248, 250, 252, 0.28)');
    edgeFade.addColorStop(1, 'rgba(248, 250, 252, 0.92)');
    bctx.fillStyle = edgeFade;
    bctx.fillRect(0, 0, w, h);
    bctx.restore();
  }

  private spawnMitmBentParticles(
    clientPos: Point2D,
    hackerPos: Point2D,
    serverPos: Point2D,
    opts: { count?: number; hasCredentials?: boolean; capturedReal?: boolean } = {},
  ): void {
    const snap = this.hooks.getState();
    if (snap.defenseL1Active) return;
    if (!opts.capturedReal && !snap.mitmActive) return;
    const count = Math.max(1, Math.min(4, Number(opts.count) || 1));
    for (let i = 0; i < count; i++) {
      this.particles.push({
        x: clientPos.x,
        y: clientPos.y,
        startX: clientPos.x,
        startY: clientPos.y,
        targetX: hackerPos.x,
        targetY: hackerPos.y,
        finalTargetX: serverPos.x,
        finalTargetY: serverPos.y,
        mitmRelay: true,
        capturedReal: Boolean(opts.capturedReal),
        hasCredentials: Boolean(opts.hasCredentials),
        leg: 1,
        progress: 0,
        speed: 0.016 + Math.random() * 0.01,
        type: 'NORMAL',
        color: '#10B981',
        size: 3.2 + Math.random() * 1.5,
        tag: 'MITM_SNIFFED',
        spread: (Math.random() - 0.5) * 14,
      });
    }
  }

  private renderFrame(): void {
    if (!this.ctx || document.hidden) return;
    if (this.particles.length > MAX_ACTIVE_PARTICLES) {
      this.particles.splice(0, this.particles.length - MAX_ACTIVE_PARTICLES);
    }
    if (this.sparks.length > MAX_SPARKS) {
      this.sparks.splice(0, this.sparks.length - MAX_SPARKS);
    }
    if (this.floatingLabels.length > MAX_FLOATING_LABELS) {
      this.floatingLabels.splice(0, this.floatingLabels.length - MAX_FLOATING_LABELS);
    }

    this.drawBackground();
    this.drawNetworkLinks();
    this.updateAndDrawParticles();
    this.updateAndDrawSparks();
    this.updateAndDrawFloatingLabels();
  }

  private drawBackground(): void {
    const ctx = this.ctx;
    if (!ctx || !this.logicalW || !this.logicalH || !this.canvas.width || !this.canvas.height) return;
    if (
      !this.bgCacheCanvas ||
      this.bgCacheCanvas.width !== this.canvas.width ||
      this.bgCacheCanvas.height !== this.canvas.height
    ) {
      this.rebuildBlueprintBackgroundCache(this.logicalW, this.logicalH);
    }
    if (this.bgCacheCanvas) {
      ctx.drawImage(this.bgCacheCanvas, 0, 0, this.logicalW, this.logicalH);
    }
  }

  private drawCanvasPillTag(
    cx: number,
    cy: number,
    text: string,
    borderColor = '#1E293B',
    textColor = '#1E293B',
    fontSize = 9,
  ): void {
    const ctx = this.ctx;
    if (!ctx) return;
    ctx.save();
    ctx.font = `700 ${fontSize}px "JetBrains Mono", monospace`;
    const textW = ctx.measureText(text).width;
    const padX = 6;
    const w = textW + padX * 2;
    const h = fontSize + 7;
    const x = cx - w / 2;
    const y = cy - h / 2;
    const r = h / 2;

    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    ctx.lineTo(x + r, y + h);
    ctx.quadraticCurveTo(x, y + h, x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.closePath();

    ctx.fillStyle = '#FFFFFF';
    ctx.fill();
    ctx.lineWidth = 1.25;
    ctx.strokeStyle = borderColor;
    ctx.stroke();

    ctx.fillStyle = textColor;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(text, cx, cy + 0.5);
    ctx.restore();
  }

  private drawSharpArrowhead(ex: number, ey: number, angle: number, color = '#1E293B', headLen = 7.5): void {
    const ctx = this.ctx;
    if (!ctx) return;
    ctx.save();
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.moveTo(ex, ey);
    ctx.lineTo(ex - headLen * Math.cos(angle - Math.PI / 6.2), ey - headLen * Math.sin(angle - Math.PI / 6.2));
    ctx.lineTo(ex - headLen * Math.cos(angle + Math.PI / 6.2), ey - headLen * Math.sin(angle + Math.PI / 6.2));
    ctx.closePath();
    ctx.fill();
    ctx.restore();
  }

  private drawDirectionalLane(
    x1: number,
    y1: number,
    x2: number,
    y2: number,
    strokeColor = '#94A3B8',
    lineDash: number[] = [],
    lineWidth = 1.5,
    arrowColor = '#1E293B',
  ): void {
    const ctx = this.ctx;
    if (!ctx) return;
    const dx = x2 - x1;
    const dy = y2 - y1;
    const dist = Math.hypot(dx, dy);
    if (dist < 40) return;

    const padStart = 70;
    const padEnd = 78;
    if (dist <= padStart + padEnd) return;

    const ux = dx / dist;
    const uy = dy / dist;
    const sx = x1 + ux * padStart;
    const sy = y1 + uy * padStart;
    const ex = x2 - ux * padEnd;
    const ey = y2 - uy * padEnd;

    ctx.save();
    ctx.beginPath();
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = lineWidth;
    ctx.lineCap = 'round';
    ctx.setLineDash(lineDash);
    ctx.moveTo(sx, sy);
    ctx.lineTo(ex, ey);
    ctx.stroke();
    ctx.restore();

    const angle = Math.atan2(ey - sy, ex - sx);
    this.drawSharpArrowhead(ex, ey, angle, arrowColor || strokeColor, 7.5);
  }

  private drawIsometricElbowLane(
    x1: number,
    y1: number,
    x2: number,
    y2: number,
    strokeColor = '#94A3B8',
    lineWidth = 1.5,
    arrowColor = '#1E293B',
  ): void {
    const ctx = this.ctx;
    if (!ctx) return;
    const dist = Math.hypot(x2 - x1, y2 - y1);
    if (dist < 90) {
      this.drawDirectionalLane(x1, y1, x2, y2, strokeColor, [], lineWidth, arrowColor);
      return;
    }

    const sx = x1 + 52;
    const sy = y1 - 24;
    const ex = x2 - 74;
    const ey = y2 + 24;
    const elbowX = sx + (ex - sx) * 0.56;
    const elbowY = sy - (sy - ey) * 0.28;

    ctx.save();
    ctx.beginPath();
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = lineWidth;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.setLineDash([]);
    ctx.moveTo(sx, sy);
    ctx.quadraticCurveTo(elbowX, elbowY, ex, ey);
    ctx.stroke();
    ctx.restore();

    const endAngle = Math.atan2(ey - elbowY, ex - elbowX);
    this.drawSharpArrowhead(ex, ey, endAngle, arrowColor || strokeColor, 7.5);
  }

  private drawIsometricShieldPlanes(sX: number, sY: number): void {
    const ctx = this.ctx;
    if (!ctx) return;
    const snap = this.hooks.getState();
    const l3AnyActive = Boolean(snap.defenseL3Active || snap.defenseL3Subflags.rate_limit);

    const metrics = getIsoShieldMetrics(this.logicalH);
    const shieldCy = sY - 4;
    const layers = [
      { key: 'L1', active: Boolean(snap.defenseL1Active), ...metrics.L1 },
      { key: 'L2', active: Boolean(snap.defenseL2Active), ...metrics.L2 },
      { key: 'L3', active: l3AnyActive, ...metrics.L3 },
    ];

    for (const layer of layers) {
      ctx.save();
      ctx.beginPath();
      ctx.ellipse(sX, shieldCy, layer.rx, layer.ry, 0, 0, Math.PI * 2);
      if (layer.active) {
        ctx.fillStyle = layer.fill;
        ctx.fill();
        ctx.lineWidth = 1.75;
        ctx.strokeStyle = layer.color;
        ctx.setLineDash([]);
        ctx.stroke();
      } else {
        ctx.lineWidth = 1.1;
        ctx.strokeStyle = layer.offStroke;
        ctx.setLineDash([4, 4]);
        ctx.stroke();
      }
      ctx.restore();
    }

    for (const layer of layers) {
      if (!layer.active) continue;
      const px = sX + Math.cos(layer.pillAngle) * layer.rx;
      const py = shieldCy + Math.sin(layer.pillAngle) * layer.ry;
      this.drawCanvasPillTag(px, py, layer.tag, layer.color, '#1E293B', 8.5);
    }
  }

  private drawGlossyBead(x: number, y: number, radius: number, fillColor: string, alpha = 1): void {
    const ctx = this.ctx;
    if (!ctx) return;
    const r = Math.max(3.6, Math.min(5.5, radius));
    ctx.save();
    ctx.globalAlpha = Math.max(0, Math.min(1, alpha));
    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fillStyle = fillColor;
    ctx.fill();
    ctx.lineWidth = 1.3;
    ctx.strokeStyle = '#1E293B';
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(x - r * 0.3, y - r * 0.3, r * 0.28, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(255, 255, 255, 0.78)';
    ctx.fill();
    ctx.restore();
  }

  private drawNetworkLinks(): void {
    const ctx = this.ctx;
    if (!ctx) return;
    const layout = this.cachedLayout || this.refreshLayoutCache();
    if (!layout) return;

    const snap = this.hooks.getState();
    const { x: cX, y: cY } = layout.clientPos;
    const { x: sX, y: sY } = layout.serverPos;
    const { x: hX, y: hY } = layout.hackerPos;

    this.drawIsometricShieldPlanes(sX, sY);

    if (snap.mitmActive && !snap.defenseL1Active) {
      this.drawDirectionalLane(cX, cY, sX, sY, '#CBD5E1', [4, 5], 1.25, '#94A3B8');
      this.drawCanvasPillTag(
        (cX + sX) / 2,
        (cY + sY) / 2 - 14,
        '✕ DIRECT LINK BYPASSED',
        '#DC2626',
        '#991B1B',
        8.5,
      );

      this.drawDirectionalLane(cX, cY, hX, hY, '#D97706', [], 2.0, '#92400E');
      this.drawDirectionalLane(hX, hY, sX, sY, '#D97706', [], 2.0, '#92400E');
      this.drawCanvasPillTag(
        (cX + hX) / 2 - 22,
        (cY + hY) / 2 + 12,
        '① MITM INTERCEPT',
        '#D97706',
        '#92400E',
        8.5,
      );
      this.drawCanvasPillTag(
        (hX + sX) / 2 + 24,
        (hY + sY) / 2 + 12,
        '② RELAY TO TARGET',
        '#D97706',
        '#92400E',
        8.5,
      );
    } else {
      this.drawDirectionalLane(cX, cY - 6, sX, sY - 6, '#64748B', [], 1.5, '#1E293B');
      this.drawDirectionalLane(sX, sY + 8, cX, cY + 8, '#CBD5E1', [], 1.25, '#64748B');
      this.drawIsometricElbowLane(hX, hY, sX, sY, '#94A3B8', 1.5, '#1E293B');
    }

    if (!snap.defenseL2Active && snap.reverseShell?.active) {
      const isSshChain = snap.isSshChain;
      ctx.save();
      ctx.beginPath();
      ctx.strokeStyle = '#DC2626';
      ctx.lineWidth = 2.0;
      ctx.setLineDash([]);
      const ctrlX = (sX + hX) / 2 + 45;
      const ctrlY = (sY + hY) / 2 + 28;
      if (isSshChain) {
        ctx.moveTo(hX + 36, hY + 6);
        ctx.quadraticCurveTo(ctrlX, ctrlY, sX - 24, sY + 24);
      } else {
        ctx.moveTo(sX - 24, sY + 24);
        ctx.quadraticCurveTo(ctrlX, ctrlY, hX + 36, hY + 6);
      }
      ctx.stroke();
      ctx.restore();

      const midX = 0.25 * sX + 0.5 * ctrlX + 0.25 * hX;
      const midY = 0.25 * sY + 0.5 * ctrlY + 0.25 * hY;
      const angle = isSshChain ? Math.atan2(sY - hY, sX - hX) : Math.atan2(hY - sY, hX - sX);
      this.drawSharpArrowhead(midX, midY, angle, '#DC2626', 8);

      const port = snap.reverseShell.hacker_port || (isSshChain ? 22 : 4444);
      const pillText = isSshChain ? `SSH CHAIN :${port}` : `REVERSE SHELL :${port}`;
      this.drawCanvasPillTag(midX + 26, midY + 18, pillText, '#DC2626', '#991B1B', 8.5);
    }
  }

  private updateAndDrawParticles(): void {
    const isoShields = getIsoShieldMetrics(this.logicalH);
    const snap = this.hooks.getState();

    for (let i = this.particles.length - 1; i >= 0; i--) {
      const p = this.particles[i];
      p.progress += p.speed;

      if (p.recoil) {
        const t = Math.min(1, p.progress);
        p.x = p.startX + (p.targetX - p.startX) * t;
        p.y = p.startY + (p.targetY - p.startY) * t - Math.sin(t * Math.PI) * 18;
        if (p.progress >= 1) {
          this.particles.splice(i, 1);
          continue;
        }
        this.drawGlossyBead(p.x, p.y, 3.8, p.color, Math.max(0.12, 1 - t * 0.88));
        continue;
      }

      if (p.mitmRelay) {
        const t = Math.min(1, p.progress);
        p.x = p.startX + (p.targetX - p.startX) * t;
        p.y = p.startY + (p.targetY - p.startY) * t + Math.sin(t * Math.PI) * p.spread;
      } else {
        const cpY = (p.startY + p.targetY) / 2 - 18 + p.spread;
        const cpX = (p.startX + p.targetX) / 2;
        const t = p.progress;
        p.x = (1 - t) * (1 - t) * p.startX + 2 * (1 - t) * t * cpX + t * t * p.targetX;
        p.y = (1 - t) * (1 - t) * p.startY + 2 * (1 - t) * t * cpY + t * t * p.targetY;
      }

      const isMaliciousParticle = p.type === 'ATTACK' || p.type === 'ARP_SPOOF';
      if (isMaliciousParticle) {
        const shieldMatch = this.hooks.resolveBlockingShieldLayer(p.tag);
        if (shieldMatch) {
          const spec = isoShields[shieldMatch.layer] || isoShields.L3;
          const nx = (p.x - p.targetX) / spec.rx;
          const ny = (p.y - (p.targetY - 4)) / spec.ry;
          if (nx * nx + ny * ny <= 1) {
            this.spawnShieldDeflection(p.x, p.y, shieldMatch.color, shieldMatch.label, {
              x: p.startX,
              y: p.startY,
            });
            this.particles.splice(i, 1);
            continue;
          }
        }
      }

      if (p.progress >= 1) {
        if (p.mitmRelay && p.leg === 1) {
          if (snap.defenseL1Active || (!snap.mitmActive && !p.capturedReal)) {
            this.particles.splice(i, 1);
            continue;
          }
          p.leg = 2;
          p.progress = 0;
          p.startX = p.targetX;
          p.startY = p.targetY;
          p.targetX = p.finalTargetX ?? p.targetX;
          p.targetY = p.finalTargetY ?? p.targetY;
          p.color = '#F59E0B';
          if (p.hasCredentials) {
            this.floatingLabels.push({
              x: p.startX,
              y: p.startY - 22,
              text: 'SNIFFED CREDENTIALS',
              alpha: 1,
              color: '#D97706',
            });
          }
          continue;
        }

        if (isMaliciousParticle && !this.hooks.resolveBlockingShieldLayer(p.tag)) {
          this.hooks.triggerServerCompromisedVisual();
        }
        this.particles.splice(i, 1);
        continue;
      }

      this.drawGlossyBead(p.x, p.y, Math.max(4.6, Math.min(5.4, p.size + 1.1)), p.color, 1);
    }
  }

  private spawnShieldDeflection(
    x: number,
    y: number,
    customColor = '#0B3AA8',
    customText = 'BLOCKED [L3]',
    bounceBackTarget: Point2D | null = null,
  ): void {
    for (let i = 0; i < 8; i++) {
      this.sparks.push({
        x,
        y,
        vx: (Math.random() - 0.5) * 5.5,
        vy: (Math.random() - 0.5) * 5.5,
        color: i % 2 === 0 ? customColor : '#EF4444',
        alpha: 1,
        size: Math.random() * 2.0 + 1.6,
      });
    }

    if (bounceBackTarget && Math.random() > 0.25) {
      const bounceX =
        x + (bounceBackTarget.x - x) * (0.45 + Math.random() * 0.35) + (Math.random() - 0.5) * 40;
      const bounceY =
        y + (bounceBackTarget.y - y) * (0.45 + Math.random() * 0.35) + (Math.random() - 0.5) * 30;
      this.particles.push({
        x,
        y,
        startX: x,
        startY: y,
        targetX: bounceX,
        targetY: bounceY,
        progress: 0,
        speed: 0.032 + Math.random() * 0.018,
        type: 'RECOIL',
        recoil: true,
        color: '#2563EB',
        size: 3.8,
        tag: 'DEFLECTED',
        spread: 0,
      });
    }

    if (Math.random() > 0.32) {
      this.floatingLabels.push({
        x,
        y: y - 14,
        text: customText,
        alpha: 1,
        color: customColor,
      });
    }
  }

  private updateAndDrawSparks(): void {
    const ctx = this.ctx;
    if (!ctx) return;
    for (let i = this.sparks.length - 1; i >= 0; i--) {
      const s = this.sparks[i];
      s.x += s.vx;
      s.y += s.vy;
      s.alpha -= 0.045;
      if (s.alpha <= 0) {
        this.sparks.splice(i, 1);
        continue;
      }
      ctx.save();
      ctx.globalAlpha = Math.max(0, s.alpha);
      ctx.beginPath();
      ctx.arc(s.x, s.y, s.size, 0, Math.PI * 2);
      ctx.fillStyle = s.color || '#0B3AA8';
      ctx.fill();
      ctx.lineWidth = 0.8;
      ctx.strokeStyle = '#1E293B';
      ctx.stroke();
      ctx.restore();
    }
  }

  private updateAndDrawFloatingLabels(): void {
    const ctx = this.ctx;
    if (!ctx) return;
    for (let i = this.floatingLabels.length - 1; i >= 0; i--) {
      const l = this.floatingLabels[i];
      l.y -= 0.7;
      l.alpha -= 0.018;
      if (l.alpha <= 0) {
        this.floatingLabels.splice(i, 1);
        continue;
      }
      ctx.save();
      ctx.globalAlpha = Math.max(0, l.alpha);
      this.drawCanvasPillTag(l.x, l.y, l.text, l.color || '#0B3AA8', '#1E293B', 9);
      ctx.restore();
    }
  }
}
