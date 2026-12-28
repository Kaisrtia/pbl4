import { useEffect, useRef } from 'react';
import type { DefenseLayersState, TelemetryLog } from '../types/telemetry';
import { resolveBlockingShieldLayer, TOPOLOGY_NODES } from './topologyConfig';
import { isVisibleAttackTag } from '../lib/format';

interface Particle2D {
  sx: number;
  sy: number;
  tx: number;
  ty: number;
  progress: number;
  speed: number;
  color: string;
  isAttack: boolean;
  tag: string;
  mitmLeg?: 1 | 2;
}

interface Label2D {
  x: number;
  y: number;
  text: string;
  color: string;
  alpha: number;
}

interface Topology2DCanvasProps {
  active: boolean;
  defense: DefenseLayersState;
  mitmActive: boolean;
  subscribePacket: (cb: (log: TelemetryLog) => void) => () => void;
  clearSignal: number;
}

export function Topology2DCanvas({
  active,
  defense,
  mitmActive,
  subscribePacket,
  clearSignal,
}: Topology2DCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const particlesRef = useRef<Particle2D[]>([]);
  const labelsRef = useRef<Label2D[]>([]);
  const stateRef = useRef({ defense, mitmActive });
  stateRef.current = { defense, mitmActive };

  useEffect(() => {
    particlesRef.current = [];
    labelsRef.current = [];
  }, [clearSignal]);

  useEffect(() => {
    if (!active) return;
    return subscribePacket((log) => {
      const canvas = canvasRef.current;
      if (!canvas) return;
      const tag = String(log.attack_tag || 'NORMAL').toUpperCase();
      if (!isVisibleAttackTag(tag)) return;

      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      const c = TOPOLOGY_NODES[0].pos2d;
      const s = TOPOLOGY_NODES[1].pos2d;
      const hk = TOPOLOGY_NODES[2].pos2d;
      const isAttack = Boolean(log.is_suspicious || tag !== 'NORMAL');
      const { defense: def, mitmActive: mitm } = stateRef.current;

      if (!isAttack && mitm && !def.l1_network) {
        particlesRef.current.push({
          sx: c.x * w,
          sy: c.y * h,
          tx: hk.x * w,
          ty: hk.y * h,
          progress: 0,
          speed: 0.022,
          color: '#D97706',
          isAttack: false,
          tag: 'NORMAL',
          mitmLeg: 1,
        });
      } else if (isAttack) {
        const count = tag === 'HEAVY_DOS' ? 5 : 2;
        for (let i = 0; i < count; i++) {
          particlesRef.current.push({
            sx: hk.x * w,
            sy: hk.y * h,
            tx: s.x * w,
            ty: s.y * h,
            progress: 0,
            speed: 0.018 + Math.random() * 0.012,
            color: tag === 'ARP_SPOOF' ? '#D97706' : '#DC2626',
            isAttack: true,
            tag,
          });
        }
      } else {
        particlesRef.current.push({
          sx: c.x * w,
          sy: c.y * h,
          tx: s.x * w,
          ty: s.y * h,
          progress: 0,
          speed: 0.02,
          color: '#059669',
          isAttack: false,
          tag: 'NORMAL',
        });
      }
      if (particlesRef.current.length > 100) {
        particlesRef.current = particlesRef.current.slice(-100);
      }
    });
  }, [active, subscribePacket]);

  useEffect(() => {
    if (!active) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(1, canvas.clientWidth);
      const h = Math.max(1, canvas.clientHeight);
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);

    let rafId = 0;
    const draw = () => {
      rafId = requestAnimationFrame(draw);
      if (document.hidden) return;
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      const { defense: def, mitmActive: mitm } = stateRef.current;

      ctx.clearRect(0, 0, w, h);
      ctx.fillStyle = '#F8FAFC';
      ctx.fillRect(0, 0, w, h);

      // Subtle architectural dot grid
      ctx.fillStyle = '#CBD5E1';
      for (let gx = 20; gx < w; gx += 28) {
        for (let gy = 20; gy < h; gy += 28) {
          ctx.fillRect(gx, gy, 1.5, 1.5);
        }
      }

      const cx = TOPOLOGY_NODES[0].pos2d.x * w;
      const cy = TOPOLOGY_NODES[0].pos2d.y * h;
      const sx = TOPOLOGY_NODES[1].pos2d.x * w;
      const sy = TOPOLOGY_NODES[1].pos2d.y * h;
      const hx = TOPOLOGY_NODES[2].pos2d.x * w;
      const hy = TOPOLOGY_NODES[2].pos2d.y * h;

      // Lanes
      ctx.strokeStyle = '#94A3B8';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(sx, sy);
      ctx.stroke();

      ctx.strokeStyle = '#FCA5A5';
      ctx.setLineDash([5, 5]);
      ctx.beginPath();
      ctx.moveTo(hx, hy);
      ctx.lineTo(sx, sy);
      ctx.stroke();
      ctx.setLineDash([]);

      if (mitm && !def.l1_network) {
        ctx.strokeStyle = '#D97706';
        ctx.lineWidth = 2;
        ctx.setLineDash([6, 4]);
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(hx, hy);
        ctx.lineTo(sx, sy);
        ctx.stroke();
        ctx.setLineDash([]);
      }

      // Concentric shield rings around Target Server
      const ringSpecs = [
        { active: def.l1_network, rx: Math.min(82, h * 0.27), ry: Math.min(54, h * 0.18), color: '#10B981' },
        { active: def.l2_os, rx: Math.min(64, h * 0.21), ry: Math.min(42, h * 0.14), color: '#D97706' },
        { active: Boolean(def.l3_app), rx: Math.min(46, h * 0.15), ry: Math.min(30, h * 0.1), color: '#1D4ED8' },
      ];
      for (const r of ringSpecs) {
        if (!r.active) continue;
        ctx.save();
        ctx.strokeStyle = r.color;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.ellipse(sx, sy, r.rx, r.ry, 0, 0, Math.PI * 2);
        ctx.stroke();
        ctx.fillStyle = `${r.color}18`;
        ctx.fill();
        ctx.restore();
      }

      // Node anchors
      for (const n of TOPOLOGY_NODES) {
        const nx = n.pos2d.x * w;
        const ny = n.pos2d.y * h;
        ctx.fillStyle = '#FFFFFF';
        ctx.strokeStyle = n.accent;
        ctx.lineWidth = 2.2;
        ctx.beginPath();
        ctx.arc(nx, ny, 20, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = n.accent;
        ctx.font = '700 9px "JetBrains Mono", monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(n.role.slice(0, 3), nx, ny);
      }

      // Particles
      const list = particlesRef.current;
      for (let i = list.length - 1; i >= 0; i--) {
        const p = list[i];
        p.progress += p.speed;
        const px = p.sx + (p.tx - p.sx) * p.progress;
        const py = p.sy + (p.ty - p.sy) * p.progress;

        if (p.isAttack) {
          const match = resolveBlockingShieldLayer(p.tag, def);
          if (match && Math.hypot(px - sx, py - sy) < 64) {
            labelsRef.current.push({ x: px, y: py - 10, text: match.label, color: match.color, alpha: 1 });
            list.splice(i, 1);
            continue;
          }
        }

        ctx.fillStyle = p.color;
        ctx.beginPath();
        ctx.arc(px, py, 4.5, 0, Math.PI * 2);
        ctx.fill();

        if (p.progress >= 1) {
          if (p.mitmLeg === 1 && mitm && !def.l1_network) {
            p.mitmLeg = 2;
            p.sx = hx;
            p.sy = hy;
            p.tx = sx;
            p.ty = sy;
            p.progress = 0;
            continue;
          }
          list.splice(i, 1);
        }
      }

      // Floating deflection labels
      const labels = labelsRef.current;
      for (let i = labels.length - 1; i >= 0; i--) {
        const lbl = labels[i];
        lbl.alpha -= 0.02;
        lbl.y -= 0.5;
        if (lbl.alpha <= 0) {
          labels.splice(i, 1);
          continue;
        }
        ctx.save();
        ctx.globalAlpha = lbl.alpha;
        ctx.fillStyle = lbl.color;
        ctx.font = '700 10px "JetBrains Mono", monospace';
        ctx.textAlign = 'center';
        ctx.fillText(lbl.text, lbl.x, lbl.y);
        ctx.restore();
      }
    };

    rafId = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
    };
  }, [active]);

  if (!active) return null;
  return <canvas ref={canvasRef} className="topo-2d-canvas" aria-label="Bản đồ mạng 2D Blueprint" />;
}
