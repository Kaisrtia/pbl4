import type { DefenseLayersState } from '../types/telemetry';

export type NodeId = 'client' | 'server' | 'hacker';

export interface TopologyNodeSpec {
  id: NodeId;
  role: string;
  label: string;
  /** Normalized 2D coordinates (0..1) */
  pos2d: { x: number; y: number };
  /** 3D world coordinates */
  pos3d: { x: number; y: number; z: number };
  accent: string;
}

export const TOPOLOGY_NODES: TopologyNodeSpec[] = [
  {
    id: 'client',
    role: 'CLIENT',
    label: 'Client / Monitor',
    pos2d: { x: 0.17, y: 0.45 },
    pos3d: { x: -5.6, y: 0, z: -1.1 },
    accent: '#2563EB',
  },
  {
    id: 'server',
    role: 'TARGET',
    label: 'ElectroShop',
    pos2d: { x: 0.81, y: 0.45 },
    pos3d: { x: 4.8, y: 0, z: -0.7 },
    accent: '#0B3AA8',
  },
  {
    id: 'hacker',
    role: 'ATTACKER',
    label: 'Adversary',
    pos2d: { x: 0.46, y: 0.82 },
    pos3d: { x: -0.8, y: 0, z: 4.6 },
    accent: '#DC2626',
  },
];

export const SHIELD_RING_SPECS = {
  L1: { radius3d: 3.35, color: 0x10b981, hex: '#10B981', label: 'L1 NET' },
  L2: { radius3d: 2.58, color: 0xd97706, hex: '#D97706', label: 'L2 OS' },
  L3: { radius3d: 1.88, color: 0x1d4ed8, hex: '#1D4ED8', label: 'L3 APP' },
} as const;

export interface ShieldDeflectionMatch {
  layer: 'L1' | 'L2' | 'L3';
  color: string;
  label: string;
}

export function resolveBlockingShieldLayer(
  tag: string | undefined,
  defense: DefenseLayersState,
): ShieldDeflectionMatch | null {
  const upper = String(tag || '').toUpperCase();
  if (upper === 'ARP_SPOOF' && defense.l1_network) {
    return { layer: 'L1', color: '#10B981', label: 'BLOCKED [L1]' };
  }
  if (upper === 'SSH_CHAIN' && defense.l2_os) {
    return { layer: 'L2', color: '#D97706', label: 'BLOCKED [L2]' };
  }
  if (upper === 'HEAVY_DOS' && (defense.l3_app || defense.l3_subflags?.rate_limit)) {
    return { layer: 'L3', color: '#1D4ED8', label: 'BLOCKED [L3]' };
  }
  return null;
}
