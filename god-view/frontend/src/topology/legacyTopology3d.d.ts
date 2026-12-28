import type { ReverseShellState, TelemetryLog } from '../types/telemetry';

export interface LegacyTopology3DState {
  defenseL1Active: boolean;
  defenseL2Active: boolean;
  defenseL3Active: boolean;
  defenseL3Subflags: { rate_limit?: boolean };
  mitmActive: boolean;
  reverseShell: ReverseShellState | null;
  isSshChain: boolean;
  serverCompromised: boolean;
  hackerActive: boolean;
  fdRatio: number;
  synRecv: number;
}

export interface LegacyShieldMatch {
  layer: 'L1' | 'L2' | 'L3';
  radius: number;
  color: string;
  label: string;
}

export interface LegacyTopology3DHooks {
  getState: () => LegacyTopology3DState;
  resolveBlockingShieldLayer: (tag: string) => LegacyShieldMatch | null;
  isVisibleAttackTag: (tag?: string) => boolean;
  triggerServerCompromisedVisual: () => void;
  pulseHackerAlert: () => void;
  reportFps?: (fps: number) => void;
}

export class CyberTopology3DEngine {
  initialized: boolean;
  supported: boolean;
  active: boolean;

  constructor();
  init(wrapperEl: HTMLElement, hooks: LegacyTopology3DHooks): boolean;
  setActive(enable: boolean): boolean;
  resize(): void;
  clearParticles(): void;
  purgeReverseShellParticles(): void;
  purgeMitmParticles(): void;
  spawnPacketParticles(log: TelemetryLog): void;
  spawnReverseShellOutboundParticles(count?: number): void;
  dispose(): void;
}
