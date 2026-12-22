import type {
  LanHeartbeatSnapshot,
  LanMachineHealth,
  LanNodeConnectivity,
  LanSubServiceStatus,
} from '@shared/schemas';
import type { LanConfigManager } from './lan-config';

export type TelemetrySightingSource =
  | 'target_app_l7'
  | 'target_host_agent'
  | 'target_packet_sniffer'
  | 'attacker_events'
  | 'client_host_agent';

interface ProbeOutcome {
  ok: boolean;
  rtt_ms: number | null;
  error: string | null;
  detail?: string;
}

const PASSIVE_FRESHNESS_MS = 15000;

export class LanHeartbeatService {
  private readonly probeIntervalMs: number;
  private readonly probeTimeoutMs: number;
  private timer: NodeJS.Timeout | null = null;
  private inFlightProbe: Promise<LanHeartbeatSnapshot> | null = null;
  private readonly sightings: Record<TelemetrySightingSource, string | null> = {
    target_app_l7: null,
    target_host_agent: null,
    target_packet_sniffer: null,
    attacker_events: null,
    client_host_agent: null,
  };
  private snapshot: LanHeartbeatSnapshot;

  constructor(
    private readonly configManager: LanConfigManager,
    private readonly getConnectedUiClients: () => number,
    private readonly onUpdate?: (snapshot: LanHeartbeatSnapshot) => void,
    options?: {
      probeIntervalMs?: number;
      probeTimeoutMs?: number;
    },
  ) {
    this.probeIntervalMs =
      options?.probeIntervalMs ??
      parseInt(process.env.LAN_HEARTBEAT_INTERVAL_MS || '4000', 10);
    this.probeTimeoutMs = options?.probeTimeoutMs ?? 1600;
    this.snapshot = this.buildInitialSnapshot();

    this.configManager.onChange(() => {
      // Cập nhật địa chỉ IP/endpoint ngay trong snapshot và probe lại
      this.syncEndpointsIntoSnapshot();
      void this.probeAll();
    });
  }

  private buildInitialSnapshot(): LanHeartbeatSnapshot {
    const cfg = this.configManager.getConfig();
    const now = new Date().toISOString();
    return {
      schema_version: '2.0',
      deployment_mode: cfg.deployment_mode,
      overall_status: 'UNKNOWN',
      probe_interval_ms: this.probeIntervalMs,
      detected_monitor_ips: this.configManager.getDetectedMonitorIps(),
      updated_at: now,
      machines: {
        target: {
          machine_id: 'target',
          machine_label: 'MÁY 1 · TARGET SERVER',
          role_title: 'ElectroShop + SQLite + Host/Defense Agent',
          ip: cfg.endpoints.target_ip,
          endpoint: cfg.endpoints.target_app_url,
          status: 'UNKNOWN',
          rtt_ms: null,
          last_seen_at: null,
          last_probe_at: null,
          probe_error: null,
          services: [
            { name: 'ElectroShop App (L7)', status: 'UNKNOWN', rtt_ms: null, last_seen_at: null },
            { name: 'Host Telemetry Agent', status: 'UNKNOWN', rtt_ms: null, last_seen_at: null },
            { name: 'Defense / Packet Agent', status: 'UNKNOWN', rtt_ms: null, last_seen_at: null },
          ],
        },
        attacker: {
          machine_id: 'attacker',
          machine_label: 'MÁY 2 · ATTACKER',
          role_title: 'Attacker Controller (S1, S2, S3, S5 & Continuous L7)',
          ip: cfg.endpoints.attacker_ip,
          endpoint: cfg.endpoints.attacker_url,
          status: 'UNKNOWN',
          rtt_ms: null,
          last_seen_at: null,
          last_probe_at: null,
          probe_error: null,
          services: [
            { name: 'Attacker Control API', status: 'UNKNOWN', rtt_ms: null, last_seen_at: null },
            { name: 'Attack Event Stream', status: 'UNKNOWN', rtt_ms: null, last_seen_at: null },
          ],
        },
        monitor: {
          machine_id: 'monitor',
          machine_label: 'MÁY 3 · MONITOR (GOD-VIEW)',
          role_title: 'SIEM Hub & Real-Time Defense Console',
          ip: cfg.endpoints.monitor_ip,
          endpoint: `http://${cfg.endpoints.monitor_ip}:${cfg.endpoints.monitor_port}`,
          status: 'ONLINE',
          rtt_ms: 0,
          last_seen_at: now,
          last_probe_at: now,
          probe_error: null,
          services: [
            {
              name: 'God-View SIEM Hub',
              status: 'ONLINE',
              rtt_ms: 0,
              last_seen_at: now,
              detail: `Port :${cfg.endpoints.monitor_port}`,
            },
            {
              name: 'Dashboard WebSocket',
              status: 'ONLINE',
              rtt_ms: 0,
              last_seen_at: now,
              detail: `${this.getConnectedUiClients()} client(s)`,
            },
          ],
        },
      },
    };
  }

  private syncEndpointsIntoSnapshot() {
    const cfg = this.configManager.getConfig();
    this.snapshot.deployment_mode = cfg.deployment_mode;
    this.snapshot.detected_monitor_ips = this.configManager.getDetectedMonitorIps();
    this.snapshot.machines.target.ip = cfg.endpoints.target_ip;
    this.snapshot.machines.target.endpoint = cfg.endpoints.target_app_url;
    this.snapshot.machines.attacker.ip = cfg.endpoints.attacker_ip;
    this.snapshot.machines.attacker.endpoint = cfg.endpoints.attacker_url;
    this.snapshot.machines.monitor.ip = cfg.endpoints.monitor_ip;
    this.snapshot.machines.monitor.endpoint = `http://${cfg.endpoints.monitor_ip}:${cfg.endpoints.monitor_port}`;
    this.snapshot.updated_at = new Date().toISOString();
  }

  recordSighting(source: TelemetrySightingSource) {
    this.sightings[source] = new Date().toISOString();
  }

  getSnapshot(): LanHeartbeatSnapshot {
    // Luôn đồng bộ số UI clients mới nhất của Máy 3
    const now = new Date().toISOString();
    const uiClients = this.getConnectedUiClients();
    this.snapshot.machines.monitor.last_seen_at = now;
    const wsSvc = this.snapshot.machines.monitor.services.find((s) => s.name === 'Dashboard WebSocket');
    if (wsSvc) {
      wsSvc.last_seen_at = now;
      wsSvc.detail = `${uiClients} client(s)`;
    }
    return JSON.parse(JSON.stringify(this.snapshot)) as LanHeartbeatSnapshot;
  }

  start() {
    if (this.timer) return;
    // Không tự chạy vòng probe nền vô hạn khi chạy test (PORT=0) trừ khi được gọi probeAll() chủ động
    if (process.env.PORT === '0' || process.env.LAN_HEARTBEAT_DISABLED === '1') {
      return;
    }
    void this.probeAll();
    this.timer = setInterval(() => {
      void this.probeAll();
    }, this.probeIntervalMs);
    this.timer.unref();
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  private isFresh(iso: string | null): boolean {
    if (!iso) return false;
    return Date.now() - Date.parse(iso) <= PASSIVE_FRESHNESS_MS;
  }

  private async httpProbe(urls: string[]): Promise<ProbeOutcome> {
    let lastError = 'Unreachable';
    for (const url of urls) {
      const start = performance.now();
      try {
        const res = await fetch(url, {
          method: 'GET',
          signal: AbortSignal.timeout(this.probeTimeoutMs),
        });
        const rtt = Math.max(1, Math.round(performance.now() - start));
        if (res.ok) {
          return { ok: true, rtt_ms: rtt, error: null, detail: `HTTP ${res.status}` };
        }
        lastError = `HTTP ${res.status} (${url})`;
      } catch (err) {
        lastError = err instanceof Error ? err.message : 'Connection failed';
      }
    }
    return { ok: false, rtt_ms: null, error: lastError };
  }

  async probeAll(): Promise<LanHeartbeatSnapshot> {
    if (this.inFlightProbe) {
      return this.inFlightProbe;
    }
    const run = this.executeProbeAll().finally(() => {
      this.inFlightProbe = null;
    });
    this.inFlightProbe = run;
    return run;
  }

  private async executeProbeAll(): Promise<LanHeartbeatSnapshot> {
    const cfg = this.configManager.getConfig();
    const now = new Date().toISOString();

      const [targetAppProbe, targetAgentProbe, attackerProbe] = await Promise.all([
        this.httpProbe([
          `${cfg.endpoints.target_app_url}/api/system/health`,
          `${cfg.endpoints.target_app_url}/api/defense/status`,
        ]),
        this.httpProbe([`${cfg.endpoints.target_agent_url}/health`]),
        this.httpProbe([
          `${cfg.endpoints.attacker_url}/health`,
          `${cfg.endpoints.attacker_url}/api/health`,
        ]),
      ]);

      // --- Máy 1: Target Server ---
      const hostAgentFresh = this.isFresh(this.sightings.target_host_agent);
      const l7Fresh = this.isFresh(this.sightings.target_app_l7);
      const snifferFresh = this.isFresh(this.sightings.target_packet_sniffer);

      const targetAppSvc: LanSubServiceStatus = {
        name: 'ElectroShop App (L7)',
        status: targetAppProbe.ok ? 'ONLINE' : l7Fresh ? 'DEGRADED' : 'OFFLINE',
        rtt_ms: targetAppProbe.rtt_ms,
        last_seen_at: targetAppProbe.ok ? now : this.sightings.target_app_l7,
        detail: targetAppProbe.ok ? targetAppProbe.detail : targetAppProbe.error || undefined,
      };
      const hostAgentSvc: LanSubServiceStatus = {
        name: 'Host Telemetry Agent',
        status: hostAgentFresh ? 'ONLINE' : targetAppProbe.ok ? 'UNKNOWN' : 'OFFLINE',
        rtt_ms: null,
        last_seen_at: this.sightings.target_host_agent,
        detail: hostAgentFresh ? 'Streaming /proc & cgroups' : 'Waiting for /api/telemetry/host',
      };
      const defenseAgentSvc: LanSubServiceStatus = {
        name: 'Defense / Packet Agent',
        status: targetAgentProbe.ok || snifferFresh ? 'ONLINE' : 'UNKNOWN',
        rtt_ms: targetAgentProbe.rtt_ms,
        last_seen_at: targetAgentProbe.ok ? now : this.sightings.target_packet_sniffer,
        detail: targetAgentProbe.ok
          ? targetAgentProbe.detail
          : snifferFresh
            ? 'Sniffer streaming'
            : 'Standby (M1/M2 agent)',
      };

      const targetStatus: LanNodeConnectivity = targetAppProbe.ok
        ? 'ONLINE'
        : hostAgentFresh || l7Fresh
          ? 'DEGRADED'
          : 'OFFLINE';

      const targetHealth: LanMachineHealth = {
        machine_id: 'target',
        machine_label: 'MÁY 1 · TARGET SERVER',
        role_title: 'ElectroShop + SQLite + Host/Defense Agent',
        ip: cfg.endpoints.target_ip,
        endpoint: cfg.endpoints.target_app_url,
        status: targetStatus,
        rtt_ms: targetAppProbe.rtt_ms,
        last_seen_at: targetAppProbe.ok
          ? now
          : this.sightings.target_host_agent || this.sightings.target_app_l7 || this.snapshot.machines.target.last_seen_at,
        last_probe_at: now,
        probe_error: targetAppProbe.ok ? null : targetAppProbe.error,
        services: [targetAppSvc, hostAgentSvc, defenseAgentSvc],
      };

      // --- Máy 2: Attacker ---
      const attackerEventsFresh = this.isFresh(this.sightings.attacker_events);
      const attackerStatus: LanNodeConnectivity = attackerProbe.ok
        ? 'ONLINE'
        : attackerEventsFresh
          ? 'DEGRADED'
          : 'OFFLINE';

      const attackerHealth: LanMachineHealth = {
        machine_id: 'attacker',
        machine_label: 'MÁY 2 · ATTACKER',
        role_title: 'Attacker Controller (S1, S2, S3, S5 & Continuous L7)',
        ip: cfg.endpoints.attacker_ip,
        endpoint: cfg.endpoints.attacker_url,
        status: attackerStatus,
        rtt_ms: attackerProbe.rtt_ms,
        last_seen_at: attackerProbe.ok
          ? now
          : this.sightings.attacker_events || this.snapshot.machines.attacker.last_seen_at,
        last_probe_at: now,
        probe_error: attackerProbe.ok ? null : attackerProbe.error,
        services: [
          {
            name: 'Attacker Control API',
            status: attackerProbe.ok ? 'ONLINE' : 'OFFLINE',
            rtt_ms: attackerProbe.rtt_ms,
            last_seen_at: attackerProbe.ok ? now : null,
            detail: attackerProbe.ok ? attackerProbe.detail : attackerProbe.error || undefined,
          },
          {
            name: 'Attack Event Stream',
            status: attackerEventsFresh ? 'ONLINE' : attackerProbe.ok ? 'UNKNOWN' : 'OFFLINE',
            rtt_ms: null,
            last_seen_at: this.sightings.attacker_events,
            detail: attackerEventsFresh ? 'Receiving /api/events/attack' : 'Idle / waiting for run',
          },
        ],
      };

      // --- Máy 3: Monitor ---
      const uiClients = this.getConnectedUiClients();
      const monitorHealth: LanMachineHealth = {
        machine_id: 'monitor',
        machine_label: 'MÁY 3 · MONITOR (GOD-VIEW)',
        role_title: 'SIEM Hub & Real-Time Defense Console',
        ip: cfg.endpoints.monitor_ip,
        endpoint: `http://${cfg.endpoints.monitor_ip}:${cfg.endpoints.monitor_port}`,
        status: 'ONLINE',
        rtt_ms: 0,
        last_seen_at: now,
        last_probe_at: now,
        probe_error: null,
        services: [
          {
            name: 'God-View SIEM Hub',
            status: 'ONLINE',
            rtt_ms: 0,
            last_seen_at: now,
            detail: `Listening :${cfg.endpoints.monitor_port} (Whitelisted)`,
          },
          {
            name: 'Dashboard WebSocket',
            status: 'ONLINE',
            rtt_ms: 0,
            last_seen_at: now,
            detail: `${uiClients} UI client(s)`,
          },
        ],
      };

      let overall: LanNodeConnectivity = 'ONLINE';
      if (targetStatus === 'OFFLINE' && attackerStatus === 'OFFLINE') {
        overall = 'DEGRADED';
      } else if (targetStatus !== 'ONLINE' || attackerStatus !== 'ONLINE') {
        overall = 'DEGRADED';
      }

      this.snapshot = {
        schema_version: '2.0',
        deployment_mode: cfg.deployment_mode,
        overall_status: overall,
        probe_interval_ms: this.probeIntervalMs,
        detected_monitor_ips: this.configManager.getDetectedMonitorIps(),
        updated_at: now,
        machines: {
          target: targetHealth,
          attacker: attackerHealth,
          monitor: monitorHealth,
        },
      };

      const copy = this.getSnapshot();
      this.onUpdate?.(copy);
      return copy;
  }
}
