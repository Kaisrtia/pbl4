import type { DefenseLayerCode } from '@shared/schemas';

export type EdgeCaseScenarioId = 'S2' | 'S5' | 'S3' | 'S1' | 'SQLI' | 'HEAVY_DOS';

export interface EdgeCaseScenarioDefinition {
  scenario: EdgeCaseScenarioId;
  title: string;
  layer: DefenseLayerCode;
  layer_label: string;
  description: string;
}

export interface EdgeCaseStepLog {
  step: string;
  detail: string;
  ok: boolean;
}

export interface EdgeCaseRunResult {
  case_id: string;
  scenario: EdgeCaseScenarioId;
  status: 'PASS' | 'FAIL';
  duration_ms: number;
  executed_at: string;
  expected: string;
  observed: string;
  steps: EdgeCaseStepLog[];
  error?: string;
}

export interface EdgeCaseItemDefinition {
  case_id: string;
  scenario: EdgeCaseScenarioId;
  layer: DefenseLayerCode;
  title: string;
  flow_description: string;
  expected_behavior: string;
  last_result: EdgeCaseRunResult | null;
}

export interface EdgeCaseCatalogResponse {
  scenarios: Array<
    EdgeCaseScenarioDefinition & {
      total_cases: number;
      passed_cases: number;
      failed_cases: number;
      cases: EdgeCaseItemDefinition[];
    }
  >;
  total_scenarios: number;
  total_cases: number;
}

export interface EdgeCaseRunnerContext {
  getBaseUrl: () => string;
  getNodes: () => { client: string; target: string; attacker: string; monitor: string };
  resetLocalLabForTest: () => Promise<void>;
}

const SCENARIO_LIST: EdgeCaseScenarioDefinition[] = [
  {
    scenario: 'S2',
    title: 'S2 · TCP SYN Flood',
    layer: 'L1_NETWORK',
    layer_label: 'L1 · Network',
    description: 'Bão gói TCP SYN làm tràn hàng đợi SYN_RECV, kiểm thử spoofing IP ngẫu nhiên, Whitelist và nhiễu bắt tay.',
  },
  {
    scenario: 'S5',
    title: 'S5 · ARP Spoofing (MitM)',
    layer: 'L1_NETWORK',
    layer_label: 'L1 · Network',
    description: 'Giả mạo gói ARP Reply làm nhiễm độc bảng ARP, kiểm thử dọn dẹp MITM và khóa cứng Khiên L1 Static ARP.',
  },
  {
    scenario: 'S3',
    title: 'S3 · FD Exhaustion (lsof)',
    layer: 'L2_OS',
    layer_label: 'L2 · OS Kernel',
    description: 'Làm cạn kiệt File Descriptor (RLIMIT_NOFILE), kiểm thử tránh báo nhầm SSH, biên max_fds=0 và tách node client.',
  },
  {
    scenario: 'S1',
    title: 'S1 · Chuỗi SSH Lab (SSH Chain)',
    layer: 'L2_OS',
    layer_label: 'L2 · OS Kernel',
    description: 'Thiết lập chuỗi phiên SSH cổng 22, kiểm thử chạy ngay sau S3 và chặn đồng bộ theo lớp Khiên L2.',
  },
  {
    scenario: 'SQLI',
    title: 'SQL Injection (L3 App)',
    layer: 'L3_APP',
    layer_label: 'L3 · Application',
    description: 'Tấn công SQLi biến thể URL-encode / comment inline, chống báo giả 401 và giữ nguyên mức chặn BOTH.',
  },
  {
    scenario: 'HEAVY_DOS',
    title: 'Heavy CPU DoS (L3 App)',
    layer: 'L3_APP',
    layer_label: 'L3 · Application',
    description: 'Đốt CPU endpoint báo cáo, kiểm thử chặn bằng HTTP 403 và xóa Adaptive Cooldown khi bật Auto-Mitigation.',
  },
];

interface EdgeCaseInternalDef extends Omit<EdgeCaseItemDefinition, 'last_result'> {
  execute: (ctx: EdgeCaseRunnerContext) => Promise<{
    pass: boolean;
    observed: string;
    steps: EdgeCaseStepLog[];
  }>;
}

async function postJson<T = Record<string, unknown>>(baseUrl: string, path: string, body?: unknown): Promise<{ status: number; data: T }> {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = (await res.json().catch(() => ({}))) as T;
  return { status: res.status, data };
}

async function getJson<T = Record<string, unknown>>(baseUrl: string, path: string): Promise<{ status: number; data: T }> {
  const res = await fetch(`${baseUrl}${path}`);
  const data = (await res.json().catch(() => ({}))) as T;
  return { status: res.status, data };
}

function makeAttackEvent(params: {
  scenario: 'S1' | 'S2' | 'S3' | 'S5';
  runId: string;
  eventId: string;
  sourceIp: string;
  targetIp: string;
  payload: Record<string, unknown>;
}) {
  return {
    schema_version: '1.0',
    event_id: params.eventId,
    run_id: params.runId,
    scenario: params.scenario,
    event_type: 'RUN_STATE',
    source_node: 'ATTACKER',
    execution_mode: 'real',
    timestamp: new Date().toISOString(),
    source_ip: params.sourceIp,
    target_ip: params.targetIp,
    payload: params.payload,
  };
}

const EDGE_CASE_DEFS: EdgeCaseInternalDef[] = [
  // ==================== S2 · TCP SYN FLOOD ====================
  {
    case_id: 'EC-S2-01',
    scenario: 'S2',
    layer: 'L1_NETWORK',
    title: 'Random Source IP Spoofing (30 IP giả khác nhau)',
    flow_description: 'Bật Auto-Mitigation, bắn 30 gói TCP SYN vào cùng Target với 30 src_ip ngẫu nhiên (10.0.1.1 -> 10.0.1.30).',
    expected_behavior: 'Nổ L1-SYN-001 (distributed_spoofed_syn=true), không spam 30 IP vào Blocklist, tự bật cả Khiên L1 + L2 và drop các gói SYN kế tiếp.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      const steps: EdgeCaseStepLog[] = [];
      await postJson(base, '/api/defense/auto-mitigation', { enabled: true, auto_block_ip: true, auto_enable_shield: true });
      steps.push({ step: 'Bật Auto-Mitigation', detail: 'auto_block_ip=true, auto_enable_shield=true', ok: true });

      const batch = Array.from({ length: 30 }, (_, i) => ({
        protocol: 'TCP',
        osi_layer: 4,
        src_ip: `10.0.1.${i + 1}`,
        src_port: 45000 + i,
        dst_ip: nodes.target,
        dst_port: 18000,
        tcp_flags: ['SYN'],
        length_bytes: 60,
      }));
      const pktRes = await postJson<{
        rule_hits: Array<{ rule_id: string; mitigation_applied: string; metadata?: Record<string, unknown> }>;
        packet_stats: { dropped_count: number };
      }>(base, '/api/telemetry/packets', { packets: batch });
      const hit = pktRes.data.rule_hits?.[0];
      const hitOk = hit?.rule_id === 'L1-SYN-001' && Boolean(hit?.metadata?.distributed_spoofed_syn);
      steps.push({ step: 'Bắn 30 gói SYN giả mạo IP', detail: `rule=${hit?.rule_id || 'none'}, distributed=${Boolean(hit?.metadata?.distributed_spoofed_syn)}, dropped=${pktRes.data.packet_stats?.dropped_count}`, ok: hitOk });

      const defRes = await getJson<{ defense_l1_network: boolean; defense_l2_os: boolean }>(base, '/api/defense/status');
      const blRes = await getJson<{ count: number }>(base, '/api/defense/blocklist');
      const shieldOk = Boolean(defRes.data.defense_l1_network && defRes.data.defense_l2_os);
      const blOk = blRes.data.count === 0;
      steps.push({ step: 'Kiểm tra Khiên L1+L2 & Blocklist', detail: `L1=${defRes.data.defense_l1_network}, L2=${defRes.data.defense_l2_os}, blocklist=${blRes.data.count}`, ok: shieldOk && blOk });

      return {
        pass: hitOk && shieldOk && blOk && (pktRes.data.packet_stats?.dropped_count || 0) >= 11,
        observed: `rule=${hit?.rule_id || 'NONE'}, L1=${defRes.data.defense_l1_network}, L2=${defRes.data.defense_l2_os}, blocklist=${blRes.data.count}, dropped=${pktRes.data.packet_stats?.dropped_count}`,
        steps,
      };
    },
  },
  {
    case_id: 'EC-S2-02',
    scenario: 'S2',
    layer: 'L1_NETWORK',
    title: 'Whitelist IP Spoofing (Giả mạo Monitor IP)',
    flow_description: 'Bật Auto-Mitigation, bắn 22 gói TCP SYN mang src_ip = Monitor IP (Whitelist) với MAC giả.',
    expected_behavior: 'Tuyệt đối không khóa Monitor IP, gắn whitelist_spoof_suspected=true, tự fallback bật Khiên L1 + L2.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      const steps: EdgeCaseStepLog[] = [];
      await postJson(base, '/api/defense/auto-mitigation', { enabled: true, auto_block_ip: true, auto_enable_shield: true });
      const batch = Array.from({ length: 22 }, (_, i) => ({
        protocol: 'TCP',
        osi_layer: 4,
        src_ip: nodes.monitor,
        src_mac: 'de:ad:be:ef:00:99',
        src_port: 47000 + i,
        dst_ip: nodes.target,
        dst_port: 18000,
        tcp_flags: ['SYN'],
        length_bytes: 60,
      }));
      const pktRes = await postJson<{
        rule_hits: Array<{ rule_id: string; mitigation_applied: string; metadata?: Record<string, unknown> }>;
      }>(base, '/api/telemetry/packets', { packets: batch });
      const hit = pktRes.data.rule_hits?.[0];
      const flagOk = hit?.rule_id === 'L1-SYN-001' && Boolean(hit?.metadata?.whitelist_spoof_suspected);
      steps.push({ step: 'Bắn SYN giả mạo Monitor IP', detail: `whitelist_spoof_suspected=${Boolean(hit?.metadata?.whitelist_spoof_suspected)}, mitigation=${hit?.mitigation_applied}`, ok: flagOk });

      const defRes = await getJson<{ defense_l1_network: boolean; defense_l2_os: boolean }>(base, '/api/defense/status');
      const blRes = await getJson<{ blocklist: Array<{ ip: string }> }>(base, '/api/defense/blocklist');
      const notBlocked = !blRes.data.blocklist.some((e) => e.ip === nodes.monitor);
      const shieldOk = Boolean(defRes.data.defense_l1_network && defRes.data.defense_l2_os);
      steps.push({ step: 'Xác nhận bảo vệ Whitelist & bật L1+L2', detail: `monitor_safe=${notBlocked}, L1=${defRes.data.defense_l1_network}, L2=${defRes.data.defense_l2_os}`, ok: notBlocked && shieldOk });

      return {
        pass: flagOk && notBlocked && shieldOk,
        observed: `whitelist_spoof=${Boolean(hit?.metadata?.whitelist_spoof_suspected)}, monitor_blocked=${!notBlocked}, L1=${defRes.data.defense_l1_network}, L2=${defRes.data.defense_l2_os}`,
        steps,
      };
    },
  },
  {
    case_id: 'EC-S2-03',
    scenario: 'S2',
    layer: 'L1_NETWORK',
    title: 'Ngưỡng biên & Nhiễu Handshake (0 False Positive)',
    flow_description: 'Gửi 7 SYN (< sàn EWMA 8), 30 SYN+ACK hợp lệ và 7 SYN sau khi hết cửa sổ 5 giây.',
    expected_behavior: 'Giữ chặt SYN && !ACK và cửa sổ 5s -> tổng 0 cảnh báo giả (False Positive = 0).',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      const t0 = Date.now();
      const packets = [
        ...Array.from({ length: 7 }, (_, i) => ({
          protocol: 'TCP',
          src_ip: nodes.client,
          dst_ip: nodes.target,
          dst_port: 18000,
          tcp_flags: ['SYN'],
          timestamp: new Date(t0 + i * 40).toISOString(),
        })),
        ...Array.from({ length: 30 }, (_, i) => ({
          protocol: 'TCP',
          src_ip: nodes.client,
          dst_ip: nodes.target,
          dst_port: 18000,
          tcp_flags: ['SYN', 'ACK'],
          timestamp: new Date(t0 + 400 + i * 10).toISOString(),
        })),
        ...Array.from({ length: 7 }, (_, i) => ({
          protocol: 'TCP',
          src_ip: nodes.client,
          dst_ip: nodes.target,
          dst_port: 18000,
          tcp_flags: ['SYN'],
          timestamp: new Date(t0 + 6500 + i * 40).toISOString(),
        })),
      ];
      const res = await postJson<{ rule_hits_count: number; packet_stats: { observed_count: number } }>(
        base,
        '/api/telemetry/packets',
        { packets },
      );
      const ok = res.data.rule_hits_count === 0;
      return {
        pass: ok,
        observed: `rule_hits=${res.data.rule_hits_count}, observed_packets=${res.data.packet_stats?.observed_count}`,
        steps: [
          { step: 'Gửi 7 SYN + 30 SYN+ACK + 7 SYN sau 6.5s', detail: `hits=${res.data.rule_hits_count} (expected 0)`, ok },
        ],
      };
    },
  },

  // ==================== S5 · ARP SPOOFING ====================
  {
    case_id: 'EC-S5-01',
    scenario: 'S5',
    layer: 'L1_NETWORK',
    title: 'Gói ARP Reply thật giả mạo IP Target/Client (MAC lệch)',
    flow_description: 'Gửi gói ARP REPLY có src_ip = Target IP nhưng src_mac = MAC lạ (không gắn cờ spoofed sẵn).',
    expected_behavior: 'Đối chiếu src_mac != expected_mac -> nổ L1-ARP-001, cập nhật bảng ARP spoofed=true và mitm_active=true.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      const pktRes = await postJson<{ rule_hits: Array<{ rule_id: string; metadata?: Record<string, unknown> }> }>(
        base,
        '/api/telemetry/packets',
        {
          protocol: 'ARP',
          osi_layer: 2,
          arp_opcode: 'REPLY',
          src_ip: nodes.target,
          src_mac: 'aa:bb:cc:dd:ee:99',
          dst_ip: nodes.client,
          length_bytes: 42,
        },
      );
      const netRes = await getJson<{ network_state: { mitm_active: boolean; arp_table: Array<{ ip: string; spoofed: boolean }> } }>(
        base,
        '/api/telemetry/network',
      );
      const hitOk = pktRes.data.rule_hits?.[0]?.rule_id === 'L1-ARP-001' && Boolean(pktRes.data.rule_hits?.[0]?.metadata?.arp_mac_mismatch);
      const rowSpoofed = Boolean(netRes.data.network_state.arp_table.find((e) => e.ip === nodes.target)?.spoofed);
      const mitmOk = netRes.data.network_state.mitm_active && rowSpoofed;
      return {
        pass: hitOk && mitmOk,
        observed: `rule=${pktRes.data.rule_hits?.[0]?.rule_id || 'NONE'}, mitm_active=${netRes.data.network_state.mitm_active}, target_spoofed=${rowSpoofed}`,
        steps: [
          { step: 'Gửi ARP REPLY giả mạo Target IP với MAC lạ', detail: `arp_mac_mismatch=${Boolean(pktRes.data.rule_hits?.[0]?.metadata?.arp_mac_mismatch)}`, ok: hitOk },
          { step: 'Kiểm tra bảng ARP & MITM', detail: `mitm_active=${netRes.data.network_state.mitm_active}, target_spoofed=${rowSpoofed}`, ok: mitmOk },
        ],
      };
    },
  },
  {
    case_id: 'EC-S5-02',
    scenario: 'S5',
    layer: 'L1_NETWORK',
    title: 'Khôi phục ARP theo bằng chứng host sau khi S5 dừng',
    flow_description: 'Nhiễm độc ARP -> S5 STOPPED -> telemetry host xác nhận MAC đúng.',
    expected_behavior: 'STOPPED giữ trạng thái quan sát, telemetry host sạch mới gỡ cảnh báo ARP.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      const baseline = await getJson<{ network_state: { arp_table: Array<{ ip: string; mac: string; expected_mac?: string; spoofed: boolean }> } }>(base, '/api/telemetry/network');
      await postJson(base, '/api/telemetry/packets', {
        protocol: 'ARP',
        osi_layer: 2,
        arp_opcode: 'REPLY',
        src_ip: nodes.target,
        src_mac: 'aa:bb:cc:dd:ee:99',
        dst_ip: nodes.client,
      });
      const poisoned = await getJson<{ network_state: { mitm_active: boolean } }>(base, '/api/telemetry/network');
      await postJson(
        base,
        '/api/events/attack',
        makeAttackEvent({
          scenario: 'S5',
          runId: `ec-s5-02-${Date.now()}`,
          eventId: `ev-s5-02-${Date.now()}`,
          sourceIp: nodes.attacker,
          targetIp: nodes.target,
          payload: { state: 'STOPPED', cleanup_pending: false },
        }),
      );
      const stopped = await getJson<{ network_state: { mitm_active: boolean } }>(base, '/api/telemetry/network');
      await postJson(base, '/api/telemetry/host', {
        node: 'target-server', metrics: {},
        arp_table: baseline.data.network_state.arp_table.map(row => ({
          ...row, mac: row.expected_mac || row.mac, spoofed: false, updated_at: new Date().toISOString(),
        })),
      });
      const cleaned = await getJson<{ network_state: { mitm_active: boolean; arp_table: Array<{ spoofed: boolean }> } }>(
        base,
        '/api/telemetry/network',
      );
      const allClean = cleaned.data.network_state.arp_table.every((e) => !e.spoofed);
      const ok = poisoned.data.network_state.mitm_active && stopped.data.network_state.mitm_active && !cleaned.data.network_state.mitm_active && allClean;
      return {
        pass: ok,
        observed: `before_mitm=${poisoned.data.network_state.mitm_active} -> after_mitm=${cleaned.data.network_state.mitm_active}, all_arp_clean=${allClean}`,
        steps: [
          { step: 'Kích hoạt MITM giả lập', detail: `mitm_active=${poisoned.data.network_state.mitm_active}`, ok: poisoned.data.network_state.mitm_active },
          { step: 'Dừng S5, chờ bằng chứng host', detail: `mitm_active=${stopped.data.network_state.mitm_active}`, ok: stopped.data.network_state.mitm_active },
          { step: 'Host báo MAC đã khôi phục', detail: `mitm_active=${cleaned.data.network_state.mitm_active}, all_arp_clean=${allClean}`, ok: !cleaned.data.network_state.mitm_active && allClean },
        ],
      };
    },
  },
  {
    case_id: 'EC-S5-03',
    scenario: 'S5',
    layer: 'L1_NETWORK',
    title: 'Khiên L1 (Static ARP) chống telemetry ARP giả đến trễ',
    flow_description: 'Bật Khiên L1, sau đó bắn gói ARP REPLY giả và host telemetry chứa entry spoofed=true.',
    expected_behavior: 'Khóa cứng mitm_active=false, không ghi đè bảng ARP nhưng vẫn ghi nhận L1-ARP-001 (SHIELD_BLOCKED / DROPPED).',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      await postJson(base, '/api/defense/toggle', { layer: 'l1', enabled: true });
      const pktRes = await postJson<{
        packets: Array<{ verdict: string }>;
        rule_hits: Array<{ rule_id: string; mitigation_applied: string }>;
      }>(base, '/api/telemetry/packets', {
        protocol: 'ARP',
        osi_layer: 2,
        arp_opcode: 'REPLY',
        src_ip: nodes.target,
        src_mac: 'aa:bb:cc:dd:ee:88',
        dst_ip: nodes.client,
      });
      await postJson(base, '/api/telemetry/host', {
        node: 'target-server',
        metrics: { open_fds: 42, max_fds: 1024 },
        arp_table: [
          {
            ip: nodes.target,
            mac: 'aa:bb:cc:dd:ee:88',
            expected_mac: '02:42:ac:14:00:14',
            iface: 'eth0',
            role: 'TARGET_SERVER',
            spoofed: true,
            updated_at: new Date().toISOString(),
          },
        ],
      });
      const netRes = await getJson<{ network_state: { mitm_active: boolean; arp_table: Array<{ spoofed: boolean }> } }>(
        base,
        '/api/telemetry/network',
      );
      const pktOk = pktRes.data.packets?.[0]?.verdict === 'DROPPED' && pktRes.data.rule_hits?.[0]?.mitigation_applied === 'SHIELD_BLOCKED';
      const arpOk = !netRes.data.network_state.mitm_active && netRes.data.network_state.arp_table.every((e) => !e.spoofed);
      return {
        pass: pktOk && arpOk,
        observed: `verdict=${pktRes.data.packets?.[0]?.verdict}, mitigation=${pktRes.data.rule_hits?.[0]?.mitigation_applied}, mitm_active=${netRes.data.network_state.mitm_active}`,
        steps: [
          { step: 'Bật Khiên L1 và bắn gói ARP giả', detail: `verdict=${pktRes.data.packets?.[0]?.verdict}, mitigation=${pktRes.data.rule_hits?.[0]?.mitigation_applied}`, ok: pktOk },
          { step: 'Gửi host telemetry spoofed trễ', detail: `mitm_active=${netRes.data.network_state.mitm_active}`, ok: arpOk },
        ],
      };
    },
  },

  // ==================== S3 · FD EXHAUSTION ====================
  {
    case_id: 'EC-S3-01',
    scenario: 'S3',
    layer: 'L2_OS',
    title: 'S3 chạy qua SSH :22 không kích hoạt nhầm S1 (L1-SSH-001)',
    flow_description: 'Gửi sự kiện S3 RUNNING đồng thời bắn gói SSH cổng 22 từ Attacker vào /api/telemetry/packets.',
    expected_behavior: 'Chỉ ghi nhận L2-FD-001, suppress hoàn toàn L1-SSH-001 khi chỉ có S3 đang chạy.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      const s3Res = await postJson<{ rule_hit: { rule_id: string } | null }>(
        base,
        '/api/events/attack',
        makeAttackEvent({
          scenario: 'S3',
          runId: `ec-s3-01-${Date.now()}`,
          eventId: `ev-s3-01-${Date.now()}`,
          sourceIp: nodes.attacker,
          targetIp: nodes.target,
          payload: { state: 'RUNNING' },
        }),
      );
      const sshRes = await postJson<{ rule_hits: Array<{ rule_id: string }> }>(base, '/api/telemetry/packets', {
        protocol: 'SSH',
        src_ip: nodes.attacker,
        dst_ip: nodes.target,
        dst_port: 22,
      });
      const ok = s3Res.data.rule_hit?.rule_id === 'L2-FD-001' && sshRes.data.rule_hits.length === 0;
      return {
        pass: ok,
        observed: `s3_rule=${s3Res.data.rule_hit?.rule_id || 'NONE'}, ssh_packet_hits=${sshRes.data.rule_hits.length}`,
        steps: [
          { step: 'Khởi chạy S3 RUNNING', detail: `rule=${s3Res.data.rule_hit?.rule_id}`, ok: s3Res.data.rule_hit?.rule_id === 'L2-FD-001' },
          { step: 'Gửi gói SSH :22 trong lúc S3 chạy', detail: `L1-SSH-001 hits=${sshRes.data.rule_hits.length} (expected 0)`, ok: sshRes.data.rule_hits.length === 0 },
        ],
      };
    },
  },
  {
    case_id: 'EC-S3-02',
    scenario: 'S3',
    layer: 'L2_OS',
    title: 'Giá trị biên FD (max_fds=0, open_fds>max_fds, hit_emfile) L2 OFF vs ON',
    flow_description: 'Gửi host telemetry max_fds=0, open_fds=1500, hit_emfile=true lúc L2 TẮT và sau đó bật L2 BẬT.',
    expected_behavior: 'Không NaN; L2 TẮT -> EXHAUSTED (1024/1024); L2 BẬT -> ép trần max_fds=512, open_fds<=180.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const offRes = await postJson<{ os_l7_state: { fd_metrics: { open_fds: number; max_fds: number; status: string } } }>(
        base,
        '/api/telemetry/host',
        { node: 'target-server', metrics: { open_fds: 1500, max_fds: 0, hit_emfile: true } },
      );
      const offFd = offRes.data.os_l7_state.fd_metrics;
      const offOk = !Number.isNaN(offFd.open_fds) && offFd.max_fds === 1024 && offFd.open_fds === 1024 && offFd.status === 'EXHAUSTED';

      await postJson(base, '/api/defense/toggle', { layer: 'l2', enabled: true });
      const onRes = await postJson<{ os_l7_state: { fd_metrics: { open_fds: number; max_fds: number; status: string } } }>(
        base,
        '/api/telemetry/host',
        { node: 'target-server', metrics: { open_fds: 1500, max_fds: 0, hit_emfile: true } },
      );
      const onFd = onRes.data.os_l7_state.fd_metrics;
      const onOk = onFd.max_fds === 512 && onFd.open_fds <= 180;
      return {
        pass: offOk && onOk,
        observed: `L2_OFF=${offFd.open_fds}/${offFd.max_fds}(${offFd.status}) | L2_ON=${onFd.open_fds}/${onFd.max_fds}(${onFd.status})`,
        steps: [
          { step: 'L2 OFF: max_fds=0, open_fds=1500, hit_emfile=true', detail: `${offFd.open_fds}/${offFd.max_fds} (${offFd.status})`, ok: offOk },
          { step: 'L2 ON: ép trần ulimit', detail: `${onFd.open_fds}/${onFd.max_fds} (${onFd.status})`, ok: onOk },
        ],
      };
    },
  },
  {
    case_id: 'EC-S3-03',
    scenario: 'S3',
    layer: 'L2_OS',
    title: 'Host telemetry từ node client không ghi đè FD của Target',
    flow_description: 'Target báo open_fds=850, ngay sau đó node="client" gửi open_fds=18.',
    expected_behavior: 'Chỉ merge ARP từ client, giữ nguyên open_fds=850 của Target Server.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      await postJson(base, '/api/telemetry/host', { node: 'target-server', metrics: { open_fds: 850, max_fds: 1024 } });
      const clientRes = await postJson<{ metrics_updated: boolean; os_l7_state: { fd_metrics: { open_fds: number } } }>(
        base,
        '/api/telemetry/host',
        { node: 'client', metrics: { open_fds: 18, max_fds: 1024 } },
      );
      const ok = clientRes.data.metrics_updated === false && clientRes.data.os_l7_state.fd_metrics.open_fds === 850;
      return {
        pass: ok,
        observed: `metrics_updated=${clientRes.data.metrics_updated}, target_open_fds=${clientRes.data.os_l7_state.fd_metrics.open_fds}`,
        steps: [
          { step: 'Target báo open_fds=850', detail: 'status=WARNING/EXHAUSTED', ok: true },
          { step: 'Client gửi open_fds=18', detail: `target open_fds preserved=${clientRes.data.os_l7_state.fd_metrics.open_fds}`, ok },
        ],
      };
    },
  },

  // ==================== S1 · SSH CHAIN ====================
  {
    case_id: 'EC-S1-01',
    scenario: 'S1',
    layer: 'L2_OS',
    title: 'S1 chạy ngay sau khi S3 vừa dừng (< 1s)',
    flow_description: 'Kết thúc S3, ngay lập tức gửi sự kiện S1 RUNNING và gói SSH cổng 22.',
    expected_behavior: 'Xóa ngay lastS3EndedAtMs khi thấy S1 -> nổ L1-SSH-001 kịp thời không bị grace window nuốt.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      const ts = Date.now();
      await postJson(
        base,
        '/api/events/attack',
        makeAttackEvent({
          scenario: 'S3',
          runId: `ec-s1-01-s3-${ts}`,
          eventId: `ev-s1-01-s3-${ts}`,
          sourceIp: nodes.attacker,
          targetIp: nodes.target,
          payload: { state: 'COMPLETED' },
        }),
      );
      await postJson(
        base,
        '/api/events/attack',
        makeAttackEvent({
          scenario: 'S1',
          runId: `ec-s1-01-s1-${ts}`,
          eventId: `ev-s1-01-s1-${ts}`,
          sourceIp: nodes.attacker,
          targetIp: nodes.target,
          payload: { state: 'RUNNING' },
        }),
      );
      const pktRes = await postJson<{ rule_hits: Array<{ rule_id: string }> }>(base, '/api/telemetry/packets', {
        protocol: 'SSH',
        src_ip: nodes.attacker,
        dst_ip: nodes.target,
        dst_port: 22,
      });
      const ok = pktRes.data.rule_hits?.[0]?.rule_id === 'L1-SSH-001';
      return {
        pass: ok,
        observed: `ssh_rule_hit=${pktRes.data.rule_hits?.[0]?.rule_id || 'NONE'}`,
        steps: [
          { step: 'Kết thúc S3 rồi kích hoạt S1 ngay lập tức', detail: 'Xóa S3 suppress grace window', ok: true },
          { step: 'Bắn gói SSH :22 đầu tiên', detail: `rule=${pktRes.data.rule_hits?.[0]?.rule_id || 'NONE'}`, ok },
        ],
      };
    },
  },
  {
    case_id: 'EC-S1-02',
    scenario: 'S1',
    layer: 'L2_OS',
    title: 'S1 đồng bộ đúng Lớp Khiên L2 (Tắt L1, chỉ bật L2)',
    flow_description: 'Giữ L1=OFF, bật L2=ON, sau đó gửi sự kiện S1 COMPLETED.',
    expected_behavior: 'L1-SSH-001 (defense_layer=L2_OS) trả SHIELD_BLOCKED và không spawn ssh_chain vào pstree.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      const ts = Date.now();
      await postJson(base, '/api/defense/toggle', { layer: 'l2', enabled: true });
      const s1Res = await postJson<{ rule_hit: { rule_id: string; defense_layer: string; mitigation_applied: string } }>(
        base,
        '/api/events/attack',
        makeAttackEvent({
          scenario: 'S1',
          runId: `ec-s1-02-${ts}`,
          eventId: `ev-s1-02-${ts}`,
          sourceIp: nodes.attacker,
          targetIp: nodes.target,
          payload: { state: 'COMPLETED' },
        }),
      );
      const osRes = await getJson<{ os_l7_state: { reverse_shell: { active: boolean }; suspicious_processes: string[] } }>(
        base,
        '/api/telemetry/os',
      );
      const hitOk =
        s1Res.data.rule_hit?.rule_id === 'L1-SSH-001' &&
        s1Res.data.rule_hit?.defense_layer === 'L2_OS' &&
        s1Res.data.rule_hit?.mitigation_applied === 'SHIELD_BLOCKED';
      const treeOk = !osRes.data.os_l7_state.reverse_shell.active && osRes.data.os_l7_state.suspicious_processes.length === 0;
      return {
        pass: hitOk && treeOk,
        observed: `layer=${s1Res.data.rule_hit?.defense_layer}, mitigation=${s1Res.data.rule_hit?.mitigation_applied}, ssh_chain_spawned=${osRes.data.os_l7_state.reverse_shell.active}`,
        steps: [
          { step: 'Bật riêng Khiên L2 (L1=OFF)', detail: 'L2_OS=true', ok: true },
          { step: 'Gửi sự kiện S1', detail: `mitigation=${s1Res.data.rule_hit?.mitigation_applied}, clean_pstree=${treeOk}`, ok: hitOk && treeOk },
        ],
      };
    },
  },

  // ==================== SQL INJECTION ====================
  {
    case_id: 'EC-SQLI-01',
    scenario: 'SQLI',
    layer: 'L3_APP',
    title: 'Payload SQLi URL-encoded, comment /**/ và %ZZ lỗi',
    flow_description: 'Gửi gói HTTP & telemetry chứa %27%20OR%201%3D1--, UNION/**/SELECT và chuỗi %ZZ mà chưa có attack_tag.',
    expected_behavior: 'Giải mã an toàn không crash, bắt chuẩn L7-SQLI-001 trên cả packet capture và L7 telemetry.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      const pktRes = await postJson<{ rule_hits: Array<{ rule_id: string }> }>(base, '/api/telemetry/packets', {
        protocol: 'HTTP',
        src_ip: nodes.attacker,
        dst_ip: nodes.target,
        dst_port: 18000,
        http_method: 'GET',
        http_path: '/api/products?q=%ZZ%20UNION/**/SELECT%20password%20FROM%20users',
      });
      const telRes = await postJson<{ rule_hit: { rule_id: string } | null }>(base, '/api/telemetry', {
        client_ip: nodes.attacker,
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 200,
        response_time: 14,
        payload_summary: { body_preview: { username: 'admin%27%20OR%201%3D1--' } },
        is_suspicious: false,
        attack_tag: 'NORMAL',
      });
      const pktOk = pktRes.data.rule_hits?.[0]?.rule_id === 'L7-SQLI-001';
      const telOk = telRes.data.rule_hit?.rule_id === 'L7-SQLI-001';
      return {
        pass: pktOk && telOk,
        observed: `packet_rule=${pktRes.data.rule_hits?.[0]?.rule_id || 'NONE'}, telemetry_rule=${telRes.data.rule_hit?.rule_id || 'NONE'}`,
        steps: [
          { step: 'Gói HTTP chứa %ZZ + UNION/**/SELECT', detail: `rule=${pktRes.data.rule_hits?.[0]?.rule_id || 'NONE'}`, ok: pktOk },
          { step: 'L7 Telemetry chứa %27%20OR%201%3D1-- (tag=NORMAL)', detail: `rule=${telRes.data.rule_hit?.rule_id || 'NONE'}`, ok: telOk },
        ],
      };
    },
  },
  {
    case_id: 'EC-SQLI-02',
    scenario: 'SQLI',
    layer: 'L3_APP',
    title: 'Login sai thường 401 không báo giả + Không hạ cấp BOTH',
    flow_description: '(1) Gửi 1 login sai thường 401; (2) Chặn IP mức BOTH rồi đồng bộ log SQLi có l7_ip_ban=true.',
    expected_behavior: '0 cảnh báo giả cho 1 lỗi 401; mức chặn Blocklist giữ nguyên BOTH (không hạ về L3_APP_BAN).',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      const loginRes = await postJson<{ rule_hit: unknown }>(base, '/api/telemetry', {
        client_ip: nodes.client,
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 401,
        response_time: 9,
        payload_summary: { body_preview: { username: 'alice' } },
        is_suspicious: false,
        attack_tag: 'NORMAL',
      });
      const noFp = loginRes.data.rule_hit === null;

      await postJson(base, '/api/defense/blocklist/block', {
        ip: nodes.attacker,
        enforcement: 'BOTH',
        reason: 'EC-SQLI-02 BOTH check',
      });
      await postJson(base, '/api/telemetry', {
        client_ip: nodes.attacker,
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 403,
        response_time: 5,
        attack_tag: 'SQL_INJECTION',
        defense_action: 'blocked',
        is_suspicious: true,
        metadata: { l7_ip_ban: true },
      });
      const blRes = await getJson<{ blocklist: Array<{ ip: string; enforcement: string }> }>(base, '/api/defense/blocklist');
      const enf = blRes.data.blocklist.find((e) => e.ip === nodes.attacker)?.enforcement;
      const keepBoth = enf === 'BOTH';
      return {
        pass: noFp && keepBoth,
        observed: `single_401_hit=${loginRes.data.rule_hit ? 'YES' : 'NONE'}, enforcement=${enf || 'MISSING'}`,
        steps: [
          { step: 'Gửi 1 login sai 401 thường', detail: `rule_hit=${loginRes.data.rule_hit ? 'FP' : 'null'}`, ok: noFp },
          { step: 'Đồng bộ l7_ip_ban khi IP đang mức BOTH', detail: `enforcement=${enf}`, ok: keepBoth },
        ],
      };
    },
  },

  // ==================== HEAVY CPU DOS ====================
  {
    case_id: 'EC-DOS-01',
    scenario: 'HEAVY_DOS',
    layer: 'L3_APP',
    title: 'Heavy CPU DoS bị chặn bởi HTTP 403 (IP Ban)',
    flow_description: 'Gửi telemetry HEAVY_DOS với status_code=403, defense_action="blocked".',
    expected_behavior: 'Ghi nhận blocked=true, không cộng ảo +45 vào open_fds và ánh xạ Kill Chain Stage 5 = BLOCKED.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const nodes = ctx.getNodes();
      await postJson(base, '/api/telemetry', {
        client_ip: nodes.attacker,
        method: 'GET',
        endpoint: '/api/reports/analytics?iterations=90000',
        status_code: 403,
        response_time: 3,
        attack_tag: 'HEAVY_DOS',
        defense_action: 'blocked',
        is_suspicious: true,
      });
      const osRes = await getJson<{ os_l7_state: { fd_metrics: { open_fds: number }; l7_alerts: Array<{ blocked: boolean }> } }>(
        base,
        '/api/telemetry/os',
      );
      const kcRes = await getJson<{ kill_chain: { stages: Array<{ stage: number; state: string; last_tag?: string }> } }>(
        base,
        '/api/killchain/status',
      );
      const stage5 = kcRes.data.kill_chain.stages.find((s) => s.stage === 5);
      const fdOk = osRes.data.os_l7_state.fd_metrics.open_fds === 42;
      const alertOk = Boolean(osRes.data.os_l7_state.l7_alerts[0]?.blocked);
      const kcOk = stage5?.state === 'BLOCKED' && stage5?.last_tag === 'HEAVY_DOS';
      return {
        pass: fdOk && alertOk && kcOk,
        observed: `open_fds=${osRes.data.os_l7_state.fd_metrics.open_fds}, blocked=${alertOk}, stage5=${stage5?.state}(${stage5?.last_tag})`,
        steps: [
          { step: 'Gửi HEAVY_DOS với HTTP 403 blocked', detail: `open_fds=${osRes.data.os_l7_state.fd_metrics.open_fds} (không +45)`, ok: fdOk && alertOk },
          { step: 'Kiểm tra Kill Chain Stage 5', detail: `state=${stage5?.state}, tag=${stage5?.last_tag}`, ok: kcOk },
        ],
      };
    },
  },
  {
    case_id: 'EC-DOS-02',
    scenario: 'HEAVY_DOS',
    layer: 'L3_APP',
    title: 'Bật Auto-Mitigation giữa Adaptive Cooldown (Chặn tức thì)',
    flow_description: 'Bắn 6 req Heavy DoS khi Auto-Mitigation TẮT (rơi vào cooldown) -> Bật ON -> Bắn req #7 ngay lập tức.',
    expected_behavior: 'clearCooldowns() khi chuyển OFF->ON giúp req #7 nổ L7-DOS-001 và AUTO_BLOCKED ngay tức thì.',
    execute: async (ctx) => {
      const base = ctx.getBaseUrl();
      const testIp = '192.168.90.88';
      for (let i = 0; i < 6; i += 1) {
        await postJson(base, '/api/telemetry', {
          client_ip: testIp,
          method: 'GET',
          endpoint: '/api/reports/analytics?iterations=80000',
          status_code: 200,
          response_time: 180,
          attack_tag: 'HEAVY_DOS',
          is_suspicious: true,
        });
      }
      await postJson(base, '/api/defense/auto-mitigation', { enabled: true, auto_block_ip: true, auto_enable_shield: true });
      const req7 = await postJson<{ rule_hit: { rule_id: string; mitigation_applied: string } | null }>(base, '/api/telemetry', {
        client_ip: testIp,
        method: 'GET',
        endpoint: '/api/reports/analytics?iterations=80000',
        status_code: 200,
        response_time: 180,
        attack_tag: 'HEAVY_DOS',
        is_suspicious: true,
      });
      const ok = req7.data.rule_hit?.rule_id === 'L7-DOS-001' && req7.data.rule_hit?.mitigation_applied === 'AUTO_BLOCKED';
      return {
        pass: ok,
        observed: `req7_rule=${req7.data.rule_hit?.rule_id || 'SUPPRESSED'}, mitigation=${req7.data.rule_hit?.mitigation_applied || 'NONE'}`,
        steps: [
          { step: 'Bắn 6 req Heavy DoS lúc Auto-Mitigation OFF', detail: 'Kích hoạt Adaptive Cooldown', ok: true },
          { step: 'Bật Auto-Mitigation ON -> bắn req #7', detail: `rule=${req7.data.rule_hit?.rule_id}, mitigation=${req7.data.rule_hit?.mitigation_applied}`, ok },
        ],
      };
    },
  },
];

const FORBIDDEN_SCENARIOS = new Set(['S4', 'S6']);

export class EdgeCaseRunner {
  private readonly lastResults = new Map<string, EdgeCaseRunResult>();
  private isRunning = false;

  constructor(private readonly ctx: EdgeCaseRunnerContext) {}

  getCatalog(): EdgeCaseCatalogResponse {
    const scenarios = SCENARIO_LIST.map((sc) => {
      const cases = EDGE_CASE_DEFS.filter((d) => d.scenario === sc.scenario).map((d) => ({
        case_id: d.case_id,
        scenario: d.scenario,
        layer: d.layer,
        title: d.title,
        flow_description: d.flow_description,
        expected_behavior: d.expected_behavior,
        last_result: this.lastResults.get(d.case_id) || null,
      }));
      let passed = 0;
      let failed = 0;
      for (const c of cases) {
        if (c.last_result?.status === 'PASS') passed += 1;
        else if (c.last_result?.status === 'FAIL') failed += 1;
      }
      return {
        ...sc,
        total_cases: cases.length,
        passed_cases: passed,
        failed_cases: failed,
        cases,
      };
    });
    return {
      scenarios,
      total_scenarios: scenarios.length,
      total_cases: EDGE_CASE_DEFS.length,
    };
  }

  resetResults() {
    this.lastResults.clear();
  }

  async runCase(params: { scenario?: string; case_id?: string; run_all?: boolean }): Promise<{
    results: EdgeCaseRunResult[];
    passed: number;
    failed: number;
  }> {
    if (this.isRunning) {
      throw Object.assign(new Error('Một Edge Case khác đang chạy, vui lòng đợi hoàn tất.'), { statusCode: 409 });
    }

    const rawScenario = typeof params.scenario === 'string' ? params.scenario.trim().toUpperCase() : '';
    const rawCaseId = typeof params.case_id === 'string' ? params.case_id.trim().toUpperCase() : '';

    if (FORBIDDEN_SCENARIOS.has(rawScenario) || rawCaseId.includes('S4') || rawCaseId.includes('S6')) {
      throw Object.assign(new Error('Kịch bản S4 và S6 đã bị loại trừ hoàn toàn khỏi hệ thống.'), { statusCode: 400 });
    }

    let targets: EdgeCaseInternalDef[] = [];
    if (rawCaseId) {
      const found = EDGE_CASE_DEFS.find((d) => d.case_id === rawCaseId);
      if (!found) {
        throw Object.assign(new Error(`Không tìm thấy Edge Case "${params.case_id}".`), { statusCode: 404 });
      }
      if (rawScenario && found.scenario !== rawScenario) {
        throw Object.assign(new Error(`Case "${rawCaseId}" không thuộc kịch bản "${rawScenario}".`), { statusCode: 400 });
      }
      targets = [found];
    } else if (rawScenario) {
      targets = EDGE_CASE_DEFS.filter((d) => d.scenario === rawScenario);
      if (targets.length === 0) {
        throw Object.assign(new Error(`Kịch bản không hợp lệ: "${params.scenario}". Chỉ hỗ trợ S2, S5, S3, S1, SQLI, HEAVY_DOS.`), { statusCode: 400 });
      }
    } else if (params.run_all) {
      targets = [...EDGE_CASE_DEFS];
    } else {
      throw Object.assign(new Error('Cần truyền case_id hoặc scenario (hoặc run_all: true).'), { statusCode: 400 });
    }

    this.isRunning = true;
    const results: EdgeCaseRunResult[] = [];
    try {
      for (const def of targets) {
        const started = performance.now();
        try {
          await this.ctx.resetLocalLabForTest();
          const exec = await def.execute(this.ctx);
          const result: EdgeCaseRunResult = {
            case_id: def.case_id,
            scenario: def.scenario,
            status: exec.pass ? 'PASS' : 'FAIL',
            duration_ms: Math.max(1, Math.round(performance.now() - started)),
            executed_at: new Date().toISOString(),
            expected: def.expected_behavior,
            observed: exec.observed,
            steps: exec.steps,
          };
          this.lastResults.set(def.case_id, result);
          results.push(result);
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'Unknown error';
          const result: EdgeCaseRunResult = {
            case_id: def.case_id,
            scenario: def.scenario,
            status: 'FAIL',
            duration_ms: Math.max(1, Math.round(performance.now() - started)),
            executed_at: new Date().toISOString(),
            expected: def.expected_behavior,
            observed: `Exception: ${msg}`,
            steps: [{ step: 'Thực thi Edge Case', detail: msg, ok: false }],
            error: msg,
          };
          this.lastResults.set(def.case_id, result);
          results.push(result);
        }
      }
    } finally {
      try {
        await this.ctx.resetLocalLabForTest();
      } catch {
        // Đảm bảo luôn giải phóng cờ isRunning kể cả khi reset gặp lỗi mạng
      }
      this.isRunning = false;
    }

    const passed = results.filter((r) => r.status === 'PASS').length;
    return { results, passed, failed: results.length - passed };
  }
}
