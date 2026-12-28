import type { RunEventRecord, RunRecord } from './logClassification';

export interface CapturedHttpPacket {
  seq: number;
  ts?: string;
  proto?: string;
  direction?: string;
  src?: string;
  dst?: string;
  length?: number;
  info?: string;
  preview?: string;
}

export interface SearchToken {
  negate: boolean;
  key: string;
  value: string;
}

export function tokenizePacketQuery(rawQuery: string): SearchToken[] {
  const query = String(rawQuery || '').trim();
  if (!query) return [];
  const tokens: SearchToken[] = [];
  const re = /([-!]?)(?:([a-zA-Z]+):)?(?:"([^"]*)"|'([^']*)'|(\S+))/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(query)) !== null) {
    const value = (match[3] ?? match[4] ?? match[5] ?? '').trim().toLowerCase();
    if (!value) continue;
    tokens.push({
      negate: Boolean(match[1]),
      key: (match[2] || '').toLowerCase(),
      value,
    });
  }
  return tokens;
}

export function matchesPacketSearch(
  pkt: Record<string, unknown> | CapturedHttpPacket,
  rawQuery: string,
): boolean {
  const tokens = tokenizePacketQuery(rawQuery);
  if (tokens.length === 0) return true;

  const info = String(pkt?.info || '');
  const infoLower = info.toLowerCase();
  const previewLower = String(pkt?.preview || '').toLowerCase();
  const srcLower = String(pkt?.src || '').toLowerCase();
  const dstLower = String(pkt?.dst || '').toLowerCase();
  const dirLower = String(pkt?.direction || '').toLowerCase();
  const protoLower = String(pkt?.proto || '').toLowerCase();
  const seqStr = String(pkt?.seq ?? '');
  const infoParts = infoLower.split(/\s+/);
  const isResponse = infoLower.startsWith('http/');
  const method = isResponse ? '' : infoParts[0] || '';
  const status = isResponse ? infoParts[1] || '' : '';
  const reqPath = isResponse ? '' : infoParts[1] || '';
  const srcPort = srcLower.includes(':') ? srcLower.slice(srcLower.lastIndexOf(':') + 1) : '';
  const dstPort = dstLower.includes(':') ? dstLower.slice(dstLower.lastIndexOf(':') + 1) : '';
  const haystack = `#${seqStr} ${protoLower} ${dirLower} ${srcLower} ${dstLower} ${infoLower} ${previewLower}`;

  for (const { negate, key, value } of tokens) {
    let hit = false;
    if (!key) {
      hit = haystack.includes(value);
    } else if (key === 'method' || key === 'm') {
      hit = method === value || method.startsWith(value);
    } else if (key === 'status' || key === 'code') {
      hit = status.startsWith(value);
    } else if (key === 'dir' || key === 'direction') {
      if (['req', 'request', 'client', 'in', 'c2s'].includes(value)) {
        hit = dirLower.startsWith('client->') || (!dirLower && !isResponse);
      } else if (['res', 'resp', 'response', 'server', 'target', 'out', 's2c'].includes(value)) {
        hit = dirLower.startsWith('target->') || (!dirLower && isResponse);
      } else {
        hit = dirLower.includes(value);
      }
    } else if (key === 'src') {
      hit = srcLower.includes(value);
    } else if (key === 'dst') {
      hit = dstLower.includes(value);
    } else if (key === 'port') {
      hit = srcPort === value || dstPort === value;
    } else if (key === 'path' || key === 'url') {
      hit = (reqPath || infoLower).includes(value);
    } else if (key === 'body' || key === 'payload') {
      hit = previewLower.includes(value);
    } else if (key === 'seq') {
      hit = seqStr === value.replace(/^#/, '');
    } else {
      hit = haystack.includes(`${key}:${value}`);
    }
    if (negate ? hit : !hit) return false;
  }
  return true;
}

export function collectS2Packets(
  run: RunRecord | null | undefined,
  events: RunEventRecord[] = [],
): { packets: CapturedHttpPacket[]; total: number; meta: Record<string, unknown> } {
  const bySeq = new Map<number, CapturedHttpPacket>();
  const measurements = (run?.result?.measurements || {}) as Record<string, unknown>;
  let baseline: Record<string, unknown> = measurements;

  const acceptHttp = (pkt: unknown): pkt is CapturedHttpPacket =>
    Boolean(
      pkt &&
        typeof pkt === 'object' &&
        (pkt as CapturedHttpPacket).seq != null &&
        String((pkt as CapturedHttpPacket).proto || '').toUpperCase() === 'HTTP',
    );

  if (Array.isArray(events)) {
    for (const ev of events) {
      const p = ev?.payload;
      if (!p || typeof p !== 'object') continue;
      if (p.stage === 'ARP_BASELINE' && p.measurements && typeof p.measurements === 'object') {
        baseline = { ...(p.measurements as Record<string, unknown>), ...measurements };
      }
      if (p.stage === 'ARP_PACKET_CAPTURED' && Array.isArray(p.packets)) {
        for (const pkt of p.packets) {
          if (acceptHttp(pkt)) bySeq.set(Number(pkt.seq), pkt);
        }
      }
    }
  }

  if (Array.isArray(measurements.captured_packets)) {
    for (const pkt of measurements.captured_packets) {
      if (acceptHttp(pkt)) bySeq.set(Number(pkt.seq), pkt);
    }
  }

  const packets = [...bySeq.values()].sort((a, b) => Number(a.seq) - Number(b.seq));
  return { packets, total: packets.length, meta: baseline };
}

export function formatPacketPayload(pkt: Partial<CapturedHttpPacket> | null | undefined): string {
  if (!pkt?.preview) {
    return pkt?.info || 'Gói tin không có raw payload (chỉ gồm header TCP/ICMP).';
  }
  const raw = String(pkt.preview);
  const sepIdx = raw.indexOf('\r\n\r\n');
  const sepLen = sepIdx >= 0 ? 4 : 2;
  const splitAt = sepIdx >= 0 ? sepIdx : raw.indexOf('\n\n');
  if (splitAt < 0) return raw;
  const headers = raw.slice(0, splitAt);
  const body = raw.slice(splitAt + sepLen).trim();
  if (!body || (body[0] !== '{' && body[0] !== '[')) return raw;
  try {
    return `${headers}\n\n${JSON.stringify(JSON.parse(body), null, 2)}`;
  } catch {
    return raw;
  }
}
