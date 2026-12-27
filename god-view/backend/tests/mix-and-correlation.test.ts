import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, test } from 'node:test';
import { createServer, type Server } from 'node:http';
import { once } from 'node:events';
import { io as connect, type Socket } from 'socket.io-client';
import {
  MixCampaignTracker,
  MixValidationError,
  type MixCampaignState,
} from '../src/mix-campaign';
import {
  MultiLayerCorrelationEngine,
  CORRELATION_RULE_LAYER_MAP,
  type CoordinatedIncident,
} from '../src/correlation-engine';
import { DetectionRulesEngine, type RuleSignalEvent } from '../src/detection-rules';
import type { ThreeLayerDefenseState } from '@shared/schemas';

const ALL_OFF: ThreeLayerDefenseState = {
  l1_network: false,
  l2_os: false,
  l3_app: false,
  l3_subflags: { anti_sqli: false, rate_limit: false, input_sanitization: false },
  updated_at: new Date().toISOString(),
};

function makeAttackEvent(params: {
  scenario: 'S1' | 'S2' | 'S3' | 'S5';
  runId: string;
  eventId: string;
  sourceIp?: string;
  targetIp?: string;
  payload: Record<string, unknown>;
}) {
  return {
    schema_version: '1.0' as const,
    event_id: params.eventId,
    run_id: params.runId,
    scenario: params.scenario,
    event_type: 'RUN_STATE' as const,
    source_node: 'ATTACKER' as const,
    execution_mode: 'real' as const,
    timestamp: new Date().toISOString(),
    source_ip: params.sourceIp || '192.168.90.66',
    target_ip: params.targetIp || '192.168.90.20',
    payload: params.payload,
  };
}

function waitForSocketEvent<T = Record<string, unknown>>(
  socket: Socket,
  eventName: string,
  predicate?: (payload: T) => boolean,
  timeoutMs = 5000,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      socket.off(eventName, handler);
      reject(new Error(`Timed out waiting for socket event "${eventName}" after ${timeoutMs}ms`));
    }, timeoutMs);

    const handler = (payload: T) => {
      if (!predicate || predicate(payload)) {
        clearTimeout(timer);
        socket.off(eventName, handler);
        resolve(payload);
      }
    };

    socket.on(eventName, handler);
  });
}

// ============================================================================
// 1. MIX-06 UNIT TESTS
// ============================================================================
describe('MIX-06 Unit Tests (MixCampaignTracker & MixValidationError)', () => {
  test('concurrent mode tracks multiple active_scenarios, active_layers, child_runs, and clears on terminal state', () => {
    const tracker = new MixCampaignTracker();
    assert.equal(tracker.getState().state, 'IDLE');

    const startRes = tracker.ingestMixEvent({
      campaign_id: 'mix-concurrent-u1',
      mode: 'concurrent',
      state: 'RUNNING',
      scenarios: ['S2', 'S3', 'SQLI'],
      child_runs: [
        { run_id: 'run-s2', scenario: 'S2', state: 'RUNNING' },
        { run_id: 'run-s3', scenario: 'S3', state: 'RUNNING' },
        { run_id: 'run-sqli', scenario: 'SQLI', state: 'RUNNING' },
      ],
    });

    assert.equal(startRes.changed, true);
    assert.equal(startRes.s1PhaseActivated, false);
    assert.equal(startRes.state.campaign_id, 'mix-concurrent-u1');
    assert.equal(startRes.state.mode, 'concurrent');
    assert.equal(startRes.state.state, 'RUNNING');
    assert.deepEqual(startRes.state.scenarios, ['S2', 'S3', 'SQLI']);
    assert.deepEqual(startRes.state.active_scenarios, ['S2', 'S3', 'SQLI']);
    assert.deepEqual(startRes.state.active_layers, ['L1_NETWORK', 'L2_OS', 'L3_APP']);
    assert.equal(startRes.state.child_runs.length, 3);
    assert.equal(startRes.state.ended_at, null);

    const stopRes = tracker.ingestMixEvent({
      campaign_id: 'mix-concurrent-u1',
      mode: 'concurrent',
      state: 'COMPLETED',
    });
    assert.equal(stopRes.state.state, 'COMPLETED');
    assert.deepEqual(stopRes.state.active_scenarios, []);
    assert.deepEqual(stopRes.state.active_layers, []);
    assert.ok(stopRes.state.ended_at);
  });

  test('rotation mode tracks round, total_rounds, phase_index, and sets s1PhaseActivated when S1 activates', () => {
    const tracker = new MixCampaignTracker();

    const p0 = tracker.ingestMixEvent({
      campaign_id: 'mix-rot-u1',
      mode: 'rotation',
      state: 'RUNNING',
      scenarios: ['S3', 'S1', 'HEAVY_DOS'],
      active_scenarios: ['S3'],
      phase_index: 0,
      round: 1,
      total_rounds: 3,
    });
    assert.equal(p0.state.mode, 'rotation');
    assert.equal(p0.state.phase_index, 0);
    assert.equal(p0.state.round, 1);
    assert.equal(p0.state.total_rounds, 3);
    assert.deepEqual(p0.state.active_scenarios, ['S3']);
    assert.deepEqual(p0.state.active_layers, ['L2_OS']);
    assert.equal(p0.s1PhaseActivated, false);

    const p1 = tracker.ingestMixEvent({
      campaign_id: 'mix-rot-u1',
      mode: 'rotation',
      state: 'PHASE_CHANGE',
      active_scenarios: ['S1'],
      phase_index: 1,
      round: 1,
      total_rounds: 3,
    });
    assert.equal(p1.state.state, 'RUNNING');
    assert.equal(p1.state.phase_index, 1);
    assert.deepEqual(p1.state.active_scenarios, ['S1']);
    assert.equal(p1.s1PhaseActivated, true);

    const p2 = tracker.ingestMixEvent({
      campaign_id: 'mix-rot-u1',
      mode: 'rotation',
      state: 'RUNNING',
      current_scenario: 'HEAVY_DOS',
      phase_index: 2,
      round: 2,
      total_rounds: 3,
    });
    assert.equal(p2.state.phase_index, 2);
    assert.equal(p2.state.round, 2);
    assert.deepEqual(p2.state.active_scenarios, ['HEAVY_DOS']);
    assert.deepEqual(p2.state.active_layers, ['L3_APP']);
    assert.equal(p2.s1PhaseActivated, false);
  });

  test('backward compatibility extracts Mix metadata from AttackEvent and TelemetryLog', () => {
    const tracker = new MixCampaignTracker();

    // Non-mix event does not alter state
    const nonMix = tracker.extractFromAttackEvent(
      makeAttackEvent({
        scenario: 'S2',
        runId: 'run-normal',
        eventId: 'ev-normal',
        payload: { state: 'RUNNING' },
      }),
    );
    assert.equal(nonMix.changed, false);
    assert.equal(nonMix.state.state, 'IDLE');

    // AttackEvent carrying Mix metadata (rotation)
    const fromAtk = tracker.extractFromAttackEvent(
      makeAttackEvent({
        scenario: 'S1',
        runId: 'run-mix-s1',
        eventId: 'ev-mix-s1',
        payload: {
          state: 'RUNNING',
          campaign_id: 'mix-compat-u1',
          mix_mode: 'rotation',
          scenarios: ['S2', 'S1', 'SQLI'],
          active_scenarios: ['S1'],
          phase_index: 1,
          round: 1,
          total_rounds: 2,
        },
      }),
    );
    assert.equal(fromAtk.changed, true);
    assert.equal(fromAtk.s1PhaseActivated, true);
    assert.equal(fromAtk.state.campaign_id, 'mix-compat-u1');
    assert.equal(fromAtk.state.mode, 'rotation');
    assert.equal(fromAtk.state.phase_index, 1);
    assert.equal(fromAtk.state.round, 1);
    assert.deepEqual(fromAtk.state.active_scenarios, ['S1']);

    // TelemetryLog carrying Mix metadata
    const fromTel = tracker.extractFromTelemetry({
      timestamp: new Date().toISOString(),
      method: 'POST',
      endpoint: '/api/auth/login',
      status_code: 200,
      response_time: 10,
      client_ip: '192.168.90.66',
      is_suspicious: true,
      attack_tag: 'SQL_INJECTION',
      metadata: {
        campaign_id: 'mix-compat-u1',
        mix_mode: 'rotation',
        active_scenarios: ['SQLI'],
        phase_index: 2,
        round: 1,
        total_rounds: 2,
      },
    });
    assert.equal(fromTel.changed, true);
    assert.equal(fromTel.state.phase_index, 2);
    assert.deepEqual(fromTel.state.active_scenarios, ['SQLI']);
    assert.deepEqual(fromTel.state.active_layers, ['L3_APP']);
  });

  test('rejects forbidden scenarios S4 and S6 with MixValidationError (statusCode 400) and supports reset()', () => {
    const tracker = new MixCampaignTracker();

    for (const forbidden of ['S4', 's4', 'S6', 's6']) {
      assert.throws(
        () =>
          tracker.ingestMixEvent({
            campaign_id: 'mix-bad',
            mode: 'concurrent',
            scenarios: ['S2', forbidden],
          }),
        (err: unknown) => err instanceof MixValidationError && err.statusCode === 400,
      );
      assert.throws(
        () =>
          tracker.ingestMixEvent({
            campaign_id: 'mix-bad',
            mode: 'rotation',
            active_scenarios: [forbidden],
          }),
        (err: unknown) => err instanceof MixValidationError && err.statusCode === 400,
      );
    }

    tracker.ingestMixEvent({
      campaign_id: 'mix-to-reset',
      mode: 'concurrent',
      scenarios: ['S2', 'SQLI'],
    });
    assert.equal(tracker.getState().state, 'RUNNING');
    const idle = tracker.reset();
    assert.equal(idle.state, 'IDLE');
    assert.equal(idle.campaign_id, null);
    assert.deepEqual(idle.active_scenarios, []);
  });

  test('Regression [HIGH-5 & MEDIUM-3]: MixCampaignTracker preserves camp-1 state on invalid S4/S6 payloads, handles terminal telemetry, and keeps rotation RUNNING until all planned scenarios finish', () => {
    const tracker = new MixCampaignTracker();
    tracker.ingestMixEvent({
      campaign_id: 'camp-1',
      mode: 'rotation',
      state: 'RUNNING',
      scenarios: ['S2', 'S3', 'SQLI'],
      active_scenarios: ['S2'],
      phase_index: 0,
      round: 1,
      total_rounds: 2,
    });

    // Invalid ingestMixEvent containing S4 in child_runs must throw AND preserve camp-1 intact
    assert.throws(
      () =>
        tracker.ingestMixEvent({
          campaign_id: 'camp-bad-1',
          mode: 'concurrent',
          scenarios: ['S2'],
          child_runs: [{ run_id: 'r-bad', scenario: 'S4', state: 'RUNNING' }],
        }),
      (err: unknown) => err instanceof MixValidationError && err.statusCode === 400,
    );
    assert.equal(tracker.getState().campaign_id, 'camp-1');
    assert.equal(tracker.getState().state, 'RUNNING');
    assert.deepEqual(tracker.getState().active_scenarios, ['S2']);

    // Invalid extractFromAttackEvent containing S6 in scenarios must throw AND preserve camp-1 intact
    assert.throws(
      () =>
        tracker.extractFromAttackEvent(
          makeAttackEvent({
            scenario: 'S2',
            runId: 'run-bad-s6',
            eventId: 'ev-bad-s6',
            payload: {
              state: 'RUNNING',
              campaign_id: 'camp-bad-2',
              mix_mode: 'concurrent',
              scenarios: ['S2', 'S6'],
            },
          }),
        ),
      (err: unknown) => err instanceof MixValidationError && err.statusCode === 400,
    );
    assert.equal(tracker.getState().campaign_id, 'camp-1');
    assert.deepEqual(tracker.getState().scenarios, ['S2', 'S3', 'SQLI']);

    // Invalid extractFromTelemetry containing S4 must throw AND preserve camp-1 intact
    assert.throws(
      () =>
        tracker.extractFromTelemetry({
          timestamp: new Date().toISOString(),
          method: 'GET',
          endpoint: '/api/products',
          status_code: 200,
          response_time: 10,
          client_ip: '192.168.90.66',
          is_suspicious: true,
          attack_tag: 'SQL_INJECTION',
          metadata: {
            campaign_id: 'camp-bad-3',
            mix_mode: 'concurrent',
            scenarios: ['SQLI', 'S4'],
          },
        }),
      (err: unknown) => err instanceof MixValidationError && err.statusCode === 400,
    );
    assert.equal(tracker.getState().campaign_id, 'camp-1');
    assert.deepEqual(tracker.getState().active_scenarios, ['S2']);

    // Rotation mode: finishing Phase 1 (S2) alone must NOT prematurely mark camp-1 COMPLETED
    const afterPhase1Done = tracker.extractFromAttackEvent(
      makeAttackEvent({
        scenario: 'S2',
        runId: 'run-rot-p1',
        eventId: 'ev-rot-p1-done',
        payload: {
          state: 'COMPLETED',
          campaign_id: 'camp-1',
          mix_mode: 'rotation',
          scenarios: ['S2', 'S3', 'SQLI'],
        },
      }),
    );
    assert.equal(afterPhase1Done.state.state, 'RUNNING');
    assert.equal(afterPhase1Done.state.ended_at, null);

    // Terminal mix_state via extractFromTelemetry must clear active_scenarios & active_layers and set ended_at
    const afterTelDone = tracker.extractFromTelemetry({
      timestamp: new Date().toISOString(),
      method: 'POST',
      endpoint: '/api/auth/login',
      status_code: 200,
      response_time: 10,
      client_ip: '192.168.90.66',
      is_suspicious: true,
      attack_tag: 'SQL_INJECTION',
      metadata: {
        campaign_id: 'camp-1',
        mix_mode: 'rotation',
        mix_state: 'COMPLETED',
      },
    });
    assert.equal(afterTelDone.state.state, 'COMPLETED');
    assert.deepEqual(afterTelDone.state.active_scenarios, []);
    assert.deepEqual(afterTelDone.state.active_layers, []);
    assert.ok(afterTelDone.state.ended_at);
  });
});

// ============================================================================
// 2. CORR-05 & CORR-06 UNIT TESTS
// ============================================================================
describe('CORR-05 & CORR-06 Unit Tests (MultiLayerCorrelationEngine & RuleSignalListener)', () => {
  test('CORRELATION_RULE_LAYER_MAP maps the 6 valid rules across 3 layers and excludes S4/S6', () => {
    assert.equal(CORRELATION_RULE_LAYER_MAP['L1-SYN-001'], 'L1_NETWORK');
    assert.equal(CORRELATION_RULE_LAYER_MAP['L1-ARP-001'], 'L1_NETWORK');
    assert.equal(CORRELATION_RULE_LAYER_MAP['L2-FD-001'], 'L2_OS');
    assert.equal(CORRELATION_RULE_LAYER_MAP['L1-SSH-001'], 'L2_OS');
    assert.equal(CORRELATION_RULE_LAYER_MAP['L7-SQLI-001'], 'L3_APP');
    assert.equal(CORRELATION_RULE_LAYER_MAP['L7-DOS-001'], 'L3_APP');
    assert.equal(Object.keys(CORRELATION_RULE_LAYER_MAP).length, 6);
  });

  test('1 IP attacking 1 layer -> 0 incidents; 2 layers within 25s -> risk_score >= 72; 3 layers -> risk_score >= 92; outside 25s -> 0 incidents', () => {
    const engine = new MultiLayerCorrelationEngine({ windowMs: 25_000 });
    const t0 = 1_700_000_000_000;

    // 1 IP, 1 layer only (multiple hits in L1_NETWORK) -> 0 incident
    const r1 = engine.recordSignal({ source_ip: '192.168.90.66', rule_id: 'L1-SYN-001', nowMs: t0 });
    const r2 = engine.recordSignal({ source_ip: '192.168.90.66', rule_id: 'L1-ARP-001', nowMs: t0 + 1000 });
    assert.equal(r1.incident, null);
    assert.equal(r2.incident, null);
    assert.equal(engine.getIncidents().length, 0);

    // Separate IP hits outside 25s window -> 0 incident
    const exp1 = engine.recordSignal({ source_ip: '192.168.90.70', rule_id: 'L1-SYN-001', nowMs: t0 });
    const exp2 = engine.recordSignal({ source_ip: '192.168.90.70', rule_id: 'L7-SQLI-001', nowMs: t0 + 26_000 });
    assert.equal(exp1.incident, null);
    assert.equal(exp2.incident, null);
    assert.equal(engine.getIncidents().length, 0);

    // Same IP (192.168.90.66) adds L3_APP within 25s -> CoordinatedIncident with risk_score >= 72
    const r3 = engine.recordSignal({ source_ip: '192.168.90.66', rule_id: 'L7-SQLI-001', nowMs: t0 + 5_000 });
    assert.ok(r3.incident);
    assert.equal(r3.shouldEscalate, true);
    assert.equal(r3.incident.status, 'DETECTED');
    assert.deepEqual(r3.incident.layers, ['L1_NETWORK', 'L3_APP']);
    assert.ok(r3.incident.risk_score >= 72, `Expected risk_score >= 72, got ${r3.incident.risk_score}`);

    // Same IP adds L2_OS (3rd layer) within 25s -> risk_score >= 92
    const r4 = engine.recordSignal({ source_ip: '192.168.90.66', rule_id: 'L2-FD-001', nowMs: t0 + 8_000 });
    assert.ok(r4.incident);
    assert.equal(r4.shouldEscalate, true);
    assert.deepEqual(r4.incident.layers, ['L1_NETWORK', 'L2_OS', 'L3_APP']);
    assert.ok(r4.incident.risk_score >= 92, `Expected risk_score >= 92, got ${r4.incident.risk_score}`);

    // Escalation & Whitelist Protection state transitions + summary + reset
    const esc = engine.markEscalated('192.168.90.66', { enforcement: 'BOTH', l1ShieldEnabled: true });
    assert.equal(esc?.status, 'ESCALATED');
    assert.equal(esc?.escalation_rule_id, 'CORR-MULTI-L1');
    assert.equal(esc?.escalated_enforcement, 'BOTH');
    assert.equal(esc?.l1_shield_enabled, true);

    engine.recordSignal({ source_ip: '192.168.90.30', rule_id: 'L1-SYN-001', nowMs: t0 + 9_000 });
    engine.recordSignal({ source_ip: '192.168.90.30', rule_id: 'L7-DOS-001', nowMs: t0 + 9_500 });
    const wl = engine.markWhitelistProtected('192.168.90.30', { l1ShieldEnabled: true });
    assert.equal(wl?.status, 'WHITELIST_PROTECTED');
    assert.equal(wl?.escalated_enforcement, null);
    assert.equal(wl?.l1_shield_enabled, true);

    const summary = engine.getSummary();
    assert.equal(summary.total_incidents, 2);
    assert.equal(summary.escalated_count, 1);
    assert.equal(summary.whitelist_protected_count, 1);
    assert.ok(summary.highest_risk_score >= 92);

    engine.reset();
    assert.equal(engine.getIncidents().length, 0);
    assert.equal(engine.getSummary().total_incidents, 0);
  });

  test('CORR-06 Unit: Adaptive Cooldown suppressed hit (rule_hit === null) still invokes ruleSignalListener -> creates CoordinatedIncident', () => {
    const det = new DetectionRulesEngine();
    const corr = new MultiLayerCorrelationEngine({ windowMs: 25_000 });
    const capturedSignals: RuleSignalEvent[] = [];

    det.setRuleSignalListener((sig) => {
      capturedSignals.push(sig);
      corr.recordSignal({
        source_ip: sig.source_ip,
        rule_id: sig.rule_id,
        timestamp: sig.timestamp,
      });
    });

    const ip = '192.168.90.77';
    // 1) First HEAVY_DOS hit starts Adaptive Cooldown on l7:L7-DOS-001:192.168.90.77
    const first = det.evaluateL7Telemetry(
      {
        timestamp: new Date().toISOString(),
        method: 'GET',
        endpoint: '/api/reports/analytics?iterations=85000',
        status_code: 200,
        response_time: 150,
        client_ip: ip,
        is_suspicious: true,
        attack_tag: 'HEAVY_DOS',
      },
      ALL_OFF,
      { target: '192.168.90.20', attacker: ip },
    );
    assert.equal(first.rule_hit?.rule_id, 'L7-DOS-001');

    // Reset correlation engine while DetectionRulesEngine still holds the active Adaptive Cooldown
    corr.reset();
    capturedSignals.length = 0;

    // 2) Record L1_NETWORK signal only -> 0 incident
    corr.recordSignal({ source_ip: ip, rule_id: 'L1-SYN-001' });
    assert.equal(corr.getIncidents().length, 0);

    // 3) Second HEAVY_DOS within cooldown -> rule_hit === null, YET suppressed signal still feeds correlationEngine!
    const second = det.evaluateL7Telemetry(
      {
        timestamp: new Date().toISOString(),
        method: 'GET',
        endpoint: '/api/reports/analytics?iterations=85000',
        status_code: 200,
        response_time: 160,
        client_ip: ip,
        is_suspicious: true,
        attack_tag: 'HEAVY_DOS',
      },
      ALL_OFF,
      { target: '192.168.90.20', attacker: ip },
    );

    assert.equal(second.rule_hit, null, 'Second bursty L7-DOS-001 must be suppressed by Adaptive Cooldown');
    assert.equal(capturedSignals.length, 1);
    assert.equal(capturedSignals[0].rule_id, 'L7-DOS-001');
    assert.equal(capturedSignals[0].suppressed, true);

    const incidents = corr.getIncidents();
    assert.equal(incidents.length, 1);
    assert.equal(incidents[0].source_ip, ip);
    assert.deepEqual(incidents[0].layers, ['L1_NETWORK', 'L3_APP']);
    assert.ok(incidents[0].risk_score >= 72);
  });
});

// ============================================================================
// 3. E2E LIVE SERVER SUITE (MIX-06, CORR-05/06, EC-UI-01)
// ============================================================================
describe('E2E Live God-View Hub Suite (MIX-06, CORR-05/06 & EC-UI-01)', () => {
  let agentL1Enabled = false;
  let agentL2Enabled = false;
  const l1Blocked: string[] = [];
  const l3Blocked: string[] = [];

  let mockTarget: Server;
  let mockAgent: Server;
  let base = '';
  let socket: Socket;
  let ioRef: { close: (cb: () => void) => void };
  let correlationEngineRef: MultiLayerCorrelationEngine;

  before(async () => {
    mockTarget = createServer(async (req, res) => {
      let raw = '';
      for await (const chunk of req) raw += chunk;
      const body = raw ? JSON.parse(raw) : {};
      res.setHeader('Content-Type', 'application/json');

      if (req.url === '/api/system/reset') {
        l3Blocked.length = 0;
        res.end(
          JSON.stringify({
            status: 'ok',
            reset_summary: {
              defense_flags_reset: {
                l3_master: false,
                anti_sqli: false,
                rate_limit: false,
                input_sanitization: false,
              },
            },
          }),
        );
        return;
      }
      if (req.url === '/api/defense/blocklist/block') {
        if (body.ip && !l3Blocked.includes(body.ip)) l3Blocked.push(body.ip);
        res.end(JSON.stringify({ status: 'success', ip: body.ip }));
        return;
      }
      if (req.url === '/api/defense/blocklist/unblock') {
        const idx = l3Blocked.indexOf(body.ip);
        if (idx >= 0) l3Blocked.splice(idx, 1);
        res.end(JSON.stringify({ status: 'success', ip: body.ip }));
        return;
      }
      if (req.url === '/api/defense/blocklist' && req.method === 'DELETE') {
        l3Blocked.length = 0;
        res.end(JSON.stringify({ status: 'success' }));
        return;
      }
      if (req.url === '/api/defense/blocklist' && req.method === 'GET') {
        res.end(
          JSON.stringify({
            blocked_ips: l3Blocked.map((ip) => ({
              ip,
              mode: 'AUTO',
              reason: 'Mock Target L3 block',
            })),
          }),
        );
        return;
      }
      res.end(
        JSON.stringify({
          status: 'online',
          flags: { l3_master: false, anti_sqli: false, rate_limit: false, input_sanitization: false },
          current_state: { l3_master: false, anti_sqli: false, rate_limit: false, input_sanitization: false },
        }),
      );
    });

    mockAgent = createServer(async (req, res) => {
      let raw = '';
      for await (const chunk of req) raw += chunk;
      const body = raw ? JSON.parse(raw) : {};
      res.setHeader('Content-Type', 'application/json');

      if (req.url === '/api/defense/l1') {
        agentL1Enabled = Boolean(body.enabled);
        res.end(JSON.stringify({ success: true, layer: 'l1', enabled: agentL1Enabled }));
        return;
      }
      if (req.url === '/api/defense/l2') {
        agentL2Enabled = Boolean(body.enabled);
        res.end(JSON.stringify({ success: true, layer: 'l2', enabled: agentL2Enabled }));
        return;
      }
      if (req.url === '/api/blocklist/block') {
        if (body.ip && !l1Blocked.includes(body.ip)) l1Blocked.push(body.ip);
        res.end(JSON.stringify({ success: true, ip: body.ip }));
        return;
      }
      if (req.url === '/api/blocklist/unblock') {
        const idx = l1Blocked.indexOf(body.ip);
        if (idx >= 0) l1Blocked.splice(idx, 1);
        res.end(JSON.stringify({ success: true, ip: body.ip }));
        return;
      }
      if (req.url === '/api/blocklist' && req.method === 'DELETE') {
        l1Blocked.length = 0;
        res.end(JSON.stringify({ success: true }));
        return;
      }
      if (req.url === '/api/reset') {
        agentL1Enabled = false;
        agentL2Enabled = false;
        l1Blocked.length = 0;
        res.end(JSON.stringify({ success: true }));
        return;
      }
      res.end(JSON.stringify({ success: true }));
    });

    mockTarget.listen(0, '127.0.0.1');
    mockAgent.listen(0, '127.0.0.1');
    await Promise.all([once(mockTarget, 'listening'), once(mockAgent, 'listening')]);
    const targetPort = (mockTarget.address() as { port: number }).port;
    const agentPort = (mockAgent.address() as { port: number }).port;

    process.env.PORT = '0';
    process.env.HOST = '127.0.0.1';
    process.env.LAN_CONFIG_PATH = 'none';
    process.env.MONITOR_IP = '192.168.90.30';
    process.env.TARGET_IP = '192.168.90.20';
    process.env.ATTACKER_IP = '192.168.90.66';
    process.env.CLIENT_IP = '192.168.90.10';
    process.env.TARGET_APP_URL = `http://127.0.0.1:${targetPort}`;
    process.env.TARGET_AGENT_URL = `http://127.0.0.1:${agentPort}`;
    process.env.ATTACKER_URL = '';

    const { server, io, correlationEngine } = await import('../src/server');
    ioRef = io;
    correlationEngineRef = correlationEngine;
    if (!server.listening) await once(server, 'listening');
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    socket = connect(base, { transports: ['websocket'], autoConnect: false });

    const initialP = once(socket, 'INITIAL_STATE');
    socket.connect();
    await initialP;
  });

  beforeEach(async () => {
    await fetch(`${base}/api/defense/auto-mitigation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: false, auto_block_ip: true, auto_enable_shield: true }),
    });
    const resetEventP = waitForSocketEvent(socket, 'GOD_VIEW_RESET');
    await fetch(`${base}/api/lab/reset`, { method: 'POST' });
    await resetEventP;
    l1Blocked.length = 0;
    l3Blocked.length = 0;
    agentL1Enabled = false;
    agentL2Enabled = false;
  });

  after(async () => {
    socket.disconnect();
    await new Promise<void>((r) => ioRef.close(() => r()));
    for (const s of [mockTarget, mockAgent]) {
      s.closeAllConnections();
      await new Promise<void>((r) => s.close(() => r()));
    }
  });

  // --------------------------------------------------------------------------
  // MIX-06 E2E TESTS
  // --------------------------------------------------------------------------
  test('MIX-06 E2E (concurrent): POST /api/events/mix -> GET /api/mix/status & MIX_CAMPAIGN_UPDATE show parallel active_scenarios & active_layers', { timeout: 15000 }, async () => {
    const mixUpdateP = waitForSocketEvent<{ mix_campaign: MixCampaignState }>(
      socket,
      'MIX_CAMPAIGN_UPDATE',
      (p) => p.mix_campaign?.campaign_id === 'mix-e2e-concurrent-1',
    );

    const postRes = await fetch(`${base}/api/events/mix`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        campaign_id: 'mix-e2e-concurrent-1',
        mode: 'concurrent',
        state: 'RUNNING',
        scenarios: ['S2', 'S3', 'SQLI'],
        child_runs: [
          { run_id: 'child-s2', scenario: 'S2', state: 'RUNNING' },
          { run_id: 'child-s3', scenario: 'S3', state: 'RUNNING' },
          { run_id: 'child-sqli', scenario: 'SQLI', state: 'RUNNING' },
        ],
      }),
    });
    assert.equal(postRes.status, 200);
    const postData = (await postRes.json()) as { success: boolean; mix_campaign: MixCampaignState };
    assert.equal(postData.success, true);
    assert.equal(postData.mix_campaign.mode, 'concurrent');
    assert.equal(postData.mix_campaign.state, 'RUNNING');
    assert.deepEqual(postData.mix_campaign.active_scenarios, ['S2', 'S3', 'SQLI']);
    assert.deepEqual(postData.mix_campaign.active_layers, ['L1_NETWORK', 'L2_OS', 'L3_APP']);

    const wsPayload = await mixUpdateP;
    assert.deepEqual(wsPayload.mix_campaign.active_scenarios, ['S2', 'S3', 'SQLI']);
    assert.deepEqual(wsPayload.mix_campaign.active_layers, ['L1_NETWORK', 'L2_OS', 'L3_APP']);

    const statusRes = await fetch(`${base}/api/mix/status`);
    assert.equal(statusRes.status, 200);
    const statusData = (await statusRes.json()) as { success: boolean; mix_campaign: MixCampaignState };
    assert.equal(statusData.mix_campaign.campaign_id, 'mix-e2e-concurrent-1');
    assert.deepEqual(statusData.mix_campaign.active_scenarios, ['S2', 'S3', 'SQLI']);
    assert.deepEqual(statusData.mix_campaign.active_layers, ['L1_NETWORK', 'L2_OS', 'L3_APP']);
  });

  test('MIX-06 E2E (rotation): tracks round/total_rounds/phase_index and S1 phase right after S3 does not swallow SSH :22 packet', { timeout: 15000 }, async () => {
    // Phase 0: S3 running then completing (sets lastS3EndedAtMs grace window)
    await fetch(`${base}/api/events/mix`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        campaign_id: 'mix-e2e-rot-1',
        mode: 'rotation',
        state: 'RUNNING',
        scenarios: ['S3', 'S1', 'SQLI'],
        active_scenarios: ['S3'],
        phase_index: 0,
        round: 1,
        total_rounds: 3,
      }),
    });
    await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        makeAttackEvent({
          scenario: 'S3',
          runId: 'rot-s3-run',
          eventId: 'rot-s3-end',
          payload: { state: 'COMPLETED' },
        }),
      ),
    });

    // Phase 1: Rotate immediately (< 1.5s) to S1 via POST /api/events/mix
    const phase1P = waitForSocketEvent<{ mix_campaign: MixCampaignState }>(
      socket,
      'MIX_CAMPAIGN_UPDATE',
      (p) => p.mix_campaign?.phase_index === 1 && p.mix_campaign.active_scenarios.includes('S1'),
    );
    const rotRes = await fetch(`${base}/api/events/mix`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        campaign_id: 'mix-e2e-rot-1',
        mode: 'rotation',
        state: 'PHASE_CHANGE',
        active_scenarios: ['S1'],
        phase_index: 1,
        round: 2,
        total_rounds: 3,
      }),
    });
    assert.equal(rotRes.status, 200);
    const rotWs = await phase1P;
    assert.equal(rotWs.mix_campaign.round, 2);
    assert.equal(rotWs.mix_campaign.total_rounds, 3);
    assert.equal(rotWs.mix_campaign.phase_index, 1);
    assert.deepEqual(rotWs.mix_campaign.active_scenarios, ['S1']);

    // Immediately send SSH :22 packet -> must NOT be swallowed by S3 grace window!
    const sshPktRes = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        protocol: 'SSH',
        src_ip: '192.168.90.66',
        dst_ip: '192.168.90.20',
        dst_port: 22,
        length_bytes: 96,
      }),
    });
    assert.equal(sshPktRes.status, 200);
    const sshData = (await sshPktRes.json()) as { rule_hits: Array<{ rule_id: string }> };
    assert.equal(sshData.rule_hits[0]?.rule_id, 'L1-SSH-001', 'SSH :22 packet must fire L1-SSH-001 when rotation switches to S1');
  });

  test('MIX-06 E2E (backward compat): extracts Mix metadata from POST /api/events/attack and POST /api/telemetry', { timeout: 15000 }, async () => {
    const atkMixP = waitForSocketEvent<{ mix_campaign: MixCampaignState }>(
      socket,
      'MIX_CAMPAIGN_UPDATE',
      (p) => p.mix_campaign?.campaign_id === 'mix-compat-e2e' && p.mix_campaign.phase_index === 0,
    );

    const atkRes = await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        makeAttackEvent({
          scenario: 'S2',
          runId: 'compat-s2-run',
          eventId: 'compat-s2-ev-1',
          payload: {
            state: 'RUNNING',
            campaign_id: 'mix-compat-e2e',
            mix_mode: 'rotation',
            scenarios: ['S2', 'SQLI'],
            active_scenarios: ['S2'],
            phase_index: 0,
            round: 1,
            total_rounds: 2,
          },
        }),
      ),
    });
    assert.equal(atkRes.status, 200);
    const atkWs = await atkMixP;
    assert.equal(atkWs.mix_campaign.campaign_id, 'mix-compat-e2e');
    assert.equal(atkWs.mix_campaign.mode, 'rotation');
    assert.deepEqual(atkWs.mix_campaign.active_scenarios, ['S2']);
    assert.equal(atkWs.mix_campaign.phase_index, 0);
    assert.equal(atkWs.mix_campaign.round, 1);

    const telMixP = waitForSocketEvent<{ mix_campaign: MixCampaignState }>(
      socket,
      'MIX_CAMPAIGN_UPDATE',
      (p) => p.mix_campaign?.campaign_id === 'mix-compat-e2e' && p.mix_campaign.phase_index === 1,
    );

    const telRes = await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: '192.168.90.66',
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 200,
        response_time: 12,
        attack_tag: 'SQL_INJECTION',
        is_suspicious: true,
        metadata: {
          campaign_id: 'mix-compat-e2e',
          mix_mode: 'rotation',
          active_scenarios: ['SQLI'],
          phase_index: 1,
          round: 1,
          total_rounds: 2,
        },
      }),
    });
    assert.equal(telRes.status, 200);
    const telWs = await telMixP;
    assert.deepEqual(telWs.mix_campaign.active_scenarios, ['SQLI']);
    assert.deepEqual(telWs.mix_campaign.active_layers, ['L3_APP']);
    assert.equal(telWs.mix_campaign.phase_index, 1);

    const statusData = (await (await fetch(`${base}/api/mix/status`)).json()) as {
      mix_campaign: MixCampaignState;
    };
    assert.equal(statusData.mix_campaign.campaign_id, 'mix-compat-e2e');
    assert.deepEqual(statusData.mix_campaign.active_scenarios, ['SQLI']);
  });

  test('MIX-06 E2E (forbidden S4/S6): POST /api/events/mix returns HTTP 400 for S4 and S6', { timeout: 15000 }, async () => {
    const payloads = [
      { campaign_id: 'bad-s4', mode: 'concurrent', scenarios: ['S2', 'S4'] },
      { campaign_id: 'bad-s6', mode: 'concurrent', scenarios: ['S6'] },
      { campaign_id: 'bad-s4-active', mode: 'rotation', active_scenarios: ['S4'] },
      { campaign_id: 'bad-s6-single', mode: 'rotation', scenario: 'S6' },
    ];
    for (const body of payloads) {
      const res = await fetch(`${base}/api/events/mix`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      assert.equal(res.status, 400, `Expected HTTP 400 for payload ${JSON.stringify(body)}`);
      const data = (await res.json()) as { success: boolean; message: string };
      assert.equal(data.success, false);
    }
  });

  test('MIX-06 E2E (F5 INITIAL_STATE & Reset Lab): fresh socket gets mix_campaign in INITIAL_STATE and POST /api/lab/reset restores IDLE via GOD_VIEW_RESET', { timeout: 15000 }, async () => {
    await fetch(`${base}/api/events/mix`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        campaign_id: 'mix-f5-check',
        mode: 'concurrent',
        state: 'RUNNING',
        scenarios: ['S5', 'SQLI'],
      }),
    });

    // Simulate F5 with a fresh Socket.IO connection
    const f5Socket = connect(base, { transports: ['websocket'], autoConnect: false });
    const initialP = once(f5Socket, 'INITIAL_STATE');
    f5Socket.connect();
    try {
      const [initialPayload] = (await initialP) as [{ mix_campaign: MixCampaignState }];
      assert.ok(initialPayload.mix_campaign, 'INITIAL_STATE must include mix_campaign');
      assert.equal(initialPayload.mix_campaign.campaign_id, 'mix-f5-check');
      assert.equal(initialPayload.mix_campaign.state, 'RUNNING');
      assert.deepEqual(initialPayload.mix_campaign.active_scenarios, ['S5', 'SQLI']);
    } finally {
      f5Socket.disconnect();
    }

    // Reset Lab -> GOD_VIEW_RESET brings mix_campaign.state back to IDLE
    const resetP = waitForSocketEvent<{ mix_campaign: MixCampaignState }>(socket, 'GOD_VIEW_RESET');
    const resetRes = await fetch(`${base}/api/lab/reset`, { method: 'POST' });
    assert.equal(resetRes.status, 200);
    const resetPayload = await resetP;
    assert.equal(resetPayload.mix_campaign.state, 'IDLE');
    assert.equal(resetPayload.mix_campaign.campaign_id, null);
    assert.deepEqual(resetPayload.mix_campaign.active_scenarios, []);
  });

  // --------------------------------------------------------------------------
  // CORR-05 & CORR-06 E2E TESTS
  // --------------------------------------------------------------------------
  test('CORR-05 E2E: 1 layer -> 0 incident; 2 layers (L1+L3) -> risk_score >= 72 across /api/incidents, CORRELATION_UPDATE & /api/analytics/summary; 3 layers (L1+L2+L3) -> risk_score >= 92', { timeout: 15000 }, async () => {
    const attackerIp = '192.168.90.66';

    // 1) Layer 1 only (L1-ARP-001 via ARP REPLY) -> 0 incidents
    await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        protocol: 'ARP',
        osi_layer: 2,
        arp_opcode: 'REPLY',
        src_ip: attackerIp,
        src_mac: 'aa:bb:cc:dd:ee:99',
        dst_ip: '192.168.90.20',
        length_bytes: 42,
        metadata: { spoofed: true },
      }),
    });

    const incAfterL1 = (await (await fetch(`${base}/api/incidents`)).json()) as {
      count: number;
      incidents: CoordinatedIncident[];
    };
    assert.equal(incAfterL1.count, 0, 'Single layer attack must produce 0 incidents');

    // 2) Add Layer 3 (L7-SQLI-001) within 25s -> CoordinatedIncident + CORRELATION_UPDATE + /api/analytics/summary
    const corr2LayerP = waitForSocketEvent<{
      incidents: CoordinatedIncident[];
      summary: { total_incidents: number; highest_risk_score: number };
    }>(
      socket,
      'CORRELATION_UPDATE',
      (p) => p.incidents?.some((i) => i.source_ip === attackerIp && i.layers.length === 2),
    );

    await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: attackerIp,
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 200,
        response_time: 14,
        attack_tag: 'SQL_INJECTION',
        is_suspicious: true,
        payload_summary: { body_preview: { username: "' OR 1=1--" } },
      }),
    });

    const corr2Ws = await corr2LayerP;
    const inc2 = corr2Ws.incidents.find((i) => i.source_ip === attackerIp);
    assert.ok(inc2);
    assert.deepEqual(inc2.layers, ['L1_NETWORK', 'L3_APP']);
    assert.ok(inc2.risk_score >= 72, `2-layer risk_score must be >= 72, got ${inc2.risk_score}`);

    const incApi2 = (await (await fetch(`${base}/api/incidents`)).json()) as {
      count: number;
      incidents: CoordinatedIncident[];
    };
    assert.equal(incApi2.count, 1);
    assert.ok(incApi2.incidents[0].risk_score >= 72);

    const analytics2 = (await (await fetch(`${base}/api/analytics/summary`)).json()) as {
      correlation: { total_incidents: number; highest_risk_score: number };
      incidents: CoordinatedIncident[];
    };
    assert.equal(analytics2.correlation.total_incidents, 1);
    assert.ok(analytics2.correlation.highest_risk_score >= 72);
    assert.equal(analytics2.incidents.length, 1);

    // 3) Add Layer 2 (L2-FD-001 via S3) -> all 3 layers, risk_score >= 92
    const corr3LayerP = waitForSocketEvent<{ incidents: CoordinatedIncident[] }>(
      socket,
      'CORRELATION_UPDATE',
      (p) => p.incidents?.some((i) => i.source_ip === attackerIp && i.layers.length === 3),
    );

    await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        makeAttackEvent({
          scenario: 'S3',
          runId: 'corr-3layer-s3',
          eventId: 'corr-3layer-s3-ev',
          sourceIp: attackerIp,
          payload: { state: 'RUNNING' },
        }),
      ),
    });

    const corr3Ws = await corr3LayerP;
    const inc3 = corr3Ws.incidents.find((i) => i.source_ip === attackerIp);
    assert.ok(inc3);
    assert.deepEqual(inc3.layers, ['L1_NETWORK', 'L2_OS', 'L3_APP']);
    assert.ok(inc3.risk_score >= 92, `3-layer risk_score must be >= 92, got ${inc3.risk_score}`);
  });

  test('CORR-06 E2E: L7-DOS-001 suppressed by Adaptive Cooldown (rule_hit === null) still feeds correlationEngine and triggers incident + Auto-Escalation', { timeout: 15000 }, async () => {
    const ip = '192.168.90.77';

    // Enable Auto-Mitigation
    await fetch(`${base}/api/defense/auto-mitigation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, auto_block_ip: true, auto_enable_shield: true }),
    });

    // Step 1: Fire first HEAVY_DOS to prime Adaptive Cooldown on l7:L7-DOS-001:192.168.90.77
    const dos1 = (await (
      await fetch(`${base}/api/telemetry`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_ip: ip,
          method: 'GET',
          endpoint: '/api/reports/analytics?iterations=85000',
          status_code: 200,
          response_time: 140,
          attack_tag: 'HEAVY_DOS',
          is_suspicious: true,
        }),
      })
    ).json()) as { rule_hit: { rule_id: string } | null };
    assert.equal(dos1.rule_hit?.rule_id, 'L7-DOS-001');
    assert.equal(agentL1Enabled, false, 'Single L3 hit must not enable L1 shield');

    // Step 2: Reset correlationEngine only (detectionEngine keeps active Adaptive Cooldown!)
    correlationEngineRef.reset();

    // Step 3: Hit L2_OS (S3) from same IP -> 1 layer only, L1 shield still OFF, 0 incidents
    await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        makeAttackEvent({
          scenario: 'S3',
          runId: 'corr06-s3-run',
          eventId: 'corr06-s3-ev',
          sourceIp: ip,
          payload: { state: 'RUNNING' },
        }),
      ),
    });
    assert.equal(agentL1Enabled, false, 'L2_OS alone must not enable L1 shield');
    const incBefore = (await (await fetch(`${base}/api/incidents`)).json()) as { count: number };
    assert.equal(incBefore.count, 0);

    // Step 4: Fire second HEAVY_DOS immediately inside Adaptive Cooldown -> rule_hit === null,
    // YET CORR-06 ruleSignalListener forwards the suppressed signal and escalates to BOTH + CORR-MULTI-L1 + L1 shield ON!
    const corrEscP = waitForSocketEvent<{ incidents: CoordinatedIncident[] }>(
      socket,
      'CORRELATION_UPDATE',
      (p) => p.incidents?.some((i) => i.source_ip === ip && i.status === 'ESCALATED'),
    );

    const dos2Res = await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: ip,
        method: 'GET',
        endpoint: '/api/reports/analytics?iterations=85000',
        status_code: 200,
        response_time: 150,
        attack_tag: 'HEAVY_DOS',
        is_suspicious: true,
      }),
    });
    const dos2 = (await dos2Res.json()) as { rule_hit: unknown };
    assert.equal(dos2.rule_hit, null, 'Second HEAVY_DOS must be suppressed (rule_hit === null) during Adaptive Cooldown');

    const corrEscWs = await corrEscP;
    const inc = corrEscWs.incidents.find((i) => i.source_ip === ip);
    assert.ok(inc);
    assert.equal(inc.status, 'ESCALATED');
    assert.equal(inc.escalation_rule_id, 'CORR-MULTI-L1');
    assert.equal(inc.escalated_enforcement, 'BOTH');
    assert.equal(inc.l1_shield_enabled, true);
    assert.equal(agentL1Enabled, true);
    assert.ok(l1Blocked.includes(ip));
  });

  test('CORR-02 E2E (Auto-Escalation L1): IP starting with L3_APP_BAN escalates to BOTH (CORR-MULTI-L1), enables L1 shield, and marks incident ESCALATED', { timeout: 15000 }, async () => {
    const ip = '192.168.90.81';

    // Step 1: With Auto-Mitigation OFF, IP hits L3 SQLi and gets L3_APP_BAN only
    await fetch(`${base}/api/defense/blocklist/block`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, enforcement: 'L3_APP_BAN', reason: 'Initial L3 ban' }),
    });
    await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: ip,
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 403,
        response_time: 6,
        attack_tag: 'SQL_INJECTION',
        defense_action: 'blocked',
        is_suspicious: true,
      }),
    });

    const blBefore = (await (await fetch(`${base}/api/defense/blocklist`)).json()) as {
      blocklist: Array<{ ip: string; enforcement: string; rule_id: string | null }>;
    };
    assert.equal(blBefore.blocklist.find((e) => e.ip === ip)?.enforcement, 'L3_APP_BAN');
    assert.equal(l1Blocked.includes(ip), false);
    assert.equal(agentL1Enabled, false);

    // Step 2: Enable Auto-Mitigation and hit Layer 2 (L2-FD-001 via S3) -> Auto-Escalation L1!
    await fetch(`${base}/api/defense/auto-mitigation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, auto_block_ip: true, auto_enable_shield: true }),
    });

    const escP = waitForSocketEvent<{ incidents: CoordinatedIncident[] }>(
      socket,
      'CORRELATION_UPDATE',
      (p) => p.incidents?.some((i) => i.source_ip === ip && i.status === 'ESCALATED'),
    );

    await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        makeAttackEvent({
          scenario: 'S3',
          runId: 'corr02-s3-run',
          eventId: 'corr02-s3-ev',
          sourceIp: ip,
          payload: { state: 'RUNNING' },
        }),
      ),
    });

    const escWs = await escP;
    const inc = escWs.incidents.find((i) => i.source_ip === ip);
    assert.ok(inc);
    assert.equal(inc.status, 'ESCALATED');
    assert.equal(inc.escalated_enforcement, 'BOTH');
    assert.equal(inc.escalation_rule_id, 'CORR-MULTI-L1');
    assert.equal(inc.l1_shield_enabled, true);
    assert.equal(agentL1Enabled, true);
    assert.equal(l1Blocked.includes(ip), true);
    assert.equal(l3Blocked.includes(ip), true);

    const blAfter = (await (await fetch(`${base}/api/defense/blocklist`)).json()) as {
      blocklist: Array<{ ip: string; enforcement: string; rule_id: string | null }>;
    };
    const entry = blAfter.blocklist.find((e) => e.ip === ip);
    assert.equal(entry?.enforcement, 'BOTH');
    assert.equal(entry?.rule_id, 'CORR-MULTI-L1');
  });

  test('CORR-05 E2E (Whitelist Protection): Monitor IP (192.168.90.30) attacking >= 2 layers sets WHITELIST_PROTECTED, never enters blocklist, and enables L1 shield', { timeout: 15000 }, async () => {
    const monitorIp = '192.168.90.30';

    await fetch(`${base}/api/defense/auto-mitigation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, auto_block_ip: true, auto_enable_shield: true }),
    });

    // Layer 2 (S3) from Monitor IP -> L1 shield still OFF
    await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        makeAttackEvent({
          scenario: 'S3',
          runId: 'wl-s3-run',
          eventId: 'wl-s3-ev',
          sourceIp: monitorIp,
          payload: { state: 'RUNNING' },
        }),
      ),
    });
    assert.equal(agentL1Enabled, false);

    // Layer 3 (SQLi) from Monitor IP -> correlation detects 2 layers -> WHITELIST_PROTECTED + L1 shield ON, NEVER blocked!
    const wlCorrP = waitForSocketEvent<{ incidents: CoordinatedIncident[] }>(
      socket,
      'CORRELATION_UPDATE',
      (p) => p.incidents?.some((i) => i.source_ip === monitorIp && i.status === 'WHITELIST_PROTECTED'),
    );

    await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: monitorIp,
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 200,
        response_time: 10,
        attack_tag: 'SQL_INJECTION',
        is_suspicious: true,
      }),
    });

    const wlWs = await wlCorrP;
    const inc = wlWs.incidents.find((i) => i.source_ip === monitorIp);
    assert.ok(inc);
    assert.equal(inc.status, 'WHITELIST_PROTECTED');
    assert.equal(inc.escalated_enforcement, null);
    assert.equal(inc.l1_shield_enabled, true);
    assert.equal(agentL1Enabled, true, 'L1 shield must be enabled even when source IP is whitelisted');
    assert.equal(l1Blocked.includes(monitorIp), false, 'Monitor IP must NEVER be in l1Blocked');
    assert.equal(l3Blocked.includes(monitorIp), false, 'Monitor IP must NEVER be in l3Blocked');

    const blRes = (await (await fetch(`${base}/api/defense/blocklist`)).json()) as {
      blocklist: Array<{ ip: string }>;
    };
    assert.equal(
      blRes.blocklist.some((e) => e.ip === monitorIp),
      false,
      'Monitor IP must NEVER appear in active_blocklist',
    );
  });

  test('CORR-05 E2E (Reset Lab): POST /api/lab/reset clears GET /api/incidents to count === 0', { timeout: 15000 }, async () => {
    const ip = '192.168.90.66';
    await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        makeAttackEvent({
          scenario: 'S2',
          runId: 'reset-inc-s2',
          eventId: 'reset-inc-s2-ev',
          sourceIp: ip,
          payload: { state: 'RUNNING' },
        }),
      ),
    });
    await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: ip,
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 200,
        response_time: 11,
        attack_tag: 'SQL_INJECTION',
        is_suspicious: true,
      }),
    });

    const beforeReset = (await (await fetch(`${base}/api/incidents`)).json()) as { count: number };
    assert.equal(beforeReset.count, 1);

    const resetP = waitForSocketEvent<{ incidents: CoordinatedIncident[] }>(socket, 'GOD_VIEW_RESET');
    await fetch(`${base}/api/lab/reset`, { method: 'POST' });
    const resetWs = await resetP;
    assert.deepEqual(resetWs.incidents, []);

    const afterReset = (await (await fetch(`${base}/api/incidents`)).json()) as {
      count: number;
      incidents: CoordinatedIncident[];
    };
    assert.equal(afterReset.count, 0);
    assert.deepEqual(afterReset.incidents, []);
  });

  // --------------------------------------------------------------------------
  // EC-UI-01 EDGE CASE RUNNER API TESTS
  // --------------------------------------------------------------------------
  test('EC-UI-01 E2E: GET /api/edge-cases returns exact 6 scenarios (15 cases, no S4/S6) and POST /api/edge-cases/run rejects S4 & S6 with HTTP 400', { timeout: 15000 }, async () => {
    const catRes = await fetch(`${base}/api/edge-cases`);
    assert.equal(catRes.status, 200);
    const catalog = (await catRes.json()) as {
      success: boolean;
      total_scenarios: number;
      total_cases: number;
      scenarios: Array<{ scenario: string; cases: Array<{ case_id: string }> }>;
    };

    assert.equal(catalog.success, true);
    assert.equal(catalog.total_scenarios, 6);
    assert.equal(catalog.total_cases, 15);
    const scenarioIds = catalog.scenarios.map((s) => s.scenario);
    assert.deepEqual(scenarioIds, ['S2', 'S5', 'S3', 'S1', 'SQLI', 'HEAVY_DOS']);
    assert.equal(scenarioIds.includes('S4'), false);
    assert.equal(scenarioIds.includes('S6'), false);

    const allCaseIds = catalog.scenarios.flatMap((s) => s.cases.map((c) => c.case_id));
    assert.equal(allCaseIds.length, 15);
    assert.equal(
      allCaseIds.some((id) => id.includes('S4') || id.includes('S6')),
      false,
    );

    for (const forbiddenBody of [{ scenario: 'S4' }, { scenario: 'S6' }, { case_id: 'EC-S4-01' }, { case_id: 'EC-S6-01' }]) {
      const badRes = await fetch(`${base}/api/edge-cases/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(forbiddenBody),
      });
      assert.equal(badRes.status, 400, `Expected HTTP 400 for ${JSON.stringify(forbiddenBody)}`);
      const badData = (await badRes.json()) as { success: boolean };
      assert.equal(badData.success, false);
    }
  });

  test('EC-UI-01 E2E: POST /api/edge-cases/run { run_all: true } executes all 15 edge cases and returns passed === 15, failed === 0', { timeout: 30000 }, async () => {
    const runRes = await fetch(`${base}/api/edge-cases/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ run_all: true }),
    });
    assert.equal(runRes.status, 200);
    const runData = (await runRes.json()) as {
      success: boolean;
      passed: number;
      failed: number;
      results: Array<{ case_id: string; scenario: string; status: string; observed: string; error?: string }>;
      catalog: {
        total_scenarios: number;
        total_cases: number;
        scenarios: Array<{ scenario: string; total_cases: number; passed_cases: number; failed_cases: number }>;
      };
    };

    const failures = runData.results.filter((r) => r.status !== 'PASS');
    assert.equal(
      failures.length,
      0,
      `Expected 0 failures, got: ${JSON.stringify(failures, null, 2)}`,
    );
    assert.equal(runData.success, true);
    assert.equal(runData.results.length, 15);
    assert.equal(runData.passed, 15);
    assert.equal(runData.failed, 0);
    assert.equal(runData.catalog.total_scenarios, 6);
    assert.equal(runData.catalog.total_cases, 15);
    for (const sc of runData.catalog.scenarios) {
      assert.equal(sc.passed_cases, sc.total_cases, `Scenario ${sc.scenario} should pass all cases`);
      assert.equal(sc.failed_cases, 0);
    }

    // Regression [HIGH-1]: After run_all finishes, lab shields, auto-mitigation & blocklist must be cleanly reset
    const autoAfterRun = (await (await fetch(`${base}/api/defense/auto-mitigation`)).json()) as {
      auto_mitigation: { enabled: boolean; active_blocklist: unknown[] };
    };
    assert.equal(autoAfterRun.auto_mitigation.enabled, false);
    assert.equal(autoAfterRun.auto_mitigation.active_blocklist.length, 0);
    assert.equal(agentL1Enabled, false);
    assert.equal(agentL2Enabled, false);

    // Regression [HIGH-1]: POST /api/lab/reset clears EdgeCaseRunner PASS/FAIL results
    await fetch(`${base}/api/lab/reset`, { method: 'POST' });
    const catAfterReset = (await (await fetch(`${base}/api/edge-cases`)).json()) as {
      scenarios: Array<{ passed_cases: number; failed_cases: number }>;
    };
    for (const sc of catAfterReset.scenarios) {
      assert.equal(sc.passed_cases, 0);
      assert.equal(sc.failed_cases, 0);
    }
  });

  test('Regression [HIGH-4]: POST /api/defense/blocklist/block updates existing incident in GET /api/incidents to ESCALATED and emits CORRELATION_UPDATE', { timeout: 15000 }, async () => {
    const ip = '192.168.90.84';

    // With Auto-Mitigation OFF, trigger 2 layers (L1 + L3) -> incident created in DETECTED state
    await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        makeAttackEvent({
          scenario: 'S2',
          runId: 'manual-esc-s2',
          eventId: 'manual-esc-s2-ev',
          sourceIp: ip,
          payload: { state: 'RUNNING' },
        }),
      ),
    });
    await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: ip,
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 200,
        response_time: 12,
        attack_tag: 'SQL_INJECTION',
        is_suspicious: true,
      }),
    });

    const beforeBlock = (await (await fetch(`${base}/api/incidents`)).json()) as {
      incidents: CoordinatedIncident[];
    };
    const detected = beforeBlock.incidents.find((i) => i.source_ip === ip);
    assert.ok(detected);
    assert.equal(detected.status, 'DETECTED');

    // Manual block via POST /api/defense/blocklist/block -> must escalate incident to ESCALATED
    const corrWsP = waitForSocketEvent<{ incidents: CoordinatedIncident[] }>(
      socket,
      'CORRELATION_UPDATE',
      (p) => p.incidents?.some((i) => i.source_ip === ip && i.status === 'ESCALATED'),
    );

    const blockRes = await fetch(`${base}/api/defense/blocklist/block`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, enforcement: 'BOTH', reason: 'Manual escalation test' }),
    });
    assert.equal(blockRes.status, 200);
    const blockData = (await blockRes.json()) as { message: string; entry: { enforcement: string } };
    assert.ok(blockData.message.includes(blockData.entry.enforcement));

    await corrWsP;

    const afterBlock = (await (await fetch(`${base}/api/incidents`)).json()) as {
      incidents: CoordinatedIncident[];
    };
    const escalated = afterBlock.incidents.find((i) => i.source_ip === ip);
    assert.ok(escalated);
    assert.equal(escalated.status, 'ESCALATED');
    assert.equal(escalated.escalated_enforcement, 'BOTH');
  });
});
