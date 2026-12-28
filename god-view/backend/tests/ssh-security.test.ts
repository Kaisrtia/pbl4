import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';

test('God-View SSH Guard: Fingerprint context detection, forensic command log, containment, public-key-only rotation, backdoor scan & reset', { timeout: 15000 }, async () => {
  const samplePubKey =
    'ssh-ed25519 ' +
    Buffer.concat([Buffer.from('\x00\x00\x00\x0bssh-ed25519'), Buffer.alloc(36, 0x41)]).toString('base64') +
    ' admin@new-laptop';

  const initialAuthorizedKeys = [
    { fingerprint: 'SHA256:LeakedKeyFp1234567890', key_type: 'ssh-ed25519', comment: 'lab@m2', index: 0 },
  ];
  let authorizedKeys = initialAuthorizedKeys.map((k) => ({ ...k }));
  let backupActive = false;
  let sshPolicyActive = false;
  let containCalled = 0;

  const mockAgent = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : {};
    if (req.url === '/health') {
      res.end(JSON.stringify({ success: true, status: 'ok', ssh_policy_active: sshPolicyActive }));
      return;
    }
    if (req.url === '/api/ssh/status') {
      res.end(JSON.stringify({
        success: true,
        ssh_user: 'lab',
        authorized_keys: authorizedKeys,
        authorized_keys_backup_active: backupActive,
        ssh_policy_active: sshPolicyActive,
        ssh_policy_mode: sshPolicyActive ? 'sshd_dropin' : null,
        active_peer_pids: [],
      }));
      return;
    }
    if (req.url === '/api/ssh/contain') {
      containCalled += 1;
      sshPolicyActive = true;
      res.end(JSON.stringify({
        success: true,
        blocked: true,
        ssh_policy_active: true,
        ssh_policy_mode: 'sshd_dropin',
        killed_pids: [9012],
      }));
      return;
    }
    if (req.url === '/api/ssh/keys/revoke') {
      const before = authorizedKeys.length;
      authorizedKeys = authorizedKeys.filter((k) => k.fingerprint !== body.fingerprint);
      backupActive = true;
      res.end(JSON.stringify({
        success: true,
        revoked_count: before - authorizedKeys.length,
        killed_pids: [9012],
        authorized_keys: authorizedKeys,
        backup_active: backupActive,
      }));
      return;
    }
    if (req.url === '/api/ssh/keys/add') {
      authorizedKeys.push({
        fingerprint: 'SHA256:NewAdminKeyFp999999',
        key_type: 'ssh-ed25519',
        comment: 'admin@new-laptop',
        index: authorizedKeys.length,
      });
      backupActive = true;
      res.end(JSON.stringify({
        success: true,
        added: true,
        duplicate: false,
        authorized_keys: authorizedKeys,
        backup_active: backupActive,
      }));
      return;
    }
    if (req.url === '/api/ssh/backdoor-scan') {
      res.end(JSON.stringify({
        success: true,
        report: {
          scanned_at: new Date().toISOString(),
          status: 'SUSPICIOUS',
          checks: {
            authorized_keys: { status: 'CLEAN', count: authorizedKeys.length, added: 0 },
            scheduled_tasks: { status: 'SUSPICIOUS', count: 1, added: 1 },
            users_and_sudoers: { status: 'CLEAN', count: 2, added: 0 },
            listening_ports: { status: 'CLEAN', count: 2, added: 0 },
          },
          findings: [
            {
              category: 'scheduled_tasks',
              severity: 'HIGH',
              summary: 'Phát hiện cronjob mới',
              detail: '/etc/cron.d/evil',
            },
          ],
        },
      }));
      return;
    }
    if (req.url === '/api/blocklist/block' || req.url === '/api/blocklist/unblock' || req.url === '/api/defense/l2') {
      if (req.url === '/api/defense/l2') sshPolicyActive = Boolean(body.enabled);
      res.end(JSON.stringify({ success: true, ssh_policy_active: sshPolicyActive }));
      return;
    }
    if (req.url === '/api/reset') {
      sshPolicyActive = false;
      backupActive = false;
      authorizedKeys = initialAuthorizedKeys.map((k) => ({ ...k }));
      res.end(JSON.stringify({ success: true, authorized_keys: authorizedKeys, authorized_keys_backup_active: false }));
      return;
    }
    res.writeHead(404);
    res.end('{}');
  });

  mockAgent.listen(0, '127.0.0.1');
  await once(mockAgent, 'listening');
  const agentPort = (mockAgent.address() as { port: number }).port;

  process.env.PORT = '0';
  process.env.HOST = '127.0.0.1';
  process.env.LAN_CONFIG_PATH = 'none';
  process.env.TARGET_AGENT_URL = `http://127.0.0.1:${agentPort}`;
  process.env.ATTACKER_IP = '192.168.50.66';
  process.env.MONITOR_IP = '192.168.50.30';

  const { server, io } = await import('../src/server');
  if (!server.listening) await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

  after(async () => {
    await new Promise<void>((r) => io.close(() => r()));
    mockAgent.closeAllConnections();
    await new Promise<void>((r) => mockAgent.close(() => r()));
  });

  // 1. Ingest real SSH audit events (leaked key fingerprint from non-whitelist IP + exec + SFTP)
  const auditRes = await fetch(`${base}/api/telemetry/ssh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      events: [
        {
          event_type: 'AUTH_ACCEPTED',
          src_ip: '192.168.50.66',
          user: 'lab',
          key_type: 'ED25519',
          fingerprint: 'SHA256:LeakedKeyFp1234567890',
          client_banner: 'SSH-2.0-paramiko_3.5.0',
          pid: 9012,
          session_id: 'sshd-9012-192.168.50.66',
        },
        {
          event_type: 'COMMAND_EXEC',
          src_ip: '192.168.50.66',
          user: 'lab',
          fingerprint: 'SHA256:LeakedKeyFp1234567890',
          command: 'python3 -u -',
          pid: 9019,
          session_id: 'sshd-9012-192.168.50.66',
        },
        {
          event_type: 'SFTP_ACCESS',
          src_ip: '192.168.50.66',
          user: 'lab',
          fingerprint: 'SHA256:LeakedKeyFp1234567890',
          file_path: '/app/data/public/rd-confidential-hardware-blueprint.pdf',
          session_id: 'sshd-9012-192.168.50.66',
        },
      ],
    }),
  });
  assert.equal(auditRes.status, 200);
  const auditData = (await auditRes.json()) as {
    ingested_count: number;
    rule_hits_count: number;
    ssh_security: { sessions: Array<{ anomalies: string[]; commands: unknown[]; fingerprint: string }> };
  };
  assert.equal(auditData.ingested_count, 3);
  assert.ok(auditData.rule_hits_count >= 1);
  const session = auditData.ssh_security.sessions[0];
  assert.equal(session.fingerprint, 'SHA256:LeakedKeyFp1234567890');
  assert.ok(session.anomalies.includes('NON_WHITELIST_IP'));
  assert.ok(session.anomalies.includes('AUTOMATED_CLIENT'));
  assert.ok(session.anomalies.includes('SUSPICIOUS_EXEC'));
  assert.ok(session.anomalies.includes('SFTP_EXFIL'));
  assert.equal(session.commands.length, 3);

  // 2. Contain SSH session (iptables DROP :22 + L2 sshd_config.d + kill PID)
  const containRes = await fetch(`${base}/api/ssh/contain`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip: '192.168.50.66' }),
  });
  assert.equal(containRes.status, 200);
  const containBody = (await containRes.json()) as { killed_pids: number[]; agent_synced: boolean };
  assert.equal(containBody.agent_synced, true);
  assert.deepEqual(containBody.killed_pids, [9012]);
  assert.equal(containCalled, 1);

  // 3. Reject Private Key on /api/ssh/keys/add (NEVER allow Private Key on SIEM!)
  const badKeyRes = await fetch(`${base}/api/ssh/keys/add`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      public_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----',
    }),
  });
  assert.equal(badKeyRes.status, 400);

  // 4. Revoke leaked key & add valid Admin Public Key
  const revRes = await fetch(`${base}/api/ssh/keys/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fingerprint: 'SHA256:LeakedKeyFp1234567890' }),
  });
  assert.equal(revRes.status, 200);
  assert.equal(((await revRes.json()) as { revoked_count: number }).revoked_count, 1);

  const addRes = await fetch(`${base}/api/ssh/keys/add`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ public_key: samplePubKey }),
  });
  assert.equal(addRes.status, 200);
  assert.equal(((await addRes.json()) as { added: boolean }).added, true);

  // 5. Backdoor scan returns 4-point report + verify evaluation counters (blocked packets, auth rejected, killed PIDs, revoked keys)
  await fetch(`${base}/api/telemetry/ssh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      event_type: 'AUTH_FAILED',
      src_ip: '192.168.50.66',
      user: 'lab',
      key_type: 'publickey',
      session_id: 'sshd-9099-192.168.50.66',
    }),
  });
  await fetch(`${base}/api/telemetry/packets`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      protocol: 'TCP',
      osi_layer: 4,
      src_ip: '192.168.50.66',
      dst_ip: '192.168.50.20',
      dst_port: 22,
      tcp_flags: ['SYN'],
    }),
  });

  const bdRes = await fetch(`${base}/api/ssh/backdoor-scan`, { method: 'POST' });
  assert.equal(bdRes.status, 200);
  const bdBody = (await bdRes.json()) as {
    report: { status: string; findings: unknown[] };
    ssh_security: {
      evaluation: {
        agent_reachable: boolean;
        l2_agent_synced: boolean;
        ssh_policy_mode: string | null;
        iptables_ban_active: boolean;
        blocked_packets_port22: number;
        auth_rejected_count: number;
        killed_sessions_count: number;
        revoked_keys_count: number;
      };
    };
  };
  assert.equal(bdBody.report.status, 'SUSPICIOUS');
  assert.equal(bdBody.report.findings.length, 1);
  assert.equal(bdBody.ssh_security.evaluation.agent_reachable, true);
  assert.equal(bdBody.ssh_security.evaluation.l2_agent_synced, true);
  assert.equal(bdBody.ssh_security.evaluation.ssh_policy_mode, 'sshd_dropin');
  assert.equal(bdBody.ssh_security.evaluation.iptables_ban_active, true);
  assert.ok(bdBody.ssh_security.evaluation.blocked_packets_port22 >= 1);
  assert.equal(bdBody.ssh_security.evaluation.auth_rejected_count, 1);
  assert.ok(bdBody.ssh_security.evaluation.killed_sessions_count >= 2);
  assert.equal(bdBody.ssh_security.evaluation.revoked_keys_count, 1);

  // 6. 1-Touch Lab Reset restores clean SSH Guard state AND syncs restored authorized_keys
  const resetRes = await fetch(`${base}/api/lab/reset`, { method: 'POST' });
  assert.equal(resetRes.status, 200);
  const overview = (await (await fetch(`${base}/api/ssh/overview`)).json()) as {
    ssh_security: {
      sessions: unknown[];
      authorized_keys: Array<{ fingerprint: string }>;
      l2_ssh_policy_active: boolean;
      last_backdoor_scan: unknown;
      evaluation: { blocked_packets_port22: number; killed_sessions_count: number; revoked_keys_count: number };
    };
  };
  assert.equal(overview.ssh_security.sessions.length, 0);
  assert.equal(overview.ssh_security.authorized_keys.length, 1);
  assert.equal(overview.ssh_security.authorized_keys[0].fingerprint, 'SHA256:LeakedKeyFp1234567890');
  assert.equal(overview.ssh_security.l2_ssh_policy_active, false);
  assert.equal(overview.ssh_security.last_backdoor_scan, null);
  assert.equal(overview.ssh_security.evaluation.blocked_packets_port22, 0);
  assert.equal(overview.ssh_security.evaluation.killed_sessions_count, 0);
  assert.equal(overview.ssh_security.evaluation.revoked_keys_count, 0);
});
