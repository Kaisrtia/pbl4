import {
  evaluateL7Rules,
  getL7RuleCatalog,
  resetL7RuleTrackers,
} from './l7-rule-matcher';

describe('L7RuleMatcher (Task F2-T3)', () => {
  beforeEach(() => {
    resetL7RuleTrackers();
  });

  it('should expose all 6 standardized L7 rules in the catalog', () => {
    const catalog = getL7RuleCatalog();
    expect(catalog).toHaveLength(6);
    expect(catalog.map((r) => r.rule_id)).toEqual([
      'L7-SQLI-001',
      'L7-CMDI-001',
      'L7-TRAV-001',
      'L7-EXFIL-001',
      'L7-DOS-001',
      'L7-BRUTE-001',
    ]);
  });

  it('should return non-suspicious for benign ElectroShop requests', () => {
    const res = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/products?category=cam-bien',
      clientIp: '192.168.1.10',
      statusCode: 200,
      query: { category: 'cam-bien' },
    });
    expect(res.is_suspicious).toBe(false);
    expect(res.rule_match).toBeUndefined();
    expect(res.defense_action).toBe('allowed');
  });

  it('should match L7-SQLI-001 on SQL Injection login payload with matched patterns & offending payload', () => {
    const res = evaluateL7Rules({
      method: 'POST',
      endpoint: '/api/auth/login',
      clientIp: '192.168.1.66',
      statusCode: 401,
      body: { username: "admin' --", password: 'any' },
    });
    expect(res.is_suspicious).toBe(true);
    expect(res.attack_tag).toBe('SQL_INJECTION');
    expect(res.defense_action).toBe('sanitized');
    expect(res.rule_match?.rule_id).toBe('L7-SQLI-001');
    expect(res.rule_match?.client_ip).toBe('192.168.1.66');
    expect(res.rule_match?.matched_patterns).toContain('sql_quote_comment');
    expect(res.rule_match?.offending_payload).toContain("admin' --");
  });

  it('should match L7-CMDI-001 on URL-encoded OS Command Injection payload', () => {
    const res = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/system/network-ping?host=127.0.0.1%3B%20id',
      clientIp: '192.168.1.66',
      statusCode: 400,
      query: { host: '127.0.0.1; id' },
    });
    expect(res.is_suspicious).toBe(true);
    expect(res.attack_tag).toBe('COMMAND_INJECTION');
    expect(res.defense_action).toBe('blocked');
    expect(res.rule_match?.rule_id).toBe('L7-CMDI-001');
    expect(res.rule_match?.matched_patterns).toContain('shell_semicolon');
    expect(res.rule_match?.matched_patterns).toContain('cmd_recon');
    expect(res.rule_match?.offending_payload).toContain('127.0.0.1; id');
  });

  it('should match L7-TRAV-001 on Path Traversal download payload', () => {
    const res = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/files/download?name=..%2F..%2Fpackage.json',
      clientIp: '192.168.1.66',
      statusCode: 400,
      query: { name: '../../package.json' },
    });
    expect(res.is_suspicious).toBe(true);
    expect(res.attack_tag).toBe('PATH_TRAVERSAL');
    expect(res.defense_action).toBe('blocked');
    expect(res.rule_match?.rule_id).toBe('L7-TRAV-001');
    expect(res.rule_match?.matched_patterns).toContain('dot_dot_slash');
    expect(res.rule_match?.offending_payload).toContain('../../package.json');
  });

  it('should match L7-EXFIL-001 on confidential document access', () => {
    const res = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/documents/5/download',
      clientIp: '192.168.1.66',
      statusCode: 403,
      errorBody: { shield: 'L3_CONFIDENTIAL_POLICY_ACTIVE' },
    });
    expect(res.is_suspicious).toBe(true);
    expect(res.attack_tag).toBe('DATA_EXFILTRATION');
    expect(res.defense_action).toBe('blocked');
    expect(res.rule_match?.rule_id).toBe('L7-EXFIL-001');
  });

  it('should match L7-DOS-001 and measure req/s burst on Heavy CPU DoS endpoint', () => {
    const baseTime = 1_700_000_000_000;
    const r1 = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/reports/analytics?iterations=120000',
      clientIp: '192.168.1.66',
      statusCode: 200,
      query: { iterations: '120000' },
      nowMs: baseTime,
    });
    const r2 = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/reports/analytics?iterations=120000',
      clientIp: '192.168.1.66',
      statusCode: 429,
      query: { iterations: '120000' },
      nowMs: baseTime + 500,
    });

    expect(r1.rule_match?.rule_id).toBe('L7-DOS-001');
    expect(r1.rule_match?.observed_value).toBe(120000);
    expect(r2.defense_action).toBe('rate_limited');
    expect(r2.rule_match?.severity).toBe('CRITICAL');
    expect(r2.rule_match?.attempts_count).toBe(2);
    expect(r2.rule_match?.rate_rps).toBeGreaterThanOrEqual(4);
  });

  it('should match L7-BRUTE-001, track attempts_count & rate_rps, and escalate to CRITICAL on >= 3 failed logins', () => {
    const baseTime = 1_700_000_010_000;
    const r1 = evaluateL7Rules({
      method: 'POST',
      endpoint: '/api/auth/login',
      clientIp: '192.168.1.66',
      statusCode: 401,
      body: { username: 'engineer_user', password: 'wrong1' },
      nowMs: baseTime,
    });
    evaluateL7Rules({
      method: 'POST',
      endpoint: '/api/auth/login',
      clientIp: '192.168.1.66',
      statusCode: 401,
      body: { username: 'engineer_user', password: 'wrong2' },
      nowMs: baseTime + 600,
    });
    const r3 = evaluateL7Rules({
      method: 'POST',
      endpoint: '/api/auth/login',
      clientIp: '192.168.1.66',
      statusCode: 401,
      body: { username: 'engineer_user', password: 'wrong3' },
      nowMs: baseTime + 1200,
    });

    expect(r1.rule_match?.rule_id).toBe('L7-BRUTE-001');
    expect(r1.rule_match?.severity).toBe('HIGH');
    expect(r3.rule_match?.severity).toBe('CRITICAL');
    expect(r3.rule_match?.attempts_count).toBe(3);
    expect(r3.rule_match?.rate_rps).toBeGreaterThan(2);
    expect(r3.rule_match?.matched_patterns).toContain(
      'repeated_attempts_window_10s',
    );
  });

  it('detects double URL-encoded and inline-comment obfuscated SQLi, CMDi, and Path Traversal bypasses', () => {
    const sqliDoubleEncoded = evaluateL7Rules({
      method: 'POST',
      endpoint: '/api/auth/login',
      clientIp: '192.168.1.66',
      statusCode: 401,
      body: { username: 'admin%2527%2520--', password: 'x' },
    });
    expect(sqliDoubleEncoded.rule_match?.rule_id).toBe('L7-SQLI-001');
    expect(sqliDoubleEncoded.rule_match?.matched_patterns).toContain(
      'encoding_bypass_detected',
    );

    const sqliCommentObfuscated = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/products?search=1%20UNION/**/SELECT%20username%20FROM%20users',
      clientIp: '192.168.1.66',
      statusCode: 200,
      query: { search: '1 UNION/**/SELECT username FROM users' },
    });
    expect(sqliCommentObfuscated.rule_match?.rule_id).toBe('L7-SQLI-001');
    expect(sqliCommentObfuscated.rule_match?.matched_patterns).toContain(
      'sql_union_select',
    );

    const cmdiDoubleEncoded = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/system/network-ping?host=127.0.0.1%253B%2520id',
      clientIp: '192.168.1.66',
      statusCode: 400,
      query: { host: '127.0.0.1%253B%2520id' },
    });
    expect(cmdiDoubleEncoded.rule_match?.rule_id).toBe('L7-CMDI-001');
    expect(cmdiDoubleEncoded.rule_match?.matched_patterns).toContain(
      'encoding_bypass_detected',
    );

    const travDoubleEncoded = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/files/download?name=%252e%252e%252f%252e%252e%252fpackage.json',
      clientIp: '192.168.1.66',
      statusCode: 400,
      query: { name: '%252e%252e%252f%252e%252e%252fpackage.json' },
    });
    expect(travDoubleEncoded.rule_match?.rule_id).toBe('L7-TRAV-001');
    expect(travDoubleEncoded.rule_match?.matched_patterns).toContain(
      'encoding_bypass_detected',
    );
  });

  it('does NOT produce false positives on benign ElectroShop hardware product searches', () => {
    const benignQueries = [
      'Arduino Uno R4 WiFi',
      'ESP32-WROOM-32D',
      'Arduino -- R4',
      'LM2596 -- 3A',
      'In=12V and Out=5V',
      'HC-SR04 2cm - 400cm',
      'Cảm biến nhiệt độ & độ ẩm DHT22',
    ];

    for (const q of benignQueries) {
      const res = evaluateL7Rules({
        method: 'GET',
        endpoint: `/api/products?search=${encodeURIComponent(q)}`,
        clientIp: '192.168.1.10',
        statusCode: 200,
        query: { search: q },
      });
      expect(res.is_suspicious, `False positive on benign search: "${q}"`).toBe(
        false,
      );
    }
  });

  it('EC-04: detects empty-string and numeric comparison SQLi tautologies in password field without false positives', () => {
    const emptyTautology = evaluateL7Rules({
      method: 'POST',
      endpoint: '/api/auth/login',
      clientIp: '192.168.1.66',
      statusCode: 200,
      body: { username: 'admin', password: "' OR ''='" },
    });
    expect(emptyTautology.is_suspicious).toBe(true);
    expect(emptyTautology.rule_match?.rule_id).toBe('L7-SQLI-001');
    expect(emptyTautology.rule_match?.matched_patterns).toContain(
      'sql_boolean_tautology',
    );

    const numericComparison = evaluateL7Rules({
      method: 'POST',
      endpoint: '/api/auth/login',
      clientIp: '192.168.1.66',
      statusCode: 401,
      body: { username: 'admin', password: "' OR 2>1" },
    });
    expect(numericComparison.is_suspicious).toBe(true);
    expect(numericComparison.rule_match?.rule_id).toBe('L7-SQLI-001');

    // Legitimate password with apostrophe must NOT trigger SQLi
    const benignApostrophe = evaluateL7Rules({
      method: 'POST',
      endpoint: '/api/auth/login',
      clientIp: '192.168.1.10',
      statusCode: 200,
      body: { username: 'engineer_user', password: "O'BrienPass2026!" },
    });
    expect(benignApostrophe.is_suspicious).toBe(false);
  });

  it('EC-01 & EC-02: detects iterations=Infinity and 503 load-shedding under L7-DOS-001', () => {
    const infRes = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/reports/analytics?iterations=Infinity',
      clientIp: '192.168.1.66',
      statusCode: 200,
      query: { iterations: 'Infinity' },
    });
    expect(infRes.rule_match?.rule_id).toBe('L7-DOS-001');
    expect(infRes.rule_match?.observed_value).toBe(2_000_000);
    expect(infRes.rule_match?.matched_patterns).toContain(
      'heavy_cpu_iterations>=50000',
    );

    const shedRes = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/reports/analytics?iterations=150000',
      clientIp: '192.168.1.66',
      statusCode: 503,
      query: { iterations: '150000' },
      errorBody: { shield: 'L3_HEAVY_LOAD_SHED' },
    });
    expect(shedRes.rule_match?.rule_id).toBe('L7-DOS-001');
    expect(shedRes.defense_action).toBe('rate_limited');
    expect(shedRes.rule_match?.severity).toBe('CRITICAL');
    expect(shedRes.rule_match?.matched_patterns).toContain('heavy_load_shed_503');
  });
});
