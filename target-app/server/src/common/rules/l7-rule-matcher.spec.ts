import {
  evaluateL7Rules,
  getL7RuleCatalog,
  resetL7RuleTrackers,
} from './l7-rule-matcher';

describe('L7RuleMatcher (S3 App-layer DDoS)', () => {
  beforeEach(() => {
    resetL7RuleTrackers();
  });

  it('exposes only L7-DOS-001 in the catalog', () => {
    const catalog = getL7RuleCatalog();
    expect(catalog).toHaveLength(1);
    expect(catalog[0].rule_id).toBe('L7-DOS-001');
  });

  it('returns non-suspicious for benign ElectroShop requests', () => {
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

  it('matches L7-DOS-001 and measures req/s burst on Heavy CPU DoS endpoint', () => {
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

  it('detects iterations=Infinity and 503 load-shedding under L7-DOS-001', () => {
    const infRes = evaluateL7Rules({
      method: 'GET',
      endpoint: '/api/reports/analytics?iterations=Infinity',
      clientIp: '192.168.1.66',
      statusCode: 200,
      query: { iterations: 'Infinity' },
    });
    expect(infRes.rule_match?.rule_id).toBe('L7-DOS-001');
    expect(infRes.rule_match?.observed_value).toBe(2_000_000);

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
  });
});
