import { parseHeavyIterations } from '../utils/heavy-params.util';

export type L7RuleCategory =
  | 'SQL_INJECTION'
  | 'COMMAND_INJECTION'
  | 'PATH_TRAVERSAL'
  | 'DATA_EXFILTRATION'
  | 'HEAVY_DOS'
  | 'BRUTE_FORCE';

export type L7RuleSeverity = 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface L7RuleDefinition {
  rule_id: string;
  rule_name: string;
  layer: 'L7_APPLICATION';
  category: L7RuleCategory;
  default_severity: L7RuleSeverity;
  description: string;
  threshold: string;
  defense_flag: 'anti_sqli' | 'input_sanitization' | 'rate_limit';
}

export interface L7RuleMatch {
  rule_id: string;
  rule_name: string;
  layer: 'L7_APPLICATION';
  category: L7RuleCategory;
  severity: L7RuleSeverity;
  client_ip: string;
  endpoint: string;
  matched_patterns: string[];
  offending_payload: string;
  threshold?: string;
  observed_value?: number;
  rate_rps?: number;
  attempts_count?: number;
}

export interface L7EvaluationInput {
  method: string;
  endpoint: string;
  clientIp: string;
  statusCode: number;
  query?: Record<string, unknown>;
  body?: Record<string, unknown>;
  responseHeaders?: Record<string, unknown>;
  errorBody?: Record<string, unknown> | null;
  nowMs?: number;
}

export interface L7EvaluationResult {
  is_suspicious: boolean;
  attack_tag?: L7RuleCategory;
  defense_action:
    | 'allowed'
    | 'blocked'
    | 'rate_limited'
    | 'sanitized'
    | 'monitored';
  rule_match?: L7RuleMatch;
}

export const L7_RULE_CATALOG: readonly L7RuleDefinition[] = [
  {
    rule_id: 'L7-SQLI-001',
    rule_name: 'SQL Injection Signature (Auth / Query)',
    layer: 'L7_APPLICATION',
    category: 'SQL_INJECTION',
    default_severity: 'CRITICAL',
    description:
      'Phát hiện ký tự đóng chuỗi, comment SQL (--, /*), mệnh đề OR/UNION SELECT nhằm vượt xác thực hoặc trích xuất CSDL SQLite.',
    threshold: 'Signature match >= 1 SQLi pattern',
    defense_flag: 'anti_sqli',
  },
  {
    rule_id: 'L7-CMDI-001',
    rule_name: 'OS Command Injection Metacharacters',
    layer: 'L7_APPLICATION',
    category: 'COMMAND_INJECTION',
    default_severity: 'CRITICAL',
    description:
      'Phát hiện ký tự nối/điều hướng lệnh Shell (;, |, &, $, `, >, <) trong tham số lệnh hệ thống nhằm thực thi OS command hoặc Reverse Shell.',
    threshold: 'Shell metacharacter >= 1',
    defense_flag: 'input_sanitization',
  },
  {
    rule_id: 'L7-TRAV-001',
    rule_name: 'Directory Path Traversal Sequence',
    layer: 'L7_APPLICATION',
    category: 'PATH_TRAVERSAL',
    default_severity: 'HIGH',
    description:
      'Phát hiện chuỗi leo thang thư mục (../, ..\\, %2e%2e) hoặc đường dẫn hệ thống nhạy cảm (/etc/, /proc/) trên API tải tệp.',
    threshold: 'Traversal sequence >= 1',
    defense_flag: 'input_sanitization',
  },
  {
    rule_id: 'L7-EXFIL-001',
    rule_name: 'Confidential Document Exfiltration',
    layer: 'L7_APPLICATION',
    category: 'DATA_EXFILTRATION',
    default_severity: 'CRITICAL',
    description:
      'Phát hiện truy cập/tải trái phép tài liệu kỹ thuật R&D gắn cờ mật (is_confidential=1).',
    threshold: 'Access to confidential resource',
    defense_flag: 'input_sanitization',
  },
  {
    rule_id: 'L7-DOS-001',
    rule_name: 'Heavy CPU Endpoint DoS / Burst Rate',
    layer: 'L7_APPLICATION',
    category: 'HEAVY_DOS',
    default_severity: 'HIGH',
    description:
      'Phát hiện gửi tham số tính toán CPU nặng (iterations >= 50,000) hoặc spam tốc độ cao vào endpoint báo cáo.',
    threshold: 'iterations >= 50000 or >= 5 req / 5s',
    defense_flag: 'rate_limit',
  },
  {
    rule_id: 'L7-BRUTE-001',
    rule_name: 'Credential Brute-Force & Rate Limit Abuse',
    layer: 'L7_APPLICATION',
    category: 'BRUTE_FORCE',
    default_severity: 'HIGH',
    description:
      'Phát hiện chuỗi đăng nhập thất bại liên tiếp (kể cả low-rate brute-force lách firewall L1) hoặc vi phạm ngưỡng Rate Limit (HTTP 429).',
    threshold: '>= 1 failed auth / 10s (CRITICAL >= 3 or HTTP 429)',
    defense_flag: 'rate_limit',
  },
];

const SQLI_PATTERNS: Array<{ label: string; regex: RegExp; checkCollapsed?: boolean }> = [
  { label: 'sql_quote_comment', regex: /['"]\s*(?:--|#|\/\*)/i },
  {
    label: 'sql_boolean_tautology',
    regex:
      /(?:\b(?:or|and)\b\s+(?:(['"]?)(\w*)\1\s*=\s*(['"]?)\2\3|\d+\s*(?:[<>!]=?|=)\s*\d+|true\b|1\b(?=\s*(?:--|#|\/\*|$)))|['"]\s*\b(?:or|and)\b\s+['"]?\w*['"]?\s*(?:[<>!]=?|=)\s*['"]?\w*['"]?)/i,
    checkCollapsed: true,
  },
  {
    label: 'sql_union_select',
    regex: /\bunion\b\s+(?:all\s+)?\bselect\b/i,
    checkCollapsed: true,
  },
  {
    label: 'sql_destructive_keyword',
    regex: /;\s*(?:drop|delete|insert|update|alter|exec)\b/i,
    checkCollapsed: true,
  },
];

const SQL_INLINE_COMMENT_REGEX = /--|\/\*|\*\//;
const SQL_SEARCH_CONTEXT_REGEX =
  /['";]|\b(?:select|union|from|where|drop|delete|insert|update|or|and)\b/i;

const SHELL_METACHAR_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'shell_semicolon', regex: /;/ },
  { label: 'shell_and_chain', regex: /&&/ },
  { label: 'shell_or_chain', regex: /\|\|/ },
  { label: 'shell_pipe', regex: /\|/ },
  { label: 'shell_background_amp', regex: /&/ },
  { label: 'shell_backtick', regex: /`/ },
  { label: 'shell_subshell', regex: /\$\(|\$\{/ },
  { label: 'shell_redirect', regex: /[<>]/ },
  { label: 'shell_newline', regex: /[\r\n]/ },
];

const SHELL_CMD_HINTS: Array<{ label: string; regex: RegExp }> = [
  { label: 'cmd_netcat_shell', regex: /\b(?:nc|ncat|bash|sh)\b/i },
  { label: 'cmd_recon', regex: /\b(?:id|whoami|uname|cat|ls)\b/i },
];

const TRAVERSAL_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'dot_dot_slash', regex: /\.\.[\\/]/ },
  { label: 'encoded_dot_dot', regex: /%2e%2e(?:%2f|%5c|\/|\\)/i },
  { label: 'sensitive_unix_path', regex: /\/(?:etc|proc|var|root)\//i },
  { label: 'path_separator_escape', regex: /[\\/]/ },
];

const BRUTE_WINDOW_MS = 10_000;
const DOS_WINDOW_MS = 5_000;
const HEAVY_ITERATIONS_THRESHOLD = 50_000;
const DOS_BURST_THRESHOLD = 5;

const bruteForceWindows = new Map<string, number[]>();
const dosWindows = new Map<string, number[]>();

export function getL7RuleCatalog(): L7RuleDefinition[] {
  return L7_RULE_CATALOG.map((r) => ({ ...r }));
}

export function resetL7RuleTrackers(): void {
  bruteForceWindows.clear();
  dosWindows.clear();
}

export interface NormalizedL7Input {
  raw: string;
  decoded: string;
  collapsed: string;
  decodeDepth: number;
  hasNullByte: boolean;
}

// Chuẩn hóa input qua multi-pass URL decoding (chống double/triple encoding),
// phát hiện NUL byte và thu gọn SQL block comment để chống bypass.
export function normalizeInputForL7(
  value: string,
  options?: { decodePlusAsSpace?: boolean; maxDepth?: number },
): NormalizedL7Input {
  const raw = String(value ?? '');
  const maxDepth = options?.maxDepth ?? 3;
  const decodePlusAsSpace = options?.decodePlusAsSpace ?? false;

  let current = decodePlusAsSpace ? raw.replace(/\+/g, ' ') : raw;
  let decodeDepth = 0;

  for (let pass = 0; pass < maxDepth; pass += 1) {
    let next = current;
    try {
      next = decodeURIComponent(current);
    } catch {
      // Fallback: decode từng chuỗi %XX hợp lệ nếu payload cố tình chèn % lỗi
      next = current.replace(/%[0-9a-fA-F]{2}/g, (hex) => {
        try {
          return decodeURIComponent(hex);
        } catch {
          return hex;
        }
      });
    }
    if (decodePlusAsSpace && next !== current) {
      next = next.replace(/\+/g, ' ');
    }
    if (next === current) {
      break;
    }
    current = next;
    decodeDepth += 1;
  }

  const hasNullByte = current.includes('\0') || /%00/i.test(raw);
  const decoded = current.replace(/\0/g, '');
  const collapsed = decoded
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  return {
    raw,
    decoded,
    collapsed,
    decodeDepth,
    hasNullByte,
  };
}

function safeDecode(value: string): string {
  return normalizeInputForL7(value, { decodePlusAsSpace: true }).decoded;
}

function truncatePayload(value: string, maxLen = 180): string {
  if (value.length <= maxLen) return value;
  return `${value.slice(0, maxLen)}...`;
}

function recordWindowEvent(
  store: Map<string, number[]>,
  ip: string,
  nowMs: number,
  windowMs: number,
): { count: number; rateRps: number } {
  const prev = store.get(ip) || [];
  const active = prev.filter((ts) => nowMs - ts <= windowMs);
  active.push(nowMs);
  store.set(ip, active);

  const count = active.length;
  const elapsedSec =
    count > 1
      ? Math.max((nowMs - active[0]) / 1000, 0.25)
      : Math.max(windowMs / 1000, 1);
  const rateRps = Math.round((count / elapsedSec) * 100) / 100;
  return { count, rateRps };
}

function findRuleDef(ruleId: string): L7RuleDefinition {
  const found = L7_RULE_CATALOG.find((r) => r.rule_id === ruleId);
  if (!found) {
    throw new Error(`Unknown L7 rule ID: ${ruleId}`);
  }
  return found;
}

export function evaluateL7Rules(input: L7EvaluationInput): L7EvaluationResult {
  const nowMs = input.nowMs ?? Date.now();
  const endpoint = input.endpoint || '';
  const decodedEndpoint = safeDecode(endpoint);
  const query = input.query || {};
  const body = input.body || {};
  const statusCode = input.statusCode;

  const queryStr = JSON.stringify(query);
  const bodyStr = JSON.stringify(body);

  // 1. L7-SQLI-001: SQL Injection (ưu tiên kiểm tra trước Brute Force trên /auth/login)
  const isProductCatalogRoute = endpoint.includes('/products');
  const sqliCandidates: Array<{
    field: string;
    normalized: NormalizedL7Input;
    isProductSearch: boolean;
  }> = [];
  if (typeof body.username === 'string') {
    sqliCandidates.push({
      field: 'username',
      normalized: normalizeInputForL7(body.username, {
        decodePlusAsSpace: false,
      }),
      isProductSearch: false,
    });
  }
  if (typeof body.password === 'string') {
    sqliCandidates.push({
      field: 'password',
      normalized: normalizeInputForL7(body.password, {
        decodePlusAsSpace: false,
      }),
      isProductSearch: false,
    });
  }
  for (const [k, v] of Object.entries(query)) {
    if (typeof v === 'string') {
      sqliCandidates.push({
        field: `query.${k}`,
        normalized: normalizeInputForL7(v, { decodePlusAsSpace: true }),
        isProductSearch: isProductCatalogRoute && k === 'search',
      });
    }
  }

  const sqliMatchedPatterns = new Set<string>();
  const sqliOffendingParts: string[] = [];

  for (const cand of sqliCandidates) {
    const { decoded, collapsed, decodeDepth, hasNullByte } = cand.normalized;
    let matched = false;
    for (const p of SQLI_PATTERNS) {
      if (
        p.regex.test(decoded) ||
        (p.checkCollapsed && p.regex.test(collapsed))
      ) {
        sqliMatchedPatterns.add(p.label);
        matched = true;
      }
    }
    if (SQL_INLINE_COMMENT_REGEX.test(decoded)) {
      if (!cand.isProductSearch || SQL_SEARCH_CONTEXT_REGEX.test(decoded)) {
        sqliMatchedPatterns.add('sql_inline_comment');
        matched = true;
      }
    }
    if (
      endpoint.includes('/auth/login') &&
      cand.field === 'username' &&
      decoded.includes("'")
    ) {
      sqliMatchedPatterns.add('sql_single_quote');
      matched = true;
    }
    if (matched) {
      if (decodeDepth >= 2) {
        sqliMatchedPatterns.add('encoding_bypass_detected');
      }
      if (hasNullByte) {
        sqliMatchedPatterns.add('null_byte_injection');
      }
      sqliOffendingParts.push(`${cand.field}="${decoded}"`);
    }
  }

  if (sqliMatchedPatterns.size > 0) {
    const def = findRuleDef('L7-SQLI-001');
    const defenseAction =
      statusCode === 429
        ? 'rate_limited'
        : statusCode >= 400
          ? 'sanitized'
          : 'allowed';
    return {
      is_suspicious: true,
      attack_tag: 'SQL_INJECTION',
      defense_action: defenseAction,
      rule_match: {
        rule_id: def.rule_id,
        rule_name: def.rule_name,
        layer: def.layer,
        category: def.category,
        severity: 'CRITICAL',
        client_ip: input.clientIp,
        endpoint,
        matched_patterns: Array.from(sqliMatchedPatterns),
        offending_payload: truncatePayload(
          sqliOffendingParts.join(', ') || bodyStr,
        ),
        threshold: def.threshold,
        observed_value: sqliMatchedPatterns.size,
      },
    };
  }

  // 2. L7-CMDI-001: OS Command Injection trên /system/network-ping
  if (endpoint.includes('/system/network-ping')) {
    const rawHostParam =
      typeof query.host === 'string'
        ? query.host
        : endpoint.split('host=')[1]?.split('&')[0] || '';
    const hostNorm = normalizeInputForL7(rawHostParam, {
      decodePlusAsSpace: true,
    });
    const hostRaw = hostNorm.decoded;
    const cmdPatterns = new Set<string>();
    for (const p of SHELL_METACHAR_PATTERNS) {
      if (p.regex.test(hostRaw)) {
        cmdPatterns.add(p.label);
      }
    }
    if (cmdPatterns.size > 0) {
      if (hostNorm.decodeDepth >= 2) {
        cmdPatterns.add('encoding_bypass_detected');
      }
      if (hostNorm.hasNullByte) {
        cmdPatterns.add('null_byte_injection');
      }
      for (const h of SHELL_CMD_HINTS) {
        if (h.regex.test(hostRaw)) {
          cmdPatterns.add(h.label);
        }
      }
      const def = findRuleDef('L7-CMDI-001');
      return {
        is_suspicious: true,
        attack_tag: 'COMMAND_INJECTION',
        defense_action:
          statusCode === 429
            ? 'rate_limited'
            : statusCode >= 400
              ? 'blocked'
              : 'allowed',
        rule_match: {
          rule_id: def.rule_id,
          rule_name: def.rule_name,
          layer: def.layer,
          category: def.category,
          severity: 'CRITICAL',
          client_ip: input.clientIp,
          endpoint,
          matched_patterns: Array.from(cmdPatterns),
          offending_payload: truncatePayload(`host="${hostRaw}"`),
          threshold: def.threshold,
          observed_value: cmdPatterns.size,
        },
      };
    }
  }

  // 3. L7-TRAV-001: Path Traversal trên /files/download
  if (endpoint.includes('/files/download')) {
    const rawName =
      typeof query.name === 'string'
        ? query.name
        : endpoint.split('name=')[1]?.split('&')[0] || '';
    const nameNorm = normalizeInputForL7(rawName, {
      decodePlusAsSpace: false,
    });
    const decodedName = nameNorm.decoded;
    const travPatterns = new Set<string>();
    for (const p of TRAVERSAL_PATTERNS) {
      if (p.regex.test(rawName) || p.regex.test(decodedName)) {
        travPatterns.add(p.label);
      }
    }
    if (travPatterns.size > 0) {
      if (nameNorm.decodeDepth >= 2) {
        travPatterns.add('encoding_bypass_detected');
      }
      if (nameNorm.hasNullByte) {
        travPatterns.add('null_byte_injection');
      }
      const def = findRuleDef('L7-TRAV-001');
      return {
        is_suspicious: true,
        attack_tag: 'PATH_TRAVERSAL',
        defense_action:
          statusCode === 429
            ? 'rate_limited'
            : statusCode >= 400
              ? 'blocked'
              : 'allowed',
        rule_match: {
          rule_id: def.rule_id,
          rule_name: def.rule_name,
          layer: def.layer,
          category: def.category,
          severity: 'HIGH',
          client_ip: input.clientIp,
          endpoint,
          matched_patterns: Array.from(travPatterns),
          offending_payload: truncatePayload(`name="${decodedName}"`),
          threshold: def.threshold,
          observed_value: travPatterns.size,
        },
      };
    }
  }

  // 4. L7-EXFIL-001: Confidential Document Exfiltration (/api/documents/5/download)
  const securityWarning = String(
    input.responseHeaders?.['x-security-warning'] || '',
  );
  const errorShield = String(input.errorBody?.shield || '');
  const isConfidentialEndpoint =
    /\/api\/documents\/5\/download(?:\?|$)/.test(endpoint) ||
    securityWarning.includes('Confidential') ||
    errorShield === 'L3_CONFIDENTIAL_POLICY_ACTIVE';

  if (isConfidentialEndpoint) {
    const def = findRuleDef('L7-EXFIL-001');
    const patterns = ['confidential_document_access'];
    if (securityWarning.includes('Confidential')) {
      patterns.push('confidential_data_exfiltrated');
    }
    if (errorShield === 'L3_CONFIDENTIAL_POLICY_ACTIVE') {
      patterns.push('l3_confidential_policy_enforced');
    }
    return {
      is_suspicious: true,
      attack_tag: 'DATA_EXFILTRATION',
      defense_action:
        statusCode === 429
          ? 'rate_limited'
          : statusCode >= 400
            ? 'blocked'
            : 'allowed',
      rule_match: {
        rule_id: def.rule_id,
        rule_name: def.rule_name,
        layer: def.layer,
        category: def.category,
        severity: 'CRITICAL',
        client_ip: input.clientIp,
        endpoint,
        matched_patterns: patterns,
        offending_payload: truncatePayload(`endpoint="${endpoint}"`),
        threshold: def.threshold,
        observed_value: 1,
      },
    };
  }

  // 5. L7-DOS-001: Heavy CPU DoS trên /reports/
  if (endpoint.includes('/reports/')) {
    const rawIterInput =
      query.iterations !== undefined
        ? query.iterations
        : body.iterations !== undefined
          ? body.iterations
          : undefined;
    const hasIterationsParam =
      rawIterInput !== undefined ||
      queryStr.includes('iterations') ||
      bodyStr.includes('iterations');
    const rawIter =
      rawIterInput !== undefined
        ? parseHeavyIterations(rawIterInput, NaN)
        : NaN;
    const stats = recordWindowEvent(
      dosWindows,
      input.clientIp,
      nowMs,
      DOS_WINDOW_MS,
    );

    const dosPatterns: string[] = [];
    if (!Number.isNaN(rawIter) && rawIter >= HEAVY_ITERATIONS_THRESHOLD) {
      dosPatterns.push(`heavy_cpu_iterations>=${HEAVY_ITERATIONS_THRESHOLD}`);
    } else if (hasIterationsParam) {
      dosPatterns.push('heavy_cpu_iterations_param');
    }
    if (stats.count >= DOS_BURST_THRESHOLD) {
      dosPatterns.push(`report_burst>=${DOS_BURST_THRESHOLD}_in_5s`);
    }
    if (statusCode === 429) {
      dosPatterns.push('http_429_rate_limited');
    }
    if (statusCode === 503 && errorShield === 'L3_HEAVY_LOAD_SHED') {
      dosPatterns.push('heavy_load_shed_503');
    }

    if (dosPatterns.length > 0) {
      const def = findRuleDef('L7-DOS-001');
      const isLoadShed =
        statusCode === 503 && errorShield === 'L3_HEAVY_LOAD_SHED';
      return {
        is_suspicious: true,
        attack_tag: 'HEAVY_DOS',
        defense_action:
          statusCode === 429 || isLoadShed ? 'rate_limited' : 'allowed',
        rule_match: {
          rule_id: def.rule_id,
          rule_name: def.rule_name,
          layer: def.layer,
          category: def.category,
          severity:
            statusCode === 429 || isLoadShed || stats.count >= DOS_BURST_THRESHOLD
              ? 'CRITICAL'
              : 'HIGH',
          client_ip: input.clientIp,
          endpoint,
          matched_patterns: dosPatterns,
          offending_payload: truncatePayload(
            !Number.isNaN(rawIter)
              ? `iterations=${rawIter} (${stats.count} reqs @ ${stats.rateRps} req/s)`
              : `${endpoint} (${stats.count} reqs @ ${stats.rateRps} req/s)`,
          ),
          threshold: def.threshold,
          observed_value: !Number.isNaN(rawIter) ? rawIter : stats.count,
          rate_rps: stats.rateRps,
          attempts_count: stats.count,
        },
      };
    }
  }

  // 6. L7-BRUTE-001: Credential Brute-Force & Rate Limit Abuse
  if (
    (endpoint.includes('/auth/login') &&
      (statusCode === 401 || statusCode === 429)) ||
    statusCode === 429
  ) {
    const stats = recordWindowEvent(
      bruteForceWindows,
      input.clientIp,
      nowMs,
      BRUTE_WINDOW_MS,
    );
    const def = findRuleDef('L7-BRUTE-001');
    const patterns: string[] = [];
    if (endpoint.includes('/auth/login') && statusCode === 401) {
      patterns.push('auth_login_failed_401');
    }
    if (statusCode === 429) {
      patterns.push('http_429_rate_limited');
    }
    if (stats.count >= 3) {
      patterns.push('repeated_attempts_window_10s');
    }

    const userTarget =
      typeof body.username === 'string' ? body.username : 'unknown';

    return {
      is_suspicious: true,
      attack_tag: 'BRUTE_FORCE',
      defense_action: statusCode === 429 ? 'rate_limited' : 'monitored',
      rule_match: {
        rule_id: def.rule_id,
        rule_name: def.rule_name,
        layer: def.layer,
        category: def.category,
        severity:
          statusCode === 429 || stats.count >= 3 ? 'CRITICAL' : 'HIGH',
        client_ip: input.clientIp,
        endpoint,
        matched_patterns: patterns,
        offending_payload: truncatePayload(
          endpoint.includes('/auth/login')
            ? `username="${userTarget}" (${stats.count} failed attempts @ ${stats.rateRps} req/s)`
            : `endpoint="${endpoint}" (${stats.count} reqs @ ${stats.rateRps} req/s)`,
        ),
        threshold: def.threshold,
        observed_value: stats.count,
        rate_rps: stats.rateRps,
        attempts_count: stats.count,
      },
    };
  }

  return {
    is_suspicious: false,
    defense_action: 'allowed',
  };
}
