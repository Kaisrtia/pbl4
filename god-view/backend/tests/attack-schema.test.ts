import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import Ajv from 'ajv';
import type { AttackEvent } from '../../../shared/schemas/attack-event';

const schema = JSON.parse(readFileSync('../../shared/schemas/attacker-event.schema.json', 'utf8'));
const validate = new Ajv({ strict: false }).compile(schema);

test('all four active scenarios (S1, S2, S3, S5) use the v1 worker envelope and S4/S6 are rejected', () => {
  const scenarios: AttackEvent['scenario'][] = ['S1', 'S2', 'S3', 'S5'];
  const run_id = 'ca773d64-6100-429c-9902-66b93eb8f272';
  for (const scenario of scenarios) {
    const event: AttackEvent = {
      scenario, schema_version: '1.0', execution_mode: 'real', event_type: 'WORKER_EVENT',
      run_id, event_id: 'schema-test',
      source_node: 'ATTACKER', source_ip: '192.0.2.1', target_ip: '192.0.2.2',
      timestamp: '2026-01-01T00:00:00Z', payload: { type: 'ready', run_id, scenario },
    };
    assert.equal(validate(event), true);
    assert.equal(validate({ ...event, execution_mode: 'simulated' }), scenario === 'S5');
    assert.equal(validate({ ...event, payload: { type: 'ready', scenario } }), false);
    assert.equal(validate({ ...event, scenario: 'S4' }), false);
    assert.equal(validate({ ...event, scenario: 'S6' }), false);
    assert.equal(validate({ ...event, scenario: 'S7' }), false);
  }
});
