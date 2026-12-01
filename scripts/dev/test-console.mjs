import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

test('agent names and action arguments remain text after a console refresh', () => {
  const fields = new Map();
  const document = {
    querySelectorAll: () => [],
    addEventListener() {},
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, { addEventListener() {}, value: '' });
      return fields.get(id);
    }
  };
  const context = vm.createContext({ document, fetch: () => new Promise(() => {}) });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  context.agent = { hostname: '<lab-node>', agent_id: 'node "A" & B', revoked: false };
  vm.runInContext('state.agents = [agent]; renderAgentsTable()', context);
  const html = fields.get('agentsBody').innerHTML;
  assert.ok(html.includes('&lt;lab-node&gt;'));
  assert.ok(!html.includes('<lab-node>'));
  assert.ok(html.includes('data-click="removeAgent"'));
  assert.ok(html.includes('node &quot;A&quot; &amp; B'));
  assert.doesNotMatch(html, /\son(?:click|change)\s*=/i);
});
