import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

function loadConsole() {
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
  return { context, fields };
}

test('agent names and action arguments remain text after a console refresh', () => {
  const { context, fields } = loadConsole();
  context.agent = { hostname: '<lab-node>', agent_id: 'node "A" & B', revoked: false };
  vm.runInContext('state.agents = [agent]; renderAgentsTable()', context);
  const html = fields.get('agentsBody').innerHTML;
  assert.ok(html.includes('&lt;lab-node&gt;'));
  assert.ok(!html.includes('<lab-node>'));
  assert.ok(html.includes('data-click="removeAgent"'));
  assert.ok(html.includes('node &quot;A&quot; &amp; B'));
  assert.doesNotMatch(html, /\son(?:click|change)\s*=/i);
});

test('every control in the shipped page has an action in the console', () => {
  const html = readFileSync(new URL('../../crates/rhel-server/web/index.html', import.meta.url), 'utf8');
  const { context } = loadConsole();
  const actions = vm.runInContext('consoleActions', context);
  for (const [, name] of html.matchAll(/data-(?:click|change|enter|input)="([^"]+)"/g)) {
    assert.equal(typeof actions.get(name), 'function', name);
  }
});

test('sorting and filtering repositories keep the full source list for the next refresh', () => {
  const { context, fields } = loadConsole();
  vm.runInContext(`
    state.repoSources = [{repo_id: 'rhel10'}, {repo_id: 'rhel8'}];
    listFilters.set('repoSourcesBody', { query: 'rhel', order: 'asc' });
    renderRepoList();
  `, context);
  const rows = fields.get('repoSourcesBody');
  assert.ok(rows.innerHTML.indexOf('<strong>rhel8') < rows.innerHTML.indexOf('<strong>rhel10'));
  vm.runInContext("listFilters.set('repoSourcesBody', { query: 'absent' }); renderRepoList()", context);
  assert.match(rows.innerHTML, /검색 조건/);
  vm.runInContext("listFilters.clear(); renderRepoList()", context);
  assert.ok(rows.innerHTML.indexOf('<strong>rhel10') < rows.innerHTML.indexOf('<strong>rhel8'));
});

test('shipped index.html has unique DOM ids and balanced section tags', () => {
  const html = readFileSync(new URL('../../crates/rhel-server/web/index.html', import.meta.url), 'utf8');
  const seen = new Set();
  for (const [, id] of html.matchAll(/\sid="([^"]+)"/g)) {
    assert.ok(!seen.has(id), `duplicate id: ${id}`);
    seen.add(id);
  }
  const opens = (html.match(/<section\b/g) || []).length;
  const closes = (html.match(/<\/section>/g) || []).length;
  assert.equal(opens, closes, `unbalanced <section> tags: ${opens} open vs ${closes} close`);
});

test('blast-radius view renders backend impacted packages array', async () => {
  const fields = new Map();
  const document = {
    querySelectorAll: () => [],
    addEventListener() {},
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, { addEventListener() {}, value: '' });
      return fields.get(id);
    }
  };
  const fetch = async (url) => {
    if (url.startsWith('/api/v1/secdb/blast-radius')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          total_impacted: 2,
          impacted: [{ name: 'curl', depth: 1 }, { name: 'nginx', depth: 2 }]
        })
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };
  const context = vm.createContext({ document, fetch });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  document.getElementById('secdbBlastPkg').value = 'openssl-libs';
  await vm.runInContext('queryRepoBlastRadius()', context);
  const html = fields.get('impactPanel').innerHTML;
  assert.ok(html.includes('curl (d=1)'));
  assert.ok(html.includes('nginx (d=2)'));
});

test('package detail and candidates format build_time in UTC', () => {
  const { context, fields } = loadConsole();
  vm.runInContext(`
    const d = {
      name: 'openssl-libs',
      repo_id: 'rhel-9.4-baseos-x86_64',
      evr: '1:3.0.7-28.el9_4',
      arch: 'x86_64',
      size_bytes: 2048000,
      build_time: 1710000000,
      build_time_iso: '2024-03-09T16:00:00Z',
      direct_dependencies: [],
      reverse_dependents: [],
      available_versions: []
    };
    const box = byId('pkgDetailCard');
    renderPackageDetail(box, d, 'pkgDetailCard', '9.4');
    renderStandaloneCandidates([d], '후보 1건');
  `, context);
  const detailHtml = fields.get('pkgDetailCard').innerHTML;
  assert.match(detailHtml, /빌드 일시:\s*<span class="mono">2024-03-09 16:00 UTC<\/span>/);
  const candHtml = fields.get('standaloneCandidates').innerHTML;
  assert.ok(candHtml.includes('빌드 일시 2024-03-09 16:00 UTC'));
});

test('graph fullscreen control and CSS state exist cleanly', () => {
  const html = readFileSync(new URL('../../crates/rhel-server/web/index.html', import.meta.url), 'utf8');
  assert.ok(html.includes('id="graphCard"'));
  assert.ok(html.includes('id="graphFullscreen"'));
  assert.ok(html.includes('.graph-card-fullscreen'));
});

test('bootstrap enrollment generates copyable 1-line curl|sh command without XSS', async () => {
  const fields = new Map();
  const document = {
    querySelectorAll: () => [],
    addEventListener() {},
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, { addEventListener() {}, value: '', style: {} });
      return fields.get(id);
    }
  };
  let copied = '';
  const fetch = async (url) => {
    if (url === '/api/v1/tokens/enrollment') {
      return {
        ok: true,
        status: 201,
        json: async () => ({
          enrollment_token: 'rhel_enroll_test123',
          default_admin: 'ops',
          expires_at: 9999999999,
          max_uses: 10
        })
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };
  const context = vm.createContext({
    document,
    fetch,
    window: {},
    clearTimeout() {},
    setTimeout() {},
    location: { origin: 'http://10.0.0.5:18095' },
    navigator: { clipboard: { writeText: async (text) => { copied = text; } } }
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  document.getElementById('enrollLabel').value = 'prod-wave';
  document.getElementById('enrollOwner').value = 'qa';
  document.getElementById('enrollTags').value = 'prod,gpu';
  await vm.runInContext('issueEnrollmentToken()', context);
  const cmd = fields.get('bootstrapCmdCode').textContent;
  assert.equal(
    cmd,
    'curl -fsSL http://10.0.0.5:18095/install.sh | RHEL_TOKEN=rhel_enroll_test123 sh -s - --server http://10.0.0.5:18095 --tags prod,gpu --owner qa'
  );
  assert.equal(fields.get('bootstrapCmdBox').style.display, 'block');
  await vm.runInContext('copyBootstrapCommand()', context);
  assert.equal(copied, cmd);
});

test('Fleet CVE view renders safely via textContent without XSS and triggers remediation/exceptions', async () => {
  const fields = new Map();
  let innerHtmlSets = 0;
  function makeStubEl(tag) {
    const node = {
      tagName: tag.toUpperCase(),
      children: [],
      dataset: {},
      style: {},
      _text: '',
      className: '',
      colSpan: 1,
      addEventListener() {},
      appendChild(child) {
        if (child) this.children.push(child);
        return child;
      },
      append(...kids) {
        for (const k of kids) this.appendChild(k);
      },
      replaceChildren(...kids) {
        this.children = [];
        for (const k of kids) this.appendChild(k);
      }
    };
    Object.defineProperty(node, 'textContent', {
      get() {
        return this._text + this.children.map(c => c.textContent || '').join(' ');
      },
      set(val) {
        this._text = String(val);
      }
    });
    Object.defineProperty(node, 'innerHTML', {
      get() {
        return '';
      },
      set() {
        innerHtmlSets += 1;
      }
    });
    return node;
  }
  const document = {
    querySelectorAll: () => [],
    addEventListener() {},
    createElement: (tag) => makeStubEl(tag),
    createTextNode: (txt) => ({ textContent: String(txt), children: [] }),
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeStubEl('div'));
      return fields.get(id);
    }
  };
  const calls = [];
  const fetch = async (url, opts = {}) => {
    calls.push({ url, method: opts.method || 'GET', body: opts.body || null });
    if (url.startsWith('/api/v1/vulns/fleet')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          total_cves: 1,
          active_cves: 1,
          excepted_cves: 0,
          kev_cves: 1,
          track_a_cves: 1,
          track_b_cves: 0,
          affected_hosts_total: 1,
          intel_kev_count: 1500,
          intel_epss_count: 250000,
          items: [{
            cve_id: '<img src=x onerror=alert(1)>',
            advisory_id: 'RHSA-2024:5529<script>',
            severity: 'Critical',
            max_cvss: 9.8,
            max_epss: 0.91,
            has_kev: true,
            risk_score: 98.1,
            track: 'A',
            pending_reboot: false,
            in_memory_loaded: true,
            excepted: false,
            affected_hosts_count: 1,
            packages: ['curl-minimal" onclick="evil()'],
            affected_hosts: [{
              agent_id: 'agt-000001',
              hostname: '<script>host</script>',
              package_name: 'curl-minimal',
              track: 'A',
              excepted: false
            }]
          }]
        })
      };
    }
    if (url === '/api/v1/vulns/exceptions' && (!opts.method || opts.method === 'GET')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          count: 1,
          active_count: 1,
          items: [{
            exception_id: 'exc-000001',
            cve_id: 'CVE-2024-9999',
            agent_id: '',
            package_name: 'zlib',
            decision: 'accept_risk',
            reason: '<script>alert(3)</script>',
            expires_at: 1900000000,
            revoked: false,
            active: true,
            expired: false
          }]
        })
      };
    }
    if (url === '/api/v1/vulns/remediate' && opts.method === 'POST') {
      return { ok: true, status: 201, json: async () => ({ ok: true, job_id: 'njob-000001' }) };
    }
    if (url === '/api/v1/vulns/exceptions' && opts.method === 'POST') {
      return { ok: true, status: 201, json: async () => ({ exception_id: 'exc-000002' }) };
    }
    if (url.startsWith('/api/v1/vulns/exceptions/') && opts.method === 'DELETE') {
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };
  const context = vm.createContext({
    document,
    fetch,
    URLSearchParams,
    clearTimeout() {},
    setTimeout() {},
    window: {}
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);

  await vm.runInContext('loadFleetCves()', context);
  assert.equal(innerHtmlSets, 0, 'Fleet CVE and exception renderers must never assign innerHTML');
  const fleetText = fields.get('fleetCveBody').textContent;
  assert.ok(fleetText.includes('<img src=x onerror=alert(1)>'));
  assert.ok(fleetText.includes('<script>host</script>'));
  assert.equal(fields.get('fleetKevCves').textContent, '1');
  const excText = fields.get('fleetExceptionsBody').textContent;
  assert.ok(excText.includes('<script>alert(3)</script>'));

  await vm.runInContext('remediateFleetCve("agt-000001", "CVE-2024-2398", "RHSA-2024:5529", ["curl-minimal"])', context);
  const remCall = calls.find(c => c.url === '/api/v1/vulns/remediate');
  assert.ok(remCall);
  assert.equal(JSON.parse(remCall.body).agent_id, 'agt-000001');
  assert.equal(JSON.parse(remCall.body).cve_id, 'CVE-2024-2398');

  document.getElementById('fleetExcCve').value = 'CVE-2024-1234';
  document.getElementById('fleetExcReason').value = 'accepted temporarily';
  await vm.runInContext('createFleetException()', context);
  assert.ok(calls.some(c => c.url === '/api/v1/vulns/exceptions' && c.method === 'POST'));

  await vm.runInContext('revokeFleetException("exc-000001")', context);
  assert.ok(calls.some(c => c.url === '/api/v1/vulns/exceptions/exc-000001' && c.method === 'DELETE'));
});

test('Node Ops deployment panel submits signed streaming jobs and renders logs without XSS', async () => {
  let innerHtmlSets = 0;
  function makeNode(tag = 'div', trackInnerHtml = true) {
    const children = [];
    const node = {
      tagName: tag.toUpperCase(),
      value: '',
      className: '',
      colSpan: 1,
      style: {},
      dataset: {},
      children,
      appendChild(child) { children.push(child); return child; },
      append(...nodes) { children.push(...nodes); },
      add(opt) { children.push(opt); },
      addEventListener() {},
      get textContent() {
        return (this._text || '') + children.map(c => c.textContent || '').join('');
      },
      set textContent(v) {
        this._text = String(v);
        children.length = 0;
      },
      set innerHTML(_v) {
        if (trackInnerHtml) innerHtmlSets += 1;
      }
    };
    return node;
  }

  const fields = new Map();
  const ids = [
    'nodeOpsAgentSelect', 'nodeOpsActionSelect', 'nodeOpsReleasever', 'nodeOpsReleaseverWrap',
    'nodeOpsPkgFields', 'nodeOpsPackagesWrap', 'nodeOpsReposWrap', 'nodeOpsConfigFields',
    'nodeOpsPackages', 'nodeOpsRepos', 'nodeOpsReason', 'nodeOpsSubmitStatus',
    'nodeOpsJobsBody', 'nodeOpsCacheBadge', 'nodeOpsLogDetail', 'toast', 'tokenBadge',
    'hostSelect', 'scanFileInput'
  ];
  for (const id of ids) fields.set(id, makeNode('div', id.startsWith('nodeOps')));
  fields.get('nodeOpsAgentSelect').value = 'agt-ubi92-test-node-1';
  fields.get('nodeOpsActionSelect').value = 'pkg_upgrade';
  fields.get('nodeOpsPackages').value = 'curl-minimal';
  fields.get('nodeOpsRepos').value = 'rhel-9.2-eus-baseos-x86_64';
  fields.get('nodeOpsReason').value = 'security patch';

  const document = {
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeNode('div', id.startsWith('nodeOps')));
      return fields.get(id);
    },
    createElement(tag) { return makeNode(tag, true); },
    querySelectorAll() { return []; },
    addEventListener() {}
  };
  const calls = [];
  const fetch = async (url, options = {}) => {
    calls.push({ url, method: options.method || 'GET', body: options.body || '' });
    if (url.startsWith('/api/v1/node-ops/agents/agt-ubi92-test-node-1/jobs') && options.method === 'POST') {
      return { ok: true, status: 201, async json() { return { job_id: 'njob-000042', status: 'queued' }; } };
    }
    if (url.startsWith('/api/v1/node-ops/jobs?')) {
      return {
        ok: true, status: 200,
        async json() {
          return {
            jobs: [{
              job_id: 'njob-000042',
              agent_id: 'agt-ubi92-test-node-1',
              action_kind: 'pkg_upgrade',
              status: 'completed',
              bytes_streamed: 363438,
              tx_id: 3
            }]
          };
        }
      };
    }
    if (url === '/api/v1/node-ops/cache/stats') {
      return { ok: true, status: 200, async json() { return { cache_entries: 5, cache_bytes: 1048576, cache_hits: 2 }; } };
    }
    if (url === '/api/v1/node-ops/jobs/njob-000042') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            job: {
              job_id: 'njob-000042',
              agent_id: 'agt-ubi92-test-node-1',
              action_kind: 'pkg_upgrade',
              status: 'completed',
              actor: 'web:admin',
              reason: '<script>xss</script>',
              bytes_streamed: 363438,
              tx_id: 3,
              plan_sha256: 'abcdef0123456789'
            }
          };
        }
      };
    }
    if (url === '/api/v1/node-ops/jobs/njob-000042/logs') {
      return {
        ok: true, status: 200,
        async json() {
          return { logs: [{ phase: 'apply', stream: 'stdout', message: 'Upgraded <img src=x onerror=alert(1)>' }] };
        }
      };
    }
    return { ok: true, status: 200, async json() { return {}; } };
  };

  const context = vm.createContext({
    document,
    fetch,
    Option: function(text, value) { return { text, value }; },
    TextEncoder,
    btoa,
    URLSearchParams,
    clearTimeout() {},
    setTimeout() {},
    window: {}
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);
  innerHtmlSets = 0;

  await vm.runInContext('submitNodeOpsJob()', context);
  assert.equal(innerHtmlSets, 0, 'Node Ops renderers must never assign innerHTML');
  const postCall = calls.find(c => c.url === '/api/v1/node-ops/agents/agt-ubi92-test-node-1/jobs' && c.method === 'POST');
  assert.ok(postCall, 'expected POST to node-ops jobs endpoint');
  assert.deepEqual(JSON.parse(postCall.body).packages, ['curl-minimal']);
  assert.ok(fields.get('nodeOpsJobsBody').textContent.includes('njob-000042'));
  assert.ok(fields.get('nodeOpsLogDetail').textContent.includes('<script>xss</script>'));
  assert.ok(fields.get('nodeOpsLogDetail').textContent.includes('<img src=x onerror=alert(1)>'));
});

test('Patch planner approval queue renders safely without innerHTML and triggers policy/eval/approve/reject', async () => {
  let innerHtmlSets = 0;
  function makeStubEl(tag = 'div', trackInnerHtml = true) {
    const children = [];
    const node = {
      tagName: tag.toUpperCase(),
      value: '',
      checked: false,
      className: '',
      colSpan: 1,
      style: {},
      dataset: {},
      children,
      appendChild(child) {
        if (child) children.push(child);
        return child;
      },
      append(...kids) {
        for (const k of kids) this.appendChild(k);
      },
      replaceChildren(...kids) {
        children.length = 0;
        for (const k of kids) this.appendChild(k);
      },
      addEventListener() {},
      get textContent() {
        return (this._text || '') + children.map(c => c.textContent || '').join(' ');
      },
      set textContent(v) {
        this._text = String(v);
        children.length = 0;
      },
      set innerHTML(_v) {
        if (trackInnerHtml) innerHtmlSets += 1;
      }
    };
    return node;
  }

  const fields = new Map();
  const plannerIds = [
    'plannerAutoPatchEnabled', 'plannerMaxFreshnessSecs', 'plannerStatusFilter',
    'plannerMirrorBadge', 'plannerEvalStatus', 'plannerProposalsBody',
    'nodeOpsJobsBody', 'nodeOpsCacheBadge', 'nodeOpsLogDetail', 'toast', 'tokenBadge'
  ];
  for (const id of plannerIds) fields.set(id, makeStubEl('div', id.startsWith('planner')));
  fields.get('plannerAutoPatchEnabled').checked = true;
  fields.get('plannerMaxFreshnessSecs').value = '3600';

  const document = {
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeStubEl('div', id.startsWith('planner')));
      return fields.get(id);
    },
    createElement: (tag) => makeStubEl(tag, true),
    createTextNode: (txt) => ({ textContent: String(txt), children: [] }),
    querySelectorAll: () => [],
    addEventListener() {}
  };

  const calls = [];
  const fetch = async (url, options = {}) => {
    calls.push({ url, method: options.method || 'GET', body: options.body || '' });
    if (url === '/api/v1/planner/policies' && (!options.method || options.method === 'GET')) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            global: {
              scope_key: 'global',
              auto_patch_enabled: false,
              max_scan_freshness_secs: 86400
            }
          };
        }
      };
    }
    if (url === '/api/v1/planner/policies/global' && options.method === 'PUT') {
      return {
        ok: true,
        status: 200,
        async json() {
          return { scope_key: 'global', auto_patch_enabled: true, max_scan_freshness_secs: 3600 };
        }
      };
    }
    if (url === '/api/v1/planner/evaluate' && options.method === 'POST') {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            evaluated_hosts: 2,
            proposals_created: 2,
            auto_dispatched_count: 1,
            pending_approval_count: 1
          };
        }
      };
    }
    if (url.startsWith('/api/v1/planner/proposals?')) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            mirror_signature: 'abcdef0123456789',
            proposals: [
              {
                proposal_id: 'prop-000001',
                agent_id: 'agt-gpu<script>alert(1)</script>',
                status: 'pending_approval',
                risk_tier: 'high_approval_required',
                risk_reasons: ['reboot_required', 'service_restart_required', 'stale_scan', 'gpu_driver_check'],
                affected_services: ['api.service<img src=x onerror=alert(2)>'],
                packages: ['kernel-core', 'curl-minimal'],
                estimated_bytes: 2097152,
                cve_ids: ['CVE-2024-5555'],
                gpu_compat_status: 'incompatible_blocked',
                gpu_compat_detail: 'missing <script>kmod-nvidia</script>',
                scan_age_secs: 90000
              },
              {
                proposal_id: 'prop-000002',
                agent_id: 'agt-low-01',
                status: 'auto_dispatched',
                risk_tier: 'low_auto',
                risk_reasons: [],
                affected_services: [],
                packages: ['jq'],
                estimated_bytes: 194560,
                cve_ids: ['CVE-2024-2398'],
                gpu_compat_status: 'not_applicable',
                dispatched_job_id: 'njob-000007',
                scan_age_secs: 15
              }
            ]
          };
        }
      };
    }
    if (url === '/api/v1/planner/proposals' && (!options.method || options.method === 'GET')) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            mirror_signature: 'abcdef0123456789',
            proposals: [
              {
                proposal_id: 'prop-000001',
                agent_id: 'agt-gpu<script>alert(1)</script>',
                status: 'pending_approval',
                risk_tier: 'high_approval_required',
                risk_reasons: ['reboot_required', 'service_restart_required', 'stale_scan', 'gpu_driver_check'],
                affected_services: ['api.service<img src=x onerror=alert(2)>'],
                packages: ['kernel-core', 'curl-minimal'],
                estimated_bytes: 2097152,
                cve_ids: ['CVE-2024-5555'],
                gpu_compat_status: 'incompatible_blocked',
                gpu_compat_detail: 'missing <script>kmod-nvidia</script>',
                scan_age_secs: 90000
              },
              {
                proposal_id: 'prop-000002',
                agent_id: 'agt-low-01',
                status: 'auto_dispatched',
                risk_tier: 'low_auto',
                risk_reasons: [],
                affected_services: [],
                packages: ['jq'],
                estimated_bytes: 194560,
                cve_ids: ['CVE-2024-2398'],
                gpu_compat_status: 'not_applicable',
                dispatched_job_id: 'njob-000007',
                scan_age_secs: 15
              }
            ]
          };
        }
      };
    }
    if (url === '/api/v1/planner/proposals/prop-000001/approve' && options.method === 'POST') {
      return { ok: true, status: 200, async json() { return { ok: true, job_id: 'njob-000008' }; } };
    }
    if (url === '/api/v1/planner/proposals/prop-000001/reject' && options.method === 'POST') {
      return { ok: true, status: 200, async json() { return { ok: true }; } };
    }
    if (url.startsWith('/api/v1/node-ops/')) {
      return { ok: true, status: 200, async json() { return { jobs: [], logs: [] }; } };
    }
    return { ok: true, status: 200, async json() { return {}; } };
  };

  const context = vm.createContext({
    document,
    fetch,
    URLSearchParams,
    clearTimeout() {},
    setTimeout() {},
    window: {}
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);
  innerHtmlSets = 0;

  await vm.runInContext('savePlannerPolicy()', context);
  const putCall = calls.find(c => c.url === '/api/v1/planner/policies/global' && c.method === 'PUT');
  assert.ok(putCall);
  assert.deepEqual(JSON.parse(putCall.body), { auto_patch_enabled: true, max_scan_freshness_secs: 3600 });

  await vm.runInContext('evaluatePatchPlanner()', context);
  assert.ok(calls.some(c => c.url === '/api/v1/planner/evaluate' && c.method === 'POST'));
  assert.equal(innerHtmlSets, 0, 'Planner renderers must never assign innerHTML');

  const bodyText = fields.get('plannerProposalsBody').textContent;
  assert.ok(bodyText.includes('prop-000001'));
  assert.ok(bodyText.includes('고위험 승인필요'));
  assert.ok(bodyText.includes('저위험 자동'));
  assert.ok(bodyText.includes('재부팅'));
  assert.ok(bodyText.includes('서비스 재시작'));
  assert.ok(bodyText.includes('오래된 스캔'));
  assert.ok(bodyText.includes('GPU 비호환 차단'));
  assert.ok(bodyText.includes('승인 및 스트림 실행'));
  assert.ok(bodyText.includes('거부'));
  assert.ok(bodyText.includes('agt-gpu<script>alert(1)</script>'));
  assert.ok(bodyText.includes('api.service<img src=x onerror=alert(2)>'));

  await vm.runInContext('approvePatchProposal("prop-000001")', context);
  assert.ok(calls.some(c => c.url === '/api/v1/planner/proposals/prop-000001/approve' && c.method === 'POST'));

  await vm.runInContext('rejectPatchProposal("prop-000001")', context);
  assert.ok(calls.some(c => c.url === '/api/v1/planner/proposals/prop-000001/reject' && c.method === 'POST'));
});
