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
    if (url === '/api/v1/agents' || url.startsWith('/api/v1/agents?')) {
      return {
        ok: true, status: 200,
        async json() {
          return [{ agent_id: 'agt-ubi92-test-node-1', hostname: 'ubi92-test-node', os_version: '9.2', arch: 'x86_64', ip: '10.0.0.92', revoked: false }];
        }
      };
    }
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
              actor: 'web:admin',
              created_at: 1797330000,
              started_at: 1797330002,
              finished_at: 1797330007,
              reason: 'CVE-2024-2961 security patch',
              spec_json: {
                packages: ['curl-minimal', 'glibc', 'openssl-libs', 'zlib'],
                resolved_nevras: ['curl-minimal-7.76.1-23.el9_2.5.x86_64'],
                repos: ['rhel-9.2-eus-baseos-x86_64']
              },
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
  vm.runInContext(`state.agents = [{ agent_id: 'agt-ubi92-test-node-1', hostname: 'ubi92-test-node', os_version: '9.2', arch: 'x86_64', ip: '10.0.0.92' }];`, context);
  innerHtmlSets = 0;

  await vm.runInContext('submitNodeOpsJob()', context);
  assert.equal(innerHtmlSets, 0, 'Node Ops renderers must never assign innerHTML');
  const postCall = calls.find(c => c.url === '/api/v1/node-ops/agents/agt-ubi92-test-node-1/jobs' && c.method === 'POST');
  assert.ok(postCall, 'expected POST to node-ops jobs endpoint');
  assert.deepEqual(JSON.parse(postCall.body).packages, ['curl-minimal']);
  const jobsBody = fields.get('nodeOpsJobsBody');
  assert.ok(jobsBody.textContent.includes('njob-000042'));
  assert.ok(jobsBody.textContent.includes('ubi92-test-node (RHEL 9.2)'));
  assert.ok(jobsBody.textContent.includes('curl-minimal, glibc, openssl-libs 외 1개'));
  const firstRow = jobsBody.children[0];
  assert.ok(String(firstRow.children[0].title || '').includes('ubi92-test-node'));
  assert.ok(String(firstRow.children[0].title || '').includes('10.0.0.92'));
  assert.ok(String(firstRow.children[1].title || '').includes('요청 패키지 (4개): curl-minimal, glibc, openssl-libs, zlib'));
  assert.ok(String(firstRow.children[1].title || '').includes('rhel-9.2-eus-baseos-x86_64'));
  assert.ok(firstRow.children[2].textContent.includes('web:admin'), 'job row must show actor');
  assert.ok(firstRow.children[3].textContent.includes('소요 5초'), 'job row must show duration');
  assert.equal(jobsBody.children.length, 2, 'inspectNodeOpsJob must expand inline log row directly below the job row');
  assert.ok(jobsBody.children[1].textContent.includes('<script>xss</script>'));
  assert.ok(fields.get('nodeOpsLogDetail').textContent.includes('<script>xss</script>'));
  assert.ok(fields.get('nodeOpsLogDetail').textContent.includes('<img src=x onerror=alert(1)>'));
  // Clicking inspectNodeOpsJob again collapses the inline row; modal opens/closes cleanly.
  await vm.runInContext("inspectNodeOpsJob('njob-000042')", context);
  assert.equal(jobsBody.children.length, 1, 'second click collapses inline log row');
  await vm.runInContext("openNodeOpsLogModal('njob-000042')", context);
  assert.equal(fields.get('nodeOpsLogModal').hidden, false);
  vm.runInContext('closeNodeOpsLogModal()', context);
  assert.equal(fields.get('nodeOpsLogModal').hidden, true);
});

test('Host detail hardware/DNF viewer, operator metadata editor, and CSV controls render safely without XSS', async () => {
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
      files: [],
      children,
      appendChild(child) { children.push(child); return child; },
      append(...nodes) { children.push(...nodes); },
      replaceChildren(...nodes) { children.length = 0; children.push(...nodes); },
      addEventListener() {},
      get textContent() {
        return (this._text || '') + children.map(c => c.textContent || '').join(' ');
      },
      set textContent(v) {
        this._text = String(v);
        children.length = 0;
      },
      set innerHTML(v) {
        this._innerHTML = String(v);
        if (trackInnerHtml) innerHtmlSets += 1;
      },
      get innerHTML() {
        return this._innerHTML || '';
      }
    };
    return node;
  }

  const fields = new Map();
  const hostDetailIds = [
    'hostDetailTitle', 'hostDetailSubtitle', 'hostFactsReadonly',
    'hostMetaOwners', 'hostMetaCriticality', 'hostMetaGroup',
    'hostMetaMaintWindow', 'hostMetaDescription', 'hostMetaLocation',
    'hostMetaTags', 'hostMetaNotes', 'hostMetaUpdatedInfo',
    'hostMetaSaveStatus', 'hostMetaCsvStatus', 'importHostMetaCsvFile'
  ];
  for (const id of hostDetailIds) fields.set(id, makeNode('div', true));
  fields.set('agentsBody', makeNode('tbody', false));
  fields.set('toast', makeNode('div', false));
  fields.set('tokenBadge', makeNode('span', false));

  const document = {
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeNode('div', id.startsWith('host')));
      return fields.get(id);
    },
    createElement(tag) { return makeNode(tag, true); },
    querySelectorAll() { return []; },
    addEventListener() {}
  };

  const calls = [];
  const profilePayload = {
    agent: {
      agent_id: 'agt-gpu-01',
      hostname: 'gpu-node01',
      os_name: 'Red Hat Enterprise Linux',
      os_version: '9.4',
      arch: 'x86_64'
    },
    facts_collected_at: 1730000000,
    hardware_facts: {
      cpu: { model_name: 'AMD EPYC 9654', logical_cores: 128, physical_sockets: 2 },
      memory: { total_mib: 524288, available_mib: 400000 },
      disks: [{ mountpoint: '/', total_bytes: 107374182400, avail_bytes: 85899345920, used_pct: 20 }],
      network: [{ name: 'eth0', operstate: 'up', ipv4: ['10.20.1.5'], ipv6: [] }],
      mac_mode: 'off',
      gpu: {
        gpu_count: 2,
        driver_version: '550.90.07',
        devices: [{ name: '<script>H100</script>', memory_total_mib: 81559, uuid: 'GPU-123' }]
      },
      infiniband: [{ name: 'mlx5_0', ports: [{ port: '1', state: '4: ACTIVE', link_rate: '400 Gb/sec' }] }]
    },
    dnf_context: {
      releasever: '9.4',
      installonly_limit: '3',
      running_kernel: '5.14.0-427.el9_4.x86_64',
      active_modules: ['ruby:3.3'],
      versionlock: ['openssl-1:3.0.7-27.el9_4.*']
    },
    operator_meta: {
      agent_id: 'agt-gpu-01',
      owners: ['alice', 'bob'],
      description: 'Training node <img src=x onerror=alert(1)>',
      tags: { env: 'prod', cluster: 'ai' },
      host_group: 'gpu-cluster',
      criticality: 'prod',
      maintenance_window: 'Sun 02:00-05:00',
      location: 'DC1-R04',
      notes: 'Drain jobs first',
      updated_by: 'web:admin',
      updated_at: 1730000100
    }
  };

  const fetch = async (url, opts = {}) => {
    calls.push({ url, method: opts.method || 'GET', body: opts.body || '' });
    if (url === '/api/v1/agents/agt-gpu-01/profile') {
      return { ok: true, status: 200, json: async () => profilePayload };
    }
    if (url === '/api/v1/agents/agt-gpu-01/metadata' && opts.method === 'PUT') {
      return {
        ok: true,
        status: 200,
        json: async () => ({ ok: true, operator_meta: { ...profilePayload.operator_meta, criticality: 'stage' } })
      };
    }
    if (url === '/api/v1/agents' || url.startsWith('/api/v1/agents?')) {
      return {
        ok: true,
        status: 200,
        json: async () => [{
          agent_id: 'agt-gpu-01',
          hostname: 'gpu-node01',
          os_name: 'RHEL',
          os_version: '9.4',
          arch: 'x86_64',
          revoked: false,
          hardware_summary: { cpu_cores: 128, mem_total_mib: 524288, gpu_count: 2, gpu_models: ['<script>H100</script>'], ib_count: 1 },
          operator_meta: profilePayload.operator_meta
        }]
      };
    }
    if (url === '/api/v1/hosts/metadata/export.csv') {
      return { ok: true, status: 200, text: async () => 'agent_id,hostname\r\nagt-gpu-01,gpu-node01\r\n' };
    }
    if (url === '/api/v1/hosts/metadata/import.csv' && opts.method === 'POST') {
      return { ok: true, status: 200, json: async () => ({ updated: 1, skipped: 0, errors: [] }) };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };

  const context = vm.createContext({
    document,
    fetch,
    clearTimeout() {},
    setTimeout() {},
    window: {}
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);
  innerHtmlSets = 0;

  await vm.runInContext('selectHostProfile("agt-gpu-01")', context);
  assert.equal(innerHtmlSets, 0, 'Host detail/metadata DOM renderers must never assign innerHTML');
  const factsText = fields.get('hostFactsReadonly').textContent;
  assert.ok(factsText.includes('AMD EPYC 9654'));
  assert.ok(factsText.includes('<script>H100</script>'));
  assert.ok(factsText.includes('mlx5_0'));
  assert.ok(factsText.includes('MAC 비공개(off)'));
  assert.ok(factsText.includes('ruby:3.3'));
  assert.ok(factsText.includes('installonly_limit: 3'));
  assert.equal(fields.get('hostMetaOwners').value, 'alice, bob');
  assert.equal(fields.get('hostMetaTags').value, 'env=prod, cluster=ai');
  assert.equal(fields.get('hostMetaCriticality').value, 'prod');

  fields.get('hostMetaOwners').value = 'alice, carol';
  fields.get('hostMetaTags').value = 'env=stage, rack=r09';
  fields.get('hostMetaCriticality').value = 'stage';
  await vm.runInContext('saveHostMetadata()', context);
  assert.equal(innerHtmlSets, 0);
  const putCall = calls.find(c => c.url === '/api/v1/agents/agt-gpu-01/metadata' && c.method === 'PUT');
  assert.ok(putCall);
  const sent = JSON.parse(putCall.body);
  assert.deepEqual(sent.owners, ['alice', 'carol']);
  assert.deepEqual(sent.tags, { env: 'stage', rack: 'r09' });
  assert.equal(sent.criticality, 'stage');

  const agentsHtml = fields.get('agentsBody').innerHTML;
  assert.ok(agentsHtml.includes('CPU 128c'));
  assert.ok(agentsHtml.includes('&lt;script&gt;H100&lt;/script&gt;'));
  assert.ok(!agentsHtml.includes('<script>H100</script>'));
  assert.ok(agentsHtml.includes('data-click="selectHostProfile"'));

  await vm.runInContext('exportHostMetadataCsv()', context);
  assert.ok(calls.some(c => c.url === '/api/v1/hosts/metadata/export.csv'));

  fields.get('importHostMetaCsvFile').files = [{ text: async () => 'agent_id,owners\nagt-gpu-01,dave\n' }];
  await vm.runInContext('importHostMetadataCsv()', context);
  assert.ok(calls.some(c => c.url === '/api/v1/hosts/metadata/import.csv' && c.method === 'POST'));
  assert.match(fields.get('hostMetaCsvStatus').textContent, /갱신 1건/);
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
      if (url === '/api/v1/agents' || url.startsWith('/api/v1/agents?')) {
      return {
        ok: true, status: 200,
        async json() {
          return [
            { agent_id: 'agt-92', hostname: 'ubi92', os_version: '9.2', arch: 'x86_64', revoked: false },
            { agent_id: 'agt-94', hostname: 'ubi94', os_version: '9.4', arch: 'x86_64', revoked: false }
          ];
        }
      };
    }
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

test('All data tables gain clickable header sort buttons supporting severity, KEV/EPSS, sizes, and numbers', async () => {
  function makeEl(tag, text = '') {
    const attrs = new Map();
    const listeners = new Map();
    const children = [];
    const el = {
      tagName: tag.toUpperCase(),
      className: '',
      colSpan: 1,
      style: {},
      dataset: {},
      children,
      _text: text,
      get textContent() {
        return this._text + children.map(c => c.textContent || '').join('');
      },
      set textContent(v) {
        this._text = String(v);
        children.length = 0;
      },
      setAttribute(k, v) { attrs.set(k, String(v)); },
      getAttribute(k) { return attrs.get(k) || null; },
      hasAttribute(k) { return attrs.has(k); },
      addEventListener(ev, fn) {
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev).push(fn);
      },
      click() {
        for (const fn of (listeners.get('click') || [])) fn({ target: el });
      },
      appendChild(child) {
        const idx = children.indexOf(child);
        if (idx >= 0) children.splice(idx, 1);
        children.push(child);
        return child;
      },
      querySelector(sel) {
        if (sel.startsWith('.')) {
          const cls = sel.slice(1);
          for (const c of children) {
            if ((c.className || '').split(/\s+/).includes(cls)) return c;
            const nested = c.querySelector && c.querySelector(sel);
            if (nested) return nested;
          }
          return null;
        }
        const want = sel.toUpperCase();
        for (const c of children) {
          if (c.tagName === want) return c;
          const nested = c.querySelector && c.querySelector(sel);
          if (nested) return nested;
        }
        return null;
      }
    };
    return el;
  }

  const table = makeEl('table');
  const thead = makeEl('thead');
  const headTr = makeEl('tr');
  const thPkg = makeEl('th', '패키지');
  const thSev = makeEl('th', '심각도 / CVSS');
  const thKev = makeEl('th', 'KEV / EPSS');
  const thSize = makeEl('th', '전송량');
  const thAct = makeEl('th', '작업');
  [thPkg, thSev, thKev, thSize, thAct].forEach(th => headTr.appendChild(th));
  thead.appendChild(headTr);

  const tbody = makeEl('tbody');
  function row(pkg, sev, kev, size, act) {
    const tr = makeEl('tr');
    [pkg, sev, kev, size, act].forEach(v => tr.appendChild(makeEl('td', v)));
    return tr;
  }
  tbody.appendChild(row('zlib', 'Moderate 5.3', 'EPSS 1.2%', '500 KiB', 'btn'));
  tbody.appendChild(row('glibc', 'Important 7.8', 'CISA KEV EPSS 58.4%', '49.1 MiB', 'btn'));
  tbody.appendChild(row('openssl', 'Critical 9.8', 'EPSS 59.5%', '2.1 MiB', 'btn'));
  table.appendChild(thead);
  table.appendChild(tbody);

  const stubFields = new Map();
  const document = {
    getElementById(id) {
      if (!stubFields.has(id)) stubFields.set(id, makeEl('div'));
      return stubFields.get(id);
    },
    createElement(tag) { return makeEl(tag); },
    querySelectorAll(sel) { return sel === 'table' ? [table] : []; },
    addEventListener() {}
  };
  const context = vm.createContext({
    document,
    fetch: async () => ({ ok: true, status: 200, async json() { return {}; } }),
    clearTimeout() {},
    setTimeout() {},
    window: {}
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);

  // Action column '작업' must NOT get a sort button; data columns MUST get sort buttons.
  assert.equal(thAct.querySelector('.th-sort-btn'), null);
  assert.ok(thPkg.querySelector('.th-sort-btn'));
  assert.ok(thSev.querySelector('.th-sort-btn'));
  assert.ok(thKev.querySelector('.th-sort-btn'));
  assert.ok(thSize.querySelector('.th-sort-btn'));

  // Sort by severity: asc (Moderate -> Important -> Critical), then toggle desc (Critical -> Important -> Moderate)
  thSev.querySelector('.th-sort-btn').click();
  assert.equal(thSev.getAttribute('aria-sort'), 'ascending');
  assert.deepEqual(tbody.children.map(r => r.children[0].textContent), ['zlib', 'glibc', 'openssl']);

  thSev.querySelector('.th-sort-btn').click();
  assert.equal(thSev.getAttribute('aria-sort'), 'descending');
  assert.deepEqual(tbody.children.map(r => r.children[0].textContent), ['openssl', 'glibc', 'zlib']);

  // Sort by KEV/EPSS desc: KEV (glibc) must come first despite openssl having 59.5% EPSS
  thKev.querySelector('.th-sort-btn').click();
  thKev.querySelector('.th-sort-btn').click();
  assert.deepEqual(tbody.children.map(r => r.children[0].textContent), ['glibc', 'openssl', 'zlib']);

  // Sort by byte size desc: 49.1 MiB -> 2.1 MiB -> 500 KiB
  thSize.querySelector('.th-sort-btn').click();
  thSize.querySelector('.th-sort-btn').click();
  assert.deepEqual(tbody.children.map(r => r.children[0].textContent), ['glibc', 'openssl', 'zlib']);
});

test('hostSelect deduplicates repeated scans per hostname and pkg-ops safely manages install/remove', async () => {
  let pkgOpsInnerHtmlSets = 0;
  function makeEl(tag = 'div', trackInner = false) {
    const children = [];
    const el = {
      tagName: tag.toUpperCase(),
      value: '',
      className: '',
      colSpan: 1,
      hidden: false,
      style: {},
      dataset: {},
      children,
      _text: '',
      get textContent() { return this._text + children.map(c => c.textContent || '').join(''); },
      set textContent(v) { this._text = String(v); children.length = 0; },
      set innerHTML(v) {
        if (trackInner) pkgOpsInnerHtmlSets += 1;
        this._text = String(v);
        children.length = 0;
      },
      appendChild(c) { children.push(c); return c; },
      append(...cs) { children.push(...cs); },
      replaceChildren(...cs) { children.length = 0; children.push(...cs); },
      add(opt) { children.push(opt); },
      addEventListener() {},
      setAttribute() {},
      removeAttribute() {},
      focus() {}
    };
    return el;
  }

  const fields = new Map();
  const trackIds = new Set(['pkgOpsInstalledBody', 'pkgOpsMirrorBody', 'pkgOpsStatus', 'pkgOpsInstalledCount']);
  const document = {
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeEl('div', trackIds.has(id)));
      return fields.get(id);
    },
    createElement(tag) { return makeEl(tag, false); },
    createTextNode(txt) { return { textContent: String(txt), children: [] }; },
    querySelectorAll() { return []; },
    addEventListener() {}
  };

  const calls = [];
  const fetch = async (url, options = {}) => {
    calls.push({ url, method: options.method || 'GET', body: options.body || '' });
    if (url === '/api/v1/health') return { ok: true, status: 200, async json() { return { status: 'ok', audit_chain_valid: true }; } };
    if (url === '/api/v1/scans') {
      return {
        ok: true, status: 200,
        async json() {
          return [
            { scan_id: 's1', hostname: 'ubi92-test-node', os_version: '9.2', scanned_at: '100', vulnerable_packages: 90 },
            { scan_id: 's2', hostname: 'ubi92-test-node', os_version: '9.2', scanned_at: '200', vulnerable_packages: 85 },
            { scan_id: 's3', hostname: 'ubi94-test-node', os_version: '9.4', scanned_at: '150', vulnerable_packages: 83 }
          ];
        }
      };
    }
    if (url === '/api/v1/agents' || url.startsWith('/api/v1/agents?')) {
      return {
        ok: true, status: 200,
        async json() {
          return [{ agent_id: 'agt-1', hostname: 'ubi92-test-node', os_version: '9.2', revoked: false }];
        }
      };
    }
    if (url === '/api/v1/agents/agt-1/snapshot') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            os_version: '9.2',
            packages: [
              { name: 'glibc', epoch: 0, version: '2.34', release: '60.el9_2.7', arch: 'x86_64' },
              { name: 'jq', epoch: 0, version: '1.6', release: '14.el9', arch: 'x86_64' }
            ]
          };
        }
      };
    }
    if (url === '/api/v1/node-ops/agents/agt-1/jobs' && options.method === 'POST') {
      return { ok: true, status: 201, async json() { return { job_id: 'njob-000099' }; } };
    }
    return { ok: true, status: 200, async json() { return {}; } };
  };

  const context = vm.createContext({
    document,
    fetch,
    URLSearchParams,
    Option: function(text, value) { return { text, value, textContent: text }; },
    clearTimeout() {},
    setTimeout() {},
    window: { scrollTo() {} }
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);

  await vm.runInContext('refreshAll()', context);
  const hostOpts = fields.get('hostSelect').children;
  assert.equal(hostOpts.length, 2, 'duplicate scans for same hostname must be collapsed to latest');
  assert.equal(hostOpts[0].value, 's2');
  assert.equal(hostOpts[1].value, 's3');

  pkgOpsInnerHtmlSets = 0;
  fields.get('pkgOpsAgentSelect').value = 'agt-1';
  await vm.runInContext('loadPkgOpsInstalled()', context);
  assert.equal(pkgOpsInnerHtmlSets, 0);
  const instText = fields.get('pkgOpsInstalledBody').textContent;
  assert.ok(instText.includes('glibc') && instText.includes('보호 패키지'));
  assert.ok(instText.includes('jq') && instText.includes('제거'));

  await vm.runInContext('runPkgOpsRowAction("pkg_remove", "jq")', context);
  const remCall = calls.find(c => c.url === '/api/v1/node-ops/agents/agt-1/jobs' && c.method === 'POST');
  assert.ok(remCall);
  assert.equal(JSON.parse(remCall.body).action_kind, 'pkg_remove');
  assert.deepEqual(JSON.parse(remCall.body).packages, ['jq']);
});

test('checkbox repo picker and 1-click OS minor upgrade controls work safely without innerHTML', async () => {
  let pickerInnerHtmlSets = 0;
  function makeNode(tag, trackInner = false) {
    const children = [];
    let text = '';
    return {
      tagName: tag.toUpperCase(),
      value: '',
      className: '',
      hidden: false,
      disabled: false,
      checked: false,
      style: {},
      dataset: {},
      children,
      get textContent() { return text + children.map(c => c.textContent || '').join(''); },
      set textContent(v) { text = String(v); children.length = 0; },
      get innerHTML() { return ''; },
      set innerHTML(_v) { if (trackInner) pickerInnerHtmlSets += 1; },
      add(opt) { children.push(opt); },
      appendChild(c) { children.push(c); return c; },
      append(...xs) { xs.forEach(x => { if (x) children.push(x); }); },
      replaceChildren(...xs) { text = ''; children.length = 0; xs.forEach(x => { if (x) children.push(x); }); },
      addEventListener() {},
      setAttribute() {},
      removeAttribute() {},
      focus() {},
      querySelector() { return null; },
      querySelectorAll() { return []; }
    };
  }

  const fields = new Map();
  const trackIds = new Set([
    'pkgOpsRepoChecklist', 'pkgOpsRepoChips', 'pkgOpsRepoSummary',
    'nodeOpsRepoChecklist', 'nodeOpsRepoChips', 'nodeOpsRepoSummary',
    'pkgOpsOsUpgradeButtons', 'nodeOpsOsUpgradeButtons',
    'pkgOpsCurrentOsBadge', 'nodeOpsCurrentOsBadge', 'pkgOpsOsUpgradeStatus'
  ]);
  const document = {
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeNode('div', trackIds.has(id)));
      return fields.get(id);
    },
    createElement(tag) { return makeNode(tag, true); },
    createTextNode(t) { return { textContent: String(t) }; },
    querySelectorAll() { return []; },
    addEventListener() {}
  };

  const calls = [];
  let customAdded = false;
  const fetch = async (url, options = {}) => {
    calls.push({ url, method: options.method || 'GET', body: options.body || null });
    if (url === '/api/v1/agents' || url.startsWith('/api/v1/agents?')) {
      return {
        ok: true, status: 200,
        async json() {
          return [{ agent_id: 'agt-94', hostname: 'ubi94-test-node', os_version: '9.4', arch: 'x86_64', revoked: false }];
        }
      };
    }
    if (url === '/api/v1/node-ops/custom-repos' && options.method === 'POST') {
      customAdded = true;
      return { ok: true, status: 201, async json() { return { repo: { id: 'corp-el9', source_kind: 'remote_http' } }; } };
    }
    if (url === '/api/v1/node-ops/mirror-repos') {
      return {
        ok: true, status: 200,
        async json() {
          const repos = [
            { id: 'rhel-9.4-eus-baseos-x86_64', source_kind: 'nas_mirror', url: '/mnt/mirror/repos/rhel-9.4-eus-baseos-x86_64', group: 'RHEL 9.4 (EUS)', group_order: 2, minor: '9.4', is_eus: true, package_count: 1272 },
            { id: 'rhel-9.6-eus-baseos-x86_64', source_kind: 'nas_mirror', url: '/mnt/mirror/repos/rhel-9.6-eus-baseos-x86_64', group: 'RHEL 9.6 (EUS)', group_order: 3, minor: '9.6', is_eus: true, package_count: 1310 },
            { id: 'rhel-9.6-eus-appstream-x86_64', source_kind: 'nas_mirror', url: '/mnt/mirror/repos/rhel-9.6-eus-appstream-x86_64', group: 'RHEL 9.6 (EUS)', group_order: 3, minor: '9.6', is_eus: true, package_count: 4512 },
            { id: 'epel-9-x86_64', source_kind: 'nas_mirror', url: '/mnt/mirror/repos/epel-9-x86_64', group: 'EPEL · 공개 리포', group_order: 7, minor: '', is_eus: false, package_count: 23000 },
            { id: 'local-custom', source_kind: 'local_file', url: 'file:///opt/custom-rpms', group: '로컬 파일 · 커스텀 리포', group_order: 8, minor: '', is_eus: false }
          ];
          if (customAdded) {
            repos.push({ id: 'corp-el9', source_kind: 'remote_http', url: 'https://repo.corp.local/el9', group: '원격 HTTP · 커스텀 리포', group_order: 9, minor: '', is_eus: false });
          }
          return { count: repos.length, repos };
        }
      };
    }
    if (url.startsWith('/api/v1/node-ops/repo-packages?')) {
      return {
        ok: true, status: 200,
        async json() {
          return {
            total: 1,
            count: 1,
            packages: [{ name: 'htop', evr: '0:3.3.0-1.el9', repo_name: 'epel-9-x86_64' }],
            errors: []
          };
        }
      };
    }
    if (url === '/api/v1/node-ops/agents/agt-94/jobs' && options.method === 'POST') {
      return { ok: true, status: 201, async json() { return { job_id: 'njob-000105' }; } };
    }
    if (url === '/api/v1/agents' || url.startsWith('/api/v1/agents?')) {
      return {
        ok: true, status: 200,
        async json() {
          return [
            { agent_id: 'agt-92', hostname: 'ubi92', os_version: '9.2', arch: 'x86_64', revoked: false },
            { agent_id: 'agt-94', hostname: 'ubi94', os_version: '9.4', arch: 'x86_64', revoked: false }
          ];
        }
      };
    }
    return { ok: true, status: 200, async json() { return { jobs: [], logs: [] }; } };
  };

  const context = vm.createContext({
    document,
    fetch,
    URLSearchParams,
    Option: function(text, value) { return { text, value, textContent: text }; },
    clearTimeout() {},
    setTimeout() {},
    window: { scrollTo() {} }
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);
  vm.runInContext(`state.agents = [{ agent_id: 'agt-94', hostname: 'ubi94-test-node', os_version: '9.4', arch: 'x86_64', revoked: false }];`, context);
  vm.runInContext('syncPkgOpsAgentSelect(); syncNodeOpsAgentSelect();', context);

  pickerInnerHtmlSets = 0;
  await vm.runInContext('loadMirrorRepos(true)', context);
  assert.equal(pickerInnerHtmlSets, 0, 'repo picker and OS upgrade controls must never assign innerHTML');

  const checklistText = fields.get('pkgOpsRepoChecklist').textContent;
  assert.ok(checklistText.includes('RHEL 9.4 (EUS)'));
  assert.ok(checklistText.includes('NAS 미러'));
  assert.ok(checklistText.includes('로컬 파일'));
  assert.ok(checklistText.includes('local-custom'));

  // Register and auto-select a custom remote HTTP repo inline from the dropdown.
  document.getElementById('pkgOpsCustomRepoId').value = 'corp-el9';
  document.getElementById('pkgOpsCustomRepoUrl').value = 'https://repo.corp.local/el9';
  await vm.runInContext('addCustomMirrorRepo("pkgOps")', context);
  assert.ok(calls.some(c => c.url === '/api/v1/node-ops/custom-repos' && c.method === 'POST'));
  assert.ok(fields.get('pkgOpsReposInput').value.includes('corp-el9'));
  assert.ok(fields.get('pkgOpsRepoChecklist').textContent.includes('원격 HTTP'));

  // Toggle EPEL 9 checkbox and verify synced hidden input + chips + summary.
  vm.runInContext('toggleMirrorRepo("pkgOps", "epel-9-x86_64")', context);
  assert.ok(fields.get('pkgOpsReposInput').value.includes('epel-9-x86_64'));
  assert.ok(fields.get('pkgOpsRepoChips').textContent.includes('epel-9-x86_64'));
  assert.ok(fields.get('pkgOpsRepoSummary').textContent.includes('4개 선택됨'));

  // Regression: refreshing installed list or syncing agent select MUST NOT reset user-checked repos!
  await vm.runInContext('loadPkgOpsInstalled()', context);
  vm.runInContext('syncPkgOpsAgentSelect()', context);
  assert.ok(
    fields.get('pkgOpsReposInput').value.includes('epel-9-x86_64'),
    'loadPkgOpsInstalled/syncPkgOpsAgentSelect must preserve user-selected repos'
  );
  assert.ok(
    fields.get('pkgOpsReposInput').value.includes('corp-el9'),
    'custom repo selection must survive refresh'
  );

  // Search packages queries /api/v1/node-ops/repo-packages with the exact selected repos.
  document.getElementById('pkgOpsMirrorQuery').value = 'htop';
  await vm.runInContext('searchPkgOpsMirror()', context);
  const searchCall = calls.find(c => c.url.startsWith('/api/v1/node-ops/repo-packages?'));
  assert.ok(searchCall, 'searchPkgOpsMirror must query selected repos endpoint');
  assert.ok(searchCall.url.includes('q=htop'));
  assert.ok(searchCall.url.includes('epel-9-x86_64'));
  assert.ok(fields.get('pkgOpsMirrorBody').textContent.includes('htop'));

  // Preset 9.6 replaces selection cleanly.
  vm.runInContext('setPkgOpsRepoPreset("9.6")', context);
  assert.equal(
    fields.get('pkgOpsReposInput').value,
    'rhel-9.6-eus-baseos-x86_64, rhel-9.6-eus-appstream-x86_64'
  );

  // OS Minor Upgrade buttons for RHEL 9.4 host: 9.4 disabled, 9.6/9.8/9 enabled.
  const upgradeBtns = fields.get('pkgOpsOsUpgradeButtons').children;
  assert.equal(upgradeBtns.length, 4);
  assert.equal(upgradeBtns[0].disabled, true, '9.4 button must be disabled for a 9.4 host');
  assert.ok(upgradeBtns[0].textContent.includes('현재'));
  assert.equal(upgradeBtns[1].disabled, false, '9.6 button must be enabled for a 9.4 host');
  assert.equal(upgradeBtns[2].disabled, false, '9.8 button must be enabled for a 9.4 host');
  assert.equal(upgradeBtns[3].disabled, false, '9 latest button must be enabled for a 9.4 host');

  // Dispatch 1-click OS minor upgrade to 9.6 EUS.
  await vm.runInContext('dispatchOsMinorUpgrade("pkgOps", "9.6")', context);
  const upgCall = calls.find(c => c.url === '/api/v1/node-ops/agents/agt-94/jobs' && c.method === 'POST');
  assert.ok(upgCall, 'dispatchOsMinorUpgrade must POST to node-ops jobs endpoint');
  const body = JSON.parse(upgCall.body);
  assert.equal(body.action_kind, 'os_minor_upgrade');
  assert.equal(body.target_releasever, '9.6');
  assert.deepEqual(body.repos, ['rhel-9.6-eus-baseos-x86_64', 'rhel-9.6-eus-appstream-x86_64']);
});

test('Trust PKI tab renders Root chain, GPG keyring pinning, and internal RPM signing safely without innerHTML', async () => {
  let trustInnerHtmlSets = 0;
  function makeNode(tag, trackInner = false) {
    const children = [];
    let text = '';
    return {
      tagName: tag.toUpperCase(),
      value: '',
      className: '',
      hidden: false,
      disabled: false,
      title: '',
      style: {},
      dataset: {},
      children,
      get textContent() { return text + children.map(c => c.textContent || '').join(''); },
      set textContent(v) { text = String(v); children.length = 0; },
      get innerHTML() { return ''; },
      set innerHTML(_v) { if (trackInner) trustInnerHtmlSets += 1; },
      appendChild(c) { children.push(c); return c; },
      append(...xs) { xs.forEach(x => { if (x) children.push(x); }); },
      replaceChildren(...xs) { text = ''; children.length = 0; xs.forEach(x => { if (x) children.push(x); }); },
      addEventListener() {},
      setAttribute() {},
      removeAttribute() {},
      focus() {},
      querySelector() { return null; },
      querySelectorAll() { return []; }
    };
  }

  const fields = new Map();
  const trackIds = new Set(['trustSigningKeysBody', 'trustGpgKeysBody', 'trustRootShort', 'trustGpgSigBadge', 'trustChainStatus', 'trustGpgStatus']);
  const document = {
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeNode('div', trackIds.has(id)));
      return fields.get(id);
    },
    createElement(tag) { return makeNode(tag, true); },
    createTextNode(t) { return { textContent: String(t) }; },
    querySelectorAll() { return []; },
    addEventListener() {}
  };

  const calls = [];
  const fetch = async (url, options = {}) => {
    calls.push({ url, method: options.method || 'GET', body: options.body || null });
    if (url === '/api/v1/trust/summary') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            root_pubkey_hex: 'a'.repeat(64),
            policy: {
              generation: 2,
              active_key_id: 'key-active-2',
              revoked_key_ids: ['key-old-1'],
              delegated_keys: [
                { key_id: 'key-old-1', pubkey_hex: 'b'.repeat(64), label: 'old', not_before: 1700000000, not_after: 1800000000, revoked: true },
                { key_id: 'key-active-2', pubkey_hex: 'c'.repeat(64), label: 'active', not_before: 1700000000, not_after: 1900000000, revoked: false }
              ]
            },
            gpg_keyring: {
              generation: 3,
              root_signature_valid: true,
              total_keys: 1,
              approved_keys: 1,
              pending_keys: 0,
              revoked_keys: 0,
              keys: [
                {
                  repo_id: 'temurin-el9-x86_64',
                  fingerprint: '3B04D753C9050D9A5D34323984DBA37C5E37571D',
                  uid: 'Adoptium <script>alert(1)</script>',
                  algorithm: 'RSA-2048',
                  pem_sha256: 'd'.repeat(64),
                  status: 'approved',
                  source: 'nas_mirror'
                }
              ]
            },
            internal_gpg: null
          };
        }
      };
    }
    if (url === '/api/v1/trust/signing-keys/rotate' && options.method === 'POST') {
      return { ok: true, status: 201, async json() { return { new_key: { key_id: 'key-new-3' }, policy: { generation: 3 } }; } };
    }
    if (url === '/api/v1/trust/gpg-keys/sync-mirror' && options.method === 'POST') {
      return { ok: true, status: 200, async json() { return { scanned: 42, added: 0, unchanged: 42, tamper_warnings: [] }; } };
    }
    return { ok: true, status: 200, async json() { return {}; } };
  };

  const context = vm.createContext({
    document,
    fetch,
    URLSearchParams,
    clearTimeout() {},
    setTimeout() {},
    window: { scrollTo() {} }
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);

  trustInnerHtmlSets = 0;
  await vm.runInContext('loadTrustSummary()', context);
  assert.equal(trustInnerHtmlSets, 0, 'Trust PKI renderers must never assign innerHTML');
  assert.ok(fields.get('trustSigningKeysBody').textContent.includes('key-active-2'));
  assert.ok(fields.get('trustSigningKeysBody').textContent.includes('폐기됨'));
  assert.ok(fields.get('trustGpgKeysBody').textContent.includes('Adoptium <script>alert(1)</script>'));
  assert.ok(fields.get('trustGpgSigBadge').textContent.includes('Root Ed25519'));

  await vm.runInContext('rotateServerSigningKey()', context);
  assert.ok(calls.some(c => c.url === '/api/v1/trust/signing-keys/rotate' && c.method === 'POST'));
  await vm.runInContext('syncMirrorGpgKeys()', context);
  assert.ok(calls.some(c => c.url === '/api/v1/trust/gpg-keys/sync-mirror' && c.method === 'POST'));
});

test('Package Ops displays real-time CVE matches, upgrade resolution, and vuln-only filter without innerHTML', async () => {
  let pkgInnerHtmlSets = 0;
  function makeNode(tag, trackInner = false) {
    const children = [];
    let text = '';
    return {
      tagName: tag.toUpperCase(),
      value: '',
      className: '',
      hidden: false,
      disabled: false,
      checked: false,
      title: '',
      style: {},
      dataset: {},
      children,
      get textContent() { return text + children.map(c => c.textContent || '').join(''); },
      set textContent(v) { text = String(v); children.length = 0; },
      get innerHTML() { return ''; },
      set innerHTML(_v) { if (trackInner) pkgInnerHtmlSets += 1; },
      add(opt) { children.push(opt); },
      appendChild(c) { children.push(c); return c; },
      append(...xs) { xs.forEach(x => { if (x) children.push(x); }); },
      replaceChildren(...xs) { text = ''; children.length = 0; xs.forEach(x => { if (x) children.push(x); }); },
      addEventListener() {},
      setAttribute() {},
      removeAttribute() {},
      focus() {},
      querySelector() { return null; },
      querySelectorAll() { return []; }
    };
  }

  const fields = new Map();
  const trackIds = new Set(['pkgOpsMirrorBody', 'pkgOpsInstalledBody', 'pkgOpsInstalledCount']);
  const document = {
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeNode('div', trackIds.has(id)));
      return fields.get(id);
    },
    createElement(tag) { return makeNode(tag, true); },
    createTextNode(t) { return { textContent: String(t) }; },
    querySelectorAll() { return []; },
    addEventListener() {}
  };

  const calls = [];
  const fetch = async (url, options = {}) => {
    calls.push({ url, method: options.method || 'GET' });
    if (url === '/api/v1/agents/agt-94/snapshot') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            packages: [
              { name: 'curl', epoch: '0', version: '7.76.1', release: '20.el9', arch: 'x86_64' },
              { name: 'vim-minimal', epoch: '2', version: '8.2.2637', release: '20.el9', arch: 'x86_64' },
              { name: 'jq', epoch: '0', version: '1.6', release: '14.el9', arch: 'x86_64' }
            ]
          };
        }
      };
    }
    if (url.startsWith('/api/v1/node-ops/agents/agt-94/installed-vulns')) {
      return {
        ok: true, status: 200,
        async json() {
          return {
            agent_id: 'agt-94',
            os_version: '9.4',
            vulnerable_packages: 2,
            updatable_packages: 1,
            checked_repos: ['rhel-9.4-eus-baseos-x86_64'],
            total_findings: 2,
            by_package: {
              curl: {
                cve_count: 1,
                fixable_cve_count: 1,
                unfixed_cve_count: 0,
                max_severity: 'Critical',
                has_kev: true,
                fixed_evr: '0:7.76.1-29.el9_4',
                update_available: true,
                available_evr: '0:7.76.1-29.el9_4',
                available_repo: 'rhel-9.4-eus-baseos-x86_64',
                cves: [{ cve_id: 'CVE-2023-38545', severity: 'Critical', has_kev: true, fixed_evr: '0:7.76.1-29.el9_4' }]
              },
              'vim-minimal': {
                cve_count: 1,
                fixable_cve_count: 0,
                unfixed_cve_count: 1,
                max_severity: 'Low',
                has_kev: false,
                fixed_evr: '',
                update_available: false,
                available_evr: '',
                available_repo: '',
                cves: [{ cve_id: 'CVE-2024-22667', severity: 'Low', has_kev: false, fixed_evr: '' }]
              }
            }
          };
        }
      };
    }
    if (url.startsWith('/api/v1/node-ops/repo-packages?')) {
      return {
        ok: true, status: 200,
        async json() {
          return {
            total: 2,
            count: 2,
            packages: [
              {
                name: 'curl', evr: '0:7.76.1-25.el9', repo_name: 'rhel-9.4-eus-baseos-x86_64',
                cve_count: 1, max_severity: 'Critical', has_kev: true, fixed_evr: '0:7.76.1-29.el9_4',
                cves: [{ cve_id: 'CVE-2023-38545', severity: 'Critical', has_kev: true }],
                resolves_cve_count: 0, resolves_cves: []
              },
              {
                name: 'curl', evr: '0:7.76.1-29.el9_4', repo_name: 'rhel-9.4-eus-baseos-x86_64',
                cve_count: 0, max_severity: '', has_kev: false, fixed_evr: '',
                cves: [],
                resolves_cve_count: 1, resolves_cves: ['CVE-2023-38545']
              }
            ],
            errors: []
          };
        }
      };
    }
    return { ok: true, status: 200, async json() { return {}; } };
  };

  const context = vm.createContext({
    document,
    fetch,
    URLSearchParams,
    Option: function(text, value) { return { text, value, textContent: text }; },
    clearTimeout() {},
    setTimeout() {},
    window: { scrollTo() {} }
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);
  vm.runInContext(`state.agents = [{ agent_id: 'agt-94', hostname: 'ubi94-test-node', os_version: '9.4', arch: 'x86_64', revoked: false }];`, context);
  document.getElementById('pkgOpsAgentSelect').value = 'agt-94';
  document.getElementById('pkgOpsReposInput').value = 'rhel-9.4-eus-baseos-x86_64';

  pkgInnerHtmlSets = 0;
  await vm.runInContext('loadPkgOpsInstalled()', context);
  assert.equal(pkgInnerHtmlSets, 0, 'Package Ops installed CVE table must never assign innerHTML');
  assert.ok(calls.some(c => c.url.startsWith('/api/v1/node-ops/agents/agt-94/installed-vulns')));
  const instText = fields.get('pkgOpsInstalledBody').textContent;
  assert.ok(instText.includes('CVE 1건'));
  assert.ok(instText.includes('KEV'));
  assert.ok(instText.includes('→ 0:7.76.1-29.el9_4'));
  assert.ok(instText.includes('미발행 1건 (패치 없음)'));
  assert.ok(instText.includes('최신 버전'));
  assert.ok(instText.includes('안전'));
  assert.ok(fields.get('pkgOpsInstalledCount').textContent.includes('업데이트 가능 1개'));

  // Updatable-only checkbox keeps only curl (hides vim-minimal Track B & up-to-date jq).
  document.getElementById('pkgOpsUpdatableOnly').checked = true;
  vm.runInContext('renderPkgOpsInstalled()', context);
  assert.ok(fields.get('pkgOpsInstalledBody').textContent.includes('curl'));
  assert.ok(!fields.get('pkgOpsInstalledBody').textContent.includes('vim-minimal'));
  assert.ok(!fields.get('pkgOpsInstalledBody').textContent.includes('jq'));
  document.getElementById('pkgOpsUpdatableOnly').checked = false;

  // Toggle vuln-only checkbox: jq disappears, curl stays.
  document.getElementById('pkgOpsVulnOnly').checked = true;
  vm.runInContext('renderPkgOpsInstalled()', context);
  const filteredText = fields.get('pkgOpsInstalledBody').textContent;
  assert.ok(filteredText.includes('curl'));
  assert.ok(!filteredText.includes('jq'));

  // Search by CVE ID finds curl even when vuln-only is unchecked.
  document.getElementById('pkgOpsVulnOnly').checked = false;
  document.getElementById('pkgOpsInstalledFilter').value = 'CVE-2023-38545';
  vm.runInContext('renderPkgOpsInstalled()', context);
  assert.ok(fields.get('pkgOpsInstalledBody').textContent.includes('curl'));
  assert.ok(!fields.get('pkgOpsInstalledBody').textContent.includes('jq'));

  // Search mirror candidates passes agent_id and displays both candidate CVEs and upgrade resolution badges.
  document.getElementById('pkgOpsMirrorQuery').value = 'curl';
  await vm.runInContext('searchPkgOpsMirror()', context);
  assert.equal(pkgInnerHtmlSets, 0, 'Package Ops mirror CVE table must never assign innerHTML');
  const searchCall = calls.find(c => c.url.startsWith('/api/v1/node-ops/repo-packages?'));
  assert.ok(searchCall.url.includes('agent_id=agt-94'));
  const mirrorText = fields.get('pkgOpsMirrorBody').textContent;
  assert.ok(mirrorText.includes('CVE 1건'));
  assert.ok(mirrorText.includes('업그레이드 시 CVE 1건 해소'));
});

test('Package Ops basket collects multi-package batches, previews dependencies & CVEs, and dispatches one atomic job without innerHTML', async () => {
  let basketInnerHtmlSets = 0;
  function makeNode(tag, trackInner = false) {
    const children = [];
    let text = '';
    return {
      tagName: tag.toUpperCase(),
      value: '',
      className: '',
      hidden: false,
      disabled: false,
      checked: false,
      title: '',
      style: {},
      dataset: {},
      children,
      get textContent() { return text + children.map(c => c.textContent || '').join(''); },
      set textContent(v) { text = String(v); children.length = 0; },
      get innerHTML() { return ''; },
      set innerHTML(_v) { if (trackInner) basketInnerHtmlSets += 1; },
      add(opt) { children.push(opt); },
      appendChild(c) { children.push(c); return c; },
      append(...xs) { xs.forEach(x => { if (x) children.push(x); }); },
      replaceChildren(...xs) { text = ''; children.length = 0; xs.forEach(x => { if (x) children.push(x); }); },
      addEventListener() {},
      setAttribute() {},
      removeAttribute() {},
      focus() {},
      querySelector() { return null; },
      querySelectorAll() { return []; }
    };
  }

  const fields = new Map();
  const trackIds = new Set([
    'pkgOpsBasketChips', 'pkgOpsBasketBadge', 'pkgOpsBasketPreviewSummary',
    'pkgOpsBasketPreviewBody', 'pkgOpsBasketStatus'
  ]);
  const document = {
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeNode('div', trackIds.has(id)));
      return fields.get(id);
    },
    createElement(tag) { return makeNode(tag, true); },
    createTextNode(t) { return { textContent: String(t) }; },
    querySelectorAll() { return []; },
    addEventListener() {}
  };

  const calls = [];
  const fetch = async (url, options = {}) => {
    calls.push({ url, method: options.method || 'GET', body: options.body || null });
    if (url === '/api/v1/node-ops/agents/agt-94/plan-preview' && options.method === 'POST') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            action_kind: 'pkg_install',
            ready: true,
            gpg_ok: true,
            gpg_key_count: 2,
            requested_count: 3,
            dependency_count: 1,
            total_packages: 4,
            total_bytes: 52428800,
            total_resolves_cves: ['CVE-2023-38545'],
            items: [
              { name: 'docker-ce', arch: 'x86_64', requested: true, change: 'install', installed_evr: '', target_evr: '3:27.3.1-1.el9', size: 25000000, cve_count: 0, cves: [], resolves_cves: [] },
              { name: 'docker-ce-cli', arch: 'x86_64', requested: true, change: 'install', installed_evr: '', target_evr: '1:27.3.1-1.el9', size: 15000000, cve_count: 0, cves: [], resolves_cves: [] },
              { name: 'docker-compose-plugin', arch: 'x86_64', requested: true, change: 'install', installed_evr: '', target_evr: '0:2.29.7-1.el9', size: 12000000, cve_count: 0, cves: [], resolves_cves: [] },
              { name: 'containerd.io', arch: 'x86_64', requested: false, change: 'install', installed_evr: '', target_evr: '0:1.7.22-3.1.el9', size: 428800, cve_count: 0, cves: [], resolves_cves: [] }
            ]
          };
        }
      };
    }
    if (url === '/api/v1/node-ops/agents/agt-94/jobs' && options.method === 'POST') {
      return { ok: true, status: 201, async json() { return { job_id: 'njob-000201' }; } };
    }
    if (url === '/api/v1/agents' || url.startsWith('/api/v1/agents?')) {
      return {
        ok: true, status: 200,
        async json() {
          return [
            { agent_id: 'agt-92', hostname: 'ubi92', os_version: '9.2', arch: 'x86_64', revoked: false },
            { agent_id: 'agt-94', hostname: 'ubi94', os_version: '9.4', arch: 'x86_64', revoked: false }
          ];
        }
      };
    }
    return { ok: true, status: 200, async json() { return { jobs: [], logs: [] }; } };
  };

  const context = vm.createContext({
    document,
    fetch,
    URLSearchParams,
    Option: function(text, value) { return { text, value, textContent: text }; },
    clearTimeout() {},
    setTimeout() {},
    window: { scrollTo() {} }
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);
  vm.runInContext(`state.agents = [{ agent_id: 'agt-94', hostname: 'ubi94-test-node', os_version: '9.4', arch: 'x86_64', revoked: false }];`, context);
  document.getElementById('pkgOpsAgentSelect').value = 'agt-94';
  vm.runInContext(`setMirrorRepoSelection('pkgOps', ['rhel-9.4-eus-baseos-x86_64'], false);`, context);

  basketInnerHtmlSets = 0;
  vm.runInContext(`
    togglePkgOpsBasketItem('pkg_install', 'docker-ce', '3:27.3.1-1.el9', 'docker-ce-el9-x86_64', 0);
    togglePkgOpsBasketItem('pkg_install', 'docker-ce-cli', '1:27.3.1-1.el9', 'docker-ce-el9-x86_64', 0);
    togglePkgOpsBasketItem('pkg_install', 'docker-compose-plugin', '0:2.29.7-1.el9', 'docker-ce-el9-x86_64', 0);
  `, context);
  assert.equal(basketInnerHtmlSets, 0, 'Basket renderer must never assign innerHTML');
  assert.ok(fields.get('pkgOpsBasketBadge').textContent.includes('3개 담김'));
  assert.ok(fields.get('pkgOpsBasketChips').textContent.includes('docker-compose-plugin'));

  // Preview dependencies and CVEs for the whole basket.
  await vm.runInContext('previewPkgOpsBasket()', context);
  assert.equal(basketInnerHtmlSets, 0, 'Basket preview renderer must never assign innerHTML');
  const pvCall = calls.find(c => c.url === '/api/v1/node-ops/agents/agt-94/plan-preview');
  assert.ok(pvCall);
  const pvReq = JSON.parse(pvCall.body);
  assert.deepEqual(pvReq.packages, ['docker-ce', 'docker-ce-cli', 'docker-compose-plugin']);
  assert.ok(pvReq.repos.includes('docker-ce-el9-x86_64'));
  assert.ok(fields.get('pkgOpsBasketPreviewSummary').textContent.includes('자동 의존성 1개'));
  assert.ok(fields.get('pkgOpsBasketPreviewBody').textContent.includes('containerd.io'));

  // Execute the basket as ONE atomic signed job, then verify basket clears automatically.
  await vm.runInContext('executePkgOpsBasket()', context);
  const jobCall = calls.find(c => c.url === '/api/v1/node-ops/agents/agt-94/jobs' && c.method === 'POST');
  assert.ok(jobCall);
  const jobReq = JSON.parse(jobCall.body);
  assert.equal(jobReq.action_kind, 'pkg_install');
  assert.deepEqual(jobReq.packages, ['docker-ce', 'docker-ce-cli', 'docker-compose-plugin']);
  assert.ok(fields.get('pkgOpsBasketBadge').textContent.includes('0개 담김'));

  // One-click "add all vulnerable installed packages" populates pkg_upgrade basket.
  vm.runInContext(`
    state.pkgOpsInstalled = [
      { name: 'curl', epoch: '0', version: '7.76.1', release: '20.el9', arch: 'x86_64' },
      { name: 'jq', epoch: '0', version: '1.6', release: '14.el9', arch: 'x86_64' }
    ];
    state.pkgOpsInstalledVulns = {
      curl: { cve_count: 2, max_severity: 'Critical', has_kev: true, cves: [{ cve_id: 'CVE-2023-38545' }] }
    };
    addVulnInstalledToBasket();
  `, context);
  assert.ok(fields.get('pkgOpsBasketBadge').textContent.includes('1개 담김'));
  assert.ok(fields.get('pkgOpsBasketBadge').textContent.includes('일괄 업그레이드'));
  assert.ok(fields.get('pkgOpsBasketChips').textContent.includes('curl'));
  assert.ok(!fields.get('pkgOpsBasketChips').textContent.includes('jq'));
});

test('Fleet CVE basket groups multi-CVE fixes per server into one atomic transaction per host without innerHTML', async () => {
  let fleetBasketInnerHtml = 0;
  function makeNode(tag, trackInner = false) {
    const children = [];
    let text = '';
    return {
      tagName: tag.toUpperCase(),
      value: '',
      className: '',
      hidden: false,
      disabled: false,
      checked: false,
      title: '',
      style: {},
      dataset: {},
      children,
      get textContent() { return text + children.map(c => c.textContent || '').join(''); },
      set textContent(v) { text = String(v); children.length = 0; },
      get innerHTML() { return ''; },
      set innerHTML(_v) { if (trackInner) fleetBasketInnerHtml += 1; },
      appendChild(c) { children.push(c); return c; },
      append(...xs) { xs.forEach(x => { if (x) children.push(x); }); },
      replaceChildren(...xs) { text = ''; children.length = 0; xs.forEach(x => { if (x) children.push(x); }); },
      addEventListener() {},
      setAttribute() {},
      removeAttribute() {},
      focus() {},
      querySelector() { return null; },
      querySelectorAll() { return []; }
    };
  }

  const fields = new Map();
  const trackIds = new Set(['fleetBasketBody', 'fleetBasketBadge', 'fleetBasketStatus', 'fleetCveBody', 'fleetImpactHostsBody']);
  const document = {
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeNode('div', trackIds.has(id)));
      return fields.get(id);
    },
    createElement(tag) { return makeNode(tag, true); },
    createTextNode(t) { return { textContent: String(t) }; },
    querySelectorAll() { return []; },
    addEventListener() {}
  };

  const calls = [];
  const fetch = async (url, options = {}) => {
    calls.push({ url, method: options.method || 'GET', body: options.body || null });
    if (url.endsWith('/plan-preview') && options.method === 'POST') {
      const req = JSON.parse(options.body);
      return {
        ok: true, status: 200,
        async json() {
          return {
            action_kind: 'pkg_upgrade',
            ready: true,
            gpg_ok: true,
            gpg_key_count: 2,
            requested_count: req.packages.length,
            dependency_count: 1,
            total_packages: req.packages.length + 1,
            total_bytes: 2097152,
            total_resolves_cves: ['CVE-2024-2398', 'CVE-2024-0727'],
            items: []
          };
        }
      };
    }
    if (url === '/api/v1/node-ops/batch-jobs' && options.method === 'POST') {
      const req = JSON.parse(options.body || '{}');
      const results = (req.targets || []).map((t, i) => ({
        agent_id: t.agent_id,
        hostname: t.agent_id,
        ok: true,
        job_id: `njob-00030${i + 1}`,
        error: ''
      }));
      return {
        ok: true,
        status: 201,
        async json() { return { batch_id: 'nbatch-000010', total: results.length, succeeded: results.length, failed: 0, results }; }
      };
    }
    return { ok: true, status: 200, async json() { return { jobs: [] }; } };
  };

  const context = vm.createContext({
    document,
    fetch,
    URLSearchParams,
    clearTimeout() {},
    setTimeout() {},
    window: { scrollTo() {} }
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);

  vm.runInContext(`
    state.fleetCves = {
      total_cves: 2, active_cves: 2, excepted_cves: 0, kev_cves: 1, track_a_cves: 2, track_b_cves: 0, affected_hosts_total: 2,
      items: [
        {
          cve_id: 'CVE-2024-2398', advisory_id: 'RHSA-2024:5529', severity: 'Important', max_cvss: 8.6, max_epss: 0.4, has_kev: true,
          track: 'A', packages: ['curl-minimal'], affected_hosts_count: 2,
          affected_hosts: [
            { agent_id: 'agt-1', hostname: 'ubi92', os_version: '9.2', package_name: 'curl-minimal', track: 'A', excepted: false },
            { agent_id: 'agt-2', hostname: 'ubi94', os_version: '9.4', package_name: 'curl-minimal', track: 'A', excepted: false }
          ]
        },
        {
          cve_id: 'CVE-2024-0727', advisory_id: 'RHSA-2024:2890', severity: 'Critical', max_cvss: 9.1, max_epss: 0.5, has_kev: false,
          track: 'A', packages: ['openssl-libs', 'curl-minimal'], affected_hosts_count: 1,
          affected_hosts: [
            { agent_id: 'agt-1', hostname: 'ubi92', os_version: '9.2', package_name: 'openssl-libs', track: 'A', excepted: false },
            { agent_id: 'agt-1', hostname: 'ubi92', os_version: '9.2', package_name: 'curl-minimal', track: 'A', excepted: false }
          ]
        }
      ]
    };
  `, context);

  fleetBasketInnerHtml = 0;
  // Inline accordion expand/collapse right under the CVE row (no scroll-to-bottom jump)
  vm.runInContext("selectFleetCveImpact('CVE-2024-2398')", context);
  assert.equal(fields.get('fleetCveBody').children.length, 3, '2 CVE rows + 1 inline expanded detail row');
  assert.ok(fields.get('fleetCveBody').textContent.includes('CVE-2024-2398 서버별 배포 임팩트'));
  vm.runInContext("selectFleetCveImpact('CVE-2024-2398')", context);
  assert.equal(fields.get('fleetCveBody').children.length, 2, 'clicking again collapses inline detail row');

  vm.runInContext('addFilteredFleetCvesToBasket()', context);
  assert.equal(fleetBasketInnerHtml, 0, 'Fleet CVE basket must never assign innerHTML');
  assert.ok(fields.get('fleetBasketBadge').textContent.includes('서버 2대'));
  assert.ok(fields.get('fleetBasketBadge').textContent.includes('패키지 3개'));
  assert.ok(fields.get('fleetBasketBadge').textContent.includes('CVE 2건'));

  await vm.runInContext('previewFleetBasket()', context);
  assert.equal(calls.filter(c => c.url.endsWith('/plan-preview')).length, 2);
  assert.ok(fields.get('fleetBasketBody').textContent.includes('예상 CVE 2건 해소'));

  await vm.runInContext('executeFleetBasket()', context);
  const batchCalls = calls.filter(c => c.url === '/api/v1/node-ops/batch-jobs' && c.method === 'POST');
  assert.equal(batchCalls.length, 1, 'must dispatch 1 unified batch-jobs request with a real batch_id');
  const batchBody = JSON.parse(batchCalls[0].body);
  assert.equal(batchBody.scenario, 'fleet_cve');
  assert.equal(batchBody.targets.length, 2, 'must dispatch exactly 1 atomic job per server, not 1 per CVE');
  const agt1Target = batchBody.targets.find(t => t.agent_id === 'agt-1');
  assert.deepEqual(agt1Target.packages, ['curl-minimal', 'openssl-libs']);
  assert.ok(fields.get('fleetBasketBadge').textContent.includes('비어 있음'));

  // Canary mode in Fleet CVE basket dispatches only the 1st server and leaves the 2nd waiting.
  vm.runInContext('addFilteredFleetCvesToBasket()', context);
  document.getElementById('fleetBasketRolloutMode').value = 'canary';
  await vm.runInContext('executeFleetBasket()', context);
  const canaryBatch = JSON.parse(calls.filter(c => c.url === '/api/v1/node-ops/batch-jobs').at(-1).body);
  assert.equal(canaryBatch.rollout_mode, 'canary');
  assert.equal(canaryBatch.targets.length, 1, 'canary mode must dispatch 1st server only');
  assert.ok(fields.get('fleetBasketBadge').textContent.includes('서버 1대'), '2nd server must remain in basket');

  // Row-level multi-host patch button ("N대 전체 패치") dispatches ONE unified batch covering ALL affected servers!
  assert.ok(fields.get('fleetCveBody').textContent.includes('2대 전체 패치'));
  const beforeRowAll = calls.filter(c => c.url === '/api/v1/node-ops/batch-jobs').length;
  await vm.runInContext('remediateFleetCveAll("CVE-2024-2398")', context);
  const rowAllBatches = calls.filter(c => c.url === '/api/v1/node-ops/batch-jobs');
  assert.equal(rowAllBatches.length - beforeRowAll, 1, 'row patch button must dispatch one unified batch');
  assert.equal(JSON.parse(rowAllBatches.at(-1).body).targets.length, 2, 'batch must cover all affected hosts');

  // Immediate patchable bulk-add skips minor-upgrade-only targets while keeping immediately patchable targets.
  vm.runInContext(`
    clearFleetBasket();
    state.fleetCves = {
      total_cves: 2, active_cves: 2, excepted_cves: 0, kev_cves: 1, track_a_cves: 2, track_b_cves: 0, affected_hosts_total: 1,
      items: [
        {
          cve_id: 'CVE-2024-2398', advisory_id: 'RHSA-2024:5529', severity: 'Important', max_cvss: 8.6, max_epss: 0.4, has_kev: true,
          track: 'A', packages: ['curl-minimal'], affected_hosts_count: 1,
          affected_hosts: [
            { agent_id: 'agt-1', hostname: 'ubi92', os_version: '9.2', package_name: 'curl-minimal', track: 'A', excepted: false }
          ]
        },
        {
          cve_id: 'CVE-2025-9999', advisory_id: 'RHSA-2025:9999', severity: 'Moderate', max_cvss: 5.5, max_epss: 0.1, has_kev: false,
          track: 'A', packages: ['kernel'], affected_hosts_count: 1,
          affected_hosts: [
            { agent_id: 'agt-1', hostname: 'ubi92', os_version: '9.2', package_name: 'kernel', track: 'A', excepted: false, upgrade_minor: '9.6' }
          ]
        }
      ]
    };
  `, context);
  await vm.runInContext('addPatchableFleetCvesToBasket("immediate")', context);
  assert.ok(!fields.get('fleetBasketBody').textContent.includes('kernel'), 'immediate mode must skip minor-upgrade-only targets');
  assert.ok(fields.get('fleetBasketStatus').textContent.includes('판올림 필요 1건 제외'));
  await vm.runInContext('addPatchableFleetCvesToBasket("all")', context);
  assert.ok(fields.get('fleetBasketBody').textContent.includes('kernel'), 'all mode includes minor-upgrade targets');
});

test('Package Ops multi-server basket dispatches parallel batch-jobs and canary-first rollout cleanly', async () => {
  let multiInnerHtml = 0;
  function makeNode(tag, trackInner = false) {
    const children = [];
    let text = '';
    return {
      tagName: tag.toUpperCase(),
      value: '',
      className: '',
      hidden: false,
      disabled: false,
      checked: true,
      title: '',
      style: {},
      dataset: {},
      children,
      get textContent() { return text + children.map(c => c.textContent || '').join(''); },
      set textContent(v) { text = String(v); children.length = 0; },
      get innerHTML() { return ''; },
      set innerHTML(_v) { if (trackInner) multiInnerHtml += 1; },
      add(opt) { children.push(opt); },
      appendChild(c) { children.push(c); return c; },
      append(...xs) { xs.forEach(x => { if (x) children.push(x); }); },
      replaceChildren(...xs) { text = ''; children.length = 0; xs.forEach(x => { if (x) children.push(x); }); },
      addEventListener() {},
      setAttribute() {},
      removeAttribute() {},
      focus() {},
      querySelector() { return null; },
      querySelectorAll() { return []; }
    };
  }

  const fields = new Map();
  const trackIds = new Set(['pkgOpsMultiAgentList', 'pkgOpsTargetServersBadge', 'pkgOpsBasketMultiPreviewBody']);
  const document = {
    getElementById(id) {
      if (!fields.has(id)) fields.set(id, makeNode('div', trackIds.has(id)));
      return fields.get(id);
    },
    createElement(tag) { return makeNode(tag, true); },
    createTextNode(t) { return { textContent: String(t) }; },
    querySelectorAll() { return []; },
    addEventListener() {}
  };

  const calls = [];
  const fetch = async (url, options = {}) => {
    calls.push({ url, method: options.method || 'GET', body: options.body || null });
    if (url.endsWith('/plan-preview') && options.method === 'POST') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            agent_id: url.includes('agt-92') ? 'agt-92' : 'agt-94',
            hostname: url.includes('agt-92') ? 'ubi92' : 'ubi94',
            os_version: url.includes('agt-92') ? '9.2' : '9.4',
            repos: ['docker-ce-el9-x86_64'],
            requested_count: 2,
            dependency_count: 1,
            total_packages: 3,
            total_bytes: 1048576,
            gpg_ok: true,
            total_resolves_cves: [],
            items: []
          };
        }
      };
    }
    if (url === '/api/v1/node-ops/batch-jobs' && options.method === 'POST') {
      const req = JSON.parse(options.body);
      return {
        ok: true, status: 201,
        async json() {
          return {
            batch_id: 'nbatch-100',
            total: req.targets.length,
            succeeded: req.targets.length,
            failed: 0,
            results: req.targets.map((t, i) => ({ agent_id: t.agent_id, hostname: t.agent_id, ok: true, job_id: `njob-00040${i}` }))
          };
        }
      };
    }
    if (url === '/api/v1/agents' || url.startsWith('/api/v1/agents?')) {
      return {
        ok: true, status: 200,
        async json() {
          return [
            { agent_id: 'agt-92', hostname: 'ubi92', os_version: '9.2', arch: 'x86_64', revoked: false },
            { agent_id: 'agt-94', hostname: 'ubi94', os_version: '9.4', arch: 'x86_64', revoked: false }
          ];
        }
      };
    }
    return { ok: true, status: 200, async json() { return { jobs: [], logs: [] }; } };
  };

  const context = vm.createContext({
    document,
    fetch,
    URLSearchParams,
    Option: function(text, value) { return { text, value, textContent: text }; },
    clearTimeout() {},
    setTimeout() {},
    window: { scrollTo() {} }
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext('setToken("superadmin", "tok-test")', context);
  vm.runInContext(`
    state.agents = [
      { agent_id: 'agt-92', hostname: 'ubi92', os_version: '9.2', arch: 'x86_64', revoked: false },
      { agent_id: 'agt-94', hostname: 'ubi94', os_version: '9.4', arch: 'x86_64', revoked: false }
    ];
    syncPkgOpsAgentSelect();
    selectPkgOpsTargetAgents('all');
    togglePkgOpsBasketItem('pkg_install', 'docker-ce', '3:27.3.1-1.el9', 'docker-ce-el9-x86_64', 0);
    togglePkgOpsBasketItem('pkg_install', 'docker-compose-plugin', '0:2.29.7-1.el9', 'docker-ce-el9-x86_64', 0);
  `, context);

  assert.equal(multiInnerHtml, 0, 'Multi-server selector must never assign innerHTML');
  assert.ok(fields.get('pkgOpsTargetServersBadge').textContent.includes('2대 선택'));

  await vm.runInContext('previewPkgOpsBasket()', context);
  assert.equal(calls.filter(c => c.url.endsWith('/plan-preview')).length, 2);
  assert.ok(fields.get('pkgOpsBasketMultiPreviewBody').textContent.includes('ubi92'));
  assert.ok(fields.get('pkgOpsBasketMultiPreviewBody').textContent.includes('ubi94'));

  // Canary mode dispatches 1st server only, leaving 2nd server selected!
  document.getElementById('pkgOpsRolloutMode').value = 'canary';
  await vm.runInContext('executePkgOpsBasket()', context);
  const canaryCall = calls.find(c => c.url === '/api/v1/node-ops/batch-jobs');
  assert.ok(canaryCall);
  assert.equal(JSON.parse(canaryCall.body).targets.length, 1);
  assert.ok(fields.get('pkgOpsTargetServersBadge').textContent.includes('1대 선택'));

  // Re-select all & parallel mode dispatches both servers in one batch-jobs call!
  vm.runInContext("selectPkgOpsTargetAgents('all')", context);
  document.getElementById('pkgOpsRolloutMode').value = 'parallel';
  await vm.runInContext('executePkgOpsBasket()', context);
  const batchCalls = calls.filter(c => c.url === '/api/v1/node-ops/batch-jobs');
  assert.equal(batchCalls.length, 2);
  assert.equal(JSON.parse(batchCalls[1].body).targets.length, 2);

  // Same-OS full update (9.x -> 9.x bugfix/security all) dispatches pkg_upgrade with packages=['*'] and renders host (i) info icon!
  assert.ok(fields.get('pkgOpsHostInfoSlot').textContent.includes('i'));
  vm.runInContext("selectPkgOpsTargetAgents('all')", context);
  await vm.runInContext('dispatchSameOsFullUpdate("pkgOps")', context);
  const sameOsBatch = calls.filter(c => c.url === '/api/v1/node-ops/batch-jobs').at(-1);
  const sameOsBody = JSON.parse(sameOsBatch.body);
  assert.equal(sameOsBody.targets.length, 2);
  assert.equal(sameOsBody.targets[0].action_kind, 'pkg_upgrade');
  assert.deepEqual(sameOsBody.targets[0].packages, ['*']);
});

test('Agent binary auto-update controls load status, toggle policy, and dispatch canary/parallel self-upgrades', async () => {
  const fields = new Map();
  const makeEl = (id, init = {}) => {
    const el = {
      id,
      value: init.value || '',
      checked: Boolean(init.checked),
      textContent: '',
      innerHTML: '',
      children: [],
      style: {},
      dataset: {},
      classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
      addEventListener() {},
      removeAttribute() {},
      setAttribute() {},
      focus() {},
      replaceChildren(...nodes) { this.children = nodes; },
      append(...nodes) { this.children.push(...nodes); },
      appendChild(n) { this.children.push(n); return n; },
      querySelectorAll() { return []; },
      querySelector() { return null; }
    };
    fields.set(id, el);
    return el;
  };
  makeEl('agentBinarySummary');
  makeEl('agentAutoUpdateToggle', { checked: true });
  makeEl('agentBinaryActionStatus');
  makeEl('agentsBody');
  makeEl('hostSelect');
  makeEl('scanFileInput');
  makeEl('noticeBar');

  const document = {
    getElementById(id) { return fields.get(id) || makeEl(id); },
    querySelectorAll() { return []; },
    querySelector() { return null; },
    createElement(tag) { return makeEl(`_${tag}`); },
    addEventListener() {}
  };

  const calls = [];
  const fetch = async (url, opts = {}) => {
    calls.push({ url, method: opts.method || 'GET', body: opts.body || '' });
    if (url === '/api/v1/auth/me') {
      return { ok: true, status: 200, async json() { return { authenticated: true, role: 'super_admin' }; } };
    }
    if (url === '/api/v1/node-ops/agent-binary/status') {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            policy: { auto_update_enabled: true, cooldown_secs: 300 },
            artifacts: [{ arch: 'x86_64', version: '0.5.0-agent-self-update', sha256: 'abcdef1234567890'.repeat(4), size_bytes: 12000000 }],
            agents_total: 4,
            agents_up_to_date: 3,
            agents_outdated: 1,
            agents_unknown: 0
          };
        }
      };
    }
    if (url === '/api/v1/node-ops/agent-binary/policy' && opts.method === 'PUT') {
      return { ok: true, status: 200, async json() { return { policy: JSON.parse(opts.body) }; } };
    }
    if (url === '/api/v1/node-ops/agent-binary/deploy' && opts.method === 'POST') {
      return {
        ok: true,
        status: 200,
        async json() { return { mode: 'canary', dispatched: 1, remaining_agent_ids: ['agt-2'], errors: [] }; }
      };
    }
    if (url.startsWith('/api/v1/node-ops/jobs')) {
      return { ok: true, status: 200, async json() { return { jobs: [] }; } };
    }
    return { ok: true, status: 200, async json() { return {}; } };
  };

  const context = vm.createContext({
    document,
    window: { scrollTo() {}, addEventListener() {}, devicePixelRatio: 1, matchMedia: () => ({ addEventListener() {} }) },
    getComputedStyle: () => ({ getPropertyValue: () => '' }),
    matchMedia: () => ({ addEventListener() {} }),
    devicePixelRatio: 1,
    ResizeObserver: class { observe() {} disconnect() {} },
    requestAnimationFrame: fn => fn(0),
    localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    sessionStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    fetch,
    Intl,
    URL,
    URLSearchParams,
    Option: class { constructor(text = '', value = '') { this.text = text; this.value = value; this.textContent = text; } },
    Blob: class {},
    FormData: class {},
    setTimeout() {},
    clearTimeout() {},
    confirm: () => true,
    console
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext("state.session = { authenticated: true, role: 'super_admin' };", context);

  await vm.runInContext('loadAgentBinaryStatus()', context);
  assert.ok(fields.get('agentBinarySummary').textContent.includes('0.5.0-agent-self-update'));
  assert.ok(fields.get('agentBinarySummary').textContent.includes('업데이트 필요 1대'));

  fields.get('agentAutoUpdateToggle').checked = false;
  await vm.runInContext('toggleAgentAutoUpdate()', context);
  const putCall = calls.find(c => c.url === '/api/v1/node-ops/agent-binary/policy');
  assert.ok(putCall);
  assert.equal(JSON.parse(putCall.body).auto_update_enabled, false);

  await vm.runInContext("deployAgentBinary('canary')", context);
  const depCall = calls.find(c => c.url === '/api/v1/node-ops/agent-binary/deploy');
  assert.ok(depCall);
  assert.equal(JSON.parse(depCall.body).mode, 'canary');
  assert.ok(fields.get('agentBinaryActionStatus').textContent.includes('1대 배포됨'));
  assert.ok(fields.get('agentBinaryActionStatus').textContent.includes('카나리 대기 1대'));
});

test('Entity cross-links open CVE detail modal, host profile page, package analysis, and safe errata links without innerHTML', async () => {
  let cveModalInnerHtmlSets = 0;
  function makeNode(tag, trackInner = false) {
    const children = [];
    let text = '';
    const attrs = new Map();
    const classSet = new Set();
    return {
      tagName: tag.toUpperCase(),
      id: '',
      value: '',
      className: '',
      hidden: false,
      disabled: false,
      title: '',
      href: '',
      target: '',
      rel: '',
      style: {},
      dataset: {},
      children,
      childNodes: children,
      options: [],
      add(o) { this.options.push(o); },
      classList: {
        add(c) { classSet.add(c); },
        remove(c) { classSet.delete(c); },
        toggle(c, f) { if (f === undefined ? !classSet.has(c) : f) classSet.add(c); else classSet.delete(c); },
        contains(c) { return classSet.has(c); }
      },
      get textContent() { return text + children.map(c => c.textContent || '').join(''); },
      set textContent(v) { text = String(v); children.length = 0; },
      get innerHTML() { return ''; },
      set innerHTML(_v) { if (trackInner) cveModalInnerHtmlSets += 1; },
      appendChild(c) { children.push(c); return c; },
      append(...xs) { xs.forEach(x => { if (x) children.push(x); }); },
      replaceChildren(...xs) { text = ''; children.length = 0; xs.forEach(x => { if (x) children.push(x); }); },
      setAttribute(k, v) { attrs.set(k, String(v)); if (k === 'href') this.href = String(v); if (k === 'target') this.target = String(v); if (k === 'rel') this.rel = String(v); },
      getAttribute(k) { return attrs.get(k) || null; },
      removeAttribute(k) { attrs.delete(k); },
      addEventListener() {},
      focus() {},
      scrollIntoView() {},
      getBoundingClientRect() { return { width: 800, height: 600, left: 0, top: 0 }; },
      getContext() {
        return {
          save() {}, restore() {}, clearRect() {}, translate() {}, scale() {},
          beginPath() {}, moveTo() {}, lineTo() {}, stroke() {}, fill() {},
          arc() {}, fillText() {}, measureText() { return { width: 40 }; },
          setTransform() {}, roundRect() {}, fillRect() {}, strokeRect() {}
        };
      },
      querySelector(sel) {
        if (sel === 'canvas') return makeNode('canvas', false);
        return makeNode('div', false);
      },
      querySelectorAll() { return []; }
    };
  }

  const fields = new Map();
  const trackIds = new Set(['cveDetailModal', 'cveDetailModalTitle', 'cveDetailModalBadge', 'cveDetailModalActions', 'cveDetailModalBody', 'hostInfoModal', 'hostInfoModalTitle', 'hostInfoModalBadge', 'hostInfoModalActions', 'hostInfoModalBody']);
  const document = {
    getElementById(id) {
      if (!fields.has(id)) {
        const n = makeNode('div', trackIds.has(id));
        n.id = id;
        fields.set(id, n);
      }
      return fields.get(id);
    },
    createElement(tag) { return makeNode(tag, true); },
    createTextNode(t) { return { textContent: String(t) }; },
    querySelectorAll() { return []; },
    addEventListener() {}
  };

  const calls = [];
  const fetch = async (url, opts = {}) => {
    calls.push({ url, method: opts.method || 'GET', body: opts.body || null });
    if (url === '/api/v1/auth/me') {
      return { ok: true, status: 200, async json() { return { authenticated: true, username: 'admin', role: 'super_admin' }; } };
    }
    if (url === '/api/v1/agents' || url.startsWith('/api/v1/agents?')) {
      return {
        ok: true, status: 200,
        async json() { return [{ agent_id: 'agt-web1', hostname: 'web-node-1', os_version: '9.6', arch: 'x86_64' }]; }
      };
    }
    if (url === '/api/v1/vulns/cves/CVE-2026-9999') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            cve_id: 'CVE-2026-9999',
            found: true,
            title: 'Critical: openssl remote memory corruption',
            summary: 'TLS handshake heap overflow allowing remote code execution.',
            exploit_note: '공개 익스플로잇 확인 및 야생 악용 관측',
            severity: 'Critical',
            cvss_score: 9.8,
            cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            cwe: 'CWE-787',
            published_date: '2026-03-10',
            advisory_issued_date: '2026-03-12',
            has_kev: true,
            kev_date_added: '2026-03-14',
            kev_due_date: '2026-04-04',
            kev_ransomware: 'Known',
            kev_vendor_product: 'OpenSSL / OpenSSL',
            kev_required_action: 'Apply vendor security update immediately.',
            epss_score: 0.42,
            repo_advisories: [{ advisory_id: 'RHSA-2026:1234', title: 'Critical: openssl security update', issued_at: '2026-03-12', repo_id: 'rhel-9.6-baseos-x86_64' }]
          };
        }
      };
    }
    if (url === '/api/v1/agents/agt-web1/profile') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            agent_id: 'agt-web1',
            hostname: 'web-node-1',
            os_version: '9.6',
            arch: 'x86_64',
            hardware: {},
            operator_meta: { owners: ['ops'] }
          };
        }
      };
    }
    if (url.startsWith('/api/v1/node-ops/jobs')) {
      return { ok: true, status: 200, async json() { return { jobs: [] }; } };
    }
    if (url === '/api/v1/repocache/analyze' && opts.method === 'POST') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            not_found_targets: [],
            suggestions: {},
            graph: { nodes: [{ id: 'openssl', name: 'openssl', role: 'target', evr: '1:3.2.2' }], edges: [] },
            impact: { target_packages: ['openssl'], impacted_packages: [] }
          };
        }
      };
    }
    return { ok: true, status: 200, async json() { return {}; } };
  };

  const context = vm.createContext({
    document,
    window: { scrollTo() {}, addEventListener() {}, devicePixelRatio: 1, matchMedia: () => ({ addEventListener() {} }) },
    getComputedStyle: () => ({ getPropertyValue: () => '' }),
    matchMedia: () => ({ addEventListener() {} }),
    devicePixelRatio: 1,
    ResizeObserver: class { observe() {} disconnect() {} },
    requestAnimationFrame: fn => fn(0),
    localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    sessionStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    fetch,
    Intl,
    URL,
    URLSearchParams,
    Option: class { constructor(text = '', value = '') { this.text = text; this.value = value; this.textContent = text; } },
    Blob: class {},
    FormData: class {},
    setTimeout() {},
    clearTimeout() {},
    confirm: () => true,
    console
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext(`
    state.session = { authenticated: true, role: 'super_admin' };
    state.agents = [{ agent_id: 'agt-web1', hostname: 'web-node-1', os_version: '9.6', arch: 'x86_64' }];
    state.fleetCves = {
      items: [{
        cve_id: 'CVE-2026-9999',
        advisory_id: 'RHSA-2026:1234',
        severity: 'Critical',
        max_cvss: 9.8,
        max_epss: 0.42,
        has_kev: true,
        has_track_a: true,
        packages: ['openssl', 'openssl-libs'],
        distros: ['RHEL 9.6'],
        impact: { reboot_hosts_count: 0, service_restart_hosts_count: 1, affected_services: ['sshd.service'] },
        affected_hosts: [{
          agent_id: 'agt-web1',
          hostname: 'web-node-1',
          os_distro: 'RHEL 9.6',
          os_version: '9.6',
          package_name: 'openssl',
          installed_evr: '1:3.2.2-6.el9_5.1',
          fixed_evr: '1:3.5.9-1.el9_8.1',
          track: 'A',
          excepted: false
        }]
      }]
    };
  `, context);

  // 1. Safe advisory external URL validation
  const safeErrata = vm.runInContext("buildAdvisoryLink('RHSA-2026:1234')", context);
  assert.equal(safeErrata.tagName, 'A');
  assert.equal(safeErrata.href, 'https://access.redhat.com/errata/RHSA-2026%3A1234');
  assert.equal(safeErrata.target, '_blank');
  assert.equal(safeErrata.rel, 'noopener noreferrer');

  const unsafeErrata = vm.runInContext("buildAdvisoryLink('javascript:alert(1)')", context);
  assert.equal(unsafeErrata.tagName, 'SPAN');
  assert.equal(unsafeErrata.href, '');

  // 2. CVE detail modal opens with zero innerHTML and contains host/package links
  await vm.runInContext("openCveDetail('CVE-2026-9999')", context);
  assert.equal(fields.get('cveDetailModal').hidden, false);
  assert.equal(fields.get('cveDetailModalTitle').textContent, 'CVE-2026-9999');
  assert.ok(fields.get('cveDetailModalBadge').textContent.includes('CISA KEV'));
  assert.ok(fields.get('cveDetailModalBody').textContent.includes('web-node-1'));
  assert.ok(fields.get('cveDetailModalBody').textContent.includes('openssl'));
  assert.ok(fields.get('cveDetailModalBody').textContent.includes('2026-03-10'), 'offline published date must be shown');
  assert.ok(fields.get('cveDetailModalBody').textContent.includes('2026-03-14 야생 악용 확인'), 'offline KEV exploit date must be shown');
  assert.ok(fields.get('cveDetailModalBody').textContent.includes('랜섬웨어'), 'ransomware alert must be shown');
  assert.ok(fields.get('cveDetailModalBody').textContent.includes('원격 네트워크'), 'offline CVSS v3 Korean decode must be shown');
  assert.ok(fields.get('cveDetailModalBody').textContent.includes('메모리 범위 밖 쓰기'), 'offline CWE Korean explanation must be shown');
  assert.equal(cveModalInnerHtmlSets, 0, 'CVE detail modal must never assign innerHTML');

  // 3. Clicking (i) button opens host info modal cleanly without innerHTML
  await vm.runInContext("openHostInfoModal('agt-web1')", context);
  assert.equal(fields.get('hostInfoModal').hidden, false);
  assert.ok(fields.get('hostInfoModalTitle').textContent.includes('web-node-1'));
  assert.ok(fields.get('hostInfoModalBody').textContent.includes('즉시 패치 가능 1건'));
  assert.equal(cveModalInnerHtmlSets, 0, 'Host info modal must never assign innerHTML');

  // 4. Clicking host link closes modals, switches to hosts tab, and loads profile + history
  await vm.runInContext("openHostDetailPage('agt-web1')", context);
  assert.equal(fields.get('cveDetailModal').hidden, true);
  assert.equal(fields.get('hostInfoModal').hidden, true);
  assert.equal(vm.runInContext('currentView', context), 'hosts');
  assert.ok(calls.some(c => c.url === '/api/v1/agents/agt-web1/profile'));
  assert.ok(calls.some(c => c.url.includes('/api/v1/node-ops/jobs?agent_id=agt-web1')));

  // 4. Clicking package link jumps to graph tab and analyzes the package
  await vm.runInContext("openPackageEntity('openssl', 'agt-web1')", context);
  assert.equal(vm.runInContext('currentView', context), 'graph');
  assert.equal(fields.get('standalonePkgInput').value, 'openssl');
  assert.equal(fields.get('standaloneOsVer').value, '9.6');
  assert.ok(calls.some(c => c.url === '/api/v1/repocache/analyze' && c.method === 'POST'));
});

test('Package dependency details render capability mapping and offline airgap mirror discovery/import works without innerHTML', async () => {
  let offlineInnerHtmlSets = 0;
  function makeNode(tag, trackInner = false) {
    const children = [];
    let text = '';
    let html = '';
    const attrs = new Map();
    return {
      tagName: tag.toUpperCase(),
      id: '',
      value: '',
      checked: true,
      className: '',
      hidden: false,
      disabled: false,
      title: '',
      style: {},
      dataset: {},
      children,
      childNodes: children,
      options: [],
      add(o) { this.options.push(o); },
      get textContent() { return text + children.map(c => c.textContent || '').join(''); },
      set textContent(v) { text = String(v); children.length = 0; },
      get innerHTML() { return html; },
      set innerHTML(v) { html = String(v); if (trackInner) offlineInnerHtmlSets += 1; },
      appendChild(c) { children.push(c); return c; },
      append(...xs) { xs.forEach(x => { if (x) children.push(x); }); },
      replaceChildren(...xs) { text = ''; children.length = 0; xs.forEach(x => { if (x) children.push(x); }); },
      setAttribute(k, v) { attrs.set(k, String(v)); },
      getAttribute(k) { return attrs.get(k) || null; },
      removeAttribute(k) { attrs.delete(k); },
      addEventListener() {},
      focus() {},
      querySelector() { return null; },
      querySelectorAll() { return []; }
    };
  }

  const fields = new Map();
  const trackIds = new Set(['offlineMirrorDiscoveredBody', 'offlineMirrorStatus', 'offlineMirrorSelBadge', 'offlineSingleProbeBox']);
  const document = {
    getElementById(id) {
      if (!fields.has(id)) {
        const n = makeNode('div', trackIds.has(id));
        n.id = id;
        fields.set(id, n);
      }
      return fields.get(id);
    },
    createElement(tag) { return makeNode(tag, true); },
    createTextNode(t) { return { textContent: String(t) }; },
    querySelectorAll() { return []; },
    addEventListener() {}
  };

  const calls = [];
  const fetch = async (url, opts = {}) => {
    calls.push({ url, method: opts.method || 'GET', body: opts.body || null });
    if (url === '/api/v1/auth/me') {
      return { ok: true, status: 200, async json() { return { authenticated: true, username: 'admin', role: 'super_admin' }; } };
    }
    if (url.startsWith('/api/v1/repocache/package-detail')) {
      return {
        ok: true, status: 200,
        async json() {
          return {
            name: 'openssh-server',
            repo_id: 'rhel-9.6-baseos-x86_64',
            nevra: 'openssh-server-8.7p1-45.el9.x86_64',
            evr: '0:8.7p1-45.el9',
            arch: 'x86_64',
            size_bytes: 512000,
            build_time: 1700000000,
            srpm_name: 'openssh-8.7p1-45.el9.src.rpm',
            summary: 'An open source SSH server daemon',
            description: 'OpenSSH server',
            direct_dependencies: [{
              name: 'openssl-libs',
              repo_id: 'rhel-9.6-baseos-x86_64',
              nevra: 'openssl-libs-1:3.2.2-6.el9_5.1.x86_64',
              evr: '1:3.2.2-6.el9_5.1',
              arch: 'x86_64',
              size_bytes: 2200000,
              via_capability: 'libcrypto.so.3()(64bit)',
              via_capabilities: ['libcrypto.so.3()(64bit)', 'libcrypto.so.3(OPENSSL_3.0.0)(64bit)']
            }],
            reverse_dependents: [{
              name: 'cockpit-system',
              repo_id: 'rhel-9.6-appstream-x86_64',
              nevra: 'cockpit-system-311-1.el9.noarch',
              evr: '0:311-1.el9',
              arch: 'noarch',
              via_capability: 'openssh-server',
              via_capabilities: ['openssh-server']
            }],
            reverse_total_count: 1,
            missing_dependencies: [],
            requires_resolved: [{
              capability: 'libcrypto.so.3(OPENSSL_3.0.0)(64bit)',
              name: 'libcrypto.so.3(OPENSSL_3.0.0)(64bit)',
              kind: 'library',
              status: 'resolved',
              providers: [{ name: 'openssl-libs', evr: '1:3.2.2-6.el9_5.1', repo_id: 'rhel-9.6-baseos-x86_64', nevra: 'openssl-libs-1:3.2.2-6.el9_5.1.x86_64' }]
            }],
            systemd_units: ['sshd.service'],
            transitive_summary: { forward_total: 14, forward_by_depth: [1, 5, 8], forward_truncated: false, reverse_total: 2, reverse_by_depth: [1, 1, 0], reverse_truncated: false },
            provides: ['openssh-server = 8.7p1-45.el9', '/usr/sbin/sshd'],
            provides_total: 2,
            requires: ['libcrypto.so.3(OPENSSL_3.0.0)(64bit)'],
            requires_total: 1,
            available_versions: []
          };
        }
      };
    }
    if (url === '/api/v1/repocache/mirror/discover' && opts.method === 'POST') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            mirror_root: '/mnt/smb_storage/rhel-mirror',
            discovered_count: 2,
            discovered_repos: [
              { repo_id: 'rhel-9.6-baseos-x86_64', source_url: '/mnt/smb_storage/rhel-mirror/repos/rhel-9.6-baseos-x86_64', priority: 20, selected_packages: 1850, already_registered: true, enabled: true },
              { repo_id: 'rhel-9.8-baseos-x86_64', source_url: '/mnt/smb_storage/rhel-mirror/repos/rhel-9.8-baseos-x86_64', priority: 20, selected_packages: 1920, already_registered: false, enabled: false }
            ]
          };
        }
      };
    }
    if (url === '/api/v1/repocache/mirror/import' && opts.method === 'POST') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            mirror_root: '/mnt/smb_storage/rhel-mirror',
            discovered_count: 2,
            imported_count: 1,
            synced: true,
            imported_repos: [{ repo_id: 'rhel-9.8-baseos-x86_64' }]
          };
        }
      };
    }
    if (url === '/api/v1/repocache/config') {
      return {
        ok: true, status: 200,
        async json() {
          return {
            config_path: 'data/config/repos.json',
            mirror_root: '/mnt/smb_storage/rhel-mirror',
            allowed_mirror_roots: ['/mnt/smb_storage/rhel-mirror'],
            settings: {},
            repositories: []
          };
        }
      };
    }
    return { ok: true, status: 200, async json() { return {}; } };
  };

  const context = vm.createContext({
    document,
    window: { scrollTo() {}, addEventListener() {} },
    localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    sessionStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    fetch,
    Intl,
    URL,
    URLSearchParams,
    Option: class { constructor(text = '', value = '') { this.text = text; this.value = value; this.textContent = text; } },
    Blob: class {},
    FormData: class {},
    setTimeout() {},
    clearTimeout() {},
    confirm: () => true,
    console
  });
  const source = readFileSync(new URL('../../crates/rhel-server/web/console.js', import.meta.url), 'utf8');
  vm.runInContext(source, context);
  vm.runInContext("state.session = { authenticated: true, role: 'super_admin' };", context);

  // 1. Rich package dependency details
  await vm.runInContext("loadPackageDetail('openssh-server', 'x86_64', '9.6', 'pkgDetailCard')", context);
  const detailHtml = fields.get('pkgDetailCard').innerHTML;
  assert.ok(detailHtml.includes('libcrypto.so.3(OPENSSL_3.0.0)(64bit)'));
  assert.ok(detailHtml.includes('openssl-libs'));
  assert.ok(detailHtml.includes('cockpit-system'));
  assert.ok(detailHtml.includes('sshd.service'));
  assert.ok(detailHtml.includes('전이(3-hop) 14개'));

  // 2. Offline / airgap mirror discovery & import (default selects unregistered repos)
  document.getElementById('offlineMirrorRootInput').value = '/mnt/smb_storage/rhel-mirror';
  await vm.runInContext('discoverOfflineMirror()', context);
  assert.equal(fields.get('offlineMirrorDiscoveredWrap').hidden, false);
  assert.ok(fields.get('offlineMirrorSelBadge').textContent.includes('1 / 2개 선택'));
  assert.ok(fields.get('offlineMirrorDiscoveredBody').textContent.includes('rhel-9.8-baseos-x86_64'));
  assert.equal(offlineInnerHtmlSets, 0, 'offline mirror discovery must not assign innerHTML');

  await vm.runInContext('importOfflineMirror()', context);
  const impCall = calls.find(c => c.url === '/api/v1/repocache/mirror/import' && c.method === 'POST');
  assert.ok(impCall, 'importOfflineMirror must POST to /api/v1/repocache/mirror/import');
  const impBody = JSON.parse(impCall.body);
  assert.deepEqual(impBody.only, ['rhel-9.8-baseos-x86_64']);
  assert.equal(impBody.sync, true);
  assert.equal(offlineInnerHtmlSets, 0);
});
