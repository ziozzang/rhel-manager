function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[c]);
}

const state = {
  health: null,
  scans: [],
  admins: [],
  agents: [],
  jobs: [],
  campaigns: [],
  audit: null,
  repoSources: null,
  repoPackages: null,
  secDbJobs: null,
  currentScanId: null,
  summary: null,
  graph: null,
  impact: null,
  bundlePlan: null,
  selectedPkgs: new Set(),
  selectedJobId: null,
  filter: 'all'
};

const byId = id => document.getElementById(id);
let currentView = 'repo';
let jobsRequest = 0;
let importRequest = 0;
let pollTimer;

const listFilters = new Map();
const nameOrder = new Intl.Collator('ko', { numeric: true, sensitivity: 'base' });

function listItems(id, items, sortKey, searchFields) {
  const { query, order } = listFilters.get(id) || {};
  let result = items;
  if (query) {
    result = result.filter(item => searchFields(item).join(' ').toLocaleLowerCase().includes(query));
  }
  if (order) {
    result = [...result].sort((a, b) =>
      nameOrder.compare(sortKey(a), sortKey(b)) * (order === 'asc' ? 1 : -1));
  }
  return result;
}

function emptyRow(columns, message = '검색 조건에 맞는 항목이 없습니다.') {
  return '<tr><td colspan="' + columns + '">' + message + '</td></tr>';
}

function setupListTools() {
  const renderers = {
    repoSourcesBody: renderRepoList, repoPkgBody: renderRepoPackages, findingsBody: renderFindings,
    bundleBody: renderBundleItems, adminsBody: renderAdminsTable, agentsBody: renderAgentsTable,
    jobsBody: renderJobsTable, auditBody: renderAudit, campaignsBox: renderCampaigns,
    secdbJobsBox: renderSecDbJobs
  };
  document.querySelectorAll('[data-list]').forEach(tools => {
    const search = tools.querySelector('input');
    const sort = tools.querySelector('select');
    const update = () => {
      listFilters.set(tools.dataset.list, {
        query: search?.value.trim().toLocaleLowerCase() || '', order: sort.value
      });
      renderers[tools.dataset.list]();
    };
    search?.addEventListener('input', update);
    sort.addEventListener('change', update);
  });
}

function notify(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, 4200);
}

// --- 운영 토큰 저장소 ---
// 입력한 토큰은 브라우저 세션 저장소에만 보관되고, 새로 고침해도 유지된다.
// 값 자체를 화면 기록이나 콘솔 로그에 남기지 않는다.
const TOKEN_ROLES = {
  superadmin: '최고 관리자 토큰',
  reload: '저장소·Sec-DB 관리 토큰(reload)'
};
const tokenMemory = {};

function tokenStorage() {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      const probe = 'rhelmgr-probe';
      window.sessionStorage.setItem(probe, '1');
      window.sessionStorage.removeItem(probe);
      return window.sessionStorage;
    }
  } catch (e) { /* 세션 저장소를 못 쓰는 환경: 메모리로만 유지 */ }
  return null;
}

function getToken(role) {
  const storage = tokenStorage();
  return (storage ? storage.getItem('rhelmgr.token.' + role) : tokenMemory[role]) || '';
}

function setToken(role, value) {
  const storage = tokenStorage();
  if (storage) {
    if (value) storage.setItem('rhelmgr.token.' + role, value);
    else storage.removeItem('rhelmgr.token.' + role);
  }
  tokenMemory[role] = value || '';
  syncTokenInputs();
}

function syncTokenInputs() {
  document.querySelectorAll('[data-token-role]').forEach(input => {
    if (document.activeElement !== input) input.value = getToken(input.dataset.tokenRole);
  });
  document.querySelectorAll('[data-token-clear]').forEach(btn => {
    btn.style.display = getToken(btn.dataset.tokenClear) ? '' : 'none';
  });
  const badge = document.getElementById('tokenBadge');
  if (badge) {
    const set = Object.keys(TOKEN_ROLES).filter(r => getToken(r));
    badge.textContent = set.length
      ? set.map(r => (r === 'superadmin' ? '관리자' : '저장소')).join(' · ') + ' 저장됨'
      : '미입력';
    badge.className = 'pill';
  }
}

function adminHeaders(extra = {}) {
  const token = getToken('superadmin');
  return token ? { ...extra, Authorization: 'Bearer ' + token } : extra;
}

function apiFetch(path, options = {}) {
  return fetch(path, { ...options, headers: { ...adminHeaders(), ...options.headers } });
}

function maintenanceHeaders(role, extra = {}) {
  const token = getToken(role);
  return token ? { ...extra, Authorization: 'Bearer ' + token } : extra;
}

// 저장소 관리·최고 관리자 권한이 필요한 요청의 공통 통로.
// 토큰이 없거나 거부되면 한국어로 이유를 알려 주고 null을 돌려준다.
async function maintenanceFetch(role, path, options = {}) {
  const token = getToken(role);
  if (!token) {
    notify('운영 토큰이 필요합니다. "' + TOKEN_ROLES[role] + '" 입력칸에 토큰을 넣어 주세요.');
    return null;
  }
  const res = await fetch(path, {
    ...options,
    headers: { ...maintenanceHeaders(role), ...(options.headers || {}) }
  });
  if (res.status === 401 || res.status === 403) {
    let detail = '';
    try { detail = (await res.json()).error || ''; } catch (e) { /* 본문 없음 */ }
    const reason = res.status === 401
      ? '운영 토큰이 필요합니다. 토큰이 비었거나 올바르지 않습니다. (401)'
      : '이 토큰에는 이 작업을 할 권한이 없습니다. ' + TOKEN_ROLES[role] + '이(가) 맞는지 확인해 주세요. (403)';
    notify(reason + (detail ? ' — ' + detail : ''));
    return null;
  }
  return res;
}

async function switchTab(name) {
  const panel = byId('tab-' + name);
  if (!panel) return;
  currentView = name;
  const stage = panel.dataset.stage;
  document.querySelectorAll('[data-tab]').forEach(link => {
    if (link.dataset.tab === name) {
      link.setAttribute('aria-current', 'page');
      byId('pageTitle').textContent = link.lastElementChild.textContent;
    } else link.removeAttribute('aria-current');
  });
  document.querySelectorAll('.tab-panel').forEach(p => { p.hidden = p !== panel; });
  document.querySelectorAll('[data-step]').forEach(step => {
    if (step.dataset.step === stage) step.setAttribute('aria-current', 'step');
    else step.removeAttribute('aria-current');
  });
  byId('workflowSteps').hidden = !stage;
  byId('pageLocation').textContent = stage ? '운영 절차 · ' + stage + ' / 4' : '관리';
  byId('pageDescription').textContent = panel.dataset.description;
  byId('hostContext').hidden = !['vuln', 'graph', 'rollout', 'hosts'].includes(name);
  byId('pageTitle').focus({ preventScroll: true });
  window.scrollTo(0, 0);
  clearTimeout(pollTimer);
  if (name === 'repo' && getToken('reload')) await loadRepoSources();
  if (name === 'graph') renderGraph();
  if (name === 'secdb') {
    await Promise.all([pollSecDbJobs(), loadSecDbImportStatus()]);
  }
  if (name === 'hosts') await loadHostsAndAdmins();
  if (name === 'rollout') {
    await loadJobsAndCampaigns();
    if (currentView === 'rollout') await planBundle();
  }
  if (name === 'audit') await loadAudit();
  if (name === 'system' && getToken('superadmin')) await loadSystemStatus();
}

document.querySelectorAll('[data-tab]').forEach(tab => {
  tab.addEventListener('click', () => switchTab(tab.dataset.tab).catch(reportRequestError));
});

function reportRequestError() {
  notify('요청을 마치지 못했습니다. 연결과 접근 토큰을 확인한 뒤 다시 시도하세요.');
}

document.getElementById('hostSelect').addEventListener('change', (e) => {
  loadScan(e.target.value);
});

document.getElementById('scanFileInput').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  if (file.name.endsWith('.sqlite')) {
    const buf = await file.arrayBuffer();
    const res = await apiFetch('/api/v1/scans/rpmdb', {
      method: 'POST',
      headers: adminHeaders({
        'Content-Type': 'application/octet-stream',
        'X-Hostname': file.name.replace(/\.sqlite$/, '')
      }),
      body: buf
    });
    if (!res.ok) { alert('rpmdb 업로드 실패: ' + await res.text()); return; }
    const created = await res.json();
    notify(`rpmdb.sqlite 업로드 완료 (${created.hostname})`);
    await refreshAll(created.scan_id);
  } else {
    const text = await file.text();
    const res = await apiFetch('/api/v1/scans', {
      method: 'POST',
      headers: adminHeaders({ 'Content-Type': 'application/json' }),
      body: text
    });
    if (!res.ok) { alert('스캔 JSON 업로드 실패: ' + await res.text()); return; }
    const created = await res.json();
    notify(`스캔 업로드 완료 (${created.hostname})`);
    await refreshAll(created.scan_id);
  }
  e.target.value = '';
});

async function refreshWorkspace() {
  if (currentView === 'rollout' || currentView === 'hosts') {
    await switchTab(currentView);
    return;
  }
  await Promise.all([refreshAll(state.currentScanId), switchTab(currentView)]);
}

async function refreshAll(preferredScanId) {
  const [health, scans, agents, jobs, campaigns] = await Promise.all([
    apiFetch('/api/v1/health').then(r => r.json()),
    apiFetch('/api/v1/scans').then(r => r.json()),
    apiFetch('/api/v1/agents').then(r => r.json()),
    apiFetch('/api/v1/jobs').then(r => r.json()),
    apiFetch('/api/v1/campaigns').then(r => r.json())
  ]);

  state.health = health;
  state.scansAvailable = Array.isArray(scans);
  state.agentsAvailable = Array.isArray(agents);
  state.jobsAvailable = Array.isArray(jobs);
  state.campaignsAvailable = Array.isArray(campaigns);
  state.scans = Array.isArray(scans) ? scans : [];
  state.agents = Array.isArray(agents) ? agents : [];
  state.jobs = Array.isArray(jobs) ? jobs : [];
  state.campaigns = Array.isArray(campaigns) ? campaigns : [];

  const dbBadge = document.getElementById('daemonBadge');
  dbBadge.textContent = health.server_version ? 'v' + health.server_version : '확인 불가';
  const count = n => typeof n === 'number' ? n.toLocaleString('ko-KR') : '—';
  byId('repoCount').textContent = count(health.repos?.length);
  byId('repoPackages').textContent = count(health.repo_packages);
  byId('repoNotices').textContent = count(health.advisory_count);
  byId('secdbBackendBadge').textContent = [health.secdb_version, health.secdb_backend,
    health.secdb_sha256?.slice(0,12)].filter(Boolean).join(' · ') || '자료 확인 전';

  const ab = byId('auditBadge');
  if (typeof health.audit_chain_valid === 'boolean') {
    ab.textContent = health.audit_chain_valid ? '기록 무결성 정상' : '기록 무결성 오류';
    ab.className = 'pill ' + (health.audit_chain_valid ? 'pill-safe' : 'pill-kev');
  } else {
    ab.textContent = '무결성 확인 전';
    ab.className = 'pill';
  }

  const activeAdmins = state.admins.filter(a => a.active);
  ['regAdminSelect', 'enrollAdminSelect'].forEach(id => {
    const el = document.getElementById(id);
    if (!el) return;
    el.innerHTML = activeAdmins.map(a =>
      `<option value="${escapeHtml(a.username)}">${escapeHtml(a.username)} (${escapeHtml(a.role)})</option>`
    ).join('');
  });

  const activeAgts = state.agents.filter(a => !a.revoked);
  const rootAgts = activeAgts.filter(a => a.root_capable).length;
  const rebootAgts = activeAgts.filter(a => a.reboot_required).length;
  document.getElementById('kpiAgents').textContent = state.agentsAvailable ? activeAgts.length : '—';
  document.getElementById('kpiAgentsSub').textContent = state.agentsAvailable ? `root 가능 ${rootAgts}대 · 재부팅 필요 ${rebootAgts}대` : '조회 권한 확인';
  document.getElementById('kpiJobs').textContent = state.jobsAvailable ? state.jobs.length : '—';
  document.getElementById('kpiCampaignsSub').textContent = state.campaignsAvailable ? `배포 캠페인 ${state.campaigns.length}건` : '조회 권한 확인';

  const sel = document.getElementById('hostSelect');
  const keepId = preferredScanId || state.currentScanId;
  sel.innerHTML = '';
  state.scans.forEach(s => {
    const opt = document.createElement('option');
    opt.value = s.scan_id;
    const owner = (s.meta && s.meta.assigned_admin) ? ` · 담당:${s.meta.assigned_admin}` : '';
    opt.textContent = `${s.hostname} (취약 ${s.vulnerable_packages}건${owner})`;
    sel.appendChild(opt);
  });

  if (state.scans.length > 0) {
    const targetId = state.scans.some(s => s.scan_id === keepId) ? keepId : state.scans[0].scan_id;
    sel.value = targetId;
    await loadScan(targetId, true);
  } else {
    sel.add(new Option(Array.isArray(scans) ? '등록된 스캔 없음' : '스캔 조회 권한 확인', ''));
    state.currentScanId = null;
    state.graph = null;
    state.selectedPkgs.clear();
    state.bundlePlan = null;
    state.impact = null;
    ['kpiTotal', 'kpiVuln', 'kpiKev', 'kpiFindings', 'kpiHostMeta'].forEach(id => { byId(id).textContent = '—'; });
    updateSelectedKPI();
    byId('impactPanel').innerHTML = initialImpactPanel;
    renderGraph();
    state.summary = null;
    renderFindings();
  }

  renderAdminsTable();
  renderAgentsTable();
  renderCampaigns();
  renderJobsTable();
}

async function loadScan(scanId, preserveSelection = false) {
  const changedScan = state.currentScanId !== scanId;
  state.currentScanId = scanId;
  if (changedScan || !preserveSelection) {
    state.selectedPkgs.clear();
    state.impact = null;
    state.bundlePlan = null;
  }

  const [summary, graph] = await Promise.all([
    apiFetch(`/api/v1/scans/${scanId}/summary`).then(r => r.json()),
    apiFetch(`/api/v1/scans/${scanId}/graph`).then(r => r.json())
  ]);
  if (scanId !== state.currentScanId) return;
  state.summary = summary;
  if (changedScan) byId('impactPanel').innerHTML = initialImpactPanel;
  state.graph = graph;

  const owner = (summary.meta && summary.meta.assigned_admin) ? summary.meta.assigned_admin : '미할당';
  document.getElementById('kpiTotal').textContent = summary.total_packages;
  document.getElementById('kpiHostMeta').textContent = `${summary.hostname} · 담당: ${owner}`;
  document.getElementById('kpiVuln').textContent = summary.vulnerable_packages;
  document.getElementById('kpiFindings').textContent =
    `Crit ${summary.critical_count} / Imp ${summary.important_count} / Mod ${summary.moderate_count}`;
  document.getElementById('kpiKev').textContent = summary.kev_count;
  updateSelectedKPI();

  renderFindings();
  renderGraph();
}

function updateSelectedKPI() {
  document.getElementById('kpiSelected').textContent = state.selectedPkgs.size;
}

function setFilter(f) {
  state.filter = f;
  document.querySelectorAll('[data-click=setFilter]').forEach(b => b.setAttribute('aria-pressed', JSON.parse(b.dataset.args)[0] === f));
  renderFindings();
}

function togglePkg(pkgName) {
  if (state.selectedPkgs.has(pkgName)) state.selectedPkgs.delete(pkgName);
  else state.selectedPkgs.add(pkgName);
  updateSelectedKPI();
  renderFindings();
}

function selectByCriteria(mode) {
  if (!state.summary) return;
  (state.summary.findings || []).forEach(f => {
    if (mode === 'kev' && f.has_kev) state.selectedPkgs.add(f.package_name);
    if (mode === 'high' && (f.severity === 'Critical' || f.severity === 'Important' || f.has_kev)) {
      state.selectedPkgs.add(f.package_name);
    }
  });
  updateSelectedKPI();
  renderFindings();
}

function clearSelection() {
  graphView?.focus(null);
  byId('impactPanel').innerHTML = initialImpactPanel;
  state.selectedPkgs.clear();
  state.impact = null;
  updateSelectedKPI();
  renderFindings();
  renderGraph();
}

function renderFindings() {
  const tbody = document.getElementById('findingsBody');
  if (!state.summary) {
    tbody.innerHTML = emptyRow(8, state.scansAvailable === false ? '스캔 목록을 볼 수 없습니다. 최고 관리자 토큰을 확인하세요.' : '스캔 파일을 열어 호스트의 패키지를 판정하세요.');
    return;
  }
  const findings = (state.summary && state.summary.findings) || [];
  const q = document.getElementById('searchInput').value.trim().toLowerCase();

  const filtered = listItems('findingsBody', findings, f => f.package_name).filter(f => {
    if (state.filter === 'kev' && !f.has_kev) return false;
    if (state.filter === 'critical' && f.severity.toLowerCase() !== 'critical') return false;
    if (state.filter === 'important' && f.severity.toLowerCase() !== 'important') return false;
    if (q) {
      const hay = [f.package_name, f.advisory_id, f.title, ...(f.cves||[]).map(c => c.id)].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:24px;">현재 조건에 해당하는 취약 패키지가 없습니다.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.map(f => {
    const checked = state.selectedPkgs.has(f.package_name) ? 'checked' : '';
    const sevClass = 'pill-' + f.severity.toLowerCase();
    const kevHtml = f.has_kev
      ? `<span class="pill pill-kev">CISA KEV</span><div style="font-size:11px;color:var(--crit);margin-top:2px;">EPSS ${escapeHtml((f.max_epss*100).toFixed(1))}%</div>`
      : `<span style="font-size:11.5px;color:var(--muted);">EPSS ${escapeHtml((f.max_epss*100).toFixed(1))}%</span>`;
    const cveHtml = (f.cves || []).slice(0, 3).map(c =>
      `<div style="margin-bottom:3px;"><span class="mono" style="color:var(--accent);">${escapeHtml(c.id)}</span> (${escapeHtml(c.cvss_score)})</div>`
    ).join('') || `<span style="color:var(--muted);font-size:11.5px;">${escapeHtml(f.title)}</span>`;

    return `<tr>
      <td><input type="checkbox" aria-label="${escapeHtml(f.package_name)} 선택" ${escapeHtml(checked)} data-change="togglePkg" data-args="${escapeHtml(JSON.stringify([f.package_name]))}" /></td>
      <td><strong>${escapeHtml(f.package_name)}</strong><div style="font-size:11px;color:var(--muted);">Risk ${escapeHtml(f.risk_score)}</div></td>
      <td class="mono">${escapeHtml(f.installed_evr)}<br/><span style="color:var(--safe);">→ ${escapeHtml(f.fixed_evr)}</span></td>
      <td><span class="mono">${escapeHtml(f.advisory_id)}</span></td>
      <td><span class="pill ${escapeHtml(sevClass)}">${escapeHtml(f.severity)}</span> <span class="mono">${escapeHtml(f.max_cvss.toFixed(1))}</span></td>
      <td>${kevHtml}</td>
      <td>${cveHtml}</td>
      <td>
        <button class="sm" data-click="inspectSingleInGraph" data-args="${escapeHtml(JSON.stringify([f.package_name]))}">영향도</button>
      </td>
    </tr>`;
  }).join('');
}



async function inspectSingleInGraph(pkgName) {
  state.selectedPkgs.add(pkgName);
  document.getElementById('secdbBlastPkg').value = pkgName;
  updateSelectedKPI();
  await switchTab('graph');
  graphView.focus(pkgName, true);
  await runImpactForSelected();
}

// --- TAB 2: Graph, Impact & Removal Safety ---
const initialImpactPanel = byId('impactPanel').innerHTML;
let impactRequest = 0;
async function runImpactForSelected() {
  const request = ++impactRequest;
  const scan = state.currentScanId;
  const pkgs = Array.from(state.selectedPkgs);
  if (pkgs.length === 0 || !state.currentScanId) return;
  const res = await apiFetch(`/api/v1/scans/${state.currentScanId}/impact`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packages: pkgs })
  });
  const impact = await res.json();
  if (request !== impactRequest || scan !== state.currentScanId || !pkgs.every(p => state.selectedPkgs.has(p))
      || pkgs.length !== state.selectedPkgs.size) return;
  if (!res.ok) { notify(impact.error || '영향도 조회 실패'); return; }
  state.impact = impact;
  renderGraph();
  const imp = state.impact;
  const chips = arr => (arr && arr.length) ? arr.map(x => `<span class="chip">${escapeHtml(x)}</span>`).join('') : '<span style="color:var(--muted);font-size:11.5px;">없음</span>';
  document.getElementById('impactPanel').innerHTML = `
    <div class="card-title">
      <span>호스트 업그레이드 영향도</span>
      <span class="pill pill-important">위험도: ${escapeHtml(imp.risk_level)}</span>
    </div>
    <div style="font-size:12px;color:var(--muted);margin-bottom:10px;">${escapeHtml(imp.summary)}</div>
    <div style="font-size:12px;font-weight:600;">업그레이드 대상 (${escapeHtml(imp.target_packages.length)})</div>
    <div class="chip-list" style="margin-bottom:8px;">${chips(imp.target_packages)}</div>
    <div style="font-size:12px;font-weight:600;color:var(--blast);">역의존 패키지 (${escapeHtml(imp.reverse_dependents.length)})</div>
    <div class="chip-list" style="margin-bottom:8px;">${chips(imp.reverse_dependents)}</div>
    <div style="font-size:12px;font-weight:600;color:var(--imp);">재시작 대상 systemd 서비스 (${escapeHtml((imp.impacted_services||[]).length)})</div>
    <div class="chip-list" style="margin-bottom:8px;">${chips(imp.impacted_services)}</div>
    <div style="font-size:12px;font-weight:600;">권장 적용 순서</div>
    <div class="mono" style="color:var(--muted);margin-top:4px;">${escapeHtml((imp.upgrade_order||[]).join(' → '))}</div>
  `;
}

async function runRemovalImpactForSelected() {
  const pkgs = Array.from(state.selectedPkgs);
  if (pkgs.length === 0 || !state.currentScanId) {
    alert('제거 안전성을 검사할 패키지를 먼저 선택하세요.');
    return;
  }
  const res = await apiFetch(`/api/v1/scans/${state.currentScanId}/removal-impact`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packages: pkgs })
  });
  const rem = await res.json();
  const badge = rem.safe_to_remove
    ? '<span class="pill pill-safe">안전 제거 가능</span>'
    : '<span class="pill pill-kev">제거 위험 / 보호됨</span>';
  const chips = arr => (arr && arr.length) ? arr.map(x => `<span class="chip">${escapeHtml(x)}</span>`).join('') : '<span style="color:var(--muted);font-size:11.5px;">없음</span>';
  document.getElementById('impactPanel').innerHTML = `
    <div class="card-title"><span>패키지 제거 영향도 검사</span>${badge}</div>
    <div style="font-size:12px;color:var(--muted);margin-bottom:8px;">${escapeHtml(rem.summary)}</div>
    <div style="font-size:12px;font-weight:600;color:var(--kev);">보호 패키지 충돌</div>
    <div class="chip-list" style="margin-bottom:8px;">${chips(rem.protected_conflicts)}</div>
    <div style="font-size:12px;font-weight:600;color:var(--crit);">깨지는 상위 의존 패키지 (${escapeHtml((rem.broken_dependents||[]).length)})</div>
    <div class="chip-list" style="margin-bottom:8px;">${chips(rem.broken_dependents)}</div>
    <div class="code-box">${escapeHtml(rem.dry_run_command)}</div>
  `;
}

async function queryRepoBlastRadius() {
  const pkg = document.getElementById('secdbBlastPkg').value.trim();
  if (!pkg) { alert('조회할 패키지명을 입력하세요.'); return; }
  const res = await apiFetch(`/api/v1/secdb/blast-radius?pkg=${encodeURIComponent(pkg)}&max_depth=5`);
  const data = await res.json();
  if (!res.ok) {
    document.getElementById('impactPanel').innerHTML =
      `<div class="card-title">Sec-DB 전체 역의존 조회</div><div style="font-size:12px;color:var(--crit);">${escapeHtml(data.error)} (SQLite Sec-DB 활성화 시 지원됩니다)</div>`;
    return;
  }
  const impacted = data.impacted_packages || [];
  document.getElementById('impactPanel').innerHTML = `
    <div class="card-title">
      <span>Sec-DB 리포 전체 Blast Radius</span>
      <span class="pill pill-blast">총 ${escapeHtml(data.total_impacted)}개 패키지</span>
    </div>
    <div style="font-size:12px;color:var(--muted);margin-bottom:8px;">기준 패키지: <code>${escapeHtml(pkg)}</code></div>
    <div class="chip-list" style="max-height:340px;overflow-y:auto;">
      ${impacted.slice(0, 80).map(p => `<span class="chip">${escapeHtml(p.name)} (d=${escapeHtml(p.depth)})</span>`).join('')}
    </div>
  `;
}

// Layout and label measurements are reused until the server supplies a new graph.
// Camera coordinates are in graph units; pointer and keyboard steps are in CSS pixels.
function createGraphView() {
  const viewport = byId('graphViewport');
  const canvas = viewport.querySelector('canvas');
  const ctx = canvas.getContext('2d');
  const query = byId('graphQuery');
  const cardHeight = 52, rowStep = 86, gutter = 112, pad = 36;
  const nameFont = '600 13px system-ui', versionFont = '11px monospace';
  const colors = {};
  function readColors() {
    const style = getComputedStyle(canvas);
    for (const key of ['panel', 'text', 'muted', 'border', 'edge', 'graph-selected', 'graph-neighbor', 'graph-reverse',
                       'kev', 'crit', 'imp', 'mod', 'safe']) {
      colors[key] = style.getPropertyValue('--' + key).trim();
    }
    cache = null;
    invalidate();
  }
  const severity = new Map(Object.entries({ KEV: 'kev', Critical: 'crit', Important: 'imp', Moderate: 'mod', Safe: 'safe' }));
  const cardsById = new Map(), links = [];
  let cards = [], source, focused = null, targets = new Set(), reverse = new Set();
  let worldW = 1, worldH = 1, width = 0, height = 0, scale = 1, cx = 0, cy = 0;
  let frame = 0, drag = null, fitting = false, cache = null;
  let sharpnessTimer;
  const clamp = (value, low, high) => Math.max(low, Math.min(value, high));
  const fitScale = () => Math.min(5, width / worldW, height / worldH);

  function layout(graph) {
    const sameScan = graph?.scan_id && graph.scan_id === source?.scan_id;
    source = graph;
    cardsById.clear();
    links.length = 0;
    const columns = new Map();
    cards = (graph?.nodes || []).map(node => {
      if (!columns.has(node.layer)) columns.set(node.layer, []);
      const column = columns.get(node.layer);
      const card = { node, row: column.length, neighbors: new Set() };
      column.push(card);
      if (!cardsById.has(node.id)) cardsById.set(node.id, card);
      return card;
    });
    const ordered = [...columns.entries()].sort(([a], [b]) => a - b);
    worldH = 2 * pad + Math.max(1, ...ordered.map(([, col]) => col.length)) * rowStep;
    let x = pad;
    ctx.font = nameFont;
    for (const [, col] of ordered) {
      const w = col.reduce((w, c) => Math.max(w, Math.min(324, Math.ceil(ctx.measureText(c.node.name).width) + 38)), 180);
      const top = (worldH - col.length * rowStep + rowStep - cardHeight) / 2;
      for (const card of col) {
        Object.assign(card, { x, y: top + card.row * rowStep, w });
      }
      x += w + gutter;
    }
    worldW = Math.max(1, x - gutter + pad);
    for (const edge of graph?.edges || []) {
      const a = cardsById.get(edge.from), b = cardsById.get(edge.to);
      if (!a || !b) continue;
      a.neighbors.add(b.node.id);
      b.neighbors.add(a.node.id);
      const sameColumn = a.x === b.x;
      const x1 = a.x + (a.x <= b.x ? a.w : 0);
      const x2 = b.x + (b.x <= a.x ? b.w : 0);
      const bend = sameColumn ? x1 + 32 : (x1 + x2) / 2;
      const y1 = a.y + cardHeight / 2, y2 = b.y + cardHeight / 2;
      links.push({ a, b, x1, x2, y1, y2, bend,
        left: Math.min(x1, x2), right: Math.max(x1, x2, bend),
        top: Math.min(y1, y2), bottom: Math.max(y1, y2) });
    }
    if (sameScan) {
      if (!cardsById.has(focused)) focused = null;
      if (fitting) scale = fitScale();
      suggestions();
      status();
      return;
    }
    focused = null;
    query.value = '';
    suggestions();
    scale = 1;
    fitting = false;
    // Start at readable size with the first column visible, even for very tall scans.
    cx = Math.min(width / 2, worldW / 2);
    const firstRow = cards.length ? cards[0].y + cardHeight / 2 : 0;
    cy = Math.min(worldH / 2, Math.max(height / 2, firstRow));
    status();
  }

  function status(message) {
    cache = null;
    const card = cardsById.get(focused);
    let summary = state.scansAvailable === false ? '스캔 조회 권한을 확인하세요.' : '표시할 패키지가 없습니다.';
    if (cards.length) summary = `패키지 ${cards.length.toLocaleString()}개 · 연결 ${links.length.toLocaleString()}개`;
    if (card) summary = `${card.node.name} · ${card.node.evr} · ${card.node.severity} · 직접 연결 ${card.neighbors.size}개`;
    byId('graphStatus').textContent = message || summary;
    byId('graphClear').disabled = !card && !state.selectedPkgs.size;
    const details = byId('graphNeighbors');
    details.hidden = !card?.neighbors.size;
    details.open = false;
    details.querySelector('p').textContent = card ? [...card.neighbors].join(', ') : '';
  }

  function invalidate() {
    if (!frame) frame = requestAnimationFrame(draw);
  }

  function draw() {
    frame = 0;
    if (!width || !height) return;
    cx = clamp(cx, 0, worldW);
    cy = clamp(cy, 0, worldH);
    const left = cx - width / (2 * scale), top = cy - height / (2 * scale);
    const right = 2 * cx - left, bottom = 2 * cy - top;
    // Move the cached canvas on the compositor. Repaint its padded region only
    // when it no longer covers the view or the cached resolution is unsuitable.
    const ratio = cache ? scale / cache.scale : 1;
    if (!cache || left < cache.left || right > cache.right || top < cache.top || bottom > cache.bottom
        || ratio < 0.72 || ratio > 1.4 || (scale < 0.22) !== (cache.scale < 0.22)) {
      const paddingX = width * 0.25 / scale, paddingY = height * 0.25 / scale;
      cache = { left: left - paddingX, top: top - paddingY, right: right + paddingX,
                bottom: bottom + paddingY, scale };
      paint(cache);
    }
    const dx = (cache.left - left) * scale, dy = (cache.top - top) * scale;
    canvas.style.transform = `translate(${dx}px, ${dy}px) scale(${scale / cache.scale})`;
    const percent = scale * 100;
    const zoomText = (percent < 1 ? percent.toPrecision(2) : Math.round(percent)) + '%';
    const range = (a, b, total) => [a, b].map(v => +(100 * clamp(v / total, 0, 1)).toFixed(1)).join('–') + '%';
    const rangeText = cards.length ? `보기 범위 · 가로 ${range(left, right, worldW)} · 세로 ${range(top, bottom, worldH)}` : '';
    if (byId('graphZoom').textContent !== zoomText) byId('graphZoom').textContent = zoomText;
    if (byId('graphRange').textContent !== rangeText) byId('graphRange').textContent = rangeText;
  }

  function paint({ left, right, top, bottom }) {
    const sx = canvas.width / (right - left), sy = canvas.height / (bottom - top);
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.setTransform(sx, 0, 0, sy, -left * sx, -top * sy);
    const selected = cardsById.get(focused);
    // Batch strokes by colour, drawing highlighted links on top of other links.
    for (const highlight of [false, true]) {
      ctx.beginPath();
      for (const link of links) {
        if (link.left > right || link.right < left || link.top > bottom || link.bottom < top) continue;
        const { a, b, x1, x2, y1, y2, bend } = link;
        const active = selected ? a.node.id === focused || b.node.id === focused
          : targets.has(a.node.id) || targets.has(b.node.id) || reverse.has(a.node.id);
        if (active !== highlight) continue;
        ctx.moveTo(x1, y1);
        ctx.bezierCurveTo(bend, y1, bend, y2, x2, y2);
      }
      ctx.strokeStyle = highlight ? colors['graph-selected'] : selected ? colors.border : colors.edge;
      ctx.lineWidth = highlight ? 2.4 : 1.25;
      ctx.stroke();
    }
    for (const card of cards) {
      const { node, x, y, w } = card;
      if (x > right || x + w < left || y > bottom || y + cardHeight < top) continue;
      const primary = node.id === focused;
      const near = selected?.neighbors.has(node.id);
      ctx.globalAlpha = selected && !primary && !near ? 0.28 : 1;
      const color = colors[severity.get(node.severity)] || colors.muted;
      let border = colors.edge;
      if (reverse.has(node.id)) border = colors['graph-reverse'];
      if (near) border = colors['graph-neighbor'];
      if (primary || targets.has(node.id)) border = colors['graph-selected'];
      if (scale < 0.22) {
        ctx.fillStyle = border === colors.edge ? color : border;
        ctx.fillRect(x, y, w, cardHeight);
        continue;
      }
      ctx.fillStyle = colors.panel;
      ctx.strokeStyle = border;
      ctx.lineWidth = primary || targets.has(node.id) ? 3 : 1.5;
      ctx.beginPath();
      ctx.roundRect(x, y, w, cardHeight, 7);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(x + 13, y + 17, 4.5, 0, 2 * Math.PI);
      ctx.fill();
      ctx.fillStyle = colors.text;
      ctx.font = nameFont;
      ctx.fillText(card.label, x + 24, y + 22);
      ctx.fillStyle = colors.muted;
      ctx.font = versionFont;
      ctx.fillText(card.version, x + 12, y + 41);
    }
    ctx.globalAlpha = 1;
  }

  function resize() {
    const nextW = viewport.clientWidth, nextH = viewport.clientHeight;
    if (!nextW || !nextH) return;
    width = nextW;
    height = nextH;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * 1.5 * dpr);
    canvas.height = Math.round(height * 1.5 * dpr);
    cache = null;
    if (fitting) scale = fitScale();
    invalidate();
  }

  function zoom(next, px = width / 2, py = height / 2) {
    const previous = scale;
    scale = clamp(next, Math.min(0.1, fitScale()), 5);
    cx += (px - width / 2) * (1 / previous - 1 / scale);
    cy += (py - height / 2) * (1 / previous - 1 / scale);
    fitting = false;
    clearTimeout(sharpnessTimer);
    sharpnessTimer = setTimeout(() => {
      if (cache && cache.scale !== scale) { cache = null; invalidate(); }
    }, 140);
    invalidate();
  }

  function locate(card) {
    focused = card.node.id;
    scale = Math.max(1, scale);
    cx = card.x + card.w / 2;
    cy = card.y + cardHeight / 2;
    fitting = false;
    status();
    invalidate();
  }

  function suggestions() {
    const term = query.value.trim().toLowerCase();
    const matches = [];
    for (const { node } of cardsById.values()) {
      if (node.name.toLowerCase().includes(term)) matches.push(new Option(node.name, node.name));
      if (matches.length === 30) break;
    }
    byId('graphNames').replaceChildren(...matches);
  }

  query.addEventListener('input', suggestions);
  byId('graphSearch').addEventListener('submit', event => {
    event.preventDefault();
    const term = query.value.trim().toLowerCase();
    if (!term) { query.focus(); return; }
    const card = cards.find(c => c.node.name.toLowerCase() === term)
      || cards.find(c => c.node.name.toLowerCase().includes(term));
    if (!card) { status('일치하는 패키지가 없습니다.'); return; }
    locate(card);
    viewport.focus({ preventScroll: true });
  });
  byId('graphClear').addEventListener('click', () => {
    clearSelection();
    viewport.focus({ preventScroll: true });
  });
  byId('graphMinus').addEventListener('click', () => zoom(scale / 1.25));
  byId('graphPlus').addEventListener('click', () => zoom(scale * 1.25));
  byId('graphReset').addEventListener('click', () => zoom(1));
  byId('graphFit').addEventListener('click', () => {
    scale = fitScale();
    cx = worldW / 2;
    cy = worldH / 2;
    fitting = true;
    invalidate();
  });

  function point(event) {
    const rect = viewport.getBoundingClientRect();
    return { x: event.clientX - rect.left, y: event.clientY - rect.top };
  }

  function hit({ x, y }) {
    const wx = cx + (x - width / 2) / scale, wy = cy + (y - height / 2) / scale;
    return cards.find(c => wx >= c.x && wx <= c.x + c.w && wy >= c.y && wy <= c.y + cardHeight);
  }

  viewport.addEventListener('wheel', event => {
    event.preventDefault();
    const { x, y } = point(event);
    const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? height : 1;
    zoom(scale * Math.exp(clamp(-event.deltaY * unit * 0.002, -1, 1)), x, y);
  }, { passive: false });
  viewport.addEventListener('pointerdown', event => {
    if (event.button !== 0 || !event.isPrimary) return;
    const p = point(event);
    drag = { ...p, cx, cy, card: hit(p), moved: false };
    viewport.focus({ preventScroll: true });
    viewport.setPointerCapture(event.pointerId);
    viewport.style.cursor = drag.card ? 'pointer' : '';
    viewport.classList.toggle('dragging', !drag.card);
  });
  viewport.addEventListener('pointermove', event => {
    if (!event.isPrimary) return;
    const p = point(event);
    if (!drag) {
      viewport.style.cursor = hit(p) ? 'pointer' : '';
      return;
    }
    const dx = p.x - drag.x, dy = p.y - drag.y;
    if (Math.hypot(dx, dy) > 3) drag.moved = true;
    if (drag.card || !drag.moved) return;
    cx = clamp(drag.cx - dx / scale, 0, worldW);
    cy = clamp(drag.cy - dy / scale, 0, worldH);
    fitting = false;
    invalidate();
  });
  viewport.addEventListener('pointerup', event => {
    if (event.isPrimary && drag?.card && !drag.moved) onGraphNodeClick(drag.card.node.id).catch(reportRequestError);
  });
  viewport.addEventListener('lostpointercapture', () => {
    drag = null;
    viewport.style.cursor = '';
    viewport.classList.remove('dragging');
  });
  viewport.addEventListener('keydown', event => {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    switch (event.key) {
      case 'ArrowLeft': cx -= 64 / scale; break;
      case 'ArrowRight': cx += 64 / scale; break;
      case 'ArrowUp': cy -= 64 / scale; break;
      case 'ArrowDown': cy += 64 / scale; break;
      case '+': case '=': zoom(scale * 1.25); break;
      case '-': zoom(scale / 1.25); break;
      case 'Enter': if (focused !== null) onGraphNodeClick(focused).catch(reportRequestError); break;
      default: return;
    }
    event.preventDefault();
    fitting = false;
    invalidate();
  });
  byId('tab-graph').addEventListener('keydown', event => {
    if (event.key === 'Escape') { event.preventDefault(); clearSelection(); }
  });
  readColors();
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', readColors);
  new ResizeObserver(resize).observe(viewport);
  resize();

  function clip(text, limit) {
    if (ctx.measureText(text).width <= limit) return text;
    let low = 0, high = text.length;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      if (ctx.measureText(text.slice(0, mid) + '…').width <= limit) low = mid;
      else high = mid - 1;
    }
    return text.slice(0, low) + '…';
  }

  return {
    update() {
      cache = null;
      if (source !== state.graph) {
        layout(state.graph);
        for (const card of cards) {
          ctx.font = nameFont;
          card.label = clip(card.node.name, card.w - 32);
          ctx.font = versionFont;
          card.version = clip(card.node.evr, card.w - 24);
        }
      }
      targets = new Set(state.impact?.target_packages || state.selectedPkgs);
      reverse = new Set(state.impact?.reverse_dependents || []);
      byId('graphClear').disabled = focused === null && !state.selectedPkgs.size;
      invalidate();
    },
    focus(id, center = false) {
      const card = cardsById.get(id);
      if (center && card) locate(card);
      else { focused = card ? id : null; status(); invalidate(); }
    }
  };
}

let graphView;
function renderGraph() {
  if (currentView !== 'graph') return;
  graphView ??= createGraphView();
  graphView.update();
}

async function onGraphNodeClick(pkgName) {
  togglePkg(pkgName);
  const selected = state.selectedPkgs.has(pkgName);
  graphView.focus(selected ? pkgName : null);
  state.impact = null;
  renderGraph();
  if (state.selectedPkgs.size) await runImpactForSelected();
  else clearSelection();
}

// --- TAB 3: External Sec-DB, External Repo Sync & Bundler ---
function fillRepoPreset(id, name, url, prio) {
  document.getElementById('repoSyncId').value = id;
  document.getElementById('repoSyncName').value = name;
  document.getElementById('repoSyncUrl').value = url;
  document.getElementById('repoSyncPrio').value = prio;
}

async function loadRepoSources() {
  const token = getToken('reload');
  const res = await maintenanceFetch('reload', '/api/v1/repocache/config');
  const data = res?.ok ? await res.json() : null;
  if (token !== getToken('reload')) return;
  if (!data) {
    state.repoSources = null;
    byId('repoSourcesBody').innerHTML = emptyRow(7, '저장소 목록을 볼 수 없습니다. 접근 토큰을 확인하세요.');
    return;
  }
  renderRepoSettings(data);
}

function renderRepoSettings(data) {
  document.getElementById('repoCfgPathBadge').textContent = data.config_path || 'data/config/repos.json';
  const st = data.settings || {};
  document.getElementById('cfgBaseUrl').value = st.default_base_url || '';
  document.getElementById('cfgTimeout').value = st.timeout_secs || 30;
  document.getElementById('cfgProxyUrl').value = st.proxy_url || '';
  document.getElementById('cfgVerifyTls').checked = st.verify_tls !== false;
  document.getElementById('cfgAutoSync').checked = !!st.auto_sync_on_startup;

  const repos = data.repositories || [];
  const filterSel = document.getElementById('repoPkgRepoFilter');
  const prevFilter = filterSel.value;
  filterSel.innerHTML = `<option value="">전체 활성 리포</option>` +
    repos.filter(r => r.enabled).map(r => `<option value="${escapeHtml(r.repo_id)}">${escapeHtml(r.repo_id)} (${escapeHtml(r.pkg_count || 0)})</option>`).join('');
  if (prevFilter) filterSel.value = prevFilter;

  state.repoSources = repos;
  renderRepoList();
}

function renderRepoList() {
  if (!state.repoSources) return;
  const repos = listItems('repoSourcesBody', state.repoSources, r => r.repo_id,
    r => [r.repo_id, r.name, r.kind, r.resolved_url, r.source_url]);
  const tbody = byId('repoSourcesBody');
  if (!repos.length && state.repoSources.length) { tbody.innerHTML = emptyRow(7); return; }
  if (repos.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:16px;">등록된 리포지토리가 없습니다.</td></tr>';
    return;
  }

  tbody.innerHTML = repos.map(r => {
    const hasIndex = Boolean(r.primary_sha256);
    const shaInfo = hasIndex ? `${r.primary_sha256.slice(0, 12)}…` : '해시 없음';
    return `<tr>
      <td><strong>${escapeHtml(r.repo_id)}</strong><div style="font-size:11px;color:var(--muted);">${escapeHtml(r.name || '')}</div></td>
      <td><span class="pill">${escapeHtml(r.kind || 'repo')}</span></td>
      <td class="mono">${escapeHtml(r.resolved_url || r.source_url)}<div style="font-size:10.5px;color:var(--muted);">원본 설정: ${escapeHtml(r.source_url)}</div></td>
      <td class="mono">${escapeHtml(r.priority)}</td>
      <td class="mono"><strong>${escapeHtml(r.pkg_count || 0)}</strong> 개 <span class="pill ${hasIndex ? 'pill-safe' : 'pill-muted'}">${hasIndex ? '색인 있음' : '색인 미확인'}</span><div style="font-size:12px;color:var(--muted);">${escapeHtml(shaInfo)}</div></td>
      <td><input type="checkbox" aria-label="${escapeHtml(r.repo_id)} 사용" ${escapeHtml(r.enabled ? 'checked' : '')} data-change="toggleRepoSource" data-args="${escapeHtml(JSON.stringify([r.repo_id]))}" /></td>
      <td>
        <div class="toolbar-group">
          <button class="sm" data-click="probeSingleRepo" data-args="${escapeHtml(JSON.stringify([r.repo_id]))}">연결조회</button>
          <button class="sm primary" data-click="syncSingleRepo" data-args="${escapeHtml(JSON.stringify([r.repo_id]))}">동기화</button>
          <button class="sm danger" data-click="removeRepoSource" data-args="${escapeHtml(JSON.stringify([r.repo_id]))}">삭제</button>
        </div>
      </td>
    </tr>`;
  }).join('');
}

async function saveRepoServerSettings() {
  const settings = {
    default_base_url: document.getElementById('cfgBaseUrl').value.trim(),
    timeout_secs: Number(document.getElementById('cfgTimeout').value) || 30,
    proxy_url: document.getElementById('cfgProxyUrl').value.trim(),
    verify_tls: document.getElementById('cfgVerifyTls').checked,
    auto_sync_on_startup: document.getElementById('cfgAutoSync').checked
  };
  const res = await maintenanceFetch('reload', '/api/v1/repocache/config', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ settings })
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { alert('서버 설정 저장 실패: ' + (data.error || '')); return; }
  renderRepoSettings(data);
  notify(`외부 Repo 서버 설정이 저장되었습니다 (${data.config_path})`);
}

async function probeExternalRepo() {
  const url = document.getElementById('repoSyncUrl').value.trim();
  const id = document.getElementById('repoSyncId').value.trim();
  if (!url && !id) { alert('조회할 리포 URL 또는 Repo ID를 입력하세요.'); return; }
  const box = document.getElementById('repoProbeBox');
  box.style.display = 'block';
  box.textContent = '원격 리포지토리 서버(repomd.xml) 연결 조회 중...';

  const res = await maintenanceFetch('reload', '/api/v1/repocache/probe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source_url: url, repo_id: id })
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) {
    box.textContent = `[연결 실패] ${data.error || JSON.stringify(data)}`;
    return;
  }
  box.textContent =
    `[원격 Repo 연결 정상 ✓] 응답속도: ${data.latency_ms} ms | 엔드포인트: ${data.repomd_endpoint}\n` +
    `Revision: ${data.revision || '-'} | 메타데이터 타입: ${(data.metadata_types||[]).join(', ')}\n` +
    `Primary XML: ${data.primary_href} (${(data.primary_size_bytes/1024).toFixed(1)} KB, SHA256=${(data.primary_sha256||'').slice(0,24)}…)`;
}

async function probeSingleRepo(repoId) {
  const box = document.getElementById('repoProbeBox');
  box.style.display = 'block';
  box.textContent = `[${repoId}] 원격 repomd.xml 조회 중...`;
  const res = await maintenanceFetch('reload', '/api/v1/repocache/probe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repo_id: repoId })
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { box.textContent = `[${repoId} 연결 실패] ${data.error || ''}`; return; }
  box.textContent =
    `[${repoId} 정상 ✓] ${data.latency_ms} ms | ${data.repomd_endpoint} | Primary ${(data.primary_size_bytes/1024).toFixed(1)} KB | SHA256=${(data.primary_sha256||'').slice(0,20)}…`;
}

async function syncExternalRepo() {
  const id = document.getElementById('repoSyncId').value.trim();
  const name = document.getElementById('repoSyncName').value.trim() || id;
  const prio = Number(document.getElementById('repoSyncPrio').value) || 40;
  const url = document.getElementById('repoSyncUrl').value.trim();
  if (!id || !url) { alert('Repo ID와 경로/URL을 모두 입력하세요.'); return; }
  notify(`${id} 원격 메타데이터 다운로드 및 인덱싱 중...`);
  const res = await maintenanceFetch('reload', '/api/v1/repocache/sync', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      force: false,
      persist: true,
      sources: [{ repo_id: id, name, source_url: url, priority: prio, enabled: true }]
    })
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { alert('리포 동기화 실패: ' + (data.error || '')); return; }
  const synced = (data.synced_repos || [])[0] || {};
  notify(`리포 등록 & 동기화 완료: ${id} (${synced.pkg_count || 0}개 패키지 인덱싱, cache_hit=${synced.cache_hit})`);
  await Promise.all([refreshAll(state.currentScanId), loadRepoSources()]);
}

async function syncSingleRepo(repoId) {
  notify(`${repoId} 동기화 진행 중...`);
  const res = await maintenanceFetch('reload', '/api/v1/repocache/sync', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ force: false, repo_ids: [repoId] })
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { alert('동기화 실패: ' + (data.error || '')); return; }
  const synced = (data.synced_repos || [])[0] || {};
  notify(`${repoId} 동기화 완료 (${synced.pkg_count || 0} pkgs, cache_hit=${synced.cache_hit})`);
  await Promise.all([refreshAll(state.currentScanId), loadRepoSources()]);
}

async function syncAllEnabledRepos() {
  notify('모든 활성 리포지토리 증분 동기화 진행 중...');
  const res = await maintenanceFetch('reload', '/api/v1/repocache/sync', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ force: false })
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { alert('일괄 동기화 실패: ' + (data.error || '')); return; }
  notify(`활성 리포 ${(data.synced_repos||[]).length}개 동기화 완료`);
  await Promise.all([refreshAll(state.currentScanId), loadRepoSources()]);
}

async function toggleRepoSource(repoId, checkbox) {
  const enabled = checkbox.checked;
  checkbox.disabled = true;
  try {
    const res = await maintenanceFetch('reload', `/api/v1/repocache/sources/${encodeURIComponent(repoId)}/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled })
    });
    if (!res) { checkbox.checked = !enabled; checkbox.disabled = false; return; }
    const data = await res.json();
    if (!res.ok) { checkbox.checked = !enabled; alert(data.error); return; }
    renderRepoSettings(data);
    notify(`${repoId} 활성 상태: ${enabled}`);
    await refreshAll(state.currentScanId);
  } catch (error) {
    checkbox.checked = !enabled;
    notify(error.message);
  } finally {
    checkbox.disabled = false;
  }
}

async function removeRepoSource(repoId) {
  if (!confirm(`리포지토리 '${repoId}' 설정과 로컬 메타데이터 캐시를 삭제할까요?`)) return;
  const res = await maintenanceFetch('reload', `/api/v1/repocache/sources/${encodeURIComponent(repoId)}`, {
    method: 'DELETE'
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { alert(data.error); return; }
  renderRepoSettings(data);
  notify(`리포지토리 ${repoId} 삭제 완료`);
  await refreshAll(state.currentScanId);
}

async function searchRepoPackages() {
  const q = document.getElementById('repoPkgQuery').value.trim();
  const repo = document.getElementById('repoPkgRepoFilter').value;
  const arch = document.getElementById('repoPkgArchFilter').value;
  const qs = `q=${encodeURIComponent(q)}&repo=${encodeURIComponent(repo)}&arch=${encodeURIComponent(arch)}&limit=60`;
  const res = await apiFetch(`/api/v1/repocache/packages?${qs}`);
  if (!res.ok) { notify('패키지 목록을 조회하지 못했습니다.'); return; }
  state.repoPackages = await res.json();
  renderRepoPackages();
}

function renderRepoPackages() {
  if (!state.repoPackages) return;
  const items = listItems('repoPkgBody', state.repoPackages, p => p.name);
  const tbody = byId('repoPkgBody');
  if (!Array.isArray(items) || items.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:16px;">조회된 패키지가 없습니다. 먼저 상단 리포지토리를 [동기화]하세요.</td></tr>';
    return;
  }
  tbody.innerHTML = items.map(p => `<tr>
    <td><strong>${escapeHtml(p.name)}</strong><div class="mono" style="color:var(--accent);">${escapeHtml(p.nevra)}</div></td>
    <td><span class="pill pill-dep">${escapeHtml(p.repo_id)}</span></td>
    <td class="mono">${escapeHtml(((p.size_bytes||0)/1024).toFixed(1))} KB</td>
    <td class="mono">${escapeHtml((p.pkg_sha256||'').slice(0,14))}…</td>
    <td style="font-size:11.5px;">${escapeHtml(p.summary || '-')}<div class="mono" style="color:var(--muted);font-size:10.5px;">${escapeHtml(p.download_url || p.location_href)}</div></td>
    <td><button class="sm" data-click="inspectRepoPkgPlan" data-args="${escapeHtml(JSON.stringify([p.name,p.arch === 'noarch' ? 'x86_64' : p.arch]))}">의존성 플랜</button></td>
  </tr>`).join('');
}

async function inspectRepoPkgPlan(pkgName, arch) {
  const res = await apiFetch('/api/v1/repocache/plan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packages: [pkgName], arch: arch || 'x86_64' })
  });
  const plan = await res.json();
  const box = document.getElementById('repoPlanBox');
  box.style.display = 'block';
  const dl = plan.download_manifest || [];
  const rev = plan.reverse_blast_radius || [];
  const mis = plan.missing_dependencies || [];
  box.textContent =
    `[${pkgName} 통합 리포 의존성 해석 결과] 총 필요 패키지: ${dl.length}개 (${((plan.total_download_bytes||0)/1024/1024).toFixed(2)} MB) | 역의존 영향: ${rev.length}개 | 미해결 의존성: ${mis.length}개\n` +
    dl.slice(0, 12).map(x => `  - [${x.repo_id}] ${x.nevra} (${x.reason})`).join('\n');
}

async function reloadLocalRepos() {
  const res = await maintenanceFetch('reload', '/api/v1/repos/reload', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}'
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { alert('통합 리포 리로드 실패: ' + (data.error || '')); return; }
  notify(`통합 RepoIndex 재빌드 완료: ${(data.repos||[]).join(', ')} (${data.repo_packages} RPMs)`);
  await refreshAll(state.currentScanId);
}

async function planBundle() {
  const pkgs = Array.from(state.selectedPkgs);
  const tbody = document.getElementById('bundleBody');
  if (pkgs.length === 0 || !state.currentScanId) {
    state.bundlePlan = null;
    byId('bundleSummaryText').textContent = '선택한 패키지가 없습니다.';
    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:18px;">취약점 판정에서 패치할 패키지를 먼저 선택하세요.</td></tr>';
    return;
  }
  const res = await apiFetch(`/api/v1/scans/${state.currentScanId}/bundle/plan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packages: pkgs })
  });
  if (!res.ok) { notify('패치 파일 목록을 조회하지 못했습니다.'); return; }
  const plan = await res.json();
  state.bundlePlan = plan;
  renderBundleItems();
}

function renderBundleItems() {
  const plan = state.bundlePlan;
  if (!plan) return;
  const tbody = byId('bundleBody');
  const items = listItems('bundleBody', plan.resolved_items || [], it => it.name, it => [it.name, it.repo_name, it.filename]);
  if (!items.length && plan.resolved_items?.length) { tbody.innerHTML = emptyRow(7); return; }
  document.getElementById('bundleSummaryText').textContent =
    `요청 ${plan.requested_packages.length}개 → 의존성 포함 ${items.length}개 RPM (${(plan.total_size_bytes/1024).toFixed(1)} KB)`;
  tbody.innerHTML = items.length === 0
    ? '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:18px;">업그레이드 필요한 RPM이 없거나 로컬 리포에 없습니다.</td></tr>'
    : items.map(it => `<tr>
        <td><strong>${escapeHtml(it.name)}</strong></td>
        <td><span class="pill ${escapeHtml(it.reason === 'target' ? 'pill-muted' : 'pill-dep')}">${escapeHtml(it.reason === 'target' ? '대상' : '의존성')}</span></td>
        <td>${escapeHtml(it.action)}</td>
        <td class="mono">${escapeHtml(it.repo_name)}</td>
        <td class="mono">${escapeHtml(it.installed_evr || '(신규)')} → <span style="color:var(--safe);">${escapeHtml(it.target_evr)}</span></td>
        <td class="mono">${escapeHtml(it.filename)}</td>
        <td class="mono">${escapeHtml((it.sha256||'').slice(0,16))}...</td>
      </tr>`).join('');
}

async function downloadBundle() {
  const pkgs = Array.from(state.selectedPkgs);
  if (pkgs.length === 0 || !state.currentScanId) { alert('패치할 패키지를 선택하세요.'); return; }
  const res = await apiFetch(`/api/v1/scans/${state.currentScanId}/bundle/download`, {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ packages: pkgs })
  });
  if (!res.ok) { alert('번들 다운로드 실패: ' + await res.text()); return; }
  saveBlob(await res.blob(), 'rhel-patch-' + state.summary.hostname + '.tar.gz');
}

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// --- TAB 4: Hosts, Agents & Admins ---
async function loadHostsAndAdmins() {
  await refreshAll(state.currentScanId);
}

async function registerHostDirect() {
  const hostname = document.getElementById('regHostname').value.trim();
  if (!hostname) { alert('호스트명을 입력하세요.'); return; }
  const os_version = document.getElementById('regOsVer').value.trim() || '9.4';
  const arch = document.getElementById('regArch').value;
  const assigned_admin = document.getElementById('regAdminSelect').value;
  const ip = document.getElementById('regIp').value.trim();
  const tags = document.getElementById('regTags').value.split(',').map(s => s.trim()).filter(Boolean);
  const root_capable = document.getElementById('regRootCapable').checked;

  const res = await apiFetch('/api/v1/hosts/register', {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      hostname,
      os_name: 'Red Hat Enterprise Linux',
      os_version,
      arch,
      assigned_admin,
      root_capable,
      ip_addrs: ip ? [ip] : [],
      tags
    })
  });
  const data = await res.json();
  if (!res.ok) { alert('호스트 등록 실패: ' + (data.error || '')); return; }

  const box = document.getElementById('issuedTokenBox');
  box.style.display = 'block';
  box.textContent =
    `[호스트 등록 완료] Agent ID: ${data.agent.agent_id} | 담당 관리자: ${data.agent.assigned_admin || '-'}\n` +
    `Agent Bearer Token: ${data.agent_token}`;
  document.getElementById('regHostname').value = '';
  notify(`호스트 ${hostname} 등록 완료`);
  await refreshAll(state.currentScanId);
}

async function issueEnrollmentToken() {
  const label = document.getElementById('enrollLabel').value.trim() || 'prod-enroll';
  const default_admin = document.getElementById('enrollAdminSelect').value;
  const res = await apiFetch('/api/v1/tokens/enrollment', {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ label, ttl_secs: 3600, max_uses: 10, default_admin })
  });
  const data = await res.json();
  const box = document.getElementById('issuedTokenBox');
  box.style.display = 'block';
  box.textContent =
    `[Enrollment 토큰 발급] ${data.enrollment_token} (기본 담당자: ${data.default_admin || '-'})`;
  notify('부트스트랩 Enrollment 토큰 발급 완료');
}

async function loadAdminList() {
  const res = await maintenanceFetch('superadmin', '/api/v1/admins');
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { notify(data.error); return; }
  state.admins = data;
  await refreshAll(state.currentScanId);
}

async function createAdminUser() {
  const username = document.getElementById('admUsername').value.trim();
  const display_name = document.getElementById('admDisplay').value.trim();
  const email = document.getElementById('admEmail').value.trim();
  const role = document.getElementById('admRole').value;
  if (!username) { alert('관리자 아이디를 입력하세요.'); return; }

  const res = await maintenanceFetch('superadmin', '/api/v1/admins', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, display_name, email, role })
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { alert('관리자 추가 실패: ' + (data.error || '')); return; }

  state.admins.push(data.admin);
  const box = document.getElementById('admIssuedKey');
  box.style.display = 'block';
  box.textContent = `[관리자 생성 완료] ${data.admin.username} (${data.admin.role}) API Key: ${data.api_key}`;
  document.getElementById('admUsername').value = '';
  document.getElementById('admDisplay').value = '';
  document.getElementById('admEmail').value = '';
  notify(`관리자 ${username} 추가 완료`);
  await refreshAll(state.currentScanId);
}

async function deactivateAdmin(adminId) {
  const res = await maintenanceFetch('superadmin', `/api/v1/admins/${adminId}/deactivate`, {
    method: 'POST'
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { alert(data.error); return; }
  state.admins = state.admins.map(a => a.admin_id === data.admin_id ? data : a);
  notify('관리자 계정이 비활성화되었습니다.');
  await refreshAll(state.currentScanId);
}

function renderAdminsTable() {
  const tbody = document.getElementById('adminsBody');
  const rows = listItems('adminsBody', state.admins, a => a.username, a => [a.username, a.display_name, a.email, a.role]);
  if (!rows.length) { tbody.innerHTML = emptyRow(5, state.admins.length ? undefined : '관리자 목록 조회로 계정을 확인하세요.'); return; }
  tbody.innerHTML = rows.map(a => `<tr>
    <td><strong>${escapeHtml(a.username)}</strong><div style="font-size:11px;color:var(--muted);">${escapeHtml(a.display_name)}</div></td>
    <td class="mono">${escapeHtml(a.email || '-')}</td>
    <td><span class="pill ${escapeHtml(a.role === 'super_admin' ? 'pill-muted' : 'pill-dep')}">${escapeHtml(a.role)}</span></td>
    <td><span class="pill ${escapeHtml(a.active ? 'pill-safe' : 'pill-muted')}">${escapeHtml(a.active ? '활성' : '비활성')}</span></td>
    <td>${a.active && a.username !== 'ziozzang' ? `<button class="sm danger" data-click="deactivateAdmin" data-args="${escapeHtml(JSON.stringify([a.admin_id]))}">비활성화</button>` : '-'}</td>
  </tr>`).join('');
}

function renderAgentsTable() {
  const tbody = document.getElementById('agentsBody');
  if (state.agents.length === 0) {
    tbody.innerHTML = emptyRow(6, state.agentsAvailable ? '등록된 호스트 에이전트가 없습니다.' : '호스트 목록 조회 권한을 확인하세요.');
    return;
  }
  const activeAdmins = state.admins.filter(a => a.active);
  const rows = listItems('agentsBody', state.agents, a => a.hostname, a => [a.hostname, a.agent_id, a.arch, a.assigned_admin]);
  if (!rows.length) { tbody.innerHTML = emptyRow(6); return; }
  tbody.innerHTML = rows.map(agt => {
    const statusBadge = agt.revoked
      ? '<span class="pill pill-kev">토큰 회수됨</span>'
      : '<span class="pill pill-safe">정상 연결</span>';
    const rootBadge = agt.root_capable
      ? '<span class="pill pill-dep">root 패치 가능</span>'
      : '<span class="pill pill-muted">비루트(스캔 전용)</span>';
    const rebootBadge = agt.reboot_required
      ? '<span class="pill pill-kev">재부팅 필요!</span>'
      : '<span class="pill pill-safe">재부팅 불필요</span>';
    const pendingSvcs = (agt.pending_services || []).length > 0
      ? `<div style="font-size:11px;color:var(--imp);margin-top:3px;">재시작 대기: ${escapeHtml(agt.pending_services.join(', '))}</div>`
      : '';

    const opts = [`<option value="">(미할당)</option>`].concat(
      activeAdmins.map(adm =>
        `<option value="${escapeHtml(adm.username)}" ${escapeHtml(agt.assigned_admin === adm.username ? 'selected' : '')}>${escapeHtml(adm.username)} (${escapeHtml(adm.role)})</option>`
      )
    ).join('');

    return `<tr>
      <td><strong>${escapeHtml(agt.hostname)}</strong><div class="mono" style="color:var(--muted);">${escapeHtml(agt.agent_id)}</div></td>
      <td>${escapeHtml(agt.os_name)} ${escapeHtml(agt.os_version)}<div class="mono" style="color:var(--muted);">${escapeHtml(agt.arch)}</div></td>
      <td>${statusBadge} ${rootBadge}</td>
      <td>${rebootBadge}${pendingSvcs}</td>
      <td>
        <select data-change="assignHostAdmin" data-args="${escapeHtml(JSON.stringify([agt.agent_id]))}">${opts}</select>
      </td>
      <td>
        <div class="toolbar-group">
          ${!agt.revoked ? `<button class="sm" data-click="revokeAgent" data-args="${escapeHtml(JSON.stringify([agt.agent_id]))}">토큰 회수</button>` : ''}
          <button class="sm danger" data-click="removeAgent" data-args="${escapeHtml(JSON.stringify([agt.agent_id]))}">영구 제거</button>
        </div>
      </td>
    </tr>`;
  }).join('');
}

async function assignHostAdmin(agentId, adminUsername) {
  const res = await apiFetch(`/api/v1/agents/${agentId}/assign-admin`, {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ admin_username: adminUsername })
  });
  if (!res.ok) { alert('담당 관리자 변경 실패: ' + await res.text()); return; }
  notify(`담당 관리자가 '${adminUsername || '미할당'}'(으)로 변경되었습니다.`);
  await refreshAll(state.currentScanId);
}

async function revokeAgent(agentId) {
  const res = await apiFetch(`/api/v1/agents/${agentId}/revoke`, {
    method: 'POST',
    headers: adminHeaders()
  });
  if (!res.ok) { alert('토큰 회수 실패'); return; }
  notify(`에이전트 ${agentId} 토큰 회수 완료`);
  await refreshAll(state.currentScanId);
}

async function removeAgent(agentId) {
  if (!confirm(`호스트 에이전트(${agentId})와 연결된 스캔을 제어판에서 영구 제거할까요?`)) return;
  const res = await apiFetch(`/api/v1/agents/${agentId}?remove_scans=true`, {
    method: 'DELETE',
    headers: adminHeaders()
  });
  if (!res.ok) { alert('호스트 제거 실패: ' + await res.text()); return; }
  notify(`호스트 에이전트 ${agentId} 영구 제거 완료`);
  await refreshAll();
}

async function removeCurrentScanOnly() {
  if (!state.currentScanId) return;
  if (!confirm(`현재 스캔(${state.currentScanId})을 삭제할까요?`)) return;
  const res = await apiFetch(`/api/v1/scans/${state.currentScanId}`, {
    method: 'DELETE',
    headers: adminHeaders()
  });
  if (!res.ok) { alert('스캔 삭제 실패'); return; }
  notify('스캔 삭제 완료');
  await refreshAll();
}


// --- TAB 5: Canary -> Bulk Wave Rollout & 5-Stage Verification Inspector ---

async function loadJobsAndCampaigns() {
  await refreshAll(state.currentScanId);
}


function renderCampaigns() {
  const box = document.getElementById('campaignsBox');
  if (!box) return;
  if (state.campaigns.length === 0) {
    box.textContent = state.campaignsAvailable ? '생성된 배포 캠페인이 없습니다.' : '캠페인 조회 권한을 확인하세요.';
    return;
  }
  const rows = listItems('campaignsBox', state.campaigns, c => c.name, c => [c.name, c.campaign_id, c.status]);
  if (!rows.length) { box.innerHTML = '검색 조건에 맞는 캠페인이 없습니다.'; return; }
  box.innerHTML = rows.map(c => {
    const statusMap = {
      canary_running: ['Canary(1대) 검증 실행중', 'pill-dep'],
      canary_verified: ['Canary 검증 통과 ✓ (Bulk 승인 대기)', 'pill-important'],
      wave_running: [`Bulk Wave ${c.current_wave} 실행중`, 'pill-dep'],
      paused_on_failure: ['검증 실패 자동 정지 (Paused on Failure)', 'pill-kev'],
      paused: ['수동 일시정지', 'pill-muted'],
      completed: ['전체 호스트 패치·검증 완료 ✓', 'pill-safe']
    };
    const [label, cls] = statusMap[c.status] || [c.status, 'pill-muted'];

    const targetsHtml = (c.targets || []).map(t => {
      const waveTag = t.wave_index === 0 ? 'Canary(W0)' : `Wave ${t.wave_index}`;
      const stCls = t.status === 'succeeded' ? 'pill-safe'
        : (t.status === 'dispatched') ? 'pill-dep'
        : (t.status.includes('fail') || t.status === 'blocked') ? 'pill-kev' : 'pill-muted';
      return `<span class="chip"><strong>${escapeHtml(t.hostname)}</strong> [${escapeHtml(waveTag)}] <span class="pill ${escapeHtml(stCls)}">${escapeHtml(t.status)}</span></span>`;
    }).join('');

    return `<div style="border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:10px;background:var(--panel-alt);">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
        <div>
          <strong>${escapeHtml(c.name)}</strong> <span class="mono" style="color:var(--muted);">(${escapeHtml(c.campaign_id)})</span>
          <span class="pill ${escapeHtml(cls)}" style="margin-left:6px;">${escapeHtml(label)}</span>
        </div>
        <div class="toolbar-group">
        </div>
      </div>
      <div style="font-size:11.5px;color:var(--muted);margin:6px 0;">
        패키지: <code>${escapeHtml((c.packages||[]).join(', '))}</code> · 정책: <code>${escapeHtml(c.restart_policy)}</code> · 진행: Wave ${escapeHtml(c.current_wave + 1)}/${escapeHtml(c.total_waves)} (성공 ${escapeHtml(c.succeeded_targets)}/${escapeHtml(c.total_targets)})
      </div>
      <div class="chip-list">${targetsHtml}</div>
    </div>`;
  }).join('');
}



function renderJobsTable() {
  const tbody = document.getElementById('jobsBody');
  if (!tbody) return;
  if (state.jobs.length === 0) {
    tbody.innerHTML = emptyRow(6, state.jobsAvailable ? '생성된 패치 작업이 없습니다.' : '패치 작업 조회 권한을 확인하세요.');
    return;
  }
  const rows = listItems('jobsBody', state.jobs, j => j.hostname, j => [j.hostname, j.job_id, j.status, ...(j.packages || [])]);
  if (!rows.length) { tbody.innerHTML = emptyRow(6); return; }
  tbody.innerHTML = rows.map(j => {
    const stCls = j.status === 'succeeded' ? 'pill-safe'
      : (j.status === 'pending' || j.status === 'running') ? 'pill-dep'
      : 'pill-kev';
    const waveLabel = j.campaign_id ? (j.wave_index === 0 ? 'Canary(W0)' : `Wave ${j.wave_index}`) : '단건';
    const verSummary = j.verification ? j.verification.summary : '에이전트 실행 대기중';

    return `<tr>
      <td><strong>${escapeHtml(j.hostname)}</strong><div class="mono" style="color:var(--muted);">${escapeHtml(j.job_id)}</div></td>
      <td>${escapeHtml(j.action)}${escapeHtml(j.dry_run ? ' (dry)' : '')}<div style="font-size:11px;color:var(--muted);">${escapeHtml(waveLabel)}</div></td>
      <td class="mono">${escapeHtml((j.packages||[]).join(', ') || '-')}<div style="font-size:10.5px;color:var(--muted);">${escapeHtml(j.restart_policy)}</div></td>
      <td><span class="pill ${escapeHtml(stCls)}">${escapeHtml(j.status)}</span></td>
      <td style="font-size:11.5px;max-width:240px;">${escapeHtml(verSummary)}</td>
      <td>
        <div class="toolbar-group">
          <button class="sm" data-click="inspectJob" data-args="${escapeHtml(JSON.stringify([j.job_id]))}">검증 상세</button>
        </div>
      </td>
    </tr>`;
  }).join('');

  if (state.selectedJobId) {
    const found = state.jobs.find(x => x.job_id === state.selectedJobId);
    if (found) renderJobVerificationPanel(found);
  }
}


function inspectJob(jobId) {
  state.selectedJobId = jobId;
  const job = state.jobs.find(j => j.job_id === jobId);
  if (job) renderJobVerificationPanel(job);
}

function renderJobVerificationPanel(job) {
  const panel = document.getElementById('jobVerifyPanel');
  const v = job.verification;
  const badge = ok => ok
    ? '<span class="pill pill-safe">PASS ✓</span>'
    : '<span class="pill pill-kev">FAIL ✗</span>';

  if (!v) {
    panel.innerHTML = `
      <div class="card-title"><span>검증 대기중 (${escapeHtml(job.job_id)})</span><span class="pill pill-dep">${escapeHtml(job.status)}</span></div>
      <div style="font-size:12px;color:var(--muted);margin-bottom:10px;">대상 호스트(<code>${escapeHtml(job.hostname)}</code>) 에이전트가 폴링하여 결과를 보고할 때까지 기다립니다.</div>
    `;
    return;
  }

  panel.innerHTML = `
    <div class="card-title">
      <span>사후검증 리포트 (${escapeHtml(job.hostname)})</span>
      <span class="pill ${escapeHtml(job.status === 'succeeded' ? 'pill-safe' : 'pill-kev')}">${escapeHtml(job.status)}</span>
    </div>
    <div style="font-size:12px;color:var(--muted);margin-bottom:10px;">${escapeHtml(v.summary)}</div>
    <div class="check-step"><span>1. 호스트 에이전트 root 권한 (<code>euid == 0</code>)</span>${badge(v.is_root)}</div>
    <div class="check-step"><span>2. 패치 번들 <code>SHA256SUMS</code> & 매니페스트 검증</span>${badge(v.bundle_sha256_ok)}</div>
    <div class="check-step"><span>3. 사전 트랜잭션 테스트 (<code>rpm --test</code>) 및 본적용</span>${badge(v.dry_run_ok && (job.dry_run || v.applied_ok))}</div>
    <div class="check-step"><span>4. 영향 서비스 재기동 & Active 상태 (${escapeHtml((v.restarted_services||[]).join(', ') || '해당없음')})</span>${badge(v.services_healthy)}</div>
    <div class="check-step"><span>5. 사후 <code>rpmdb</code> 타겟 EVR 도달 검증 (${escapeHtml((v.verified_packages||[]).length)}개)</span>${badge(v.rpmdb_verified)}</div>
    <div class="check-step">
      <span>시스템 재부팅 필요 여부 / 패치 후 잔여 취약 패키지</span>
      <span>
        <span class="pill ${escapeHtml(v.reboot_required ? 'pill-important' : 'pill-safe')}">${escapeHtml(v.reboot_required ? '재부팅 필요' : '재부팅 불필요')}</span>
        ${v.post_vuln_count >= 0 ? `<span class="pill pill-dep">잔여 취약: ${escapeHtml(v.post_vuln_count)}건</span>` : ''}
      </span>
    </div>
    <div style="font-size:11.5px;font-weight:600;margin:10px 0 4px;">에이전트 실행 로그 전문:</div>
    <div class="code-box" style="max-height:210px;overflow-y:auto;">${escapeHtml(job.result_log || '(로그 없음)')}</div>
  `;
}

// --- TAB 6: Audit Log ---
async function loadAudit() {
  const res = await apiFetch('/api/v1/audit');
  if (!res.ok) {
    byId('auditSummaryBanner').className = 'pill';
    byId('auditSummaryBanner').textContent = '감사 기록 조회 권한을 확인하세요.';
    byId('auditBody').innerHTML = emptyRow(8, '기록을 조회할 수 없습니다.');
    state.audit = null;
    return;
  }
  state.audit = await res.json();
  renderAudit();
}

function renderAudit() {
  const banner = document.getElementById('auditSummaryBanner');
  if (!state.audit) return;
  const valid = state.audit.chain_valid;
  banner.className = 'pill ' + (valid ? 'pill-safe' : 'pill-kev');
  banner.textContent = valid
    ? `SHA-256 해시체인 무결성 검증 통과 ✓ (총 ${state.audit.total_entries}건 기록)`
    : `경고: 감사 로그 해시체인 불일치 감지!`;

  const q = (document.getElementById('auditFilterInput').value || '').trim().toLowerCase();
  const entries = listItems('auditBody', state.audit.entries || [], e => e.seq).filter(e => {
    if (!q) return true;
    return [e.actor, e.action, e.target, e.detail, e.status].join(' ').toLowerCase().includes(q);
  });

  if (!entries.length) {
    byId('auditBody').innerHTML = emptyRow(8, q ? undefined : '기록된 작업이 없습니다.');
    return;
  }
  document.getElementById('auditBody').innerHTML = entries.map(e => {
    const dt = new Date(e.timestamp * 1000).toISOString().replace('T', ' ').slice(0, 19);
    const cls = (e.status === 'ok' || e.status === 'succeeded') ? 'pill-safe'
      : (e.status === 'denied' || e.status.includes('fail') || e.status === 'blocked') ? 'pill-kev' : 'pill-dep';
    return `<tr>
      <td class="mono">#${escapeHtml(e.seq)}</td>
      <td class="mono">${escapeHtml(dt)}</td>
      <td class="mono"><strong>${escapeHtml(e.actor)}</strong></td>
      <td class="mono" style="color:var(--accent);">${escapeHtml(e.action)}</td>
      <td class="mono">${escapeHtml(e.target)}</td>
      <td><span class="pill ${escapeHtml(cls)}">${escapeHtml(e.status)}</span></td>
      <td style="font-size:11.5px;">${escapeHtml(e.detail)}</td>
      <td class="mono" style="color:var(--muted);">${escapeHtml((e.prev_hash||'').slice(0,10))}… → <span style="color:var(--text);">${escapeHtml((e.entry_hash||'').slice(0,12))}…</span></td>
    </tr>`;
  }).join('');
}

// --- TAB 7: System Daemon Status & Self-Upgrade ---
async function loadSystemStatus() {
  const res = await maintenanceFetch('superadmin', '/api/v1/system/status');
  if (!res) return;
  const sys = await res.json();
  if (!res.ok) { notify(sys.error); return; }
  renderSystemStatus(sys);
}

function renderSystemStatus(sys) {
  const p = sys.privilege || {};
  const u = sys.updater || {};

  document.getElementById('updCfgPathBadge').textContent = sys.updater_config_path || 'data/config/updater.json';
  document.getElementById('updMode').value = u.mode || 'github';
  document.getElementById('updGithubRepo').value = u.github_repo || '';
  document.getElementById('updGithubToken').value = u.has_github_token ? '********' : '';
  document.getElementById('updInternalUrl').value = u.internal_manifest_url || '';
  document.getElementById('updTimeout').value = u.timeout_secs || 15;
  document.getElementById('updProxyUrl').value = u.proxy_url || '';
  document.getElementById('updVerifyTls').checked = u.verify_tls !== false;
  document.getElementById('updCheckStartup').checked = !!u.check_on_startup;
  document.getElementById('updPrerelease').checked = !!u.allow_prerelease;

  document.getElementById('sysStatusSteps').innerHTML = `
    <div class="check-step"><span>실행 바이너리 버전 / 플랫폼</span><span class="mono"><strong>v${escapeHtml(sys.version)}</strong> (${escapeHtml(sys.os)}/${escapeHtml(sys.arch)})</span></div>
    <div class="check-step"><span>활성 서버 PID & 바인드 주소</span><span class="mono">PID <strong>${escapeHtml(sys.pid)}</strong> · ${escapeHtml(sys.addr)}</span></div>
    <div class="check-step"><span>Non-Root 최소 권한 검증 (<code>euid != 0</code>)</span><span class="pill ${escapeHtml(p.is_non_root ? 'pill-safe' : 'pill-kev')}">${escapeHtml(p.is_non_root ? `PASS ✓ (uid=${p.uid}, gid=${p.gid})` : `ROOT (uid=0)`)}</span></div>
    <div class="check-step"><span>콘솔/SSH 종료 후 세션 독립 유지 (<code>setsid</code> / <code>SIGHUP</code> 면역)</span><span class="pill ${escapeHtml(p.session_detached ? 'pill-safe' : 'pill-dep')}">${escapeHtml(p.session_detached ? 'Detached Daemon (TTY 분리됨)' : 'Foreground Console (SIGHUP 면역 활성)')}</span></div>
    <div class="check-step"><span>PID 파일 / 데몬 로그 경로</span><span class="mono">${escapeHtml(sys.pid_file)} · ${escapeHtml(sys.log_file)}</span></div>
    <div class="check-step"><span>롤백 백업 바이너리 (<code>.prev</code>) 보유</span><span class="pill ${escapeHtml(sys.has_rollback_backup ? 'pill-safe' : 'pill-muted')}">${escapeHtml(sys.has_rollback_backup ? '백업 있음' : '백업 없음')}</span></div>
  `;
}

async function saveUpdaterConfig() {
  const payload = {
    mode: document.getElementById('updMode').value,
    github_repo: document.getElementById('updGithubRepo').value.trim(),
    github_token: document.getElementById('updGithubToken').value,
    internal_manifest_url: document.getElementById('updInternalUrl').value.trim(),
    timeout_secs: Number(document.getElementById('updTimeout').value) || 15,
    proxy_url: document.getElementById('updProxyUrl').value.trim(),
    verify_tls: document.getElementById('updVerifyTls').checked,
    check_on_startup: document.getElementById('updCheckStartup').checked,
    allow_prerelease: document.getElementById('updPrerelease').checked
  };
  const res = await maintenanceFetch('superadmin', '/api/v1/system/update/config', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ config: payload })
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) { alert('릴리스 확인 설정 저장 실패: ' + (data.error || '')); return; }
  notify(`릴리스 확인 설정 저장 완료 (모드: ${payload.mode})`);
  renderSystemStatus(data);
  await refreshAll(state.currentScanId);
}

async function runUpdateCheck(skipFlag) {
  const box = document.getElementById('updResultBox');
  box.style.display = 'block';
  box.textContent = '릴리스 버전 정보 조회 중...';
  const res = await maintenanceFetch('superadmin', '/api/v1/system/update/check', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      skip: !!skipFlag,
      mode: document.getElementById('updMode').value,
      internal_manifest_url: document.getElementById('updInternalUrl').value.trim()
    })
  });
  if (!res) { box.textContent = '릴리스 조회 실패: 운영 토큰이 필요합니다.'; return; }
  const data = await res.json();
  if (!res.ok) {
    box.textContent = `[릴리스 조회 실패] ${data.error || JSON.stringify(data)}`;
    return;
  }
  if (data.skipped) {
    box.textContent = `[Skip 완료] 모드=${data.mode} | ${data.release_notes}`;
    return;
  }
  const assetInfo = data.asset
    ? `\n매칭 바이너리 에셋: ${data.asset.name} (${((data.asset.size_bytes||0)/1024).toFixed(1)} KB, SHA256=${(data.asset.sha256||'미지정').slice(0,20)}…)`
    : `\n(${data.target_os}/${data.target_arch} 플랫폼 에셋 없음)`;
  box.textContent =
    `[버전 비교 결과] 현재: v${data.current_version} → 최신 릴리스: ${data.latest_version} | 업그레이드 필요: ${data.update_available ? 'YES (신규 버전 존재)' : 'NO (최신 버전)'}\n` +
    `조회 소스(${data.mode}): ${data.endpoint}${assetInfo}`;
}

// These controls use the same reload credential and server-side signature verifier as the CLI.
const secDbJobPath = '/api/v1/secdb/jobs';
const jobKinds = { build_all: '전체 만들기', sync: '증분 갱신', collect: '수집·내보내기' };
const jobStates = {
  queued: ['대기', 'pill-muted'], running: ['진행 중', 'pill-important'],
  failed: ['실패', 'pill-kev'], succeeded: ['완료', 'pill-safe']
};
const feedFields = {
  Since: ['csaf-vex-changes', 'csaf-advisories-changes', 'nvd', 'ghsa'],
  Until: ['nvd', 'ghsa'], Cve: ['csaf-vex'], Date: ['epss'], Eco: ['osv']
};

function updateSecDbCollectForm() {
  const feed = byId('secdbCollectFeed').value;
  for (const [field, feeds] of Object.entries(feedFields)) {
    byId('secdbCollect' + field + 'Row').hidden = !feeds.includes(feed);
  }
}

async function startSecDbJob(kind) {
  const payload = { kind };
  if (kind === 'collect') {
    const feed = byId('secdbCollectFeed').value;
    Object.assign(payload, { feed, timeout_seconds: Number(byId('secdbCollectTimeout').value) });
    const keys = { Since: 'feed_since', Until: 'feed_until', Cve: 'feed_cve', Date: 'feed_date', Eco: 'feed_ecosystem' };
    for (const [field, feeds] of Object.entries(feedFields)) {
      if (feeds.includes(feed)) payload[keys[field]] = byId('secdbCollect' + field).value.trim();
    }
  } else {
    const prefix = kind === 'build_all' ? 'secdbBuild' : 'secdbSync';
    payload.rhel_versions = Array.from(document.querySelectorAll('.' + prefix + 'Ver:checked'), el => el.value);
    if (!payload.rhel_versions.length) { notify('RHEL 버전을 하나 이상 선택하세요.'); return; }
    payload.include_eus = byId(prefix + 'Eus').checked;
    if (kind === 'build_all') payload.arch = byId('secdbBuildArch').value;
    else Object.assign(payload, { since: byId('secdbSyncSince').value.trim(), db_path: byId('secdbSyncDbPath').value.trim() });
  }
  const res = await maintenanceFetch('reload', secDbJobPath, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
  });
  if (!res) return;
  const job = await res.json();
  if (!res.ok) { notify(job.error || '작업을 등록하지 못했습니다.'); return; }
  notify(jobKinds[kind] + ' 작업을 등록했습니다.');
  await refreshSecDbJobs();
}

async function pollSecDbJobs() {
  // Schedule the next read after this one finishes, including on a slow link.
  try {
    if (!document.hidden) await refreshSecDbJobs();
  } finally {
    clearTimeout(pollTimer);
    if (currentView === 'secdb' && getToken('reload')) {
      pollTimer = setTimeout(() => pollSecDbJobs().catch(reportRequestError), 5000);
    }
  }
}

async function refreshSecDbJobs() {
  const seq = ++jobsRequest;
  const box = byId('secdbJobsBox');
  const token = getToken('reload');
  if (!token) { box.textContent = '접근 토큰에 저장소 토큰을 입력하면 작업 기록을 볼 수 있습니다.'; return; }
  let jobs;
  try {
    const res = await maintenanceFetch('reload', secDbJobPath);
    jobs = res?.ok ? await res.json() : null;
  } catch {
    jobs = null;
  }
  if (seq !== jobsRequest || token !== getToken('reload')) return;
  state.secDbJobs = jobs;
  if (Array.isArray(jobs)) renderSecDbJobs();
  else box.textContent = '작업 기록을 조회할 수 없습니다. 접근 토큰을 확인하세요.';
}

function jobButton(action, args, label) {
  return '<button class="sm" data-click="' + action + '" data-args="' +
    escapeHtml(JSON.stringify(args)) + '">' + escapeHtml(label) + '</button>';
}

function renderSecDbJobs() {
  if (!state.secDbJobs) return;
  const jobs = listItems('secdbJobsBox', state.secDbJobs, j => j.job_id,
    j => [j.job_id, jobKinds[j.kind], jobStates[j.status]?.[0], j.error]);
  byId('secdbJobsBox').innerHTML = jobs.map(j => {
    const [status, cls] = jobStates[j.status] || [j.status, 'pill-muted'];
    const artifacts = j.artifacts.map(a => jobButton('downloadSecDbArtifact', [j.job_id, a.name], a.name));
    return '<div class="job-record"><strong>' + escapeHtml(jobKinds[j.kind] || j.kind) + '</strong> ' +
      '<span class="pill ' + cls + '">' + escapeHtml(status) + '</span><div class="mono">' + escapeHtml(j.job_id) +
      '</div><p>' + escapeHtml(j.error || (j.log_tail || []).at(-1) || '') + '</p><div class="toolbar-group">' +
      [jobButton('showSecDbLog', [j.job_id], '로그 열기'), ...artifacts].join(' ') + '</div></div>';
  }).join('') || (state.secDbJobs.length ? '검색 조건에 맞는 작업이 없습니다.' : '아직 보안 자료 작업이 없습니다.');
}

async function showSecDbLog(id) {
  const res = await maintenanceFetch('reload', secDbJobPath + '/' + encodeURIComponent(id) + '/log');
  if (!res) return;
  const box = byId('secdbJobLog');
  box.textContent = id + '\n' + (res.ok ? await res.text() : '로그를 읽을 수 없습니다.');
  box.hidden = false;
}

async function downloadSecDbArtifact(id, name) {
  const res = await maintenanceFetch('reload', secDbJobPath + '/' + encodeURIComponent(id) + '/artifacts/' + encodeURIComponent(name));
  if (!res) return;
  if (!res.ok) { notify('파일을 내려받을 수 없습니다.'); return; }
  saveBlob(await res.blob(), name);
}

function setImportReady(ready, message) {
  byId('secdbImportHint').textContent = message;
  document.querySelectorAll('[data-import]').forEach(b => { b.disabled = !ready; });
}

async function loadSecDbImportStatus() {
  const token = getToken('reload');
  const seq = ++importRequest;
  setImportReady(false, token ? '서명 검증기 확인 중…' : '접근 토큰에 저장소 토큰을 입력하세요.');
  if (!token) return;
  let status;
  try {
    const res = await maintenanceFetch('reload', '/api/v1/secdb/import-status');
    status = res?.ok ? await res.json() : null;
  } catch {
    status = null;
  }
  if (seq !== importRequest || token !== getToken('reload')) return;
  const ready = status?.verifier_available === true;
  setImportReady(ready, ready ? '검증기 연결됨 · 서명된 매니페스트를 선택하세요.' :
    status ? '서명 검증기가 연결되어야 반입할 수 있습니다.' : '검증기 상태를 확인하지 못했습니다.');
}

async function importSecDb(mode) {
  const manifest = byId('secdbImportManifest').files[0];
  if (!manifest) { notify('서명된 매니페스트 파일을 선택하세요.'); return; }
  const headers = { 'X-SecDB-Manifest': (await manifest.text()).trim() };
  let body;
  if (mode === 'upload') {
    const file = byId('secdbImportFile').files[0];
    if (!file) { notify('가져올 보안 자료 파일을 선택하세요.'); return; }
    if (!window.crypto.subtle) { notify('파일 무결성 확인을 위해 HTTPS 또는 localhost로 접속하세요.'); return; }
    body = await file.arrayBuffer();
    const hash = await crypto.subtle.digest('SHA-256', body);
    headers['X-SHA256'] = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
    headers['Content-Type'] = 'application/octet-stream';
  } else {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify({ db_path: byId('secdbReloadPath').value.trim() });
  }
  const box = byId('secdbImportResult');
  box.style.display = 'block';
  box.textContent = '서버에서 서명과 자료를 확인하고 있습니다…';
  try {
    const res = await maintenanceFetch('reload', '/api/v1/secdb/' + mode, { method: 'POST', headers, body });
    const result = res ? await res.json() : null;
    box.textContent = res?.ok ? '검증 후 반영됨 · ' + result.secdb_version : (result?.error || '반입 거부 · 서명과 접근 권한을 확인하세요.');
    if (res?.ok) await refreshAll(state.currentScanId);
  } catch {
    box.textContent = '반입 결과를 확인하지 못했습니다. 서버 연결과 매니페스트 형식을 확인하세요.';
  }
}


const consoleActions = new Map(Object.entries({
  startSecDbJob, refreshSecDbJobs, showSecDbLog, downloadSecDbArtifact, importSecDb, updateSecDbCollectForm,
  assignHostAdmin,
  clearSelection,
  createAdminUser,
  deactivateAdmin,
  downloadBundle,
  fillRepoPreset,
  inspectJob,
  inspectRepoPkgPlan,
  inspectSingleInGraph,
  issueEnrollmentToken,
  loadAdminList,
  loadAudit,
  loadRepoSources,
  loadSystemStatus,
  onGraphNodeClick,
  planBundle,
  probeExternalRepo,
  probeSingleRepo,
  queryRepoBlastRadius,
  refreshWorkspace,
  renderAudit,
  renderFindings,
  registerHostDirect,
  reloadLocalRepos,
  removeAgent,
  removeCurrentScanOnly,
  removeRepoSource,
  revokeAgent,
  runImpactForSelected,
  runRemovalImpactForSelected,
  runUpdateCheck,
  saveRepoServerSettings,
  saveUpdaterConfig,
  searchRepoPackages,
  selectByCriteria,
  setFilter,
  switchTab,
  syncAllEnabledRepos,
  syncExternalRepo,
  syncSingleRepo,
  togglePkg,
  toggleRepoSource
}));
function credentialChanged(role) {
  if (role === 'superadmin') {
    state.admins = [];
    refreshAll().catch(reportRequestError);
    if (currentView === 'audit') loadAudit().catch(reportRequestError);
  }
  if (role === 'reload') {
    state.secDbJobs = null;
    state.repoSources = null;
    byId('secdbJobsBox').textContent = '작업 기록 확인 전';
    byId('secdbJobLog').hidden = true;
    byId('secdbJobLog').textContent = '';
    byId('repoSourcesBody').innerHTML = emptyRow(7, '접근 토큰에 저장소 토큰을 입력한 뒤 목록을 조회하세요.');
    if (currentView === 'secdb' || currentView === 'repo') switchTab(currentView).catch(reportRequestError);
  }
}

document.querySelectorAll('[data-token-role]').forEach(input => {
  input.addEventListener('input', () => setToken(input.dataset.tokenRole, input.value.trim()));
  input.addEventListener('change', () => credentialChanged(input.dataset.tokenRole));
});
document.querySelectorAll('[data-token-clear]').forEach(button => {
  button.addEventListener('click', () => {
    setToken(button.dataset.tokenClear, '');
    credentialChanged(button.dataset.tokenClear);
  });
});

for (const event of ['click', 'change', 'input', 'keydown']) {
  document.addEventListener(event, async e => {
    if (event === 'keydown' && e.key !== 'Enter') return;
    const trigger = event === 'keydown' ? 'enter' : event;
    const el = e.target.closest('[data-' + trigger + ']');
    if (!el) return;
    const name = el.dataset[trigger];
    const action = consoleActions.get(name);
    if (!action) return;
    const args = JSON.parse(el.dataset.args || '[]');
    if (name === 'assignHostAdmin') args.push(el.value);
    if (name === 'toggleRepoSource') args.push(el);
    const button = el.tagName === 'BUTTON' && event === 'click';
    if (button && el.hasAttribute('aria-busy')) return;
    try {
      const pending = action(...args);
      if (button && pending instanceof Promise) el.setAttribute('aria-busy', 'true');
      await pending;
    } catch {
      reportRequestError();
    } finally {
      if (button) el.removeAttribute('aria-busy');
    }
  });
}

syncTokenInputs();
setupListTools();
updateSecDbCollectForm();
refreshAll().catch(reportRequestError);
if (getToken('reload')) loadRepoSources().catch(reportRequestError);
