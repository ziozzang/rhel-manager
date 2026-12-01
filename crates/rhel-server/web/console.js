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
  audit: { chain_valid: true, total_entries: 0, entries: [] },
  currentScanId: null,
  summary: null,
  graph: null,
  impact: null,
  bundlePlan: null,
  selectedPkgs: new Set(),
  selectedJobId: null,
  filter: 'all'
};

function notify(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, 4200);
}

function adminHeaders(extra = {}) {
  const token = document.getElementById('operatorToken').value;
  return token ? { ...extra, Authorization: 'Bearer ' + token } : extra;
}

function apiFetch(path, options = {}) {
  return fetch(path, { ...options, headers: { ...adminHeaders(), ...options.headers } });
}

function maintenanceHeaders(inputId, extra = {}) {
  const input = document.getElementById(inputId);
  const token = input.value;
  input.value = '';
  return token ? { ...extra, Authorization: 'Bearer ' + token } : extra;
}

function switchTab(name) {
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === 'tab-' + name));
  if (name === 'graph' && state.graph) renderGraph();
  if (name === 'secdb') { planBundle(); }
  if (name === 'hosts') { loadHostsAndAdmins(); }
  if (name === 'rollout') { renderRolloutHostChecks(); loadJobsAndCampaigns(); }
  if (name === 'audit') { loadAudit(); }
}

document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => switchTab(tab.dataset.tab));
});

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

async function refreshAll(preferredScanId) {
  const [health, scans, agents, jobs, campaigns] = await Promise.all([
    apiFetch('/api/v1/health').then(r => r.json()),
    apiFetch('/api/v1/scans').then(r => r.json()),
    apiFetch('/api/v1/agents').then(r => r.json()),
    apiFetch('/api/v1/jobs').then(r => r.json()),
    apiFetch('/api/v1/campaigns').then(r => r.json())
  ]);

  state.health = health;
  state.scans = Array.isArray(scans) ? scans : [];
  state.agents = Array.isArray(agents) ? agents : [];
  state.jobs = Array.isArray(jobs) ? jobs : [];
  state.campaigns = Array.isArray(campaigns) ? campaigns : [];

  const dbBadge = document.getElementById('daemonBadge');
  dbBadge.textContent = `v${health.server_version || '0.1.0'}`;
  dbBadge.className = 'pill';

  document.getElementById('repoStatus').textContent =
    `Sec-DB ${health.secdb_version} [${health.secdb_backend}] (${health.advisory_count}건) · Repos: ${(health.repos||[]).join(', ') || '없음'} (${health.repo_packages} RPMs)`;
  document.getElementById('secdbBackendBadge').textContent = `${health.secdb_backend} · ${(health.secdb_sha256||'').slice(0,12)}`;

  const ab = document.getElementById('auditBadge');
  ab.textContent = health.audit_chain_valid ? `Audit 체인 정상 (${health.audit_entries})` : 'Audit 체인 위변조 감지!';
  ab.className = 'pill ' + (health.audit_chain_valid ? 'pill-safe' : 'pill-kev');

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
  document.getElementById('kpiAgents').textContent = activeAgts.length;
  document.getElementById('kpiAgentsSub').textContent = `root 가능 ${rootAgts}대 · 재부팅 필요 ${rebootAgts}대`;
  document.getElementById('kpiJobs').textContent = state.jobs.length;
  document.getElementById('kpiCampaignsSub').textContent = `롤아웃 캠페인 ${state.campaigns.length}건`;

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
    state.currentScanId = null;
    state.summary = null;
    document.getElementById('findingsBody').innerHTML =
      '<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:24px;">등록된 스캔이 없습니다.</td></tr>';
  }

  renderAdminsTable();
  renderAgentsTable();
  renderRolloutHostChecks();
  renderCampaigns();
  renderJobsTable();
}

async function loadScan(scanId, preserveSelection = false) {
  state.currentScanId = scanId;
  if (!preserveSelection) {
    state.selectedPkgs.clear();
    state.impact = null;
    state.bundlePlan = null;
  }

  const [summary, graph] = await Promise.all([
    apiFetch(`/api/v1/scans/${scanId}/summary`).then(r => r.json()),
    apiFetch(`/api/v1/scans/${scanId}/graph`).then(r => r.json())
  ]);
  state.summary = summary;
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
  state.selectedPkgs.clear();
  state.impact = null;
  updateSelectedKPI();
  renderFindings();
  renderGraph();
}

function renderFindings() {
  const tbody = document.getElementById('findingsBody');
  const findings = (state.summary && state.summary.findings) || [];
  const q = document.getElementById('searchInput').value.trim().toLowerCase();

  const filtered = findings.filter(f => {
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
    tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:24px;">해당 조건의 취약 패키지가 없습니다 (모두 최신 패치 완료 또는 필터 제외).</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.map(f => {
    const checked = state.selectedPkgs.has(f.package_name) ? 'checked' : '';
    const sevClass = 'pill-' + f.severity.toLowerCase();
    const kevHtml = f.has_kev
      ? `<span class="pill pill-kev">CISA KEV</span><div style="font-size:11px;color:#fca5a5;margin-top:2px;">EPSS ${escapeHtml((f.max_epss*100).toFixed(1))}%</div>`
      : `<span style="font-size:11.5px;color:var(--muted);">EPSS ${escapeHtml((f.max_epss*100).toFixed(1))}%</span>`;
    const cveHtml = (f.cves || []).slice(0, 3).map(c =>
      `<div style="margin-bottom:3px;"><span class="mono" style="color:var(--accent);">${escapeHtml(c.id)}</span> (${escapeHtml(c.cvss_score)})</div>`
    ).join('') || `<span style="color:var(--muted);font-size:11.5px;">${escapeHtml(f.title)}</span>`;

    return `<tr>
      <td><input type="checkbox" ${escapeHtml(checked)} data-change="togglePkg" data-args="${escapeHtml(JSON.stringify([f.package_name]))}" /></td>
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

async function dispatchSinglePatch(dryRun) {
  if (!state.summary) return;
  const pkgs = Array.from(state.selectedPkgs);
  if (pkgs.length === 0) {
    alert('먼저 패치할 패키지를 하나 이상 체크하세요.');
    return;
  }
  const policy = document.getElementById('singleRestartPolicy').value;
  const res = await apiFetch('/api/v1/jobs', {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      scan_id: state.currentScanId,
      hostname: state.summary.hostname,
      action: 'upgrade',
      packages: pkgs,
      restart_policy: policy,
      dry_run: dryRun
    })
  });
  const data = await res.json();
  if (!res.ok) {
    alert('단건 패치 잡 생성 실패: ' + (data.error || JSON.stringify(data)));
    return;
  }
  state.selectedJobId = data.job_id;
  notify(`단건 패치 작업(${data.job_id})이 큐에 등록되었습니다. [시뮬레이션 실행] 또는 호스트 에이전트 폴링으로 수행하세요.`);
  await refreshAll(state.currentScanId);
  switchTab('rollout');
}

function prefillRolloutAndGo() {
  const pkgs = Array.from(state.selectedPkgs);
  if (pkgs.length > 0) {
    document.getElementById('campPackages').value = pkgs.join(', ');
    document.getElementById('campName').value = `보안 패치 롤아웃 (${pkgs.join(', ')})`;
  }
  switchTab('rollout');
}

async function inspectSingleInGraph(pkgName) {
  state.selectedPkgs.add(pkgName);
  document.getElementById('secdbBlastPkg').value = pkgName;
  updateSelectedKPI();
  switchTab('graph');
  await runImpactForSelected();
}

// --- TAB 2: Graph, Impact & Removal Safety ---
async function runImpactForSelected() {
  const pkgs = Array.from(state.selectedPkgs);
  if (pkgs.length === 0 || !state.currentScanId) return;
  const res = await apiFetch(`/api/v1/scans/${state.currentScanId}/impact`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packages: pkgs })
  });
  state.impact = await res.json();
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
      `<div class="card-title">Sec-DB 전체 역의존 조회</div><div style="font-size:12px;color:#fca5a5;">${escapeHtml(data.error)} (SQLite Sec-DB 활성화 시 지원됩니다)</div>`;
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

function renderGraph() {
  const svg = document.getElementById('depSvg');
  if (!state.graph) return;
  const nodes = state.graph.nodes || [];
  const edges = state.graph.edges || [];
  const layers = {};
  let maxLayer = 0;
  nodes.forEach(n => {
    if (!layers[n.layer]) layers[n.layer] = [];
    layers[n.layer].push(n);
    if (n.layer > maxLayer) maxLayer = n.layer;
  });
  const colWidth = 215, rowHeight = 72;
  let maxRows = 1;
  Object.values(layers).forEach(arr => { if (arr.length > maxRows) maxRows = arr.length; });
  const width = Math.max(900, (maxLayer + 1) * colWidth + 80);
  const height = Math.max(480, maxRows * rowHeight + 80);
  svg.setAttribute('width', width);
  svg.setAttribute('height', height);

  const pos = {};
  Object.keys(layers).sort((a,b) => a-b).forEach(l => {
    const arr = layers[l];
    const x = 36 + Number(l) * colWidth;
    const startY = (height - arr.length * rowHeight) / 2 + 20;
    arr.forEach((n, idx) => { pos[n.id] = { x, y: startY + idx * rowHeight }; });
  });

  const targetSet = new Set((state.impact && state.impact.target_packages) || Array.from(state.selectedPkgs));
  const revSet = new Set((state.impact && state.impact.reverse_dependents) || []);
  const sevColor = { KEV: '#ef4444', Critical: '#f97316', Important: '#f59e0b', Moderate: '#3b82f6', Safe: '#22c55e' };

  let html = '';
  edges.forEach(e => {
    const a = pos[e.from], b = pos[e.to];
    if (!a || !b) return;
    const x1 = a.x, y1 = a.y + 21, x2 = b.x + 152, y2 = b.y + 21;
    const isHi = targetSet.has(e.from) || targetSet.has(e.to) || revSet.has(e.from);
    const mx = (x1 + x2) / 2;
    html += `<path d="M ${escapeHtml(x1)} ${escapeHtml(y1)} C ${escapeHtml(mx)} ${escapeHtml(y1)}, ${escapeHtml(mx)} ${escapeHtml(y2)}, ${escapeHtml(x2)} ${escapeHtml(y2)}" fill="none" stroke="${escapeHtml(isHi ? '#38bdf8' : '#334155')}" stroke-width="${escapeHtml(isHi ? 2 : 1.1)}" stroke-opacity="${escapeHtml(isHi ? 0.9 : 0.45)}" />`;
  });
  nodes.forEach(n => {
    const p = pos[n.id];
    let border = '#334155', sw = 1.4;
    if (targetSet.has(n.id)) { border = '#38bdf8'; sw = 3; }
    else if (revSet.has(n.id)) { border = '#c084fc'; sw = 2.5; }
    html += `<g transform="translate(${escapeHtml(p.x)},${escapeHtml(p.y)})" style="cursor:pointer;" data-click="onGraphNodeClick" data-args="${escapeHtml(JSON.stringify([n.id]))}">
      <rect width="152" height="42" rx="7" fill="#151f32" stroke="${escapeHtml(border)}" stroke-width="${escapeHtml(sw)}" />
      <circle cx="13" cy="15" r="5" fill="${escapeHtml(sevColor[n.severity] || '#64748b')}" />
      <text x="23" y="18" fill="#f8fafc" font-size="11.5" font-weight="600">${escapeHtml(n.name)}</text>
      <text x="11" y="34" fill="#94a3b8" font-size="10" font-family="monospace">${escapeHtml(n.evr.slice(0,21))}</text>
    </g>`;
  });
  svg.innerHTML = html;
}

async function onGraphNodeClick(pkgName) {
  if (state.selectedPkgs.has(pkgName)) state.selectedPkgs.delete(pkgName);
  else state.selectedPkgs.add(pkgName);
  updateSelectedKPI();
  renderFindings();
  await runImpactForSelected();
}

// --- TAB 3: External Sec-DB, External Repo Sync & Bundler ---
function fillRepoPreset(id, name, url, prio) {
  document.getElementById('repoSyncId').value = id;
  document.getElementById('repoSyncName').value = name;
  document.getElementById('repoSyncUrl').value = url;
  document.getElementById('repoSyncPrio').value = prio;
}

async function loadRepoSources() {
  const res = await apiFetch('/api/v1/repocache/config', {headers: maintenanceHeaders('repoCredential')});
  const data = await res.json();
  if (!res.ok) { notify(data.error); return; }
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

  const tbody = document.getElementById('repoSourcesBody');
  if (repos.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:16px;">등록된 리포지토리가 없습니다.</td></tr>';
    return;
  }

  tbody.innerHTML = repos.map(r => {
    const kindCls = r.kind === 'http' ? 'pill-blast' : 'pill-dep';
    const shaInfo = r.primary_sha256 ? `${r.primary_sha256.slice(0, 12)}…` : '(미동기화)';
    return `<tr>
      <td><strong>${escapeHtml(r.repo_id)}</strong><div style="font-size:11px;color:var(--muted);">${escapeHtml(r.name || '')}</div></td>
      <td><span class="pill ${escapeHtml(kindCls)}">${escapeHtml(r.kind || 'repo')}</span></td>
      <td class="mono">${escapeHtml(r.resolved_url || r.source_url)}<div style="font-size:10.5px;color:var(--muted);">원본 설정: ${escapeHtml(r.source_url)}</div></td>
      <td class="mono">${escapeHtml(r.priority)}</td>
      <td class="mono"><strong>${escapeHtml(r.pkg_count || 0)}</strong> pkgs<div style="font-size:10.5px;color:var(--muted);">${escapeHtml(shaInfo)}</div></td>
      <td><input type="checkbox" ${escapeHtml(r.enabled ? 'checked' : '')} data-change="toggleRepoSource" data-args="${escapeHtml(JSON.stringify([r.repo_id]))}" /></td>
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
  const res = await apiFetch('/api/v1/repocache/config', {
    method: 'POST',
    headers: maintenanceHeaders('repoCredential', { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ settings })
  });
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

  const res = await apiFetch('/api/v1/repocache/probe', {
    method: 'POST',
    headers: maintenanceHeaders('repoCredential', { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ source_url: url, repo_id: id })
  });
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
  const res = await apiFetch('/api/v1/repocache/probe', {
    method: 'POST',
    headers: maintenanceHeaders('repoCredential', { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ repo_id: repoId })
  });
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
  const res = await apiFetch('/api/v1/repocache/sync', {
    method: 'POST',
    headers: maintenanceHeaders('repoCredential', { 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      force: false,
      persist: true,
      sources: [{ repo_id: id, name, source_url: url, priority: prio, enabled: true }]
    })
  });
  const data = await res.json();
  if (!res.ok) { alert('리포 동기화 실패: ' + (data.error || '')); return; }
  const synced = (data.synced_repos || [])[0] || {};
  notify(`리포 등록 & 동기화 완료: ${id} (${synced.pkg_count || 0}개 패키지 인덱싱, cache_hit=${synced.cache_hit})`);
  await refreshAll(state.currentScanId);
}

async function syncSingleRepo(repoId) {
  notify(`${repoId} 동기화 진행 중...`);
  const res = await apiFetch('/api/v1/repocache/sync', {
    method: 'POST',
    headers: maintenanceHeaders('repoCredential', { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ force: false, repo_ids: [repoId] })
  });
  const data = await res.json();
  if (!res.ok) { alert('동기화 실패: ' + (data.error || '')); return; }
  const synced = (data.synced_repos || [])[0] || {};
  notify(`${repoId} 동기화 완료 (${synced.pkg_count || 0} pkgs, cache_hit=${synced.cache_hit})`);
  await refreshAll(state.currentScanId);
}

async function syncAllEnabledRepos() {
  notify('모든 활성 리포지토리 증분 동기화 진행 중...');
  const res = await apiFetch('/api/v1/repocache/sync', {
    method: 'POST',
    headers: maintenanceHeaders('repoCredential', { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ force: false })
  });
  const data = await res.json();
  if (!res.ok) { alert('일괄 동기화 실패: ' + (data.error || '')); return; }
  notify(`활성 리포 ${(data.synced_repos||[]).length}개 동기화 완료`);
  await refreshAll(state.currentScanId);
}

async function toggleRepoSource(repoId, checkbox) {
  const enabled = checkbox.checked;
  checkbox.disabled = true;
  try {
    const res = await apiFetch(`/api/v1/repocache/sources/${encodeURIComponent(repoId)}/toggle`, {
      method: 'POST',
      headers: maintenanceHeaders('repoCredential', { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ enabled })
    });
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
  const res = await apiFetch(`/api/v1/repocache/sources/${encodeURIComponent(repoId)}`, {
    method: 'DELETE',
    headers: maintenanceHeaders('repoCredential')
  });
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
  const items = await res.json();
  const tbody = document.getElementById('repoPkgBody');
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
  const res = await apiFetch('/api/v1/repos/reload', {
    method: 'POST',
    headers: maintenanceHeaders('repoCredential', { 'Content-Type': 'application/json' }),
    body: '{}'
  });
  const data = await res.json();
  if (!res.ok) { alert('통합 리포 리로드 실패: ' + (data.error || '')); return; }
  notify(`통합 RepoIndex 재빌드 완료: ${(data.repos||[]).join(', ')} (${data.repo_packages} RPMs)`);
  await refreshAll(state.currentScanId);
}

async function planBundle() {
  const pkgs = Array.from(state.selectedPkgs);
  const tbody = document.getElementById('bundleBody');
  if (pkgs.length === 0 || !state.currentScanId) {
    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:18px;">Tab 1에서 패치할 패키지를 먼저 선택하세요.</td></tr>';
    return;
  }
  const res = await apiFetch(`/api/v1/scans/${state.currentScanId}/bundle/plan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packages: pkgs })
  });
  const plan = await res.json();
  state.bundlePlan = plan;
  const items = plan.resolved_items || [];
  document.getElementById('bundleSummaryText').textContent =
    `요청 ${plan.requested_packages.length}개 → 의존성 포함 ${items.length}개 RPM (${(plan.total_size_bytes/1024).toFixed(1)} KB)`;
  tbody.innerHTML = items.length === 0
    ? '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:18px;">업그레이드 필요한 RPM이 없거나 로컬 리포에 없습니다.</td></tr>'
    : items.map(it => `<tr>
        <td><strong>${escapeHtml(it.name)}</strong></td>
        <td><span class="pill ${escapeHtml(it.reason === 'target' ? 'pill-critical' : 'pill-dep')}">${escapeHtml(it.reason === 'target' ? '대상' : '의존성')}</span></td>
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
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `rhel-patch-${state.summary.hostname}.tar.gz`;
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
  const res = await apiFetch('/api/v1/admins', {headers: maintenanceHeaders('adminCredential')});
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

  const res = await apiFetch('/api/v1/admins', {
    method: 'POST',
    headers: maintenanceHeaders('adminCredential', { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ username, display_name, email, role })
  });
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
  const res = await apiFetch(`/api/v1/admins/${adminId}/deactivate`, {
    method: 'POST',
    headers: maintenanceHeaders('adminCredential')
  });
  const data = await res.json();
  if (!res.ok) { alert(data.error); return; }
  state.admins = state.admins.map(a => a.admin_id === data.admin_id ? data : a);
  notify('관리자 계정이 비활성화되었습니다.');
  await refreshAll(state.currentScanId);
}

function renderAdminsTable() {
  const tbody = document.getElementById('adminsBody');
  tbody.innerHTML = state.admins.map(a => `<tr>
    <td><strong>${escapeHtml(a.username)}</strong><div style="font-size:11px;color:var(--muted);">${escapeHtml(a.display_name)}</div></td>
    <td class="mono">${escapeHtml(a.email || '-')}</td>
    <td><span class="pill ${escapeHtml(a.role === 'super_admin' ? 'pill-critical' : 'pill-dep')}">${escapeHtml(a.role)}</span></td>
    <td><span class="pill ${escapeHtml(a.active ? 'pill-safe' : 'pill-muted')}">${escapeHtml(a.active ? '활성' : '비활성')}</span></td>
    <td>${a.active && a.username !== 'ziozzang' ? `<button class="sm danger" data-click="deactivateAdmin" data-args="${escapeHtml(JSON.stringify([a.admin_id]))}">비활성화</button>` : '-'}</td>
  </tr>`).join('');
}

function renderAgentsTable() {
  const tbody = document.getElementById('agentsBody');
  if (state.agents.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:20px;">등록된 호스트 에이전트가 없습니다.</td></tr>';
    return;
  }
  const activeAdmins = state.admins.filter(a => a.active);
  tbody.innerHTML = state.agents.map(agt => {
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

async function enqueueSystemJob(agentId, hostname, action, pkgs) {
  const res = await apiFetch('/api/v1/jobs', {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ agent_id: agentId, hostname, action, packages: pkgs, dry_run: false })
  });
  const data = await res.json();
  if (!res.ok) { alert('시스템 제어 잡 생성 실패: ' + (data.error || '')); return; }
  state.selectedJobId = data.job_id;
  notify(`시스템 제어 잡(${action}) 생성 완료`);
  await refreshAll(state.currentScanId);
  switchTab('rollout');
}

// --- TAB 5: Canary -> Bulk Wave Rollout & 5-Stage Verification Inspector ---
function renderRolloutHostChecks() {
  const wrap = document.getElementById('campHostCheckboxes');
  if (!wrap) return;
  wrap.innerHTML = state.scans.map((s, idx) => `
    <label class="chip" style="cursor:pointer;">
      <input type="checkbox" class="camp-host-chk" value="${escapeHtml(s.scan_id)}" ${escapeHtml(idx < 3 ? 'checked' : '')} />
      ${escapeHtml(s.hostname)} (취약 ${escapeHtml(s.vulnerable_packages)}건 · 담당:${escapeHtml((s.meta&&s.meta.assigned_admin)||'-')})
    </label>
  `).join('');
}

async function loadJobsAndCampaigns() {
  await refreshAll(state.currentScanId);
}

async function createCampaign() {
  const name = document.getElementById('campName').value.trim();
  const pkgs = document.getElementById('campPackages').value.split(',').map(s => s.trim()).filter(Boolean);
  if (pkgs.length === 0) { alert('패치할 패키지명을 입력하세요.'); return; }
  const scanIds = Array.from(document.querySelectorAll('.camp-host-chk:checked')).map(el => el.value);
  const restart_policy = document.getElementById('campPolicy').value;
  const bulk_wave_size = Number(document.getElementById('campWaveSize').value) || 2;
  const dry_run = document.getElementById('campDryRun').checked;
  const auto_advance = document.getElementById('campAutoAdvance').checked;

  const res = await apiFetch('/api/v1/campaigns', {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ name, scan_ids: scanIds, packages: pkgs, restart_policy, bulk_wave_size, dry_run, auto_advance })
  });
  const data = await res.json();
  if (!res.ok) { alert('캠페인 생성 실패: ' + (data.error || '')); return; }
  notify(`Canary(Wave 0) 패치 배포가 시작되었습니다! 첫 호스트 검증 통과 후 Bulk Wave를 진행할 수 있습니다.`);
  await refreshAll(state.currentScanId);
}

function renderCampaigns() {
  const box = document.getElementById('campaignsBox');
  if (!box) return;
  if (state.campaigns.length === 0) {
    box.innerHTML = '<div style="font-size:12.5px;color:var(--muted);">생성된 롤아웃 캠페인이 없습니다.</div>';
    return;
  }
  box.innerHTML = state.campaigns.map(c => {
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
          ${c.status === 'canary_verified' || c.status === 'wave_running' ? `<button class="sm success" data-click="advanceCampaign" data-args="${escapeHtml(JSON.stringify([c.campaign_id]))}">다음 Bulk Wave 배포 승인 →</button>` : ''}
          ${c.status !== 'completed' && !c.status.startsWith('paused') ? `<button class="sm warn" data-click="pauseCampaign" data-args="${escapeHtml(JSON.stringify([c.campaign_id, true]))}">일시정지</button>` : ''}
          ${c.status.startsWith('paused') ? `<button class="sm" data-click="pauseCampaign" data-args="${escapeHtml(JSON.stringify([c.campaign_id, false]))}">재개</button>` : ''}
        </div>
      </div>
      <div style="font-size:11.5px;color:var(--muted);margin:6px 0;">
        패키지: <code>${escapeHtml((c.packages||[]).join(', '))}</code> · 정책: <code>${escapeHtml(c.restart_policy)}</code> · 진행: Wave ${escapeHtml(c.current_wave + 1)}/${escapeHtml(c.total_waves)} (성공 ${escapeHtml(c.succeeded_targets)}/${escapeHtml(c.total_targets)})
      </div>
      <div class="chip-list">${targetsHtml}</div>
    </div>`;
  }).join('');
}

async function advanceCampaign(cid) {
  const res = await apiFetch(`/api/v1/campaigns/${cid}/advance`, {
    method: 'POST',
    headers: adminHeaders()
  });
  const data = await res.json();
  if (!res.ok) { alert('다음 Wave 진행 불가: ' + (data.error || '')); return; }
  notify(`다음 Bulk Wave 배포가 시작되었습니다 (${(data.dispatched_jobs||[]).length}대 디스패치).`);
  await refreshAll(state.currentScanId);
}

async function pauseCampaign(cid, pause) {
  const action = pause ? 'pause' : 'resume';
  const res = await apiFetch(`/api/v1/campaigns/${cid}/${action}`, {
    method: 'POST',
    headers: adminHeaders()
  });
  if (!res.ok) { alert('상태 변경 실패'); return; }
  await refreshAll(state.currentScanId);
}

function renderJobsTable() {
  const tbody = document.getElementById('jobsBody');
  if (!tbody) return;
  if (state.jobs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:20px;">생성된 패치 작업이 없습니다.</td></tr>';
    return;
  }
  tbody.innerHTML = state.jobs.map(j => {
    const stCls = j.status === 'succeeded' ? 'pill-safe'
      : (j.status === 'pending' || j.status === 'running') ? 'pill-dep'
      : 'pill-kev';
    const waveLabel = j.campaign_id ? (j.wave_index === 0 ? 'Canary(W0)' : `Wave ${j.wave_index}`) : '단건';
    const verSummary = j.verification ? j.verification.summary : '에이전트 실행 대기중';
    const canSim = j.status === 'pending' || j.status === 'running';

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

async function simulateAgentJob(jobId) {
  const res = await apiFetch(`/api/v1/jobs/${jobId}/simulate-agent`, {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ simulate_root: true })
  });
  const data = await res.json();
  if (!res.ok) { alert('에이전트 실행 실패: ' + (data.error || '')); return; }
  state.selectedJobId = jobId;
  notify(`호스트 패치 및 5단계 사후검증 완료 (${data.job.hostname} → ${data.job.status})`);
  await refreshAll(state.currentScanId);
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
  state.audit = await res.json();
  renderAudit();
}

function renderAudit() {
  const banner = document.getElementById('auditSummaryBanner');
  const valid = state.audit.chain_valid;
  banner.textContent = valid
    ? `SHA-256 해시체인 무결성 검증 통과 ✓ (총 ${state.audit.total_entries}건 기록)`
    : `경고: 감사 로그 해시체인 불일치 감지!`;

  const q = (document.getElementById('auditFilterInput').value || '').trim().toLowerCase();
  const entries = (state.audit.entries || []).filter(e => {
    if (!q) return true;
    return [e.actor, e.action, e.target, e.detail, e.status].join(' ').toLowerCase().includes(q);
  });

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
  const res = await apiFetch('/api/v1/system/status', {headers: maintenanceHeaders('updateCredential')});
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
  const res = await apiFetch('/api/v1/system/update/config', {
    method: 'POST',
    headers: maintenanceHeaders('updateCredential', { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ config: payload })
  });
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
  const res = await apiFetch('/api/v1/system/update/check', {
    method: 'POST',
    headers: maintenanceHeaders('updateCredential', { 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      skip: !!skipFlag,
      mode: document.getElementById('updMode').value,
      internal_manifest_url: document.getElementById('updInternalUrl').value.trim()
    })
  });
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

refreshAll();

const consoleActions = new Map(Object.entries({
  advanceCampaign,
  assignHostAdmin,
  clearSelection,
  createAdminUser,
  createCampaign,
  deactivateAdmin,
  dispatchSinglePatch,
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
  pauseCampaign,
  planBundle,
  prefillRolloutAndGo,
  probeExternalRepo,
  probeSingleRepo,
  queryRepoBlastRadius,
  refreshAll,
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
document.getElementById('operatorToken').addEventListener('change', () => refreshAll());
for (const event of ['click', 'change']) {
  document.addEventListener(event, e => {
    const el = e.target.closest('[data-' + event + ']');
    if (!el) return;
    const name = el.dataset[event];
    const action = consoleActions.get(name);
    if (!action) return;
    const args = JSON.parse(el.dataset.args || '[]');
    if (name === 'assignHostAdmin') args.push(el.value);
    if (name === 'toggleRepoSource') args.push(el);
    action(...args);
  });
}
