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
  lastRepoSettings: null,
  lastUpdaterConfig: null,
  secDbJobs: null,
  secDbImportStatus: null,
  session: { authenticated: false, username: '', default_username: 'admin', password_login_enabled: false },
  jobsRetired: false,
  campaignsRetired: false,
  currentScanId: null,
  summary: null,
  rawGraph: null,
  graph: null,
  graphHopLimit: 2,
  graphCollapseCore: true,
  graphExpanded: new Set(),
  focusedGraphId: null,
  impact: null,
  bundlePlan: null,
  selectedPkgs: new Set(),
  standaloneTargets: new Set(),
  standaloneCandidates: [],
  selectedJobId: null,
  lastBootstrapCommand: '',
  filter: 'all',
  fleetCves: null,
  fleetExceptions: [],
  selectedFleetCveId: null,
  fleetBasket: {
    entries: [],
    previews: {}
  },
  nodeOpsJobs: [],
  activeNodeOpsJobIds: new Set(),
  selectedNodeOpsJobId: null,
  selectedHostAgentId: null,
  selectedHostProfile: null,
  pkgOpsInstalled: [],
  pkgOpsInstalledVulns: {},
  pkgOpsInstalledRepoChecked: false,
  pkgOpsMirrorResults: [],
  pkgOpsBasket: {
    action: 'pkg_install',
    items: [],
    preview: null,
    multiPreviews: []
  },
  pkgOpsTargetAgents: new Set(),
  pkgOpsMultiAgentsUserEdited: false,
  mirrorRepos: [],
  mirrorReposLoaded: false,
  pkgOpsSelectedRepos: new Set(),
  nodeOpsSelectedRepos: new Set(),
  pkgOpsReposInitialized: false,
  pkgOpsReposUserEdited: false,
  nodeOpsReposUserEdited: false,
  plannerPolicy: null,
  plannerProposals: [],
  plannerMirrorSig: '',
  trustSummary: null
};

const byId = id => document.getElementById(id);
let currentView = 'fleet-cve';
let jobsRequest = 0;
let importRequest = 0;
let pollTimer;

const listFilters = new Map();
const tableSorts = new Map();
const sortingBodies = new WeakSet();
const nameOrder = new Intl.Collator('ko', { numeric: true, sensitivity: 'base' });

const NON_SORTABLE_HEADERS = new Set([
  '선택', '제어', '작업', '상세', '관리', '실행 / 상세',
  '예외 / 스트림 패치', '의존성 분석', '시스템 제어 & 생명주기'
]);

function parseTableSortValue(rawText) {
  const text = String(rawText || '').replace(/\s+/g, ' ').trim();
  if (!text || text === '-' || text === '—') return { type: 'empty', num: -Infinity, str: '' };

  const kevBoost = /\bKEV\b/i.test(text) ? 10000 : 0;
  const epssMatch = text.match(/EPSS\s+([0-9]+(?:\.[0-9]+)?)\s*%/i);
  if (epssMatch || kevBoost > 0) {
    const pct = epssMatch ? parseFloat(epssMatch[1]) : 0;
    return { type: 'num', num: kevBoost + pct, str: text };
  }

  const sevMap = { critical: 4, important: 3, moderate: 2, low: 1 };
  const sevMatch = text.match(/\b(Critical|Important|Moderate|Low)\b/i);
  if (sevMatch) {
    const rank = sevMap[sevMatch[1].toLowerCase()] || 0;
    const cvssMatch = text.match(/\b([0-9]+(?:\.[0-9]+)?)\b/);
    const cvss = cvssMatch ? parseFloat(cvssMatch[1]) : 0;
    return { type: 'num', num: rank * 1000 + cvss, str: text };
  }

  const sizeMatch = text.match(/([0-9]+(?:\.[0-9]+)?)\s*(GiB|MiB|KiB|GB|MB|KB|B)\b/i);
  if (sizeMatch) {
    const val = parseFloat(sizeMatch[1]);
    const unit = sizeMatch[2].toLowerCase();
    const mult = unit === 'gib' || unit === 'gb' ? 1024 ** 3
      : unit === 'mib' || unit === 'mb' ? 1024 ** 2
      : unit === 'kib' || unit === 'kb' ? 1024 : 1;
    return { type: 'num', num: val * mult, str: text };
  }

  const pureNum = text.match(/^([+-]?[0-9]+(?:\.[0-9]+)?)(?:\s*(?:%|건|개|대))?$/);
  if (pureNum) {
    return { type: 'num', num: parseFloat(pureNum[1]), str: text };
  }

  return { type: 'str', num: 0, str: text };
}

function compareTableCells(aText, bText, dir) {
  const a = parseTableSortValue(aText);
  const b = parseTableSortValue(bText);
  if (a.type === 'empty' && b.type === 'empty') return 0;
  if (a.type === 'empty') return 1;
  if (b.type === 'empty') return -1;
  let cmp = 0;
  if (a.type === 'num' && b.type === 'num') {
    cmp = a.num - b.num;
    if (cmp === 0) cmp = nameOrder.compare(a.str, b.str);
  } else {
    cmp = nameOrder.compare(a.str, b.str);
  }
  return dir === 'asc' ? cmp : -cmp;
}

function sortTableBody(tbody, colIdx, dir) {
  if (!tbody || sortingBodies.has(tbody)) return;
  const rows = Array.from(tbody.children || []).filter(tr => tr && tr.tagName === 'TR');
  if (rows.length <= 1) return;

  // Pair each data row with any immediately following `.expand-detail-row` so inline panels stay attached.
  const groups = [];
  for (let i = 0; i < rows.length; i++) {
    const tr = rows[i];
    const isExpand = tr.classList && typeof tr.classList.contains === 'function' && tr.classList.contains('expand-detail-row');
    if (isExpand) {
      if (groups.length > 0) groups[groups.length - 1].details.push(tr);
      continue;
    }
    const cells = Array.from(tr.children || []);
    if (cells.length > 1 && !cells.some(td => Number(td.colSpan || 1) > 1)) {
      const cell = cells[colIdx];
      groups.push({ tr, details: [], origIdx: groups.length, text: cell ? cell.textContent : '' });
    }
  }
  if (groups.length <= 1) return;

  groups.sort((x, y) => {
    const c = compareTableCells(x.text, y.text, dir);
    return c !== 0 ? c : x.origIdx - y.origIdx;
  });

  sortingBodies.add(tbody);
  try {
    groups.forEach(({ tr, details }) => {
      tbody.appendChild(tr);
      details.forEach(d => tbody.appendChild(d));
    });
  } finally {
    sortingBodies.delete(tbody);
  }
}

function setupTableHeaderSorting() {
  if (typeof document === 'undefined' || typeof document.querySelectorAll !== 'function') return;
  const tables = Array.from(document.querySelectorAll('table') || []);
  tables.forEach(table => {
    const thead = table.tHead || (table.querySelector && table.querySelector('thead'));
    const tbody = (table.tBodies && table.tBodies[0]) || (table.querySelector && table.querySelector('tbody'));
    if (!thead || !tbody) return;
    const headerRow = thead.rows ? thead.rows[0] : (thead.querySelector && thead.querySelector('tr'));
    if (!headerRow) return;
    const ths = Array.from(headerRow.children || []).filter(el => el && el.tagName === 'TH');
    if (ths.length === 0) return;

    ths.forEach((th, colIdx) => {
      const label = String(th.textContent || '').replace(/\s+/g, ' ').trim();
      if (!label || NON_SORTABLE_HEADERS.has(label) || (th.hasAttribute && th.hasAttribute('data-nosort'))) {
        return;
      }
      if (th.querySelector && th.querySelector('.th-sort-btn')) return;

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'th-sort-btn';
      btn.title = label + ' 기준 정렬';
      const lblSpan = document.createElement('span');
      lblSpan.textContent = label;
      const iconSpan = document.createElement('span');
      iconSpan.className = 'th-sort-icon';
      iconSpan.setAttribute && iconSpan.setAttribute('aria-hidden', 'true');
      iconSpan.textContent = '↕';
      btn.appendChild(lblSpan);
      btn.appendChild(iconSpan);

      th.textContent = '';
      th.setAttribute && th.setAttribute('aria-sort', 'none');
      th.appendChild(btn);

      btn.addEventListener('click', () => {
        const cur = tableSorts.get(tbody);
        const nextDir = cur && cur.colIdx === colIdx && cur.dir === 'asc' ? 'desc' : 'asc';
        tableSorts.set(tbody, { colIdx, dir: nextDir });
        ths.forEach((otherTh, idx) => {
          const otherIcon = otherTh.querySelector && otherTh.querySelector('.th-sort-icon');
          if (idx === colIdx) {
            otherTh.setAttribute && otherTh.setAttribute('aria-sort', nextDir === 'asc' ? 'ascending' : 'descending');
            if (otherIcon) otherIcon.textContent = nextDir === 'asc' ? '▲' : '▼';
          } else {
            otherTh.setAttribute && otherTh.setAttribute('aria-sort', 'none');
            if (otherIcon) otherIcon.textContent = '↕';
          }
        });
        sortTableBody(tbody, colIdx, nextDir);
      });
    });

    if (typeof MutationObserver === 'function') {
      const obs = new MutationObserver(() => {
        const active = tableSorts.get(tbody);
        if (active && !sortingBodies.has(tbody)) {
          sortTableBody(tbody, active.colIdx, active.dir);
        }
      });
      obs.observe(tbody, { childList: true });
    }
  });
}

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

function hasAccess(role) {
  return Boolean(state.session?.authenticated || getToken(role));
}

function updateSessionUi() {
  const authed = Boolean(state.session?.authenticated);
  const enabled = Boolean(state.session?.password_login_enabled);
  const userBox = byId('sessionUserBox');
  const userLabel = byId('sessionUserLabel');
  const openBtn = byId('openLoginBtn');
  const overlay = byId('loginOverlay');
  if (userBox) userBox.hidden = !authed;
  if (userLabel) userLabel.textContent = authed ? '로그인: ' + state.session.username : '';
  if (openBtn) openBtn.hidden = !enabled || authed;
  if (overlay) overlay.hidden = !(enabled && !authed);
  document.querySelectorAll('[data-token-box]').forEach(el => {
    el.hidden = authed;
  });
  const loginUser = byId('loginUser');
  if (loginUser && !loginUser.value && state.session?.default_username) {
    loginUser.value = state.session.default_username;
  }
  const depMode = String(state.session?.deployment_mode || 'combined').toLowerCase();
  const depBadge = byId('deploymentModeBadge');
  if (depBadge) {
    if (depMode === 'external') {
      depBadge.textContent = '외부망 Producer';
      depBadge.className = 'pill pill-dep';
    } else if (depMode === 'internal') {
      depBadge.textContent = '내부망 Air-Gap';
      depBadge.className = 'pill pill-safe';
    } else {
      depBadge.textContent = '통합 모드';
      depBadge.className = 'pill pill-muted';
    }
  }
  const remoteSyncCard = byId('mirrorRemoteSyncCard');
  if (remoteSyncCard) remoteSyncCard.hidden = (depMode === 'internal');
  const remoteRepoBtn = byId('repoModeRemoteBtn');
  if (remoteRepoBtn) remoteRepoBtn.hidden = (depMode === 'internal');
}

function openLoginModal() {
  const overlay = byId('loginOverlay');
  if (overlay) {
    overlay.hidden = false;
    byId('loginError').textContent = '';
    byId('loginPass')?.focus();
  }
}

async function checkSession() {
  try {
    const res = await fetch('/api/v1/auth/me', { credentials: 'same-origin' });
    if (res.ok) {
      state.session = await res.json();
    }
  } catch { /* ignore */ }
  updateSessionUi();
}

async function loginSession() {
  const username = (byId('loginUser')?.value || '').trim();
  const password = byId('loginPass')?.value || '';
  const errBox = byId('loginError');
  if (errBox) errBox.textContent = '';
  if (!password) {
    if (errBox) errBox.textContent = '비밀번호를 입력하세요.';
    return;
  }
  const res = await fetch('/api/v1/auth/login', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'rhel-console' },
    body: JSON.stringify({ username, password })
  });
  let data = null;
  try { data = await res.json(); } catch { /* ignore */ }
  if (!res.ok) {
    if (errBox) errBox.textContent = (data && data.error) || '로그인에 실패했습니다.';
    return;
  }
  if (byId('loginPass')) byId('loginPass').value = '';
  state.session = {
    ...state.session,
    authenticated: true,
    username: data.username || username || 'admin'
  };
  updateSessionUi();
  notify(state.session.username + ' 계정으로 로그인되었습니다.');
  await Promise.all([refreshAll(state.currentScanId), switchTab(currentView)]);
}

async function logoutSession() {
  await fetch('/api/v1/auth/logout', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'X-Requested-With': 'rhel-console' }
  });
  state.session = { ...state.session, authenticated: false, username: '' };
  state.admins = [];
  state.repoSources = null;
  state.secDbJobs = null;
  updateSessionUi();
  notify('로그아웃되었습니다.');
}

function adminHeaders(extra = {}) {
  const base = { 'X-Requested-With': 'rhel-console', ...extra };
  if (state.session?.authenticated) return base;
  const token = getToken('superadmin');
  return token ? { ...base, Authorization: 'Bearer ' + token } : base;
}

function apiFetch(path, options = {}) {
  return fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers: { ...adminHeaders(), ...options.headers }
  });
}

function maintenanceHeaders(role, extra = {}) {
  const base = { 'X-Requested-With': 'rhel-console', ...extra };
  if (state.session?.authenticated) return base;
  const token = getToken(role);
  return token ? { ...base, Authorization: 'Bearer ' + token } : base;
}

// 저장소 관리·최고 관리자 권한이 필요한 요청의 공통 통로.
// 세션 로그인 또는 토큰이 없거나 거부되면 한국어로 이유를 알려 주고 null을 돌려준다.
async function maintenanceFetch(role, path, options = {}) {
  if (!hasAccess(role)) {
    if (state.session?.password_login_enabled) {
      openLoginModal();
      notify('로그인이 필요합니다.');
    } else {
      notify('운영 토큰이 필요합니다. "' + TOKEN_ROLES[role] + '" 입력칸에 토큰을 넣어 주세요.');
    }
    return null;
  }
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers: { ...maintenanceHeaders(role), ...(options.headers || {}) }
  });
  if (res.status === 401 || res.status === 403) {
    let detail = '';
    try { detail = (await res.json()).error || ''; } catch (e) { /* 본문 없음 */ }
    if (res.status === 401 && state.session?.authenticated) {
      state.session.authenticated = false;
      updateSessionUi();
    }
    const reason = res.status === 401
      ? '인증이 필요합니다. 다시 로그인하거나 토큰을 확인해 주세요. (401)'
      : '이 계정/토큰에는 이 작업을 할 권한이 없습니다. (403)';
    notify(reason + (detail ? ' — ' + detail : ''));
    return null;
  }
  return res;
}

function updateSidebarBadges() {
  const setBadge = (id, count, cls, title) => {
    const el = byId(id);
    if (!el) return;
    if (!count || count <= 0) {
      el.hidden = true;
      el.textContent = '';
      return;
    }
    el.hidden = false;
    el.textContent = count > 999 ? '999+' : String(count);
    if (el.classList && typeof el.classList.remove === 'function') {
      el.classList.remove('badge-crit', 'badge-warn', 'badge-safe');
      if (cls) el.classList.add(cls);
    }
    if (title) el.title = title;
  };

  // 1. Fleet CVE badge: prioritize KEV count, else immediately patchable (mirror-backed) CVE count
  const fleet = state.fleetCves;
  if (fleet && Array.isArray(fleet.items)) {
    const kevCnt = typeof fleet.kev_cves === 'number'
      ? fleet.kev_cves
      : fleet.items.filter(i => i.has_kev && !i.excepted).length;
    const patchableCnt = typeof fleet.patchable_now_cves === 'number'
      ? fleet.patchable_now_cves
      : fleet.items.filter(i => i.patchable_now !== false && i.track === 'A' && !i.excepted).length;
    if (kevCnt > 0) {
      setBadge('navBadgeFleetCve', kevCnt, 'badge-crit', `긴급 KEV 취약점 ${kevCnt}건`);
    } else if (patchableCnt > 0) {
      setBadge('navBadgeFleetCve', patchableCnt, 'badge-warn', `즉시 패치 가능(미러 보유) CVE ${patchableCnt}건`);
    } else {
      setBadge('navBadgeFleetCve', 0, 'badge-safe', '즉시 패치할 미러 대상 없음');
    }
  }

  // 2. Rollout badge: active running jobs + pending approval proposals
  const activeJobs = (state.nodeOpsJobs || []).filter(
    j => !['completed', 'failed', 'rejected', 'rolled_back'].includes(String(j.status || ''))
  ).length;
  const pendingProps = (state.plannerProposals || []).filter(
    p => String(p.status || '') === 'pending_approval'
  ).length;
  const rolloutTotal = activeJobs + pendingProps;
  setBadge(
    'navBadgeRollout',
    rolloutTotal,
    activeJobs > 0 ? 'badge-warn' : (pendingProps > 0 ? 'badge-crit' : ''),
    `진행 중 작업 ${activeJobs}건 · 승인 대기 ${pendingProps}건`
  );

  // 3. Hosts badge: active enrolled hosts (warn if any agent binary is outdated)
  const activeAgents = (state.agents || []).filter(a => !a.revoked);
  const outdatedAgents = activeAgents.filter(a => a.agent_binary_state === 'outdated').length;
  setBadge(
    'navBadgeHosts',
    activeAgents.length,
    outdatedAgents > 0 ? 'badge-warn' : 'badge-safe',
    outdatedAgents > 0
      ? `연결 호스트 ${activeAgents.length}대 (에이전트 업데이트 필요 ${outdatedAgents}대)`
      : `연결 호스트 ${activeAgents.length}대`
  );
}

async function switchTab(name) {
  const panel = byId('tab-' + name);
  if (!panel) return;
  currentView = name;
  const stage = panel.dataset.stage;
  document.querySelectorAll('[data-tab]').forEach(link => {
    if (link.dataset.tab === name) {
      link.setAttribute('aria-current', 'page');
      const labelEl = typeof link.querySelector === 'function' ? link.querySelector('.nav-text') : null;
      byId('pageTitle').textContent = (labelEl ? labelEl.textContent : link.lastElementChild?.textContent) || '';
    } else link.removeAttribute('aria-current');
  });
  document.querySelectorAll('.tab-panel').forEach(p => { p.hidden = p !== panel; });
  document.querySelectorAll('[data-step]').forEach(step => {
    if (step.dataset.step === stage) step.setAttribute('aria-current', 'step');
    else step.removeAttribute('aria-current');
  });
  byId('workflowSteps').hidden = !stage;
  byId('pageLocation').textContent = stage
    ? ('패치 운영 워크플로우 · ' + stage + ' / 5')
    : (panel.dataset?.section || '관리');
  byId('pageDescription').textContent = panel.dataset.description;
  byId('hostContext').hidden = !['vuln', 'graph', 'rollout', 'hosts'].includes(name);
  byId('pageTitle').focus({ preventScroll: true });
  window.scrollTo(0, 0);
  clearTimeout(pollTimer);
  if (name === 'repo') {
    if (hasAccess('reload')) await loadRepoSources();
    if (hasAccess('superadmin')) {
      await Promise.all([loadMirrorSyncStatus(), loadMirrorVault()]);
    }
  }
  if (name === 'graph') renderGraph();
  if (name === 'secdb') {
    await Promise.all([pollSecDbJobs(), loadSecDbImportStatus(), loadSecDbCatalog()]);
  }
  if (name === 'hosts') await Promise.all([loadHostsAndAdmins(), loadAgentBinaryStatus()]);
  if (name === 'rollout') {
    syncNodeOpsAgentSelect();
    updateNodeOpsForm();
    await Promise.all([loadMirrorRepos(), loadPatchPlanner(), loadNodeOpsJobs(), loadJobsAndCampaigns()]);
    if (currentView === 'rollout') await planBundle();
  }
  if (name === 'pkg-ops') {
    syncPkgOpsAgentSelect();
    await Promise.all([loadMirrorRepos(), loadPkgOpsInstalled(), loadFleetUpdates()]);
  }
  if (name === 'audit') await loadAudit();
  if (name === 'trust') await loadTrustSummary();
  if (name === 'fleet-cve') await loadFleetCves();
  if (name === 'system' && hasAccess('superadmin')) await Promise.all([loadSystemStatus(), loadAlertWebhookConfig()]);
}

document.querySelectorAll('[data-tab]').forEach(tab => {
  tab.addEventListener('click', () => switchTab(tab.dataset.tab).catch(reportRequestError));
});

function reportRequestError() {
  notify('요청을 마치지 못했습니다. 연결과 접근 토큰을 확인한 뒤 다시 시도하세요.');
}

document.getElementById('hostSelect').addEventListener('change', (e) => {
  if (e.target.value) loadScan(e.target.value).catch(reportRequestError);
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
      headers: adminHeaders({
        'Content-Type': 'application/json',
        'X-Filename': encodeURIComponent(file.name)
      }),
      body: text
    });
    if (!res.ok) {
      let msg = '';
      try { msg = (await res.json()).error || ''; } catch { msg = await res.text(); }
      alert('스캔/SPDX 업로드 실패: ' + (msg || ('HTTP ' + res.status)));
      e.target.value = '';
      return;
    }
    const created = await res.json();
    notify(`스캔 업로드 완료 (${created.hostname}, 패키지 ${created.total_packages}개 / 취약 ${created.vulnerable_packages}건)`);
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
  const [healthRes, scansRes, agentsRes, jobsRes, campaignsRes] = await Promise.all([
    apiFetch('/api/v1/health'),
    apiFetch('/api/v1/scans'),
    apiFetch('/api/v1/agents'),
    apiFetch('/api/v1/jobs'),
    apiFetch('/api/v1/campaigns')
  ]);
  const safeJson = async r => { try { return await r.json(); } catch { return null; } };
  const [health, scans, agents, jobs, campaigns] = await Promise.all([
    safeJson(healthRes),
    safeJson(scansRes),
    safeJson(agentsRes),
    safeJson(jobsRes),
    safeJson(campaignsRes)
  ]);
  if (!healthRes.ok || !health) return;

  state.health = health;
  state.scansAvailable = scansRes.ok && Array.isArray(scans);
  state.agentsAvailable = agentsRes.ok && Array.isArray(agents);
  state.jobsRetired = jobsRes.status === 410;
  state.campaignsRetired = campaignsRes.status === 410;
  state.jobsAvailable = jobsRes.ok && Array.isArray(jobs);
  state.campaignsAvailable = campaignsRes.ok && Array.isArray(campaigns);
  state.scans = state.scansAvailable ? scans : [];
  state.agents = state.agentsAvailable ? agents : [];
  state.jobs = state.jobsAvailable ? jobs : [];
  state.campaigns = state.campaignsAvailable ? campaigns : [];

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
  document.getElementById('kpiJobs').textContent = state.jobsAvailable ? state.jobs.length : (state.jobsRetired ? '서명 배포' : '—');
  document.getElementById('kpiCampaignsSub').textContent = state.campaignsAvailable
    ? `배포 캠페인 ${state.campaigns.length}건`
    : (state.campaignsRetired ? '노드 서명 배포(rhel-node-server)로 이관됨' : '조회 권한 확인');

  const sel = document.getElementById('hostSelect');
  const keepId = preferredScanId || state.currentScanId;
  sel.innerHTML = '';
  // Deduplicate scans by hostname so the dropdown never lists the same server multiple times.
  const latestByHost = new Map();
  state.scans.forEach(s => {
    const key = String(s.hostname || s.scan_id || '');
    const prev = latestByHost.get(key);
    if (!prev || String(s.scanned_at || '').localeCompare(String(prev.scanned_at || '')) >= 0) {
      latestByHost.set(key, s);
    }
  });
  const uniqueScans = [...latestByHost.values()].sort((a, b) =>
    nameOrder.compare(String(a.hostname || ''), String(b.hostname || ''))
  );
  uniqueScans.forEach(s => {
    const opt = document.createElement('option');
    opt.value = s.scan_id;
    const osTag = s.os_version ? ` · RHEL ${s.os_version}` : '';
    const owner = (s.meta && s.meta.assigned_admin) ? ` · 담당:${s.meta.assigned_admin}` : '';
    opt.textContent = `${s.hostname}${osTag} (취약 ${s.vulnerable_packages}건${owner})`;
    sel.appendChild(opt);
  });

  if (uniqueScans.length > 0) {
    const targetId = uniqueScans.some(s => s.scan_id === keepId) ? keepId : uniqueScans[0].scan_id;
    sel.value = targetId;
    await loadScan(targetId, true);
  } else {
    sel.add(new Option(Array.isArray(scans) ? '등록된 스캔 없음' : '스캔 조회 권한 확인', ''));
    state.currentScanId = null;
    state.rawGraph = null;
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
  syncNodeOpsAgentSelect();
  syncPkgOpsAgentSelect();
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

  const scanEnc = encodeURIComponent(scanId);
  const [summaryRes, graphRes] = await Promise.all([
    apiFetch(`/api/v1/scans/${scanEnc}/summary`),
    apiFetch(`/api/v1/scans/${scanEnc}/graph`)
  ]);
  if (!summaryRes.ok || !graphRes.ok) {
    if (scanId === state.currentScanId) notify('스캔 상세 정보를 조회하지 못했습니다.');
    return;
  }
  const [summary, graph] = await Promise.all([summaryRes.json(), graphRes.json()]);
  if (scanId !== state.currentScanId) return;
  state.summary = summary;
  if (changedScan) byId('impactPanel').innerHTML = initialImpactPanel;
  state.rawGraph = null;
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
  const matchedAgt = (state.agents || []).find(a => a.hostname === summary.hostname || a.agent_id === summary.agent_id);
  if (matchedAgt) {
    loadHostPatchHistoryForScope(matchedAgt.agent_id, 'vuln').catch(() => {});
  } else {
    renderHostPatchHistoryTable('vulnHostHistoryBody', 'vulnHostHistoryBadge', [], '');
  }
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
    if (mode === 'patchable' && f.fixed_evr) state.selectedPkgs.add(f.package_name);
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
      `<div style="margin-bottom:3px;"><button type="button" class="entity-link mono" data-click="openCveDetail" data-args="${escapeHtml(JSON.stringify([c.id]))}">${escapeHtml(c.id)}</button> (${escapeHtml(c.cvss_score)})</div>`
    ).join('') || `<span style="color:var(--muted);font-size:11.5px;">${escapeHtml(f.title)}</span>`;

    return `<tr>
      <td><input type="checkbox" aria-label="${escapeHtml(f.package_name)} 선택" ${escapeHtml(checked)} data-change="togglePkg" data-args="${escapeHtml(JSON.stringify([f.package_name]))}" /></td>
      <td><button type="button" class="entity-link mono" data-click="openPackageEntity" data-args="${escapeHtml(JSON.stringify([f.package_name]))}">${escapeHtml(f.package_name)}</button><div style="font-size:11px;color:var(--muted);">Risk ${escapeHtml(f.risk_score)}</div></td>
      <td class="mono">${escapeHtml(f.installed_evr)}<br/>${f.fixed_evr ? `<span style="color:var(--safe);">→ ${escapeHtml(f.fixed_evr)}</span>` : `<span style="color:var(--muted);">수정 버전 미발행 (Track B)</span>`}</td>
      <td>${buildAdvisoryHtml(f.advisory_id)}</td>
      <td><span class="pill ${escapeHtml(sevClass)}">${escapeHtml(f.severity)}</span> <span class="mono">${escapeHtml(f.max_cvss.toFixed(1))}</span></td>
      <td>${kevHtml}</td>
      <td>${cveHtml}</td>
      <td>
        <button class="sm" data-click="inspectSingleInGraph" data-args="${escapeHtml(JSON.stringify([f.package_name]))}">영향도</button>
        ${f.fixed_evr ? `<button class="sm primary" data-click="dispatchSingleStreamPatch" data-args="${escapeHtml(JSON.stringify([f.package_name, f.advisory_id || '', (f.cves && f.cves[0] && f.cves[0].id) || '']))}">패치 실행</button>` : ''}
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
  loadPackageDetail(pkgName, state.summary?.arch || 'x86_64', state.summary?.os_version || '', 'pkgDetailCard');
  await runImpactForSelected();
}

function renderRestartImpactBox(ri, hostRunningServices = null) {
  if (!ri) return '';
  const scope = ri.restart_scope || 'none';
  const meta = {
    system_reboot: { label: '시스템 재부팅 필수', pill: 'pill-critical', color: 'var(--crit)' },
    reboot_recommended: { label: '서비스 전체 재시작 / 재부팅 권장', pill: 'pill-important', color: 'var(--imp)' },
    service_restart: { label: '서비스 재시작 필요 (재부팅 불필요)', pill: 'pill-important', color: 'var(--imp)' },
    none: { label: '재부팅 · 서비스 재시작 불필요', pill: 'pill-safe', color: 'var(--safe)' }
  }[scope] || { label: '영향 확인 필요', pill: 'pill-moderate', color: 'var(--muted)' };

  const reasons = ri.reboot_reasons || [];
  const reasonsHtml = reasons.length
    ? `<ul style="margin:6px 0 6px 16px;padding:0;font-size:11.5px;color:var(--text);">${reasons.map(r => `<li style="margin:2px 0;">${escapeHtml(r)}</li>`).join('')}</ul>`
    : '';

  const runningHtml = Array.isArray(hostRunningServices) && hostRunningServices.length
    ? `<div style="font-size:11.5px;font-weight:600;margin-top:6px;">호스트 실행 중 재시작 대상 서비스 (${hostRunningServices.length}개)</div>
       <div class="chip-list" style="margin:4px 0;">${hostRunningServices.map(u => `<span class="chip mono">${escapeHtml(u)}</span>`).join('')}</div>`
    : '';

  const svcs = ri.impacted_services || [];
  const inferredHtml = svcs.length
    ? `<div style="font-size:11.5px;font-weight:600;margin-top:6px;">예상 영향 systemd 서비스 (${svcs.length}개)</div>
       <div class="chip-list" style="margin:4px 0;">${svcs.map(s => {
         if (typeof s === 'string') return `<span class="chip mono">${escapeHtml(s)}</span>`;
         const srcs = (s.source_packages || []).join(', ');
         return `<span class="chip" title="${escapeHtml(s.reason || '')}"><strong class="mono">${escapeHtml(s.unit)}</strong>${srcs ? ` <span style="color:var(--muted);">(${escapeHtml(srcs)})</span>` : ''}</span>`;
       }).join('')}</div>`
    : '';

  const transReboots = ri.transitive_reboot_packages || [];
  const transNote = (!ri.reboot_required && transReboots.length)
    ? `<div style="font-size:11px;color:var(--muted);margin-top:6px;">참고: 대상 패키지만 단독 업그레이드할 때는 재부팅이 불필요하지만, 전체 의존성(${escapeHtml(transReboots.join(', '))})까지 함께 업그레이드하면 시스템 재부팅이 필요합니다.</div>`
    : '';

  const actionHtml = ri.recommended_action
    ? `<div style="font-size:11.5px;margin-top:6px;padding:6px 8px;background:var(--panel);border-radius:4px;border:1px solid var(--border);">${escapeHtml(ri.recommended_action)}</div>`
    : '';

  return `<div style="border:1px solid ${meta.color};border-left:4px solid ${meta.color};border-radius:6px;padding:8px 10px;margin:8px 0 10px;background:var(--panel-alt);">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
      <strong style="font-size:12.5px;">재부팅 · 서비스 재시작 영향도</strong>
      <span class="pill ${meta.pill}">${escapeHtml(meta.label)}</span>
    </div>
    ${reasonsHtml}
    ${runningHtml}
    ${inferredHtml}
    ${actionHtml}
    ${transNote}
  </div>`;
}

// --- TAB 2: Graph, Impact & Removal Safety ---
const initialImpactPanel = byId('impactPanel').innerHTML;
let impactRequest = 0;
async function runImpactForSelected() {
  const request = ++impactRequest;
  const scan = state.currentScanId;
  const pkgs = Array.from(state.selectedPkgs);
  if (pkgs.length === 0 || !state.currentScanId) return;
  const res = await apiFetch(`/api/v1/scans/${encodeURIComponent(state.currentScanId)}/impact`, {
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
  const pkgLinkChips = arr => (arr && arr.length)
    ? arr.map(x => `<span class="chip"><button type="button" class="entity-link mono" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([x, 'pkgDetailCard']))}">${escapeHtml(x)}</button></span>`).join('')
    : '<span style="color:var(--muted);font-size:11.5px;">없음</span>';
  const chips = arr => (arr && arr.length) ? arr.map(x => `<span class="chip">${escapeHtml(x)}</span>`).join('') : '<span style="color:var(--muted);font-size:11.5px;">없음</span>';
  const restartHtml = renderRestartImpactBox({
    reboot_required: imp.reboot_required,
    reboot_recommended: imp.reboot_recommended,
    restart_scope: imp.restart_scope,
    reboot_reasons: imp.reboot_reasons || [],
    impacted_services: imp.inferred_services || [],
    recommended_action: imp.recommended_action || ''
  }, imp.impacted_services || []);
  document.getElementById('impactPanel').innerHTML = `
    <div class="card-title">
      <span>호스트 업그레이드 영향도</span>
      <span class="pill pill-important">위험도: ${escapeHtml(imp.risk_level)}</span>
    </div>
    <div style="font-size:12px;color:var(--muted);margin-bottom:6px;">${escapeHtml(imp.summary)}</div>
    ${restartHtml}
    <div style="font-size:12px;font-weight:600;">업그레이드 대상 (${escapeHtml(imp.target_packages.length)})</div>
    <div class="chip-list" style="margin-bottom:8px;">${pkgLinkChips(imp.target_packages)}</div>
    <div style="font-size:12px;font-weight:600;color:var(--blast);">역의존 패키지 (${escapeHtml(imp.reverse_dependents.length)} · 클릭 시 상세 의존성 확인)</div>
    <div class="chip-list" style="margin-bottom:8px;">${pkgLinkChips(imp.reverse_dependents)}</div>
    <div style="font-size:12px;font-weight:600;color:var(--imp);">실행 중 재시작 대상 systemd 서비스 (${escapeHtml((imp.impacted_services||[]).length)})</div>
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
  const res = await apiFetch(`/api/v1/scans/${encodeURIComponent(state.currentScanId)}/removal-impact`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packages: pkgs })
  });
  let rem = null;
  try { rem = await res.json(); } catch { /* ignore */ }
  if (!res.ok || !rem) {
    notify((rem && rem.error) || '패키지 제거 안전성 조회 실패');
    return;
  }
  const badge = rem.safe_to_remove
    ? '<span class="pill pill-safe">안전 제거 가능</span>'
    : '<span class="pill pill-kev">제거 위험 / 보호됨</span>';
  const chips = arr => (arr && arr.length)
    ? arr.map(x => `<span class="chip"><button type="button" class="entity-link mono" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([x, 'pkgDetailCard']))}">${escapeHtml(x)}</button></span>`).join('')
    : '<span style="color:var(--muted);font-size:11.5px;">없음</span>';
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
  const impacted = data.impacted || data.impacted_packages || [];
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
    const edgeSet = new Set((graph?.edges || []).map(e => `${e.from}\u0000${e.to}`));
    for (const edge of graph?.edges || []) {
      const a = cardsById.get(edge.from), b = cardsById.get(edge.to);
      if (!a || !b) continue;
      a.neighbors.add(b.node.id);
      b.neighbors.add(a.node.id);
      const sameColumn = a.x === b.x;
      const cycle = Boolean(edge.cycle) || sameColumn || edgeSet.has(`${edge.to}\u0000${edge.from}`);
      const x1 = a.x + (a.x <= b.x ? a.w : 0);
      const x2 = b.x + (b.x <= a.x ? b.w : 0);
      const bend = sameColumn ? x1 + 32 : (x1 + x2) / 2;
      const y1 = a.y + cardHeight / 2, y2 = b.y + cardHeight / 2;
      links.push({ a, b, x1, x2, y1, y2, bend, cycle,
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
    state.focusedGraphId = card ? card.node.id : null;
    const rerootBtn = byId('graphRerootBtn');
    if (rerootBtn) {
      const canReroot = Boolean(state.rawGraph?.standalone && card && !card.node.is_cluster && card.node.role !== 'target');
      rerootBtn.hidden = !canReroot;
      if (canReroot) rerootBtn.textContent = `${card.node.name} 기준으로 새 분석`;
    }
    let summary = state.scansAvailable === false ? '스캔 조회 권한을 확인하세요.' : '표시할 패키지가 없습니다.';
    const meta = source?._meta;
    const countText = cards.length
      ? (meta
          ? `표시 ${cards.length.toLocaleString()}/${meta.totalNodes.toLocaleString()}개 · 연결 ${links.length.toLocaleString()}/${meta.totalEdges.toLocaleString()}개${meta.collapsedCoreCount ? ` · Core/BaseOS ${meta.collapsedCoreCount}개 접힘` : ''}`
          : `패키지 ${cards.length.toLocaleString()}개 · 연결 ${links.length.toLocaleString()}개`)
      : '';
    if (countText) summary = countText;
    if (card) {
      const cardText = card.node.is_cluster
        ? `${card.node.name} · ${card.node.evr} · 직접 연결 ${card.neighbors.size}개`
        : `${card.node.name} · ${card.node.evr} · ${card.node.severity} · 직접 연결 ${card.neighbors.size}개`;
      summary = meta ? `${cardText} (${countText})` : cardText;
    }
    byId('graphStatus').textContent = message || summary;
    byId('graphClear').disabled = !card && !state.selectedPkgs.size;
    const details = byId('graphNeighbors');
    details.hidden = !card?.neighbors.size && !card?.node?.cluster_members?.length;
    details.open = false;
    details.querySelector('p').textContent = card?.node?.cluster_members?.length
      ? `접힌 Core/BaseOS (${card.node.cluster_members.length}개): ${card.node.cluster_members.join(', ')}`
      : (card ? [...card.neighbors].join(', ') : '');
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
    // Cycle / reciprocal edges are drawn subtly dashed unless actively highlighted.
    // Activated (highlighted) links also render a directional arrowhead at the target end.
    const activeLinks = [];
    for (const [highlight, dashed] of [[false, true], [false, false], [true, false]]) {
      ctx.beginPath();
      for (const link of links) {
        if (link.left > right || link.right < left || link.top > bottom || link.bottom < top) continue;
        const { a, b, x1, x2, y1, y2, bend, cycle } = link;
        const active = selected ? a.node.id === focused || b.node.id === focused
          : targets.has(a.node.id) || targets.has(b.node.id) || reverse.has(a.node.id);
        if (active !== highlight) continue;
        if (!highlight && Boolean(cycle) !== dashed) continue;
        ctx.moveTo(x1, y1);
        ctx.bezierCurveTo(bend, y1, bend, y2, x2, y2);
        if (highlight) activeLinks.push(link);
      }
      ctx.setLineDash(dashed ? [4, 4] : []);
      ctx.globalAlpha = dashed ? 0.45 : 1;
      ctx.strokeStyle = highlight ? colors['graph-selected'] : selected ? colors.border : colors.edge;
      ctx.lineWidth = highlight ? 2.4 : dashed ? 1.0 : 1.25;
      ctx.stroke();
    }
    ctx.setLineDash([]);
    ctx.globalAlpha = 1;
    if (scale >= 0.22 && activeLinks.length) {
      const headLen = 9, headHalf = 4.4;
      ctx.fillStyle = colors['graph-selected'];
      ctx.beginPath();
      for (const link of activeLinks) {
        const dir = link.x2 >= link.bend ? 1 : -1;
        const tipX = link.x2 - dir * 1.5;
        const tipY = link.y2;
        const baseX = tipX - dir * headLen;
        ctx.moveTo(tipX, tipY);
        ctx.lineTo(baseX, tipY - headHalf);
        ctx.lineTo(baseX, tipY + headHalf);
        ctx.closePath();
      }
      ctx.fill();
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
      ctx.lineWidth = primary || targets.has(node.id) ? 3 : node.is_cluster ? 2 : 1.5;
      ctx.setLineDash(node.is_cluster ? [6, 3] : []);
      ctx.beginPath();
      ctx.roundRect(x, y, w, cardHeight, 7);
      ctx.fill();
      ctx.stroke();
      ctx.setLineDash([]);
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

  function fuzzyCardScore(term, name) {
    const q = term.trim().toLowerCase();
    const n = name.toLowerCase();
    if (!q) return 1;
    if (n === q) return 10000;
    if (n.startsWith(q)) return 8000 - n.length;
    const idx = n.indexOf(q);
    if (idx !== -1) return 6000 - idx * 10 - n.length;
    const tokens = q.split(/\s+/).filter(Boolean);
    if (tokens.length > 1 && tokens.every(t => n.includes(t))) return 4500 - n.length;
    let qi = 0, score = 0, prev = -2;
    for (let i = 0; i < n.length && qi < q.length; i++) {
      if (n[i] === q[qi]) {
        if (i === 0 || n[i - 1] === '-' || n[i - 1] === '_' || n[i - 1] === '.') score += 25;
        if (prev === i - 1) score += 20;
        prev = i;
        qi++;
      }
    }
    return qi === q.length ? 2500 + score - n.length : 0;
  }

  function rankCards(term) {
    const out = [];
    for (const card of cardsById.values()) {
      const s = fuzzyCardScore(term, card.node.name);
      if (s > 0) out.push([s, card]);
    }
    out.sort((a, b) => b[0] - a[0] || a[1].node.name.localeCompare(b[1].node.name));
    return out.map(([, c]) => c);
  }

  function renderGraphMatches(matches) {
    const box = byId('graphMatches');
    if (!box) return;
    if (!matches || matches.length <= 1) {
      box.hidden = true;
      box.innerHTML = '';
      return;
    }
    box.hidden = false;
    box.innerHTML = `<span>유사 일치 ${matches.length}개:</span>` + matches.slice(0, 14).map(c =>
      `<button class="sm" data-click="focusGraphCard" data-args="${escapeHtml(JSON.stringify([c.node.id]))}">${escapeHtml(c.node.name)}</button>`
    ).join('') + (matches.length > 14 ? `<span>외 ${matches.length - 14}개</span>` : '');
  }

  function suggestions() {
    const term = query.value.trim();
    const matches = rankCards(term).slice(0, 30).map(c => new Option(c.node.name, c.node.name));
    byId('graphNames').replaceChildren(...matches);
  }

  query.addEventListener('input', suggestions);
  byId('graphSearch').addEventListener('submit', event => {
    event.preventDefault();
    const term = query.value.trim();
    if (!term) { query.focus(); return; }
    const matches = rankCards(term);
    if (!matches.length) {
      renderGraphMatches([]);
      status('일치하는 패키지가 없습니다.');
      return;
    }
    renderGraphMatches(matches);
    locate(matches[0]);
    viewport.focus({ preventScroll: true });
  });
  byId('graphClear').addEventListener('click', () => {
    clearSelection();
    viewport.focus({ preventScroll: true });
  });
  byId('graphMinus').addEventListener('click', () => zoom(scale / 1.25));
  byId('graphPlus').addEventListener('click', () => zoom(scale * 1.25));
  byId('graphReset').addEventListener('click', () => zoom(1));
  function fit() {
    scale = fitScale();
    cx = worldW / 2;
    cy = worldH / 2;
    fitting = true;
    invalidate();
  }
  byId('graphFit').addEventListener('click', fit);

  const cardEl = byId('graphCard');
  const fsBtn = byId('graphFullscreen');
  function isGraphFullscreen() {
    return Boolean(
      cardEl && (
        (typeof document !== 'undefined' && document.fullscreenElement === cardEl)
        || cardEl.classList.contains('graph-card-fullscreen')
      )
    );
  }
  function syncFullscreenUi() {
    const active = isGraphFullscreen();
    if (cardEl && typeof document !== 'undefined' && document.fullscreenElement === cardEl) {
      cardEl.classList.add('graph-card-fullscreen');
    }
    if (fsBtn) {
      fsBtn.setAttribute('aria-pressed', active ? 'true' : 'false');
      fsBtn.textContent = active ? '전체 화면 닫기' : '전체 화면';
      fsBtn.title = active ? '전체 화면을 닫습니다 (Esc / F)' : '그래프를 전체 화면으로 확대합니다 (F)';
    }
    const afterLayout = () => {
      resize();
      if (cards.length) fit();
      else invalidate();
    };
    if (typeof requestAnimationFrame === 'function') requestAnimationFrame(afterLayout);
    else afterLayout();
  }
  async function exitGraphFullscreen() {
    if (cardEl) cardEl.classList.remove('graph-card-fullscreen');
    if (typeof document !== 'undefined' && document.fullscreenElement === cardEl && typeof document.exitFullscreen === 'function') {
      try {
        await document.exitFullscreen();
      } catch {
        /* fallback already cleared */
      }
    }
    syncFullscreenUi();
  }
  async function toggleGraphFullscreen() {
    if (!cardEl) return;
    if (isGraphFullscreen()) {
      await exitGraphFullscreen();
      return;
    }
    let nativeOk = false;
    if (typeof cardEl.requestFullscreen === 'function') {
      try {
        await cardEl.requestFullscreen();
        nativeOk = true;
      } catch {
        nativeOk = false;
      }
    }
    if (!nativeOk) cardEl.classList.add('graph-card-fullscreen');
    syncFullscreenUi();
    viewport.focus({ preventScroll: true });
  }
  if (fsBtn) {
    fsBtn.addEventListener('click', () => { toggleGraphFullscreen(); });
  }
  if (typeof document !== 'undefined') {
    document.addEventListener('fullscreenchange', () => {
      if (cardEl && document.fullscreenElement !== cardEl) {
        cardEl.classList.remove('graph-card-fullscreen');
      }
      syncFullscreenUi();
    });
  }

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
      case 'f': case 'F': event.preventDefault(); toggleGraphFullscreen(); return;
      case 'Enter': if (focused !== null) onGraphNodeClick(focused).catch(reportRequestError); break;
      default: return;
    }
    event.preventDefault();
    fitting = false;
    invalidate();
  });
  byId('tab-graph').addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      event.preventDefault();
      if (isGraphFullscreen()) {
        exitGraphFullscreen();
      } else {
        clearSelection();
      }
    }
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
    },
    fit
  };
}

function projectStandaloneGraph(raw) {
  if (!raw || !raw.standalone) return raw;
  const allNodes = raw.nodes || [];
  const allEdges = raw.edges || [];
  const byIdMap = new Map(allNodes.map(n => [n.id, n]));
  const adj = new Map();
  for (const e of allEdges) {
    if (!adj.has(e.from)) adj.set(e.from, new Set());
    if (!adj.has(e.to)) adj.set(e.to, new Set());
    adj.get(e.from).add(e.to);
    adj.get(e.to).add(e.from);
  }
  const hopLimit = Number(state.graphHopLimit || 0);
  const visibleIds = new Set();
  for (const n of allNodes) {
    if (hopLimit === 0 || n.role === 'target' || Number(n.distance ?? 99) <= hopLimit) {
      visibleIds.add(n.id);
    }
  }
  for (const expId of state.graphExpanded) {
    if (byIdMap.has(expId)) {
      visibleIds.add(expId);
      for (const nb of (adj.get(expId) || [])) visibleIds.add(nb);
    }
  }

  let nodes = allNodes.filter(n => visibleIds.has(n.id));
  const coreCollapseOn = Boolean(state.graphCollapseCore);
  const coreSet = new Set();
  const coreMembers = [];
  if (coreCollapseOn) {
    const coreCands = nodes.filter(n => n.is_core && n.role !== 'target' && !state.graphExpanded.has(n.id));
    if (coreCands.length >= 2) {
      const sevOrder = { KEV: 5, Critical: 4, Important: 3, Moderate: 2, Low: 1, Safe: 0 };
      let worstSev = 'Safe';
      let minLayer = Infinity;
      for (const c of coreCands) {
        coreSet.add(c.id);
        coreMembers.push(c.name);
        if ((sevOrder[c.severity] || 0) > (sevOrder[worstSev] || 0)) worstSev = c.severity;
        if (typeof c.layer === 'number' && c.layer < minLayer) minLayer = c.layer;
      }
      coreMembers.sort((a, b) => a.localeCompare(b));
      nodes = nodes.filter(n => !coreSet.has(n.id));
      nodes.push({
        id: '__core_baseos__',
        name: `Core / BaseOS 기반 (${coreMembers.length}개)`,
        evr: '클릭해 펼치기',
        severity: worstSev,
        layer: Number.isFinite(minLayer) ? minLayer : 0,
        role: 'cluster',
        is_cluster: true,
        cluster_members: coreMembers
      });
    }
  }

  // Re-pack layer indices so collapsed/filtered columns stay compact with no wide gaps.
  const distinctLayers = [...new Set(nodes.map(n => n.layer))].sort((a, b) => a - b);
  const layerMap = new Map(distinctLayers.map((l, idx) => [l, idx]));
  const projectedNodes = nodes.map(n => ({ ...n, layer: layerMap.get(n.layer) ?? 0 }));
  const keptSet = new Set(projectedNodes.map(n => n.id));
  const rawEdgeKeys = new Set(allEdges.map(e => `${e.from}\u0000${e.to}`));
  const seenProjEdges = new Set();
  const projectedEdges = [];
  for (const e of allEdges) {
    if (!visibleIds.has(e.from) || !visibleIds.has(e.to)) continue;
    const from = coreSet.has(e.from) ? '__core_baseos__' : e.from;
    const to = coreSet.has(e.to) ? '__core_baseos__' : e.to;
    if (from === to || !keptSet.has(from) || !keptSet.has(to)) continue;
    const key = `${from}\u0000${to}`;
    if (seenProjEdges.has(key)) continue;
    seenProjEdges.add(key);
    const cycle = rawEdgeKeys.has(`${e.to}\u0000${e.from}`);
    projectedEdges.push({ from, to, cycle });
  }

  return {
    scan_id: raw.scan_id,
    standalone: true,
    nodes: projectedNodes,
    edges: projectedEdges,
    _meta: {
      totalNodes: allNodes.length,
      totalEdges: allEdges.length,
      collapsedCoreCount: coreMembers.length
    }
  };
}

function syncStandaloneGraphControls() {
  const box = byId('graphFilterControls');
  if (!box) return;
  const active = Boolean(state.rawGraph?.standalone);
  box.hidden = !active;
  if (!active) return;
  const hopSel = byId('graphHopLimit');
  if (hopSel) hopSel.value = String(state.graphHopLimit);
  const coreChk = byId('graphCollapseCore');
  if (coreChk) coreChk.checked = Boolean(state.graphCollapseCore);
}

function applyStandaloneGraphFilters() {
  const hopSel = byId('graphHopLimit');
  const coreChk = byId('graphCollapseCore');
  state.graphHopLimit = hopSel ? Number(hopSel.value) : 2;
  state.graphCollapseCore = coreChk ? coreChk.checked : true;
  if (!state.rawGraph?.standalone) return;
  state.graph = projectStandaloneGraph(state.rawGraph);
  renderGraph();
}

function resetStandaloneGraphExpansion() {
  state.graphExpanded.clear();
  state.graphHopLimit = 2;
  state.graphCollapseCore = true;
  syncStandaloneGraphControls();
  if (!state.rawGraph?.standalone) return;
  state.graph = projectStandaloneGraph(state.rawGraph);
  renderGraph();
  const targetNode = (state.graph.nodes || []).find(n => n.role === 'target');
  if (graphView && targetNode) graphView.focus(targetNode.id, true);
}

async function rerootStandaloneFromFocused() {
  const pkg = state.focusedGraphId;
  if (!pkg || pkg === '__core_baseos__') return;
  state.standaloneTargets.clear();
  state.standaloneTargets.add(pkg);
  byId('standalonePkgInput').value = pkg;
  renderStandaloneSelectedChips();
  await analyzeStandalonePackage();
}

let graphView;
function renderGraph() {
  syncStandaloneGraphControls();
  if (currentView !== 'graph') return;
  graphView ??= createGraphView();
  graphView.update();
}

let pkgDetailSeq = 0;

function safeHttpUrl(raw) {
  const s = String(raw || '').trim();
  return /^https?:\/\//i.test(s) ? s : '';
}

function formatBuildTimeUtc(item) {
  const sec = Number(item && item.build_time);
  const iso = (item && item.build_time_iso) ? String(item.build_time_iso) : '';
  let dt = null;
  if (Number.isFinite(sec) && sec > 0) {
    dt = new Date(sec * 1000);
  } else if (iso) {
    dt = new Date(iso);
  }
  if (!dt || Number.isNaN(dt.getTime())) return '';
  const y = dt.getUTCFullYear();
  const m = String(dt.getUTCMonth() + 1).padStart(2, '0');
  const day = String(dt.getUTCDate()).padStart(2, '0');
  const hh = String(dt.getUTCHours()).padStart(2, '0');
  const mm = String(dt.getUTCMinutes()).padStart(2, '0');
  return `${y}-${m}-${day} ${hh}:${mm} UTC`;
}

function closePkgDetail(containerId) {
  if (containerId === 'pkgDetailModalBody') {
    closePkgDetailModal();
    return;
  }
  const el = byId(containerId || 'pkgDetailCard');
  if (!el) return;
  el.hidden = true;
  el.innerHTML = '';
}

async function loadPackageDetail(nameOrNevra, arch, osVer, containerId = 'pkgDetailCard', agentIdOpt = '') {
  const el = byId(containerId);
  if (!el || !nameOrNevra || nameOrNevra === '__core_baseos__') return;
  const seq = ++pkgDetailSeq;
  const useArch = arch || byId('standaloneArch')?.value || state.summary?.arch || 'x86_64';
  const useOs = (osVer !== undefined ? osVer : (byId('standaloneOsVer')?.value || state.summary?.os_version || '')).trim();
  const resolvedAgentId = String(agentIdOpt || findCurrentAgentForScan()?.agent_id || '').trim();
  el.hidden = false;
  el.innerHTML = `<div class="card-title"><span>패키지 상세 조회 중…</span><button class="sm" data-click="closePkgDetail" data-args="${escapeHtml(JSON.stringify([containerId]))}">닫기</button></div><div class="mono" style="font-size:12px;color:var(--muted);">${escapeHtml(nameOrNevra)}</div>`;
  try {
    let qs = `name=${encodeURIComponent(nameOrNevra)}&arch=${encodeURIComponent(useArch)}&os_version=${encodeURIComponent(useOs)}`;
    if (resolvedAgentId) qs += `&agent_id=${encodeURIComponent(resolvedAgentId)}`;
    const res = await apiFetch(`/api/v1/repocache/package-detail?${qs}`);
    if (seq !== pkgDetailSeq) return;
    if (!res.ok) {
      el.innerHTML = `<div class="card-title"><span>${escapeHtml(nameOrNevra)}</span><button class="sm" data-click="closePkgDetail" data-args="${escapeHtml(JSON.stringify([containerId]))}">닫기</button></div><div style="font-size:12px;color:var(--muted);">동기화된 저장소에서 이 패키지의 상세 메타데이터를 찾지 못했습니다.</div>`;
      return;
    }
    const d = await res.json();
    if (seq !== pkgDetailSeq) return;
    renderPackageDetail(el, d, containerId, useOs);
  } catch {
    if (seq === pkgDetailSeq) {
      el.innerHTML = `<div class="card-title"><span>${escapeHtml(nameOrNevra)}</span><button class="sm" data-click="closePkgDetail" data-args="${escapeHtml(JSON.stringify([containerId]))}">닫기</button></div><div style="font-size:12px;color:var(--crit);">패키지 상세 조회 중 오류가 발생했습니다.</div>`;
    }
  }
}

function formatPkgSizeCompact(bytes) {
  const b = Number(bytes || 0);
  if (b >= 1048576) return `${(b / 1048576).toFixed(2)} MiB`;
  if (b > 0) return `${(b / 1024).toFixed(1)} KiB`;
  return '-';
}

function renderPackageDetail(el, d, containerId, osVer) {
  state.lastInspectedPkg = d?.name || state.lastInspectedPkg || '';
  const href = safeHttpUrl(d.url);
  const sizeStr = formatPkgSizeCompact(d.size_bytes);
  const relBadge = d.release_match === 'exact' && osVer
    ? `<span class="pill pill-safe">RHEL ${escapeHtml(osVer)} 우선</span>`
    : '';
  const descText = (d.description || '').trim();
  const sumText = (d.summary || '').trim();
  const buildTimeStr = formatBuildTimeUtc(d);
  const deps = d.direct_dependencies || [];
  const revs = d.reverse_dependents || [];
  const vers = d.available_versions || [];
  const provs = d.provides || [];
  const reqs = d.requires || [];
  const reqResolved = d.requires_resolved || [];
  const missingDeps = d.missing_dependencies || [];
  const systemdUnits = d.systemd_units || [];
  const trans = d.transitive_summary || null;

  const formatViaCaps = item => {
    const list = Array.isArray(item.via_capabilities) && item.via_capabilities.length
      ? item.via_capabilities
      : (item.via_capability ? [item.via_capability] : []);
    if (!list.length) return '<span style="color:var(--muted);">-</span>';
    const fullTip = list.join('\n');
    const preview = list.slice(0, 3).map(c => `<span class="chip mono" style="font-size:10.5px;padding:1px 5px;">${escapeHtml(c)}</span>`).join(' ');
    const more = list.length > 3 ? ` <span class="has-tip" title="${escapeHtml(fullTip)}" style="font-size:11px;color:var(--muted);">+${list.length - 3}건</span>` : '';
    return `<div class="chip-list" title="${escapeHtml(fullTip)}" style="gap:3px;">${preview}${more}</div>`;
  };

  // Current host rpmdb context (when a host scan is loaded)
  let hostInstalledBox = '';
  if (state.summary && state.graph && Array.isArray(state.graph.nodes) && !state.rawGraph?.standalone) {
    const hNode = state.graph.nodes.find(n => n.id === d.name || n.name === d.name);
    if (hNode) {
      const edges = Array.isArray(state.graph.edges) ? state.graph.edges : [];
      const hostFwd = [...new Set(edges.filter(e => e.from === hNode.id).map(e => e.to))];
      const hostRev = [...new Set(edges.filter(e => e.to === hNode.id).map(e => e.from))];
      hostInstalledBox = `<div style="padding:7px 10px;border:1px solid var(--border);border-left:3px solid var(--safe);border-radius:6px;background:var(--surface-2);margin-bottom:8px;font-size:12px;">
        <strong>호스트(${escapeHtml(state.summary.hostname || '')}) rpmdb 설치 현황:</strong>
        <span class="mono" style="margin-left:4px;">${escapeHtml(hNode.evr || hNode.version || '설치됨')}</span>
        · 호스트 내 직접 의존 <strong>${hostFwd.length}개</strong> · 호스트 내 역의존 <strong>${hostRev.length}개</strong>
        ${hostRev.length ? `<div class="chip-list" style="margin-top:4px;gap:3px;">${hostRev.slice(0, 12).map(n => `<button type="button" class="entity-link mono" style="font-size:11px;" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([n, containerId]))}">${escapeHtml(n)}</button>`).join(' · ')}${hostRev.length > 12 ? ` <span style="color:var(--muted);font-size:11px;">외 ${hostRev.length - 12}개</span>` : ''}</div>` : ''}
      </div>`;
    }
  }

  const fwdDepthText = trans && Array.isArray(trans.forward_by_depth)
    ? `전이(3-hop) ${trans.forward_total}${trans.forward_truncated ? '+' : ''}개 (${trans.forward_by_depth.map((n, i) => `d${i + 1}:${n}`).join(' · ')})`
    : `직접 ${deps.length}개`;
  const revDepthText = trans && Array.isArray(trans.reverse_by_depth)
    ? `전이(3-hop) ${trans.reverse_total}${trans.reverse_truncated ? '+' : ''}개 (${trans.reverse_by_depth.map((n, i) => `d${i + 1}:${n}`).join(' · ')})`
    : `직접 ${d.reverse_total_count || revs.length}개`;

  const kpiStrip = `
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:6px;margin-bottom:8px;">
      <div style="padding:7px 9px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);">
        <div style="font-size:11px;color:var(--muted);">직접 의존 (Requires)</div>
        <div style="font-weight:700;font-size:14px;">${deps.length}개</div>
        <div style="font-size:10.5px;color:var(--muted);">${escapeHtml(fwdDepthText)}</div>
      </div>
      <div style="padding:7px 9px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);">
        <div style="font-size:11px;color:var(--muted);">직접 역의존 (영향 대상)</div>
        <div style="font-weight:700;font-size:14px;color:${(d.reverse_total_count || revs.length) > 0 ? 'var(--imp)' : 'var(--text)'};">${d.reverse_total_count || revs.length}개</div>
        <div style="font-size:10.5px;color:var(--muted);">${escapeHtml(revDepthText)}</div>
      </div>
      <div style="padding:7px 9px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);">
        <div style="font-size:11px;color:var(--muted);">요구 심볼 / 누락 검사</div>
        <div style="font-weight:700;font-size:14px;">${d.requires_total || reqs.length}건</div>
        <div style="font-size:10.5px;color:${missingDeps.length ? 'var(--crit)' : 'var(--safe)'};">${missingDeps.length ? `미해결 ${missingDeps.length}건 ⚠` : '누락 없음 ✓'}</div>
      </div>
      <div style="padding:7px 9px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);">
        <div style="font-size:11px;color:var(--muted);">제공 심볼 · 서비스</div>
        <div style="font-weight:700;font-size:14px;">${d.provides_total || provs.length}건</div>
        <div style="font-size:10.5px;color:var(--muted);">systemd 서비스 ${systemdUnits.length}개</div>
      </div>
    </div>`;

  const missingBox = missingDeps.length
    ? `<div style="padding:7px 10px;border:1px solid var(--crit);border-left:4px solid var(--crit);border-radius:6px;background:var(--danger-bg);margin-bottom:8px;font-size:12px;">
        <strong style="color:var(--crit);">미해결 의존 심볼 (${missingDeps.length}건)</strong> — 현재 활성 저장소에서 제공 패키지를 찾지 못했습니다.
        <div class="mono" style="font-size:11px;margin-top:4px;">${missingDeps.slice(0, 20).map(m => escapeHtml(m.display || m.capability)).join('<br/>')}</div>
      </div>`
    : '';

  const svcBox = systemdUnits.length
    ? `<div style="margin-bottom:8px;font-size:12px;">
        <strong>포함 systemd 서비스 (${systemdUnits.length}개):</strong>
        <span class="chip-list" style="display:inline-flex;margin-left:6px;gap:4px;">${systemdUnits.map(u => `<span class="chip mono">${escapeHtml(u)}</span>`).join('')}</span>
      </div>`
    : '';

  const depTableHtml = deps.length
    ? `<div class="table-scroll" style="max-height:220px;margin:4px 0 8px;"><table>
        <thead><tr><th>의존 패키지</th><th>버전 (EVR) / 리포</th><th>요구 심볼 · 공유 라이브러리</th><th>크기</th></tr></thead>
        <tbody>${deps.map(x => `<tr>
          <td><button type="button" class="entity-link mono" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([x.nevra || x.name, containerId]))}">${escapeHtml(x.name)}</button></td>
          <td class="mono" style="font-size:11px;">${escapeHtml(x.evr || x.nevra || '-')}<div style="color:var(--muted);">${escapeHtml(x.repo_id || '')}</div></td>
          <td>${formatViaCaps(x)}</td>
          <td class="mono" style="font-size:11px;">${escapeHtml(formatPkgSizeCompact(x.size_bytes))}</td>
        </tr>`).join('')}</tbody>
      </table></div>`
    : '<div style="font-size:11.5px;color:var(--muted);margin:4px 0 8px;">직접 의존하는 외부 패키지가 없습니다.</div>';

  const revTableHtml = revs.length
    ? `<div class="table-scroll" style="max-height:220px;margin:4px 0 8px;"><table>
        <thead><tr><th>역의존 상위 패키지</th><th>버전 (EVR) / 리포</th><th>참조 중인 심볼 · 라이브러리</th></tr></thead>
        <tbody>${revs.map(x => `<tr>
          <td><button type="button" class="entity-link mono" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([x.nevra || x.name, containerId]))}">${escapeHtml(x.name)}</button></td>
          <td class="mono" style="font-size:11px;">${escapeHtml(x.evr || x.nevra || '-')}<div style="color:var(--muted);">${escapeHtml(x.repo_id || '')}</div></td>
          <td>${formatViaCaps(x)}</td>
        </tr>`).join('')}</tbody>
      </table></div>${(d.reverse_total_count || revs.length) > revs.length ? `<div style="font-size:11px;color:var(--muted);margin-bottom:6px;">전체 ${d.reverse_total_count}개 중 상위 ${revs.length}개 표시</div>` : ''}`
    : '<div style="font-size:11.5px;color:var(--muted);margin:4px 0 8px;">이 패키지에 직접 의존하는 상위 패키지가 없습니다.</div>';

  const kindLabel = k => ({ library: '공유라이브러리', file: '파일경로', package: '패키지/심볼', rpmlib: 'RPM내장', rich: '조건식' }[k] || k || '심볼');
  const statusPill = s => s === 'missing'
    ? '<span class="pill pill-critical">미해결</span>'
    : (s === 'builtin' ? '<span class="pill pill-muted">RPM 내장</span>'
      : (s === 'self' ? '<span class="pill pill-dep">자체 제공</span>' : '<span class="pill pill-safe">해결됨</span>'));

  const reqResolvedHtml = reqResolved.length
    ? `<div class="table-scroll" style="max-height:220px;margin-top:6px;"><table>
        <thead><tr><th>요구 심볼 (Requires)</th><th>구분</th><th>제공 패키지</th><th>상태</th></tr></thead>
        <tbody>${reqResolved.map(r => {
          const provHtml = (r.providers || []).length
            ? r.providers.map(p => `<button type="button" class="entity-link mono" style="font-size:11px;" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([p.nevra || p.name, containerId]))}">${escapeHtml(p.name)}</button> <span class="mono" style="font-size:10.5px;color:var(--muted);">(${escapeHtml(p.evr || '')})</span>`).join('<br/>')
            : `<span style="font-size:11px;color:var(--muted);">${r.status === 'builtin' ? 'RPM 엔진 기본' : (r.status === 'self' ? '본 패키지' : '-')}</span>`;
          return `<tr>
            <td class="mono" style="font-size:11px;">${escapeHtml(r.capability || r.name || '')}</td>
            <td><span class="pill pill-muted">${escapeHtml(kindLabel(r.kind))}</span></td>
            <td>${provHtml}</td>
            <td>${statusPill(r.status)}</td>
          </tr>`;
        }).join('')}</tbody>
      </table></div>`
    : `<div class="code-box" style="max-height:140px;margin-top:4px;">${reqs.length ? escapeHtml(reqs.join('\n')) : '(없음)'}</div>`;

  const libProvs = provs.filter(p => p.includes('.so'));
  const fileProvs = provs.filter(p => p.startsWith('/'));
  const pkgProvs = provs.filter(p => !p.includes('.so') && !p.startsWith('/'));

  const execFiles = Array.isArray(d.executables) ? d.executables : fileProvs.filter(p => /^\/(usr\/)?s?bin\//.test(p));
  const cfgFiles = Array.isArray(d.config_files) ? d.config_files : fileProvs.filter(p => p.startsWith('/etc/'));
  const svcFiles = Array.isArray(d.service_files) ? d.service_files : fileProvs.filter(p => p.includes('/systemd/system/'));
  const libFiles = Array.isArray(d.library_files) ? d.library_files : [];
  const allFiles = Array.isArray(d.all_files) ? d.all_files : fileProvs;
  const filesTotal = Number(d.files_total || allFiles.length || 0);
  const filesSource = String(d.files_source || 'repocache_primary');
  const filesSourceLabel = filesSource.startsWith('host_rpmdb')
    ? `호스트 rpmdb 전체 파일 (${filesTotal}개)`
    : (filesSource === 'nas_rpm_header' ? `NAS RPM 헤더 전체 파일 (${filesTotal}개)` : `저장소 주요 파일 (${filesTotal}개)`);

  const filesSectionHtml = `
    <div style="margin-top:10px;padding:8px 10px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
        <span style="font-size:12.5px;font-weight:700;">⑤ 포함 실행파일 · 설정 · 파일 목록 (rpm -ql)</span>
        <span class="pill ${filesSource.startsWith('host_rpmdb') || filesSource === 'nas_rpm_header' ? 'pill-safe' : 'pill-muted'}" style="font-size:10.5px;">${escapeHtml(filesSourceLabel)}</span>
      </div>
      <div style="font-size:11.5px;font-weight:600;margin-bottom:4px;">실행파일 (/usr/bin · /usr/sbin · /usr/libexec, ${execFiles.length}개)</div>
      <div class="chip-list" style="margin-bottom:6px;max-height:110px;overflow-y:auto;">${execFiles.length ? execFiles.slice(0, 60).map(f => `<span class="chip mono" style="font-size:11px;">${escapeHtml(f)}</span>`).join('') + (execFiles.length > 60 ? `<span class="chip">외 ${execFiles.length - 60}개</span>` : '') : '<span style="font-size:11.5px;color:var(--muted);">포함된 실행파일 없음 (라이브러리/데이터 패키지)</span>'}</div>
      ${cfgFiles.length ? `<div style="font-size:11.5px;font-weight:600;margin-bottom:4px;">설정 파일 (/etc, ${cfgFiles.length}개)</div><div class="chip-list" style="margin-bottom:6px;max-height:90px;overflow-y:auto;">${cfgFiles.slice(0, 40).map(f => `<span class="chip mono" style="font-size:10.5px;">${escapeHtml(f)}</span>`).join('')}${cfgFiles.length > 40 ? `<span class="chip">외 ${cfgFiles.length - 40}개</span>` : ''}</div>` : ''}
      ${svcFiles.length ? `<div style="font-size:11.5px;font-weight:600;margin-bottom:4px;">systemd 유닛 파일 (${svcFiles.length}개)</div><div class="chip-list" style="margin-bottom:6px;">${svcFiles.map(f => `<span class="chip mono" style="font-size:10.5px;">${escapeHtml(f)}</span>`).join('')}</div>` : ''}
      ${libFiles.length ? `<details style="margin-top:4px;"><summary style="font-size:11.5px;font-weight:600;color:var(--muted);">공유 라이브러리 파일 (.so, ${libFiles.length}개)</summary><div class="code-box" style="max-height:110px;margin-top:4px;">${escapeHtml(libFiles.join('\n'))}</div></details>` : ''}
      <details style="margin-top:4px;">
        <summary style="font-size:11.5px;font-weight:600;color:var(--muted);">전체 파일 목록 보기 (${filesTotal}개${filesTotal > allFiles.length ? ` 중 상위 ${allFiles.length}개` : ''})</summary>
        <div class="code-box" style="max-height:180px;margin-top:4px;">${allFiles.length ? escapeHtml(allFiles.join('\n')) : '(기록된 파일 경로 없음)'}</div>
      </details>
    </div>`;

  const verHtml = vers.length > 1
    ? `<details style="margin-top:8px;">
         <summary style="font-size:12px;font-weight:600;">저장소 내 다른 버전 (${d.total_versions || vers.length}개)</summary>
         <div style="margin-top:4px;max-height:140px;overflow-y:auto;">${vers.map(v => {
           const badge = v.selected ? '<span class="pill pill-safe">현재 선택</span>' : (v.release_match === 'exact' && osVer ? `<span class="pill pill-safe">RHEL ${escapeHtml(osVer)}</span>` : '');
           const vBuild = formatBuildTimeUtc(v);
           return `<div class="mono" style="font-size:11px;margin:2px 0;display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
             <button class="sm" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([v.nevra, containerId]))}">${escapeHtml(v.evr)}</button>
             <span class="pill pill-dep">${escapeHtml(v.repo_id)}</span>${vBuild ? `<span style="color:var(--muted);">${escapeHtml(vBuild)}</span>` : ''}${badge}
           </div>`;
         }).join('')}</div>
       </details>`
    : '';

  const analyzeBtn = containerId === 'repoPkgDetailCard'
    ? `<button class="sm primary" data-click="openStandaloneFromRepo" data-args="${escapeHtml(JSON.stringify([d.nevra || d.name, d.arch === 'noarch' ? 'x86_64' : d.arch]))}">의존성 그래프 분석</button>`
    : `<button class="sm" data-click="addGraphSelectedToBucket" data-args="${escapeHtml(JSON.stringify([d.name]))}">+ 버킷 담기</button><button class="sm primary" data-click="goToPatchFromGraph" data-args="${escapeHtml(JSON.stringify([d.name]))}">이 패키지 패치 배포 →</button><button class="sm" data-click="pickAndAnalyzeStandalone" data-args="${escapeHtml(JSON.stringify([d.name]))}">새 분석</button>`;

  el.innerHTML = `
    <div class="card-title">
      <span>${escapeHtml(d.name)}</span>
      <div class="toolbar-group">
        ${analyzeBtn}
        <button class="sm" data-click="closePkgDetail" data-args="${escapeHtml(JSON.stringify([containerId]))}">닫기</button>
      </div>
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:6px;">
      <span class="pill pill-dep">${escapeHtml(d.repo_id)}</span>
      <span class="mono" style="font-size:11.5px;color:var(--accent);">${escapeHtml(d.evr)}.${escapeHtml(d.arch)}</span>
      ${relBadge}
      ${d.license ? `<span class="pill" style="background:var(--panel-alt);color:var(--text);">${escapeHtml(d.license)}</span>` : ''}
      <span style="font-size:11.5px;color:var(--muted);">${escapeHtml(sizeStr)}</span>
    </div>
    ${sumText ? `<div style="font-size:12.5px;font-weight:600;margin-bottom:6px;">${escapeHtml(sumText)}</div>` : ''}
    <div style="font-size:12px;line-height:1.5;white-space:pre-wrap;background:var(--panel-alt);border:1px solid var(--border);border-radius:6px;padding:8px 10px;margin-bottom:8px;max-height:110px;overflow-y:auto;">${descText ? escapeHtml(descText) : '<span style="color:var(--muted);">상세 설명(Description)이 메타데이터에 기록되어 있지 않습니다.</span>'}</div>
    <div style="font-size:11.5px;color:var(--muted);margin-bottom:8px;">
      SRPM: <span class="mono">${escapeHtml(d.srpm_name || '-')}</span>
      · 빌드 일시: <span class="mono">${escapeHtml(buildTimeStr || '-')}</span>
      ${d.pkg_sha256 ? ` · SHA-256: <span class="mono has-tip" title="${escapeHtml(d.pkg_sha256)}">${escapeHtml(d.pkg_sha256.slice(0, 14))}…</span>` : ''}
      ${href ? ` · 홈페이지: <a class="entity-link" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(href)}</a>` : ''}
    </div>
    ${hostInstalledBox}
    ${kpiStrip}
    ${missingBox}
    ${svcBox}
    <div style="font-size:12.5px;font-weight:700;margin-top:8px;">① 직접 의존 패키지 — 이 패키지가 필요로 하는 패키지 (${deps.length}개)</div>
    ${depTableHtml}
    <div style="font-size:12.5px;font-weight:700;margin-top:8px;color:var(--imp);">② 직접 역의존 패키지 — 이 패키지에 의존하는 상위 패키지 (${d.reverse_total_count || revs.length}개)</div>
    ${revTableHtml}
    <details style="margin-top:8px;" ${missingDeps.length ? 'open' : ''}>
      <summary style="font-size:12px;font-weight:700;">③ Requires 심볼 → 제공 패키지 상세 매핑 (${d.requires_total || reqs.length}건)</summary>
      ${reqResolvedHtml}
    </details>
    <details style="margin-top:6px;">
      <summary style="font-size:12px;font-weight:600;color:var(--muted);">④ Provides 제공 심볼 분류 (${d.provides_total || provs.length}건 · 라이브러리 ${libProvs.length} / 파일 ${fileProvs.length} / 패키지 ${pkgProvs.length})</summary>
      ${libProvs.length ? `<div style="font-size:11px;font-weight:600;margin-top:6px;">공유 라이브러리 (.so, ${libProvs.length}건)</div><div class="code-box" style="max-height:110px;">${escapeHtml(libProvs.join('\n'))}</div>` : ''}
      ${fileProvs.length ? `<div style="font-size:11px;font-weight:600;margin-top:6px;">제공 파일 경로 (${fileProvs.length}건)</div><div class="code-box" style="max-height:110px;">${escapeHtml(fileProvs.join('\n'))}</div>` : ''}
      ${pkgProvs.length ? `<div style="font-size:11px;font-weight:600;margin-top:6px;">패키지 · 가상 능력 (${pkgProvs.length}건)</div><div class="code-box" style="max-height:110px;">${escapeHtml(pkgProvs.join('\n'))}</div>` : ''}
    </details>
    ${filesSectionHtml}
    ${verHtml}
  `;
}

async function openPackageDetailModal(nameOrNevra, agentId = '') {
  const pkg = String(nameOrNevra || '').trim();
  if (!pkg) return;
  const modal = byId('pkgDetailModal');
  const titleEl = byId('pkgDetailModalTitle');
  if (titleEl) titleEl.textContent = `${pkg} — 패키지 상세 (파일 · 의존성 · 영향도)`;
  if (modal) modal.hidden = false;
  const aid = String(agentId || byId('pkgOpsAgentSelect')?.value || findCurrentAgentForScan()?.agent_id || '').trim();
  const agt = aid ? (state.agents || []).find(a => a.agent_id === aid) : null;
  const arch = agt?.arch || byId('standaloneArch')?.value || state.summary?.arch || 'x86_64';
  const osVer = agt?.os_version || byId('standaloneOsVer')?.value || state.summary?.os_version || '';
  await loadPackageDetail(pkg, arch, osVer, 'pkgDetailModalBody', aid);
}

function closePkgDetailModal() {
  const modal = byId('pkgDetailModal');
  if (modal) modal.hidden = true;
}

function onPkgDetailModalBackdrop(e) {
  if (e && e.target && e.target.id === 'pkgDetailModal') {
    closePkgDetailModal();
  }
}

async function searchFileOwners() {
  const q = (byId('fileOwnerQueryInput')?.value || '').trim();
  const statusEl = byId('fileOwnerStatus');
  const wrap = byId('fileOwnerResultsWrap');
  const tbody = byId('fileOwnerResultsBody');
  if (!q) {
    if (statusEl) statusEl.textContent = '검색할 파일 경로나 명령어를 입력하세요 (예: /usr/bin/curl, sshd)';
    return;
  }
  const agt = findCurrentAgentForScan();
  const arch = agt?.arch || byId('standaloneArch')?.value || state.summary?.arch || 'x86_64';
  const osVer = agt?.os_version || byId('standaloneOsVer')?.value || state.summary?.os_version || '';
  if (statusEl) statusEl.textContent = '소유 패키지 조회 중…';
  let qs = `path=${encodeURIComponent(q)}&arch=${encodeURIComponent(arch)}&os_version=${encodeURIComponent(osVer)}&limit=80`;
  if (agt?.agent_id) qs += `&agent_id=${encodeURIComponent(agt.agent_id)}`;
  const res = await apiFetch(`/api/v1/repocache/file-owners?${qs}`);
  const data = res && res.ok ? await res.json().catch(() => null) : null;
  if (!data) {
    if (statusEl) statusEl.textContent = '파일 역조회에 실패했습니다.';
    return;
  }
  const matches = Array.isArray(data.matches) ? data.matches : [];
  if (statusEl) {
    statusEl.textContent = matches.length > 0
      ? `"${q}" 일치 ${matches.length}건${agt ? ` (${agt.hostname} rpmdb + 저장소)` : ' (저장소 기준)'}`
      : `"${q}"에 해당하는 파일·실행파일을 찾지 못했습니다.`;
  }
  if (!wrap || !tbody) return;
  wrap.hidden = false;
  tbody.textContent = '';
  if (matches.length === 0) {
    const tr = domEl('tr');
    const td = domEl('td', { text: '일치하는 파일·실행파일이 없습니다. 전체 경로(/usr/bin/...)나 명령어 이름으로 다시 검색해 보세요.' });
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  const kindMap = {
    executable: { label: '실행파일', cls: 'pill-safe' },
    config: { label: '설정파일', cls: 'pill-dep' },
    service: { label: '서비스', cls: 'pill-important' },
    library: { label: '라이브러리', cls: 'pill-moderate' },
    file: { label: '파일', cls: 'pill-muted' }
  };
  matches.forEach(m => {
    const km = kindMap[m.kind] || kindMap.file;
    const isHost = m.source === 'host_rpmdb';
    const aid = m.agent_id || agt?.agent_id || '';
    tbody.appendChild(domEl('tr', {},
      domEl('td', {}, domEl('span', { className: `pill ${km.cls}`, text: km.label })),
      domEl('td', { className: 'mono', style: 'font-size:11.5px;word-break:break-all;', text: m.file_path || '' }),
      domEl('td', {}, domEl('button', {
        type: 'button',
        className: 'entity-link mono',
        title: `${m.name} 패키지 상세(파일·의존성) 모달 열기`,
        text: m.name || '',
        dataset: { click: 'openPackageDetailModal', args: JSON.stringify([m.nevra || m.name || '', aid]) }
      })),
      domEl('td', { className: 'mono', style: 'font-size:11px;' },
        domEl('div', { text: m.evr || '-' }),
        domEl('div', { style: 'color:' + (isHost ? 'var(--safe)' : 'var(--muted)') + ';', text: m.repo_id || '' })
      ),
      domEl('td', {}, domEl('div', { className: 'toolbar-group' },
        domEl('button', {
          type: 'button',
          className: 'sm primary',
          text: '상세(파일·의존성)',
          dataset: { click: 'openPackageDetailModal', args: JSON.stringify([m.nevra || m.name || '', aid]) }
        }),
        domEl('button', {
          type: 'button',
          className: 'sm',
          text: '그래프',
          dataset: { click: 'openPackageEntity', args: JSON.stringify([m.name || '', aid]) }
        })
      ))
    ));
  });
}

function inspectPackageDetail(nameOrNevra, containerId) {
  const targetBox = containerId || 'pkgDetailCard';
  const arch = targetBox === 'repoPkgDetailCard'
    ? (byId('repoPkgArchFilter')?.value || 'x86_64')
    : (byId('standaloneArch')?.value || state.summary?.arch || 'x86_64');
  const osVer = targetBox === 'repoPkgDetailCard'
    ? (byId('repoPkgOsFilter')?.value || '')
    : (byId('standaloneOsVer')?.value || state.summary?.os_version || '');
  loadPackageDetail(nameOrNevra, arch, osVer, targetBox);
}

async function onGraphNodeClick(pkgName) {
  if (state.rawGraph?.standalone) {
    if (pkgName === '__core_baseos__') {
      state.graphCollapseCore = false;
      syncStandaloneGraphControls();
      state.graph = projectStandaloneGraph(state.rawGraph);
      renderGraph();
      return;
    }
    state.graphExpanded.add(pkgName);
    state.graph = projectStandaloneGraph(state.rawGraph);
    renderGraph();
    if (graphView) graphView.focus(pkgName, false);
    loadPackageDetail(pkgName, byId('standaloneArch')?.value || 'x86_64', byId('standaloneOsVer')?.value || '', 'pkgDetailCard');
    return;
  }
  togglePkg(pkgName);
  const selected = state.selectedPkgs.has(pkgName);
  graphView.focus(selected ? pkgName : null);
  state.impact = null;
  renderGraph();
  if (selected) {
    loadPackageDetail(pkgName, state.summary?.arch || 'x86_64', state.summary?.os_version || '', 'pkgDetailCard');
  } else {
    closePkgDetail('pkgDetailCard');
  }
  if (state.selectedPkgs.size) await runImpactForSelected();
  else clearSelection();
}

let standaloneSearchTimer;
let standaloneSearchSeq = 0;

function focusGraphCard(id) {
  if (graphView) graphView.focus(id, true);
}

function renderStandaloneSelectedChips() {
  const box = byId('standaloneSelectedChips');
  if (!box) return;
  const items = Array.from(state.standaloneTargets);
  box.hidden = items.length === 0;
  if (!items.length) { box.innerHTML = ''; return; }
  box.innerHTML = `<span style="font-size:12px;color:var(--muted);">선택된 분석 대상 (${items.length}개):</span>` +
    items.map(name =>
      `<span class="chip"><strong>${escapeHtml(name)}</strong> <button class="sm" style="min-height:22px;padding:0 6px;margin-left:4px;" aria-label="${escapeHtml(name)} 선택 해제" data-click="toggleStandaloneTarget" data-args="${escapeHtml(JSON.stringify([name]))}">×</button></span>`
    ).join('') +
    `<button class="sm" data-click="clearStandaloneTargets">선택 비우기</button>`;
}

function renderStandaloneCandidates(list, note) {
  const box = byId('standaloneCandidates');
  if (!box) return;
  state.standaloneCandidates = list || [];
  if (!state.standaloneCandidates.length && !note) {
    box.hidden = true;
    box.innerHTML = '';
    return;
  }
  box.hidden = false;
  const header = note
    ? `<div class="candidate-row" style="background:var(--panel-alt);color:var(--muted);">${escapeHtml(note)}</div>`
    : '';
  if (!state.standaloneCandidates.length) {
    box.innerHTML = header + '<div class="candidate-row"><span class="candidate-meta">일치하는 패키지가 없습니다.</span></div>';
    return;
  }
  const osVer = (byId('standaloneOsVer')?.value || '').trim();
  const seenCandidateNames = new Set();
  box.innerHTML = header + state.standaloneCandidates.map(p => {
    const isDuplicateName = seenCandidateNames.has(p.name);
    seenCandidateNames.add(p.name);
    const targetKey = isDuplicateName && p.nevra ? p.nevra : p.name;
    const picked = state.standaloneTargets.has(targetKey);
    const relBadge = p.release_match === 'exact' && osVer
      ? `<span class="pill pill-safe">RHEL ${escapeHtml(osVer)} 우선</span>`
      : p.release_match === 'newer' && osVer
        ? `<span class="pill pill-mod">상위 릴리즈</span>`
        : '';
    const buildTimeStr = formatBuildTimeUtc(p);
    return `<div class="candidate-row">
      <div>
        <strong>${escapeHtml(p.name)}</strong>
        <span class="pill pill-dep">${escapeHtml(p.repo_id || '')}</span>
        ${relBadge}
        <span class="mono candidate-meta">${escapeHtml(p.version || '')}-${escapeHtml(p.release || '')}.${escapeHtml(p.arch || '')}</span>
        ${buildTimeStr ? `<span class="mono candidate-meta"> · 빌드 일시 ${escapeHtml(buildTimeStr)}</span>` : ''}
        ${p.summary ? `<div class="candidate-meta">${escapeHtml(p.summary)}</div>` : ''}
      </div>
      <div class="toolbar-group">
        <button class="sm" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([p.nevra || p.name, 'pkgDetailCard']))}">상세</button>
        <button class="sm" aria-pressed="${picked ? 'true' : 'false'}" data-click="toggleStandaloneTarget" data-args="${escapeHtml(JSON.stringify([targetKey]))}">${picked ? '✓ 선택됨' : '+ 선택'}</button>
        <button class="sm primary" data-click="pickAndAnalyzeStandalone" data-args="${escapeHtml(JSON.stringify([targetKey]))}">바로 분석</button>
      </div>
    </div>`;
  }).join('');
}

function searchStandaloneCandidates() {
  clearTimeout(standaloneSearchTimer);
  const q = (byId('standalonePkgInput')?.value || '').trim();
  if (!q) {
    renderStandaloneCandidates([], '');
    return;
  }
  standaloneSearchTimer = setTimeout(async () => {
    const seq = ++standaloneSearchSeq;
    const arch = byId('standaloneArch')?.value || 'x86_64';
    const osVer = (byId('standaloneOsVer')?.value || '').trim();
    try {
      const qs = `q=${encodeURIComponent(q)}&arch=${encodeURIComponent(arch)}&os_version=${encodeURIComponent(osVer)}&limit=24`;
      const res = await apiFetch(`/api/v1/repocache/packages?${qs}`);
      if (seq !== standaloneSearchSeq || !res.ok) return;
      const items = await res.json();
      const osNote = osVer ? ` · RHEL ${osVer} 일치 우선 + 최신순` : ' · 최신 버전순';
      renderStandaloneCandidates(Array.isArray(items) ? items : [], `퍼지 검색 후보 ${Array.isArray(items) ? items.length : 0}건${osNote}`);
    } catch { /* ignore */ }
  }, 150);
}

function toggleStandaloneTarget(name) {
  if (state.standaloneTargets.has(name)) state.standaloneTargets.delete(name);
  else state.standaloneTargets.add(name);
  renderStandaloneSelectedChips();
  if (state.standaloneCandidates.length) {
    renderStandaloneCandidates(state.standaloneCandidates, `퍼지 검색 후보 ${state.standaloneCandidates.length}건 (선택 ${state.standaloneTargets.size}개)`);
  }
}

function clearStandaloneTargets() {
  state.standaloneTargets.clear();
  renderStandaloneSelectedChips();
  if (state.standaloneCandidates.length) {
    renderStandaloneCandidates(state.standaloneCandidates, `퍼지 검색 후보 ${state.standaloneCandidates.length}건`);
  }
}

async function pickAndAnalyzeStandalone(name) {
  state.standaloneTargets.clear();
  state.standaloneTargets.add(name);
  byId('standalonePkgInput').value = name;
  renderStandaloneSelectedChips();
  await analyzeStandalonePackage();
}

async function analyzeStandalonePackage() {
  const raw = (byId('standalonePkgInput')?.value || '').trim();
  const typed = raw.split(',').map(s => s.trim()).filter(Boolean);
  const packages = state.standaloneTargets.size > 0 ? Array.from(state.standaloneTargets) : typed;
  if (!packages.length) {
    notify('분석할 패키지를 검색해 선택하거나 이름을 입력하세요.');
    return;
  }
  const os_version = (byId('standaloneOsVer')?.value || '9.4').trim() || '9.4';
  const arch = byId('standaloneArch')?.value || 'x86_64';
  const panel = byId('impactPanel');
  panel.innerHTML = `<div class="card-title"><span>독립 패키지 빌드·영향도 분석 중…</span></div><div style="font-size:12px;color:var(--muted);">RHEL ${escapeHtml(os_version)} (${escapeHtml(arch)}) · ${escapeHtml(packages.join(', '))}</div>`;

  const res = await apiFetch('/api/v1/repocache/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packages, os_version, arch, max_depth: 5 })
  });
  let data = null;
  try { data = await res.json(); } catch { /* ignore */ }
  if (!res.ok || !data) {
    panel.innerHTML = `<div class="card-title">독립 패키지 분석 실패</div><div style="font-size:12px;color:var(--crit);">${escapeHtml((data && data.error) || ('HTTP ' + res.status))}</div>`;
    return;
  }

  const notFound = data.not_found_targets || [];
  const suggestionMap = data.suggestions || {};
  const mergedSuggestions = [];
  const seenSug = new Set();
  for (const nf of notFound) {
    for (const item of (suggestionMap[nf] || [])) {
      if (item.name && !seenSug.has(item.name)) {
        seenSug.add(item.name);
        mergedSuggestions.push(item);
      }
    }
  }
  if (mergedSuggestions.length) {
    renderStandaloneCandidates(
      mergedSuggestions,
      `정확히 일치하지 않는 이름(${notFound.join(', ')})에 대한 유사 후보 ${mergedSuggestions.length}건입니다. 분석할 패키지를 선택하세요.`
    );
  }

  state.rawGraph = data.graph || { scan_id: 'standalone:' + packages.join(','), standalone: true, nodes: [], edges: [] };
  state.graphExpanded.clear();
  state.graphHopLimit = 2;
  state.graphCollapseCore = true;
  state.graph = projectStandaloneGraph(state.rawGraph);
  state.impact = {
    target_packages: data.requested_packages || packages,
    reverse_dependents: data.reverse_package_names || []
  };
  renderGraph();
  const firstResolved = (data.download_manifest || []).find(x => x.reason === 'target')?.name;
  if (graphView && firstResolved) graphView.focus(firstResolved, true);
  if (firstResolved) {
    loadPackageDetail(firstResolved, arch, os_version, 'pkgDetailCard');
  }

  const dl = data.download_manifest || [];
  const srpms = data.build_srpms || [];
  const rev = data.reverse_blast_radius || [];
  const mis = data.missing_dependencies || [];
  const misRes = data.missing_resolution || {};
  const recRepos = (misRes.recommended_repos || []).filter(r => !r.already_enabled);
  const reqExtraPkgs = misRes.required_packages || [];
  const findings = data.findings || [];
  const unfixedFindings = data.unfixed_findings || [];
  const unfixedPackages = data.unfixed_packages || 0;
  const osMismatch = data.os_version_mismatch || '';
  const secdbImpacted = (data.secdb_blast_radius && data.secdb_blast_radius.impacted) || [];
  const restartBoxHtml = renderRestartImpactBox(data.restart_impact);

  const mismatchHtml = osMismatch
    ? `<div style="font-size:12px;color:var(--imp);background:var(--panel-alt);border:1px solid var(--imp);border-radius:6px;padding:6px 8px;margin-bottom:8px;">⚠ ${escapeHtml(osMismatch)}</div>`
    : '';
  const notFoundHtml = notFound.length
    ? `<div style="font-size:12px;color:var(--crit);margin-bottom:8px;">정확히 일치하지 않는 입력: ${notFound.map(x => `<code>${escapeHtml(x)}</code>`).join(', ')}${mergedSuggestions.length ? ' — 상단 유사 후보 목록에서 원하는 패키지를 선택하세요.' : ''}</div>`
    : '';
  const srpmHtml = srpms.length
    ? srpms.slice(0, 60).map(s =>
        `<span class="chip" title="${escapeHtml((s.packages || []).join(', '))}"><strong>${escapeHtml(s.srpm_name)}</strong> <span style="color:var(--muted);">(${escapeHtml((s.repo_ids || []).join(','))})</span></span>`
      ).join('') + (srpms.length > 60 ? `<span class="chip">외 ${srpms.length - 60}개</span>` : '')
    : '<span style="font-size:11.5px;color:var(--muted);">없음</span>';
  const misHtml = mis.length
    ? mis.slice(0, 40).map(m =>
        `<div class="mono" style="font-size:11.5px;color:var(--crit);">${escapeHtml(m.package)} → ${escapeHtml(m.missing_capability)}${m.evr ? ' ' + escapeHtml(m.evr) : ''}</div>`
      ).join('')
    : '<span style="font-size:11.5px;color:var(--safe);">누락 없음 ✓</span>';
  const misResolutionHtml = mis.length ? (() => {
    const neededChips = reqExtraPkgs.length
      ? `<div style="font-size:11.5px;font-weight:600;margin-top:6px;">함께 설치가 필요한 누락 패키지 (${reqExtraPkgs.length}개)</div>
         <div class="chip-list" style="margin:4px 0;">${reqExtraPkgs.map(p => `<span class="chip mono">${escapeHtml(p)}</span>`).join('')}</div>`
      : '';
    const bulkBtn = recRepos.length > 1
      ? `<button class="sm primary" data-click="resolveMissingWithRepos" data-args="${escapeHtml(JSON.stringify([recRepos]))}">권장 저장소 ${recRepos.length}개 한 번에 추가·동기화 후 재분석</button>`
      : '';
    const repoCards = recRepos.map(r => `
      <div style="border-top:1px solid var(--border);padding-top:6px;margin-top:6px;">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
          <strong>${escapeHtml(r.name)}</strong>
          <span class="pill pill-dep">${escapeHtml(r.repo_id)}</span>
        </div>
        <div style="font-size:11px;color:var(--muted);margin:2px 0;">${escapeHtml(r.reason || '')}</div>
        <div class="mono" style="font-size:10.5px;color:var(--muted);word-break:break-all;">${escapeHtml(r.source_url)}</div>
        <div class="chip-list" style="margin:4px 0;">${(r.provides_packages || []).map(p => `<span class="chip mono">${escapeHtml(p)}</span>`).join('')}</div>
        <div class="toolbar-group" style="margin-top:4px;">
          <button class="sm primary" data-click="resolveMissingWithRepos" data-args="${escapeHtml(JSON.stringify([[r]]))}">이 저장소 추가·동기화 후 재분석</button>
          <button class="sm" data-click="prefillRecommendedRepo" data-args="${escapeHtml(JSON.stringify([r.repo_id, r.name, r.source_url, r.priority || 60]))}">저장소 탭에서 주소 수정 후 등록</button>
        </div>
      </div>`).join('');
    const installBox = misRes.install_command
      ? `<div style="font-size:11px;color:var(--muted);margin-top:6px;">필요 패키지 포함 설치 명령 참고:</div><div class="code-box" style="margin-top:2px;">${escapeHtml(misRes.install_command)}</div>`
      : '';
    return `<div id="missingResolutionBox" style="border:1px solid var(--crit);border-left:4px solid var(--crit);border-radius:6px;padding:8px 10px;margin:6px 0 8px;background:var(--panel-alt);">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;">
        <strong style="font-size:12px;">누락 의존성 해결 방안</strong>
        ${bulkBtn}
      </div>
      ${neededChips}
      ${repoCards || '<div style="font-size:11.5px;color:var(--muted);margin-top:4px;">누락된 패키지를 제공하는 저장소(예: 사내 RHEL 전체 AppStream/CRB 또는 EPEL)를 [저장소 동기화] 탭에 등록·동기화하면 해결됩니다.</div>'}
      ${installBox}
    </div>`;
  })() : '';
  const revHtml = rev.length
    ? rev.slice(0, 60).map(r =>
        `<span class="chip"><button type="button" class="entity-link mono" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([r.name, 'pkgDetailCard']))}">${escapeHtml(r.name)}</button> <span style="color:var(--muted);">(d=${escapeHtml(r.depth)}, ${escapeHtml(r.repo_id || '')})</span></span>`
      ).join('') + (rev.length > 60 ? `<span class="chip">외 ${rev.length - 60}개</span>` : '')
    : '<span style="font-size:11.5px;color:var(--muted);">역의존 패키지 없음</span>';
  const secdbRevNote = secdbImpacted.length
    ? `<div style="font-size:11.5px;color:var(--muted);margin-top:4px;">Sec-DB 전체 역의존: <strong>${escapeHtml(data.secdb_blast_radius.total_impacted)}개</strong> (${secdbImpacted.slice(0, 12).map(p => `<button type="button" class="entity-link mono" style="font-size:11px;" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([p.name, 'pkgDetailCard']))}">${escapeHtml(p.name)}</button>`).join(', ')}${secdbImpacted.length > 12 ? ' …' : ''})</div>`
    : '';
  const findingHtml = findings.length
    ? findings.slice(0, 30).map(f =>
        `<div style="font-size:11.5px;margin:3px 0;"><span class="pill pill-${escapeHtml((f.has_kev ? 'kev' : f.severity || 'muted').toLowerCase())}">${escapeHtml(f.has_kev ? 'KEV' : f.severity)}</span> <button type="button" class="entity-link mono" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([f.package_name, 'pkgDetailCard']))}">${escapeHtml(f.package_name)}</button> <span class="mono">${escapeHtml(f.installed_evr)} → ${escapeHtml(f.fixed_evr)}</span> (${buildAdvisoryHtml(f.advisory_id)})</div>`
      ).join('') + (findings.length > 30 ? `<div style="font-size:11px;color:var(--muted);">외 ${findings.length - 30}건</div>` : '')
    : '<span style="font-size:11.5px;color:var(--safe);">패치 가능한 미적용 RHSA 취약점 없음 ✓</span>';
  const unfixedHtml = unfixedFindings.length
    ? `<details style="margin-top:8px;">
         <summary style="font-size:12px;font-weight:600;color:var(--muted);">수정 RPM 미발행 / 참고 공지 — Track B (${unfixedPackages}개 패키지 · ${unfixedFindings.length}건)</summary>
         <div style="font-size:11px;color:var(--muted);margin:4px 0;">Red Hat에서 수정 RPM을 아직 발행하지 않았거나 Will-not-fix/보류 상태인 공지입니다.</div>
         <div style="max-height:150px;overflow-y:auto;">${unfixedFindings.slice(0, 40).map(f =>
           `<div style="font-size:11.5px;margin:3px 0;"><span class="pill pill-${escapeHtml((f.severity || 'muted').toLowerCase())}">${escapeHtml(f.severity || 'Notice')}</span> <button type="button" class="entity-link mono" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([f.package_name, 'pkgDetailCard']))}">${escapeHtml(f.package_name)}</button> <span class="mono">${escapeHtml(f.installed_evr)}</span> · <span style="color:var(--muted);">수정 버전 미발행</span> (${buildAdvisoryHtml(f.advisory_id)})</div>`
         ).join('')}${unfixedFindings.length > 40 ? `<div style="font-size:11px;color:var(--muted);">외 ${unfixedFindings.length - 40}건</div>` : ''}</div>
       </details>`
    : '';
  const dlTableHtml = dl.length
    ? `<div class="table-scroll" style="max-height:220px;margin:4px 0 8px;"><table>
        <thead><tr><th>패키지 (클릭 시 의존성 상세)</th><th>구분</th><th>리포 / NEVRA</th><th>크기 · 빌드</th></tr></thead>
        <tbody>${dl.slice(0, 80).map(x => {
          const bt = formatBuildTimeUtc(x);
          const isTarget = x.reason === 'target';
          return `<tr>
            <td><button type="button" class="entity-link mono" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([x.nevra || x.name, 'pkgDetailCard']))}">${escapeHtml(x.name || x.nevra)}</button></td>
            <td><span class="pill ${isTarget ? 'pill-dep' : 'pill-muted'}">${escapeHtml(isTarget ? '요청 대상' : (x.reason || '의존성'))}</span></td>
            <td class="mono" style="font-size:11px;">${escapeHtml(x.nevra)}<div style="color:var(--muted);">${escapeHtml(x.repo_id || '')}</div></td>
            <td class="mono" style="font-size:11px;">${escapeHtml(formatPkgSizeCompact(x.size_bytes))}${bt ? `<div style="color:var(--muted);">${escapeHtml(bt)}</div>` : ''}</td>
          </tr>`;
        }).join('')}</tbody>
      </table></div>${dl.length > 80 ? `<div style="font-size:11px;color:var(--muted);margin-bottom:6px;">외 ${dl.length - 80}개 RPM</div>` : ''}`
    : '<div style="font-size:11.5px;color:var(--muted);">(없음)</div>';

  panel.innerHTML = `
    <div class="card-title">
      <span>빌드·영향도 분석 결과</span>
      <span class="pill pill-dep">RHEL ${escapeHtml(data.os_version)} · ${escapeHtml(data.arch)}</span>
    </div>
    <div style="font-size:12px;color:var(--muted);margin-bottom:8px;">
      대상: <code>${escapeHtml((data.requested_packages || []).join(', '))}</code> · 필요 RPM <strong>${dl.length}개</strong> (${((data.total_download_bytes || 0) / 1048576).toFixed(2)} MiB) · 빌드 SRPM <strong>${srpms.length}개</strong> · 역의존 <strong>${rev.length}개</strong> · 패치 필요 <strong>${data.vulnerable_packages || 0}개 패키지 (${findings.length}건)</strong>${unfixedFindings.length ? ` · 미발행 참고 <strong>${unfixedFindings.length}건</strong>` : ''}
    </div>
    ${mismatchHtml}
    ${notFoundHtml}
    ${restartBoxHtml}
    <div style="font-size:12px;font-weight:700;margin-top:8px;">1. 설치·업그레이드 필수 의존성 패키지 (${dl.length}개 · 클릭 시 상세 의존성 표시)</div>
    ${dlTableHtml}
    <details style="margin-bottom:8px;">
      <summary style="font-size:12px;font-weight:600;">빌드 범위 — 소스 패키지(SRPM ${srpms.length}개)</summary>
      <div class="chip-list" style="margin:4px 0 8px;max-height:140px;overflow-y:auto;">${srpmHtml}</div>
    </details>
    <div style="font-size:12px;font-weight:600;margin-top:8px;">2. 누락된 의존성 (${mis.length}건)</div>
    <div style="margin:4px 0 8px;max-height:110px;overflow-y:auto;">${misHtml}</div>
    ${misResolutionHtml}
    <div style="font-size:12px;font-weight:600;color:var(--imp);margin-top:8px;">3. 역방향 영향도 / 재빌드 검토 (${rev.length}개 · 클릭 시 상세)</div>
    <div class="chip-list" style="margin:4px 0 4px;max-height:140px;overflow-y:auto;">${revHtml}</div>
    ${secdbRevNote}
    <div style="font-size:12px;font-weight:600;color:var(--crit);margin-top:8px;">4. RHEL ${escapeHtml(data.os_version)} 기준 패치 가능 취약점 — Track A (${findings.length}건)</div>
    <div style="margin-top:4px;max-height:150px;overflow-y:auto;">${findingHtml}</div>
    ${unfixedHtml}
  `;
}

async function resolveMissingWithRepos(repos) {
  if (!Array.isArray(repos) || !repos.length) return;
  const box = byId('missingResolutionBox');
  const names = repos.map(r => r.repo_id).join(', ');
  notify(`권장 저장소(${names}) 등록 및 동기화 중... (최초 1회 수십 초 소요)`);
  if (box) {
    box.innerHTML = `<div style="font-size:12px;font-weight:600;">저장소(${escapeHtml(names)}) 등록·동기화 및 의존성 그래프 재구축 중…</div><div style="font-size:11.5px;color:var(--muted);margin-top:4px;">동기화가 끝나면 현재 패키지 분석을 자동으로 다시 실행합니다.</div>`;
  }
  const sources = repos.map(r => ({
    repo_id: r.repo_id,
    name: r.name || r.repo_id,
    source_url: r.source_url,
    priority: Number(r.priority) || 60,
    enabled: true
  }));
  const res = await maintenanceFetch('reload', '/api/v1/repocache/sync', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ force: false, persist: true, sources })
  });
  if (!res) return;
  let data = null;
  try { data = await res.json(); } catch { /* ignore */ }
  if (!res.ok) {
    notify('저장소 동기화 실패: ' + ((data && data.error) || ('HTTP ' + res.status)));
    await analyzeStandalonePackage();
    return;
  }
  const syncedCount = (data?.synced_repos || []).reduce((acc, r) => acc + (r.pkg_count || 0), 0);
  notify(`저장소(${names}) 동기화 완료 (${syncedCount.toLocaleString()}개 패키지 반영) — 재분석 실행 중`);
  await Promise.all([loadRepoSources(), refreshAll(state.currentScanId)]);
  await analyzeStandalonePackage();
}

async function prefillRecommendedRepo(id, name, url, prio) {
  await switchTab('repo');
  setRepoRegisterMode('remote');
  fillRepoPreset(id, name, url, prio);
  byId('repoSyncUrl')?.focus();
}

async function openStandaloneFromRepo(pkgName, arch) {
  state.standaloneTargets.clear();
  state.standaloneTargets.add(pkgName);
  byId('standalonePkgInput').value = pkgName;
  if (arch && byId('standaloneArch')) byId('standaloneArch').value = arch;
  renderStandaloneSelectedChips();
  await switchTab('graph');
  await analyzeStandalonePackage();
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
  state.lastRepoSettings = st;
  document.getElementById('cfgBaseUrl').value = st.default_base_url || '';
  document.getElementById('cfgTimeout').value = st.timeout_secs || 30;
  document.getElementById('cfgProxyUrl').value = st.proxy_url || '';
  document.getElementById('cfgVerifyTls').checked = st.verify_tls !== false;
  document.getElementById('cfgAutoSync').checked = !!st.auto_sync_on_startup;

  const repos = data.repositories || [];
  const rootInp = byId('offlineMirrorRootInput');
  if (rootInp && !rootInp.value.trim() && data.mirror_root) {
    rootInp.value = data.mirror_root;
  }
  const allowedBadge = byId('offlineMirrorAllowedBadge');
  if (allowedBadge) {
    const roots = Array.isArray(data.allowed_mirror_roots) && data.allowed_mirror_roots.length
      ? data.allowed_mirror_roots
      : (data.mirror_root ? [data.mirror_root] : []);
    allowedBadge.textContent = roots.length
      ? `허용 미러 루트: ${roots.join(' · ')}`
      : '서버 RHEL_MIRROR_ROOT 미설정 (단일 경로/URL 직접 등록 가능)';
    allowedBadge.className = roots.length ? 'pill pill-safe mono' : 'pill pill-muted mono';
  }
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
    const isLocal = String(r.kind || '').toLowerCase() === 'local'
      || (!/^https?:\/\//i.test(String(r.resolved_url || r.source_url || '')));
    const kindPill = isLocal
      ? '<span class="pill pill-safe">오프라인 로컬</span>'
      : '<span class="pill pill-dep">원격 HTTP</span>';
    return `<tr>
      <td><strong>${escapeHtml(r.repo_id)}</strong><div style="font-size:11px;color:var(--muted);">${escapeHtml(r.name || '')}</div></td>
      <td>${kindPill}</td>
      <td class="mono">${escapeHtml(r.resolved_url || r.source_url)}<div style="font-size:10.5px;color:var(--muted);">원본 설정: ${escapeHtml(r.source_url)}</div></td>
      <td class="mono">${escapeHtml(r.priority)}</td>
      <td class="mono"><strong>${escapeHtml(r.pkg_count || 0)}</strong> 개 <span class="pill ${hasIndex ? 'pill-safe' : 'pill-muted'}">${hasIndex ? '색인 있음' : '색인 미확인'}</span><div style="font-size:12px;color:var(--muted);">${escapeHtml(shaInfo)}</div></td>
      <td><input type="checkbox" aria-label="${escapeHtml(r.repo_id)} 사용" ${escapeHtml(r.enabled ? 'checked' : '')} data-change="toggleRepoSource" data-args="${escapeHtml(JSON.stringify([r.repo_id]))}" /></td>
      <td>
        <div class="toolbar-group">
          <button class="sm" data-click="probeSingleRepo" data-args="${escapeHtml(JSON.stringify([r.repo_id]))}">연결조회</button>
          <button class="sm primary" data-click="syncSingleRepo" data-args="${escapeHtml(JSON.stringify([r.repo_id]))}">${isLocal ? '색인갱신' : '동기화'}</button>
          <button class="sm danger" data-click="removeRepoSource" data-args="${escapeHtml(JSON.stringify([r.repo_id]))}">삭제</button>
        </div>
      </td>
    </tr>`;
  }).join('');
}

function setRepoRegisterMode(mode) {
  const isRemote = mode === 'remote';
  const offPanel = byId('repoOfflineMirrorPanel');
  const remPanel = byId('repoRemoteMirrorPanel');
  const offBtn = byId('repoModeOfflineBtn');
  const remBtn = byId('repoModeRemoteBtn');
  if (offPanel) offPanel.hidden = isRemote;
  if (remPanel) remPanel.hidden = !isRemote;
  if (offBtn) offBtn.className = isRemote ? 'sm' : 'sm primary';
  if (remBtn) remBtn.className = isRemote ? 'sm primary' : 'sm';
}

function renderOfflineMirrorDiscovered() {
  const wrap = byId('offlineMirrorDiscoveredWrap');
  const tbody = byId('offlineMirrorDiscoveredBody');
  const badge = byId('offlineMirrorSelBadge');
  const items = Array.isArray(state.offlineMirrorDiscovered) ? state.offlineMirrorDiscovered : [];
  if (!(state.offlineMirrorSelectedIds instanceof Set)) state.offlineMirrorSelectedIds = new Set();
  const sel = state.offlineMirrorSelectedIds;
  if (badge) {
    badge.textContent = `${sel.size} / ${items.length}개 선택`;
    badge.className = sel.size > 0 ? 'pill pill-dep' : 'pill pill-muted';
  }
  if (!wrap || !tbody) return;
  wrap.hidden = items.length === 0;
  tbody.textContent = '';
  items.forEach(item => {
    const id = String(item.repo_id || '');
    const pkgText = item.selected_packages != null ? `${item.selected_packages}개` : 'repodata 확인됨';
    const tr = domEl('tr', {},
      domEl('td', {}, domEl('input', {
        type: 'checkbox',
        checked: sel.has(id),
        'aria-label': `${id} 선택`,
        dataset: { change: 'toggleOfflineMirrorRepo', args: JSON.stringify([id]) }
      })),
      domEl('td', {},
        domEl('strong', { className: 'mono', text: id }),
        domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);word-break:break-all;', text: item.source_url || '' })
      ),
      domEl('td', { className: 'mono', text: pkgText }),
      domEl('td', {},
        item.already_registered
          ? domEl('span', { className: 'pill pill-safe', text: item.enabled ? '등록됨 (활성)' : '등록됨 (비활성)' })
          : domEl('span', { className: 'pill pill-important', text: '미등록 (신규)' })
      ),
      domEl('td', { className: 'mono', text: String(item.priority ?? 40) })
    );
    tbody.appendChild(tr);
  });
}

function toggleOfflineMirrorRepo(repoId, checked) {
  if (!(state.offlineMirrorSelectedIds instanceof Set)) state.offlineMirrorSelectedIds = new Set();
  if (checked) state.offlineMirrorSelectedIds.add(repoId);
  else state.offlineMirrorSelectedIds.delete(repoId);
  renderOfflineMirrorDiscovered();
}

function selectOfflineMirrorRepos(mode) {
  const items = Array.isArray(state.offlineMirrorDiscovered) ? state.offlineMirrorDiscovered : [];
  if (!(state.offlineMirrorSelectedIds instanceof Set)) state.offlineMirrorSelectedIds = new Set();
  state.offlineMirrorSelectedIds.clear();
  if (mode === 'all') {
    items.forEach(it => { if (it.repo_id) state.offlineMirrorSelectedIds.add(it.repo_id); });
  } else if (mode === 'new') {
    items.forEach(it => { if (it.repo_id && !it.already_registered) state.offlineMirrorSelectedIds.add(it.repo_id); });
  }
  renderOfflineMirrorDiscovered();
}

async function discoverOfflineMirror() {
  const mirrorRoot = (byId('offlineMirrorRootInput')?.value || '').trim();
  const statusEl = byId('offlineMirrorStatus');
  if (statusEl) statusEl.textContent = '오프라인 미러 디렉터리 스캔 중…';
  const res = await maintenanceFetch('reload', '/api/v1/repocache/mirror/discover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mirror_root: mirrorRoot })
  });
  if (!res) return;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (statusEl) statusEl.textContent = `탐색 실패: ${data.error || ('HTTP ' + res.status)}`;
    notify('오프라인 미러 탐색 실패: ' + (data.error || res.status));
    return;
  }
  const items = Array.isArray(data.discovered_repos) ? data.discovered_repos : [];
  state.offlineMirrorDiscovered = items;
  if (!(state.offlineMirrorSelectedIds instanceof Set)) state.offlineMirrorSelectedIds = new Set();
  state.offlineMirrorSelectedIds.clear();
  const newOnes = items.filter(it => !it.already_registered);
  (newOnes.length > 0 ? newOnes : items).forEach(it => {
    if (it.repo_id) state.offlineMirrorSelectedIds.add(it.repo_id);
  });
  if (byId('offlineMirrorRootInput') && data.mirror_root) {
    byId('offlineMirrorRootInput').value = data.mirror_root;
  }
  if (statusEl) {
    statusEl.textContent = `${data.mirror_root}에서 오프라인 미러 ${items.length}개 탐색됨 (신규 미등록 ${newOnes.length}개)`;
  }
  renderOfflineMirrorDiscovered();
}

async function importOfflineMirror() {
  const mirrorRoot = (byId('offlineMirrorRootInput')?.value || '').trim();
  const enable = byId('offlineMirrorEnableChk') ? Boolean(byId('offlineMirrorEnableChk').checked) : true;
  const sync = byId('offlineMirrorSyncChk') ? Boolean(byId('offlineMirrorSyncChk').checked) : true;
  const statusEl = byId('offlineMirrorStatus');
  const selected = state.offlineMirrorSelectedIds instanceof Set ? [...state.offlineMirrorSelectedIds] : [];
  if (Array.isArray(state.offlineMirrorDiscovered) && state.offlineMirrorDiscovered.length > 0 && selected.length === 0) {
    notify('등록할 오프라인 미러를 1개 이상 선택하세요.');
    return;
  }
  if (statusEl) {
    statusEl.textContent = sync
      ? '오프라인 미러 등록 및 패키지·의존성 색인 생성 중…'
      : '오프라인 미러 등록 중…';
  }
  const res = await maintenanceFetch('reload', '/api/v1/repocache/mirror/import', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      mirror_root: mirrorRoot,
      only: selected,
      enable,
      sync
    })
  });
  if (!res) return;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (statusEl) statusEl.textContent = `등록 실패: ${data.error || ('HTTP ' + res.status)}`;
    notify('오프라인 미러 등록 실패: ' + (data.error || res.status));
    return;
  }
  const msg = `오프라인 미러 ${data.imported_count || 0}개 등록 완료${data.synced ? ' · 패키지 색인 반영됨' : ''}`;
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
  await Promise.all([loadRepoSources(), refreshAll(state.currentScanId)]);
  if (Array.isArray(state.offlineMirrorDiscovered) && state.offlineMirrorDiscovered.length > 0) {
    const importedSet = new Set((data.imported_repos || []).map(r => r.repo_id));
    state.offlineMirrorDiscovered = state.offlineMirrorDiscovered.map(it =>
      importedSet.has(it.repo_id) ? { ...it, already_registered: true, enabled: enable } : it
    );
    renderOfflineMirrorDiscovered();
  }
}

async function probeOfflineSingleMirror() {
  const pathVal = (byId('offlineSinglePath')?.value || '').trim();
  const id = (byId('offlineSingleId')?.value || '').trim();
  if (!pathVal) {
    notify('확인할 로컬 미러 디렉터리 경로 또는 사내 URL을 입력하세요.');
    return;
  }
  const box = byId('offlineSingleProbeBox');
  if (box) {
    box.style.display = 'block';
    box.textContent = '로컬/사내 미러 경로(repodata/repomd.xml 또는 RPM 폴더) 확인 중…';
  }
  const res = await maintenanceFetch('reload', '/api/v1/repocache/probe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source_url: pathVal, repo_id: id })
  });
  if (!res) return;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (box) box.textContent = `[경로/연결 확인 실패] ${data.error || ('HTTP ' + res.status)}`;
    return;
  }
  if (box) {
    box.textContent =
      `[미러 확인 정상 ✓] 구분: ${data.kind || 'local'} | 응답: ${data.latency_ms} ms | 위치: ${data.repomd_endpoint}\n` +
      `메타데이터: ${(data.metadata_types || []).join(', ') || 'plain-rpm'} | Primary: ${data.primary_href || '(직접 RPM 스캔)'} (${((data.primary_size_bytes || 0) / 1024).toFixed(1)} KB)`;
  }
}

async function registerOfflineSingleMirror() {
  const id = (byId('offlineSingleId')?.value || '').trim();
  const name = (byId('offlineSingleName')?.value || '').trim() || id;
  const prio = Number(byId('offlineSinglePrio')?.value || 35) || 35;
  const pathVal = (byId('offlineSinglePath')?.value || '').trim();
  if (!id || !pathVal) {
    notify('Repo ID와 로컬 경로(또는 사내 미러 URL)를 모두 입력하세요.');
    return;
  }
  const box = byId('offlineSingleProbeBox');
  if (box) {
    box.style.display = 'block';
    box.textContent = `${id} 오프라인/사내 미러 등록 및 패키지 색인 생성 중…`;
  }
  const res = await maintenanceFetch('reload', '/api/v1/repocache/sync', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      force: false,
      persist: true,
      sources: [{ repo_id: id, name, source_url: pathVal, priority: prio, enabled: true }]
    })
  });
  if (!res) return;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (box) box.textContent = `[단일 미러 등록 실패] ${data.error || ('HTTP ' + res.status)}`;
    notify('미러 등록 실패: ' + (data.error || res.status));
    return;
  }
  const synced = (data.synced_repos || [])[0] || {};
  const msg = `오프라인/사내 미러 등록 완료: ${id} (${synced.pkg_count || 0}개 패키지 색인됨)`;
  if (box) box.textContent = `[등록 완료 ✓] ${msg}`;
  notify(msg);
  await Promise.all([refreshAll(state.currentScanId), loadRepoSources()]);
}

let mirrorSyncPollTimer = null;

function renderProgressBox(prefix, opts) {
  const box = byId(prefix + 'ProgressBox');
  if (!box) return;
  if (opts.hidden) { box.hidden = true; return; }
  box.hidden = false;
  const pct = Math.max(0, Math.min(100, Math.round(Number(opts.percent || 0))));
  const labelEl = byId(prefix + 'ProgressLabel');
  const pctEl = byId(prefix + 'ProgressPct');
  const fillEl = byId(prefix + 'ProgressFill');
  const detailEl = byId(prefix + 'ProgressDetail');
  const timeEl = byId(prefix + 'ProgressTime');
  if (labelEl) labelEl.textContent = opts.label || '';
  if (pctEl) pctEl.textContent = `${pct}%`;
  if (fillEl) {
    fillEl.style.width = `${pct}%`;
    fillEl.className = 'progress-fill ' + (opts.state === 'done' ? 'done' : (opts.state === 'failed' ? 'failed' : 'active'));
  }
  if (detailEl) detailEl.textContent = opts.detail || '';
  if (timeEl) timeEl.textContent = opts.timeText || '';
}

function formatElapsedSecs(secs) {
  const s = Math.max(0, Math.floor(Number(secs || 0)));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  return `${m}m ${rem}s`;
}

async function cancelMirrorJobById(jobId) {
  if (!jobId) return;
  const res = await maintenanceFetch('superadmin', `/api/v1/mirror-ops/jobs/${encodeURIComponent(jobId)}/cancel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}'
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify('작업 취소 요청 실패: ' + (out.error || res.status));
    return;
  }
  notify(`작업 [${jobId}] 취소 요청됨 — 현재 항목 마무리 후 중단됩니다.`);
  loadMirrorActiveJobs().catch(() => {});
}

async function cancelActiveMirrorJob(prefix) {
  const jid = state.activeMirrorJobs && state.activeMirrorJobs[prefix];
  if (!jid) return;
  const btn = byId(prefix + 'CancelBtn');
  if (btn) { btn.disabled = true; btn.textContent = '취소 중...'; }
  await cancelMirrorJobById(jid);
}

async function loadMirrorActiveJobs() {
  const bar = byId('mirrorActiveJobsBar');
  if (!bar) return;
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/jobs', { cache: 'no-store' });
  if (!res || !res.ok) { bar.hidden = true; return; }
  const data = await res.json().catch(() => ({}));
  const running = (data.jobs || []).filter(j => j.status === 'running');
  bar.textContent = '';
  if (running.length === 0) {
    bar.hidden = true;
    return;
  }
  bar.hidden = false;
  running.forEach(j => {
    const pct = Math.max(0, Math.min(100, Math.round(Number(j.percent || 0))));
    const itemInfo = j.total_items > 0 ? ` (${j.done_items || 0}/${j.total_items})` : '';
    const row = domEl('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:10px;padding:8px 10px;border:1px solid var(--accent,#3b82f6);border-radius:6px;margin-bottom:6px;background:rgba(59,130,246,.08);' },
      domEl('div', { style: 'flex:1;min-width:0;' },
        domEl('div', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;' },
          domEl('span', { className: 'pill pill-dep', text: `실행 중 · ${pct}%` }),
          domEl('strong', { style: 'font-size:12px;', text: j.message || j.kind }),
          domEl('span', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `${j.job_id}${itemInfo} · ${formatElapsedSecs(j.elapsed_secs || 0)}` })
        )
      ),
      domEl('div', { className: 'toolbar-group' },
        domEl('button', { type: 'button', className: 'sm', text: '상태 갱신', 'data-click': 'loadMirrorActiveJobs' }),
        domEl('button', {
          type: 'button',
          className: 'sm danger',
          disabled: Boolean(j.cancel_requested),
          text: j.cancel_requested ? '취소 중...' : '작업 취소',
          'data-click': 'cancelMirrorJobById',
          'data-args': JSON.stringify([j.job_id])
        })
      )
    );
    bar.appendChild(row);
  });
}

async function pollMirrorPackJob(jobId, prefix, mapPercent) {
  const startedMs = Date.now();
  if (!state.activeMirrorJobs) state.activeMirrorJobs = {};
  state.activeMirrorJobs[prefix] = jobId;
  const cancelBtn = byId(prefix + 'CancelBtn');
  if (cancelBtn) {
    cancelBtn.hidden = false;
    cancelBtn.disabled = false;
    cancelBtn.textContent = '작업 취소';
  }
  const clearCancelUi = () => {
    if (state.activeMirrorJobs && state.activeMirrorJobs[prefix] === jobId) {
      delete state.activeMirrorJobs[prefix];
    }
    if (cancelBtn) cancelBtn.hidden = true;
    loadMirrorActiveJobs().catch(() => {});
  };

  while (true) {
    const res = await maintenanceFetch('superadmin', `/api/v1/mirror-ops/jobs/${encodeURIComponent(jobId)}`, { cache: 'no-store' });
    if (!res || !res.ok) {
      clearCancelUi();
      renderProgressBox(prefix, { label: '작업 상태 조회 실패', percent: 100, state: 'failed', detail: `HTTP ${res ? res.status : '-'}`, timeText: formatElapsedSecs((Date.now() - startedMs) / 1000) });
      throw new Error('pack job poll failed');
    }
    const job = await res.json().catch(() => ({}));
    const rawPct = Number(job.percent || 0);
    const pct = typeof mapPercent === 'function' ? mapPercent(rawPct) : rawPct;
    const itemInfo = job.total_items > 0 ? `항목 ${job.done_items || 0}/${job.total_items}` : '';
    const byteInfo = job.total_bytes > 0 ? `${formatPlannerBytes(job.done_bytes || 0)} / ${formatPlannerBytes(job.total_bytes)}` : '';
    const curInfo = job.current_item ? `현재: ${job.current_item}` : '';
    const detail = [itemInfo, byteInfo, curInfo].filter(Boolean).join(' · ') || (job.stage || '-');
    const elapsed = formatElapsedSecs(job.elapsed_secs != null ? job.elapsed_secs : (Date.now() - startedMs) / 1000);

    if (job.status === 'done') {
      clearCancelUi();
      renderProgressBox(prefix, { label: job.message || '완료됨', percent: 100, state: 'done', detail, timeText: elapsed });
      return job.result || {};
    }
    if (job.status === 'cancelled') {
      clearCancelUi();
      renderProgressBox(prefix, { label: '작업 취소됨', percent: pct, state: 'failed', detail: '사용자 요청으로 중단되고 임시 파일이 정리되었습니다.', timeText: elapsed });
      throw new Error('사용자 요청으로 작업이 취소되었습니다.');
    }
    if (job.status === 'failed') {
      clearCancelUi();
      renderProgressBox(prefix, { label: '작업 실패', percent: pct || 100, state: 'failed', detail: job.error || job.message || '오류', timeText: elapsed });
      throw new Error(job.error || job.message || 'pack job failed');
    }
    if (cancelBtn && job.cancel_requested) {
      cancelBtn.disabled = true;
      cancelBtn.textContent = '취소 중...';
    }
    renderProgressBox(prefix, { label: job.message || '진행 중...', percent: pct, state: 'active', detail, timeText: elapsed });
    await new Promise(r => setTimeout(r, 700));
  }
}

async function loadMirrorSyncStatus() {
  clearTimeout(mirrorSyncPollTimer);
  const badge = byId('mirrorSyncStateBadge');
  const sumEl = byId('mirrorSyncSummaryLine');
  const logEl = byId('mirrorSyncLogBox');
  const runBtn = byId('mirrorSyncRunBtn');
  if (!badge) return;
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/sync/status', { cache: 'no-store' });
  if (!res || !res.ok) {
    badge.textContent = '조회 권한 필요';
    badge.className = 'pill pill-muted';
    return;
  }
  const data = await res.json().catch(() => ({}));
  const st = data.sync || {};
  const prog = data.progress || {};
  if (st.running) {
    badge.textContent = `동기화 진행 중 (${st.group || 'all'}${st.dry_run ? ' · Dry-Run' : ''})`;
    badge.className = 'pill pill-dep';
    if (runBtn) runBtn.disabled = true;
    const grpLabel = prog.current_group ? `[${prog.current_group}] ` : '';
    const repoLabel = prog.current_repo ? `${prog.current_repo} 동기화 중...` : '원격 저장소 메타데이터 확인 중...';
    const itemTxt = prog.total_items > 0
      ? `리포/피드 ${prog.completed_items || 0} / ${prog.total_items} (그룹 ${prog.completed_groups || 0}/${prog.total_groups || 1})`
      : `그룹 ${prog.completed_groups || 0}/${prog.total_groups || 1}`;
    const dlTxt = Number(prog.downloaded_files || 0) > 0
      ? ` · 신규 다운로드 ${prog.downloaded_files}건 (${formatPlannerBytes(prog.downloaded_bytes || 0)})`
      : ' · 변경분 점검 중';
    renderProgressBox('mirrorSync', {
      label: `${grpLabel}${repoLabel}`,
      percent: prog.percent || 2,
      state: 'active',
      detail: `${itemTxt}${dlTxt}`,
      timeText: formatElapsedSecs(prog.elapsed_secs || 0)
    });
    mirrorSyncPollTimer = setTimeout(() => { loadMirrorSyncStatus().catch(() => {}); }, 1500);
  } else {
    if (runBtn) runBtn.disabled = false;
    if (st.last_exit_code === 0) {
      badge.textContent = `최근 실행 성공 (${formatUnixLocalTime(st.finished_at)})`;
      badge.className = 'pill pill-safe';
      renderProgressBox('mirrorSync', {
        label: `원격 → 로컬 미러 증분 동기화 완료 (${st.group || 'all'})`,
        percent: 100,
        state: 'done',
        detail: `리포/피드 ${prog.completed_items || prog.total_items || 0}/${prog.total_items || 0} 완료 · 신규 다운로드 ${prog.downloaded_files || 0}건 (${formatPlannerBytes(prog.downloaded_bytes || 0)})`,
        timeText: formatElapsedSecs(prog.elapsed_secs || 0)
      });
    } else if (st.last_exit_code != null) {
      badge.textContent = `최근 실행 오류 (exit=${st.last_exit_code})`;
      badge.className = 'pill pill-critical';
      renderProgressBox('mirrorSync', {
        label: `원격 → 로컬 미러 동기화 오류 (exit=${st.last_exit_code})`,
        percent: prog.percent || 100,
        state: 'failed',
        detail: st.last_error || '아래 로그를 확인하세요.',
        timeText: formatElapsedSecs(prog.elapsed_secs || 0)
      });
    } else {
      badge.textContent = '대기 중 (자동 타이머 연동)';
      badge.className = 'pill pill-safe';
      renderProgressBox('mirrorSync', { hidden: true });
    }
  }
  const auto = data.last_auto_summary;
  if (sumEl && auto && auto.groups) {
    const bits = Object.entries(auto.groups).map(([k, v]) => {
      if (v.error) return `${k}: 오류`;
      const dl = Number(v.downloaded_files || 0);
      const mb = (Number(v.downloaded_bytes || 0) / (1024 * 1024)).toFixed(1);
      return `${k} (발행 ${v.published || 0}/${v.total || 0}${dl > 0 ? `, 신규 ${dl}건/${mb}MiB` : ', 변경 없음'})`;
    });
    sumEl.textContent = `최근 자동 동기화 (${auto.stamp || '-'}) · ${bits.join(' | ')}`;
  }
  const tail = Array.isArray(data.log_tail) ? data.log_tail : [];
  if (logEl) {
    if (tail.length > 0 && (st.running || st.finished_at > 0)) {
      logEl.hidden = false;
      logEl.textContent = tail.join('\n');
      logEl.scrollTop = logEl.scrollHeight;
    } else {
      logEl.hidden = true;
    }
  }
}

async function runRemoteMirrorSync() {
  const group = byId('mirrorSyncGroupSelect')?.value || 'all';
  const dryRun = Boolean(byId('mirrorSyncDryRunChk')?.checked);
  const prune = Boolean(byId('mirrorSyncPruneChk')?.checked);
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/sync/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ group, dry_run: dryRun, prune })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify('원격 미러 동기화 시작 실패: ' + (out.error || res.status));
    return;
  }
  notify(`원격 → 로컬 미러 동기화를 시작했습니다 (그룹: ${group}${dryRun ? ', Dry-Run' : ''}).`);
  await loadMirrorSyncStatus();
}

async function loadMirrorSnapshots() {
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/snapshots', { cache: 'no-store' });
  if (!res || !res.ok) return;
  const data = await res.json().catch(() => ({}));
  const snaps = Array.isArray(data.snapshots) ? data.snapshots : [];
  const exportsList = Array.isArray(data.exports) ? data.exports : [];
  const importsList = Array.isArray(data.imports) ? data.imports : [];
  const pinsObj = (data.site_pins && typeof data.site_pins === 'object') ? data.site_pins : {};
  const pinsEl = byId('mirrorPinsSummary');
  if (pinsEl) {
    const entries = Object.entries(pinsObj);
    pinsEl.textContent = entries.length > 0
      ? '고정 사이트: ' + entries.map(([k, v]) => `${k}=${v}`).join(' · ')
      : '등록된 사이트 기준점 없음';
  }

  const badge = byId('mirrorSnapCountBadge');
  if (badge) {
    badge.textContent = `스냅샷 ${snaps.length}개 · ZIP 팩 ${exportsList.length}개`;
    badge.className = snaps.length > 0 ? 'pill pill-safe' : 'pill pill-muted';
  }

  const fromSel = byId('mirrorExportFromSelect');
  const toSel = byId('mirrorExportToSelect');
  if (fromSel) {
    const prevFrom = fromSel.value;
    fromSel.textContent = '';
    fromSel.appendChild(domEl('option', { value: '', text: '(없음 — 현재 미러 전체 Base ZIP 생성)' }));
    snaps.forEach(s => {
      const sz = formatPlannerBytes(s.total_blob_bytes || 0);
      fromSel.appendChild(domEl('option', {
        value: s.snapshot_id,
        text: `${s.snapshot_id} (${s.repo_count}리포 · ${s.total_unique_blobs} RPM · ${sz})${s.label ? ` — ${s.label}` : ''}`
      }));
    });
    if (prevFrom && snaps.some(s => s.snapshot_id === prevFrom)) fromSel.value = prevFrom;
    else if (snaps.length >= 1) fromSel.value = snaps[0].snapshot_id;
  }
  if (toSel) {
    const prevTo = toSel.value;
    toSel.textContent = '';
    toSel.appendChild(domEl('option', { value: '__LIVE__', text: '현재 NAS 미러 상태 (기준 이후 변경분 자동 차분 · 권장)' }));
    snaps.forEach(s => {
      const sz = formatPlannerBytes(s.total_blob_bytes || 0);
      toSel.appendChild(domEl('option', {
        value: s.snapshot_id,
        text: `[과거 스냅샷] ${s.snapshot_id} (${s.repo_count}리포 · ${s.total_unique_blobs} RPM · ${sz})${s.label ? ` — ${s.label}` : ''}`
      }));
    });
    toSel.value = (prevTo && (prevTo === '__LIVE__' || snaps.some(s => s.snapshot_id === prevTo))) ? prevTo : '__LIVE__';
  }

  const expBox = byId('mirrorExportFilesList');
  if (expBox) {
    expBox.textContent = '';
    if (exportsList.length === 0) {
      expBox.textContent = '생성된 ZIP 파일이 없습니다.';
    } else {
      exportsList.slice(0, 15).forEach(f => {
        const meta = describeZipPack(f);
        const fn = String(f.filename || '');
        const src = String(f.source || 'exports');
        const row = domEl('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;padding:4px 0;border-bottom:1px solid var(--border);' },
          domEl('div', {},
            domEl('span', { className: meta.pillCls, text: meta.label }),
            src === 'imports' ? domEl('span', { className: 'pill pill-important', style: 'margin-left:4px;', text: '드롭인' }) : '',
            domEl('span', { className: 'mono', style: 'margin-left:6px;font-size:11.5px;', text: fn }),
            domEl('span', { style: 'margin-left:6px;color:var(--muted);font-size:11px;', text: formatPlannerBytes(f.size_bytes || 0) }),
            meta.chainText ? domEl('div', { className: 'mono', style: 'font-size:10.5px;color:var(--muted);margin-top:2px;', text: meta.chainText }) : ''
          ),
          domEl('div', { className: 'toolbar-group' },
            domEl('a', {
              className: 'sm primary',
              style: 'text-decoration:none;padding:3px 8px;border-radius:4px;',
              href: f.download_url || '#',
              download: fn,
              text: '다운로드'
            }),
            meta.canApply ? domEl('button', {
              type: 'button',
              className: 'sm',
              text: meta.isIncremental ? '증분 적용' : '적용(반입)',
              'data-click': 'applyMirrorExportPack',
              'data-args': JSON.stringify([fn, src])
            }) : '',
            domEl('button', {
              type: 'button',
              className: 'sm danger',
              text: '삭제',
              'data-click': 'deleteMirrorExportPack',
              'data-args': JSON.stringify([fn, src])
            })
          )
        );
        expBox.appendChild(row);
      });
    }
  }

  const dropinPathEl = byId('mirrorDropinDirPath');
  if (dropinPathEl) {
    const impDir = data.imports_dir || (data.mirror_root ? `${data.mirror_root}/imports` : '');
    const expDir = data.exports_dir || (data.mirror_root ? `${data.mirror_root}/exports` : '');
    dropinPathEl.textContent = impDir
      ? `드롭인 폴더: ${impDir} (또는 ${expDir}) — .zip을 넣으면 Base/증분 자동 인식`
      : '드롭인 폴더에 .zip 파일을 복사해 넣으면 자동 인식합니다.';
  }
  const dropinBox = byId('mirrorDropinPacksBox');
  if (dropinBox) {
    dropinBox.textContent = '';
    if (exportsList.length === 0) {
      dropinBox.textContent = '드롭인/반출 폴더에 인식된 .zip 파일이 없습니다.';
    } else {
      exportsList.slice(0, 12).forEach(f => {
        const meta = describeZipPack(f);
        const fn = String(f.filename || '');
        const src = String(f.source || 'exports');
        dropinBox.appendChild(domEl('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;padding:4px 0;border-bottom:1px solid var(--border);' },
          domEl('div', {},
            domEl('span', { className: meta.pillCls, text: meta.label }),
            domEl('span', { className: src === 'imports' ? 'pill pill-important' : 'pill pill-muted', style: 'margin-left:4px;', text: src === 'imports' ? 'imports/' : 'exports/' }),
            f.signed ? domEl('span', { className: 'pill pill-safe', style: 'margin-left:4px;', text: '서명됨' }) : '',
            domEl('div', { className: 'mono', style: 'font-size:11px;margin-top:2px;', text: `${fn} (${formatPlannerBytes(f.size_bytes || 0)})` }),
            meta.chainText ? domEl('div', { className: 'mono', style: 'font-size:10.5px;color:var(--muted);', text: meta.chainText }) : ''
          ),
          domEl('div', { className: 'toolbar-group' },
            meta.canApply ? domEl('button', {
              type: 'button',
              className: 'sm primary',
              text: meta.isIncremental ? '증분 적용' : '적용(반입)',
              'data-click': 'applyMirrorExportPack',
              'data-args': JSON.stringify([fn, src])
            }) : domEl('span', { className: 'pill pill-muted', text: meta.statusText })
          )
        ));
      });
    }
  }

  const snapBox = byId('mirrorSnapshotsTableBox');
  if (snapBox) {
    snapBox.textContent = '';
    if (snaps.length === 0 && importsList.length === 0) {
      snapBox.textContent = '생성된 스냅샷이나 반입 이력이 없습니다.';
    } else {
      snaps.slice(0, 10).forEach(s => {
        snapBox.appendChild(domEl('div', { style: 'padding:4px 0;border-bottom:1px solid var(--border);' },
          domEl('span', { className: s.parent_snapshot_id ? 'pill pill-dep' : 'pill pill-safe', style: 'margin-right:6px;', text: s.parent_snapshot_id ? '증분 기준점' : '베이스' }),
          domEl('strong', { className: 'mono', text: s.snapshot_id }),
          domEl('span', { style: 'margin-left:6px;color:var(--muted);', text: `리포 ${s.repo_count} · RPM ${s.total_unique_blobs} (${formatPlannerBytes(s.total_blob_bytes || 0)})${s.parent_snapshot_id ? ` · 부모 ${s.parent_snapshot_id}` : ''}${s.label ? ` · ${s.label}` : ''}` })
        ));
      });
      if (importsList.length > 0) {
        snapBox.appendChild(domEl('div', { style: 'font-weight:700;margin-top:8px;margin-bottom:4px;', text: `최근 ZIP 반입 이력 (${importsList.length}건)` }));
        importsList.slice(0, 8).forEach(im => {
          snapBox.appendChild(domEl('div', { className: 'mono', style: 'font-size:11px;padding:3px 0;border-bottom:1px solid var(--border);', text: `[${im.kind}] ${im.snapshot_id} · 신규 블롭 ${im.blobs_added} (재사용 ${im.blobs_reused}) · 리포 ${(im.repos_updated || []).length} · 서명 ${im.signature_status || '-'}` }));
        });
      }
    }
  }
  state.mirrorVault = Object.assign(state.mirrorVault || { tab: 'exports' }, {
    snapshots: snaps,
    exports: exportsList,
    sitePins: pinsObj,
    activeDeployed: data.active_deployed_snapshot || null,
    stalePartCount: Number(data.stale_part_count || 0),
    stalePartBytes: Number(data.stale_part_bytes || 0),
    mirrorRoot: data.mirror_root || '',
    importsDir: data.imports_dir || '',
    exportsDir: data.exports_dir || ''
  });
  const partBtn = byId('cleanupStalePartsBtn');
  if (partBtn) {
    const pc = state.mirrorVault.stalePartCount;
    const pb = state.mirrorVault.stalePartBytes;
    partBtn.hidden = pc === 0;
    if (pc > 0) partBtn.textContent = `미완료 .part 정리 (${pc}개 · ${formatPlannerBytes(pb)})`;
  }
  renderMirrorVault();
  renderMirrorGitGraph();
}

function describeZipPack(f) {
  const fn = String(f.filename || '');
  const at = String(f.artifact_type || (fn.startsWith('release-') ? 'release' : (fn.startsWith('secdb-') ? 'secdb' : 'repo_mirror')));
  const kind = String(f.kind || (fn.includes('delta') ? 'incremental' : (at === 'release' ? 'release' : 'base')));
  const isIncremental = kind === 'incremental';
  const valid = f.valid !== false;
  let label = 'ZIP 팩';
  let pillCls = 'pill pill-muted';
  if (!valid) {
    label = (f.status === 'incomplete_or_not_zip' || f.status === 'incomplete_or_not_zst') ? '복사/생성 중 (미완성)' : '미인식 파일';
    pillCls = 'pill pill-important';
  } else if (at === 'release') {
    label = '프로그램 릴리스';
    pillCls = 'pill pill-important';
  } else if (at === 'secdb') {
    label = kind === 'zst_raw' ? 'Sec-DB 단독 .zst' : (isIncremental ? 'Sec-DB 증분' : 'Sec-DB 베이스');
    pillCls = isIncremental ? 'pill pill-dep' : 'pill pill-safe';
  } else if (at === 'repo_mirror') {
    label = isIncremental ? '리포 증분' : '리포 베이스';
    pillCls = isIncremental ? 'pill pill-dep' : 'pill pill-safe';
  }
  let chainText = '';
  if (valid && isIncremental && f.base_snapshot_id && f.snapshot_id) {
    chainText = `증분: ${f.base_snapshot_id} → ${f.snapshot_id}`;
  } else if (valid && f.snapshot_id) {
    chainText = `스냅샷: ${f.snapshot_id}`;
  }
  let detailText = '';
  if (valid && at === 'repo_mirror') {
    const parts = [];
    if (f.changed_repos_count) parts.push(`리포 ${f.changed_repos_count}개`);
    if (f.included_blobs_count !== undefined && f.included_blobs_count !== null) parts.push(`RPM ${Number(f.included_blobs_count).toLocaleString()}개`);
    if (isIncremental && f.saved_bytes) parts.push(`${formatPlannerBytes(f.saved_bytes)} 절감`);
    detailText = parts.join(' · ');
  }
  const statusText = !valid ? (f.status || '미완성') : '적용 가능';
  return {
    artifactType: at,
    kind,
    isIncremental,
    valid,
    label,
    pillCls,
    chainText,
    detailText,
    statusText,
    canApply: valid && (at === 'repo_mirror' || at === 'secdb' || at === 'release')
  };
}

async function loadMirrorVault() {
  const [_, __, lrRes] = await Promise.all([
    loadMirrorSnapshots(),
    loadSecDbPackSnapshots(),
    maintenanceFetch('superadmin', '/api/v1/mirror-ops/local-repos', { cache: 'no-store' }),
    loadMirrorActiveJobs().catch(() => {})
  ]);
  if (lrRes && lrRes.ok) {
    const lr = await lrRes.json().catch(() => ({}));
    state.mirrorVault = Object.assign(state.mirrorVault || { tab: 'exports' }, {
      localRepos: Array.isArray(lr.repos) ? lr.repos : [],
      localReposTotalBytes: Number(lr.total_bytes || 0)
    });
  }
  renderMirrorVault();
  renderMirrorGitGraph();
}

function setMirrorGitGraphMode(mode) {
  state.mirrorGitGraphMode = mode === 'secdb' ? 'secdb' : 'repo';
  closeMirrorGitDiff();
  renderMirrorGitGraph();
}

function makeGitRailSvg(kind, hasTop, hasBottom, isBranch) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '40');
  svg.setAttribute('height', '48');
  svg.setAttribute('viewBox', '0 0 40 48');
  svg.style.flexShrink = '0';
  const railColor = isBranch ? '#f59e0b' : '#3b82f6';
  const cx = isBranch ? 28 : 16;

  const addLine = (x1, y1, x2, y2, stroke, dash) => {
    const l = document.createElementNS(ns, 'line');
    l.setAttribute('x1', String(x1));
    l.setAttribute('y1', String(y1));
    l.setAttribute('x2', String(x2));
    l.setAttribute('y2', String(y2));
    l.setAttribute('stroke', stroke);
    l.setAttribute('stroke-width', '2.5');
    if (dash) l.setAttribute('stroke-dasharray', dash);
    svg.appendChild(l);
  };

  if (hasTop) addLine(16, 0, 16, 24, kind === 'live' ? '#94a3b8' : '#3b82f6', kind === 'live' ? '4 3' : '');
  if (hasBottom) addLine(16, 24, 16, 48, kind === 'live' ? '#94a3b8' : '#3b82f6', kind === 'live' ? '4 3' : '');
  if (isBranch) {
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', 'M 16 4 C 16 14, 28 14, 28 24 C 28 34, 16 34, 16 44');
    path.setAttribute('fill', 'none');
    path.setAttribute('stroke', railColor);
    path.setAttribute('stroke-width', '2.5');
    svg.appendChild(path);
  }

  if (kind === 'delta') {
    const rect = document.createElementNS(ns, 'rect');
    rect.setAttribute('x', String(cx - 5));
    rect.setAttribute('y', '19');
    rect.setAttribute('width', '10');
    rect.setAttribute('height', '10');
    rect.setAttribute('rx', '2');
    rect.setAttribute('fill', '#8b5cf6');
    rect.setAttribute('stroke', '#fff');
    rect.setAttribute('stroke-width', '1.5');
    svg.appendChild(rect);
  } else {
    const c = document.createElementNS(ns, 'circle');
    c.setAttribute('cx', String(cx));
    c.setAttribute('cy', '24');
    c.setAttribute('r', kind === 'head' || kind === 'live' ? '7' : '6');
    const fill = kind === 'live' ? '#10b981' : (kind === 'head' ? '#2563eb' : (kind === 'base' ? '#0ea5e9' : '#6366f1'));
    c.setAttribute('fill', kind === 'live' ? '#fff' : fill);
    c.setAttribute('stroke', fill);
    c.setAttribute('stroke-width', kind === 'live' ? '3' : '2');
    svg.appendChild(c);
  }
  return svg;
}

function renderMirrorGitGraph() {
  const wrap = byId('mirrorGitGraphList');
  if (!wrap) return;
  const mode = state.mirrorGitGraphMode || 'repo';
  const rBtn = byId('gitGraphModeRepoBtn');
  const sBtn = byId('gitGraphModeSecDbBtn');
  const scanBtn = byId('gitGraphScanLiveBtn');
  if (rBtn) rBtn.className = mode === 'repo' ? 'sm primary' : 'sm';
  if (sBtn) sBtn.className = mode === 'secdb' ? 'sm primary' : 'sm';
  if (scanBtn) scanBtn.hidden = mode !== 'repo';

  const v = state.mirrorVault || {};
  const exportsList = Array.isArray(v.exports) ? v.exports : [];
  wrap.textContent = '';

  if (mode === 'secdb') {
    const secSnaps = Array.isArray(v.secdbSnapshots) ? v.secdbSnapshots : [];
    const activePath = String(v.activeSecDbPath || '');
    const activeSha = String(v.activeSecDbSha256 || '');
    const secDeltas = exportsList.filter(f => f.artifact_type === 'secdb' && f.kind === 'incremental');

    wrap.appendChild(domEl('div', { style: 'display:flex;align-items:center;gap:10px;padding:8px 12px;border-bottom:1px solid var(--border);background:rgba(16,185,129,.06);' },
      makeGitRailSvg('live', false, secSnaps.length > 0, false),
      domEl('div', { style: 'flex:1;min-width:0;' },
        domEl('div', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;' },
          domEl('span', { className: 'pill pill-safe', text: 'WORKING TREE · 현재 활성 Sec-DB' }),
          activeSha ? domEl('span', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `zst sha256 ${activeSha.slice(0, 14)}` }) : ''
        ),
        domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;overflow:hidden;text-overflow:ellipsis;', text: activePath || '활성 Sec-DB 경로 미확인' })
      ),
      domEl('div', { className: 'toolbar-group' },
        domEl('button', { type: 'button', className: 'sm primary', text: '스냅샷 커밋', 'data-click': 'createSecDbPackSnapshot' })
      )
    ));

    if (secSnaps.length === 0) {
      wrap.appendChild(domEl('div', { style: 'padding:14px;text-align:center;color:var(--muted);font-size:12px;', text: '보관된 Sec-DB 스냅샷이 없습니다. 위 [스냅샷 커밋]으로 첫 기준점을 만드세요.' }));
      return;
    }

    secSnaps.forEach((s, idx) => {
      const sid = String(s.snapshot_id || '');
      const isHead = activePath.includes(sid);
      const isDelta = s.storage_kind === 'delta';
      const stored = Number(s.stored_bytes || s.zst_size || 0);
      const fullSz = Number(s.zst_size || 0);
      const savedPct = isDelta && fullSz > 0 ? Math.max(0, Math.round((1 - stored / fullSz) * 100)) : 0;
      const matchingDeltas = secDeltas.filter(d => d.snapshot_id === sid);

      matchingDeltas.forEach(d => {
        wrap.appendChild(domEl('div', { style: 'display:flex;align-items:center;gap:10px;padding:6px 12px;border-bottom:1px dashed var(--border);background:rgba(139,92,246,.05);' },
          makeGitRailSvg('delta', true, true, false),
          domEl('div', { style: 'flex:1;min-width:0;' },
            domEl('span', { className: 'pill pill-dep', text: 'Sec-DB 증분 패치 ZIP' }),
            domEl('span', { className: 'mono', style: 'margin-left:6px;font-size:11.5px;', text: `${d.filename} (${formatPlannerBytes(d.size_bytes || 0)})` }),
            d.base_snapshot_id ? domEl('span', { className: 'mono', style: 'margin-left:6px;font-size:11px;color:var(--muted);', text: `${d.base_snapshot_id} → ${d.snapshot_id}` }) : ''
          ),
          domEl('div', { className: 'toolbar-group' },
            domEl('button', { type: 'button', className: 'sm primary', text: '증분 적용', 'data-click': 'applyMirrorExportPack', 'data-args': JSON.stringify([d.filename, d.source || 'exports']) })
          )
        ));
      });

      wrap.appendChild(domEl('div', { style: 'display:flex;align-items:center;gap:10px;padding:8px 12px;border-bottom:1px solid var(--border);' },
        makeGitRailSvg(isHead ? 'head' : (isDelta ? 'commit' : 'base'), true, idx < secSnaps.length - 1, false),
        domEl('div', { style: 'flex:1;min-width:0;' },
          domEl('div', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;' },
            isHead ? domEl('span', { className: 'pill pill-safe', text: 'HEAD · 현재 활성' }) : '',
            domEl('span', { className: isDelta ? 'pill pill-dep' : 'pill pill-muted', text: isDelta ? `가상 델타 (-${savedPct}% 디스크 절감)` : '전체 베이스' }),
            domEl('strong', { className: 'mono', style: 'font-size:12.5px;', text: sid }),
            s.label ? domEl('span', { style: 'font-size:11.5px;color:var(--muted);', text: s.label }) : ''
          ),
          domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: `디스크 ${formatPlannerBytes(stored)} (원본 ${formatPlannerBytes(s.raw_sqlite_size || 0)}) · sha256 ${String(s.raw_sqlite_sha256 || '').slice(0, 14)}${s.delta_base_snapshot_id ? ` · 델타 기준 ${s.delta_base_snapshot_id}` : ''} · ${s.created_at ? formatUnixLocalTime(s.created_at) : '-'}` })
        ),
        domEl('div', { className: 'toolbar-group' },
          domEl('button', { type: 'button', className: 'sm primary', disabled: isHead, text: '배포(롤백)', 'data-click': 'deploySecDbSnapshot', 'data-args': JSON.stringify([sid]) }),
          domEl('button', { type: 'button', className: 'sm', text: 'Base ZIP', 'data-click': 'quickExportSecDbSnapshot', 'data-args': JSON.stringify([sid]) })
        )
      ));
    });
    return;
  }

  // Repo Mirror Git Graph
  const snaps = Array.isArray(v.snapshots) ? v.snapshots : [];
  const pins = v.sitePins || {};
  const pinBySnap = {};
  Object.entries(pins).forEach(([site, sid]) => {
    if (!pinBySnap[sid]) pinBySnap[sid] = [];
    pinBySnap[sid].push(site);
  });
  const activeDepId = (v.activeDeployed && v.activeDeployed.snapshot_id) || '';
  const deltaZips = exportsList.filter(f => f.artifact_type === 'repo_mirror' && f.kind === 'incremental' && f.valid !== false);
  const latestSnap = snaps[0] || null;
  const liveDiff = state.mirrorGitLiveDiff || null;

  const liveStatusEl = (() => {
    if (!latestSnap) return domEl('span', { className: 'pill pill-muted', text: '기준 스냅샷 없음' });
    if (!liveDiff || liveDiff.fromId !== latestSnap.snapshot_id) {
      return domEl('span', { className: 'pill pill-muted', text: `기준 ${latestSnap.snapshot_id} 대비 [LIVE 변경분 스캔]으로 확인` });
    }
    const d = liveDiff.data || {};
    const changed = (d.changed_repos || []).length;
    const added = Number(d.added_blobs_count || 0);
    const removed = Number(d.removed_repo_paths || 0);
    if (changed === 0 && added === 0 && removed === 0) {
      return domEl('span', { className: 'pill pill-safe', text: `✓ ${latestSnap.snapshot_id} 와 동일 (Clean)` });
    }
    return domEl('span', { className: 'pill pill-important', text: `미커밋 변경 · 리포 ${changed}개 · +${added} / -${removed} RPM (${formatPlannerBytes(d.estimated_pack_bytes || 0)})` });
  })();

  wrap.appendChild(domEl('div', { style: 'display:flex;align-items:center;gap:10px;padding:8px 12px;border-bottom:1px solid var(--border);background:rgba(16,185,129,.06);' },
    makeGitRailSvg('live', false, snaps.length > 0, false),
    domEl('div', { style: 'flex:1;min-width:0;' },
      domEl('div', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;' },
        domEl('span', { className: 'pill pill-safe', text: 'WORKING TREE · 현재 NAS 미러 (LIVE)' }),
        liveStatusEl
      ),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: `경로: ${v.mirrorRoot || '-'} · 로컬 미러 리포 ${(v.localRepos || []).length}개` })
    ),
    domEl('div', { className: 'toolbar-group' },
      domEl('button', { type: 'button', className: 'sm primary', text: '스냅샷 커밋', 'data-click': 'createMirrorSnapshot' }),
      latestSnap ? domEl('button', { type: 'button', className: 'sm', text: 'LIVE Diff 보기', 'data-click': 'showMirrorGitDiff', 'data-args': JSON.stringify([latestSnap.snapshot_id, '__LIVE__']) }) : ''
    )
  ));

  if (snaps.length === 0) {
    wrap.appendChild(domEl('div', { style: 'padding:14px;text-align:center;color:var(--muted);font-size:12px;', text: '저장된 리포 스냅샷이 없습니다. 위 [스냅샷 커밋]으로 첫 베이스 스냅샷을 생성하세요.' }));
    return;
  }

  snaps.forEach((s, idx) => {
    const sid = String(s.snapshot_id || '');
    const isHead = activeDepId ? activeDepId === sid : idx === 0;
    const isBase = !s.parent_snapshot_id;
    const prevInOrder = snaps[idx + 1] ? snaps[idx + 1].snapshot_id : null;
    const isBranch = Boolean(s.parent_snapshot_id && prevInOrder && s.parent_snapshot_id !== prevInOrder);
    const pSites = pinBySnap[sid] || [];
    const matchingDeltas = deltaZips.filter(d => d.snapshot_id === sid);

    matchingDeltas.forEach(d => {
      wrap.appendChild(domEl('div', { style: 'display:flex;align-items:center;gap:10px;padding:6px 12px;border-bottom:1px dashed var(--border);background:rgba(139,92,246,.05);' },
        makeGitRailSvg('delta', true, true, false),
        domEl('div', { style: 'flex:1;min-width:0;' },
          domEl('div', { style: 'display:flex;align-items:center;gap:5px;flex-wrap:wrap;' },
            domEl('span', { className: 'pill pill-dep', text: '증분 델타 ZIP' }),
            domEl('span', { className: d.source === 'imports' ? 'pill pill-important' : 'pill pill-muted', text: d.source === 'imports' ? 'imports/' : 'exports/' }),
            d.signed ? domEl('span', { className: 'pill pill-safe', text: '서명됨' }) : '',
            domEl('span', { className: 'mono', style: 'font-size:11.5px;font-weight:600;', text: d.filename })
          ),
          domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: `${d.base_snapshot_id || '?'} → ${d.snapshot_id || '?'} · 리포 ${d.changed_repos_count || 0}개 · RPM ${Number(d.included_blobs_count || 0).toLocaleString()}개 · ${formatPlannerBytes(d.size_bytes || 0)}` })
        ),
        domEl('div', { className: 'toolbar-group' },
          d.base_snapshot_id ? domEl('button', { type: 'button', className: 'sm', text: 'Diff 보기', 'data-click': 'showMirrorGitDiff', 'data-args': JSON.stringify([d.base_snapshot_id, sid]) }) : '',
          domEl('button', { type: 'button', className: 'sm primary', text: '증분 적용', 'data-click': 'applyMirrorExportPack', 'data-args': JSON.stringify([d.filename, d.source || 'exports']) }),
          domEl('a', { className: 'sm', style: 'text-decoration:none;padding:4px 8px;border-radius:4px;', href: d.download_url || '#', download: d.filename, text: '다운로드' })
        )
      ));
    });

    const reclBytes = Number(s.reclaimable_bytes || 0);
    const uniqBlobs = Number(s.unique_blobs_count || 0);
    const reclText = uniqBlobs > 0
      ? ` · 고유 점유 ${uniqBlobs} RPM (${formatPlannerBytes(reclBytes)} 회수 가능)`
      : ' · 추가 디스크 점유 0 B (완전 공유)';

    wrap.appendChild(domEl('div', { style: 'display:flex;align-items:center;gap:10px;padding:8px 12px;border-bottom:1px solid var(--border);' },
      makeGitRailSvg(isHead ? 'head' : (isBase ? 'base' : 'commit'), true, idx < snaps.length - 1, isBranch),
      domEl('div', { style: 'flex:1;min-width:0;' },
        domEl('div', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;' },
          isHead ? domEl('span', { className: 'pill pill-safe', text: activeDepId ? 'HEAD · 현재 배포됨' : 'HEAD · 최신' }) : '',
          domEl('span', { className: isBase ? 'pill pill-muted' : 'pill pill-dep', text: isBase ? '베이스' : (isBranch ? '분기 증분' : '증분') }),
          domEl('strong', { className: 'mono', style: 'font-size:12.5px;', text: sid }),
          ...pSites.map(ps => domEl('span', { className: 'pill pill-important', text: `📌 ${ps}` })),
          s.label ? domEl('span', { style: 'font-size:11.5px;color:var(--muted);', text: s.label }) : ''
        ),
        domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: `리포 ${s.repo_count || 0}개 · RPM ${(s.total_unique_blobs || 0).toLocaleString()}개 (${formatPlannerBytes(s.total_blob_bytes || 0)})${reclText}${s.parent_snapshot_id ? ` · 부모 ${s.parent_snapshot_id}` : ''} · ${s.created_at ? formatUnixLocalTime(s.created_at) : '-'}` })
      ),
      domEl('div', { className: 'toolbar-group' },
        domEl('button', { type: 'button', className: 'sm primary', text: '배포(롤백)', 'data-click': 'deployMirrorSnapshot', 'data-args': JSON.stringify([sid]) }),
        s.parent_snapshot_id ? domEl('button', { type: 'button', className: 'sm', text: '부모 Diff', 'data-click': 'showMirrorGitDiff', 'data-args': JSON.stringify([s.parent_snapshot_id, sid]) }) : '',
        domEl('button', { type: 'button', className: 'sm', text: 'LIVE Diff', 'data-click': 'showMirrorGitDiff', 'data-args': JSON.stringify([sid, '__LIVE__']) })
      )
    ));
  });
}

async function scanMirrorGitLiveDiff() {
  const snaps = (state.mirrorVault && state.mirrorVault.snapshots) || [];
  if (snaps.length === 0) {
    notify('비교할 기준 스냅샷이 없습니다. 먼저 스냅샷을 생성하세요.');
    return;
  }
  const latestId = snaps[0].snapshot_id;
  await showMirrorGitDiff(latestId, '__LIVE__', true);
}

async function showMirrorGitDiff(fromId, toId, updateLiveCache) {
  const box = byId('mirrorGitDiffBox');
  const titleEl = byId('mirrorGitDiffTitle');
  const statsEl = byId('mirrorGitDiffStats');
  const bodyEl = byId('mirrorGitDiffBody');
  if (!box || !bodyEl) return;
  box.hidden = false;
  const toLabel = toId === '__LIVE__' ? '현재 NAS 미러(LIVE)' : toId;
  if (titleEl) titleEl.textContent = `Git Diff: ${fromId || '(없음)'} → ${toLabel}`;
  if (statsEl) statsEl.textContent = '변경분 계산 중...';
  bodyEl.textContent = '리포지터리별 추가(+)·제거(-) RPM 목록을 계산하고 있습니다...';

  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/diff', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from_snapshot_id: fromId || null,
      to_snapshot_id: toId || '__LIVE__',
      include_packages: true,
      max_pkg_per_repo: 120
    })
  });
  if (!res) return;
  const d = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (statsEl) statsEl.textContent = '실패';
    bodyEl.textContent = 'Diff 계산 실패: ' + (d.error || res.status);
    return;
  }
  if (updateLiveCache || toId === '__LIVE__') {
    state.mirrorGitLiveDiff = { fromId, data: d };
    renderMirrorGitGraph();
  }

  const repoDiffs = Array.isArray(d.repo_diffs) ? d.repo_diffs : [];
  const totalAdded = Number(d.added_blobs_count || 0);
  const totalRemoved = Number(d.removed_repo_paths || 0);
  if (statsEl) {
    statsEl.textContent = `변경 리포 ${repoDiffs.length}개 · +${totalAdded} RPM (${formatPlannerBytes(d.added_blob_bytes || 0)}) · -${totalRemoved} RPM · 예상 증분 ${formatPlannerBytes(d.estimated_pack_bytes || 0)}`;
    statsEl.className = (repoDiffs.length === 0 && totalAdded === 0 && totalRemoved === 0) ? 'pill pill-safe' : 'pill pill-dep';
  }
  bodyEl.textContent = '';
  if (repoDiffs.length === 0) {
    bodyEl.appendChild(domEl('div', { style: 'padding:12px;text-align:center;color:var(--muted);', text: '두 상태 간 변경된 리포지터리나 RPM 패키지가 없습니다 (100% 동일).' }));
    return;
  }

  repoDiffs.forEach(rd => {
    const plusN = Number(rd.added_count || 0);
    const minusN = Number(rd.removed_count || 0);
    const tot = Math.max(1, plusN + minusN);
    const plusBars = '+'.repeat(Math.min(16, Math.round((plusN / tot) * 16)));
    const minusBars = '-'.repeat(Math.min(16, Math.round((minusN / tot) * 16)));

    const det = domEl('details', { style: 'border-bottom:1px solid var(--border);padding:5px 0;' });
    const sum = domEl('summary', { style: 'cursor:pointer;display:flex;justify-content:space-between;align-items:center;gap:8px;list-style:none;' },
      domEl('div', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;' },
        domEl('strong', { className: 'mono', text: rd.repo_id }),
        plusN > 0 ? domEl('span', { className: 'pill pill-safe', text: `+${plusN} (${formatPlannerBytes(rd.added_bytes || 0)})` }) : '',
        minusN > 0 ? domEl('span', { className: 'pill pill-critical', text: `-${minusN} (${formatPlannerBytes(rd.removed_bytes || 0)})` }) : '',
        (plusN === 0 && minusN === 0 && rd.repodata_changed) ? domEl('span', { className: 'pill pill-muted', text: 'repodata 메타만 갱신' }) : ''
      ),
      domEl('span', { className: 'mono', style: 'font-size:11px;' },
        domEl('span', { style: 'color:#16a34a;font-weight:700;', text: plusBars }),
        domEl('span', { style: 'color:#dc2626;font-weight:700;', text: minusBars })
      )
    );
    det.appendChild(sum);

    const list = domEl('div', { className: 'mono', style: 'padding:6px 0 4px 12px;font-size:11px;line-height:1.5;' });
    (rd.added_packages || []).forEach(p => {
      list.appendChild(domEl('div', { style: 'color:#16a34a;', text: `+ ${p}` }));
    });
    if (plusN > (rd.added_packages || []).length) {
      list.appendChild(domEl('div', { style: 'color:var(--muted);', text: `  ... 추가 RPM ${plusN - (rd.added_packages || []).length}건 더 있음` }));
    }
    (rd.removed_packages || []).forEach(p => {
      list.appendChild(domEl('div', { style: 'color:#dc2626;', text: `- ${p}` }));
    });
    if (minusN > (rd.removed_packages || []).length) {
      list.appendChild(domEl('div', { style: 'color:var(--muted);', text: `  ... 제거 RPM ${minusN - (rd.removed_packages || []).length}건 더 있음` }));
    }
    if ((rd.added_packages || []).length === 0 && (rd.removed_packages || []).length === 0) {
      list.appendChild(domEl('div', { style: 'color:var(--muted);', text: '(패키지 변동 없음 — repodata/repomd.xml 갱신)' }));
    }
    det.appendChild(list);
    bodyEl.appendChild(det);
  });
}

function closeMirrorGitDiff() {
  const box = byId('mirrorGitDiffBox');
  if (box) box.hidden = true;
}

async function pruneOldMirrorSnapshots() {
  const keepStr = prompt('최근 몇 개의 리포 스냅샷을 유지할까요?\n(사이트에 고정된 스냅샷과 현재 배포된 스냅샷은 항상 보호됩니다)', '5');
  if (keepStr === null) return;
  const keep = Math.max(1, parseInt(keepStr, 10) || 5);
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/snapshots/prune', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ keep_latest: keep, run_gc: true })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) { notify('보존 정책 정리 실패: ' + (out.error || res.status)); return; }
  const delCnt = (out.deleted_snapshots || []).length;
  notify(`스냅샷 보존 정책 정리 완료: 유지 ${(out.kept_snapshots || []).length}개 · 삭제 ${delCnt}개 · 회수된 구버전 RPM 블롭 ${out.gc_removed_blobs || 0}개`);
  await loadMirrorVault();
}

async function cleanupMirrorStaleParts() {
  if (!confirm('중단된 미완료 .zip.part 임시 파일을 모두 삭제해 NAS 공간을 회수할까요?')) return;
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/exports/cleanup-parts', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}'
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) { notify('임시 파일 정리 실패: ' + (out.error || res.status)); return; }
  notify(`미완료 임시 파일 ${(out.removed || []).length}개 정리 완료 (${formatPlannerBytes(out.freed_bytes || 0)} 회수)`);
  await loadMirrorVault();
}

function setMirrorVaultTab(tab) {
  state.mirrorVault = Object.assign(state.mirrorVault || {}, { tab: tab || 'exports' });
  const insp = byId('vaultInspectBox');
  if (insp) insp.hidden = true;
  renderMirrorVault();
}

function renderMirrorVault() {
  const v = state.mirrorVault || {};
  const tab = v.tab || 'exports';
  const exportsList = Array.isArray(v.exports) ? v.exports : [];
  const repoSnaps = Array.isArray(v.snapshots) ? v.snapshots : [];
  const secSnaps = Array.isArray(v.secdbSnapshots) ? v.secdbSnapshots : [];
  const localRepos = Array.isArray(v.localRepos) ? v.localRepos : [];
  const pins = v.sitePins || {};
  const activeSecDbPath = String(v.activeSecDbPath || '');

  const cExp = byId('vaultCountExports'); if (cExp) cExp.textContent = String(exportsList.length);
  const cRs = byId('vaultCountRepoSnaps'); if (cRs) cRs.textContent = String(repoSnaps.length);
  const cSs = byId('vaultCountSecDbSnaps'); if (cSs) cSs.textContent = String(secSnaps.length);
  const cLr = byId('vaultCountLocalRepos'); if (cLr) cLr.textContent = String(localRepos.length);

  const totalZipBytes = exportsList.reduce((acc, x) => acc + Number(x.size_bytes || 0), 0);
  const badge = byId('mirrorVaultSummaryBadge');
  if (badge) {
    badge.textContent = `ZIP ${exportsList.length}개 (${formatPlannerBytes(totalZipBytes)}) · 스냅샷 ${repoSnaps.length + secSnaps.length}개 · 로컬 리포 ${localRepos.length}개`;
    badge.className = 'pill pill-safe';
  }

  const tabs = [
    ['exports', 'vaultTabExportsBtn', 'vaultExportsWrap'],
    ['repo_snaps', 'vaultTabRepoSnapsBtn', 'vaultRepoSnapsWrap'],
    ['secdb_snaps', 'vaultTabSecDbSnapsBtn', 'vaultSecDbSnapsWrap'],
    ['local_repos', 'vaultTabLocalReposBtn', 'vaultLocalReposWrap']
  ];
  tabs.forEach(([k, btnId, wrapId]) => {
    const btn = byId(btnId);
    const wrap = byId(wrapId);
    if (btn) btn.className = tab === k ? 'sm primary' : 'sm';
    if (wrap) wrap.hidden = tab !== k;
  });
  const tf = byId('vaultTypeFilter');
  if (tf) tf.hidden = tab !== 'exports';
  const gcBtn = byId('vaultGcPoolBtn');
  if (gcBtn) gcBtn.hidden = tab !== 'local_repos';

  const q = (byId('vaultSearchInput')?.value || '').trim().toLowerCase();
  const typeFilter = byId('vaultTypeFilter')?.value || 'all';

  // 1. Exported & drop-in ZIP images
  const hintEl = byId('vaultDropinHint');
  if (hintEl) {
    const impDir = v.importsDir || (v.mirrorRoot ? `${v.mirrorRoot}/imports` : '');
    const expDir = v.exportsDir || (v.mirrorRoot ? `${v.mirrorRoot}/exports` : '');
    hintEl.textContent = impDir
      ? `드롭인 자동 인식 폴더: ${impDir} (외부 반입용) · ${expDir} (반출 생성용) — 어떤 파일명의 .zip이든 복사해 넣으면 PACK_MANIFEST.json으로 베이스/증분 및 리포/Sec-DB를 자동 판별합니다.`
      : '드롭인 폴더에 .zip 파일을 복사해 넣으면 베이스/증분 및 서명을 자동 인식합니다.';
  }
  const expBody = byId('vaultExportsBody');
  if (expBody) {
    expBody.textContent = '';
    const filtered = exportsList.filter(f => {
      const fn = String(f.filename || '');
      const meta = describeZipPack(f);
      if (typeFilter !== 'all' && meta.artifactType !== typeFilter) return false;
      if (q && !fn.toLowerCase().includes(q)
        && !meta.artifactType.toLowerCase().includes(q)
        && !meta.label.toLowerCase().includes(q)
        && !String(f.snapshot_id || '').toLowerCase().includes(q)
        && !String(f.base_snapshot_id || '').toLowerCase().includes(q)) return false;
      return true;
    });
    if (filtered.length === 0) {
      const tr = domEl('tr');
      const td = domEl('td', { style: 'text-align:center;color:var(--muted);padding:16px;', text: '표시할 반출·드롭인 ZIP 이미지가 없습니다.' });
      td.colSpan = 5; tr.appendChild(td); expBody.appendChild(tr);
    } else {
      filtered.forEach(f => {
        const fn = String(f.filename || '');
        const src = String(f.source || 'exports');
        const meta = describeZipPack(f);
        const typeCell = domEl('td', {},
          domEl('div', { style: 'display:flex;gap:4px;flex-wrap:wrap;align-items:center;' },
            domEl('span', { className: meta.pillCls, text: meta.label }),
            domEl('span', { className: src === 'imports' ? 'pill pill-important' : 'pill pill-muted', text: src === 'imports' ? '드롭인(imports)' : '반출(exports)' }),
            f.signed ? domEl('span', { className: 'pill pill-safe', text: '서명됨' }) : ''
          )
        );
        const nameCell = domEl('td', {},
          domEl('div', { className: 'mono', style: 'font-weight:600;', text: fn }),
          meta.chainText ? domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: meta.chainText }) : ''
        );
        const sizeCell = domEl('td', {},
          domEl('div', { className: 'mono', text: formatPlannerBytes(f.size_bytes || 0) }),
          meta.detailText ? domEl('div', { style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: meta.detailText }) : ''
        );
        const tr = domEl('tr', {},
          typeCell,
          nameCell,
          sizeCell,
          domEl('td', { className: 'mono', text: f.modified_at ? formatUnixLocalTime(f.modified_at) : '-' }),
          domEl('td', {},
            domEl('div', { className: 'toolbar-group' },
              domEl('a', { className: 'sm primary', style: 'text-decoration:none;padding:4px 9px;border-radius:4px;', href: f.download_url || '#', download: fn, text: '다운로드' }),
              meta.canApply ? domEl('button', { type: 'button', className: 'sm', text: meta.isIncremental ? '증분 적용' : '적용(반입)', title: '이 Base 또는 증분 ZIP을 현재 로컬 미러/Sec-DB에 바로 적용해 검증합니다', 'data-click': 'applyMirrorExportPack', 'data-args': JSON.stringify([fn, src]) }) : '',
              domEl('button', { type: 'button', className: 'sm danger', text: '삭제', 'data-click': 'deleteMirrorExportPack', 'data-args': JSON.stringify([fn, src]) })
            )
          )
        );
        expBody.appendChild(tr);
      });
    }
  }

  // 2. Repo snapshots
  const rsBody = byId('vaultRepoSnapsBody');
  if (rsBody) {
    rsBody.textContent = '';
    const pinBySnap = {};
    Object.entries(pins).forEach(([site, sid]) => {
      if (!pinBySnap[sid]) pinBySnap[sid] = [];
      pinBySnap[sid].push(site);
    });
    const filtered = repoSnaps.filter(s => {
      if (!q) return true;
      return String(s.snapshot_id || '').toLowerCase().includes(q)
        || String(s.label || '').toLowerCase().includes(q)
        || (s.repos || []).some(r => String(r).toLowerCase().includes(q));
    });
    if (filtered.length === 0) {
      const tr = domEl('tr');
      const td = domEl('td', { style: 'text-align:center;color:var(--muted);padding:16px;', text: '보관된 리포 스냅샷이 없습니다.' });
      td.colSpan = 6; tr.appendChild(td); rsBody.appendChild(tr);
    } else {
      const activeDepId = (v.activeDeployed && v.activeDeployed.snapshot_id) || '';
      filtered.forEach(s => {
        const sid = String(s.snapshot_id || '');
        const pSites = pinBySnap[sid] || [];
        const isDeployed = activeDepId && activeDepId === sid;
        const shaCell = domEl('td');
        shaCell.appendChild(domEl('div', { className: 'mono', style: 'font-size:11px;', text: String(s.canonical_state_sha256 || s.manifest_sha256 || '-').slice(0, 16) }));
        if (isDeployed) {
          shaCell.appendChild(domEl('span', { className: 'pill pill-safe', style: 'margin-top:3px;margin-right:4px;', text: '현재 배포됨' }));
        }
        if (pSites.length > 0) {
          shaCell.appendChild(domEl('span', { className: 'pill pill-dep', style: 'margin-top:3px;', text: `고정: ${pSites.join(', ')}` }));
        }
        const tr = domEl('tr', {},
          domEl('td', {},
            domEl('div', { style: 'display:flex;align-items:center;gap:5px;flex-wrap:wrap;' },
              domEl('span', { className: s.parent_snapshot_id ? 'pill pill-dep' : 'pill pill-safe', text: s.parent_snapshot_id ? '증분' : '베이스' }),
              domEl('strong', { className: 'mono', text: sid })
            ),
            s.parent_snapshot_id ? domEl('div', { className: 'mono', style: 'font-size:10.5px;color:var(--muted);margin-top:2px;', text: `기준(부모): ${s.parent_snapshot_id}` }) : '',
            s.label ? domEl('div', { style: 'font-size:11px;color:var(--muted);', text: s.label }) : ''
          ),
          domEl('td', { text: `리포 ${s.repo_count || 0}개 · RPM ${(s.total_unique_blobs || 0).toLocaleString()}개` }),
          domEl('td', {},
            domEl('div', { className: 'mono', text: formatPlannerBytes(s.total_blob_bytes || 0) }),
            Number(s.unique_blobs_count || 0) > 0
              ? domEl('div', { style: 'font-size:10.5px;color:var(--muted);', text: `고유 점유 ${formatPlannerBytes(s.reclaimable_bytes || 0)} (${s.unique_blobs_count}개)` })
              : domEl('div', { style: 'font-size:10.5px;color:var(--muted);', text: '추가 점유 0 B' })
          ),
          shaCell,
          domEl('td', { className: 'mono', text: s.created_at ? formatUnixLocalTime(s.created_at) : '-' }),
          domEl('td', {},
            domEl('div', { className: 'toolbar-group' },
              domEl('button', { type: 'button', className: 'sm primary', text: '배포(롤백)', title: '로컬 미러 저장소를 이 스냅샷 상태로 복원·배포하고 SHA-256 동일성을 검증합니다', 'data-click': 'deployMirrorSnapshot', 'data-args': JSON.stringify([sid]) }),
              domEl('button', { type: 'button', className: 'sm', text: '상세', 'data-click': 'inspectMirrorSnapshot', 'data-args': JSON.stringify([sid]) }),
              domEl('button', { type: 'button', className: 'sm', text: 'Base ZIP', 'data-click': 'quickExportMirrorSnapshot', 'data-args': JSON.stringify([sid]) }),
              domEl('button', { type: 'button', className: 'sm danger', text: '삭제', 'data-click': 'deleteMirrorSnapshot', 'data-args': JSON.stringify([sid, pSites.length > 0]) })
            )
          )
        );
        rsBody.appendChild(tr);
      });
    }
  }

  // 3. Sec-DB snapshots
  const ssBody = byId('vaultSecDbSnapsBody');
  if (ssBody) {
    ssBody.textContent = '';
    const filtered = secSnaps.filter(s => {
      if (!q) return true;
      return String(s.snapshot_id || '').toLowerCase().includes(q)
        || String(s.label || '').toLowerCase().includes(q);
    });
    if (filtered.length === 0) {
      const tr = domEl('tr');
      const td = domEl('td', { style: 'text-align:center;color:var(--muted);padding:16px;', text: '보관된 Sec-DB 스냅샷이 없습니다.' });
      td.colSpan = 6; tr.appendChild(td); ssBody.appendChild(tr);
    } else {
      filtered.forEach(s => {
        const sid = String(s.snapshot_id || '');
        const isActive = activeSecDbPath.includes(sid);
        const isDeltaSec = s.storage_kind === 'delta';
        const storedSec = Number(s.stored_bytes || s.zst_size || 0);
        const tr = domEl('tr', {},
          domEl('td', {},
            domEl('div', { style: 'display:flex;align-items:center;gap:5px;flex-wrap:wrap;' },
              domEl('span', { className: isDeltaSec ? 'pill pill-dep' : 'pill pill-muted', text: isDeltaSec ? '가상 델타' : '전체' }),
              domEl('strong', { className: 'mono', text: sid })
            ),
            s.delta_base_snapshot_id ? domEl('div', { className: 'mono', style: 'font-size:10.5px;color:var(--muted);margin-top:2px;', text: `델타 기준: ${s.delta_base_snapshot_id}` }) : '',
            s.label ? domEl('div', { style: 'font-size:11px;color:var(--muted);', text: s.label }) : ''
          ),
          domEl('td', { className: 'mono', text: isDeltaSec ? `${formatPlannerBytes(storedSec)} 델타 / 원본 ${formatPlannerBytes(s.raw_sqlite_size || 0)}` : `${formatPlannerBytes(s.raw_sqlite_size || 0)} / ${formatPlannerBytes(s.zst_size || 0)} zst` }),
          domEl('td', { className: 'mono', style: 'font-size:11px;', text: String(s.raw_sqlite_sha256 || '-').slice(0, 16) }),
          domEl('td', {}, domEl('span', { className: isActive ? 'pill pill-safe' : 'pill pill-muted', text: isActive ? '현재 활성 DB' : '보관 중' })),
          domEl('td', { className: 'mono', text: s.created_at ? formatUnixLocalTime(s.created_at) : '-' }),
          domEl('td', {},
            domEl('div', { className: 'toolbar-group' },
              domEl('button', { type: 'button', className: 'sm primary', text: '배포(롤백)', disabled: isActive, title: '이 Sec-DB 스냅샷으로 즉시 전환(롤백)하고 전사 인벤토리를 재스캔합니다', 'data-click': 'deploySecDbSnapshot', 'data-args': JSON.stringify([sid]) }),
              domEl('button', { type: 'button', className: 'sm', text: 'Base ZIP', 'data-click': 'quickExportSecDbSnapshot', 'data-args': JSON.stringify([sid]) }),
              domEl('button', { type: 'button', className: 'sm danger', text: '삭제', disabled: isActive, 'data-click': 'deleteSecDbSnapshot', 'data-args': JSON.stringify([sid]) })
            )
          )
        );
        ssBody.appendChild(tr);
      });
    }
  }

  // 4. Local NAS mirrored repos
  const lrBody = byId('vaultLocalReposBody');
  if (lrBody) {
    lrBody.textContent = '';
    const filtered = localRepos.filter(r => !q || String(r.repo_id || '').toLowerCase().includes(q));
    if (filtered.length === 0) {
      const tr = domEl('tr');
      const td = domEl('td', { style: 'text-align:center;color:var(--muted);padding:16px;', text: 'NAS에 저장된 로컬 미러 리포지터리가 없습니다.' });
      td.colSpan = 5; tr.appendChild(td); lrBody.appendChild(tr);
    } else {
      filtered.forEach(r => {
        const rid = String(r.repo_id || '');
        const tr = domEl('tr', {},
          domEl('td', {},
            domEl('strong', { className: 'mono', text: rid }),
            !r.has_repodata ? domEl('span', { className: 'pill pill-important', style: 'margin-left:6px;', text: 'repodata 없음' }) : ''
          ),
          domEl('td', { className: 'mono', text: `${Number(r.rpm_count || 0).toLocaleString()}개` }),
          domEl('td', { className: 'mono', text: formatPlannerBytes(r.total_bytes || 0) }),
          domEl('td', {},
            domEl('div', { className: 'mono', style: 'font-size:11px;', text: r.published_at || '-' }),
            r.upstream_repomd_sha256 ? domEl('div', { className: 'mono', style: 'font-size:10.5px;color:var(--muted);', text: `repomd ${String(r.upstream_repomd_sha256).slice(0, 14)}` }) : ''
          ),
          domEl('td', {},
            domEl('div', { className: 'toolbar-group' },
              domEl('button', { type: 'button', className: 'sm primary', text: '단일 스냅샷', 'data-click': 'quickSnapshotLocalRepo', 'data-args': JSON.stringify([rid]) }),
              domEl('button', { type: 'button', className: 'sm danger', text: '로컬 미러 삭제', 'data-click': 'deleteLocalMirrorRepo', 'data-args': JSON.stringify([rid]) })
            )
          )
        );
        lrBody.appendChild(tr);
      });
    }
  }
}

async function deployMirrorSnapshot(snapId) {
  if (!confirm(`로컬 NAS 미러를 스냅샷 [${snapId}] 상태로 배포(롤백)할까요?\n(배포 후 해당 스냅샷 기준의 증분 ZIP을 바로 적용해 테스트할 수 있습니다)`)) return;
  const st = byId('mirrorImportStatus');
  if (st) st.textContent = `스냅샷 [${snapId}] 배포(롤백) 진행 중...`;
  renderProgressBox('mirrorImport', {
    label: `리포 스냅샷 [${snapId}] 배포(롤백) 중...`,
    percent: 5, state: 'active', detail: 'CAS 블롭 및 repodata 복원 중', timeText: '0s'
  });
  const res = await maintenanceFetch('superadmin', `/api/v1/mirror-ops/snapshots/${encodeURIComponent(snapId)}/deploy?async=1`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ prune_removed: true })
  });
  if (!res) return;
  let out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = '스냅샷 배포(롤백) 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    renderProgressBox('mirrorImport', { label: '스냅샷 배포 실패', percent: 100, state: 'failed', detail: out.error || String(res.status), timeText: '' });
    notify(msg);
    return;
  }
  if (out.async && out.job_id) {
    try { out = await pollMirrorPackJob(out.job_id, 'mirrorImport'); }
    catch (err) {
      const msg = '스냅샷 배포(롤백) 실패: ' + (err.message || err);
      if (st) st.textContent = msg;
      notify(msg);
      return;
    }
  }
  const shaShort = String(out.canonical_state_sha256 || '').slice(0, 12);
  const msg = `스냅샷 [${snapId}] 배포(롤백) 완료: 리포 ${(out.repos_deployed || []).length}개 · RPM ${out.rpms_linked || 0}개 · 구버전 정리 ${out.removed_files_pruned || 0}개 · SHA-256 100% 검증 (${shaShort})`;
  if (st) st.textContent = msg;
  notify(msg);
  await Promise.all([loadMirrorVault(), loadRepoSources().catch(() => {})]);
}

async function deploySecDbSnapshot(snapId) {
  if (!confirm(`보안 데이터베이스를 Sec-DB 스냅샷 [${snapId}]으로 즉시 전환(롤백)하고 전사 인벤토리를 재스캔할까요?`)) return;
  const st = byId('mirrorImportStatus');
  if (st) st.textContent = `Sec-DB 스냅샷 [${snapId}] 전환 및 전사 재스캔 중...`;
  const res = await maintenanceFetch('superadmin', `/api/v1/mirror-ops/secdb/snapshots/${encodeURIComponent(snapId)}/deploy`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}'
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = 'Sec-DB 스냅샷 배포 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    notify(msg);
    return;
  }
  const msg = `Sec-DB 스냅샷 [${snapId}] 배포 완료 (${out.version || '-'})${formatRescanSuffix(out)}`;
  if (st) st.textContent = msg;
  notify(msg);
  await Promise.all([loadMirrorVault(), refreshAllSecurityViewsAfterSecDb()]);
}

async function applyMirrorExportPack(filename, source) {
  const requireSig = Boolean(byId('mirrorImportRequireSig')?.checked);
  const prune = Boolean(byId('mirrorImportPrune')?.checked);
  const srcLabel = source === 'imports' ? '드롭인(imports)' : '반출(exports)';
  if (!confirm(`${srcLabel} ZIP 이미지 [${filename}]을(를) 현재 서버에 바로 적용(반입)할까요?\n(매니페스트로 베이스/증분 및 리포/Sec-DB를 자동 판별하여 검증 후 적용합니다)`)) return;
  const st = byId('mirrorImportStatus');
  if (st) st.textContent = `ZIP [${filename}] 검증 및 적용 중...`;
  renderProgressBox('mirrorImport', {
    label: `ZIP [${filename}] 무결성 검증 · 적용 시작...`,
    percent: 5, state: 'active', detail: '매니페스트 판별 및 서명 검증 중', timeText: '0s'
  });
  const qs = source ? `async=1&source=${encodeURIComponent(source)}` : 'async=1';
  const res = await maintenanceFetch('superadmin', `/api/v1/mirror-ops/exports/${encodeURIComponent(filename)}/apply?${qs}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ require_signature: requireSig, prune_removed: prune })
  });
  if (!res) return;
  let out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = 'ZIP 적용 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    renderProgressBox('mirrorImport', { label: 'ZIP 적용 실패', percent: 100, state: 'failed', detail: out.error || String(res.status), timeText: '' });
    notify(msg);
    return;
  }
  if (out.async && out.job_id) {
    try { out = await pollMirrorPackJob(out.job_id, 'mirrorImport'); }
    catch (err) {
      const msg = 'ZIP 적용 실패: ' + (err.message || err);
      if (st) st.textContent = msg;
      notify(msg);
      return;
    }
  }
  const msg = formatAirgapImportSummary(out);
  if (st) st.textContent = msg;
  notify(msg);
  await Promise.all([loadMirrorVault(), loadRepoSources().catch(() => {}), refreshAllSecurityViewsAfterSecDb()]);
}

async function deleteMirrorExportPack(filename, source) {
  if (!confirm(`ZIP 이미지 [${filename}]을(를) 영구 삭제할까요?`)) return;
  const qs = source ? `?source=${encodeURIComponent(source)}` : '';
  const res = await maintenanceFetch('superadmin', `/api/v1/mirror-ops/exports/${encodeURIComponent(filename)}${qs}`, { method: 'DELETE' });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) { notify('ZIP 삭제 실패: ' + (out.error || res.status)); return; }
  notify(`ZIP 이미지 삭제 완료: ${filename} (${formatPlannerBytes(out.freed_bytes || 0)} 회수)`);
  await loadMirrorVault();
}

async function inspectMirrorSnapshot(snapId) {
  const box = byId('vaultInspectBox');
  const res = await maintenanceFetch('superadmin', `/api/v1/mirror-ops/snapshots/${encodeURIComponent(snapId)}`, { cache: 'no-store' });
  if (!res || !res.ok) { notify('스냅샷 상세 조회 실패'); return; }
  const snap = await res.json().catch(() => ({}));
  if (box) {
    box.hidden = false;
    const repos = Object.entries(snap.repos || {}).map(([k, v]) => `  - ${k}: RPM ${Object.keys(v.packages || {}).length}개, repodata ${Object.keys(v.repodata || {}).length}개`);
    box.textContent = [
      `[스냅샷 상세] ${snap.snapshot_id} (${snap.label || '설명 없음'})`,
      `생성 시각: ${snap.created_at ? formatUnixLocalTime(snap.created_at) : '-'} | 부모: ${snap.parent_snapshot_id || '(없음)'}`,
      `고유 RPM 블롭: ${snap.total_unique_blobs}개 (${formatPlannerBytes(snap.total_blob_bytes || 0)})`,
      `동일성 SHA-256: ${snap.canonical_state_sha256 || snap.manifest_sha256 || '-'}`,
      `포함 리포 (${repos.length}개):`,
      ...repos
    ].join('\n');
  }
}

async function quickExportMirrorSnapshot(snapId) {
  const fromSel = byId('mirrorExportFromSelect');
  const toSel = byId('mirrorExportToSelect');
  if (fromSel) fromSel.value = '';
  if (toSel) toSel.value = snapId;
  await exportMirrorPackZip();
  await loadMirrorVault();
}

async function deleteMirrorSnapshot(snapId, isPinned) {
  const msg = isPinned
    ? `리포 스냅샷 [${snapId}]은(는) 사이트 기준점으로 고정되어 있습니다. 고정 해제 후 삭제할까요?`
    : `리포 스냅샷 [${snapId}]을(를) 삭제할까요? (기존 RPM 파일은 유지됩니다)`;
  if (!confirm(msg)) return;
  const qs = isPinned ? '?force=1' : '';
  const res = await maintenanceFetch('superadmin', `/api/v1/mirror-ops/snapshots/${encodeURIComponent(snapId)}${qs}`, { method: 'DELETE' });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) { notify('스냅샷 삭제 실패: ' + (out.error || res.status)); return; }
  notify(`리포 스냅샷 삭제 완료: ${snapId}`);
  await loadMirrorVault();
}

async function quickExportSecDbSnapshot(snapId) {
  const fromSel = byId('secdbExportFromSelect');
  const toSel = byId('secdbExportToSelect');
  if (fromSel) fromSel.value = '';
  if (toSel) toSel.value = snapId;
  await exportSecDbPackZip();
  await loadMirrorVault();
}

async function deleteSecDbSnapshot(snapId) {
  if (!confirm(`Sec-DB 스냅샷 [${snapId}]을(를) 영구 삭제할까요?`)) return;
  const res = await maintenanceFetch('superadmin', `/api/v1/mirror-ops/secdb/snapshots/${encodeURIComponent(snapId)}`, { method: 'DELETE' });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) { notify('Sec-DB 스냅샷 삭제 실패: ' + (out.error || res.status)); return; }
  notify(`Sec-DB 스냅샷 삭제 완료: ${snapId} (${formatPlannerBytes(out.freed_bytes || 0)} 회수)`);
  await loadMirrorVault();
}

async function quickSnapshotLocalRepo(repoId) {
  const lbl = byId('mirrorSnapLabelInput');
  const reposIn = byId('mirrorSnapReposInput');
  if (lbl) lbl.value = `single-${repoId}`;
  if (reposIn) reposIn.value = repoId;
  await createMirrorSnapshot();
  await loadMirrorVault();
}

async function deleteLocalMirrorRepo(repoId) {
  if (!confirm(`NAS 로컬 미러 리포지터리 [${repoId}]의 미러링된 디렉터리를 삭제할까요?\n(미사용 RPM 블롭 공간 회수는 삭제 후 [미사용 CAS 풀 정리(GC)]로 실행하세요)`)) return;
  const res = await maintenanceFetch('superadmin', `/api/v1/mirror-ops/local-repos/${encodeURIComponent(repoId)}`, { method: 'DELETE' });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) { notify('로컬 미러 삭제 실패: ' + (out.error || res.status)); return; }
  notify(`로컬 NAS 미러 리포지터리 삭제 완료: ${repoId}`);
  await loadMirrorVault();
}

async function gcLocalMirrorPool() {
  if (!confirm('어떤 로컬 미러 리포지터리에서도 참조하지 않는 미사용 RPM 블롭을 CAS 풀에서 삭제할까요?')) return;
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/local-repos/gc', { method: 'POST' });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) { notify('CAS 풀 정리 실패: ' + (out.error || res.status)); return; }
  notify(`CAS 풀 정리 완료: 미사용 RPM 블롭 ${out.removed_blobs || 0}개 삭제됨`);
  await loadMirrorVault();
}

async function createMirrorSnapshot() {
  const label = (byId('mirrorSnapLabelInput')?.value || '').trim();
  const reposRaw = (byId('mirrorSnapReposInput')?.value || '').trim();
  const repos = reposRaw ? reposRaw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean) : [];
  const includeKeys = Boolean(byId('mirrorSnapIncludeKeys')?.checked);
  const includeFeeds = Boolean(byId('mirrorSnapIncludeFeeds')?.checked);
  const includeRuntimes = Boolean(byId('mirrorSnapIncludeRuntimes')?.checked);
  const st = byId('mirrorExportStatus');
  if (st) st.textContent = '현재 미러 스냅샷 매니페스트 생성 중...';
  renderProgressBox('mirrorExport', { label: '미러 리포 스냅샷 스캔 시작...', percent: 3, state: 'active', detail: '스냅샷 매니페스트 구성 중', timeText: '0s' });
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/snapshots?async=1', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      label,
      repos,
      include_keys: includeKeys,
      include_security_feeds: includeFeeds,
      include_runtimes: includeRuntimes
    })
  });
  if (!res) return;
  let out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = '스냅샷 생성 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    renderProgressBox('mirrorExport', { label: '스냅샷 생성 실패', percent: 100, state: 'failed', detail: out.error || String(res.status), timeText: '' });
    notify(msg);
    return;
  }
  if (out.async && out.job_id) {
    try { out = await pollMirrorPackJob(out.job_id, 'mirrorExport'); }
    catch (err) {
      const msg = '스냅샷 생성 실패: ' + (err.message || err);
      if (st) st.textContent = msg;
      notify(msg);
      return;
    }
  }
  const msg = `스냅샷 생성 완료: ${out.snapshot_id} (리포 ${out.repo_count}개 · 고유 RPM ${out.total_unique_blobs}개 · ${formatPlannerBytes(out.total_blob_bytes || 0)})`;
  if (st) st.textContent = msg;
  notify(msg);
  await loadMirrorSnapshots();
}

async function previewMirrorSnapshotDiff() {
  const fromId = (byId('mirrorExportFromSelect')?.value || '').trim() || null;
  const toId = (byId('mirrorExportToSelect')?.value || '__LIVE__').trim() || '__LIVE__';
  const reposRaw = (byId('mirrorSnapReposInput')?.value || '').trim();
  const repos = reposRaw ? reposRaw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean) : [];
  const st = byId('mirrorExportStatus');
  if (st) st.textContent = toId === '__LIVE__' ? '기준 스냅샷 대비 현재 NAS 미러 변경분 스캔 중...' : '스냅샷 간 차분 계산 중...';
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/diff', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ from_snapshot_id: fromId, to_snapshot_id: toId, repos })
  });
  if (!res) return;
  const d = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = '차분 계산 실패: ' + (d.error || res.status);
    if (st) st.textContent = msg;
    notify(msg);
    return;
  }
  const targetLabel = d.target_snapshot_id === 'LIVE' ? '현재 NAS 미러' : d.target_snapshot_id;
  const kindLabel = d.kind === 'incremental' ? `증분 (${d.base_snapshot_id} → ${targetLabel})` : `베이스 (${targetLabel})`;
  const noChange = d.kind === 'incremental' && (d.changed_repos || []).length === 0 && Number(d.added_blobs_count || 0) === 0 && Number(d.changed_extra_files || 0) === 0;
  const msg = noChange
    ? `[미리보기 · ${kindLabel}] 기준 스냅샷 이후 변경된 리포·RPM이 없습니다 (신규 변경 0건).`
    : `[미리보기 · ${kindLabel}] 변경 리포 ${(d.changed_repos || []).length}개 · 포함될 신규 RPM ${d.added_blobs_count}개 (${formatPlannerBytes(d.estimated_pack_bytes || 0)}) · 중복 생략 ${d.skipped_existing_blobs_count}개 (${formatPlannerBytes(d.saved_bytes || 0)} 절감)`;
  if (st) st.textContent = msg;
  notify(msg);
}

async function exportMirrorPackZip() {
  const fromId = (byId('mirrorExportFromSelect')?.value || '').trim() || null;
  const toId = (byId('mirrorExportToSelect')?.value || '__LIVE__').trim() || '__LIVE__';
  const label = (byId('mirrorSnapLabelInput')?.value || '').trim();
  const reposRaw = (byId('mirrorSnapReposInput')?.value || '').trim();
  const repos = reposRaw ? reposRaw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean) : [];
  const isBaseLive = !fromId && toId === '__LIVE__';
  const bodyObj = {
    from_snapshot_id: fromId,
    to_snapshot_id: toId,
    label,
    repos
  };
  if (isBaseLive) {
    bodyObj.include_keys = Boolean(byId('mirrorSnapIncludeKeys')?.checked);
    bodyObj.include_security_feeds = Boolean(byId('mirrorSnapIncludeFeeds')?.checked);
    bodyObj.include_runtimes = Boolean(byId('mirrorSnapIncludeRuntimes')?.checked);
  }
  const st = byId('mirrorExportStatus');
  const targetTxt = toId === '__LIVE__' ? '현재 NAS 미러' : toId;
  if (st) st.textContent = fromId ? `기준(${fromId}) → ${targetTxt} 증분 ZIP 생성 중...` : `${targetTxt} 전체 베이스 ZIP 생성 중...`;
  renderProgressBox('mirrorExport', {
    label: fromId ? `증분 리포 ZIP 생성 시작 (${fromId} → ${targetTxt})...` : `베이스 리포 ZIP 생성 시작 (${targetTxt})...`,
    percent: 3, state: 'active', detail: '현재 미러 변경분 스캔 및 차분 계산 중', timeText: '0s'
  });
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/export?async=1', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(bodyObj)
  });
  if (!res) return;
  let out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = 'ZIP 팩 생성 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    renderProgressBox('mirrorExport', { label: 'ZIP 생성 중단', percent: 100, state: 'failed', detail: out.error || String(res.status), timeText: '' });
    notify(msg);
    return;
  }
  if (out.async && out.job_id) {
    try { out = await pollMirrorPackJob(out.job_id, 'mirrorExport'); }
    catch (err) {
      const msg = String(err.message || err);
      if (st) st.textContent = msg;
      notify(msg);
      return;
    }
  }
  const msg = `ZIP 팩 생성 완료: ${out.zip_filename} (${formatPlannerBytes(out.zip_bytes || 0)} · 신규 RPM ${out.included_blobs_count}개 · 중복 생략 ${out.skipped_existing_blobs_count}개 · Ed25519 서명됨)`;
  if (st) st.textContent = msg;
  notify(msg);
  await loadMirrorVault();
}

function uploadZipWithProgress(url, file, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url, true);
    xhr.withCredentials = true;
    xhr.setRequestHeader('Content-Type', 'application/zip');
    xhr.setRequestHeader('X-Requested-With', 'rhel-console');
    const tok = getToken('superadmin');
    if (tok) xhr.setRequestHeader('Authorization', 'Bearer ' + tok);
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && typeof onProgress === 'function') {
        onProgress(ev.loaded, ev.total);
      }
    };
    xhr.onload = () => {
      let json = {};
      try { json = JSON.parse(xhr.responseText || '{}'); } catch { /* ignore */ }
      resolve({ ok: xhr.status >= 200 && xhr.status < 300, status: xhr.status, data: json });
    };
    xhr.onerror = () => reject(new Error('네트워크 업로드 오류'));
    xhr.send(file);
  });
}

async function importMirrorPackUpload() {
  const fileInput = byId('mirrorImportZipFile');
  const file = fileInput && fileInput.files && fileInput.files[0];
  if (!file) {
    notify('먼저 반입할 .zip 팩 파일을 선택하세요.');
    return;
  }
  const requireSig = Boolean(byId('mirrorImportRequireSig')?.checked);
  const prune = Boolean(byId('mirrorImportPrune')?.checked);
  const st = byId('mirrorImportStatus');
  if (st) st.textContent = `${file.name} (${formatPlannerBytes(file.size)}) 업로드 및 무결성 검증·반입 중...`;
  const startedMs = Date.now();
  renderProgressBox('mirrorImport', {
    label: `1/2 단계 · ZIP 업로드 중 (${file.name})...`,
    percent: 2, state: 'active',
    detail: `0 B / ${formatPlannerBytes(file.size)}`, timeText: '0s'
  });
  const qs = `async=1&require_signature=${requireSig ? '1' : '0'}&prune_removed=${prune ? '1' : '0'}`;
  let up;
  try {
    up = await uploadZipWithProgress(`/api/v1/mirror-ops/import?${qs}`, file, (loaded, total) => {
      const upPct = total > 0 ? Math.round((loaded * 45) / total) : 20;
      renderProgressBox('mirrorImport', {
        label: `1/2 단계 · ZIP 업로드 중 (${file.name})`,
        percent: Math.max(2, Math.min(45, upPct)),
        state: 'active',
        detail: `${formatPlannerBytes(loaded)} / ${formatPlannerBytes(total)}`,
        timeText: formatElapsedSecs((Date.now() - startedMs) / 1000)
      });
    });
  } catch (err) {
    const msg = 'ZIP 업로드 실패: ' + (err.message || err);
    if (st) st.textContent = msg;
    renderProgressBox('mirrorImport', { label: '업로드 실패', percent: 100, state: 'failed', detail: msg, timeText: '' });
    notify(msg);
    return;
  }
  let out = up.data || {};
  if (!up.ok) {
    const msg = 'ZIP 반입 실패: ' + (out.error || up.status);
    if (st) st.textContent = msg;
    renderProgressBox('mirrorImport', { label: 'ZIP 반입 실패', percent: 100, state: 'failed', detail: out.error || String(up.status), timeText: '' });
    notify(msg);
    return;
  }
  if (out.async && out.job_id) {
    try {
      out = await pollMirrorPackJob(out.job_id, 'mirrorImport', (p) => 45 + Math.round((p * 55) / 100));
    } catch (err) {
      const msg = 'ZIP 반입 실패: ' + (err.message || err);
      if (st) st.textContent = msg;
      notify(msg);
      return;
    }
  }
  const msg = formatAirgapImportSummary(out);
  if (st) st.textContent = msg;
  notify(msg);
  if (fileInput) fileInput.value = '';
  await Promise.all([loadMirrorSnapshots(), loadSecDbPackSnapshots(), loadRepoSources().catch(() => {}), loadFleetCves().catch(() => {})]);
}

async function importMirrorPackFromPath() {
  const zipPath = (byId('mirrorImportZipPath')?.value || '').trim();
  if (!zipPath) {
    notify('반입할 로컬/NAS .zip 파일 경로를 입력하세요.');
    return;
  }
  const requireSig = Boolean(byId('mirrorImportRequireSig')?.checked);
  const prune = Boolean(byId('mirrorImportPrune')?.checked);
  const st = byId('mirrorImportStatus');
  if (st) st.textContent = `${zipPath} 무결성 검증 및 반입 중...`;
  renderProgressBox('mirrorImport', {
    label: `경로 ZIP 검증 · 반입 시작 (${zipPath})...`,
    percent: 4, state: 'active', detail: '매니페스트 확인 중', timeText: '0s'
  });
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/import-path?async=1', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      zip_path: zipPath,
      require_signature: requireSig,
      prune_removed: prune
    })
  });
  if (!res) return;
  let out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = '경로 ZIP 반입 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    renderProgressBox('mirrorImport', { label: '경로 ZIP 반입 실패', percent: 100, state: 'failed', detail: out.error || String(res.status), timeText: '' });
    notify(msg);
    return;
  }
  if (out.async && out.job_id) {
    try { out = await pollMirrorPackJob(out.job_id, 'mirrorImport'); }
    catch (err) {
      const msg = '경로 ZIP 반입 실패: ' + (err.message || err);
      if (st) st.textContent = msg;
      notify(msg);
      return;
    }
  }
  const msg = formatAirgapImportSummary(out);
  if (st) st.textContent = msg;
  notify(msg);
  await Promise.all([loadMirrorSnapshots(), loadSecDbPackSnapshots(), loadRepoSources().catch(() => {}), loadFleetCves().catch(() => {})]);
}

function formatAirgapImportSummary(out) {
  const atype = String(out.artifact_type || 'repo_mirror');
  const idOk = out.identity_verified ? 'SHA-256 100% 동일성 검증 완료' : '무결성 검증됨';
  if (atype === 'secdb') {
    const shaShort = String(out.raw_sqlite_sha256 || '').slice(0, 12);
    return `Sec-DB ZIP 반입 완료 [${out.kind}]: 스냅샷 ${out.snapshot_id} · ${idOk} (${shaShort}) · 무중단 핫리로드=${out.hot_reloaded ? '성공' : '대기'}${formatRescanSuffix(out)} · 서명 ${out.signature_status || '-'}`;
  }
  if (atype === 'release') {
    const inst = (out.installed_binaries || []).join(', ') || '없음';
    const stg = (out.staged_binaries || []).join(', ') || '없음';
    return `프로그램 릴리스 ZIP 반입 완료 (v${out.version || '-'}): 즉시 적용=[${inst}] · 스테이징=[${stg}] · 서명 ${out.signature_status || '-'}`;
  }
  const canonShort = String(out.canonical_state_sha256 || '').slice(0, 12);
  return `리포 미러 ZIP 반입 완료 [${out.kind}]: 스냅샷 ${out.snapshot_id} · 신규 블롭 ${out.blobs_added}개 (재사용 ${out.blobs_reused}개) · 갱신 리포 ${(out.repos_updated || []).length}개 · ${idOk}${canonShort ? ` (${canonShort})` : ''} · 서명 ${out.signature_status || '-'}`;
}

async function pinMirrorSnapshotForSite() {
  const site = (byId('mirrorPinSiteInput')?.value || '').trim();
  const toVal = (byId('mirrorExportToSelect')?.value || '').trim();
  const fromVal = (byId('mirrorExportFromSelect')?.value || '').trim();
  const snapId = (toVal && toVal !== '__LIVE__') ? toVal : fromVal;
  if (!site || !snapId) {
    notify('내부 사이트 이름과 고정할 스냅샷(From 또는 과거 To)을 선택하세요.');
    return;
  }
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/snapshots/pin', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ site, snapshot_id: snapId })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) { notify('사이트 기준점 고정 실패: ' + (out.error || res.status)); return; }
  notify(`내부 사이트 [${site}]의 기준 스냅샷을 ${snapId}로 고정했습니다.`);
  await loadMirrorSnapshots();
}

async function loadSecDbPackSnapshots() {
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/secdb/snapshots', { cache: 'no-store' });
  if (!res || !res.ok) return;
  const data = await res.json().catch(() => ({}));
  const snaps = Array.isArray(data.snapshots) ? data.snapshots : [];
  const infoEl = byId('secdbPackActiveInfo');
  if (infoEl) {
    const shaShort = String(data.active_secdb_sha256 || '').slice(0, 12);
    infoEl.textContent = `활성 Sec-DB: ${data.active_secdb_path || '-'} (SHA-256 ${shaShort || '-'}) · 보관 스냅샷 ${snaps.length}개`;
  }
  const fromSel = byId('secdbExportFromSelect');
  const toSel = byId('secdbExportToSelect');
  if (fromSel) {
    const prev = fromSel.value;
    fromSel.textContent = '';
    fromSel.appendChild(domEl('option', { value: '', text: '(없음 — 현재 활성 Sec-DB 전체 Base ZIP)' }));
    snaps.forEach(s => {
      fromSel.appendChild(domEl('option', {
        value: s.snapshot_id,
        text: `${s.snapshot_id} (${formatPlannerBytes(s.zst_size || 0)} zst · SHA ${String(s.raw_sqlite_sha256 || '').slice(0, 8)})${s.label ? ` — ${s.label}` : ''}`
      }));
    });
    if (prev && snaps.some(s => s.snapshot_id === prev)) fromSel.value = prev;
    else if (snaps.length >= 1) fromSel.value = snaps[0].snapshot_id;
  }
  if (toSel) {
    const prev = toSel.value;
    toSel.textContent = '';
    toSel.appendChild(domEl('option', { value: '__LIVE__', text: '현재 활성 Sec-DB (기준 이후 변경분 자동 증분 · 권장)' }));
    snaps.forEach(s => {
      toSel.appendChild(domEl('option', {
        value: s.snapshot_id,
        text: `[과거 스냅샷] ${s.snapshot_id} (${formatPlannerBytes(s.zst_size || 0)} zst · SHA ${String(s.raw_sqlite_sha256 || '').slice(0, 8)})${s.label ? ` — ${s.label}` : ''}`
      }));
    });
    toSel.value = (prev && (prev === '__LIVE__' || snaps.some(s => s.snapshot_id === prev))) ? prev : '__LIVE__';
  }
  state.mirrorVault = Object.assign(state.mirrorVault || { tab: 'exports' }, {
    secdbSnapshots: snaps,
    activeSecDbPath: data.active_secdb_path || ''
  });
  renderMirrorVault();
}

async function createSecDbPackSnapshot() {
  const label = (byId('secdbSnapLabelInput')?.value || '').trim();
  const st = byId('secdbPackExportStatus');
  if (st) st.textContent = '현재 활성 Sec-DB의 압축·원본 SHA-256 스냅샷을 생성하는 중...';
  renderProgressBox('mirrorExport', { label: 'Sec-DB 스냅샷 생성 및 SHA-256 계산 중...', percent: 10, state: 'active', detail: '원본 SQLite 스트리밍 해시 검증', timeText: '0s' });
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/secdb/snapshots?async=1', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ label })
  });
  if (!res) return;
  let out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = 'Sec-DB 스냅샷 생성 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    renderProgressBox('mirrorExport', { label: 'Sec-DB 스냅샷 실패', percent: 100, state: 'failed', detail: out.error || String(res.status), timeText: '' });
    notify(msg);
    return;
  }
  if (out.async && out.job_id) {
    try { out = await pollMirrorPackJob(out.job_id, 'mirrorExport'); }
    catch (err) {
      const msg = 'Sec-DB 스냅샷 생성 실패: ' + (err.message || err);
      if (st) st.textContent = msg;
      notify(msg);
      return;
    }
  }
  const msg = `Sec-DB 스냅샷 생성 완료: ${out.snapshot_id} (원본 ${formatPlannerBytes(out.raw_sqlite_size || 0)} · zstd ${formatPlannerBytes(out.zst_size || 0)} · SHA-256 ${String(out.raw_sqlite_sha256 || '').slice(0, 12)})`;
  if (st) st.textContent = msg;
  notify(msg);
  await loadSecDbPackSnapshots();
}

async function exportSecDbPackZip() {
  const fromId = (byId('secdbExportFromSelect')?.value || '').trim() || null;
  const toId = (byId('secdbExportToSelect')?.value || '__LIVE__').trim() || '__LIVE__';
  const label = (byId('secdbSnapLabelInput')?.value || '').trim();
  const targetTxt = toId === '__LIVE__' ? '현재 활성 Sec-DB' : toId;
  const st = byId('secdbPackExportStatus');
  if (st) st.textContent = fromId ? `Sec-DB zstd 바이너리 증분 ZIP 생성 중 (${fromId} → ${targetTxt})...` : `Sec-DB 전체 Base ZIP 생성 중 (${targetTxt})...`;
  renderProgressBox('mirrorExport', {
    label: fromId ? `Sec-DB zstd 증분 ZIP 생성 (${fromId} → ${targetTxt})` : `Sec-DB Base ZIP 생성 (${targetTxt})`,
    percent: 10, state: 'active', detail: '패키징 및 Ed25519 서명 진행 중', timeText: '0s'
  });
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/secdb/export?async=1', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ from_snapshot_id: fromId, to_snapshot_id: toId, label })
  });
  if (!res) return;
  let out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = 'Sec-DB ZIP 생성 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    renderProgressBox('mirrorExport', { label: 'Sec-DB ZIP 중단', percent: 100, state: 'failed', detail: out.error || String(res.status), timeText: '' });
    notify(msg);
    return;
  }
  if (out.async && out.job_id) {
    try { out = await pollMirrorPackJob(out.job_id, 'mirrorExport'); }
    catch (err) {
      const msg = String(err.message || err);
      if (st) st.textContent = msg;
      notify(msg);
      return;
    }
  }
  const savedInfo = out.saved_bytes > 0 ? ` · ${formatPlannerBytes(out.saved_bytes)} 절감` : '';
  const msg = `Sec-DB ZIP 생성 완료: ${out.zip_filename} (${formatPlannerBytes(out.zip_bytes || 0)}${savedInfo} · Ed25519 서명됨)`;
  if (st) st.textContent = msg;
  notify(msg);
  await loadMirrorVault();
}

async function exportReleasePackZip() {
  const version = (byId('releasePackVersionInput')?.value || '').trim();
  const st = byId('releasePackExportStatus');
  if (st) st.textContent = '서버 · 에이전트 · 미러 바이너리 릴리스 ZIP 생성 중...';
  renderProgressBox('mirrorExport', { label: '프로그램 릴리스 ZIP 생성 중...', percent: 15, state: 'active', detail: '바이너리 해시 · 서명 중', timeText: '0s' });
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/release/export?async=1', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ version })
  });
  if (!res) return;
  let out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = '릴리스 ZIP 생성 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    renderProgressBox('mirrorExport', { label: '릴리스 ZIP 실패', percent: 100, state: 'failed', detail: out.error || String(res.status), timeText: '' });
    notify(msg);
    return;
  }
  if (out.async && out.job_id) {
    try { out = await pollMirrorPackJob(out.job_id, 'mirrorExport'); }
    catch (err) {
      const msg = '릴리스 ZIP 생성 실패: ' + (err.message || err);
      if (st) st.textContent = msg;
      notify(msg);
      return;
    }
  }
  const msg = `프로그램 릴리스 ZIP 생성 완료: ${out.zip_filename} (${formatPlannerBytes(out.zip_bytes || 0)} · 포함 바이너리 ${(out.binaries || []).join(', ')})`;
  if (st) st.textContent = msg;
  notify(msg);
  await loadMirrorSnapshots();
}

async function saveRepoServerSettings() {
  const settings = {
    default_base_url: document.getElementById('cfgBaseUrl').value.trim(),
    timeout_secs: Number(document.getElementById('cfgTimeout').value) || 30,
    proxy_url: document.getElementById('cfgProxyUrl').value.trim(),
    user_agent: (state.lastRepoSettings && state.lastRepoSettings.user_agent) || '',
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
  const startedMs = Date.now();
  renderProgressBox('repoIndex', {
    label: `[1/1] ${repoId} 메타데이터 · 의존성 증분 색인 중...`,
    percent: 25, state: 'active',
    detail: 'repomd.xml · primary.xml 변경 여부 점검',
    timeText: '0s'
  });
  const res = await maintenanceFetch('reload', '/api/v1/repocache/sync', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ force: false, repo_ids: [repoId] })
  });
  if (!res) return;
  const data = await res.json();
  const elapsed = formatElapsedSecs((Date.now() - startedMs) / 1000);
  if (!res.ok) {
    renderProgressBox('repoIndex', { label: `${repoId} 동기화 실패`, percent: 100, state: 'failed', detail: data.error || String(res.status), timeText: elapsed });
    alert('동기화 실패: ' + (data.error || ''));
    return;
  }
  const synced = (data.synced_repos || [])[0] || {};
  renderProgressBox('repoIndex', {
    label: `${repoId} 증분 색인 완료`,
    percent: 100, state: 'done',
    detail: `패키지 ${synced.pkg_count || 0}개 · ${synced.cache_hit ? '변경 없음(캐시 재사용)' : '신규 색인 반영'}`,
    timeText: elapsed
  });
  notify(`${repoId} 동기화 완료 (${synced.pkg_count || 0} pkgs, cache_hit=${synced.cache_hit})`);
  await Promise.all([refreshAll(state.currentScanId), loadRepoSources()]);
}

async function syncAllEnabledRepos() {
  const enabledRepos = (Array.isArray(state.repoSources) ? state.repoSources : [])
    .filter(r => r && r.enabled)
    .map(r => r.repo_id);
  const startedMs = Date.now();
  if (enabledRepos.length === 0) {
    renderProgressBox('repoIndex', { label: '모든 활성 리포지터리 일괄 증분 동기화 중...', percent: 25, state: 'active', detail: '활성 저장소 목록 확인 중', timeText: '0s' });
    const res = await maintenanceFetch('reload', '/api/v1/repocache/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ force: false })
    });
    if (!res) return;
    const data = await res.json();
    const elapsed = formatElapsedSecs((Date.now() - startedMs) / 1000);
    if (!res.ok) {
      renderProgressBox('repoIndex', { label: '일괄 동기화 실패', percent: 100, state: 'failed', detail: data.error || String(res.status), timeText: elapsed });
      alert('일괄 동기화 실패: ' + (data.error || ''));
      return;
    }
    renderProgressBox('repoIndex', { label: `활성 리포 ${(data.synced_repos || []).length}개 증분 동기화 완료`, percent: 100, state: 'done', detail: '색인 최신화 완료', timeText: elapsed });
    notify(`활성 리포 ${(data.synced_repos || []).length}개 동기화 완료`);
    await Promise.all([refreshAll(state.currentScanId), loadRepoSources()]);
    return;
  }

  let totalPkgs = 0;
  let cacheHits = 0;
  let updatedCount = 0;
  const failedRepos = [];
  for (let i = 0; i < enabledRepos.length; i++) {
    const rid = enabledRepos[i];
    const pct = Math.max(3, Math.round((i * 100) / enabledRepos.length));
    renderProgressBox('repoIndex', {
      label: `[${i + 1}/${enabledRepos.length}] ${rid} 증분 색인 중...`,
      percent: pct, state: 'active',
      detail: `누적 패키지 ${totalPkgs.toLocaleString()}개 · 갱신 ${updatedCount}개 · 캐시 유지 ${cacheHits}개`,
      timeText: formatElapsedSecs((Date.now() - startedMs) / 1000)
    });
    const res = await maintenanceFetch('reload', '/api/v1/repocache/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ force: false, repo_ids: [rid] })
    });
    if (!res || !res.ok) {
      failedRepos.push(rid);
      continue;
    }
    const data = await res.json().catch(() => ({}));
    const synced = (data.synced_repos || [])[0] || {};
    totalPkgs += Number(synced.pkg_count || 0);
    if (synced.cache_hit) cacheHits += 1;
    else updatedCount += 1;
  }
  const elapsed = formatElapsedSecs((Date.now() - startedMs) / 1000);
  if (failedRepos.length > 0) {
    renderProgressBox('repoIndex', {
      label: `활성 리포 동기화 완료 (일부 오류 ${failedRepos.length}건)`,
      percent: 100, state: 'failed',
      detail: `성공 ${enabledRepos.length - failedRepos.length}/${enabledRepos.length} · 실패: ${failedRepos.join(', ')}`,
      timeText: elapsed
    });
  } else {
    renderProgressBox('repoIndex', {
      label: `활성 리포 ${enabledRepos.length}개 증분 색인 완료`,
      percent: 100, state: 'done',
      detail: `총 패키지 ${totalPkgs.toLocaleString()}개 · 갱신 ${updatedCount}개 · 변경 없음(캐시) ${cacheHits}개`,
      timeText: elapsed
    });
  }
  notify(`활성 리포 ${enabledRepos.length - failedRepos.length}/${enabledRepos.length}개 동기화 완료`);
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
  const osVer = (document.getElementById('repoPkgOsFilter')?.value || '').trim();
  const qs = `q=${encodeURIComponent(q)}&repo=${encodeURIComponent(repo)}&arch=${encodeURIComponent(arch)}&os_version=${encodeURIComponent(osVer)}&limit=60`;
  const res = await apiFetch(`/api/v1/repocache/packages?${qs}`);
  if (!res.ok) { notify('패키지 목록을 조회하지 못했습니다.'); return; }
  state.repoPackages = await res.json();
  renderRepoPackages();
}

function renderRepoPackages() {
  if (!state.repoPackages) return;
  const items = listItems('repoPkgBody', state.repoPackages, p => p.name);
  const osVer = (document.getElementById('repoPkgOsFilter')?.value || '').trim();
  const tbody = byId('repoPkgBody');
  if (!Array.isArray(items) || items.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:16px;">조회된 패키지가 없습니다. 먼저 상단 리포지토리를 [동기화]하세요.</td></tr>';
    return;
  }
  tbody.innerHTML = items.map(p => {
    const relBadge = p.release_match === 'exact' && osVer
      ? ` <span class="pill pill-safe">RHEL ${escapeHtml(osVer)} 우선</span>`
      : '';
    const buildTimeStr = formatBuildTimeUtc(p);
    return `<tr>
    <td><button type="button" class="entity-link mono" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([p.nevra || p.name, 'repoPkgDetailCard']))}">${escapeHtml(p.name)}</button>${relBadge}<div class="mono" style="color:var(--accent);">${escapeHtml(p.nevra)}</div>${buildTimeStr ? `<div class="mono" style="color:var(--muted);font-size:10.5px;">빌드 일시: ${escapeHtml(buildTimeStr)}</div>` : ''}</td>
    <td><span class="pill pill-dep">${escapeHtml(p.repo_id)}</span></td>
    <td class="mono">${escapeHtml(((p.size_bytes||0)/1024).toFixed(1))} KB</td>
    <td class="mono">${escapeHtml((p.pkg_sha256||'').slice(0,14))}…</td>
    <td style="font-size:11.5px;">${escapeHtml(p.summary || '-')}<div class="mono" style="color:var(--muted);font-size:10.5px;">${escapeHtml(p.download_url || p.location_href)}</div></td>
    <td><div class="toolbar-group"><button class="sm" data-click="inspectPackageDetail" data-args="${escapeHtml(JSON.stringify([p.nevra || p.name, 'repoPkgDetailCard']))}">상세</button><button class="sm" data-click="inspectRepoPkgPlan" data-args="${escapeHtml(JSON.stringify([p.nevra || p.name,p.arch === 'noarch' ? 'x86_64' : p.arch]))}">의존성 플랜</button></div></td>
  </tr>`;
  }).join('');
}

async function inspectRepoPkgPlan(pkgName, arch) {
  const osVer = (document.getElementById('repoPkgOsFilter')?.value || '').trim();
  const res = await apiFetch('/api/v1/repocache/plan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packages: [pkgName], arch: arch || 'x86_64', os_version: osVer })
  });
  const box = document.getElementById('repoPlanBox');
  const actBox = document.getElementById('repoPlanActions');
  box.style.display = 'block';
  let plan = null;
  try { plan = await res.json(); } catch { /* ignore */ }
  if (!res.ok || !plan) {
    box.textContent = `[의존성 플랜 실패] ${(plan && plan.error) || ('HTTP ' + res.status)}`;
    if (actBox) actBox.style.display = 'none';
    return;
  }
  const dl = plan.download_manifest || [];
  const rev = plan.reverse_blast_radius || [];
  const mis = plan.missing_dependencies || [];
  const srpmSet = new Set(dl.map(x => x.srpm_name).filter(Boolean));
  const revLine = rev.length
    ? `\n역의존 영향 상위(일부): ${rev.slice(0, 10).map(r => `${r.name}(d=${r.depth})`).join(', ')}${rev.length > 10 ? ` 외 ${rev.length - 10}개` : ''}`
    : '';
  const misLine = mis.length
    ? `\n미해결 의존성: ${mis.slice(0, 8).map(m => typeof m === 'string' ? m : `${m.package}→${m.missing_capability}`).join(', ')}${mis.length > 8 ? ` 외 ${mis.length - 8}건` : ''}`
    : '';
  box.textContent =
    `[${pkgName} 통합 리포 의존성 해석 결과] 필요 RPM: ${dl.length}개 (고유 SRPM ${srpmSet.size}개, ${((plan.total_download_bytes||0)/1024/1024).toFixed(2)} MB) | 역의존 영향: ${rev.length}개 | 미해결 의존성: ${mis.length}개\n` +
    dl.slice(0, 15).map(x => `  - [${x.repo_id}] ${x.nevra} (${x.reason})`).join('\n') +
    (dl.length > 15 ? `\n  ... 외 ${dl.length - 15}개` : '') + revLine + misLine;
  if (actBox) {
    actBox.style.display = 'flex';
    actBox.innerHTML = `<button class="sm primary" data-click="openStandaloneFromRepo" data-args="${escapeHtml(JSON.stringify([pkgName, arch || 'x86_64']))}">의존성 그래프·SRPM 빌드 범위로 자세히 보기 →</button>`;
  }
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
  const res = await apiFetch(`/api/v1/scans/${encodeURIComponent(state.currentScanId)}/bundle/plan`, {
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
  const res = await apiFetch(`/api/v1/scans/${encodeURIComponent(state.currentScanId)}/bundle/download`, {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ packages: pkgs })
  });
  if (!res.ok) { alert('번들 다운로드 실패: ' + await res.text()); return; }
  const hostName = (state.summary && state.summary.hostname) || state.currentScanId;
  saveBlob(await res.blob(), 'rhel-patch-' + hostName + '.tar.gz');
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
  if (hasAccess('superadmin')) {
    try {
      const res = await apiFetch('/api/v1/admins');
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) state.admins = data;
      }
    } catch { /* ignore */ }
  }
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

function shellQuoteArg(value) {
  const s = String(value || '');
  if (/^[A-Za-z0-9._:/=,@-]+$/.test(s)) return s;
  return "'" + s.replace(/'/g, "'\\''") + "'";
}

function buildBootstrapCommand(token, opts = {}) {
  const origin = opts.serverOrigin
    || (typeof location !== 'undefined' && location.origin && location.origin !== 'null' ? location.origin : 'http://127.0.0.1:8080');
  const base = origin.replace(/\/+$/, '');
  const parts = [
    `curl -fsSL ${shellQuoteArg(base + '/install.sh')}`,
    '|',
    `RHEL_TOKEN=${shellQuoteArg(token)} sh -s - --server ${shellQuoteArg(base)}`
  ];
  const tags = Array.isArray(opts.tags)
    ? opts.tags.map(t => String(t).trim()).filter(Boolean).join(',')
    : String(opts.tags || '').split(',').map(t => t.trim()).filter(Boolean).join(',');
  if (tags) parts.push('--tags', shellQuoteArg(tags));
  const owner = String(opts.owner || '').trim();
  if (owner) parts.push('--owner', shellQuoteArg(owner));
  return parts.join(' ');
}

async function copyBootstrapCommand() {
  const codeEl = document.getElementById('bootstrapCmdCode');
  const cmd = state.lastBootstrapCommand || (codeEl ? codeEl.textContent : '') || '';
  if (!cmd) {
    notify('복사할 부트스트랩 명령이 없습니다. 먼저 토큰을 발급하세요.');
    return;
  }
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(cmd);
      notify('1줄 설치 명령을 클립보드에 복사했습니다.');
      return;
    }
  } catch { /* fallback below */ }
  try {
    const ta = document.createElement('textarea');
    ta.value = cmd;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = typeof document.execCommand === 'function' && document.execCommand('copy');
    document.body.removeChild(ta);
    notify(ok ? '1줄 설치 명령을 클립보드에 복사했습니다.' : '클립보드 복사를 지원하지 않아 명령을 직접 복사하세요.');
  } catch {
    notify('클립보드 복사를 지원하지 않아 명령을 직접 복사하세요.');
  }
}

async function issueEnrollmentToken() {
  const label = document.getElementById('enrollLabel').value.trim() || 'prod-enroll';
  const default_admin = document.getElementById('enrollAdminSelect').value;
  const ownerEl = document.getElementById('enrollOwner');
  const tagsEl = document.getElementById('enrollTags');
  const owner = ownerEl ? ownerEl.value.trim() : '';
  const tagsRaw = tagsEl ? tagsEl.value.trim() : '';
  const tags = tagsRaw ? tagsRaw.split(',').map(s => s.trim()).filter(Boolean) : [];
  const res = await apiFetch('/api/v1/tokens/enrollment', {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ label, ttl_secs: 3600, max_uses: 10, default_admin, owner, tags })
  });
  let data = null;
  try { data = await res.json(); } catch { /* ignore */ }
  if (!res.ok || !data) {
    notify('부트스트랩 토큰 발급 실패: ' + ((data && data.error) || ('HTTP ' + res.status)));
    return;
  }
  const box = document.getElementById('issuedTokenBox');
  box.style.display = 'block';
  box.textContent =
    `[Enrollment 토큰 발급] ${data.enrollment_token} (기본 담당자: ${data.default_admin || '-'})`;
  const cmd = buildBootstrapCommand(data.enrollment_token, { tags, owner });
  state.lastBootstrapCommand = cmd;
  const cmdBox = document.getElementById('bootstrapCmdBox');
  const cmdCode = document.getElementById('bootstrapCmdCode');
  if (cmdBox && cmdCode) {
    cmdCode.textContent = cmd;
    cmdBox.style.display = 'block';
  }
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
  const res = await maintenanceFetch('superadmin', `/api/v1/admins/${encodeURIComponent(adminId)}/deactivate`, {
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
  const activeSupers = state.admins.filter(a => a.active && a.role === 'super_admin').length;
  tbody.innerHTML = rows.map(a => {
    const canDeactivate = a.active && !(a.role === 'super_admin' && activeSupers <= 1);
    return `<tr>
    <td><strong>${escapeHtml(a.username)}</strong><div style="font-size:11px;color:var(--muted);">${escapeHtml(a.display_name)}</div></td>
    <td class="mono">${escapeHtml(a.email || '-')}</td>
    <td><span class="pill ${escapeHtml(a.role === 'super_admin' ? 'pill-muted' : 'pill-dep')}">${escapeHtml(a.role)}</span></td>
    <td><span class="pill ${escapeHtml(a.active ? 'pill-safe' : 'pill-muted')}">${escapeHtml(a.active ? '활성' : '비활성')}</span></td>
    <td>${canDeactivate ? `<button class="sm danger" data-click="deactivateAdmin" data-args="${escapeHtml(JSON.stringify([a.admin_id]))}">비활성화</button>` : '-'}</td>
  </tr>`;
  }).join('');
}

function formatHardwareSummaryLine(hw) {
  if (!hw || typeof hw !== 'object') return '';
  const parts = [];
  if (hw.cpu_cores > 0) parts.push(`CPU ${hw.cpu_cores}c`);
  if (hw.mem_total_mib > 0) {
    const gib = Math.round((hw.mem_total_mib / 1024) * 10) / 10;
    parts.push(`RAM ${gib}GiB`);
  }
  if (hw.gpu_count > 0) {
    const models = Array.isArray(hw.gpu_models) && hw.gpu_models.length ? ` (${hw.gpu_models.join(', ')})` : '';
    parts.push(`GPU ${hw.gpu_count}${models}`);
  }
  if (hw.ib_count > 0) parts.push(`IB ${hw.ib_count}`);
  return parts.join(' · ');
}

function renderAgentsTable() {
  updateSidebarBadges();
  const tbody = document.getElementById('agentsBody');
  if (state.agents.length === 0) {
    tbody.innerHTML = emptyRow(7, state.agentsAvailable ? '등록된 호스트 에이전트가 없습니다.' : '호스트 목록 조회 권한을 확인하세요.');
    updateHostsClusterBar();
    return;
  }
  const activeAdmins = state.admins.filter(a => a.active);
  const rows = listItems('agentsBody', state.agents, a => a.hostname, a => {
    const op = a.operator_meta || {};
    const opTags = op.tags && typeof op.tags === 'object'
      ? Object.entries(op.tags).map(([k, v]) => (v ? `${k}=${v}` : k)).join(' ')
      : '';
    return [
      a.hostname, a.agent_id, a.arch, a.assigned_admin, a.owner || '',
      (a.tags || []).join(' '), op.host_group || '', op.criticality || '',
      (op.owners || []).join(' '), opTags
    ];
  });
  if (!rows.length) { tbody.innerHTML = emptyRow(7); updateHostsClusterBar(); return; }
  const selectedCluster = state.selectedHostClusterIds instanceof Set ? state.selectedHostClusterIds : new Set();
  tbody.innerHTML = rows.map(agt => {
    const checkedAttr = selectedCluster.has(agt.agent_id) ? 'checked' : '';
    const live = String(agt.liveness || (agt.revoked ? 'revoked' : 'online'));
    const agoSecs = agt.last_seen_ago_secs != null ? Number(agt.last_seen_ago_secs) : null;
    const agoTxt = agoSecs == null
      ? ''
      : (agoSecs < 60 ? `${agoSecs}초 전` : (agoSecs < 3600 ? `${Math.floor(agoSecs / 60)}분 전` : `${Math.floor(agoSecs / 3600)}시간 전`));
    const statusBadge = agt.revoked
      ? '<span class="pill pill-kev">토큰 회수됨</span>'
      : live === 'online'
        ? `<span class="pill pill-safe" title="최근 하트비트: ${escapeHtml(agoTxt || '방금')}">온라인${agoTxt ? ` (${escapeHtml(agoTxt)})` : ''}</span>`
        : live === 'degraded'
          ? `<span class="pill pill-important" title="하트비트 지연: ${escapeHtml(agoTxt)}">지연 (${escapeHtml(agoTxt || '-')})</span>`
          : `<span class="pill pill-critical" title="응답 없음: ${escapeHtml(agoTxt || '미수신')}">오프라인${agoTxt ? ` (${escapeHtml(agoTxt)})` : ''}</span>`;
    const osFam = String(agt.os_family || '').toUpperCase();
    const osFamBadge = osFam && osFam !== 'UNKNOWN'
      ? ` <span class="pill pill-muted" style="font-size:10.5px;">${escapeHtml(osFam)}</span>`
      : '';
    const rootBadge = agt.root_capable
      ? '<span class="pill pill-dep">root 패치 가능</span>'
      : '<span class="pill pill-muted">비루트(스캔 전용)</span>';
    const modeLabel = agt.service_mode && agt.service_mode !== 'unknown'
      ? ` <span class="pill pill-muted">${escapeHtml(agt.service_mode)}</span>`
      : '';
    const binState = String(agt.agent_binary_state || '');
    const curVer = String(agt.agent_version || '');
    const curShaShort = String(agt.agent_binary_sha256 || '').slice(0, 10);
    const latShaShort = String(agt.latest_agent_sha256 || '').slice(0, 10);
    const latVer = String(agt.latest_agent_version || '');
    const binTip = [
      `현재 에이전트: ${curVer || '(미보고)'}${curShaShort ? ` (${curShaShort})` : ''}`,
      latShaShort ? `서버 최신본: ${latVer || '-'} (${latShaShort})` : '서버 배포 바이너리 없음'
    ].join('\n');
    let binBadge = '';
    if (binState === 'up_to_date') {
      binBadge = `<div style="margin-top:4px;"><span class="pill pill-safe has-tip" title="${escapeHtml(binTip)}">에이전트 최신${curVer ? ` (${escapeHtml(curVer)})` : ''}</span></div>`;
    } else if (binState === 'outdated') {
      binBadge = `<div style="margin-top:4px;"><span class="pill pill-important has-tip" title="${escapeHtml(binTip)}">에이전트 업데이트 필요${curVer ? ` (${escapeHtml(curVer)})` : ''}</span></div>`;
    } else if (curVer || latShaShort) {
      binBadge = `<div style="margin-top:4px;"><span class="pill pill-muted has-tip" title="${escapeHtml(binTip)}">에이전트 버전 대기${curVer ? ` (${escapeHtml(curVer)})` : ''}</span></div>`;
    }
    const rebootBadge = agt.reboot_required
      ? '<span class="pill pill-kev">재부팅 필요!</span>'
      : '<span class="pill pill-safe">재부팅 불필요</span>';
    const pendingSvcs = (agt.pending_services || []).length > 0
      ? `<div style="font-size:11px;color:var(--imp);margin-top:3px;">재시작 대기: ${escapeHtml(agt.pending_services.join(', '))}</div>`
      : '';
    const kernelLine = agt.kernel
      ? `<div class="mono" style="font-size:11px;color:var(--muted);">kernel ${escapeHtml(agt.kernel)}</div>`
      : '';
    const hwSummary = formatHardwareSummaryLine(agt.hardware_summary);
    const hwLine = hwSummary
      ? `<div style="font-size:11px;color:var(--muted);margin-top:2px;">${escapeHtml(hwSummary)}</div>`
      : '';
    const tagsList = Array.isArray(agt.tags) ? agt.tags : (agt.meta && Array.isArray(agt.meta.tags) ? agt.meta.tags : []);
    const op = agt.operator_meta || {};
    const opOwners = Array.isArray(op.owners) && op.owners.length ? op.owners.join(', ') : (agt.owner || '');
    const opTagsEntries = op.tags && typeof op.tags === 'object' ? Object.entries(op.tags) : [];
    const opTagsStr = opTagsEntries.length
      ? opTagsEntries.map(([k, v]) => (v ? `${k}=${v}` : k)).join(', ')
      : tagsList.join(', ');
    const critPill = op.criticality
      ? ` <span class="pill ${escapeHtml(op.criticality === 'prod' ? 'pill-kev' : (op.criticality === 'stage' ? 'pill-important' : 'pill-muted'))}">${escapeHtml(op.criticality)}</span>`
      : '';
    const groupPill = op.host_group
      ? ` <span class="pill pill-dep">${escapeHtml(op.host_group)}</span>`
      : '';
    const ownerTagsLine = (opOwners || opTagsStr)
      ? `<div style="font-size:11px;color:var(--muted);margin-top:2px;">${opOwners ? '담당: ' + escapeHtml(opOwners) : ''}${opOwners && opTagsStr ? ' · ' : ''}${opTagsStr ? '태그: ' + escapeHtml(opTagsStr) : ''}</div>`
      : '';
    const agtArgs = escapeHtml(JSON.stringify([agt.agent_id]));
    const nonRpmCnt = Number(agt.non_rpm_count || 0);
    const dmesgErrCnt = Number(agt.dmesg_error_count || 0);
    const loginAcctCnt = Number(agt.login_accounts_count || 0);
    const syncTrig = formatSyncTriggerLabel(agt.last_sync_trigger || '');
    const telemetryChips = [];
    if (syncTrig) telemetryChips.push(`<span class="pill pill-muted" title="최근 인벤토리 동기화 방식">${escapeHtml(syncTrig)}</span>`);
    if (nonRpmCnt > 0) telemetryChips.push(`<span class="pill pill-dep" title="비-RPM 소프트웨어(Python/Node/Go/Java/Rust)">Non-RPM ${nonRpmCnt}</span>`);
    if (loginAcctCnt > 0) telemetryChips.push(`<span class="pill pill-muted" title="대화형 로그인 가능 로컬 계정 수">계정 ${loginAcctCnt}</span>`);
    if (dmesgErrCnt > 0) telemetryChips.push(`<span class="pill pill-important" title="커널 dmesg 오류 감지 건수">dmesg 오류 ${dmesgErrCnt}</span>`);
    const telemetryLine = telemetryChips.length
      ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:4px;">${telemetryChips.join('')}</div>`
      : '';

    const opts = [`<option value="">(미할당)</option>`].concat(
      activeAdmins.map(adm =>
        `<option value="${escapeHtml(adm.username)}" ${escapeHtml(agt.assigned_admin === adm.username ? 'selected' : '')}>${escapeHtml(adm.username)} (${escapeHtml(adm.role)})</option>`
      )
    ).join('');

    const hostInfoIcon = `<button type="button" class="host-info-icon" data-click="openHostInfoModal" data-args="${agtArgs}" title="클릭하여 호스트 상세 · 보안 · rpmdb 요약 모달 열기" aria-label="호스트 요약 모달 열기">i</button>`;

    return `<tr>
      <td><input type="checkbox" aria-label="${escapeHtml(agt.hostname)} 선택" data-change="toggleHostClusterSelect" data-args="${agtArgs}" ${checkedAttr} /></td>
      <td data-click="selectHostProfile" data-args="${agtArgs}" style="cursor:pointer;"><button type="button" class="entity-link" data-click="selectHostProfile" data-args="${agtArgs}">${escapeHtml(agt.hostname)}</button>${hostInfoIcon}${critPill}${groupPill}<div class="mono" style="color:var(--muted);">${escapeHtml(agt.agent_id)}</div>${ownerTagsLine}</td>
      <td>${escapeHtml(agt.os_name || '')} ${escapeHtml(agt.os_version || '')}${osFamBadge}<div class="mono" style="color:var(--muted);">${escapeHtml(agt.arch || '')}</div>${kernelLine}${hwLine}</td>
      <td>${statusBadge} ${rootBadge}${modeLabel}${binBadge}${telemetryLine}</td>
      <td>${rebootBadge}${pendingSvcs}</td>
      <td>
        <select data-change="assignHostAdmin" data-args="${agtArgs}">${opts}</select>
      </td>
      <td>
        <div class="toolbar-group">
          <button type="button" class="sm" data-click="jumpHostToSecurity" data-args="${agtArgs}" title="이 서버의 보안 취약점 판정 화면으로 이동">보안</button>
          <button type="button" class="sm" data-click="jumpHostToPkgOps" data-args="${agtArgs}" title="이 서버의 패키지 · 배포판 관리 화면으로 이동">패키지</button>
          <button type="button" class="sm" data-click="selectHostProfile" data-args="${agtArgs}">상세·메타</button>
          ${!agt.revoked ? `<button type="button" class="sm" data-click="forceRefreshHosts" data-args="${escapeHtml(JSON.stringify([[agt.agent_id], 'full']))}" title="에이전트에 즉시 rpmdb·하드웨어·계정·dmesg 갱신을 요청합니다 (약 10초 내 반영)">강제 리프레시</button>` : ''}
          ${!agt.revoked && binState === 'outdated' ? `<button type="button" class="sm primary" data-click="deployAgentBinary" data-args="${escapeHtml(JSON.stringify(['parallel', agt.agent_id]))}">에이전트 업그레이드</button>` : ''}
          ${!agt.revoked ? `<button class="sm" data-click="revokeAgent" data-args="${agtArgs}">토큰 회수</button>` : ''}
          <button class="sm danger" data-click="removeAgent" data-args="${agtArgs}">영구 제거</button>
        </div>
      </td>
    </tr>`;
  }).join('');
  updateHostsClusterBar();
}

function updateHostsClusterBar() {
  const sel = state.selectedHostClusterIds instanceof Set ? state.selectedHostClusterIds : new Set();
  const cnt = sel.size;
  const badge = byId('hostsClusterBadge');
  if (badge) {
    badge.textContent = `${cnt}대 선택`;
    if (badge.classList) {
      badge.className = cnt > 0 ? 'pill pill-dep' : 'pill pill-muted';
    }
  }
  const secBtn = byId('hostsGoSecurityBtn');
  if (secBtn) secBtn.disabled = cnt === 0;
  const pkgBtn = byId('hostsGoPkgOpsBtn');
  if (pkgBtn) pkgBtn.disabled = cnt === 0;
  const refBtn = byId('hostsForceRefreshBtn');
  if (refBtn) refBtn.disabled = cnt === 0;
  const deepBtn = byId('hostsForceDeepBtn');
  if (deepBtn) deepBtn.disabled = cnt === 0;
}

function formatSyncTriggerLabel(trigger) {
  switch (String(trigger || '').trim()) {
    case 'rpmdb_watch': return '실시간 rpmdb 감지';
    case 'post_patch': return '패치 직후 자동';
    case 'force_refresh_full': return '강제 리프레시';
    case 'force_refresh_deep': return '강제 심층(Non-RPM)';
    case 'force_refresh_fast': return '강제 rpmdb 갱신';
    case 'non_rpm_periodic': return '정기 Non-RPM 스캔';
    case 'periodic': return '정기 스캔';
    default: return trigger ? String(trigger) : '';
  }
}

function formatUptimeDuration(secs) {
  const s = Number(secs || 0);
  if (!Number.isFinite(s) || s <= 0) return '-';
  const days = Math.floor(s / 86400);
  const hrs = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const parts = [];
  if (days > 0) parts.push(`${days}일`);
  if (hrs > 0 || days > 0) parts.push(`${hrs}시간`);
  parts.push(`${mins}분`);
  return parts.join(' ');
}

async function forceRefreshHosts(agentIds, mode = 'full') {
  const ids = Array.isArray(agentIds) ? agentIds.filter(Boolean) : (agentIds ? [String(agentIds)] : []);
  const m = ['fast', 'full', 'deep'].includes(String(mode)) ? String(mode) : 'full';
  const modeLabel = m === 'deep' ? 'Non-RPM 포함 전체 심층 스캔' : (m === 'fast' ? '고속 rpmdb 갱신' : '강제 전체 리프레시');
  const statusEl = byId('hostMetaCsvStatus');
  if (statusEl) statusEl.textContent = `${modeLabel} 요청 중...`;
  const res = await maintenanceFetch('superadmin', '/api/v1/node-ops/refresh', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent_ids: ids,
      mode: m,
      reason: `UI ${modeLabel}`
    })
  });
  if (!res) return;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = '강제 리프레시 요청 실패: ' + (data.error || res.status);
    if (statusEl) statusEl.textContent = msg;
    notify(msg);
    return;
  }
  const cnt = Number(data.dispatched_count || 0);
  const skip = Number(data.skipped_count || 0);
  const msg = `${modeLabel} 예약 완료: ${cnt}대 전송${skip > 0 ? ` (${skip}대 제외)` : ''} — 에이전트가 10초 내 자동 실행 후 최신 스냅샷을 반영합니다.`;
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
  // Poll refreshed host state automatically after agent picks up the job
  setTimeout(() => {
    refreshAll().catch(() => {});
    if (state.selectedHostAgentId) selectHostProfile(state.selectedHostAgentId).catch(() => {});
  }, 5000);
  setTimeout(() => {
    refreshAll().catch(() => {});
    if (state.selectedHostAgentId) selectHostProfile(state.selectedHostAgentId).catch(() => {});
  }, 13000);
}

async function forceRefreshSelectedHosts(mode = 'full') {
  const ids = Array.from(state.selectedHostClusterIds || []);
  if (!ids.length) {
    notify('먼저 목록에서 리프레시할 서버를 선택하세요.');
    return;
  }
  await forceRefreshHosts(ids, mode);
}

async function forceRefreshAllHosts(mode = 'full') {
  await forceRefreshHosts([], mode);
}

async function forceRefreshSelectedProfile(mode = 'full') {
  if (!state.selectedHostAgentId) {
    notify('먼저 목록에서 호스트를 선택하세요.');
    return;
  }
  await forceRefreshHosts([state.selectedHostAgentId], mode);
}

function toggleHostClusterSelect(agentId, checked) {
  if (!(state.selectedHostClusterIds instanceof Set)) state.selectedHostClusterIds = new Set();
  const id = String(agentId || '').trim();
  if (!id) return;
  if (typeof checked === 'boolean') {
    if (checked) state.selectedHostClusterIds.add(id);
    else state.selectedHostClusterIds.delete(id);
  } else if (state.selectedHostClusterIds.has(id)) {
    state.selectedHostClusterIds.delete(id);
  } else {
    state.selectedHostClusterIds.add(id);
  }
  updateHostsClusterBar();
}

function selectAllHostsCluster(mode) {
  if (!(state.selectedHostClusterIds instanceof Set)) state.selectedHostClusterIds = new Set();
  state.selectedHostClusterIds.clear();
  if (mode === 'all') {
    (state.agents || []).filter(a => !a.revoked).forEach(a => state.selectedHostClusterIds.add(a.agent_id));
  }
  renderAgentsTable();
}

async function jumpHostToSecurity(agentId) {
  closeAllEntityModals();
  const agt = (state.agents || []).find(a => a.agent_id === agentId);
  const hostName = agt?.hostname || '';
  const matchScan = (state.scans || []).find(s => s.agent_id === agentId || (hostName && s.hostname === hostName));
  if (matchScan && byId('hostSelect')) {
    byId('hostSelect').value = matchScan.scan_id;
    await loadScan(matchScan.scan_id);
  }
  await switchTab('vuln');
}

async function jumpHostToPkgOps(agentId) {
  if (!agentId) return;
  closeAllEntityModals();
  if (!(state.pkgOpsTargetAgents instanceof Set)) state.pkgOpsTargetAgents = new Set();
  state.pkgOpsTargetAgents.clear();
  state.pkgOpsTargetAgents.add(agentId);
  const sel = byId('pkgOpsAgentSelect');
  if (sel) sel.value = agentId;
  state.pkgOpsReposInitialized = false;
  await switchTab('pkg-ops');
}

async function openSelectedHostsInSecurity() {
  const ids = state.selectedHostClusterIds instanceof Set ? [...state.selectedHostClusterIds] : [];
  if (ids.length === 0) return;
  if (ids.length === 1) {
    await jumpHostToSecurity(ids[0]);
    return;
  }
  const hostnames = ids
    .map(id => (state.agents || []).find(a => a.agent_id === id)?.hostname || id)
    .filter(Boolean);
  await switchTab('fleet-cve');
  const searchEl = byId('fleetSearchInput');
  if (searchEl && hostnames.length > 0) {
    // Show first host or notify selected cluster context
    notify(`선택된 군집 ${ids.length}대(${hostnames.join(', ')}) 기준으로 전체 보안 현황을 검토합니다.`);
  }
}

async function openSelectedHostsInPkgOps() {
  const ids = state.selectedHostClusterIds instanceof Set ? [...state.selectedHostClusterIds] : [];
  if (ids.length === 0) return;
  if (!(state.pkgOpsTargetAgents instanceof Set)) state.pkgOpsTargetAgents = new Set();
  state.pkgOpsTargetAgents.clear();
  ids.forEach(id => state.pkgOpsTargetAgents.add(id));
  const sel = byId('pkgOpsAgentSelect');
  if (sel) sel.value = ids[0];
  state.pkgOpsReposInitialized = false;
  await switchTab('pkg-ops');
  if (typeof renderPkgOpsTargetServerPicker === 'function') renderPkgOpsTargetServerPicker();
  notify(`선택된 ${ids.length}대 서버가 패키지 · 배포판 관리 대상에 지정되었습니다.`);
}

function parseOwnersInput(raw) {
  const seen = new Set();
  const out = [];
  for (const part of String(raw || '').split(/[;,]/)) {
    const t = part.trim();
    if (t && !seen.has(t)) {
      seen.add(t);
      out.push(t);
    }
  }
  return out;
}

function parseKeyValueTagsInput(raw) {
  const tags = {};
  for (const part of String(raw || '').split(/[;,]/)) {
    const t = part.trim();
    if (!t) continue;
    const eq = t.indexOf('=');
    if (eq > 0) {
      const k = t.slice(0, eq).trim();
      const v = t.slice(eq + 1).trim();
      if (k) tags[k] = v;
    } else if (eq === -1) {
      tags[t] = '';
    }
  }
  return tags;
}

function formatTagsInput(tagsObj) {
  if (!tagsObj || typeof tagsObj !== 'object') return '';
  return Object.entries(tagsObj)
    .map(([k, v]) => (v ? `${k}=${v}` : k))
    .join(', ');
}

function appendFactSection(container, heading, lines) {
  const sec = document.createElement('div');
  sec.style.marginBottom = '10px';
  const title = document.createElement('div');
  title.style.fontWeight = '600';
  title.style.marginBottom = '3px';
  title.textContent = heading;
  sec.appendChild(title);
  if (!lines.length) {
    const empty = document.createElement('div');
    empty.style.color = 'var(--muted)';
    empty.textContent = '정보 없음';
    sec.appendChild(empty);
  } else {
    for (const line of lines) {
      const row = document.createElement('div');
      row.className = 'mono';
      row.style.fontSize = '12px';
      row.style.color = 'var(--text)';
      row.textContent = line;
      sec.appendChild(row);
    }
  }
  container.appendChild(sec);
}

function renderHostFactsReadonly(profile) {
  const box = byId('hostFactsReadonly');
  if (!box) return;
  box.replaceChildren();
  if (!profile) {
    box.textContent = '선택된 호스트가 없습니다.';
    return;
  }

  const hw = profile.hardware_facts || {};
  const dnf = profile.dnf_context || {};

  const cpu = hw.cpu || {};
  const cpuLines = [];
  if (cpu.model_name) cpuLines.push(`모델: ${cpu.model_name}`);
  if (cpu.logical_cores !== undefined || cpu.physical_sockets !== undefined) {
    cpuLines.push(`논리 코어: ${cpu.logical_cores ?? 0} · 물리 소켓: ${cpu.physical_sockets ?? 0}`);
  }
  appendFactSection(box, 'CPU', cpuLines);

  const mem = hw.memory || {};
  const memLines = [];
  if (mem.total_mib !== undefined) {
    const totalGib = Math.round((Number(mem.total_mib || 0) / 1024) * 10) / 10;
    const availGib = Math.round((Number(mem.available_mib || 0) / 1024) * 10) / 10;
    memLines.push(`전체: ${mem.total_mib} MiB (${totalGib} GiB) · 가용: ${mem.available_mib ?? 0} MiB (${availGib} GiB)`);
  }
  appendFactSection(box, '메모리', memLines);

  const diskLines = (Array.isArray(hw.disks) ? hw.disks : []).map(d => {
    const totalGib = Math.round((Number(d.total_bytes || 0) / 1073741824) * 10) / 10;
    const availGib = Math.round((Number(d.avail_bytes ?? d.free_bytes ?? 0) / 1073741824) * 10) / 10;
    const fsMeta = [d.fstype, d.device].filter(Boolean).join(' · ');
    const inodePart = Number(d.inodes_total || 0) > 0 ? ` · inode ${d.inode_used_pct ?? 0}%` : '';
    return `${d.mountpoint || '/'}${fsMeta ? ` [${fsMeta}]` : ''}: 여유 ${availGib} / 전체 ${totalGib} GiB (사용 ${d.used_pct ?? 0}%${inodePart})`;
  });
  appendFactSection(box, '스토리지 · 파일시스템 마운트', diskLines);

  const blkDevs = Array.isArray(hw.block_devices) ? hw.block_devices : [];
  if (blkDevs.length > 0) {
    const blkLines = blkDevs.map(b => {
      const szGib = Math.round((Number(b.size_bytes || 0) / 1073741824) * 10) / 10;
      const media = b.transport === 'nvme' ? 'NVMe' : (b.rotational ? 'HDD' : 'SSD');
      const desc = [b.vendor, b.model].filter(Boolean).join(' ').trim();
      return `/dev/${b.name} (${media} · ${szGib} GiB${b.state ? ` · ${b.state}` : ''})${desc ? ` — ${desc}` : ''}`;
    });
    appendFactSection(box, `블록 스토리지 장치 (${blkDevs.length}개)`, blkLines);
  }

  const posture = hw.system_posture || {};
  const proc = profile.latest_proc || {};
  const postureLines = [];
  if (posture.uptime_secs) {
    postureLines.push(`업타임: ${formatUptimeDuration(posture.uptime_secs)} · Load Avg: ${(posture.load_avg_1m ?? 0).toFixed(2)}, ${(posture.load_avg_5m ?? 0).toFixed(2)}, ${(posture.load_avg_15m ?? 0).toFixed(2)}`);
  }
  if (posture.selinux_mode) {
    postureLines.push(`SELinux: ${posture.selinux_mode} · FIPS: ${posture.fips_enabled ? '활성' : '비활성'} · 시간대: ${posture.timezone || 'UTC'}`);
  }
  if (profile.last_sync_trigger) {
    postureLines.push(`최근 동기화 방식: ${formatSyncTriggerLabel(profile.last_sync_trigger)}`);
  }
  const listeners = Array.isArray(proc.listeners) ? proc.listeners : [];
  if (listeners.length > 0) {
    const topL = listeners.slice(0, 12).map(l => `${l.protocol || 'tcp'} ${l.endpoint || '-'}${Array.isArray(l.pids) && l.pids.length ? ` (pid ${l.pids.slice(0, 3).join(',')})` : ''}`);
    postureLines.push(`리스닝 포트 (${listeners.length}개): ${topL.join(' | ')}${listeners.length > 12 ? ` ... 외 ${listeners.length - 12}개` : ''}`);
  }
  if (postureLines.length) {
    appendFactSection(box, '시스템 보안 · 런타임 상태 & 리스닝 포트', postureLines);
  }

  const acct = hw.accounts || {};
  if (acct.total_passwd_accounts !== undefined) {
    const acctLines = [];
    acctLines.push(`전체 /etc/passwd 계정: ${acct.total_passwd_accounts}명 · 로그인 가능 셸: ${acct.login_accounts_count ?? 0}명 · sudo/wheel 권한: ${(acct.sudo_members || []).length ? acct.sudo_members.join(', ') : '없음'}`);
    if (Array.isArray(acct.sudoers_d_files) && acct.sudoers_d_files.length) {
      acctLines.push(`/etc/sudoers.d 규칙 (${acct.sudoers_d_files.length}건): ${acct.sudoers_d_files.join(', ')}`);
    }
    for (const u of (Array.isArray(acct.accounts) ? acct.accounts : []).slice(0, 20)) {
      const sudoTag = Array.isArray(u.sudo_groups) && u.sudo_groups.length ? ` [권한: ${u.sudo_groups.join(',')}]` : '';
      const sshTag = Number(u.ssh_authorized_keys_count || 0) > 0 ? ` · SSH키 ${u.ssh_authorized_keys_count}개` : '';
      acctLines.push(`${u.username} (uid=${u.uid}, shell=${u.shell || '-'}${sshTag})${sudoTag}`);
    }
    appendFactSection(box, '로컬 계정 · 권한 현황 (암호 해시 미수집)', acctLines);
  }

  const dmesg = hw.dmesg || {};
  if (dmesg.available !== undefined) {
    const dmesgLines = [];
    if (!dmesg.available) {
      dmesgLines.push(`커널 dmesg 조회 제한: ${dmesg.note || '권한 없음 (컨테이너 환경)'}`);
    } else {
      dmesgLines.push(`오류 ${dmesg.error_count ?? 0}건 · 경고 ${dmesg.warn_count ?? 0}건 · OOM ${dmesg.oom_events ?? 0} · 디스크 I/O 오류 ${dmesg.disk_io_errors ?? 0} · GPU Xid ${dmesg.gpu_xid_errors ?? 0}`);
      const rec = Array.isArray(dmesg.recent_lines) ? dmesg.recent_lines : [];
      if (rec.length === 0) {
        dmesgLines.push('최근 경고/오류 커널 이벤트 없음');
      } else {
        for (const l of rec.slice(-15)) dmesgLines.push(l);
      }
    }
    appendFactSection(box, '커널 진단 로그 (dmesg 경고 · 오류)', dmesgLines);
  }

  const nonRpm = profile.non_rpm_inventory || hw.non_rpm_inventory || {};
  const nrPkgs = Array.isArray(nonRpm.packages) ? nonRpm.packages : [];
  const nrTotal = Number(nonRpm.total_count || nrPkgs.length || 0);
  const nrLines = [];
  if (nonRpm.scanned_at) {
    const ecoEntries = nonRpm.ecosystems && typeof nonRpm.ecosystems === 'object'
      ? Object.entries(nonRpm.ecosystems).map(([k, v]) => `${k}: ${v}`).join(', ')
      : '';
    nrLines.push(`최근 Non-RPM 스캔: ${formatUnixLocalTime(nonRpm.scanned_at)} (${nonRpm.duration_ms ?? 0}ms) · 총 ${nrTotal}개${ecoEntries ? ` (${ecoEntries})` : ''} · RPM 소유 제외 ${nonRpm.skipped_rpm_owned ?? 0}건`);
    for (const p of nrPkgs.slice(0, 25)) {
      nrLines.push(`[${p.ecosystem || '-'}] ${p.name || '-'}${p.version ? `==${p.version}` : ''}${p.origin_file ? ` (${p.origin_file})` : ''}`);
    }
    if (nrPkgs.length > 25) {
      nrLines.push(`... 외 ${nrPkgs.length - 25}개 항목 (상단 'Non-RPM 심층 스캔'으로 최신 갱신 가능)`);
    }
  } else {
    nrLines.push('아직 Non-RPM 스캔 이력이 없습니다. (12시간 주기 자동 보고 또는 상단 "Non-RPM 심층 스캔" 버튼으로 즉시 수집)');
  }
  appendFactSection(box, `Non-RPM 소프트웨어 인벤토리 (${nrTotal}개)`, nrLines);

  const macMode = hw.mac_mode || 'off';
  const netLines = (Array.isArray(hw.network) ? hw.network : []).map(n => {
    const ips = [...(n.ipv4 || []), ...(n.ipv6 || [])].join(', ') || 'IP 없음';
    const macPart = n.mac ? ` · MAC ${n.mac}` : (macMode === 'off' ? ' · MAC 비공개(off)' : '');
    return `${n.name || '-'} [${n.operstate || '?'}]: ${ips}${macPart}`;
  });
  appendFactSection(box, `네트워크 (MAC 모드: ${macMode})`, netLines);

  const gpu = hw.gpu || {};
  const gpuLines = [];
  if (gpu.driver_version) gpuLines.push(`NVIDIA 드라이버: ${gpu.driver_version}`);
  if (Array.isArray(gpu.devices) && gpu.devices.length) {
    for (const g of gpu.devices) {
      gpuLines.push(`${g.name || 'GPU'} · ${g.memory_total_mib || 0} MiB · ${g.uuid || '-'}`);
    }
  } else if (Array.isArray(gpu.pci_devices) && gpu.pci_devices.length) {
    for (const p of gpu.pci_devices) {
      gpuLines.push(`PCI ${p.pci_slot || '-'} (vendor=${p.vendor || ''}, device=${p.device || ''}, class=${p.class || ''})`);
    }
  } else if (gpu.gpu_count > 0) {
    gpuLines.push(`감지된 GPU 수: ${gpu.gpu_count}`);
  } else {
    gpuLines.push('감지된 NVIDIA GPU 없음');
  }
  appendFactSection(box, 'GPU', gpuLines);

  const ibList = Array.isArray(hw.infiniband) ? hw.infiniband : [];
  const ibLines = [];
  for (const hca of ibList) {
    const ports = Array.isArray(hca.ports) ? hca.ports : [];
    if (!ports.length) {
      ibLines.push(`${hca.name || 'hca'}: 포트 정보 없음`);
    } else {
      for (const p of ports) {
        ibLines.push(`${hca.name || 'hca'} port ${p.port || '?'}: ${p.state || '-'} (${p.link_rate || '-'})`);
      }
    }
  }
  if (!ibLines.length) ibLines.push('감지된 InfiniBand/RDMA HCA 없음');
  appendFactSection(box, 'InfiniBand / RDMA', ibLines);

  const dnfLines = [];
  if (dnf.running_kernel) dnfLines.push(`실행 커널(uname -r): ${dnf.running_kernel}`);
  if (dnf.releasever) dnfLines.push(`releasever: ${dnf.releasever}`);
  if (dnf.installonly_limit) dnfLines.push(`installonly_limit: ${dnf.installonly_limit}`);
  if (Array.isArray(dnf.active_modules) && dnf.active_modules.length) {
    dnfLines.push(`활성 모듈: ${dnf.active_modules.join(', ')}`);
  }
  if (Array.isArray(dnf.versionlock) && dnf.versionlock.length) {
    dnfLines.push(`versionlock (${dnf.versionlock.length}건): ${dnf.versionlock.join(', ')}`);
  }
  appendFactSection(box, 'DNF / OS 정책 컨텍스트', dnfLines);
}

function populateHostMetadataForm(profile) {
  const agt = profile?.agent || {};
  const meta = profile?.operator_meta || {};
  const title = byId('hostDetailTitle');
  const sub = byId('hostDetailSubtitle');
  if (title) {
    title.textContent = agt.hostname
      ? `호스트 상세 · ${agt.hostname} (${agt.agent_id || ''})`
      : '호스트 상세 · 하드웨어(CPU/RAM/GPU/IB) & 운영 메타데이터 편집';
  }
  if (sub) {
    const ts = profile?.facts_collected_at ? new Date(profile.facts_collected_at * 1000).toISOString() : '수집 이력 없음';
    sub.textContent = `OS: ${agt.os_name || '-'} ${agt.os_version || ''} (${agt.arch || '-'}) · 자동 수집 시각: ${ts}`;
  }
  if (byId('hostMetaOwners')) byId('hostMetaOwners').value = Array.isArray(meta.owners) ? meta.owners.join(', ') : '';
  if (byId('hostMetaCriticality')) byId('hostMetaCriticality').value = meta.criticality || '';
  if (byId('hostMetaGroup')) byId('hostMetaGroup').value = meta.host_group || '';
  if (byId('hostMetaMaintWindow')) byId('hostMetaMaintWindow').value = meta.maintenance_window || '';
  if (byId('hostMetaDescription')) byId('hostMetaDescription').value = meta.description || '';
  if (byId('hostMetaLocation')) byId('hostMetaLocation').value = meta.location || '';
  if (byId('hostMetaTags')) byId('hostMetaTags').value = formatTagsInput(meta.tags);
  if (byId('hostMetaNotes')) byId('hostMetaNotes').value = meta.notes || '';
  if (byId('hostMetaUpdatedInfo')) {
    byId('hostMetaUpdatedInfo').textContent = meta.updated_at
      ? `마지막 수정: ${meta.updated_by || '-'} (${new Date(meta.updated_at * 1000).toISOString()})`
      : '운영자 수정 이력 없음';
  }
}

async function selectHostProfile(agentId) {
  if (!agentId) return;
  state.selectedHostAgentId = agentId;
  const statusEl = byId('hostMetaSaveStatus');
  if (statusEl) statusEl.textContent = '';
  const res = await maintenanceFetch('superadmin', `/api/v1/agents/${encodeURIComponent(agentId)}/profile`);
  if (!res) return;
  const data = await res.json();
  if (!res.ok) {
    notify('호스트 프로필 조회 실패: ' + (data.error || res.status));
    return;
  }
  state.selectedHostProfile = data;
  renderHostFactsReadonly(data);
  populateHostMetadataForm(data);
  await loadHostPatchHistoryForScope(agentId, 'hosts');
}

function renderHostPatchHistoryTable(tbodyId, badgeId, jobs, statusFilter = '') {
  const tbody = byId(tbodyId);
  const badge = byId(badgeId);
  const list = Array.isArray(jobs) ? jobs : [];
  const total = list.length;
  const doneCnt = list.filter(j => j.status === 'completed').length;
  const failCnt = list.filter(j => ['failed', 'rejected', 'rolled_back'].includes(String(j.status || ''))).length;
  const runCnt = Math.max(0, total - doneCnt - failCnt);

  if (badge) {
    if (total === 0) {
      badge.textContent = '이력 없음 (0건)';
      badge.className = 'pill pill-muted';
    } else {
      const latestTs = list[0] ? formatUnixLocalTime(list[0].finished_at || list[0].created_at) : '';
      badge.textContent = `총 ${total}건 · 완료 ${doneCnt}${failCnt > 0 ? ` · 실패 ${failCnt}` : ''}${runCnt > 0 ? ` · 진행 ${runCnt}` : ''}${latestTs ? ` · 최근 ${latestTs}` : ''}`;
      badge.className = failCnt > 0 ? 'pill pill-important' : (runCnt > 0 ? 'pill pill-dep' : 'pill pill-safe');
    }
  }
  if (!tbody) return;
  const filtered = list.filter(j => {
    const st = String(j.status || '').toLowerCase();
    if (statusFilter === 'completed') return st === 'completed';
    if (statusFilter === 'failed') return ['failed', 'rejected', 'rolled_back'].includes(st);
    if (statusFilter === 'running') return !['completed', 'failed', 'rejected', 'rolled_back'].includes(st);
    return true;
  });
  tbody.textContent = '';
  if (filtered.length === 0) {
    const tr = domEl('tr');
    const td = domEl('td', { text: total === 0 ? '이 서버에 기록된 패치·작업 이력이 아직 없습니다.' : '선택한 상태 조건에 해당하는 작업이 없습니다.' });
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  filtered.forEach(j => {
    const target = buildNodeJobTargetSummary(j);
    const timing = formatNodeJobTiming(j);
    const st = String(j.status || 'unknown');
    const stCls = st === 'completed' ? 'pill-safe' : (st === 'failed' || st === 'rejected' ? 'pill-critical' : (st === 'rolled_back' ? 'pill-important' : 'pill-moderate'));
    const tr = domEl('tr', {},
      domEl('td', {},
        buildJobLink(j.job_id || ''),
        j.batch_id ? domEl('div', { style: 'margin-top:2px;' }, buildBatchLink(j.batch_id)) : null
      ),
      domEl('td', { title: target.tooltip },
        domEl('div', { style: 'font-weight:600;', text: target.headline }),
        domEl('div', { className: 'mono has-tip', style: 'font-size:11px;color:var(--muted);', title: target.tooltip, text: target.preview || j.action_kind || '' })
      ),
      domEl('td', {},
        domEl('div', { style: 'font-weight:600;', text: j.actor || '-' }),
        domEl('div', { style: 'font-size:11px;color:var(--muted);max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;', title: j.reason || '', text: j.reason || '-' })
      ),
      domEl('td', { title: timing.tooltip },
        domEl('div', { className: 'mono', style: 'font-size:11px;', text: timing.mainTime }),
        domEl('div', { style: 'font-size:11px;color:var(--muted);', text: timing.subText || '' })
      ),
      domEl('td', {}, domEl('span', { className: `pill ${stCls}`, title: j.error_reason || '', text: st })),
      domEl('td', { className: 'mono', style: 'font-size:11px;', text: `${formatPlannerBytes(j.bytes_streamed || 0)}${j.tx_id ? ` · tx#${j.tx_id}` : ''}` }),
      domEl('td', {}, domEl('div', { className: 'toolbar-group' },
        domEl('button', { type: 'button', className: 'sm primary', text: '로그 모달', dataset: { click: 'openNodeOpsLogModal', args: JSON.stringify([j.job_id]) } }),
        domEl('button', { type: 'button', className: 'sm', text: '증적 CSV', dataset: { click: 'downloadJobEvidence', args: JSON.stringify([j.job_id, 'csv']) } })
      ))
    );
    tbody.appendChild(tr);
  });
}

async function loadHostPatchHistoryForScope(agentId, scope = 'hosts') {
  if (!agentId) return;
  const res = await apiFetch(`/api/v1/node-ops/jobs?agent_id=${encodeURIComponent(agentId)}&limit=50`);
  const jobs = (res && res.ok) ? await res.json().catch(() => []) : [];
  const list = Array.isArray(jobs) ? jobs : (Array.isArray(jobs?.jobs) ? jobs.jobs : []);
  if (!state.hostPatchHistory || typeof state.hostPatchHistory !== 'object') state.hostPatchHistory = {};
  state.hostPatchHistory[agentId] = list;
  if (scope === 'hosts') {
    const f = byId('hostHistoryStatusFilter')?.value || '';
    renderHostPatchHistoryTable('hostHistoryBody', 'hostHistorySummaryBadge', list, f);
  } else if (scope === 'vuln') {
    renderHostPatchHistoryTable('vulnHostHistoryBody', 'vulnHostHistoryBadge', list, '');
  } else if (scope === 'pkgOps') {
    renderHostPatchHistoryTable('pkgOpsHostHistoryBody', 'pkgOpsHostHistoryBadge', list, '');
  }
}

function renderSelectedHostPatchHistory() {
  const aid = state.selectedHostAgentId;
  const list = (aid && state.hostPatchHistory && state.hostPatchHistory[aid]) ? state.hostPatchHistory[aid] : [];
  const f = byId('hostHistoryStatusFilter')?.value || '';
  renderHostPatchHistoryTable('hostHistoryBody', 'hostHistorySummaryBadge', list, f);
}

async function reloadSelectedHostHistory() {
  if (!state.selectedHostAgentId) {
    notify('먼저 목록에서 호스트를 선택하세요.');
    return;
  }
  await loadHostPatchHistoryForScope(state.selectedHostAgentId, 'hosts');
}

async function reloadSelectedHostProfile() {
  if (!state.selectedHostAgentId) {
    notify('먼저 목록에서 호스트를 선택하세요.');
    return;
  }
  await selectHostProfile(state.selectedHostAgentId);
}

async function refreshAgentsList() {
  const res = await maintenanceFetch('superadmin', '/api/v1/agents');
  if (!res || !res.ok) return;
  const list = await res.json();
  if (Array.isArray(list)) {
    state.agentsAvailable = true;
    state.agents = list;
    renderAgentsTable();
  }
}

async function saveHostMetadata() {
  const agentId = state.selectedHostAgentId;
  const statusEl = byId('hostMetaSaveStatus');
  if (!agentId) {
    notify('먼저 목록에서 호스트를 선택하세요.');
    if (statusEl) statusEl.textContent = '선택된 호스트가 없습니다.';
    return;
  }
  const payload = {
    owners: parseOwnersInput(byId('hostMetaOwners')?.value || ''),
    description: (byId('hostMetaDescription')?.value || '').trim(),
    tags: parseKeyValueTagsInput(byId('hostMetaTags')?.value || ''),
    host_group: (byId('hostMetaGroup')?.value || '').trim(),
    criticality: (byId('hostMetaCriticality')?.value || '').trim(),
    maintenance_window: (byId('hostMetaMaintWindow')?.value || '').trim(),
    location: (byId('hostMetaLocation')?.value || '').trim(),
    notes: (byId('hostMetaNotes')?.value || '').trim()
  };
  const res = await maintenanceFetch('superadmin', `/api/v1/agents/${encodeURIComponent(agentId)}/metadata`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) {
    const msg = '메타데이터 저장 실패: ' + (data.error || res.status);
    if (statusEl) statusEl.textContent = msg;
    notify(msg);
    return;
  }
  if (statusEl) statusEl.textContent = '운영 메타데이터가 저장되고 감사 로그에 기록되었습니다.';
  notify(`호스트 ${agentId} 운영 메타데이터 저장 완료`);
  if (state.selectedHostProfile) {
    state.selectedHostProfile.operator_meta = data.operator_meta || data;
    populateHostMetadataForm(state.selectedHostProfile);
  }
  await refreshAgentsList();
}

async function exportHostMetadataCsv() {
  const statusEl = byId('hostMetaCsvStatus');
  const res = await maintenanceFetch('superadmin', '/api/v1/hosts/metadata/export.csv');
  if (!res) return;
  if (!res.ok) {
    const errText = await res.text();
    if (statusEl) statusEl.textContent = 'CSV 내보내기 실패: ' + errText;
    notify('CSV 내보내기 실패');
    return;
  }
  const csvText = await res.text();
  if (typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function' && typeof Blob !== 'undefined') {
    const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'hosts-metadata.csv';
    document.body?.appendChild?.(a);
    a.click();
    a.remove?.();
    URL.revokeObjectURL(url);
  }
  if (statusEl) statusEl.textContent = `CSV 내보내기 완료 (${csvText.length} bytes)`;
  notify('호스트 메타데이터 CSV 내보내기 완료');
}

async function importHostMetadataCsv() {
  const statusEl = byId('hostMetaCsvStatus');
  const fileInput = byId('importHostMetaCsvFile');
  const file = fileInput?.files?.[0];
  if (!file) {
    notify('가져올 CSV 파일을 먼저 선택하세요.');
    if (statusEl) statusEl.textContent = '선택된 CSV 파일이 없습니다.';
    return;
  }
  const csvText = await file.text();
  const res = await maintenanceFetch('superadmin', '/api/v1/hosts/metadata/import.csv', {
    method: 'POST',
    headers: { 'Content-Type': 'text/csv; charset=utf-8' },
    body: csvText
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) {
    const msg = 'CSV 가져오기 실패: ' + (data.error || res.status);
    if (statusEl) statusEl.textContent = msg;
    notify(msg);
    return;
  }
  const errNote = Array.isArray(data.errors) && data.errors.length
    ? ` · 오류 ${data.errors.length}건 (${data.errors.slice(0, 3).join('; ')})`
    : '';
  const summary = `CSV 반영 완료: 갱신 ${data.updated ?? 0}건, 건너뜀 ${data.skipped ?? 0}건${errNote}`;
  if (statusEl) statusEl.textContent = summary;
  notify(summary);
  await refreshAgentsList();
  if (state.selectedHostAgentId) {
    await selectHostProfile(state.selectedHostAgentId);
  }
}

async function assignHostAdmin(agentId, adminUsername) {
  const res = await apiFetch(`/api/v1/agents/${encodeURIComponent(agentId)}/assign-admin`, {
    method: 'POST',
    headers: adminHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ admin_username: adminUsername })
  });
  if (!res.ok) {
    renderAgentsTable();
    notify('담당 관리자 변경 실패: ' + await res.text());
    return;
  }
  notify(`담당 관리자가 '${adminUsername || '미할당'}'(으)로 변경되었습니다.`);
  await refreshAll(state.currentScanId);
}

async function revokeAgent(agentId) {
  const res = await apiFetch(`/api/v1/agents/${encodeURIComponent(agentId)}/revoke`, {
    method: 'POST',
    headers: adminHeaders()
  });
  if (!res.ok) { alert('토큰 회수 실패'); return; }
  notify(`에이전트 ${agentId} 토큰 회수 완료`);
  await refreshAll(state.currentScanId);
}

async function removeAgent(agentId) {
  if (!confirm(`호스트 에이전트(${agentId})와 연결된 스캔을 제어판에서 영구 제거할까요?`)) return;
  const res = await apiFetch(`/api/v1/agents/${encodeURIComponent(agentId)}?remove_scans=true`, {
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
  const res = await apiFetch(`/api/v1/scans/${encodeURIComponent(state.currentScanId)}`, {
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
    box.textContent = state.campaignsAvailable
      ? '생성된 배포 캠페인이 없습니다.'
      : (state.campaignsRetired
        ? '미서명 캠페인 배포가 비활성화되었습니다. 승인된 서명 계획은 rhel-node-server를 통해 전달됩니다.'
        : '캠페인 조회 권한을 확인하세요.');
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
    tbody.innerHTML = emptyRow(6, state.jobsAvailable
      ? '생성된 패치 작업이 없습니다.'
      : (state.jobsRetired
        ? '미서명 원격 패치 작업이 비활성화되었습니다. 승인된 서명 계획(rhel-node-server)을 사용하세요.'
        : '패치 작업 조회 권한을 확인하세요.'));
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
    const batchMatch = `${e.target || ''} ${e.detail || ''}`.match(/\b(nbatch-[A-Za-z0-9_-]+)\b/);
    const jobMatch = `${e.target || ''} ${e.detail || ''}`.match(/\b(njob-[0-9]+)\b/);
    const traceBtns = [
      batchMatch ? `<button type="button" class="sm" style="margin-left:6px;" data-click="jumpToBatchFromAudit" data-args="${escapeHtml(JSON.stringify([batchMatch[1]]))}">배치 보기</button><button type="button" class="sm" style="margin-left:4px;" data-click="downloadBatchEvidence" data-args="${escapeHtml(JSON.stringify([batchMatch[1], 'csv']))}">증적 CSV</button>` : '',
      jobMatch ? `<button type="button" class="sm" style="margin-left:6px;" data-click="jumpToJobFromAudit" data-args="${escapeHtml(JSON.stringify([jobMatch[1]]))}">로그 보기</button>` : ''
    ].filter(Boolean).join('');
    const targetHtml = /^agt-/.test(String(e.target || ''))
      ? `<button type="button" class="entity-link mono" data-click="openHostDetailPage" data-args="${escapeHtml(JSON.stringify([e.target]))}">${escapeHtml(e.target)}</button>`
      : (/^nbatch-/.test(String(e.target || ''))
        ? `<button type="button" class="entity-link mono" data-click="jumpToBatchFromAudit" data-args="${escapeHtml(JSON.stringify([e.target]))}">${escapeHtml(e.target)}</button>`
        : escapeHtml(e.target));
    return `<tr>
      <td class="mono">#${escapeHtml(e.seq)}</td>
      <td class="mono">${escapeHtml(dt)}</td>
      <td class="mono"><strong>${escapeHtml(e.actor)}</strong></td>
      <td class="mono" style="color:var(--accent);">${escapeHtml(e.action)}</td>
      <td class="mono">${targetHtml}</td>
      <td><span class="pill ${escapeHtml(cls)}">${escapeHtml(e.status)}</span></td>
      <td style="font-size:11.5px;">${escapeHtml(e.detail)}${traceBtns}</td>
      <td class="mono" style="color:var(--muted);">${escapeHtml((e.prev_hash||'').slice(0,10))}… → <span style="color:var(--text);">${escapeHtml((e.entry_hash||'').slice(0,12))}…</span></td>
    </tr>`;
  }).join('');
}

// --- TAB 7: System Daemon Status & Self-Upgrade ---
let systemRequest = 0;
async function loadSystemStatus() {
  const seq = ++systemRequest;
  const res = await maintenanceFetch('superadmin', '/api/v1/system/status');
  if (!res) return;
  const sys = await res.json();
  if (seq !== systemRequest) return;
  if (!res.ok) { notify(sys.error); return; }
  renderSystemStatus(sys);
}

async function compactSystemDb() {
  const box = byId('sysOpsResultBox');
  if (box) { box.style.display = 'block'; box.textContent = '고아 스냅샷/캐시 정리 및 SQLite VACUUM 실행 중...'; }
  const res = await maintenanceFetch('superadmin', '/api/v1/mirror-ops/db/compact', { method: 'POST' });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = 'DB 정리 실패: ' + (out.error || res.status);
    if (box) box.textContent = msg;
    notify(msg);
    return;
  }
  const msg = `DB 정리 및 VACUUM 완료: 삭제된 고아 스냅샷 ${out.purged_snapshots || 0}건 · 캐시 ${out.purged_caches || 0}건 · 압축 성공=${out.compacted ? '예' : '아니오'}`;
  if (box) box.textContent = msg;
  notify(msg);
}

function downloadStateBackup() {
  window.location.href = '/api/v1/mirror-ops/backup/state';
}

async function loadAlertWebhookConfig() {
  const res = await maintenanceFetch('superadmin', '/api/v1/system/alerts/config', { cache: 'no-store' });
  if (!res || !res.ok) return;
  const cfg = await res.json().catch(() => ({}));
  const urlEl = byId('alertWebhookUrl');
  const failEl = byId('alertOnJobFail');
  const kevEl = byId('alertOnKev');
  const offEl = byId('alertOnOffline');
  const badge = byId('alertWebhookBadge');
  if (urlEl) urlEl.value = cfg.webhook_url || '';
  if (failEl) failEl.checked = cfg.on_job_failure !== false;
  if (kevEl) kevEl.checked = cfg.on_kev_detected !== false;
  if (offEl) offEl.checked = Boolean(cfg.on_agent_offline);
  if (badge) {
    badge.textContent = cfg.webhook_url ? '활성화됨' : '미설정';
    badge.className = cfg.webhook_url ? 'pill pill-safe' : 'pill pill-muted';
  }
}

async function saveAlertWebhookConfig() {
  const payload = {
    webhook_url: (byId('alertWebhookUrl')?.value || '').trim(),
    on_job_failure: Boolean(byId('alertOnJobFail')?.checked),
    on_kev_detected: Boolean(byId('alertOnKev')?.checked),
    on_agent_offline: Boolean(byId('alertOnOffline')?.checked)
  };
  const res = await maintenanceFetch('superadmin', '/api/v1/system/alerts/config', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  const st = byId('alertWebhookResult');
  if (!res.ok) {
    const msg = '알림 설정 저장 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    notify(msg);
    return;
  }
  const msg = payload.webhook_url ? '운영 알림 웹훅 설정이 저장되었습니다.' : '운영 알림 웹훅이 비활성화되었습니다.';
  if (st) st.textContent = msg;
  notify(msg);
  await loadAlertWebhookConfig();
}

async function testAlertWebhook() {
  const st = byId('alertWebhookResult');
  if (st) st.textContent = '테스트 알림 발송 중...';
  const res = await maintenanceFetch('superadmin', '/api/v1/system/alerts/test', { method: 'POST' });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  const msg = res.ok
    ? `테스트 알림 발송 성공 (HTTP ${out.status || 200})`
    : '테스트 알림 발송 실패: ' + (out.error || res.status);
  if (st) st.textContent = msg;
  notify(msg);
}

function renderSystemStatus(sys) {
  const p = sys.privilege || {};
  const u = sys.updater || {};
  state.lastUpdaterConfig = u;

  document.getElementById('updCfgPathBadge').textContent = sys.updater_config_path || 'data/config/updater.json';
  document.getElementById('updMode').value = u.mode || 'github';
  document.getElementById('updGithubRepo').value = u.github_repo || '';
  document.getElementById('updGithubToken').value = u.has_github_token ? '********' : '';
  const clearTok = document.getElementById('updClearGithubToken');
  if (clearTok) clearTok.checked = false;
  document.getElementById('updInternalUrl').value = u.internal_manifest_url || '';
  document.getElementById('updTimeout').value = u.timeout_secs || 15;
  document.getElementById('updProxyUrl').value = u.proxy_url || '';
  const clearProxy = document.getElementById('updClearProxyUrl');
  if (clearProxy) clearProxy.checked = false;
  document.getElementById('updVerifyTls').checked = u.verify_tls !== false;
  document.getElementById('updCheckStartup').checked = !!u.check_on_startup;
  document.getElementById('updPrerelease').checked = !!u.allow_prerelease;

  const lastCheck = sys.last_update_check
    ? `<div class="check-step"><span>최근 릴리스 확인</span><span class="mono">${escapeHtml(sys.last_update_check.skipped ? 'Skip됨' : `${sys.last_update_check.current_version} → ${sys.last_update_check.latest_version}`)} (${escapeHtml(sys.last_update_check.mode)})</span></div>`
    : '';
  document.getElementById('sysStatusSteps').innerHTML = `
    <div class="check-step"><span>실행 바이너리 버전 / 플랫폼</span><span class="mono"><strong>v${escapeHtml(sys.version)}</strong> (${escapeHtml(sys.os)}/${escapeHtml(sys.arch)})</span></div>
    <div class="check-step"><span>활성 서버 PID & 바인드 주소</span><span class="mono">PID <strong>${escapeHtml(sys.pid)}</strong> · ${escapeHtml(sys.addr)}</span></div>
    <div class="check-step"><span>Non-Root 최소 권한 검증 (<code>euid != 0</code>)</span><span class="pill ${escapeHtml(p.is_non_root ? 'pill-safe' : 'pill-kev')}">${escapeHtml(p.is_non_root ? `PASS ✓ (uid=${p.uid}, gid=${p.gid})` : `ROOT (uid=0)`)}</span></div>
    <div class="check-step"><span>콘솔/SSH 종료 후 세션 독립 유지 (<code>setsid</code> / <code>SIGHUP</code> 면역)</span><span class="pill ${escapeHtml(p.session_detached ? 'pill-safe' : 'pill-dep')}">${escapeHtml(p.session_detached ? 'Detached Daemon (TTY 분리됨)' : 'Foreground Console (SIGHUP 면역 활성)')}</span></div>
    <div class="check-step"><span>PID 파일 / 데몬 로그 경로</span><span class="mono">${escapeHtml(sys.pid_file)} · ${escapeHtml(sys.log_file)}</span></div>
    <div class="check-step"><span>롤백 백업 바이너리 (<code>.prev</code>) 보유</span><span class="pill ${escapeHtml(sys.has_rollback_backup ? 'pill-safe' : 'pill-muted')}">${escapeHtml(sys.has_rollback_backup ? '백업 있음' : '백업 없음')}</span></div>
    ${lastCheck}
  `;
}

async function saveUpdaterConfig() {
  const seq = ++systemRequest;
  const payload = {
    mode: document.getElementById('updMode').value,
    github_api_base: (state.lastUpdaterConfig && state.lastUpdaterConfig.github_api_base) || '',
    github_repo: document.getElementById('updGithubRepo').value.trim(),
    github_token: document.getElementById('updGithubToken').value,
    clear_github_token: !!document.getElementById('updClearGithubToken')?.checked,
    internal_manifest_url: document.getElementById('updInternalUrl').value.trim(),
    timeout_secs: Number(document.getElementById('updTimeout').value) || 15,
    proxy_url: document.getElementById('updProxyUrl').value.trim(),
    clear_proxy_url: !!document.getElementById('updClearProxyUrl')?.checked,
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
  if (seq !== systemRequest) return;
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
  cancelled: ['취소됨', 'pill-muted'],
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
    payload.auto_activate = !!byId(prefix + 'Activate')?.checked;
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
    if (currentView === 'secdb' && hasAccess('reload')) {
      pollTimer = setTimeout(() => pollSecDbJobs().catch(reportRequestError), 5000);
    }
  }
}

async function refreshSecDbJobs() {
  const seq = ++jobsRequest;
  const box = byId('secdbJobsBox');
  const token = getToken('reload');
  if (!hasAccess('reload')) { lastSecDbJobsHtml = ''; box.textContent = '로그인하거나 저장소 토큰을 입력하면 작업 기록을 볼 수 있습니다.'; return; }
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
  else { lastSecDbJobsHtml = ''; box.textContent = '작업 기록을 조회할 수 없습니다. 접근 토큰을 확인하세요.'; }
}

function jobButton(action, args, label) {
  return '<button class="sm" data-click="' + action + '" data-args="' +
    escapeHtml(JSON.stringify(args)) + '">' + escapeHtml(label) + '</button>';
}

function describeSecDbError(message) {
  if (!message) return '보안 자료 처리에 실패했습니다.';
  if (message.includes('invalid Sec-DB package')) {
    return '서명된 .secdb 패키지 형식이 아닙니다. 미서명 .sqlite.zst 파일은 rhel-secdb export로 서명하거나 작업 목록의 [서명 후 바로 적용]을 사용하세요. (' + message + ')';
  }
  if (message.includes('signature verification rejected')) {
    return '서명 검증에 실패했습니다. 신뢰 저장소(trust)의 서명 키, 유효 기간, 또는 순번(이전 적용 순번보다 커야 함)을 확인하세요. (' + message + ')';
  }
  if (message.includes('verifier unavailable')) {
    return '서버에 신뢰 저장소(RHEL_TRUST_DIR 또는 ~/.config/rhel-manager/trust)가 연결되지 않았습니다. (' + message + ')';
  }
  if (message.includes('size limit exceeded')) {
    return '파일 크기가 서버 허용 상한을 넘었습니다. (' + message + ')';
  }
  return message;
}

let lastSecDbJobsHtml = '';

function renderSecDbJobs() {
  if (!state.secDbJobs) return;
  const jobs = listItems('secdbJobsBox', state.secDbJobs, j => j.job_id,
    j => [j.job_id, jobKinds[j.kind], jobStates[j.status]?.[0], j.error]);
  const canPublish = state.secDbImportStatus?.signing_available === true;
  const nextHtml = jobs.map(j => {
    const [status, cls] = jobStates[j.status] || [j.status, 'pill-muted'];
    const sortedArtifacts = [...(j.artifacts || [])].sort((a, b) =>
      Number(b.name.endsWith('.secdb')) - Number(a.name.endsWith('.secdb')) || a.name.localeCompare(b.name));
    const artifacts = sortedArtifacts.map(a => jobButton('downloadSecDbArtifact', [j.job_id, a.name], a.name));
    const hasDb = (j.artifacts || []).some(a =>
      a.name.endsWith('.sqlite.zst') || a.name.endsWith('.sqlite') || a.name.endsWith('.json'));
    const controls = [jobButton('showSecDbLog', [j.job_id], '로그 열기'), ...artifacts];
    if (j.status === 'queued' || j.status === 'running') {
      controls.push('<button class="sm danger" data-click="cancelSecDbJob" data-args="' +
        escapeHtml(JSON.stringify([j.job_id])) + '"' + (j.cancel_requested ? ' disabled' : '') + '>' +
        (j.cancel_requested ? '취소 요청 중…' : '작업 취소') + '</button>');
    }
    if (j.status === 'succeeded' && (j.kind === 'build_all' || j.kind === 'sync') && hasDb && canPublish) {
      controls.push('<button class="sm primary" data-click="publishSecDbJob" data-args="' +
        escapeHtml(JSON.stringify([j.job_id])) + '">서명 후 바로 적용</button>');
    }
    if (j.status === 'succeeded' || j.status === 'failed' || j.status === 'cancelled') {
      controls.push('<button class="sm danger" data-click="deleteSecDbJob" data-args="' +
        escapeHtml(JSON.stringify([j.job_id])) + '">삭제</button>');
    }
    return '<div class="job-record"><strong>' + escapeHtml(jobKinds[j.kind] || j.kind) + '</strong> ' +
      '<span class="pill ' + cls + '">' + escapeHtml(status) + '</span><div class="mono">' + escapeHtml(j.job_id) +
      '</div><p>' + escapeHtml(j.error || (j.log_tail || []).at(-1) || '') + '</p><div class="toolbar-group">' +
      controls.join(' ') + '</div></div>';
  }).join('') || (state.secDbJobs.length ? '검색 조건에 맞는 작업이 없습니다.' : '아직 보안 자료 작업이 없습니다.');
  if (nextHtml !== lastSecDbJobsHtml) {
    lastSecDbJobsHtml = nextHtml;
    byId('secdbJobsBox').innerHTML = nextHtml;
  }
}

async function cancelSecDbJob(id) {
  const res = await maintenanceFetch('reload', secDbJobPath + '/' + encodeURIComponent(id) + '/cancel', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}'
  });
  if (!res) return;
  let data = null;
  try { data = await res.json(); } catch { /* ignore */ }
  if (!res.ok) { notify(data?.error || '작업을 취소하지 못했습니다.'); return; }
  notify(`작업 ${id} 취소를 요청했습니다.`);
  lastSecDbJobsHtml = '';
  await refreshSecDbJobs();
}

function formatRescanSuffix(data) {
  const rs = (data && data.rescan) ? data.rescan : data;
  if (!rs || rs.reanalyzed_hosts == null) return '';
  const ms = rs.elapsed_ms != null ? rs.elapsed_ms : rs.rescan_ms;
  return ` · 전사 인벤토리 ${rs.reanalyzed_hosts}대 즉시 재스캔 (취약점 ${rs.total_findings || 0}건 · KEV ${rs.kev_findings || 0}건${ms != null ? ` · ${ms}ms` : ''})`;
}

async function refreshAllSecurityViewsAfterSecDb() {
  state.fleetCves = null;
  const tasks = [
    refreshAll(state.currentScanId),
    loadSecDbImportStatus(),
    loadSecDbCatalog(),
    loadSecDbPackSnapshots().catch(() => {})
  ];
  if (hasAccess('superadmin')) {
    tasks.push(loadFleetCves().catch(() => {}));
    if (state.fleetCveGroupMode === 'non-rpm') {
      tasks.push(loadFleetNonRpm().catch(() => {}));
    }
  }
  await Promise.all(tasks);
}

async function rescanAllInventoriesNow() {
  const box = byId('secdbImportResult');
  if (box) {
    box.style.display = 'block';
    box.textContent = '현재 적용된 Sec-DB 기준으로 전사 호스트 인벤토리를 즉시 재스캔하고 있습니다…';
  }
  const res = await maintenanceFetch('superadmin', '/api/v1/vulns/rescan-all', { method: 'POST' });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = '전사 인벤토리 재스캔 실패: ' + (out.error || res.status);
    if (box) box.textContent = msg;
    notify(msg);
    return;
  }
  const msg = `전사 인벤토리 재스캔 완료${formatRescanSuffix(out)}`;
  if (box) box.textContent = msg;
  notify(msg);
  await refreshAllSecurityViewsAfterSecDb();
}

async function publishSecDbJob(id) {
  const box = byId('secdbImportResult');
  box.style.display = 'block';
  box.textContent = id + ' 산출물에 서명·검증 후 반영 및 전사 인벤토리 재스캔 중…';
  const res = await maintenanceFetch('reload', secDbJobPath + '/' + encodeURIComponent(id) + '/publish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}'
  });
  if (!res) return;
  let data = null;
  try { data = await res.json(); } catch { /* ignore */ }
  if (!res.ok) {
    box.textContent = describeSecDbError(data?.error || ('HTTP ' + res.status));
    return;
  }
  const suffix = formatRescanSuffix(data);
  box.textContent = `서명·검증 후 반영 완료 · 판본 ${data.version} (순번 #${data.sequence_number}, 패키지 ${data.package_artifact})${suffix}`;
  notify('보안 자료 반영 및 전사 인벤토리 재스캔 완료' + suffix);
  await Promise.all([refreshSecDbJobs(), refreshAllSecurityViewsAfterSecDb()]);
}

async function deleteSecDbJob(id) {
  if (!confirm(`작업 기록 '${id}'와 작업 폴더를 삭제할까요?`)) return;
  const res = await maintenanceFetch('reload', secDbJobPath + '/' + encodeURIComponent(id), {
    method: 'DELETE'
  });
  if (!res) return;
  let data = null;
  try { data = await res.json(); } catch { /* ignore */ }
  if (!res.ok) { notify(data?.error || '작업 기록을 삭제하지 못했습니다.'); return; }
  notify(`작업 기록 ${id} 삭제 완료`);
  await refreshSecDbJobs();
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

async function loadSecDbCatalog() {
  const select = byId('secdbEditions');
  if (!select) return;
  try {
    const res = await fetch('/api/v1/secdb/catalog');
    if (!res.ok) return;
    const data = await res.json();
    select.replaceChildren();
    for (const item of (data.editions || [])) {
      const option = new Option(item.version + ' · ' + item.sha256.slice(0, 12), item.sha256);
      option.selected = item.sha256 === data.active;
      select.add(option);
    }
    const empty = !select.length;
    if (empty) select.add(new Option('보관된 서명 판본 없음', ''));
    byId('secdbSwitchBtn').disabled = empty;
    byId('secdbExportBtn').disabled = empty;
  } catch { /* ignore */ }
}

async function loadSecDbImportStatus() {
  const token = getToken('reload');
  const seq = ++importRequest;
  state.secDbImportStatus = null;
  setImportReady(false, hasAccess('reload') ? '서명 검증기 확인 중…' : '로그인하거나 저장소 토큰을 입력하세요.');
  if (!hasAccess('reload')) return;
  let status;
  try {
    const res = await maintenanceFetch('reload', '/api/v1/secdb/import-status');
    status = res?.ok ? await res.json() : null;
  } catch {
    status = null;
  }
  if (seq !== importRequest || token !== getToken('reload')) return;
  state.secDbImportStatus = status;
  const ready = status?.verifier_available === true;
  const nextSeq = status?.next_sequence || 1;
  const signNote = status?.signing_available
    ? '서버 서명 키 연결됨 · 작업 목록에서 바로 서명 후 적용 가능'
    : `다음 서명 순번 #${nextSeq} · 외부 서명(.secdb) 반입 또는 RHEL_SECDB_SIGNING_KEY 설정 필요`;
  setImportReady(ready, ready
    ? `검증기 연결됨 · ${signNote}`
    : status
      ? '서명 검증기가 연결되지 않았습니다 (RHEL_TRUST_DIR 또는 ~/.config/rhel-manager/trust 필요).'
      : '검증기 상태를 확인하지 못했습니다.');
  if (state.secDbJobs) renderSecDbJobs();
}

async function importSecDbPackage() {
  const file = byId('secdbPackageFile').files[0];
  if (!file) { notify('가져올 .secdb 파일을 선택하세요.'); return; }
  const box = byId('secdbImportResult');
  box.style.display = 'block';
  box.textContent = '서명된 .secdb 패키지를 검증하고 반영하는 중…';
  try {
    const res = await maintenanceFetch('reload', '/api/v1/secdb/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: file
    });
    if (!res) return;
    let result = null;
    try { result = await res.json(); } catch { /* ignore */ }
    box.textContent = res.ok
      ? `검증 후 반영됨 · ${result.version} (${result.backend}, ${result.advisory_count}건)${formatRescanSuffix(result)}`
      : describeSecDbError(result?.error || ('HTTP ' + res.status));
    if (res.ok) {
      notify('서명된 보안 자료 반영 및 전사 재스캔 완료' + formatRescanSuffix(result));
      await refreshAllSecurityViewsAfterSecDb();
    }
  } catch {
    box.textContent = '반입 결과를 확인하지 못했습니다. 서버 연결을 확인하세요.';
  }
}

async function refreshSecDbPackage() {
  const file = byId('secdbRefreshName').value.trim();
  if (!file) { notify('서버 반입 디렉터리의 .secdb 파일 이름을 입력하세요.'); return; }
  const force = byId('secdbRefreshForce').checked;
  const box = byId('secdbImportResult');
  box.style.display = 'block';
  box.textContent = `서버 디렉터리에서 '${file}'을(를) 검증하고 불러오는 중…`;
  try {
    const res = await maintenanceFetch('reload', '/api/v1/secdb/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ file, force })
    });
    if (!res) return;
    let result = null;
    try { result = await res.json(); } catch { /* ignore */ }
    box.textContent = res.ok
      ? `다시 읽기 완료 · ${result.version} (${result.backend}, ${result.advisory_count}건)${formatRescanSuffix(result)}`
      : describeSecDbError(result?.error || ('HTTP ' + res.status));
    if (res.ok) {
      notify('보안 자료 다시 읽기 및 전사 재스캔 완료' + formatRescanSuffix(result));
      await refreshAllSecurityViewsAfterSecDb();
    }
  } catch {
    box.textContent = '다시 읽기 결과를 확인하지 못했습니다.';
  }
}

async function switchSecDbEdition() {
  const sha256 = byId('secdbEditions').value;
  if (!sha256) { notify('전환할 판본이 없습니다.'); return; }
  const box = byId('secdbImportResult');
  box.style.display = 'block';
  box.textContent = '선택한 판본으로 전환하는 중…';
  const res = await maintenanceFetch('reload', '/api/v1/secdb/switch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sha256 })
  });
  if (!res) return;
  let result = null;
  try { result = await res.json(); } catch { /* ignore */ }
  box.textContent = res.ok
    ? `판본 전환 완료 · ${result.version} (${result.backend}, ${result.advisory_count}건)${formatRescanSuffix(result)}`
    : describeSecDbError(result?.error || ('HTTP ' + res.status));
  if (res.ok) {
    notify('보안 자료 판본 전환 및 전사 재스캔 완료' + formatRescanSuffix(result));
    await refreshAllSecurityViewsAfterSecDb();
  }
}

async function exportSecDbEdition() {
  const sha256 = byId('secdbEditions').value;
  if (!sha256) { notify('내보낼 판본이 없습니다.'); return; }
  const res = await maintenanceFetch('reload', '/api/v1/secdb/export?sha256=' + encodeURIComponent(sha256));
  if (!res) return;
  if (!res.ok) {
    let result = null;
    try { result = await res.json(); } catch { /* ignore */ }
    notify(describeSecDbError(result?.error || ('HTTP ' + res.status)));
    return;
  }
  saveBlob(await res.blob(), sha256.slice(0, 12) + '.secdb');
  notify('서명된 .secdb 패키지를 내려받았습니다.');
}

async function importSecDb(mode) {
  const manifest = byId('secdbImportManifest').files[0];
  if (!manifest) { notify('서명된 매니페스트 파일을 선택하세요.'); return; }
  const rawManifest = (await manifest.text()).trim();
  let compactManifest = rawManifest;
  if (/[\r\n]/.test(rawManifest)) {
    try { compactManifest = JSON.stringify(JSON.parse(rawManifest)); } catch {
      notify('매니페스트 파일에 줄바꿈이 포함되어 있습니다. 단일 줄 서명 매니페스트나 .secdb 패키지를 사용하세요.');
      return;
    }
  }
  const headers = { 'X-SecDB-Manifest': compactManifest };
  let body;
  if (mode === 'upload') {
    const file = byId('secdbImportFile').files[0];
    if (!file) { notify('가져올 보안 자료 파일을 선택하세요.'); return; }
    const maxBytes = state.secDbImportStatus?.max_bytes;
    if (maxBytes && file.size > maxBytes) {
      notify(`파일 크기(${(file.size / 1048576).toFixed(1)} MiB)가 서버 상한(${(maxBytes / 1048576).toFixed(0)} MiB)을 초과합니다.`);
      return;
    }
    if (!window.crypto.subtle) { notify('파일 무결성 확인을 위해 HTTPS/localhost를 쓰거나 상단의 .secdb 패키지 반입을 이용하세요.'); return; }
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
    if (!res) return;
    let result = null;
    try { result = await res.json(); } catch { /* ignore */ }
    box.textContent = res.ok
      ? `검증 후 반영됨 · ${result.secdb_version}${formatRescanSuffix(result)}`
      : describeSecDbError(result?.error || ('HTTP ' + res.status));
    if (res.ok) {
      notify('보안 자료 반영 및 전사 재스캔 완료' + formatRescanSuffix(result));
      await refreshAllSecurityViewsAfterSecDb();
    }
  } catch {
    box.textContent = '반입 결과를 확인하지 못했습니다. 서버 연결과 매니페스트 형식을 확인하세요.';
  }
}


function domEl(tag, opts = {}, ...children) {
  const node = document.createElement(tag);
  if (opts.className) node.className = opts.className;
  if (opts.style) node.style.cssText = opts.style;
  if (opts.type) node.type = opts.type;
  if (opts.title) node.title = opts.title;
  if (opts.href) {
    if (typeof node.setAttribute === 'function') node.setAttribute('href', String(opts.href));
    else node.href = String(opts.href);
  }
  if (opts.target) {
    if (typeof node.setAttribute === 'function') node.setAttribute('target', String(opts.target));
    else node.target = String(opts.target);
  }
  if (opts.rel) {
    if (typeof node.setAttribute === 'function') node.setAttribute('rel', String(opts.rel));
    else node.rel = String(opts.rel);
  }
  if (opts.download !== undefined) {
    if (typeof node.setAttribute === 'function') node.setAttribute('download', String(opts.download));
    else node.download = String(opts.download);
  }
  if (opts['aria-label'] && typeof node.setAttribute === 'function') {
    node.setAttribute('aria-label', String(opts['aria-label']));
  }
  if (opts.disabled !== undefined) node.disabled = Boolean(opts.disabled);
  if (opts.checked !== undefined) node.checked = Boolean(opts.checked);
  if (opts.value !== undefined) node.value = String(opts.value);
  if (opts.text !== undefined) node.textContent = String(opts.text);
  for (const [k, v] of Object.entries(opts)) {
    if (k.startsWith('data-') && v !== undefined && v !== null) {
      if (typeof node.setAttribute === 'function') {
        node.setAttribute(k, String(v));
      } else {
        const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
        node.dataset[camel] = String(v);
      }
    }
  }
  if (opts.dataset) {
    for (const [k, v] of Object.entries(opts.dataset)) {
      node.dataset[k] = v;
    }
  }
  for (const child of children) {
    if (child !== null && child !== undefined) {
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
  }
  return node;
}

function isHostPatchableNow(h) {
  if (!h || !h.agent_id || h.excepted || h.track !== 'A') return false;
  if (typeof h.patchable_now === 'boolean') return h.patchable_now;
  return !h.upgrade_minor;
}

function trackSubmittedNodeOpsJobs(jobIds) {
  if (!(state.activeNodeOpsJobIds instanceof Set)) state.activeNodeOpsJobIds = new Set();
  for (const id of (jobIds || [])) {
    if (id) state.activeNodeOpsJobIds.add(String(id));
  }
}

async function loadFleetCves() {
  const params = new URLSearchParams();
  if (byId('fleetKevOnly')?.checked) params.set('kev_only', '1');
  if (byId('fleetPatchableOnly')?.checked) params.set('patchable_only', '1');
  const sev = (byId('fleetSeverityFilter')?.value || '').trim();
  if (sev) params.set('severity', sev);
  const track = (byId('fleetTrackFilter')?.value || '').trim();
  if (track) params.set('track', track);
  if (byId('fleetIncludeExcepted')?.checked) params.set('include_excepted', '1');
  const q = (byId('fleetSearchInput')?.value || '').trim();
  if (q) params.set('q', q);

  const qs = params.toString();
  const [fleetRes, excRes] = await Promise.all([
    apiFetch('/api/v1/vulns/fleet' + (qs ? '?' + qs : ''), { cache: 'no-store' }),
    apiFetch('/api/v1/vulns/exceptions', { cache: 'no-store' })
  ]);
  if (!fleetRes.ok) {
    const tbody = byId('fleetCveBody');
    if (tbody) {
      const tr = domEl('tr');
      const td = domEl('td', { text: '전체 보안버그를 조회할 권한이 없거나 요청에 실패했습니다.' });
      td.colSpan = 8;
      tr.appendChild(td);
      tbody.replaceChildren(tr);
    }
    return;
  }
  const fleetPayload = await fleetRes.json();
  if (fleetPayload && Array.isArray(fleetPayload.items)) {
    state.fleetCves = fleetPayload;
    updateSidebarBadges();
  }
  if (excRes.ok) {
    const excData = await excRes.json();
    state.fleetExceptions = Array.isArray(excData.items) ? excData.items : [];
  } else {
    state.fleetExceptions = [];
  }
  renderFleetCves();
  renderFleetExceptions();
}

function renderFleetCves() {
  const data = state.fleetCves;
  const tbody = byId('fleetCveBody');
  if (!tbody) return;
  if (!data) {
    const tr = domEl('tr');
    const td = domEl('td', { text: '상단에서 전체 보안버그를 조회하세요.' });
    td.colSpan = 8;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    renderFleetPkgGrouped([]);
    renderFleetBasket();
    return;
  }

  if (byId('fleetActiveCves')) byId('fleetActiveCves').textContent = String(data.active_cves ?? 0);
  if (byId('fleetActiveSub')) {
    byId('fleetActiveSub').textContent = `전체 ${data.total_cves ?? 0} · 예외 ${data.excepted_cves ?? 0}`;
  }
  if (byId('fleetKevCves')) byId('fleetKevCves').textContent = String(data.kev_cves ?? 0);
  if (byId('fleetIntelSub')) {
    byId('fleetIntelSub').textContent = `KEV 피드 ${data.intel_kev_count ?? 0} · EPSS ${data.intel_epss_count ?? 0}`;
  }
  const patchNowCnt = data.patchable_now_cves ?? data.track_a_cves ?? 0;
  if (byId('fleetTrackACves')) byId('fleetTrackACves').textContent = String(patchNowCnt);
  if (byId('fleetTrackSub')) {
    const minorCnt = data.minor_upgrade_only_cves ?? 0;
    const missCnt = data.mirror_missing_cves ?? 0;
    byId('fleetTrackSub').textContent = `판올림 필요 ${minorCnt} · 미러 미보유 ${missCnt} · Track B ${data.track_b_cves ?? 0} · 영향 호스트 ${data.affected_hosts_total ?? 0}대`;
  }

  const q = (byId('fleetSearchInput')?.value || '').trim().toLowerCase();
  const items = (data.items || []).filter(item => {
    if (!q) return true;
    const hostNames = (item.affected_hosts || []).map(h => `${h.hostname || ''} ${h.agent_id || ''}`).join(' ');
    const hay = [item.cve_id || '', item.advisory_id || '', ...(item.packages || []), hostNames].join(' ').toLowerCase();
    return hay.includes(q);
  });

  if (items.length === 0) {
    const tr = domEl('tr');
    const td = domEl('td', { text: '현재 조건에 해당하는 Fleet CVE가 없습니다.' });
    td.colSpan = 8;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    renderFleetPkgGrouped([]);
    renderFleetBasket();
    return;
  }

  if (!state.selectedFleetCveId || !items.some(i => i.cve_id === state.selectedFleetCveId)) {
    state.selectedFleetCveId = items[0].cve_id || null;
  }

  const rows = items.map(item => {
    const sevLower = String(item.severity || 'moderate').toLowerCase();
    const tr = domEl('tr');

    const pubShort = formatOfflineCveDate(item.published_date || item.advisory_issued_date);
    const kevShort = formatOfflineCveDate(item.kev_date_added);
    const timelineBits = [];
    if (pubShort) timelineBits.push(`발표 ${pubShort}`);
    if (kevShort) timelineBits.push(`악용(KEV) ${kevShort}`);
    const briefText = (item.summary || item.title || explainCweKo(item.cwe) || '').trim();
    const tdCve = domEl('td', {},
      buildCveLink(item.cve_id || ''),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);' }, buildAdvisoryLink(item.advisory_id || '')),
      timelineBits.length ? domEl('div', { className: 'mono', style: 'font-size:10.5px;color:var(--muted);margin-top:2px;', text: timelineBits.join(' · ') }) : null,
      briefText ? domEl('div', { style: 'font-size:11px;color:var(--text);margin-top:2px;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;', title: briefText, text: briefText }) : null
    );

    const tdSev = domEl('td', {},
      domEl('span', { className: 'pill pill-' + sevLower, text: item.severity || 'Moderate' }),
      domEl('span', { className: 'mono', style: 'margin-left:6px;', text: Number(item.max_cvss || 0).toFixed(1) }),
      domEl('div', { style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: 'Risk ' + Number(item.risk_score || 0).toFixed(1) })
    );

    const epssPct = (Number(item.max_epss || 0) * 100).toFixed(2) + '%';
    const tdIntel = domEl('td', {},
      item.has_kev
        ? domEl('span', { className: 'pill pill-kev', text: 'CISA KEV' })
        : domEl('span', { className: 'pill pill-muted', text: 'Non-KEV' }),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: 'EPSS ' + epssPct })
    );

    const patchNowHosts = Number(item.patchable_hosts_count ?? 0);
    const minorHosts = Number(item.minor_upgrade_hosts_count ?? 0);
    const mirrorMissingHosts = Number(item.mirror_missing_hosts_count ?? 0);
    let trackLabel = item.fix_strategy_label || (item.track === 'A' ? 'Track A (수정 있음)' : 'Track B (미발행)');
    let trackPillCls = 'pill-muted';
    if (item.track === 'A') {
      if (item.patchable_now || patchNowHosts > 0) {
        trackLabel = `즉시 패치 가능 (${patchNowHosts || 1}대)`;
        trackPillCls = 'pill-safe';
      } else if (minorHosts > 0 || item.upgrade_minor) {
        trackLabel = item.upgrade_minor ? `판올림 필요 (→ ${item.upgrade_minor})` : '판올림 필요';
        trackPillCls = 'pill-important';
      } else if (mirrorMissingHosts > 0) {
        trackLabel = '현 판 미러 미보유';
        trackPillCls = 'pill-muted';
      } else {
        trackPillCls = 'pill-safe';
      }
    }
    const statusParts = [];
    if (item.track === 'A' && item.fix_strategy_label) statusParts.push(item.fix_strategy_label);
    if (item.pending_reboot) statusParts.push('재부팅 대기');
    if (item.in_memory_loaded) statusParts.push('메모리 적재됨');
    if (item.excepted) statusParts.push('예외 승인됨');
    const tdTrack = domEl('td', {},
      domEl('span', { className: 'pill ' + trackPillCls, text: trackLabel }),
      statusParts.length
        ? domEl('div', { style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: statusParts.join(' · ') })
        : null
    );

    const tdPkgs = domEl('td', { className: 'mono' });
    const pkgList = Array.isArray(item.packages) ? item.packages : [];
    if (pkgList.length === 0) {
      tdPkgs.textContent = '-';
    } else {
      const pkgWrap = domEl('div', { style: 'display:flex;flex-wrap:wrap;gap:4px;' });
      pkgList.slice(0, 5).forEach((p, idx) => {
        pkgWrap.appendChild(buildPkgLink(p));
        if (idx < Math.min(pkgList.length, 5) - 1) pkgWrap.appendChild(domEl('span', { text: ',' }));
      });
      if (pkgList.length > 5) pkgWrap.appendChild(domEl('span', { style: 'color:var(--muted);', text: `외 ${pkgList.length - 5}개` }));
      tdPkgs.appendChild(pkgWrap);
    }

    const hostsList = item.affected_hosts || [];
    const distros = item.distros || [...new Set(hostsList.map(h => h.os_distro || h.os_version || '').filter(Boolean))];
    const tdHosts = domEl('td', {},
      domEl('strong', { text: `${item.affected_hosts_count ?? hostsList.length}대` }),
      distros.length
        ? domEl('span', { className: 'pill pill-dep', style: 'margin-left:6px;font-size:11px;', text: distros.join(', ') })
        : null,
      domEl('div', { className: 'chip-list', style: 'margin-top:4px;' },
        ...hostsList.slice(0, 4).map(h => {
          const distro = h.os_distro || h.os_version || '';
          const tier = h.criticality ? ` · ${h.criticality}` : '';
          const label = `${h.hostname || h.agent_id} (${distro}${tier} · ${h.package_name}${h.pending_reboot ? ' · pending_reboot' : ''})`;
          return domEl('span', { className: 'chip mono', text: label });
        })
      )
    );

    const imp = item.impact || {};
    const isHighImp = imp.risk_tier === 'high_approval_required' || (imp.reboot_hosts_count || 0) > 0 || (imp.service_restart_hosts_count || 0) > 0 || imp.core_package;
    const impSummaryText = imp.summary || (item.in_memory_loaded ? '메모리 로드 중' : '저위험 · 자동 패치 가능');
    const svcPreview = (imp.affected_services || []).slice(0, 3).join(', ');
    const tdImpact = domEl('td', {},
      domEl('span', {
        className: 'pill ' + ((imp.reboot_hosts_count || 0) > 0 ? 'pill-critical' : (isHighImp ? 'pill-important' : 'pill-safe')),
        text: impSummaryText
      }),
      svcPreview
        ? domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:3px;', text: '서비스: ' + svcPreview })
        : null
    );

    const actionWrap = domEl('div', { className: 'toolbar-group' });
    const isExpanded = state.expandedFleetCveIds instanceof Set
      ? state.expandedFleetCveIds.has(item.cve_id || '')
      : false;
    const detailBtn = domEl('button', {
      type: 'button',
      className: isExpanded ? 'sm primary' : 'sm',
      text: isExpanded ? '임팩트 접기 ▾' : '임팩트 상세 ▸',
      title: isExpanded ? '이 CVE의 서버별 영향 상세 접기' : '이 행 바로 아래에서 서버별 영향 상세 펼치기',
      dataset: { click: 'selectFleetCveImpact', args: JSON.stringify([item.cve_id || '']) }
    });
    if (typeof detailBtn.setAttribute === 'function') {
      detailBtn.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
    }
    actionWrap.appendChild(detailBtn);
    const excBtn = domEl('button', {
      type: 'button',
      className: 'sm',
      text: '예외 등록',
      dataset: { click: 'prefillFleetException', args: JSON.stringify([item.cve_id || '', (item.packages || [])[0] || '']) }
    });
    actionWrap.appendChild(excBtn);

    const patchableHosts = hostsList.filter(h => isHostPatchableNow(h) && h.package_name);
    if (patchableHosts.length > 0 && item.track === 'A') {
      const uniqueAgents = [...new Set(patchableHosts.map(h => h.agent_id))];
      const uniqueNames = [...new Set(patchableHosts.map(h => h.hostname || h.agent_id))];
      const inBasket = isFleetCveFullyInBasket(item);
      actionWrap.appendChild(domEl('button', {
        type: 'button',
        className: inBasket ? 'sm primary' : 'sm',
        text: inBasket ? '✓ 담김' : '+ 담기',
        title: inBasket ? '보안 패치 장바구니에서 제외' : `영향 서버 ${uniqueAgents.length}대의 수정 패키지를 장바구니에 담기`,
        dataset: { click: 'toggleFleetCveBasket', args: JSON.stringify([item.cve_id || '']) }
      }));
      const patchBtn = domEl('button', {
        type: 'button',
        className: 'sm primary',
        text: uniqueAgents.length > 1 ? `${uniqueAgents.length}대 전체 패치` : '스트림 패치',
        title: `영향 서버 ${uniqueAgents.length}대(${uniqueNames.join(', ')})에 동시 스트림 패치 실행`,
        dataset: {
          click: 'remediateFleetCveAll',
          args: JSON.stringify([item.cve_id || ''])
        }
      });
      actionWrap.appendChild(patchBtn);
    }
    const tdActions = domEl('td', {}, actionWrap);

    tr.append(tdCve, tdSev, tdIntel, tdTrack, tdPkgs, tdHosts, tdImpact, tdActions);
    const outRows = [tr];
    if (isExpanded) {
      outRows.push(buildFleetImpactExpandRow(items, item));
    }
    return outRows;
  }).flat();

  tbody.replaceChildren(...rows);
  renderFleetPkgGrouped(items);
  renderFleetBasket();
}

const FLEET_SEV_RANK = { critical: 4, important: 3, moderate: 2, low: 1 };

function setFleetCveGroupMode(mode) {
  state.fleetCveGroupMode = (mode === 'cve' || mode === 'non-rpm') ? mode : 'package';
  if (state.fleetCveGroupMode === 'non-rpm') {
    const pkgWrap = byId('fleetPkgGroupedWrap');
    const cveWrap = byId('fleetCveTableWrap');
    const nrWrap = byId('fleetNonRpmWrap');
    const pkgBtn = byId('fleetViewPkgBtn');
    const cveBtn = byId('fleetViewCveBtn');
    const nrBtn = byId('fleetViewNonRpmBtn');
    if (pkgWrap) pkgWrap.hidden = true;
    if (cveWrap) cveWrap.hidden = true;
    if (nrWrap) nrWrap.hidden = false;
    if (pkgBtn) pkgBtn.className = 'sm';
    if (cveBtn) cveBtn.className = 'sm';
    if (nrBtn) nrBtn.className = 'sm primary';
    loadFleetNonRpm().catch(reportRequestError);
    return;
  }
  renderFleetCves();
}

async function loadFleetNonRpm() {
  const tbody = byId('fleetNonRpmBody');
  const sumEl = byId('fleetNonRpmSummary');
  if (!tbody) return;
  const eco = byId('fleetNonRpmEcoFilter')?.value || 'all';
  const vulnOnly = Boolean(byId('fleetNonRpmVulnOnly')?.checked);
  const q = (byId('fleetNonRpmSearch')?.value || '').trim();
  const qs = new URLSearchParams();
  if (eco && eco !== 'all') qs.set('ecosystem', eco);
  if (vulnOnly) qs.set('vulnerable_only', 'true');
  if (q) qs.set('q', q);
  const res = await maintenanceFetch('superadmin', `/api/v1/vulns/non-rpm?${qs.toString()}`, { cache: 'no-store' });
  if (!res) return;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    tbody.textContent = '';
    const tr = domEl('tr');
    const td = domEl('td', { text: '비-RPM 취약점 조회 실패: ' + (data.error || res.status) });
    td.colSpan = 4;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  const s = data.summary || {};
  const ecos = Object.entries(s.ecosystems || {}).map(([k, v]) => `${k}:${v}`).join(' · ');
  if (sumEl) {
    sumEl.textContent = `스캔 호스트 ${s.hosts_scanned || 0}/${s.hosts_total || 0}대 · 탐지 비-RPM 패키지 ${s.packages_total || 0}건 (고유 ${s.unique_packages || 0}종) · 취약 패키지 ${s.vulnerable_packages || 0}종 (${s.vulnerable_hosts || 0}대 영향)${ecos ? ` · 생태계 [${ecos}]` : ''}`;
  }
  const cntBadge = byId('fleetGroupCountBadge');
  if (cntBadge && state.fleetCveGroupMode === 'non-rpm') {
    cntBadge.textContent = `비-RPM ${data.total || 0}종 · 취약 ${s.vulnerable_packages || 0}종`;
  }
  const items = Array.isArray(data.items) ? data.items : [];
  tbody.textContent = '';
  if (items.length === 0) {
    const tr = domEl('tr');
    const td = domEl('td', {
      style: 'text-align:center;color:var(--muted);padding:20px;',
      text: s.hosts_scanned === 0
        ? '아직 비-RPM 심층 스캔 결과가 없습니다. 우측 상단의 [전체 서버 Non-RPM 심층 스캔 요청]을 눌러 수집하세요.'
        : '조건에 해당하는 비-RPM 소프트웨어가 없습니다.'
    });
    td.colSpan = 4;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  items.forEach(item => {
    const advs = Array.isArray(item.advisories) ? item.advisories : [];
    const hosts = Array.isArray(item.hosts) ? item.hosts : [];
    const tr = domEl('tr');
    tr.appendChild(domEl('td', {}, domEl('span', { className: 'pill pill-dep', text: item.ecosystem || '-' })));
    tr.appendChild(domEl('td', {},
      domEl('strong', { className: 'mono', text: item.name || '-' }),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: item.version || '-' })
    ));
    const advTd = domEl('td');
    if (advs.length === 0) {
      advTd.appendChild(domEl('span', { className: 'pill pill-safe', text: '오프라인 OSV 이상 없음' }));
    } else {
      advTd.appendChild(domEl('span', { className: 'pill pill-critical', text: `취약 ${advs.length}건` }));
      const listDiv = domEl('div', { style: 'margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;' });
      advs.slice(0, 6).forEach(a => {
        listDiv.appendChild(domEl('span', {
          className: 'pill pill-important mono',
          style: 'font-size:10.5px;',
          text: `${a.vulnerability_id || a.advisory_id} (${a.source})`
        }));
      });
      if (advs.length > 6) listDiv.appendChild(domEl('span', { style: 'font-size:11px;color:var(--muted);', text: `+${advs.length - 6}건` }));
      advTd.appendChild(listDiv);
    }
    tr.appendChild(advTd);
    const hostTd = domEl('td');
    hostTd.appendChild(domEl('strong', { text: `${item.host_count || hosts.length}대` }));
    hosts.slice(0, 4).forEach(h => {
      hostTd.appendChild(domEl('div', {
        className: 'mono',
        style: 'font-size:11px;color:var(--muted);margin-top:2px;',
        text: `${h.hostname || h.agent_id}${h.origin_file ? ` · ${h.origin_file}` : ''}`
      }));
    });
    if (hosts.length > 4) hostTd.appendChild(domEl('div', { style: 'font-size:11px;color:var(--muted);', text: `외 ${hosts.length - 4}건` }));
    tr.appendChild(hostTd);
    tbody.appendChild(tr);
  });
}

async function triggerFleetDeepNonRpmScan() {
  const activeIds = (state.agents || []).filter(a => !a.revoked).map(a => a.agent_id);
  if (activeIds.length === 0) {
    notify('등록된 활성 호스트가 없습니다.');
    return;
  }
  await forceRefreshHosts(activeIds, 'deep');
}

function toggleFleetPkgExpand(pkgName) {
  const p = String(pkgName || '').trim();
  if (!p) return;
  if (!(state.expandedFleetPkgs instanceof Set)) state.expandedFleetPkgs = new Set();
  if (state.expandedFleetPkgs.has(p)) state.expandedFleetPkgs.delete(p);
  else state.expandedFleetPkgs.add(p);
  renderFleetCves();
}

function groupFleetItemsByPackage(filteredItems) {
  const pkgMap = new Map();
  for (const item of (filteredItems || [])) {
    const hosts = Array.isArray(item.affected_hosts) ? item.affected_hosts : [];
    const pkgNames = new Set();
    hosts.forEach(h => { if (h && h.package_name) pkgNames.add(h.package_name); });
    if (pkgNames.size === 0) {
      (item.packages || []).forEach(p => { if (p) pkgNames.add(p); });
    }
    for (const pkgName of pkgNames) {
      if (!pkgMap.has(pkgName)) {
        pkgMap.set(pkgName, {
          package_name: pkgName,
          cves: [],
          cveIds: new Set(),
          advisories: new Set(),
          maxSeverity: 'Low',
          maxSevRank: 0,
          maxCvss: 0,
          maxEpss: 0,
          kevCount: 0,
          hasTrackA: false,
          hasTrackB: false,
          hostsMap: new Map(),
          distros: new Set(),
          rebootHosts: new Set(),
          restartHosts: new Set(),
          services: new Set(),
          inMemory: false
        });
      }
      const g = pkgMap.get(pkgName);
      if (item.cve_id && !g.cveIds.has(item.cve_id)) {
        g.cveIds.add(item.cve_id);
        g.cves.push(item);
        if (item.has_kev) g.kevCount += 1;
      }
      if (item.advisory_id) g.advisories.add(item.advisory_id);
      const sevLow = String(item.severity || 'Low').toLowerCase();
      const rank = FLEET_SEV_RANK[sevLow] || 0;
      if (rank > g.maxSevRank) {
        g.maxSevRank = rank;
        g.maxSeverity = item.severity || 'Low';
      }
      g.maxCvss = Math.max(g.maxCvss, Number(item.max_cvss || 0));
      g.maxEpss = Math.max(g.maxEpss, Number(item.max_epss || 0));
      if (item.track === 'A') g.hasTrackA = true;
      else g.hasTrackB = true;

      for (const h of hosts) {
        if (!h || h.package_name !== pkgName) continue;
        const hKey = h.agent_id || h.hostname || '';
        if (!hKey) continue;
        if (h.os_distro || h.os_version) g.distros.add(h.os_distro || h.os_version);
        if (h.reboot_required) g.rebootHosts.add(hKey);
        if ((h.affected_services || []).length > 0) {
          g.restartHosts.add(hKey);
          (h.affected_services || []).forEach(s => g.services.add(s));
        }
        if (h.in_memory_loaded) g.inMemory = true;
        if (!g.hostsMap.has(hKey)) {
          g.hostsMap.set(hKey, {
            ...h,
            cves: new Set(item.cve_id ? [item.cve_id] : []),
            kevCount: item.has_kev ? 1 : 0,
            advisories: new Set(h.advisory_id ? [h.advisory_id] : (item.advisory_id ? [item.advisory_id] : []))
          });
        } else {
          const prev = g.hostsMap.get(hKey);
          if (item.cve_id && !prev.cves.has(item.cve_id)) {
            prev.cves.add(item.cve_id);
            if (item.has_kev) prev.kevCount += 1;
          }
          if (h.advisory_id) prev.advisories.add(h.advisory_id);
          if (h.track === 'A' && prev.track !== 'A') {
            prev.track = 'A';
            prev.fixed_evr = h.fixed_evr || prev.fixed_evr;
            prev.upgrade_minor = h.upgrade_minor || prev.upgrade_minor;
            prev.fix_strategy_label = h.fix_strategy_label || prev.fix_strategy_label;
          }
          if (h.patchable_now) {
            prev.patchable_now = true;
            prev.patch_status = 'patchable_now';
            prev.mirror_available_evr = h.mirror_available_evr || prev.mirror_available_evr;
            prev.mirror_repo_id = h.mirror_repo_id || prev.mirror_repo_id;
          } else if (!prev.patchable_now && h.patch_status === 'minor_upgrade_required' && prev.patch_status !== 'minor_upgrade_required') {
            prev.patch_status = 'minor_upgrade_required';
            prev.upgrade_minor = h.upgrade_minor || prev.upgrade_minor;
          }
          if (h.reboot_required) prev.reboot_required = true;
        }
      }
    }
  }

  return [...pkgMap.values()]
    .map(g => {
      const hostsArr = [...g.hostsMap.values()].map(h => ({ ...h, cveList: [...h.cves], advisoryList: [...h.advisories] }));
      const patchableHostsCount = hostsArr.filter(h => isHostPatchableNow(h)).length;
      const minorHostsCount = hostsArr.filter(h => !h.excepted && h.patch_status === 'minor_upgrade_required').length;
      const mirrorMissingCount = hostsArr.filter(h => !h.excepted && h.patch_status === 'mirror_missing').length;
      return {
        ...g,
        hosts: hostsArr,
        patchableHostsCount,
        minorHostsCount,
        mirrorMissingCount,
        advisoryList: [...g.advisories],
        distroList: [...g.distros],
        serviceList: [...g.services]
      };
    })
    .sort((a, b) =>
      (b.kevCount - a.kevCount)
      || ((b.patchableHostsCount > 0 ? 1 : 0) - (a.patchableHostsCount > 0 ? 1 : 0))
      || (b.maxSevRank - a.maxSevRank)
      || (b.cves.length - a.cves.length)
      || (b.hosts.length - a.hosts.length)
      || nameOrder.compare(a.package_name, b.package_name)
    );
}

function isFleetPkgFullyInBasket(pkgGroup) {
  const targets = (pkgGroup.hosts || []).filter(h => isHostPatchableNow(h));
  if (targets.length === 0) return false;
  return targets.every(h => isInFleetBasket(h.agent_id, pkgGroup.package_name));
}

function toggleFleetPkgBasket(pkgName) {
  const items = (state.fleetCves && state.fleetCves.items) || [];
  const groups = groupFleetItemsByPackage(items);
  const grp = groups.find(g => g.package_name === pkgName);
  if (!grp) return;
  const targets = grp.hosts.filter(h => isHostPatchableNow(h));
  if (targets.length === 0) {
    notify(`${pkgName}: 현 판 로컬 미러에서 즉시 패치 가능한 서버가 없습니다. (판올림 또는 미러 동기화 필요)`);
    return;
  }
  const allIn = isFleetPkgFullyInBasket(grp);
  if (allIn) {
    targets.forEach(h => {
      const k = fleetBasketKey(h.agent_id, pkgName);
      state.fleetBasket.entries = state.fleetBasket.entries.filter(e => e.key !== k);
      delete state.fleetBasket.previews[h.agent_id];
    });
  } else {
    grp.cves.forEach(item => {
      (item.affected_hosts || [])
        .filter(h => h && h.package_name === pkgName && isHostPatchableNow(h))
        .forEach(h => upsertFleetBasketTarget(item, h));
    });
  }
  renderFleetCves();
}

async function remediateFleetPkgAll(pkgName) {
  const items = (state.fleetCves && state.fleetCves.items) || [];
  const groups = groupFleetItemsByPackage(items);
  const grp = groups.find(g => g.package_name === pkgName);
  if (!grp) return;
  const targets = grp.hosts.filter(h => isHostPatchableNow(h));
  if (targets.length === 0) {
    notify(`${pkgName}: 현 판 로컬 미러에 최신 RPM이 없어 즉시 패치할 서버가 없습니다. (판올림 또는 미러 확인 필요)`);
    return;
  }
  const cvePreview = grp.cves.map(c => c.cve_id).slice(0, 5).join(', ')
    + (grp.cves.length > 5 ? ` 외 ${grp.cves.length - 5}건` : '');
  const title = `${pkgName} 보안 패치 (${targets.length}대 · CVE ${grp.cves.length}건)`;
  const res = await maintenanceFetch('superadmin', '/api/v1/node-ops/batch-jobs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      batch_title: title,
      batch_reason: `${pkgName}: ${cvePreview}`,
      scenario: 'fleet_cve',
      rollout_mode: targets.length === 1 ? 'single' : 'parallel',
      auto_match_os_repos: true,
      targets: targets.map(h => ({
        agent_id: h.agent_id,
        action_kind: 'pkg_upgrade',
        repos: [],
        packages: [pkgName],
        reason: `${pkgName} 보안 패치 (${cvePreview})`
      }))
    })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(`${pkgName} 패치 실패: ${out.error || res.status}`);
    return;
  }
  const jobIds = (out.results || []).filter(r => r.ok && r.job_id).map(r => r.job_id);
  trackSubmittedNodeOpsJobs(jobIds);
  notify(`배치 ${out.batch_id || ''} 등록됨 · ${pkgName} (${out.succeeded || 0}/${targets.length}대, CVE ${grp.cves.length}건 해소 대상)`);
  await Promise.all([loadFleetCves(), loadNodeOpsJobs()]);
}

function buildFleetPkgExpandRow(grp) {
  const headLeft = domEl('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' },
    domEl('strong', { className: 'mono', text: `${grp.package_name}` }),
    domEl('span', { className: grp.kevCount > 0 ? 'pill pill-kev' : 'pill pill-important', text: `CVE ${grp.cves.length}건${grp.kevCount > 0 ? ` · KEV ${grp.kevCount}건` : ''}` }),
    domEl('span', { className: 'pill pill-dep', text: `영향 서버 ${grp.hosts.length}대 (${grp.distroList.join(', ') || '-'})` })
  );
  const patchableHosts = grp.hosts.filter(h => isHostPatchableNow(h));
  const headBtns = domEl('div', { className: 'toolbar-group' });
  if (patchableHosts.length > 0) {
    const inBasket = isFleetPkgFullyInBasket(grp);
    headBtns.appendChild(domEl('button', {
      type: 'button',
      className: inBasket ? 'sm primary' : 'sm',
      text: inBasket ? `✓ ${patchableHosts.length}대 담김` : `+ ${patchableHosts.length}대 모두 담기`,
      dataset: { click: 'toggleFleetPkgBasket', args: JSON.stringify([grp.package_name]) }
    }));
    headBtns.appendChild(domEl('button', {
      type: 'button',
      className: 'sm primary',
      text: `${patchableHosts.length}대 전체 패치`,
      dataset: { click: 'remediateFleetPkgAll', args: JSON.stringify([grp.package_name]) }
    }));
  }
  headBtns.appendChild(domEl('button', {
    type: 'button',
    className: 'sm',
    text: '접기 ✕',
    dataset: { click: 'toggleFleetPkgExpand', args: JSON.stringify([grp.package_name]) }
  }));

  // Sub-table 1: Affected hosts
  const hostBody = domEl('tbody');
  grp.hosts.forEach(h => {
    const tr = domEl('tr');
    const verArrow = h.mirror_available_evr
      ? `${h.installed_evr || ''} → ${h.mirror_available_evr} (미러)`
      : (h.fixed_evr ? `${h.installed_evr || ''} → ${h.fixed_evr}` : `${h.installed_evr || ''} (미발행)`);
    const actBtns = domEl('div', { className: 'toolbar-group' });
    const repCve = h.cveList[0] || '';
    if (isHostPatchableNow(h)) {
      const hIn = isInFleetBasket(h.agent_id, grp.package_name);
      actBtns.appendChild(domEl('button', {
        type: 'button',
        className: hIn ? 'sm primary' : 'sm',
        text: hIn ? '✓ 담김' : '+ 담기',
        dataset: { click: 'toggleFleetHostBasket', args: JSON.stringify([repCve, h.agent_id, grp.package_name]) }
      }));
      actBtns.appendChild(domEl('button', {
        type: 'button',
        className: 'sm primary',
        text: '이 서버 패치',
        dataset: { click: 'remediateFleetCve', args: JSON.stringify([h.agent_id, repCve, h.advisoryList[0] || '', [grp.package_name]]) }
      }));
    } else if (h.agent_id && !h.excepted && h.patch_status === 'minor_upgrade_required' && h.upgrade_minor) {
      actBtns.appendChild(domEl('button', {
        type: 'button',
        className: 'sm',
        text: `RHEL ${h.upgrade_minor} 판올림`,
        title: `현 판(${h.os_version || '-'})에는 수정 RPM이 없으며 RHEL ${h.upgrade_minor} 판올림이 필요합니다`,
        dataset: { click: 'upgradeHostMinorFromFleet', args: JSON.stringify([h.agent_id, h.upgrade_minor, repCve]) }
      }));
    } else if (!h.excepted && h.patch_status === 'mirror_missing') {
      actBtns.appendChild(domEl('span', {
        className: 'pill pill-muted has-tip',
        title: `현 판(${h.os_version || '-'}) 로컬 미러에 현재 설치 버전(${h.installed_evr || '-'})보다 최신 RPM이 없습니다. 상위 판올림 또는 미러 동기화가 필요합니다.`,
        text: '현 판 미러 미보유'
      }));
    } else {
      actBtns.appendChild(domEl('span', { className: 'pill pill-muted', text: h.excepted ? '예외 승인됨' : (h.track !== 'A' ? 'Track B' : '미등록') }));
    }
    tr.append(
      domEl('td', {}, buildHostLink(h.agent_id, h.hostname || h.agent_id), buildHostInfoIcon(h.agent_id || h.hostname)),
      domEl('td', {}, domEl('span', { className: 'pill pill-dep', text: h.os_distro || h.os_version || '-' })),
      domEl('td', { className: 'mono', style: 'color:' + (h.fixed_evr ? 'var(--safe)' : 'var(--muted)') + ';', text: verArrow }),
      domEl('td', {}, domEl('span', { className: h.kevCount > 0 ? 'pill pill-kev' : 'pill pill-safe', text: `CVE ${h.cveList.length}건 해소${h.kevCount > 0 ? ` (KEV ${h.kevCount})` : ''}` })),
      domEl('td', {}, domEl('span', { className: 'pill ' + (h.reboot_required ? 'pill-critical' : ((h.affected_services || []).length > 0 ? 'pill-important' : 'pill-safe')), text: h.impact_summary || '저위험 (자동 가능)' })),
      domEl('td', {}, actBtns)
    );
    hostBody.appendChild(tr);
  });
  const hostTbl = domEl('table', {},
    domEl('thead', {}, domEl('tr', {},
      domEl('th', { text: '대상 서버' }),
      domEl('th', { text: '배포판' }),
      domEl('th', { text: '버전 전환 (현재 → 패치)' }),
      domEl('th', { text: '패치 시 해소 CVE' }),
      domEl('th', { text: '배포 임팩트' }),
      domEl('th', { text: '작업' })
    )),
    hostBody
  );

  // Sub-table 2: Grouped CVEs
  const cveBody = domEl('tbody');
  grp.cves.slice(0, 60).forEach(c => {
    const sLow = String(c.severity || 'Moderate').toLowerCase();
    const sCls = sLow === 'critical' ? 'pill-critical' : (sLow === 'important' ? 'pill-important' : 'pill-moderate');
    cveBody.appendChild(domEl('tr', {},
      domEl('td', {}, buildCveLink(c.cve_id || '')),
      domEl('td', { className: 'mono' }, buildAdvisoryLink(c.advisory_id || '')),
      domEl('td', {}, domEl('span', { className: `pill ${sCls}`, text: `${c.severity || ''} (${Number(c.max_cvss || 0).toFixed(1)})` })),
      domEl('td', {},
        c.has_kev ? domEl('span', { className: 'pill pill-kev', text: 'KEV' }) : domEl('span', { className: 'pill pill-muted', text: `EPSS ${(Number(c.max_epss || 0) * 100).toFixed(1)}%` })
      ),
      domEl('td', {}, domEl('button', {
        type: 'button',
        className: 'sm',
        text: '예외 등록',
        dataset: { click: 'prefillFleetException', args: JSON.stringify([c.cve_id || '', grp.package_name]) }
      }))
    ));
  });
  const cveTbl = domEl('table', {},
    domEl('thead', {}, domEl('tr', {},
      domEl('th', { text: 'CVE ID' }),
      domEl('th', { text: 'Advisory' }),
      domEl('th', { text: '심각도 / CVSS' }),
      domEl('th', { text: 'KEV / EPSS' }),
      domEl('th', { text: '예외' })
    )),
    cveBody
  );

  const panel = domEl('div', { className: 'expand-detail-panel' },
    domEl('div', { className: 'expand-detail-head' }, headLeft, headBtns),
    domEl('div', { className: 'expand-sub-title', text: `① 영향 서버별 배포 임팩트 (${grp.hosts.length}대)` }),
    domEl('div', { className: 'table-scroll' }, hostTbl),
    domEl('div', { className: 'expand-sub-title', text: `② 이 패키지로 해소되는 보안버그 목록 (${grp.cves.length}건)` }),
    domEl('div', { className: 'table-scroll' }, cveTbl)
  );
  const td = domEl('td', {}, panel);
  td.colSpan = 7;
  return domEl('tr', { className: 'expand-detail-row' }, td);
}

function renderFleetPkgGrouped(filteredItems) {
  const mode = state.fleetCveGroupMode || 'package';
  const pkgWrap = byId('fleetPkgGroupedWrap');
  const cveWrap = byId('fleetCveTableWrap');
  const nrWrap = byId('fleetNonRpmWrap');
  const pkgBtn = byId('fleetViewPkgBtn');
  const cveBtn = byId('fleetViewCveBtn');
  const nrBtn = byId('fleetViewNonRpmBtn');
  if (pkgWrap) pkgWrap.hidden = mode !== 'package';
  if (cveWrap) cveWrap.hidden = mode !== 'cve';
  if (nrWrap) nrWrap.hidden = mode !== 'non-rpm';
  if (pkgBtn) pkgBtn.className = mode === 'package' ? 'sm primary' : 'sm';
  if (cveBtn) cveBtn.className = mode === 'cve' ? 'sm primary' : 'sm';
  if (nrBtn) nrBtn.className = mode === 'non-rpm' ? 'sm primary' : 'sm';

  const groups = groupFleetItemsByPackage(filteredItems);
  const cntBadge = byId('fleetGroupCountBadge');
  if (cntBadge) {
    cntBadge.textContent = `${groups.length}개 패키지 · CVE ${(filteredItems || []).length}건`;
  }
  const tbody = byId('fleetPkgGroupedBody');
  if (!tbody) return;
  if (groups.length === 0) {
    tbody.textContent = '';
    const tr = domEl('tr');
    const td = domEl('td', { text: '조건에 해당하는 취약 패키지가 없습니다.' });
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  const expSet = state.expandedFleetPkgs instanceof Set ? state.expandedFleetPkgs : new Set();
  const rows = [];
  groups.forEach(g => {
    const isExp = expSet.has(g.package_name);
    const sevLow = String(g.maxSeverity || 'Moderate').toLowerCase();
    const sevCls = sevLow === 'critical' ? 'pill-critical' : (sevLow === 'important' ? 'pill-important' : 'pill-moderate');
    const patchableHosts = g.hosts.filter(h => isHostPatchableNow(h));
    const cvePreview = g.cves.slice(0, 2).map(c => c.cve_id).join(', ') + (g.cves.length > 2 ? ` 외 ${g.cves.length - 2}건` : '');
    const impText = g.rebootHosts.size > 0
      ? `재부팅 필요 (${g.rebootHosts.size}대)`
      : (g.restartHosts.size > 0 ? `서비스 재시작 (${g.restartHosts.size}대)` : (g.inMemory ? '메모리 로드 중' : '저위험 · 자동 가능'));
    const impCls = g.rebootHosts.size > 0 ? 'pill-critical' : (g.restartHosts.size > 0 || g.inMemory ? 'pill-important' : 'pill-safe');

    const actWrap = domEl('div', { className: 'toolbar-group' });
    actWrap.appendChild(domEl('button', {
      type: 'button',
      className: isExp ? 'sm primary' : 'sm',
      text: isExp ? '상세 접기 ▾' : '상세 펼치기 ▸',
      dataset: { click: 'toggleFleetPkgExpand', args: JSON.stringify([g.package_name]) }
    }));
    if (patchableHosts.length > 0) {
      const inBasket = isFleetPkgFullyInBasket(g);
      actWrap.appendChild(domEl('button', {
        type: 'button',
        className: inBasket ? 'sm primary' : 'sm',
        text: inBasket ? '✓ 담김' : '+ 담기',
        dataset: { click: 'toggleFleetPkgBasket', args: JSON.stringify([g.package_name]) }
      }));
      actWrap.appendChild(domEl('button', {
        type: 'button',
        className: 'sm primary',
        text: patchableHosts.length > 1 ? `${patchableHosts.length}대 전체 패치` : '스트림 패치',
        dataset: { click: 'remediateFleetPkgAll', args: JSON.stringify([g.package_name]) }
      }));
    }

    const tr = domEl('tr', {},
      domEl('td', {},
        buildPkgLink(g.package_name),
        domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);' }, buildAdvisoryLink(g.advisoryList[0] || ''))
      ),
      domEl('td', {},
        domEl('span', { className: g.kevCount > 0 ? 'pill pill-kev' : 'pill pill-dep', text: `CVE ${g.cves.length}건${g.kevCount > 0 ? ` · KEV ${g.kevCount}` : ''}` }),
        domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;display:flex;gap:4px;flex-wrap:wrap;' },
          ...g.cves.slice(0, 2).map(c => buildCveLink(c.cve_id || '')),
          g.cves.length > 2 ? domEl('span', { text: `외 ${g.cves.length - 2}건` }) : null
        )
      ),
      domEl('td', {},
        domEl('span', { className: `pill ${sevCls}`, text: g.maxSeverity }),
        domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: `CVSS ${g.maxCvss.toFixed(1)} · EPSS ${(g.maxEpss * 100).toFixed(1)}%` })
      ),
      domEl('td', {},
        patchableHosts.length > 0
          ? domEl('span', { className: 'pill pill-safe', text: `즉시 패치 가능 (${patchableHosts.length}대)` })
          : (g.minorHostsCount > 0
            ? domEl('span', { className: 'pill pill-important', text: `판올림 필요 (${g.minorHostsCount}대)` })
            : (g.mirrorMissingCount > 0
              ? domEl('span', { className: 'pill pill-muted has-tip', title: '현 판 로컬 미러에 설치 버전보다 최신 RPM이 없습니다 (EUS EOL 또는 판올림 필요)', text: `현 판 미러 미보유 (${g.mirrorMissingCount}대)` })
              : domEl('span', { className: 'pill pill-muted', text: 'Track B · 미발행' })))
      ),
      domEl('td', {},
        domEl('strong', { text: `${g.hosts.length}대` }),
        domEl('div', { style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: g.distroList.join(', ') || '-' })
      ),
      domEl('td', {},
        domEl('span', { className: `pill ${impCls}`, text: impText }),
        g.serviceList.length > 0
          ? domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: g.serviceList.slice(0, 3).join(', ') })
          : null
      ),
      domEl('td', {}, actWrap)
    );
    rows.push(tr);
    if (isExp) rows.push(buildFleetPkgExpandRow(g));
  });
  tbody.textContent = '';
  rows.forEach(r => tbody.appendChild(r));
}

function selectFleetCveImpact(cveId) {
  const id = String(cveId || '').trim();
  if (!id) return;
  if (!(state.expandedFleetCveIds instanceof Set)) {
    state.expandedFleetCveIds = new Set();
  }
  if (state.expandedFleetCveIds.has(id)) {
    state.expandedFleetCveIds.delete(id);
    if (state.selectedFleetCveId === id) {
      const rest = [...state.expandedFleetCveIds];
      state.selectedFleetCveId = rest.length > 0 ? rest[rest.length - 1] : null;
    }
  } else {
    state.expandedFleetCveIds.add(id);
    state.selectedFleetCveId = id;
  }
  renderFleetCves();
}

function computeHostPatchClearedCves(allItems, selected, hostRow) {
  if (!hostRow || hostRow.track !== 'A') {
    return { total: 0, bonusCount: 0, kevCount: 0, cveLines: [], bonusIds: [] };
  }
  const hostKey = hostRow.agent_id || hostRow.hostname || '';
  const pkgName = hostRow.package_name || '';
  const allowUpgrade = Boolean(hostRow.upgrade_minor);
  const matched = [];
  const seen = new Set();

  for (const item of (allItems || [])) {
    if (!item || !item.cve_id || seen.has(item.cve_id)) continue;
    const hit = (item.affected_hosts || []).find(ah =>
      ah && ah.track === 'A'
      && (ah.agent_id || ah.hostname || '') === hostKey
      && ah.package_name === pkgName
      && (allowUpgrade || !ah.upgrade_minor)
    );
    if (hit) {
      seen.add(item.cve_id);
      matched.push({
        cve_id: item.cve_id,
        severity: item.severity || 'Moderate',
        has_kev: Boolean(item.has_kev),
        is_selected: item.cve_id === selected.cve_id
      });
    }
  }
  if (selected.cve_id && !seen.has(selected.cve_id)) {
    matched.unshift({
      cve_id: selected.cve_id,
      severity: selected.severity || 'Moderate',
      has_kev: Boolean(selected.has_kev),
      is_selected: true
    });
  }
  matched.sort((a, b) => Number(b.is_selected) - Number(a.is_selected) || Number(b.has_kev) - Number(a.has_kev));
  const bonusIds = matched.filter(m => !m.is_selected).map(m => m.cve_id);
  const kevCount = matched.filter(m => m.has_kev).length;
  const cveLines = matched.map(m => `${m.cve_id} [${m.severity}${m.has_kev ? ' · KEV' : ''}]${m.is_selected ? ' (선택)' : ''}`);
  return { total: matched.length, bonusCount: bonusIds.length, kevCount, cveLines, bonusIds };
}

function buildFleetImpactExpandRow(allItems, selected) {
  const hosts = selected.affected_hosts || [];
  const imp = selected.impact || {};
  const distros = (selected.distros || []).join(', ') || '-';
  const perHostClear = hosts.map(h => computeHostPatchClearedCves(allItems, selected, h));
  const allBonusCves = new Set();
  perHostClear.forEach(c => c.bonusIds.forEach(id => allBonusCves.add(id)));
  const fixableHostsCount = hosts.filter(h => isHostPatchableNow(h)).length;
  const patchableAgents = [...new Set(hosts.filter(h => isHostPatchableNow(h)).map(h => h.agent_id))];

  const clearTag = fixableHostsCount > 0
    ? `즉시 패치 해소 (${fixableHostsCount}/${hosts.length}대${allBonusCves.size > 0 ? ` · 연관 CVE +${allBonusCves.size}건 동시 해소` : ''})`
    : (hosts.some(h => h.patch_status === 'minor_upgrade_required')
      ? '상위 판올림 시 해소'
      : (hosts.some(h => h.patch_status === 'mirror_missing') ? '현 판 미러 미보유' : '수정판 미발행 (Track B)'));
  const epssPct = (Number(selected.max_epss || 0) * 100).toFixed(2) + '%';
  const svcsText = (imp.affected_services || []).length > 0 ? (imp.affected_services || []).join(', ') : '없음';
  const summaryText = `Advisory: ${selected.advisory_id || '-'} | 배포판: ${distros} | KEV: ${selected.has_kev ? '예' : '아니오'} (EPSS ${epssPct}) | 재부팅: ${imp.reboot_hosts_count || 0}대 · 서비스 재시작: ${imp.service_restart_hosts_count || 0}대 · 영향 서비스: ${svcsText}`;

  const headLeft = domEl('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' },
    domEl('strong', { text: `${selected.cve_id} 서버별 배포 임팩트` }),
    domEl('span', { className: 'pill ' + (fixableHostsCount > 0 ? 'pill-safe' : 'pill-muted'), text: clearTag })
  );
  const headBtns = domEl('div', { className: 'toolbar-group' });
  if (patchableAgents.length > 0) {
    const allIn = isFleetCveFullyInBasket(selected);
    headBtns.appendChild(domEl('button', {
      type: 'button',
      className: allIn ? 'sm primary' : 'sm',
      text: allIn ? `✓ 이 CVE ${patchableAgents.length}대 담김` : `+ 이 CVE ${patchableAgents.length}대 담기`,
      dataset: { click: 'addSelectedFleetCveToBasket', args: JSON.stringify([selected.cve_id || '']) }
    }));
    headBtns.appendChild(domEl('button', {
      type: 'button',
      className: 'sm primary',
      text: `영향 서버 ${patchableAgents.length}대 전체 패치`,
      dataset: { click: 'remediateFleetCveAll', args: JSON.stringify([selected.cve_id || '']) }
    }));
  }
  headBtns.appendChild(domEl('button', {
    type: 'button',
    className: 'sm',
    text: '접기 ✕',
    dataset: { click: 'selectFleetCveImpact', args: JSON.stringify([selected.cve_id || '']) }
  }));

  const subThead = domEl('thead', {}, domEl('tr', {},
    domEl('th', { text: '서버 / 그룹·중요도' }),
    domEl('th', { text: '배포판 (OS / Arch)' }),
    domEl('th', { text: '담당자' }),
    domEl('th', { text: '패키지 (현재 → 패치 버전)' }),
    domEl('th', { text: '패치 시 CVE 해소 효과' }),
    domEl('th', { text: '배포 임팩트' }),
    domEl('th', { text: '영향 서비스' }),
    domEl('th', { text: '작업' })
  ));
  const subTbody = domEl('tbody');

  if (hosts.length === 0) {
    const emptyTr = domEl('tr');
    const emptyTd = domEl('td', { text: '영향받는 활성 서버가 없습니다.' });
    emptyTd.colSpan = 8;
    emptyTr.appendChild(emptyTd);
    subTbody.appendChild(emptyTr);
  } else {
    hosts.forEach((h, idx) => {
      const tr = domEl('tr');
      const clearInfo = perHostClear[idx];
      const groupMeta = [h.host_group, h.criticality].filter(Boolean).join(' · ') || '미분류';
      const tdHost = domEl('td', {},
        buildHostLink(h.agent_id, h.hostname || h.agent_id || '-'),
        buildHostInfoIcon(h.agent_id || h.hostname),
        domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `${h.agent_id || '단건스캔'} (${groupMeta})` })
      );
      const tdDistro = domEl('td', {},
        domEl('span', { className: 'pill pill-dep', text: h.os_distro || h.os_version || '-' }),
        domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: h.arch || 'x86_64' })
      );
      const tdOwners = domEl('td', { text: (h.owners && h.owners.length) ? h.owners.join(', ') : '-' });
      const verArrow = h.fixed_evr ? `${h.installed_evr || ''} → ${h.fixed_evr}` : `${h.installed_evr || ''} (수정판 미발행)`;
      const tdPkg = domEl('td', {},
        buildPkgLink(h.package_name || '', h.agent_id || ''),
        domEl('div', { className: 'mono', style: 'font-size:11px;color:' + (h.fixed_evr ? 'var(--safe)' : 'var(--muted)') + ';', text: verArrow }),
        h.fix_strategy_label
          ? domEl('div', { style: 'font-size:11px;color:var(--accent);margin-top:2px;', text: h.fix_strategy_label })
          : null
      );

      let clearLabel = '미해소 (Track B · 수정판 없음)';
      let clearCls = 'pill-muted';
      if (h.track === 'A') {
        if (h.upgrade_minor) {
          clearLabel = `RHEL ${h.upgrade_minor} 판올림 시 해소`;
          clearCls = 'pill-important';
        } else if (h.reboot_required) {
          clearLabel = '패치+재부팅 후 해소';
          clearCls = 'pill-important';
        } else if ((h.affected_services || []).length > 0 || h.in_memory_loaded) {
          clearLabel = '패치+서비스 재시작 후 해소';
          clearCls = 'pill-important';
        } else {
          clearLabel = '패치 즉시 CVE 해소';
          clearCls = 'pill-safe';
        }
      }
      const clearTip = clearInfo.total > 0
        ? `이 서버의 ${h.package_name} 패치 시 해소되는 CVE (${clearInfo.total}건):\n`
          + clearInfo.cveLines.slice(0, 35).join('\n')
          + (clearInfo.cveLines.length > 35 ? `\n… 외 ${clearInfo.cveLines.length - 35}건` : '')
        : '현재 활성 리포에 수정 버전이 발행되지 않았습니다.';
      const bonusText = clearInfo.total > 0
        ? (clearInfo.bonusCount > 0
          ? `총 ${clearInfo.total}건 해소 (연관 +${clearInfo.bonusCount}건${clearInfo.kevCount > 0 ? ` · KEV ${clearInfo.kevCount}건` : ''})`
          : `${selected.cve_id} 1건 해소`)
        : '예외 승인 또는 완화 검토';
      const tdClear = domEl('td', { title: clearTip },
        domEl('span', { className: `pill ${clearCls}`, text: clearLabel }),
        domEl('div', { className: 'mono has-tip', style: 'font-size:11px;color:var(--muted);margin-top:3px;', title: clearTip, text: bonusText })
      );

      const tdImp = domEl('td', {},
        domEl('span', {
          className: 'pill ' + (h.reboot_required ? 'pill-critical' : (h.risk_tier === 'high_approval_required' ? 'pill-important' : 'pill-safe')),
          text: h.impact_summary || '저위험 (자동 패치 가능)'
        })
      );
      const svcs = (h.affected_services || []).join(', ') || (h.in_memory_loaded ? '메모리 적재 프로세스' : '없음');
      const tdSvc = domEl('td', { className: 'mono', style: 'font-size:11.5px;', text: svcs });

      const tdAct = domEl('td');
      const actBtns = domEl('div', { className: 'toolbar-group' });
      if (isHostPatchableNow(h)) {
        const hostInBasket = isInFleetBasket(h.agent_id, h.package_name);
        actBtns.appendChild(domEl('button', {
          type: 'button',
          className: hostInBasket ? 'sm primary' : 'sm',
          text: hostInBasket ? '✓ 담김' : '+ 담기',
          title: hostInBasket ? '보안 패치 장바구니에서 제외' : '이 서버의 패치 패키지를 장바구니에 담기',
          dataset: {
            click: 'toggleFleetHostBasket',
            args: JSON.stringify([selected.cve_id || '', h.agent_id, h.package_name || ''])
          }
        }));
        actBtns.appendChild(domEl('button', {
          type: 'button',
          className: 'sm primary',
          text: '이 서버 패치',
          dataset: {
            click: 'remediateFleetCve',
            args: JSON.stringify([h.agent_id, selected.cve_id || '', h.advisory_id || selected.advisory_id || '', [h.package_name]])
          }
        }));
        tdAct.appendChild(actBtns);
      } else if (h.agent_id && !h.excepted && h.patch_status === 'minor_upgrade_required' && h.upgrade_minor) {
        actBtns.appendChild(domEl('button', {
          type: 'button',
          className: 'sm',
          text: `RHEL ${h.upgrade_minor} 판올림`,
          dataset: {
            click: 'upgradeHostMinorFromFleet',
            args: JSON.stringify([h.agent_id, h.upgrade_minor, selected.cve_id || ''])
          }
        }));
        tdAct.appendChild(actBtns);
      } else if (!h.excepted && h.patch_status === 'mirror_missing') {
        tdAct.appendChild(domEl('span', {
          className: 'pill pill-muted has-tip',
          title: `현 판(${h.os_version || '-'}) 로컬 미러에 설치 버전보다 최신 RPM이 없습니다. 판올림 또는 미러 동기화가 필요합니다.`,
          text: '현 판 미러 미보유'
        }));
      } else {
        tdAct.appendChild(domEl('span', { style: 'font-size:11px;color:var(--muted);', text: h.excepted ? '예외 승인됨' : (h.track !== 'A' ? 'Track B' : '에이전트 미등록') }));
      }
      tr.append(tdHost, tdDistro, tdOwners, tdPkg, tdClear, tdImp, tdSvc, tdAct);
      subTbody.appendChild(tr);
    });
  }

  const subTable = domEl('table', {}, subThead, subTbody);
  const panel = domEl('div', { className: 'expand-detail-panel' },
    domEl('div', { className: 'expand-detail-head' }, headLeft, headBtns),
    domEl('div', { style: 'font-size:12px;color:var(--muted);margin-bottom:8px;', text: summaryText }),
    domEl('div', { className: 'table-scroll' }, subTable)
  );
  const expandTd = domEl('td', {}, panel);
  expandTd.colSpan = 8;
  const expandTr = domEl('tr', { className: 'expand-detail-row' }, expandTd);
  return expandTr;
}

function renderFleetImpactDetail() {
  // Inline accordion rows are now rendered directly inside renderFleetCves().
}

async function upgradeHostMinorFromFleet(agentId, targetReleasever, cveId) {
  const rv = String(targetReleasever || '9.4').trim();
  const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/agents/${encodeURIComponent(agentId)}/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      action_kind: 'os_minor_upgrade',
      target_releasever: rv,
      repos: [`rhel-${rv}-eus-baseos-x86_64`, `rhel-${rv}-eus-appstream-x86_64`],
      reason: `fleet-cve:${cveId || 'minor-upgrade'} -> RHEL ${rv}`
    })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(out.error || `RHEL ${rv} 판올림 요청 실패`);
    return;
  }
  state.selectedNodeOpsJobId = out.job_id || null;
  notify(`RHEL ${rv} 배포판 판올림 작업이 등록되었습니다: ${out.job_id}`);
  await switchTab('rollout');
  if (out.job_id) await inspectNodeOpsJob(out.job_id);
}

async function remediateFleetCveAll(cveId = '') {
  const items = (state.fleetCves && state.fleetCves.items) || [];
  const targetCve = String(cveId || state.selectedFleetCveId || '').trim();
  const selected = items.find(i => i.cve_id === targetCve);
  if (!selected) {
    notify('먼저 패치할 CVE를 선택하세요.');
    return;
  }
  const byAgent = new Map();
  for (const h of (selected.affected_hosts || [])) {
    if (!isHostPatchableNow(h)) continue;
    if (!byAgent.has(h.agent_id)) {
      byAgent.set(h.agent_id, { hostname: h.hostname || h.agent_id, pkgs: new Set() });
    }
    if (h.package_name) byAgent.get(h.agent_id).pkgs.add(h.package_name);
  }
  if (byAgent.size === 0) {
    notify('현 판 로컬 미러에서 즉시 패치 가능한 서버가 없습니다. (판올림 또는 미러 확인 필요)');
    return;
  }
  const entries = [...byAgent.entries()];
  const batchTargets = entries.map(([agentId, info]) => ({
    agent_id: agentId,
    action_kind: 'pkg_upgrade',
    repos: [],
    packages: [...info.pkgs],
    reason: `CVE remediation: ${selected.cve_id || ''}${selected.advisory_id ? ` (${selected.advisory_id})` : ''}`
  }));
  const title = `${selected.cve_id} 보안 패치 (${entries.length}대)`;
  const batchRes = await maintenanceFetch('superadmin', '/api/v1/node-ops/batch-jobs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      batch_title: title,
      batch_reason: `${selected.cve_id}${selected.advisory_id ? ` (${selected.advisory_id})` : ''}`,
      scenario: 'fleet_cve',
      rollout_mode: entries.length === 1 ? 'single' : 'parallel',
      auto_match_os_repos: true,
      targets: batchTargets
    })
  });
  if (!batchRes) return;
  const batchOut = await batchRes.json().catch(() => ({}));
  if (!batchRes.ok) {
    notify(`패치 실행 실패: ${batchOut.error || batchRes.status}`);
    return;
  }
  const results = (batchOut.results || []).map(r => ({
    hostname: r.hostname || r.agent_id,
    ok: Boolean(r.ok),
    jobId: r.job_id || '',
    error: r.error || ''
  }));
  const okList = results.filter(r => r.ok);
  const failList = results.filter(r => !r.ok);
  const lastJobId = okList.length > 0 ? okList[okList.length - 1].jobId : '';
  state.rolloutViewMode = 'batches';
  if (okList.length > 0) {
    trackSubmittedNodeOpsJobs(okList.map(r => r.jobId));
    state.selectedNodeOpsJobId = lastJobId || state.selectedNodeOpsJobId;
    const failNote = failList.length > 0
      ? ` · 실패 ${failList.length}대 (${failList.map(f => `${f.hostname}: ${f.error}`).join(', ')})`
      : '';
    notify(`${selected.cve_id}: 영향 서버 ${okList.length}/${entries.length}대에 동시 서명 스트림 패치 작업을 등록했습니다.${failNote}`);
    await Promise.all([loadFleetCves(), loadNodeOpsJobs()]);
  } else if (failList.length > 0) {
    notify(`${selected.cve_id} 패치 실패: ${failList.map(f => `${f.hostname}: ${f.error}`).join(' / ')}`);
  }
}

function fleetBasketKey(agentId, pkgName) {
  return `${String(agentId || '').trim()}::${String(pkgName || '').trim()}`;
}

function isInFleetBasket(agentId, pkgName) {
  const key = fleetBasketKey(agentId, pkgName);
  return (state.fleetBasket?.entries || []).some(e => e.key === key);
}

function isFleetCveFullyInBasket(item) {
  if (!item) return false;
  const targets = (item.affected_hosts || []).filter(h => isHostPatchableNow(h) && h.package_name);
  if (targets.length === 0) return false;
  return targets.every(h => isInFleetBasket(h.agent_id, h.package_name));
}

function upsertFleetBasketTarget(item, hostRow) {
  if (!isHostPatchableNow(hostRow) || !hostRow.package_name) {
    return false;
  }
  const key = fleetBasketKey(hostRow.agent_id, hostRow.package_name);
  const entries = state.fleetBasket.entries;
  let existing = entries.find(e => e.key === key);
  const cveId = String(item?.cve_id || '').trim();
  const advId = String(hostRow.advisory_id || item?.advisory_id || '').trim();
  if (!existing) {
    existing = {
      key,
      agent_id: hostRow.agent_id,
      hostname: hostRow.hostname || hostRow.agent_id,
      os_version: hostRow.os_version || '',
      os_distro: hostRow.os_distro || hostRow.os_version || '',
      package_name: hostRow.package_name,
      cves: [],
      advisories: [],
      has_kev: false,
      reboot_required: false,
      upgrade_minor: ''
    };
    entries.push(existing);
  }
  if (cveId && !existing.cves.includes(cveId)) existing.cves.push(cveId);
  if (advId && !existing.advisories.includes(advId)) existing.advisories.push(advId);
  if (item?.has_kev) existing.has_kev = true;
  if (hostRow.reboot_required) existing.reboot_required = true;
  if (hostRow.upgrade_minor && !existing.upgrade_minor) existing.upgrade_minor = hostRow.upgrade_minor;
  delete state.fleetBasket.previews[hostRow.agent_id];
  return true;
}

function toggleFleetCveBasket(cveId) {
  const items = (state.fleetCves && state.fleetCves.items) || [];
  const item = items.find(i => i.cve_id === cveId);
  if (!item) return;
  const targets = (item.affected_hosts || []).filter(h => h && h.agent_id && h.track === 'A' && !h.excepted && h.package_name);
  if (targets.length === 0) {
    notify('패치 가능한 등록 에이전트 대상이 없습니다.');
    return;
  }
  if (isFleetCveFullyInBasket(item)) {
    const removeKeys = new Set(targets.map(h => fleetBasketKey(h.agent_id, h.package_name)));
    state.fleetBasket.entries = state.fleetBasket.entries.filter(e => !removeKeys.has(e.key));
    targets.forEach(h => { delete state.fleetBasket.previews[h.agent_id]; });
  } else {
    targets.forEach(h => upsertFleetBasketTarget(item, h));
  }
  renderFleetCves();
}

function toggleFleetHostBasket(cveId, agentId, pkgName) {
  const key = fleetBasketKey(agentId, pkgName);
  const idx = state.fleetBasket.entries.findIndex(e => e.key === key);
  if (idx >= 0) {
    state.fleetBasket.entries.splice(idx, 1);
    delete state.fleetBasket.previews[agentId];
    renderFleetCves();
    return;
  }
  const items = (state.fleetCves && state.fleetCves.items) || [];
  const item = items.find(i => i.cve_id === cveId);
  const hostRow = item && (item.affected_hosts || []).find(h => h.agent_id === agentId && h.package_name === pkgName);
  if (!hostRow) return;
  upsertFleetBasketTarget(item, hostRow);
  renderFleetCves();
}

function addSelectedFleetCveToBasket(cveId) {
  const id = String(cveId || state.selectedFleetCveId || '').trim();
  if (!id) {
    notify('먼저 CVE를 선택하세요.');
    return;
  }
  toggleFleetCveBasket(id);
}

async function addPatchableFleetCvesToBasket(mode = 'immediate') {
  if (!state.fleetCves || !Array.isArray(state.fleetCves.items)) {
    await loadFleetCves();
  }
  const data = state.fleetCves;
  if (!data || !Array.isArray(data.items) || data.items.length === 0) {
    notify('조회된 보안버그가 없습니다. 먼저 전체 보안버그를 조회하세요.');
    return;
  }
  const q = (byId('fleetSearchInput')?.value || '').trim().toLowerCase();
  const visible = data.items.filter(item => {
    if (!q) return true;
    const hostNames = (item.affected_hosts || []).map(h => `${h.hostname || ''} ${h.agent_id || ''}`).join(' ');
    const hay = [item.cve_id || '', item.advisory_id || '', ...(item.packages || []), hostNames].join(' ').toLowerCase();
    return hay.includes(q);
  });
  let addedTargets = 0;
  let skippedMinorUpgrade = 0;
  let skippedMirrorMissing = 0;
  for (const item of visible) {
    if (item.track !== 'A') continue;
    if (mode === 'priority') {
      const sev = String(item.severity || '').toLowerCase();
      if (!item.has_kev && sev !== 'critical') continue;
    }
    for (const h of (item.affected_hosts || [])) {
      if (!h || !h.agent_id || h.track !== 'A' || h.excepted || !h.package_name) continue;
      if (!isHostPatchableNow(h)) {
        if (h.patch_status === 'minor_upgrade_required' || h.upgrade_minor) skippedMinorUpgrade += 1;
        else skippedMirrorMissing += 1;
        continue;
      }
      if (upsertFleetBasketTarget(item, h)) addedTargets += 1;
    }
  }
  if (addedTargets === 0) {
    const parts = [];
    if (skippedMinorUpgrade > 0) parts.push(`판올림 필요 ${skippedMinorUpgrade}건`);
    if (skippedMirrorMissing > 0) parts.push(`현 판 미러 미보유 ${skippedMirrorMissing}건`);
    const hint = parts.length > 0
      ? `즉시 패치 가능한 항목은 모두 최신 상태입니다. (제외: ${parts.join(' · ')})`
      : '현재 조건에 담을 수 있는 즉시 패치 가능 대상이 없습니다.';
    notify(hint);
    return;
  }
  renderFleetCves();
  const groups = groupFleetBasketByAgent();
  const allCves = new Set();
  groups.forEach(g => g.cves.forEach(c => allCves.add(c)));
  const modeLabel = mode === 'immediate'
    ? '즉시 패치 가능 대상'
    : (mode === 'priority' ? 'KEV · Critical 즉시 패치 대상' : '즉시 패치 가능 전체 대상');
  const skipBits = [];
  if (skippedMinorUpgrade > 0) skipBits.push(`판올림 필요 ${skippedMinorUpgrade}건`);
  if (skippedMirrorMissing > 0) skipBits.push(`미러 미보유 ${skippedMirrorMissing}건`);
  const skipNote = skipBits.length > 0 ? ` (${skipBits.join(' · ')} 제외)` : '';
  const msg = `${modeLabel} 일괄 담기 완료: 서버 ${groups.length}대 · 패키지 ${state.fleetBasket.entries.length}개 · CVE ${allCves.size}건${skipNote}`;
  const st = byId('fleetBasketStatus');
  if (st) st.textContent = msg;
  notify(msg);
}

function addFilteredFleetCvesToBasket() {
  return addPatchableFleetCvesToBasket('all');
}

function removeFleetBasketPkg(agentId, pkgName) {
  const key = fleetBasketKey(agentId, pkgName);
  state.fleetBasket.entries = state.fleetBasket.entries.filter(e => e.key !== key);
  delete state.fleetBasket.previews[agentId];
  renderFleetCves();
}

function removeFleetBasketAgent(agentId) {
  state.fleetBasket.entries = state.fleetBasket.entries.filter(e => e.agent_id !== agentId);
  delete state.fleetBasket.previews[agentId];
  renderFleetCves();
}

function clearFleetBasket() {
  state.fleetBasket.entries = [];
  state.fleetBasket.previews = {};
  const st = byId('fleetBasketStatus');
  if (st) st.textContent = '보안 패치 장바구니를 비웠습니다.';
  renderFleetCves();
}

function groupFleetBasketByAgent() {
  const map = new Map();
  for (const e of (state.fleetBasket?.entries || [])) {
    if (!map.has(e.agent_id)) {
      map.set(e.agent_id, {
        agent_id: e.agent_id,
        hostname: e.hostname || e.agent_id,
        os_version: e.os_version || '',
        os_distro: e.os_distro || e.os_version || '',
        entries: [],
        packages: [],
        cveSet: new Set(),
        has_kev: false,
        reboot_required: false,
        upgrade_minors: new Set()
      });
    }
    const g = map.get(e.agent_id);
    g.entries.push(e);
    g.packages.push(e.package_name);
    (e.cves || []).forEach(c => g.cveSet.add(c));
    if (e.has_kev) g.has_kev = true;
    if (e.reboot_required) g.reboot_required = true;
    if (e.upgrade_minor) g.upgrade_minors.add(e.upgrade_minor);
  }
  return Array.from(map.values()).map(g => ({
    ...g,
    packages: [...new Set(g.packages)].sort(),
    cves: [...g.cveSet].sort(),
    upgrade_minors: [...g.upgrade_minors].sort()
  }));
}

function renderFleetBasket() {
  const badge = byId('fleetBasketBadge');
  const prevBtn = byId('fleetBasketPreviewBtn');
  const execBtn = byId('fleetBasketExecuteBtn');
  const wrap = byId('fleetBasketTableWrap');
  const tbody = byId('fleetBasketBody');
  const groups = groupFleetBasketByAgent();
  const totalPkgs = (state.fleetBasket?.entries || []).length;
  const allCves = new Set();
  groups.forEach(g => g.cves.forEach(c => allCves.add(c)));

  if (badge) {
    badge.textContent = groups.length > 0
      ? `서버 ${groups.length}대 · 패키지 ${totalPkgs}개 · CVE ${allCves.size}건`
      : '비어 있음';
    badge.className = groups.length > 0 ? 'pill pill-dep' : 'pill pill-muted';
  }
  if (prevBtn) prevBtn.disabled = groups.length === 0;
  if (execBtn) {
    execBtn.disabled = groups.length === 0;
    execBtn.textContent = groups.length > 0
      ? `장바구니 일괄 패치 실행 (서버 ${groups.length}대)`
      : '장바구니 일괄 패치 실행';
  }
  if (wrap) wrap.hidden = groups.length === 0;
  if (!tbody) return;
  if (groups.length === 0) {
    tbody.replaceChildren();
    return;
  }

  const rows = groups.map(g => {
    const tr = domEl('tr');
    const tdHost = domEl('td', {},
      buildHostLink(g.agent_id, g.hostname),
      buildHostInfoIcon(g.agent_id || g.hostname),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `${g.os_distro || g.os_version || 'RHEL'} · ${g.agent_id}` })
    );
    if (g.reboot_required) {
      tdHost.appendChild(domEl('span', { className: 'pill pill-critical', style: 'font-size:10.5px;margin-top:3px;', text: '재부팅 필요 포함' }));
    }
    if (g.upgrade_minors.length > 0) {
      tdHost.appendChild(domEl('span', { className: 'pill pill-important', style: 'font-size:10.5px;margin-top:3px;margin-left:4px;', text: `판올림 필요 (${g.upgrade_minors.join(', ')})` }));
    }

    const chipWrap = domEl('div', { className: 'chip-list' });
    for (const e of g.entries) {
      const tip = `${e.package_name}\n관련 CVE (${(e.cves || []).length}건): ${(e.cves || []).join(', ')}`;
      const chip = domEl('span', { className: 'chip chip-removable has-tip', title: tip });
      chip.appendChild(domEl('span', { className: 'mono', text: e.package_name }));
      chip.appendChild(domEl('button', {
        type: 'button',
        className: 'chip-remove-btn',
        title: `${e.package_name} 제외`,
        text: '×',
        dataset: { click: 'removeFleetBasketPkg', args: JSON.stringify([g.agent_id, e.package_name]) }
      }));
      chipWrap.appendChild(chip);
    }
    const tdPkgs = domEl('td', {}, chipWrap);

    const cveTip = `대상 CVE (${g.cves.length}건):\n${g.cves.slice(0, 35).join('\n')}${g.cves.length > 35 ? `\n… 외 ${g.cves.length - 35}건` : ''}`;
    const tdCves = domEl('td', { title: cveTip },
      domEl('span', { className: g.has_kev ? 'pill pill-kev has-tip' : 'pill pill-important has-tip', title: cveTip, text: `CVE ${g.cves.length}건${g.has_kev ? ' · KEV 포함' : ''}` }),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: g.cves.slice(0, 2).join(', ') + (g.cves.length > 2 ? ` 외 ${g.cves.length - 2}` : '') })
    );

    const pv = state.fleetBasket.previews[g.agent_id];
    const tdPreview = domEl('td');
    if (pv && pv.error) {
      tdPreview.appendChild(domEl('span', { className: 'pill pill-critical has-tip', title: pv.error, text: '미리보기 오류' }));
      tdPreview.appendChild(domEl('div', { style: 'font-size:11px;color:var(--crit);margin-top:2px;', text: pv.error }));
    } else if (pv) {
      const resCnt = Array.isArray(pv.total_resolves_cves) ? pv.total_resolves_cves.length : 0;
      const depTip = (pv.items || []).map(i => `${i.requested ? '[요청]' : '[의존성]'} ${i.name}: ${i.installed_evr || '(신규)'} → ${i.target_evr}`).join('\n');
      tdPreview.appendChild(domEl('span', {
        className: pv.gpg_ok === false ? 'pill pill-critical has-tip' : 'pill pill-safe has-tip',
        title: depTip,
        text: `총 ${pv.total_packages || 0}개 (의존성 +${pv.dependency_count || 0}) · ${formatPlannerBytes(pv.total_bytes || 0)}`
      }));
      tdPreview.appendChild(domEl('div', {
        className: 'mono',
        style: 'font-size:11px;color:var(--muted);margin-top:2px;',
        text: `${resCnt > 0 ? `예상 CVE ${resCnt}건 해소 · ` : ''}${pv.gpg_ok === false ? 'GPG 차단' : 'GPG 확인'}`
      }));
    } else {
      tdPreview.appendChild(domEl('span', { style: 'font-size:11.5px;color:var(--muted);', text: '미리보기 전' }));
    }

    const act = domEl('div', { className: 'toolbar-group' });
    act.appendChild(domEl('button', {
      type: 'button',
      className: 'sm',
      text: '미리보기',
      dataset: { click: 'previewFleetBasket', args: JSON.stringify([g.agent_id]) }
    }));
    act.appendChild(domEl('button', {
      type: 'button',
      className: 'sm primary',
      text: '이 서버 실행',
      dataset: { click: 'executeFleetBasket', args: JSON.stringify([g.agent_id]) }
    }));
    act.appendChild(domEl('button', {
      type: 'button',
      className: 'sm danger',
      text: '제외',
      dataset: { click: 'removeFleetBasketAgent', args: JSON.stringify([g.agent_id]) }
    }));
    tr.append(tdHost, tdPkgs, tdCves, tdPreview, domEl('td', {}, act));
    return tr;
  });
  tbody.replaceChildren(...rows);
}

async function previewFleetBasket(singleAgentId = '') {
  const groups = groupFleetBasketByAgent().filter(g => !singleAgentId || g.agent_id === singleAgentId);
  if (groups.length === 0) {
    notify('미리보기할 보안 패치 대상이 없습니다.');
    return;
  }
  const st = byId('fleetBasketStatus');
  if (st) st.textContent = `서버 ${groups.length}대의 묶음 패치 의존성과 CVE 해소 효과를 계산 중...`;
  for (const g of groups) {
    const repos = defaultReposForOsVersion(g.os_version).split(/[\s,]+/).filter(Boolean);
    const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/agents/${encodeURIComponent(g.agent_id)}/plan-preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action_kind: 'pkg_upgrade',
        repos,
        packages: g.packages
      })
    });
    if (!res) continue;
    const out = await res.json().catch(() => ({}));
    state.fleetBasket.previews[g.agent_id] = res.ok
      ? out
      : { error: out.error || `HTTP ${res.status}` };
  }
  if (st) st.textContent = `서버 ${groups.length}대 의존성 · CVE 미리보기 완료 (마우스를 올리면 자동 포함되는 의존성 목록이 표시됩니다).`;
  renderFleetBasket();
}

async function executeFleetBasket(singleAgentId = '') {
  const allGroups = groupFleetBasketByAgent().filter(g => !singleAgentId || g.agent_id === singleAgentId);
  if (allGroups.length === 0) {
    notify('실행할 보안 패치 장바구니 항목이 없습니다.');
    return;
  }
  const rolloutMode = singleAgentId ? 'parallel' : (byId('fleetBasketRolloutMode')?.value || 'parallel');
  const groups = (rolloutMode === 'canary' && allGroups.length > 1) ? [allGroups[0]] : allGroups;
  const st = byId('fleetBasketStatus');
  const customReason = (byId('fleetBasketReason')?.value || '').trim();
  const okAgents = [];
  const failedMsgs = [];
  let lastJobId = '';
  let batchId = '';

  if (st) {
    st.textContent = rolloutMode === 'canary' && allGroups.length > 1
      ? `선발대(카나리) 1대(${groups[0].hostname})에 보안 패치 배치를 등록 중... (남은 ${allGroups.length - 1}대 대기)`
      : `서버 ${groups.length}대에 동시 단일 트랜잭션 보안 패치 배치를 등록 중...`;
  }
  const allCvesPreview = [...new Set(groups.flatMap(g => g.cves))];
  const defaultTitle = customReason || `전사 보안 패치 (${groups.length}대 · CVE ${allCvesPreview.length}건)`;
  const batchTargets = groups.map(g => {
    const cvePreview = g.cves.slice(0, 5).join(', ') + (g.cves.length > 5 ? ` 외 ${g.cves.length - 5}건` : '');
    return {
      agent_id: g.agent_id,
      action_kind: 'pkg_upgrade',
      repos: [],
      packages: g.packages,
      reason: customReason ? `${customReason} (${cvePreview})` : `fleet-basket: ${cvePreview} (${g.packages.length} pkgs)`
    };
  });
  const batchRes = await maintenanceFetch('superadmin', '/api/v1/node-ops/batch-jobs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      batch_title: defaultTitle,
      batch_reason: customReason || defaultTitle,
      scenario: 'fleet_cve',
      rollout_mode: rolloutMode === 'canary' ? 'canary' : (groups.length === 1 ? 'single' : 'parallel'),
      auto_match_os_repos: true,
      targets: batchTargets
    })
  });
  if (!batchRes) return;
  const batchOut = await batchRes.json().catch(() => ({}));
  batchId = batchOut.batch_id || '';
  const resList = Array.isArray(batchOut.results) ? batchOut.results : [];
  if (resList.length > 0) {
    for (const r of resList) {
      if (r.ok) {
        okAgents.push(r.agent_id);
        if (r.job_id) lastJobId = r.job_id;
      } else {
        failedMsgs.push(`${r.hostname || r.agent_id}: ${r.error || '실패'}`);
      }
    }
  } else if (!batchRes.ok) {
    failedMsgs.push(batchOut.error || `HTTP ${batchRes.status}`);
  }

  if (okAgents.length > 0) {
    trackSubmittedNodeOpsJobs(resList.filter(r => r.ok && r.job_id).map(r => r.job_id));
    const doneSet = new Set(okAgents);
    state.fleetBasket.entries = state.fleetBasket.entries.filter(e => !doneSet.has(e.agent_id));
    okAgents.forEach(aid => { delete state.fleetBasket.previews[aid]; });
    state.selectedNodeOpsJobId = lastJobId || state.selectedNodeOpsJobId;
  }
  const remainingCount = groupFleetBasketByAgent().length;
  if (st) {
    if (failedMsgs.length > 0) {
      st.textContent = `배치 ${batchId || '-'} 등록 완료 ${okAgents.length}대 · 실패 ${failedMsgs.length}대 (${failedMsgs.join(' / ')})`;
    } else if (rolloutMode === 'canary' && remainingCount > 0) {
      st.textContent = `배치 ${batchId || '-'} 선발대 ${groups[0].hostname} 등록 완료 (Job: ${lastJobId || '-'}). 결과 확인 후 남은 ${remainingCount}대에 다시 실행하세요.`;
    } else {
      st.textContent = `배치 ${batchId || '-'} · 서버 ${okAgents.length}대에 동시 단일 트랜잭션 보안 패치 작업을 등록했습니다 (최근 Job: ${lastJobId || '-'}).`;
    }
  }
  renderFleetCves();
  if (okAgents.length > 0) {
    notify(rolloutMode === 'canary' && remainingCount > 0
      ? `배치 ${batchId} 선발대 1대 등록 완료 (남은 ${remainingCount}대 대기 중)`
      : `배치 ${batchId} · 서버 ${okAgents.length}대에 동시 보안 패치 작업을 등록했습니다.`);
    await loadNodeOpsJobs();
  }
  if (failedMsgs.length > 0) {
    notify(`일부 서버 실패: ${failedMsgs[0]}`);
  }
}

function renderFleetExceptions() {
  const tbody = byId('fleetExceptionsBody');
  const badge = byId('fleetExcCountBadge');
  const items = state.fleetExceptions || [];
  if (badge) {
    const activeCnt = items.filter(e => e.active).length;
    badge.textContent = `활성 ${activeCnt} / 전체 ${items.length}`;
  }
  if (!tbody) return;
  if (items.length === 0) {
    const tr = domEl('tr');
    const td = domEl('td', { text: '등록된 예외가 없습니다.' });
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    return;
  }

  const rows = items.map(e => {
    const tr = domEl('tr');
    const scopeText = (e.agent_id || '전체 호스트(Fleet)') + (e.package_name ? ' · ' + e.package_name : '');
    const expIso = e.expires_at ? new Date(Number(e.expires_at) * 1000).toISOString().slice(0, 16) + ' UTC' : '-';
    const statusLabel = e.revoked ? '철회됨' : (e.expired ? '만료됨(재노출)' : '활성');
    const statusCls = e.active ? 'pill-safe' : 'pill-muted';

    const tdId = domEl('td', { className: 'mono', text: e.exception_id || '' });
    const tdCve = domEl('td', {}, buildCveLink(e.cve_id || ''));
    const tdScope = domEl('td', { className: 'mono' },
      e.agent_id ? buildHostLink(e.agent_id, e.agent_id) : domEl('span', { text: '전체 호스트(Fleet)' }),
      e.package_name ? domEl('span', { style: 'color:var(--muted);', text: ' · ' }) : null,
      e.package_name ? buildPkgLink(e.package_name, e.agent_id || '') : null
    );
    const tdDec = domEl('td', {},
      domEl('span', { className: 'pill pill-dep', text: e.decision || '' }),
      domEl('div', { style: 'font-size:11.5px;margin-top:2px;', text: e.reason || '' })
    );
    const tdStatus = domEl('td', {},
      domEl('span', { className: 'pill ' + statusCls, text: statusLabel }),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: expIso })
    );
    const tdAct = domEl('td', {},
      !e.revoked
        ? domEl('button', {
            type: 'button',
            className: 'sm danger',
            text: '예외 철회',
            dataset: { click: 'revokeFleetException', args: JSON.stringify([e.exception_id]) }
          })
        : domEl('span', { style: 'color:var(--muted);', text: '-' })
    );
    tr.append(tdId, tdCve, tdScope, tdDec, tdStatus, tdAct);
    return tr;
  });

  tbody.replaceChildren(...rows);
}

function prefillFleetException(cveId, pkgName) {
  if (byId('fleetExcCve')) byId('fleetExcCve').value = cveId || '';
  if (byId('fleetExcPackage')) byId('fleetExcPackage').value = pkgName || '';
  byId('fleetExcReason')?.focus();
}

async function createFleetException() {
  const cve_id = (byId('fleetExcCve')?.value || '').trim();
  const agent_id = (byId('fleetExcAgent')?.value || '').trim();
  const package_name = (byId('fleetExcPackage')?.value || '').trim();
  const decision = (byId('fleetExcDecision')?.value || 'accept_risk').trim();
  const reason = (byId('fleetExcReason')?.value || '').trim();
  const days = Math.max(1, Number(byId('fleetExcTtlDays')?.value || 30));
  if (!cve_id || !reason) {
    notify('CVE ID와 승인 사유를 모두 입력하세요.');
    return;
  }
  const res = await maintenanceFetch('superadmin', '/api/v1/vulns/exceptions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ cve_id, agent_id, package_name, decision, reason, ttl_secs: Math.round(days * 86400) })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(out.error || '예외 등록 실패');
    return;
  }
  if (byId('fleetExcReason')) byId('fleetExcReason').value = '';
  notify(`예외 승인 등록 완료 (${out.exception_id || cve_id})`);
  await loadFleetCves();
}

async function revokeFleetException(exceptionId) {
  const res = await maintenanceFetch('superadmin', `/api/v1/vulns/exceptions/${encodeURIComponent(exceptionId)}`, {
    method: 'DELETE'
  });
  if (!res) return;
  if (!res.ok) {
    const out = await res.json().catch(() => ({}));
    notify(out.error || '예외 철회 실패');
    return;
  }
  notify(`예외 ${exceptionId} 철회 완료 (CVE 재노출됨)`);
  await loadFleetCves();
}

async function remediateFleetCve(agentId, cveId, advisoryId, packages) {
  const res = await maintenanceFetch('superadmin', '/api/v1/vulns/remediate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent_id: agentId,
      cve_id: cveId,
      advisory_id: advisoryId || '',
      packages: Array.isArray(packages) ? packages : []
    })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(out.error || '스트림 패치 요청 실패');
    return;
  }
  notify(`서명된 스트림 패치 작업 등록됨: ${out.job_id} (${cveId})`);
  state.selectedNodeOpsJobId = out.job_id || null;
  await Promise.all([loadFleetCves(), loadNodeOpsJobs()]);
}

// --- 전용 패키지 설치 · 제거 메뉴 (Pkg Ops) ---
const PROTECTED_PKG_EXACT = new Set([
  'glibc', 'glibc-common', 'glibc-minimal-langpack', 'rpm', 'rpm-libs',
  'dnf', 'libdnf', 'systemd', 'systemd-libs', 'bash', 'coreutils',
  'coreutils-single', 'openssl-libs'
]);

function isProtectedPackageName(name) {
  const n = String(name || '');
  return PROTECTED_PKG_EXACT.has(n)
    || n === 'kernel' || n.startsWith('kernel-')
    || n.startsWith('rhel-agent') || n.startsWith('rhel-manager');
}

const DEFAULT_MIRROR_REPOS_FALLBACK = [
  { id: 'rhel-9.2-eus-baseos-x86_64', group: 'RHEL 9.2 (EUS)', group_order: 1, minor: '9.2', is_eus: true },
  { id: 'rhel-9.2-eus-appstream-x86_64', group: 'RHEL 9.2 (EUS)', group_order: 1, minor: '9.2', is_eus: true },
  { id: 'rhel-9.4-eus-baseos-x86_64', group: 'RHEL 9.4 (EUS)', group_order: 2, minor: '9.4', is_eus: true },
  { id: 'rhel-9.4-eus-appstream-x86_64', group: 'RHEL 9.4 (EUS)', group_order: 2, minor: '9.4', is_eus: true },
  { id: 'rhel-9.6-eus-baseos-x86_64', group: 'RHEL 9.6 (EUS)', group_order: 3, minor: '9.6', is_eus: true },
  { id: 'rhel-9.6-eus-appstream-x86_64', group: 'RHEL 9.6 (EUS)', group_order: 3, minor: '9.6', is_eus: true },
  { id: 'rhel-9.8-eus-baseos-x86_64', group: 'RHEL 9.8 (EUS)', group_order: 4, minor: '9.8', is_eus: true },
  { id: 'rhel-9.8-eus-appstream-x86_64', group: 'RHEL 9.8 (EUS)', group_order: 4, minor: '9.8', is_eus: true },
  { id: 'rhel-9-baseos-x86_64', group: 'RHEL 9 최신', group_order: 5, minor: '9', is_eus: false },
  { id: 'rhel-9-appstream-x86_64', group: 'RHEL 9 최신', group_order: 5, minor: '9', is_eus: false },
  { id: 'epel-9-x86_64', group: 'EPEL · 공개 리포', group_order: 7, minor: '', is_eus: false }
];

const OS_UPGRADE_TARGETS = [
  { releasever: '9.4', minorNum: 4, label: 'RHEL 9.4 (EUS)로 판올림', shortLabel: '9.4 EUS' },
  { releasever: '9.6', minorNum: 6, label: 'RHEL 9.6 (EUS)로 판올림', shortLabel: '9.6 EUS' },
  { releasever: '9.8', minorNum: 8, label: 'RHEL 9.8 (EUS)로 판올림', shortLabel: '9.8 EUS' },
  { releasever: '9', minorNum: 99, label: 'RHEL 9 최신으로 판올림', shortLabel: 'RHEL 9 최신' }
];

function parseRhel9MinorNum(osVersion) {
  const s = String(osVersion || '').trim();
  const m = s.match(/9\.(\d+)/);
  if (m) return parseInt(m[1], 10);
  if (s === '9' || /^rhel\s*9$/i.test(s)) return 99;
  return null;
}

function reposForTargetReleasever(rv) {
  const clean = String(rv || '').trim();
  if (clean === '9') {
    return ['rhel-9-baseos-x86_64', 'rhel-9-appstream-x86_64'];
  }
  return [`rhel-${clean}-eus-baseos-x86_64`, `rhel-${clean}-eus-appstream-x86_64`];
}

const REPO_SOURCE_META = {
  nas_mirror: { label: 'NAS 미러', cls: 'pill-muted' },
  local_file: { label: '로컬 파일', cls: 'pill-dep' },
  remote_http: { label: '원격 HTTP', cls: 'pill-important' }
};

function getRepoPickerConfig(scope) {
  if (scope === 'nodeOps') {
    return {
      set: state.nodeOpsSelectedRepos,
      inputId: 'nodeOpsRepos',
      summaryId: 'nodeOpsRepoSummary',
      checklistId: 'nodeOpsRepoChecklist',
      searchId: 'nodeOpsRepoSearch',
      chipsId: 'nodeOpsRepoChips',
      customIdInput: 'nodeOpsCustomRepoId',
      customUrlInput: 'nodeOpsCustomRepoUrl',
      agentSelectId: 'nodeOpsAgentSelect',
      emptySummary: '리포지토리 선택 (비우면 노드 OS 기준 자동)'
    };
  }
  return {
    set: state.pkgOpsSelectedRepos,
    inputId: 'pkgOpsReposInput',
    summaryId: 'pkgOpsRepoSummary',
    checklistId: 'pkgOpsRepoChecklist',
    searchId: 'pkgOpsRepoSearch',
    chipsId: 'pkgOpsRepoChips',
    customIdInput: 'pkgOpsCustomRepoId',
    customUrlInput: 'pkgOpsCustomRepoUrl',
    agentSelectId: 'pkgOpsAgentSelect',
    emptySummary: '리포지토리 선택 (비우면 현 판 EUS 자동)'
  };
}

async function addCustomMirrorRepo(scope) {
  const cfg = getRepoPickerConfig(scope);
  const idEl = byId(cfg.customIdInput);
  const urlEl = byId(cfg.customUrlInput);
  const repoId = (idEl?.value || '').trim();
  const sourceUrl = (urlEl?.value || '').trim();
  if (!repoId || !sourceUrl) {
    notify('커스텀 리포 ID와 로컬 경로(/..., file://) 또는 원격 URL(https://...)을 모두 입력하세요.');
    return;
  }
  const res = await maintenanceFetch('superadmin', '/api/v1/node-ops/custom-repos', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repo_id: repoId, name: repoId, source_url: sourceUrl, enabled: true })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(out.error || `커스텀 리포 등록 실패 (HTTP ${res.status})`);
    return;
  }
  if (idEl) idEl.value = '';
  if (urlEl) urlEl.value = '';
  await loadMirrorRepos(true);
  toggleMirrorRepo(scope, repoId, true);
  notify(`커스텀 리포 '${repoId}' 등록 및 선택 완료 (${out.repo?.source_kind || 'custom'})`);
}

function getSelectedMirrorRepos(scope) {
  const cfg = getRepoPickerConfig(scope);
  if (cfg.set.size > 0) return [...cfg.set];
  const raw = (byId(cfg.inputId)?.value || '').trim();
  return raw ? raw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean) : [];
}

function setMirrorRepoSelection(scope, repoList, userEdited = false) {
  const cfg = getRepoPickerConfig(scope);
  if (userEdited) {
    if (scope === 'nodeOps') state.nodeOpsReposUserEdited = true;
    else state.pkgOpsReposUserEdited = true;
  }
  cfg.set.clear();
  for (const r of (repoList || [])) {
    const clean = String(r || '').trim();
    if (clean) cfg.set.add(clean);
  }
  const hiddenInput = byId(cfg.inputId);
  if (hiddenInput) hiddenInput.value = [...cfg.set].join(', ');
  renderMirrorRepoPicker(scope, false);
}

function toggleMirrorRepo(scope, repoId, forceState) {
  const cfg = getRepoPickerConfig(scope);
  const id = String(repoId || '').trim();
  if (!id) return;
  if (scope === 'nodeOps') state.nodeOpsReposUserEdited = true;
  else state.pkgOpsReposUserEdited = true;
  if (typeof forceState === 'boolean') {
    if (forceState) cfg.set.add(id);
    else cfg.set.delete(id);
  } else if (cfg.set.has(id)) {
    cfg.set.delete(id);
  } else {
    cfg.set.add(id);
  }
  const hiddenInput = byId(cfg.inputId);
  if (hiddenInput) hiddenInput.value = [...cfg.set].join(', ');
  renderMirrorRepoPicker(scope, false);
  if (scope === 'pkgOps') schedulePkgOpsVulnsRefresh();
}

function filterMirrorRepoPicker(scope) {
  renderMirrorRepoPicker(scope, true);
}

function applyRepoPickerPreset(scope, preset) {
  const cfg = getRepoPickerConfig(scope);
  if (preset === 'clear') {
    setMirrorRepoSelection(scope, [], true);
    if (scope === 'pkgOps') schedulePkgOpsVulnsRefresh();
    return;
  }
  if (preset === 'epel') {
    const cur = getSelectedMirrorRepos(scope);
    if (!cur.includes('epel-9-x86_64')) cur.push('epel-9-x86_64');
    setMirrorRepoSelection(scope, cur, true);
    if (scope === 'pkgOps') schedulePkgOpsVulnsRefresh();
    return;
  }
  if (preset === 'auto') {
    const aid = byId(cfg.agentSelectId)?.value || '';
    const agt = (state.agents || []).find(a => a.agent_id === aid);
    const defaults = defaultReposForOsVersion(agt?.os_version).split(/[\s,]+/).filter(Boolean);
    if (scope === 'nodeOps') state.nodeOpsReposUserEdited = false;
    else state.pkgOpsReposUserEdited = false;
    setMirrorRepoSelection(scope, defaults, false);
    if (scope === 'pkgOps') schedulePkgOpsVulnsRefresh();
    return;
  }
  setMirrorRepoSelection(scope, reposForTargetReleasever(preset), true);
  if (scope === 'pkgOps') schedulePkgOpsVulnsRefresh();
}

async function loadMirrorRepos(force = false) {
  if (state.mirrorReposLoaded && !force && state.mirrorRepos.length > 0) {
    renderMirrorRepoPicker('pkgOps', false);
    renderMirrorRepoPicker('nodeOps', false);
    return;
  }
  try {
    const res = await apiFetch('/api/v1/node-ops/mirror-repos');
    if (res && res.ok) {
      const data = await res.json().catch(() => ({}));
      const list = Array.isArray(data.repos) ? data.repos : [];
      state.mirrorRepos = list.length > 0 ? list : DEFAULT_MIRROR_REPOS_FALLBACK;
      state.mirrorReposLoaded = true;
    } else if (state.mirrorRepos.length === 0) {
      state.mirrorRepos = DEFAULT_MIRROR_REPOS_FALLBACK;
    }
  } catch {
    if (state.mirrorRepos.length === 0) {
      state.mirrorRepos = DEFAULT_MIRROR_REPOS_FALLBACK;
    }
  }
  renderMirrorRepoPicker('pkgOps', true);
  renderMirrorRepoPicker('nodeOps', true);
}

function renderMirrorRepoPicker(scope, rebuildChecklist = true) {
  const cfg = getRepoPickerConfig(scope);
  const selected = [...cfg.set];
  const summaryEl = byId(cfg.summaryId);
  if (summaryEl) {
    if (selected.length === 0) {
      summaryEl.textContent = cfg.emptySummary;
    } else if (selected.length <= 2) {
      summaryEl.textContent = `${selected.length}개 선택됨 · ${selected.join(', ')}`;
    } else {
      summaryEl.textContent = `${selected.length}개 선택됨 · ${selected.slice(0, 2).join(', ')} 외 ${selected.length - 2}개`;
    }
  }

  const chipsEl = byId(cfg.chipsId);
  if (chipsEl) {
    if (selected.length === 0) {
      chipsEl.replaceChildren();
    } else {
      const chips = selected.map(id => domEl('span', { className: 'chip mono chip-removable' },
        domEl('span', { text: id }),
        domEl('button', {
          type: 'button',
          className: 'chip-remove-btn',
          title: `${id} 선택 해제`,
          text: '×',
          dataset: { click: 'toggleMirrorRepo', args: JSON.stringify([scope, id, false]) }
        })
      ));
      chipsEl.replaceChildren(...chips);
    }
  }

  const listEl = byId(cfg.checklistId);
  if (!listEl) return;
  const existingBoxes = typeof listEl.querySelectorAll === 'function'
    ? listEl.querySelectorAll('input[type="checkbox"][data-repo-id]')
    : [];
  if (!rebuildChecklist && existingBoxes && existingBoxes.length > 0) {
    existingBoxes.forEach(cb => {
      cb.checked = cfg.set.has(cb.dataset.repoId);
    });
    return;
  }

  const catalog = state.mirrorRepos.length > 0 ? state.mirrorRepos : DEFAULT_MIRROR_REPOS_FALLBACK;
  const q = (byId(cfg.searchId)?.value || '').trim().toLowerCase();
  const filtered = catalog.filter(r => {
    if (!q) return true;
    const srcMeta = REPO_SOURCE_META[r.source_kind] || REPO_SOURCE_META.nas_mirror;
    return String(r.id || '').toLowerCase().includes(q)
      || String(r.name || '').toLowerCase().includes(q)
      || String(r.group || '').toLowerCase().includes(q)
      || String(r.minor || '').toLowerCase().includes(q)
      || String(r.url || '').toLowerCase().includes(q)
      || String(r.source_kind || '').toLowerCase().includes(q)
      || srcMeta.label.toLowerCase().includes(q);
  });

  if (filtered.length === 0) {
    listEl.replaceChildren(domEl('div', {
      style: 'padding:10px;font-size:12px;color:var(--muted);text-align:center;',
      text: '일치하는 리포지토리가 없습니다. 아래에서 로컬 경로 또는 원격 URL로 직접 추가할 수 있습니다.'
    }));
    return;
  }

  const grouped = new Map();
  for (const repo of filtered) {
    const g = repo.group || '기타 리포';
    if (!grouped.has(g)) grouped.set(g, []);
    grouped.get(g).push(repo);
  }

  const nodes = [];
  for (const [groupName, repos] of grouped.entries()) {
    nodes.push(domEl('div', { className: 'repo-picker-group-title', text: `${groupName} (${repos.length})` }));
    for (const repo of repos) {
      const checked = cfg.set.has(repo.id);
      const srcMeta = REPO_SOURCE_META[repo.source_kind] || REPO_SOURCE_META.nas_mirror;
      const cb = domEl('input', {
        type: 'checkbox',
        checked,
        dataset: { change: 'toggleMirrorRepo', repoId: repo.id, args: JSON.stringify([scope, repo.id]) }
      });
      const left = domEl('span', { className: 'repo-picker-item-left' },
        cb,
        domEl('span', { className: 'mono', text: repo.id })
      );
      const meta = domEl('span', { className: 'repo-picker-item-meta' });
      meta.appendChild(domEl('span', { className: `pill ${srcMeta.cls}`, text: srcMeta.label }));
      if (repo.is_eus) {
        meta.appendChild(domEl('span', { className: 'pill pill-safe', text: 'EUS' }));
      }
      if (typeof repo.package_count === 'number') {
        meta.appendChild(domEl('span', { text: `${repo.package_count.toLocaleString()}개` }));
      }
      const itemTitle = repo.url ? `${repo.name || repo.id} · ${repo.url}` : (repo.name || repo.id);
      nodes.push(domEl('label', { className: 'repo-picker-item', title: itemTitle }, left, meta));
    }
  }
  listEl.replaceChildren(...nodes);
}

function formatHostInfoTooltip(agentOrId) {
  const agt = (agentOrId && typeof agentOrId === 'object')
    ? agentOrId
    : (state.agents || []).find(a => a.agent_id === agentOrId || a.hostname === agentOrId) || null;
  const aid = (agt && agt.agent_id) || (typeof agentOrId === 'string' ? agentOrId : '');
  const host = (agt && agt.hostname) || aid || '호스트';
  const lines = [`호스트: ${host}${aid && aid !== host ? ` (${aid})` : ''}`];
  if (agt) {
    lines.push(`OS: ${agt.os_name || 'RHEL'} ${agt.os_version || '?'} (${agt.arch || 'x86_64'})`);
    if (agt.kernel) lines.push(`커널: ${agt.kernel}`);
    const netMeta = [];
    if (agt.ip) netMeta.push(`IP: ${agt.ip}`);
    if (agt.owner) netMeta.push(`담당자: ${agt.owner}`);
    if (Array.isArray(agt.tags) && agt.tags.length > 0) netMeta.push(`태그: ${agt.tags.join(', ')}`);
    if (netMeta.length > 0) lines.push(netMeta.join(' · '));
    const lastSnap = Number(agt.last_snapshot_at || agt.last_seen || 0);
    if (lastSnap > 0) {
      const iso = new Date(lastSnap * 1000).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
      lines.push(`최근 rpmdb 갱신: ${iso}`);
    }
    const pendingSvcs = Array.isArray(agt.pending_services) ? agt.pending_services : [];
    lines.push(`재부팅 필요: ${agt.reboot_required ? '예' : '아니오'} · 재시작 대기 서비스: ${pendingSvcs.length > 0 ? pendingSvcs.join(', ') : '없음'}`);
    if (Array.isArray(agt.pinned_repos) && agt.pinned_repos.length > 0) {
      lines.push(`고정 기본 리포 (${agt.pinned_repos.length}개): ${agt.pinned_repos.join(', ')}`);
    }
  }
  const fleetItems = (state.fleetCves && Array.isArray(state.fleetCves.items)) ? state.fleetCves.items : [];
  if (fleetItems.length > 0 && (aid || host)) {
    let imm = 0;
    let minorUpg = 0;
    let trackB = 0;
    for (const item of fleetItems) {
      for (const h of (item.affected_hosts || [])) {
        if ((aid && h.agent_id === aid) || (!aid && h.hostname === host)) {
          if (h.track === 'A') {
            if (h.upgrade_minor) minorUpg += 1;
            else imm += 1;
          } else {
            trackB += 1;
          }
        }
      }
    }
    lines.push(`보안 상태: 즉시 패치 가능 ${imm}건 · 판올림 필요 ${minorUpg}건 · 벤더 미발행(Track B) ${trackB}건`);
  }
  return lines.join('\n');
}

function buildHostInfoIcon(agentOrId) {
  const key = (agentOrId && typeof agentOrId === 'object')
    ? String(agentOrId.agent_id || agentOrId.hostname || '')
    : String(agentOrId || '');
  return domEl('button', {
    type: 'button',
    className: 'host-info-icon',
    title: '클릭하여 호스트 상세 · 보안 · rpmdb 요약 모달 열기',
    text: 'i',
    'aria-label': '호스트 요약 모달 열기',
    dataset: { click: 'openHostInfoModal', args: JSON.stringify([key]) }
  });
}

function closeHostInfoModal() {
  state.hostInfoModalKey = '';
  const modal = byId('hostInfoModal');
  if (modal) modal.hidden = true;
}

function onHostInfoBackdrop(e) {
  if (e && e.target && e.target.id === 'hostInfoModal') {
    closeHostInfoModal();
  }
}

function renderHostInfoModalContent(agentKey, agt, profile = null) {
  const titleEl = byId('hostInfoModalTitle');
  const badgeEl = byId('hostInfoModalBadge');
  const actionsEl = byId('hostInfoModalActions');
  const bodyEl = byId('hostInfoModalBody');
  if (!bodyEl) return;

  const aid = (agt && agt.agent_id) || (profile && profile.agent_id) || String(agentKey || '');
  const host = (agt && agt.hostname) || (profile && profile.hostname) || aid || '호스트';
  const osName = (agt && agt.os_name) || (profile && profile.os_name) || 'RHEL';
  const osVer = (agt && agt.os_version) || (profile && profile.os_version) || '?';
  const arch = (agt && agt.arch) || (profile && profile.arch) || 'x86_64';
  const kernel = (agt && agt.kernel) || (profile && profile.kernel) || '-';
  const revoked = Boolean(agt && agt.revoked);

  if (titleEl) titleEl.textContent = `${host}${aid && aid !== host ? ` (${aid})` : ''}`;
  if (badgeEl) {
    badgeEl.className = `pill ${revoked ? 'pill-kev' : 'pill-safe'}`;
    badgeEl.textContent = `${osName} ${osVer} · ${arch}${revoked ? ' · 토큰 회수됨' : ' · 연결됨'}`;
  }

  if (actionsEl) {
    actionsEl.textContent = '';
    if (aid) {
      actionsEl.appendChild(domEl('button', {
        type: 'button',
        className: 'sm primary',
        text: '호스트 상세 · 패치 이력',
        dataset: { click: 'openHostDetailPage', args: JSON.stringify([aid]) }
      }));
      actionsEl.appendChild(domEl('button', {
        type: 'button',
        className: 'sm',
        text: '보안 취약점',
        dataset: { click: 'jumpHostToSecurity', args: JSON.stringify([aid]) }
      }));
      actionsEl.appendChild(domEl('button', {
        type: 'button',
        className: 'sm',
        text: '패키지 · 배포판',
        dataset: { click: 'jumpHostToPkgOps', args: JSON.stringify([aid]) }
      }));
      if (!agt?.revoked) {
        actionsEl.appendChild(domEl('button', {
          type: 'button',
          className: 'sm',
          text: '강제 리프레시',
          dataset: { click: 'forceRefreshHosts', args: JSON.stringify([[aid], 'full']) }
        }));
      }
    }
    actionsEl.appendChild(domEl('button', {
      type: 'button',
      className: 'sm',
      text: '닫기 ✕',
      dataset: { click: 'closeHostInfoModal' }
    }));
  }

  // Compute security summary from loaded Fleet CVEs
  let imm = 0;
  let minorUpg = 0;
  let trackB = 0;
  let kevCnt = 0;
  const fleetItems = (state.fleetCves && Array.isArray(state.fleetCves.items)) ? state.fleetCves.items : [];
  for (const item of fleetItems) {
    for (const h of (item.affected_hosts || [])) {
      if ((aid && h.agent_id === aid) || (!aid && h.hostname === host)) {
        if (item.has_kev) kevCnt += 1;
        if (h.track === 'A') {
          if (h.upgrade_minor) minorUpg += 1;
          else imm += 1;
        } else {
          trackB += 1;
        }
      }
    }
  }

  const op = (profile && profile.operator_meta) || (agt && agt.operator_meta) || {};
  const owners = Array.isArray(op.owners) && op.owners.length ? op.owners.join(', ') : ((agt && agt.owner) || '-');
  const group = op.host_group || '-';
  const crit = op.criticality || '-';
  const tagEntries = op.tags && typeof op.tags === 'object'
    ? Object.entries(op.tags).map(([k, v]) => (v ? `${k}=${v}` : k))
    : (Array.isArray(agt?.tags) ? agt.tags : []);
  const pendingSvcs = Array.isArray(agt?.pending_services) ? agt.pending_services : [];
  const pinnedRepos = Array.isArray(agt?.pinned_repos) ? agt.pinned_repos : [];
  const lastSnap = Number((agt && (agt.last_snapshot_at || agt.last_seen)) || 0);
  const lastSnapStr = lastSnap > 0 ? formatUnixLocalTime(lastSnap) : '미기록';
  const hwSummary = formatHardwareSummaryLine((profile && profile.hardware) || (agt && agt.hardware_summary)) || '-';
  const agtVer = (agt && agt.agent_version) || '-';
  const agtState = (agt && agt.agent_binary_state === 'up_to_date')
    ? '최신'
    : ((agt && agt.agent_binary_state === 'outdated') ? '업데이트 필요' : '확인 대기');
  const rootLabel = agt?.root_capable ? 'root 패치 가능' : '비루트(스캔 전용)';
  const modeLabel = agt?.service_mode && agt.service_mode !== 'unknown' ? ` · ${agt.service_mode}` : '';
  const pkgCount = profile?.package_count ?? profile?.latest_snapshot?.package_count ?? agt?.package_count ?? null;

  bodyEl.textContent = '';
  const grid = domEl('div', {
    style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px;padding:10px 12px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);margin-bottom:10px;'
  },
    domEl('div', {},
      domEl('div', { style: 'font-size:11px;color:var(--muted);', text: 'OS · 커널 · 아키텍처' }),
      domEl('div', { style: 'font-weight:600;', text: `${osName} ${osVer} (${arch})` }),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `kernel ${kernel}` })
    ),
    domEl('div', {},
      domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '에이전트 · 권한' }),
      domEl('div', { style: 'font-weight:600;', text: `${rootLabel}${modeLabel}` }),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `v${agtVer} (${agtState})` })
    ),
    domEl('div', {},
      domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '최근 rpmdb 갱신' }),
      domEl('div', { className: 'mono', style: 'font-weight:600;', text: lastSnapStr }),
      domEl('div', {
        style: 'font-size:11px;color:var(--muted);',
        text: [
          pkgCount != null ? `RPM ${pkgCount}개` : '',
          agt?.non_rpm_count ? `Non-RPM ${agt.non_rpm_count}개` : '',
          formatSyncTriggerLabel(profile?.last_sync_trigger || agt?.last_sync_trigger || '')
        ].filter(Boolean).join(' · ') || '동기화 대기'
      })
    ),
    domEl('div', {},
      domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '재부팅 · 서비스 상태' }),
      domEl('div', { style: 'font-weight:600;color:' + (agt?.reboot_required ? 'var(--crit)' : 'var(--safe)') + ';', text: agt?.reboot_required ? '시스템 재부팅 필요!' : '재부팅 불필요' }),
      domEl('div', { style: 'font-size:11px;color:var(--muted);', text: pendingSvcs.length ? `재시작 대기: ${pendingSvcs.join(', ')}` : '재시작 대기 서비스 없음' })
    ),
    domEl('div', {},
      domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '담당자 · 그룹 · 중요도' }),
      domEl('div', { style: 'font-weight:600;', text: `${owners} (${group} · ${crit})` }),
      agt?.ip ? domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `IP ${agt.ip}` }) : null
    ),
    domEl('div', {},
      domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '하드웨어 · GPU' }),
      domEl('div', { style: 'font-weight:600;font-size:12px;', text: hwSummary })
    )
  );
  bodyEl.appendChild(grid);

  // Security breakdown strip
  const secBox = domEl('div', {
    style: 'padding:9px 12px;border:1px solid var(--border);border-radius:6px;background:var(--panel);margin-bottom:10px;'
  },
    domEl('div', { style: 'font-size:11.5px;font-weight:700;margin-bottom:6px;', text: '보안 취약점 현황 (전사 스캔 기준)' }),
    domEl('div', { className: 'chip-list' },
      domEl('span', { className: imm > 0 ? 'pill pill-important' : 'pill pill-safe', text: `즉시 패치 가능 ${imm}건` }),
      domEl('span', { className: minorUpg > 0 ? 'pill pill-dep' : 'pill pill-muted', text: `판올림 필요 ${minorUpg}건` }),
      domEl('span', { className: 'pill pill-muted', text: `벤더 미발행(Track B) ${trackB}건` }),
      kevCnt > 0 ? domEl('span', { className: 'pill pill-kev', text: `CISA KEV ${kevCnt}건` }) : null
    )
  );
  bodyEl.appendChild(secBox);

  if (pinnedRepos.length > 0) {
    bodyEl.appendChild(domEl('div', { style: 'margin-bottom:8px;' },
      domEl('div', { style: 'font-size:11.5px;font-weight:700;margin-bottom:4px;', text: `고정 기본 리포지터리 (${pinnedRepos.length}개)` }),
      domEl('div', { className: 'chip-list' }, ...pinnedRepos.map(r => domEl('span', { className: 'chip mono', text: r })))
    ));
  }
  if (tagEntries.length > 0) {
    bodyEl.appendChild(domEl('div', {},
      domEl('div', { style: 'font-size:11.5px;font-weight:700;margin-bottom:4px;', text: '운영 태그' }),
      domEl('div', { className: 'chip-list' }, ...tagEntries.map(t => domEl('span', { className: 'chip mono', text: t })))
    ));
  }
}

async function openHostInfoModal(agentOrId) {
  const key = (agentOrId && typeof agentOrId === 'object')
    ? String(agentOrId.agent_id || agentOrId.hostname || '')
    : String(agentOrId || '').trim();
  if (!key) return;
  state.hostInfoModalKey = key;
  const agt = (state.agents || []).find(a => a.agent_id === key || a.hostname === key) || null;
  const modal = byId('hostInfoModal');
  renderHostInfoModalContent(key, agt, null);
  if (modal) modal.hidden = false;

  const aid = (agt && agt.agent_id) || (key.startsWith('agt-') ? key : '');
  if (aid && hasAccess('superadmin')) {
    try {
      const res = await maintenanceFetch('superadmin', `/api/v1/agents/${encodeURIComponent(aid)}/profile`);
      if (res && res.ok && state.hostInfoModalKey === key) {
        const prof = await res.json().catch(() => null);
        if (prof && state.hostInfoModalKey === key) {
          renderHostInfoModalContent(key, agt, prof);
        }
      }
    } catch { /* ignore */ }
  }
}

// --- 교차 뷰 엔티티 링크 빌더 & 네비게이터 ---
function buildAdvisoryUrl(advisoryId) {
  const id = String(advisoryId || '').trim();
  if (/^RH[SBE]A-\d{4}:\d+$/i.test(id)) {
    return `https://access.redhat.com/errata/${encodeURIComponent(id.toUpperCase())}`;
  }
  return '';
}

function buildCveExternalUrl(cveId) {
  const id = String(cveId || '').trim();
  if (/^CVE-\d{4}-\d{4,}$/i.test(id)) {
    return `https://access.redhat.com/security/cve/${encodeURIComponent(id.toUpperCase())}`;
  }
  return '';
}

function buildAdvisoryLink(advisoryId) {
  const id = String(advisoryId || '').trim();
  if (!id || id === '-') return domEl('span', { className: 'mono', text: '-' });
  const url = buildAdvisoryUrl(id);
  if (!url) return domEl('span', { className: 'mono', text: id });
  return domEl('a', {
    className: 'entity-link mono',
    href: url,
    target: '_blank',
    rel: 'noopener noreferrer',
    title: `Red Hat Errata (${id}) 새 창에서 열기`,
    text: id
  });
}

function buildAdvisoryHtml(advisoryId) {
  const id = String(advisoryId || '').trim();
  if (!id || id === '-') return '<span class="mono">-</span>';
  const url = buildAdvisoryUrl(id);
  if (!url) return `<span class="mono">${escapeHtml(id)}</span>`;
  return `<a class="entity-link mono" href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer" title="Red Hat Errata (${escapeHtml(id)}) 새 창에서 열기">${escapeHtml(id)}</a>`;
}

function buildCveLink(cveId) {
  const id = String(cveId || '').trim();
  if (!id) return domEl('span', { className: 'mono', text: '-' });
  return domEl('button', {
    type: 'button',
    className: 'entity-link mono',
    title: `${id} 상세 및 영향 서버 보기`,
    text: id,
    dataset: { click: 'openCveDetail', args: JSON.stringify([id]) }
  });
}

function buildPkgLink(pkgName, agentId = '') {
  const name = String(pkgName || '').trim();
  if (!name) return domEl('span', { className: 'mono', text: '-' });
  return domEl('button', {
    type: 'button',
    className: 'entity-link mono',
    title: `${name} 패키지 의존성 · 영향도 분석으로 이동`,
    text: name,
    dataset: { click: 'openPackageEntity', args: JSON.stringify([name, String(agentId || '')]) }
  });
}

function buildHostLink(agentId, label = '') {
  const aid = String(agentId || '').trim();
  const txt = String(label || aid || '-').trim() || '-';
  if (!aid) return domEl('strong', { text: txt });
  return domEl('button', {
    type: 'button',
    className: 'entity-link',
    title: `${txt} 호스트 상세 프로필 · 패치 이력으로 이동`,
    text: txt,
    dataset: { click: 'openHostDetailPage', args: JSON.stringify([aid]) }
  });
}

function buildBatchLink(batchId) {
  const bid = String(batchId || '').trim();
  if (!bid) return domEl('span', { className: 'mono', text: '-' });
  return domEl('button', {
    type: 'button',
    className: 'entity-link mono',
    style: 'font-size:11px;',
    title: `배치 ${bid} 분할 작업 · 증적 화면으로 이동`,
    text: bid,
    dataset: { click: 'jumpToBatchFromAudit', args: JSON.stringify([bid]) }
  });
}

function buildJobLink(jobId) {
  const jid = String(jobId || '').trim();
  if (!jid) return domEl('span', { className: 'mono', text: '-' });
  return domEl('button', {
    type: 'button',
    className: 'entity-link mono',
    title: `작업 ${jid} 실행 로그 · 서명 검증 모달 열기`,
    text: jid,
    dataset: { click: 'openNodeOpsLogModal', args: JSON.stringify([jid]) }
  });
}

function closeAllEntityModals() {
  closeCveDetailModal();
  closeHostInfoModal();
  closePkgDetailModal();
  if (state.nodeOpsModalJobId) closeNodeOpsLogModal();
  const bucketModal = byId('patchBucketModal');
  if (bucketModal && !bucketModal.hidden) closePatchBucketModal();
}

async function openHostDetailPage(agentId) {
  const aid = String(agentId || '').trim();
  if (!aid) return;
  closeAllEntityModals();
  await switchTab('hosts');
  await selectHostProfile(aid);
  byId('hostDetailCard')?.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
}

async function openPackageEntity(pkgName, agentId = '') {
  const name = String(pkgName || '').trim();
  if (!name) return;
  closeAllEntityModals();
  const aid = String(agentId || '').trim();
  const agt = aid ? (state.agents || []).find(a => a.agent_id === aid) : null;
  if (aid) {
    const matchScan = (state.scans || []).find(s => s.agent_id === aid || (agt?.hostname && s.hostname === agt.hostname));
    if (matchScan && matchScan.scan_id && matchScan.scan_id !== state.scanId) {
      const sel = byId('hostSelect');
      if (sel) sel.value = matchScan.scan_id;
      await loadScan(matchScan.scan_id);
    }
  }
  const hasInGraph = Boolean(state.scanId && Array.isArray(state.graph?.nodes) && state.graph.nodes.some(n => n.id === name));
  if (hasInGraph) {
    await inspectSingleInGraph(name);
    return;
  }
  await switchTab('graph');
  if (state.standaloneTargets instanceof Set) {
    state.standaloneTargets.clear();
    state.standaloneTargets.add(name);
  }
  const inp = byId('standalonePkgInput');
  if (inp) inp.value = name;
  const osInp = byId('standaloneOsVer');
  if (osInp && agt?.os_version) osInp.value = agt.os_version;
  if (typeof renderStandaloneSelectedChips === 'function') renderStandaloneSelectedChips();
  await analyzeStandalonePackage();
}

function closeCveDetailModal() {
  state.cveDetailModalId = '';
  const modal = byId('cveDetailModal');
  if (modal) modal.hidden = true;
}

function onCveDetailBackdrop(e) {
  if (e && e.target && e.target.id === 'cveDetailModal') {
    closeCveDetailModal();
  }
}

async function jumpToFleetCve(cveId) {
  const id = String(cveId || '').trim();
  closeCveDetailModal();
  state.fleetCveGroupMode = 'cve';
  state.selectedFleetCveId = id;
  const search = byId('fleetCveSearch');
  if (search) search.value = id;
  await switchTab('fleet-cve');
  if (!state.fleetCves) await loadFleetCves();
  else renderFleetCves();
}

async function jumpToFleetCveException(cveId, pkgName = '') {
  const id = String(cveId || '').trim();
  closeCveDetailModal();
  await switchTab('fleet-cve');
  prefillFleetException(id, pkgName || '');
}

const CWE_KO_LABELS = {
  'CWE-787': '메모리 범위 밖 쓰기 (Out-of-bounds Write · 원격 코드 실행/충돌 위험)',
  'CWE-125': '메모리 범위 밖 읽기 (Out-of-bounds Read · 메모리 정보 유출/충돌)',
  'CWE-416': '해제된 메모리 재사용 (Use After Free · 임의 코드 실행 위험)',
  'CWE-119': '메모리 버퍼 경계 오류 (Memory Corruption)',
  'CWE-120': '버퍼 오버플로우 (Buffer Copy without Size Check)',
  'CWE-122': '힙 기반 버퍼 오버플로우 (Heap Buffer Overflow)',
  'CWE-121': '스택 기반 버퍼 오버플로우 (Stack Buffer Overflow)',
  'CWE-190': '정수 오버플로우 (Integer Overflow · 크기 계산 우회)',
  'CWE-476': 'NULL 포인터 역참조 (서비스 강제 종료 / DoS)',
  'CWE-362': '경쟁 상태 (Race Condition · 동시성 타이밍 악용 권한 상승/RCE)',
  'CWE-20': '입력값 검증 미흡 (Improper Input Validation)',
  'CWE-22': '경로 탐색 (Path Traversal · 허용 외 파일 접근)',
  'CWE-78': 'OS 명령어 삽입 (OS Command Injection)',
  'CWE-79': '크로스사이트 스크립팅 (XSS)',
  'CWE-89': 'SQL 인젝션 (SQL Injection)',
  'CWE-94': '임의 코드 삽입 (Code Injection)',
  'CWE-200': '민감 정보 노출 (Information Exposure)',
  'CWE-269': '부적절한 권한 관리 (권한 상승 위험)',
  'CWE-287': '인증 우회 / 부적절한 인증 (Improper Authentication)',
  'CWE-295': 'TLS/인증서 검증 미흡 (중간자 공격 위험)',
  'CWE-327': '취약한 암호화 알고리즘 사용',
  'CWE-400': '리소스 과다 소모 (서비스 거부 / DoS)',
  'CWE-401': '메모리 누수 (Memory Leak · 장기 서비스 장애)',
  'CWE-502': '신뢰할 수 없는 데이터 역직렬화 (Deserialization RCE)',
  'CWE-611': 'XML 외부 엔티티 참조 (XXE)',
  'CWE-674': '무한/과도한 재귀 호출 (스택 고갈 DoS)',
  'CWE-770': '제한 없는 자원 할당 (DoS)',
  'CWE-862': '인가(권한 확인) 누락 (Missing Authorization)',
  'CWE-863': '잘못된 권한 인가 (Incorrect Authorization)',
  'CWE-918': '서버 측 요청 위조 (SSRF)'
};

function formatOfflineCveDate(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const m = s.match(/^(\d{4}-\d{2}-\d{2})/);
  return m ? m[1] : s;
}

function explainCweKo(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const codes = s.match(/CWE-\d+/gi) || [];
  if (!codes.length) return s;
  return codes.map(c => {
    const up = c.toUpperCase();
    return CWE_KO_LABELS[up] ? `${up}: ${CWE_KO_LABELS[up]}` : up;
  }).join(' / ');
}

function explainCvssVectorKo(vec) {
  const s = String(vec || '').trim();
  if (!s) return [];
  const parts = {};
  s.split('/').forEach(tok => {
    const idx = tok.indexOf(':');
    if (idx > 0) parts[tok.slice(0, idx).toUpperCase()] = tok.slice(idx + 1).toUpperCase();
  });
  const badges = [];
  const avMap = {
    N: { text: '공격 경로: 원격 네트워크 (AV:N)', cls: 'pill-critical' },
    A: { text: '공격 경로: 인접 네트워크 (AV:A)', cls: 'pill-important' },
    L: { text: '공격 경로: 로컬 접근 (AV:L)', cls: 'pill-moderate' },
    P: { text: '공격 경로: 물리 접근 (AV:P)', cls: 'pill-muted' }
  };
  const acMap = {
    L: { text: '공격 난이도: 낮음 (AC:L)', cls: 'pill-important' },
    H: { text: '공격 난이도: 높음 (AC:H)', cls: 'pill-muted' }
  };
  const prMap = {
    N: { text: '사전 권한: 불필요 (PR:N)', cls: 'pill-critical' },
    L: { text: '사전 권한: 일반 계정 (PR:L)', cls: 'pill-moderate' },
    H: { text: '사전 권한: 관리자 필요 (PR:H)', cls: 'pill-muted' }
  };
  const uiMap = {
    N: { text: '사용자 개입: 불필요 (UI:N)', cls: 'pill-important' },
    R: { text: '사용자 클릭/실행 필요 (UI:R)', cls: 'pill-muted' }
  };
  if (avMap[parts.AV]) badges.push(avMap[parts.AV]);
  if (acMap[parts.AC]) badges.push(acMap[parts.AC]);
  if (prMap[parts.PR]) badges.push(prMap[parts.PR]);
  if (uiMap[parts.UI]) badges.push(uiMap[parts.UI]);
  const impParts = [];
  if (parts.C === 'H') impParts.push('기밀성 높음');
  else if (parts.C === 'L') impParts.push('기밀성 일부');
  if (parts.I === 'H') impParts.push('무결성 높음');
  else if (parts.I === 'L') impParts.push('무결성 일부');
  if (parts.A === 'H') impParts.push('가용성 높음');
  else if (parts.A === 'L') impParts.push('가용성 일부');
  if (impParts.length) {
    badges.push({ text: `파급 영향: ${impParts.join(' · ')}`, cls: (parts.C === 'H' || parts.I === 'H' || parts.A === 'H') ? 'pill-important' : 'pill-muted' });
  }
  return badges;
}

function renderCveDetailModalContent(cveId, item, fallbackFindings = [], dossier = null) {
  const titleEl = byId('cveDetailModalTitle');
  const badgeEl = byId('cveDetailModalBadge');
  const actionsEl = byId('cveDetailModalActions');
  const bodyEl = byId('cveDetailModalBody');
  if (!bodyEl) return;

  if (titleEl) titleEl.textContent = cveId;
  const sev = item?.severity || dossier?.severity || fallbackFindings[0]?.severity || 'Unknown';
  const sevLow = String(sev).toLowerCase();
  const sevCls = sevLow === 'critical' ? 'pill-critical' : (sevLow === 'important' ? 'pill-important' : (sevLow === 'moderate' ? 'pill-moderate' : 'pill-muted'));
  const cvss = Number(item?.max_cvss ?? dossier?.cvss_score ?? fallbackFindings[0]?.max_cvss ?? 0);
  const epssVal = Number(item?.max_epss ?? dossier?.epss_score ?? fallbackFindings[0]?.max_epss ?? 0);
  const hasKev = Boolean(item?.has_kev || dossier?.has_kev || fallbackFindings.some(f => f.has_kev));
  const kevRansomware = String(dossier?.kev_ransomware || item?.kev_ransomware || '').trim();

  if (badgeEl) {
    badgeEl.className = `pill ${hasKev ? 'pill-kev' : sevCls}`;
    badgeEl.textContent = `${sev} · CVSS ${cvss.toFixed(1)}${hasKev ? ' · CISA KEV(실제 악용)' : ''}${kevRansomware === 'Known' ? ' · 랜섬웨어' : ''}`;
  }

  const hosts = Array.isArray(item?.affected_hosts) ? item.affected_hosts : [];
  const patchableAgents = [...new Set(hosts.filter(h => isHostPatchableNow(h)).map(h => h.agent_id))];
  const packages = item?.packages?.length
    ? item.packages
    : (dossier?.affected_packages?.length
      ? dossier.affected_packages
      : [...new Set(fallbackFindings.map(f => f.package_name).filter(Boolean))]);
  const advisoryId = item?.advisory_id || dossier?.advisories?.[0]?.advisory_id || dossier?.repo_advisories?.[0]?.advisory_id || fallbackFindings[0]?.advisory_id || '';
  const firstPkg = packages[0] || '';

  if (actionsEl) {
    actionsEl.textContent = '';
    actionsEl.appendChild(domEl('button', {
      type: 'button',
      className: 'sm',
      text: '전체 보안 현황에서 보기',
      dataset: { click: 'jumpToFleetCve', args: JSON.stringify([cveId]) }
    }));
    actionsEl.appendChild(domEl('button', {
      type: 'button',
      className: 'sm',
      text: '예외 등록',
      dataset: { click: 'jumpToFleetCveException', args: JSON.stringify([cveId, firstPkg]) }
    }));
    if (patchableAgents.length > 0) {
      actionsEl.appendChild(domEl('button', {
        type: 'button',
        className: 'sm primary',
        text: `영향 서버 ${patchableAgents.length}대 전체 패치`,
        dataset: { click: 'remediateFleetCveAll', args: JSON.stringify([cveId]) }
      }));
    }
    actionsEl.appendChild(domEl('button', {
      type: 'button',
      className: 'sm',
      text: '닫기 ✕',
      dataset: { click: 'closeCveDetailModal' }
    }));
  }

  bodyEl.textContent = '';
  const epssPct = (epssVal * 100).toFixed(2) + '%';
  const distros = (item?.distros || []).join(', ') || (state.summary?.os_version ? `RHEL ${state.summary.os_version}` : '-');
  const imp = item?.impact || {};
  const svcsText = (imp.affected_services || []).length > 0 ? imp.affected_services.join(', ') : '없음';

  // --- 오프라인(에어갭) 자체 취약점 브리핑 & 타임라인 ---
  const pubDate = formatOfflineCveDate(dossier?.published_date || item?.published_date);
  const cveYearMatch = String(cveId || '').match(/^CVE-(\d{4})-/i);
  const pubDisplay = pubDate || (cveYearMatch ? `${cveYearMatch[1]}년 등재 (상세 공개일 미기록)` : '미기록');
  const kevDate = formatOfflineCveDate(dossier?.kev_date_added || item?.kev_date_added);
  const kevDue = formatOfflineCveDate(dossier?.kev_due_date || item?.kev_due_date);
  const advIssued = formatOfflineCveDate(
    dossier?.advisory_issued_date || item?.advisory_issued_date || dossier?.repo_advisories?.[0]?.issued_at
  );
  const advUpdated = formatOfflineCveDate(dossier?.repo_advisories?.[0]?.updated_at);
  const cvssVec = String(dossier?.cvss_vector || item?.cvss_vector || fallbackFindings[0]?.cves?.find(c => String(c.id || '').toUpperCase() === cveId.toUpperCase())?.cvss_vector || '').trim();
  const cweRaw = String(dossier?.cwe || item?.cwe || '').trim();
  const cweKo = explainCweKo(cweRaw);
  const cveTitle = String(dossier?.title || item?.title || fallbackFindings[0]?.title || '').trim();
  const summaryRaw = String(dossier?.summary || item?.summary || dossier?.kev_short_description || '').trim();
  const exploitNote = String(dossier?.exploit_note || item?.exploit_note || '').trim();
  const kevAction = String(dossier?.kev_required_action || '').trim();
  const kevVendor = String(dossier?.kev_vendor_product || '').trim();
  const vecBadges = explainCvssVectorKo(cvssVec);

  let synthesizedDesc = summaryRaw;
  if (!synthesizedDesc) {
    const pkgPhrase = packages.length ? `${packages.slice(0, 3).join(', ')} 패키지` : '관련 패키지';
    const cwePhrase = cweKo ? ` (${cweKo})` : '';
    const vecPhrase = vecBadges.length ? ` — ${vecBadges.map(b => b.text).join(', ')}` : '';
    synthesizedDesc = `${pkgPhrase}에서 보고된 ${sev} 등급(CVSS ${cvss.toFixed(1)}) 보안 취약점입니다${cwePhrase}${vecPhrase}.`;
  }

  const offlineCard = domEl('div', {
    style: 'padding:10px 12px;border:1px solid var(--border);border-left:4px solid ' + (hasKev ? 'var(--kev)' : (sevLow === 'critical' ? 'var(--crit)' : 'var(--link)')) + ';border-radius:6px;background:var(--surface-2);margin-bottom:12px;'
  });
  offlineCard.appendChild(domEl('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;' },
    domEl('strong', { style: 'font-size:13px;', text: cveTitle || `${cveId} 오프라인 취약점 브리핑` }),
    domEl('span', { className: 'pill pill-muted', style: 'font-size:10.5px;', text: '로컬 Sec-DB · KEV · EPSS 기반 (에어갭 동작)' })
  ));
  offlineCard.appendChild(domEl('div', { style: 'font-size:12.5px;line-height:1.55;margin-bottom:8px;white-space:pre-wrap;', text: synthesizedDesc }));

  if (exploitNote) {
    offlineCard.appendChild(domEl('div', {
      style: 'font-size:12px;padding:6px 8px;border-radius:4px;background:var(--danger-bg);color:var(--crit);margin-bottom:8px;font-weight:600;',
      text: `악용 현황: ${exploitNote}`
    }));
  }
  if (cweKo || kevVendor) {
    const infoBits = [];
    if (cweKo) infoBits.push(`취약점 유형: ${cweKo}`);
    if (kevVendor) infoBits.push(`벤더/제품: ${kevVendor}`);
    offlineCard.appendChild(domEl('div', { style: 'font-size:11.5px;color:var(--muted);margin-bottom:8px;', text: infoBits.join(' · ') }));
  }

  // Timeline 3-column strip: Disclosed / Exploited (KEV) / Patch Released
  const timelineGrid = domEl('div', {
    style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:8px;margin-bottom:8px;'
  },
    domEl('div', { style: 'padding:7px 9px;border:1px solid var(--border);border-radius:5px;background:var(--panel);' },
      domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '① CVE 최초 발표 · 공개' }),
      domEl('div', { className: 'mono', style: 'font-weight:700;font-size:12.5px;margin-top:2px;', text: pubDisplay })
    ),
    domEl('div', { style: 'padding:7px 9px;border:1px solid ' + (hasKev ? 'var(--kev)' : 'var(--border)') + ';border-radius:5px;background:var(--panel);' },
      domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '② 실제 악용 발생 (CISA KEV)' }),
      domEl('div', { style: 'font-weight:700;font-size:12.5px;margin-top:2px;color:' + (hasKev ? 'var(--kev)' : 'var(--text)') + ';', text: hasKev ? (kevDate ? `${kevDate} 야생 악용 확인` : '야생 악용 확인됨 (KEV)') : `공식 악용 미보고 · EPSS ${epssPct}` }),
      kevRansomware === 'Known' ? domEl('div', { style: 'font-size:11px;color:var(--crit);font-weight:700;margin-top:2px;', text: '⚠ 랜섬웨어 캠페인 악용 확인' }) : null,
      kevDue ? domEl('div', { className: 'mono', style: 'font-size:10.5px;color:var(--muted);margin-top:2px;', text: `CISA 패치 기한: ${kevDue}` }) : null
    ),
    domEl('div', { style: 'padding:7px 9px;border:1px solid var(--border);border-radius:5px;background:var(--panel);' },
      domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '③ 패치 공지 발행 (RHSA)' }),
      domEl('div', { className: 'mono', style: 'font-weight:700;font-size:12.5px;margin-top:2px;', text: advIssued ? `${advIssued}${advUpdated && advUpdated !== advIssued ? ` (갱신 ${advUpdated})` : ''}` : (advisoryId ? `${advisoryId} 발행` : '수정 공지 미발행 (Track B)') }),
      advisoryId ? domEl('div', { className: 'mono', style: 'font-size:10.5px;color:var(--muted);margin-top:2px;', text: advisoryId }) : null
    )
  );
  offlineCard.appendChild(timelineGrid);

  if (vecBadges.length > 0 || cvssVec) {
    const vecRow = domEl('div', { style: 'display:flex;gap:5px;flex-wrap:wrap;align-items:center;margin-top:4px;' });
    vecBadges.forEach(b => vecRow.appendChild(domEl('span', { className: `pill ${b.cls}`, style: 'font-size:11px;', text: b.text })));
    if (cvssVec) {
      vecRow.appendChild(domEl('span', { className: 'mono', style: 'font-size:10.5px;color:var(--muted);margin-left:4px;', text: cvssVec }));
    }
    offlineCard.appendChild(vecRow);
  }
  if (kevAction) {
    offlineCard.appendChild(domEl('div', { style: 'font-size:11.5px;color:var(--text);margin-top:6px;padding-top:6px;border-top:1px solid var(--border);', text: `권고 조치: ${kevAction}` }));
  }
  bodyEl.appendChild(offlineCard);

  const metaBox = domEl('div', {
    style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:8px;padding:10px 12px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);margin-bottom:12px;'
  },
    domEl('div', {}, domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '위험도 · EPSS(30일 악용확률)' }), domEl('div', { style: 'font-weight:600;', text: `${sev} · CVSS ${cvss.toFixed(1)} · EPSS ${epssPct}` })),
    domEl('div', {}, domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '패치 가능 상태' }), domEl('div', { style: 'font-weight:600;', text: item ? (item.has_track_a ? `Track A 패치 가능 (${patchableAgents.length}/${hosts.length}대)` : 'Track B (수정판 미발행)') : (fallbackFindings.length ? '단건 스캔 기준 탐지됨' : '전사 영향 서버 없음') })),
    domEl('div', {}, domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '배포판 / 영향 서버' }), domEl('div', { style: 'font-weight:600;', text: `${distros} · ${hosts.length || fallbackFindings.length}대` })),
    domEl('div', {}, domEl('div', { style: 'font-size:11px;color:var(--muted);', text: '재부팅 · 서비스 영향' }), domEl('div', { style: 'font-weight:600;', text: `재부팅 ${imp.reboot_hosts_count || 0}대 · 재시작 ${imp.service_restart_hosts_count || 0}대 (${svcsText})` }))
  );
  bodyEl.appendChild(metaBox);

  const repoAdvs = Array.isArray(dossier?.repo_advisories) ? dossier.repo_advisories : [];
  if (repoAdvs.length > 0) {
    bodyEl.appendChild(domEl('div', { className: 'expand-sub-title', text: `로컬 미러 패치 공지 (updateinfo · ${repoAdvs.length}건)` }));
    const advBody = domEl('tbody');
    repoAdvs.slice(0, 8).forEach(a => {
      advBody.appendChild(domEl('tr', {},
        domEl('td', { className: 'mono' }, buildAdvisoryLink(a.advisory_id || '')),
        domEl('td', { text: a.title || '-' }),
        domEl('td', { className: 'mono', text: formatOfflineCveDate(a.issued_at) || '-' }),
        domEl('td', { className: 'mono', text: a.repo_id || '-' })
      ));
    });
    bodyEl.appendChild(domEl('div', { className: 'table-scroll', style: 'margin-bottom:12px;' }, domEl('table', {},
      domEl('thead', {}, domEl('tr', {}, domEl('th', { text: '공지 ID' }), domEl('th', { text: '제목' }), domEl('th', { text: '발행일' }), domEl('th', { text: '로컬 미러' }))),
      advBody
    )));
  }

  if (packages.length > 0) {
    const pkgWrap = domEl('div', { style: 'margin-bottom:12px;' },
      domEl('div', { className: 'expand-sub-title', text: `영향 패키지 (${packages.length}개 · 클릭 시 의존성 분석 이동)` }),
      domEl('div', { className: 'chip-list' }, ...packages.map(p => domEl('span', { className: 'chip' }, buildPkgLink(p))))
    );
    bodyEl.appendChild(pkgWrap);
  }

  if (hosts.length > 0) {
    bodyEl.appendChild(domEl('div', { className: 'expand-sub-title', text: `영향받는 서버 (${hosts.length}대 · 서버/패키지 클릭 이동)` }));
    const tbody = domEl('tbody');
    hosts.forEach(h => {
      const verArrow = h.fixed_evr ? `${h.installed_evr || ''} → ${h.fixed_evr}` : `${h.installed_evr || ''} (수정판 미발행)`;
      const act = domEl('div', { className: 'toolbar-group' });
      if (h.agent_id && h.track === 'A' && !h.excepted) {
        const inB = isInFleetBasket(h.agent_id, h.package_name || '');
        act.appendChild(domEl('button', {
          type: 'button',
          className: inB ? 'sm primary' : 'sm',
          text: inB ? '✓ 담김' : '+ 담기',
          dataset: { click: 'toggleFleetHostBasket', args: JSON.stringify([cveId, h.agent_id, h.package_name || '']) }
        }));
        if (h.upgrade_minor) {
          act.appendChild(domEl('button', {
            type: 'button',
            className: 'sm primary',
            text: `RHEL ${h.upgrade_minor} 판올림`,
            dataset: { click: 'upgradeHostMinorFromFleet', args: JSON.stringify([h.agent_id, h.upgrade_minor, cveId]) }
          }));
        } else {
          act.appendChild(domEl('button', {
            type: 'button',
            className: 'sm primary',
            text: '이 서버 패치',
            dataset: { click: 'remediateFleetCve', args: JSON.stringify([h.agent_id, cveId, advisoryId, [h.package_name || '']]) }
          }));
        }
      } else if (h.agent_id) {
        act.appendChild(domEl('button', {
          type: 'button',
          className: 'sm',
          text: '호스트 상세',
          dataset: { click: 'openHostDetailPage', args: JSON.stringify([h.agent_id]) }
        }));
      }
      tbody.appendChild(domEl('tr', {},
        domEl('td', {}, buildHostLink(h.agent_id, h.hostname || h.agent_id || '-'), buildHostInfoIcon(h.agent_id || h.hostname)),
        domEl('td', {}, domEl('span', { className: 'pill pill-dep', text: h.os_distro || h.os_version || '-' })),
        domEl('td', {},
          buildPkgLink(h.package_name || '', h.agent_id || ''),
          domEl('div', { className: 'mono', style: 'font-size:11px;color:' + (h.fixed_evr ? 'var(--safe)' : 'var(--muted)') + ';', text: verArrow })
        ),
        domEl('td', {}, domEl('span', { className: 'pill ' + (h.track === 'A' ? 'pill-safe' : 'pill-muted'), text: h.excepted ? '예외 승인' : (h.track === 'A' ? '패치 가능' : 'Track B') })),
        domEl('td', {}, act)
      ));
    });
    const tbl = domEl('table', {},
      domEl('thead', {}, domEl('tr', {},
        domEl('th', { text: '서버' }),
        domEl('th', { text: '배포판' }),
        domEl('th', { text: '패키지 (현재 → 수정판)' }),
        domEl('th', { text: '상태' }),
        domEl('th', { text: '작업' })
      )),
      tbody
    );
    bodyEl.appendChild(domEl('div', { className: 'table-scroll' }, tbl));
  } else if (fallbackFindings.length > 0) {
    bodyEl.appendChild(domEl('div', { className: 'expand-sub-title', text: '현재 선택 호스트 스캔에서 탐지된 항목' }));
    const tbody = domEl('tbody');
    fallbackFindings.forEach(f => {
      tbody.appendChild(domEl('tr', {},
        domEl('td', {}, buildPkgLink(f.package_name || '')),
        domEl('td', { className: 'mono', text: f.fixed_evr ? `${f.installed_evr} → ${f.fixed_evr}` : (f.installed_evr || '-') }),
        domEl('td', {}, buildAdvisoryLink(f.advisory_id || ''))
      ));
    });
    bodyEl.appendChild(domEl('div', { className: 'table-scroll' }, domEl('table', {},
      domEl('thead', {}, domEl('tr', {}, domEl('th', { text: '패키지' }), domEl('th', { text: '버전' }), domEl('th', { text: 'Advisory' }))),
      tbody
    )));
  } else {
    bodyEl.appendChild(domEl('div', { style: 'padding:12px;color:var(--muted);', text: '현재 활성 호스트에서 이 CVE에 영향받는 항목이 확인되지 않았습니다.' }));
  }

  const rhUrl = buildCveExternalUrl(cveId);
  const nvdUrl = /^CVE-\d{4}-\d{4,}$/i.test(cveId) ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId.toUpperCase())}` : '';
  const extLinks = domEl('div', { style: 'display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:12px;padding-top:8px;border-top:1px solid var(--border);font-size:11.5px;color:var(--muted);' },
    domEl('span', { text: '인터넷 연결 환경 참고:' })
  );
  if (rhUrl) {
    extLinks.appendChild(domEl('a', { className: 'entity-link', href: rhUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Red Hat CVE ↗' }));
  }
  if (nvdUrl) {
    extLinks.appendChild(domEl('a', { className: 'entity-link', href: nvdUrl, target: '_blank', rel: 'noopener noreferrer', text: 'NVD ↗' }));
  }
  if (advisoryId) {
    extLinks.appendChild(buildAdvisoryLink(advisoryId));
  }
  if (extLinks.childNodes.length > 1) {
    bodyEl.appendChild(extLinks);
  }
}

async function openCveDetail(cveId) {
  const id = String(cveId || '').trim();
  if (!id) return;
  state.cveDetailModalId = id;
  const modal = byId('cveDetailModal');
  const titleEl = byId('cveDetailModalTitle');
  const bodyEl = byId('cveDetailModalBody');
  if (titleEl) titleEl.textContent = id;
  if (modal) modal.hidden = false;
  if (bodyEl && !state.fleetCves) {
    bodyEl.textContent = '';
    bodyEl.appendChild(domEl('div', { style: 'padding:14px;color:var(--muted);', text: '로컬 Sec-DB · KEV · 전사 취약점 정보를 불러오는 중…' }));
  }
  const dossierPromise = apiFetch(`/api/v1/vulns/cves/${encodeURIComponent(id)}`)
    .then(r => (r && r.ok ? r.json().catch(() => null) : null))
    .catch(() => null);
  const fleetPromise = (!state.fleetCves && hasAccess('superadmin')) ? loadFleetCves() : Promise.resolve();
  const [dossier] = await Promise.all([dossierPromise, fleetPromise]);
  const idUp = id.toUpperCase();
  const item = (state.fleetCves?.items || []).find(it => String(it.cve_id || '').toUpperCase() === idUp) || null;
  const fallbackFindings = (state.findings || []).filter(f => (f.cves || []).some(c => String(c.id || '').toUpperCase() === idUp));
  renderCveDetailModalContent(id, item, fallbackFindings, dossier);
}

function defaultReposForAgent(agt) {
  if (agt && Array.isArray(agt.pinned_repos) && agt.pinned_repos.length > 0) {
    return agt.pinned_repos.filter(Boolean);
  }
  return defaultReposForOsVersion(agt?.os_version).split(/[\s,]+/).filter(Boolean);
}

async function savePkgOpsPinnedRepos() {
  const aid = (byId('pkgOpsAgentSelect')?.value || '').trim();
  const statusEl = byId('pkgOpsStatus');
  if (!aid) {
    notify('대상 서버를 먼저 선택하세요.');
    return;
  }
  const repos = getSelectedMirrorRepos('pkgOps');
  const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/agents/${encodeURIComponent(aid)}/repos`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repos })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(out.error || '기본 리포 저장에 실패했습니다.');
    return;
  }
  const saved = Array.isArray(out.pinned_repos) ? out.pinned_repos : repos;
  const agt = (state.agents || []).find(a => a.agent_id === aid);
  if (agt) agt.pinned_repos = saved;
  state.pkgOpsReposUserEdited = false;
  renderOsUpgradeControls('pkgOps');
  if (statusEl) {
    statusEl.textContent = saved.length > 0
      ? `${agt?.hostname || aid}의 기본 리포지토리를 ${saved.length}개로 고정 저장했습니다: ${saved.join(', ')}`
      : `${agt?.hostname || aid}의 고정 리포 설정을 초기화했습니다 (OS 기본 EUS 리포 사용).`;
  }
  notify(saved.length > 0 ? `기본 리포 ${saved.length}개 고정 저장 완료` : '고정 리포 초기화 완료');
}

function renderOsUpgradeControls(scope) {
  const isNodeOps = scope === 'nodeOps';
  const selectId = isNodeOps ? 'nodeOpsAgentSelect' : 'pkgOpsAgentSelect';
  const badgeId = isNodeOps ? 'nodeOpsCurrentOsBadge' : 'pkgOpsCurrentOsBadge';
  const infoSlotId = isNodeOps ? 'nodeOpsHostInfoSlot' : 'pkgOpsHostInfoSlot';
  const sameBtnId = isNodeOps ? 'nodeOpsSameOsUpdateBtn' : 'pkgOpsSameOsUpdateBtn';
  const btnsId = isNodeOps ? 'nodeOpsOsUpgradeButtons' : 'pkgOpsOsUpgradeButtons';
  const statusId = isNodeOps ? null : 'pkgOpsOsUpgradeStatus';

  const aid = (byId(selectId)?.value || '').trim();
  const agt = (state.agents || []).find(a => a.agent_id === aid) || null;
  const badgeEl = byId(badgeId);
  const infoSlot = byId(infoSlotId);
  const sameBtn = byId(sameBtnId);
  const btnsEl = byId(btnsId);
  const statusEl = statusId ? byId(statusId) : null;

  if (!agt) {
    if (badgeEl) badgeEl.textContent = '등록된 서버 없음';
    if (infoSlot) infoSlot.replaceChildren();
    if (sameBtn) sameBtn.disabled = true;
    if (btnsEl) btnsEl.replaceChildren(domEl('span', { style: 'font-size:12px;color:var(--muted);', text: '먼저 대상 서버를 선택하세요.' }));
    if (statusEl) statusEl.textContent = '';
    return;
  }

  const osVer = agt.os_version || '?';
  const curMinor = parseRhel9MinorNum(osVer);
  if (badgeEl) {
    badgeEl.textContent = `${agt.hostname || agt.agent_id} · 현재 RHEL ${osVer} · ${agt.arch || 'x86_64'}`;
  }
  if (infoSlot) {
    infoSlot.replaceChildren(buildHostInfoIcon(agt));
  }
  if (sameBtn) {
    const multiCount = !isNodeOps ? getSelectedPkgOpsTargetAgents().length : 1;
    sameBtn.disabled = false;
    sameBtn.textContent = multiCount > 1
      ? `선택 ${multiCount}대 현 판 전체 업데이트 (보안 · 버그픽스)`
      : (isNodeOps ? `현 판(${osVer}) 전체 업데이트` : `RHEL ${osVer} → ${osVer} 전체 업데이트 (보안 · 버그픽스)`);
    sameBtn.title = multiCount > 1
      ? `선택된 ${multiCount}대 서버 각각 현재 OS 버전에 맞는 EUS 리포로 보안·버그픽스 전체 업그레이드(다운그레이드 없음)`
      : `현재 OS 버전(RHEL ${osVer})의 EUS 리포(${defaultReposForOsVersion(osVer)})에서 보안·버그픽스 전체 업그레이드(다운그레이드 없음)`;
  }

  if (btnsEl) {
    let firstEligibleMarked = false;
    const buttons = OS_UPGRADE_TARGETS.map(target => {
      const isLowerOrEqual = curMinor !== null && target.minorNum <= curMinor;
      const isCurrent = curMinor !== null && target.minorNum === curMinor;
      let label = isNodeOps ? target.shortLabel : target.label;
      if (isCurrent) label += ' (현재)';
      else if (isLowerOrEqual) label += ' (하위)';
      const isPrimary = !isLowerOrEqual && !firstEligibleMarked;
      if (isPrimary) firstEligibleMarked = true;
      return domEl('button', {
        type: 'button',
        className: isNodeOps ? (isPrimary ? 'sm primary' : 'sm') : (isPrimary ? 'primary' : ''),
        disabled: isLowerOrEqual,
        title: isLowerOrEqual
          ? `현재 서버(RHEL ${osVer}) 이하 버전으로는 판올림할 수 없습니다.`
          : `NAS 미러(${reposForTargetReleasever(target.releasever).join(', ')})에서 RHEL ${target.releasever}로 서명 스트림 판올림`,
        text: label,
        dataset: { click: 'dispatchOsMinorUpgrade', args: JSON.stringify([scope, target.releasever]) }
      });
    });
    btnsEl.replaceChildren(...buttons);
  }

  if (statusEl) {
    const eligible = OS_UPGRADE_TARGETS.filter(t => curMinor === null || t.minorNum > curMinor);
    statusEl.textContent = eligible.length > 0
      ? `현 판(${osVer}) 버그픽스 전체 업데이트 또는 상위 판올림(${eligible.map(t => t.shortLabel).join(', ')})을 선택해 서명 스트림으로 실행할 수 있습니다.`
      : `현재 서버(RHEL ${osVer})는 최신 RHEL 9 계열입니다. 'RHEL ${osVer} → ${osVer} 전체 업데이트'로 보안·버그픽스를 모두 적용할 수 있습니다.`;
  }
}

async function dispatchSameOsFullUpdate(scope) {
  const isNodeOps = scope === 'nodeOps';
  const selectId = isNodeOps ? 'nodeOpsAgentSelect' : 'pkgOpsAgentSelect';
  const statusEl = byId(isNodeOps ? 'nodeOpsSubmitStatus' : 'pkgOpsOsUpgradeStatus');
  const targetIds = !isNodeOps ? getSelectedPkgOpsTargetAgents() : [(byId(selectId)?.value || '').trim()].filter(Boolean);
  if (targetIds.length === 0) {
    notify('대상 서버를 먼저 선택하세요.');
    return;
  }

  if (targetIds.length > 1) {
    if (statusEl) statusEl.textContent = `선택한 서버 ${targetIds.length}대에 현 판 전체 업데이트(보안 · 버그픽스) 작업을 등록 중...`;
    const payload = {
      batch_reason: 'same-os-full-update (security & bugfix)',
      auto_match_os_repos: true,
      targets: targetIds.map(aid => {
        const agt = (state.agents || []).find(a => a.agent_id === aid);
        const repos = defaultReposForAgent(agt);
        return {
          agent_id: aid,
          action_kind: 'pkg_upgrade',
          repos,
          packages: ['*'],
          reason: `same-os-update:RHEL ${agt?.os_version || '?'} all bugfix/security`
        };
      })
    };
    const res = await maintenanceFetch('superadmin', '/api/v1/node-ops/batch-jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (!res) return;
    const out = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = out.error || `현 판 전체 업데이트 요청 실패 (HTTP ${res.status})`;
      if (statusEl) statusEl.textContent = '오류: ' + msg;
      notify(msg);
      return;
    }
    const okRes = (out.results || []).filter(r => r.ok);
    const failRes = (out.results || []).filter(r => !r.ok);
    const lastJob = okRes.length > 0 ? okRes[okRes.length - 1].job_id : '';
    if (lastJob) state.selectedNodeOpsJobId = lastJob;
    if (statusEl) {
      statusEl.textContent = `현 판 전체 업데이트 등록 [${out.batch_id || ''}]: 성공 ${out.succeeded || 0}대 · 제외/최신 ${out.failed || 0}대`
        + (failRes.length > 0 ? ` (${failRes.map(f => `${f.hostname}: ${f.error}`).join(' / ')})` : '');
    }
    notify(`서버 ${out.succeeded || 0}/${out.total || targetIds.length}대에 현 판 전체 업데이트 작업을 등록했습니다.`);
    await loadNodeOpsJobs();
    if (lastJob && !isNodeOps) {
      await switchTab('rollout');
      await inspectNodeOpsJob(lastJob);
    }
    return;
  }

  const aid = targetIds[0];
  const agt = (state.agents || []).find(a => a.agent_id === aid);
  const osVer = agt?.os_version || '?';
  const repos = defaultReposForAgent(agt);
  if (statusEl) statusEl.textContent = `${agt?.hostname || aid} (RHEL ${osVer}) 현 판 전체 업데이트(보안 · 버그픽스) 서명 작업 등록 중...`;
  const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/agents/${encodeURIComponent(aid)}/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      action_kind: 'pkg_upgrade',
      repos,
      packages: ['*'],
      reason: `same-os-update:RHEL ${osVer} all bugfix/security`
    })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `현 판 전체 업데이트 요청 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = msg;
    notify(msg);
    return;
  }
  const jobId = out.job_id || '';
  state.selectedNodeOpsJobId = jobId || state.selectedNodeOpsJobId;
  if (statusEl) statusEl.textContent = `현 판 전체 업데이트 등록됨: ${jobId} (RHEL ${osVer} → ${osVer}, ${repos.join(', ')}) — 완료 시 rpmdb가 자동 갱신됩니다.`;
  notify(`RHEL ${osVer} 현 판 전체 업데이트 작업 등록됨: ${jobId}`);
  if (!isNodeOps) {
    await switchTab('rollout');
  } else {
    await loadNodeOpsJobs();
  }
  if (jobId) await inspectNodeOpsJob(jobId);
}

async function dispatchOsMinorUpgrade(scope, targetReleasever) {
  const selectId = scope === 'nodeOps' ? 'nodeOpsAgentSelect' : 'pkgOpsAgentSelect';
  const statusId = scope === 'nodeOps' ? 'nodeOpsSubmitStatus' : 'pkgOpsOsUpgradeStatus';
  const aid = (byId(selectId)?.value || '').trim();
  const statusEl = byId(statusId);
  if (!aid) {
    notify('판올림할 대상 서버를 먼저 선택하세요.');
    return;
  }
  const agt = (state.agents || []).find(a => a.agent_id === aid);
  const rv = String(targetReleasever || '').trim();
  if (!rv) return;
  const repos = reposForTargetReleasever(rv);
  if (statusEl) {
    statusEl.textContent = `${agt?.hostname || aid} → RHEL ${rv} 서명 판올림 작업 생성 중 (NAS: ${repos.join(', ')})...`;
  }
  const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/agents/${encodeURIComponent(aid)}/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      action_kind: 'os_minor_upgrade',
      target_releasever: rv,
      repos,
      reason: `console:os_minor_upgrade:${agt?.os_version || '?'}->${rv}`
    })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `배포판 판올림 요청 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  const jobId = out.job_id || (out.job && out.job.job_id) || '';
  state.selectedNodeOpsJobId = jobId || state.selectedNodeOpsJobId;
  if (statusEl) {
    statusEl.textContent = `RHEL ${rv} 판올림 작업 등록 완료: ${jobId} — 에이전트가 5초 내 dnf distro-sync를 실행합니다.`;
  }
  notify(`RHEL ${rv} 배포판 판올림 작업 등록됨: ${jobId}`);
  if (scope !== 'nodeOps') {
    await switchTab('rollout');
  } else {
    await loadNodeOpsJobs();
  }
  if (jobId) await inspectNodeOpsJob(jobId);
}

function syncPkgOpsAgentSelect() {
  const sel = byId('pkgOpsAgentSelect');
  if (!sel) return;
  const prev = sel.value;
  sel.textContent = '';
  const active = (state.agents || []).filter(a => !a.revoked);
  if (active.length === 0) {
    sel.add(new Option('등록된 에이전트가 없습니다', ''));
    renderOsUpgradeControls('pkgOps');
    return;
  }
  active.forEach(a => {
    sel.add(new Option(`${a.hostname || a.agent_id} (RHEL ${a.os_version || '?'}, ${a.agent_id})`, a.agent_id));
  });
  if (prev && active.some(a => a.agent_id === prev)) {
    sel.value = prev;
  } else {
    sel.value = active[0].agent_id;
  }
  if (!state.pkgOpsReposInitialized) {
    const agt = active.find(a => a.agent_id === sel.value);
    const defaults = defaultReposForAgent(agt);
    state.pkgOpsReposInitialized = true;
    setMirrorRepoSelection('pkgOps', defaults, false);
  } else {
    renderMirrorRepoPicker('pkgOps', false);
  }
  if (!state.pkgOpsMultiAgentsUserEdited && sel.value) {
    state.pkgOpsTargetAgents = new Set([sel.value]);
  } else {
    const activeIds = new Set(active.map(a => a.agent_id));
    state.pkgOpsTargetAgents = new Set([...state.pkgOpsTargetAgents].filter(id => activeIds.has(id)));
    if (state.pkgOpsTargetAgents.size === 0 && sel.value) {
      state.pkgOpsTargetAgents.add(sel.value);
    }
  }
  renderPkgOpsMultiAgentList();
  renderOsUpgradeControls('pkgOps');
}

function getSelectedPkgOpsTargetAgents() {
  const active = (state.agents || []).filter(a => !a.revoked);
  const activeIds = new Set(active.map(a => a.agent_id));
  const picked = [...(state.pkgOpsTargetAgents || [])].filter(id => activeIds.has(id));
  if (picked.length > 0) return picked;
  const cur = (byId('pkgOpsAgentSelect')?.value || '').trim();
  return cur ? [cur] : [];
}

function renderPkgOpsMultiAgentList(rebuildChecklist = true) {
  const box = byId('pkgOpsMultiAgentList');
  const chipsEl = byId('pkgOpsMultiAgentChips');
  const summaryEl = byId('pkgOpsServerSummary');
  const badge = byId('pkgOpsTargetServersBadge');
  const active = (state.agents || []).filter(a => !a.revoked);
  const selectedIds = getSelectedPkgOpsTargetAgents();
  const selected = new Set(selectedIds);

  if (badge) {
    badge.textContent = `${selected.size}대 선택`;
    badge.className = selected.size > 1 ? 'pill pill-safe' : 'pill pill-dep';
  }
  if (summaryEl) {
    const selectedAgents = selectedIds
      .map(id => active.find(a => a.agent_id === id))
      .filter(Boolean);
    if (selectedAgents.length === 0) {
      summaryEl.textContent = '대상 서버를 선택하세요';
    } else if (selectedAgents.length === 1) {
      const a = selectedAgents[0];
      summaryEl.textContent = `1대 선택됨 · ${a.hostname || a.agent_id} (RHEL ${a.os_version || '?'})`;
    } else {
      const preview = selectedAgents.slice(0, 2).map(a => a.hostname || a.agent_id).join(', ');
      const extra = selectedAgents.length > 2 ? ` 외 ${selectedAgents.length - 2}대` : '';
      summaryEl.textContent = `${selectedAgents.length}대 선택됨 · ${preview}${extra}`;
    }
  }
  if (chipsEl) {
    const chipNodes = selectedIds.map(id => {
      const a = active.find(x => x.agent_id === id);
      const label = a ? `${a.hostname || a.agent_id} (${a.os_version || '?'})` : id;
      const chip = domEl('span', { className: 'chip chip-removable', title: formatHostInfoTooltip(a || id) });
      chip.appendChild(domEl('span', { className: 'mono', text: label }));
      chip.appendChild(buildHostInfoIcon(a || id));
      if (selectedIds.length > 1) {
        chip.appendChild(domEl('button', {
          type: 'button',
          className: 'chip-remove-btn',
          title: `${label} 제외`,
          text: '×',
          dataset: { click: 'togglePkgOpsTargetAgent', args: JSON.stringify([id, false]) }
        }));
      }
      return chip;
    });
    chipsEl.replaceChildren(...chipNodes);
  }
  if (!box) return;
  if (!rebuildChecklist && typeof box.querySelectorAll === 'function') {
    const cbs = box.querySelectorAll('input[type="checkbox"][data-agent-id]');
    if (cbs && cbs.length > 0) {
      cbs.forEach(cb => {
        const aid = cb.dataset.agentId || '';
        cb.checked = selected.has(aid);
      });
      return;
    }
  }
  if (active.length === 0) {
    box.replaceChildren(domEl('div', { style: 'padding:10px;font-size:12px;color:var(--muted);text-align:center;', text: '활성 에이전트가 없습니다.' }));
    return;
  }
  const q = (byId('pkgOpsServerSearch')?.value || '').trim().toLowerCase();
  const filtered = active.filter(a => {
    if (!q) return true;
    const hay = [
      a.hostname || '',
      a.agent_id || '',
      a.os_version || '',
      a.ip || '',
      a.owner || '',
      ...(Array.isArray(a.tags) ? a.tags : [])
    ].join(' ').toLowerCase();
    return hay.includes(q);
  });
  if (filtered.length === 0) {
    box.replaceChildren(domEl('div', { style: 'padding:10px;font-size:12px;color:var(--muted);text-align:center;', text: '일치하는 서버가 없습니다.' }));
    return;
  }
  const byOs = new Map();
  for (const a of filtered) {
    const key = `RHEL ${a.os_version || '?'}`;
    if (!byOs.has(key)) byOs.set(key, []);
    byOs.get(key).push(a);
  }
  const nodes = [];
  for (const [osGroup, hosts] of Array.from(byOs.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
    nodes.push(domEl('div', { className: 'repo-picker-group-title', text: `${osGroup} (${hosts.length}대)` }));
    for (const a of hosts) {
      const checked = selected.has(a.agent_id);
      const cb = domEl('input', {
        type: 'checkbox',
        checked,
        dataset: { change: 'togglePkgOpsTargetAgent', agentId: a.agent_id, args: JSON.stringify([a.agent_id]) }
      });
      const left = domEl('span', { className: 'repo-picker-item-left' },
        cb,
        domEl('span', { className: 'mono', text: a.hostname || a.agent_id }),
        buildHostInfoIcon(a)
      );
      const meta = domEl('span', { className: 'repo-picker-item-meta' });
      meta.appendChild(domEl('span', { className: 'pill pill-dep', text: a.os_version || '?' }));
      if (Array.isArray(a.pinned_repos) && a.pinned_repos.length > 0) {
        meta.appendChild(domEl('span', { className: 'pill pill-safe', text: `고정 리포 ${a.pinned_repos.length}` }));
      }
      if (a.owner) meta.appendChild(domEl('span', { text: a.owner }));
      nodes.push(domEl('label', { className: 'repo-picker-item', title: formatHostInfoTooltip(a) }, left, meta));
    }
  }
  box.replaceChildren(...nodes);
}

function filterPkgOpsServerPicker() {
  renderPkgOpsMultiAgentList(true);
}

function togglePkgOpsTargetAgent(agentId, forceState) {
  const id = String(agentId || '').trim();
  if (!id) return;
  state.pkgOpsMultiAgentsUserEdited = true;
  const shouldEnable = typeof forceState === 'boolean' ? forceState : !state.pkgOpsTargetAgents.has(id);
  if (shouldEnable) {
    state.pkgOpsTargetAgents.add(id);
  } else {
    state.pkgOpsTargetAgents.delete(id);
  }
  if (state.pkgOpsTargetAgents.size === 0) {
    const cur = (byId('pkgOpsAgentSelect')?.value || '').trim();
    if (cur) state.pkgOpsTargetAgents.add(cur);
  }
  state.pkgOpsBasket.preview = null;
  state.pkgOpsBasket.multiPreviews = [];
  renderPkgOpsMultiAgentList(false);
  renderPkgOpsBasket();
  renderOsUpgradeControls('pkgOps');
}

function selectPkgOpsTargetAgents(mode) {
  const active = (state.agents || []).filter(a => !a.revoked);
  const curId = (byId('pkgOpsAgentSelect')?.value || '').trim();
  const curAgt = active.find(a => a.agent_id === curId);
  if (mode === 'all') {
    state.pkgOpsMultiAgentsUserEdited = true;
    state.pkgOpsTargetAgents = new Set(active.map(a => a.agent_id));
  } else if (mode === 'same_os' && curAgt) {
    state.pkgOpsMultiAgentsUserEdited = true;
    state.pkgOpsTargetAgents = new Set(
      active.filter(a => String(a.os_version || '') === String(curAgt.os_version || '')).map(a => a.agent_id)
    );
  } else {
    state.pkgOpsMultiAgentsUserEdited = false;
    state.pkgOpsTargetAgents = curId ? new Set([curId]) : new Set();
  }
  state.pkgOpsBasket.preview = null;
  state.pkgOpsBasket.multiPreviews = [];
  renderPkgOpsMultiAgentList();
  renderPkgOpsBasket();
  renderOsUpgradeControls('pkgOps');
}

function setPkgOpsRepoPreset(preset) {
  applyRepoPickerPreset('pkgOps', preset);
}

async function onPkgOpsAgentChange() {
  const aid = (byId('pkgOpsAgentSelect')?.value || '').trim();
  const agt = (state.agents || []).find(a => a.agent_id === aid);
  if (agt) {
    const defaults = defaultReposForAgent(agt);
    state.pkgOpsReposInitialized = true;
    state.pkgOpsReposUserEdited = false;
    setMirrorRepoSelection('pkgOps', defaults, false);
  }
  if (aid && !state.pkgOpsMultiAgentsUserEdited) {
    state.pkgOpsTargetAgents = new Set([aid]);
  }
  state.pkgOpsBasket.preview = null;
  state.pkgOpsBasket.multiPreviews = [];
  renderPkgOpsMultiAgentList();
  renderPkgOpsBasket();
  await loadPkgOpsInstalled();
}

function formatPkgCveTooltip(pkgName, vulnInfo, resolvesCves = []) {
  const lines = [];
  const cves = (vulnInfo && Array.isArray(vulnInfo.cves)) ? vulnInfo.cves : [];
  if (cves.length > 0) {
    lines.push(`${pkgName} 매칭 CVE (${cves.length}건):`);
    for (const c of cves.slice(0, 30)) {
      const id = c.cve_id || c.advisory_id || '';
      const sev = c.severity || 'Moderate';
      const kev = c.has_kev ? ' · KEV' : '';
      const fix = c.fixed_evr ? ` → 수정판 ${c.fixed_evr}` : ' (수정판 미발행)';
      lines.push(`- ${id} [${sev}${kev}]${fix}`);
    }
    if (cves.length > 30) lines.push(`… 외 ${cves.length - 30}건`);
  } else {
    lines.push(`${pkgName}: 알려진 매칭 CVE 없음 (안전)`);
  }
  if (Array.isArray(resolvesCves) && resolvesCves.length > 0) {
    lines.push('');
    lines.push(`이 버전으로 업그레이드 시 해소되는 기존 CVE (${resolvesCves.length}건):`);
    lines.push(resolvesCves.slice(0, 25).join(', ') + (resolvesCves.length > 25 ? ` 외 ${resolvesCves.length - 25}건` : ''));
  }
  return lines.join('\n');
}

function buildPkgCveCell(pkgName, vulnInfo, resolvesCves = [], opts = {}) {
  const cnt = Number(vulnInfo?.cve_count || 0);
  const fixableCnt = vulnInfo && typeof vulnInfo.fixable_cve_count === 'number'
    ? Number(vulnInfo.fixable_cve_count)
    : cnt;
  const hasUpdate = Boolean(vulnInfo && vulnInfo.update_available);
  const repoChecked = Boolean(opts && opts.repoChecked);
  const installedCtx = Boolean(opts && opts.installedContext);
  const sev = String(vulnInfo?.max_severity || '');
  const sevLow = sev.toLowerCase();
  const hasKev = Boolean(vulnInfo?.has_kev);
  const fixedEvr = String(vulnInfo?.fixed_evr || '');
  const resCnt = Array.isArray(resolvesCves) ? resolvesCves.length : 0;
  const tip = formatPkgCveTooltip(pkgName, vulnInfo, resolvesCves);

  const td = domEl('td', { title: tip });
  if (cnt > 0) {
    if (installedCtx && repoChecked && !hasUpdate) {
      const noFixLabel = fixableCnt === 0
        ? `미발행 ${cnt}건 (패치 없음)`
        : `CVE ${cnt}건 · 현 리포 패치 없음`;
      td.appendChild(domEl('span', { className: 'pill pill-muted has-tip', title: tip, text: noFixLabel }));
      if (fixedEvr) {
        td.appendChild(domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: `수정판 ${fixedEvr}` }));
      }
    } else {
      const cls = hasKev || sevLow === 'critical' ? 'pill-critical' : (sevLow === 'important' ? 'pill-important' : 'pill-moderate');
      const txt = `CVE ${cnt}건${sev ? ` · ${sev}` : ''}${hasKev ? ' · KEV' : ''}`;
      td.appendChild(domEl('span', { className: `pill ${cls} has-tip`, title: tip, text: txt }));
      if (fixedEvr) {
        td.appendChild(domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: `수정판 ${fixedEvr}` }));
      }
    }
  } else if (installedCtx && repoChecked && hasUpdate) {
    td.appendChild(domEl('span', { className: 'pill pill-dep', title: tip, text: '안전 · 업데이트 있음' }));
  } else {
    td.appendChild(domEl('span', { className: 'pill pill-safe', title: tip, text: '안전 (CVE 0건)' }));
  }
  if (resCnt > 0) {
    td.appendChild(domEl('div', {
      className: 'has-tip',
      style: 'font-size:11px;color:var(--safe);font-weight:600;margin-top:2px;',
      title: tip,
      text: `업그레이드 시 CVE ${resCnt}건 해소`
    }));
  }
  const cveIds = [];
  const seenCve = new Set();
  const pushCve = raw => {
    const id = String(raw || '').trim();
    if (!id || !/^CVE-/i.test(id) || seenCve.has(id)) return;
    seenCve.add(id);
    cveIds.push(id);
  };
  if (vulnInfo && Array.isArray(vulnInfo.cves)) vulnInfo.cves.forEach(c => pushCve(c?.cve_id || c?.id));
  if (Array.isArray(resolvesCves)) resolvesCves.forEach(pushCve);
  if (cveIds.length > 0) {
    const linkRow = domEl('div', { className: 'mono', style: 'font-size:11px;margin-top:2px;display:flex;gap:5px;flex-wrap:wrap;align-items:center;' });
    cveIds.slice(0, 2).forEach(id => linkRow.appendChild(buildCveLink(id)));
    if (cveIds.length > 2) linkRow.appendChild(domEl('span', { style: 'color:var(--muted);', text: `외 ${cveIds.length - 2}건` }));
    td.appendChild(linkRow);
  }
  return td;
}

function schedulePkgOpsVulnsRefresh() {
  const aid = (byId('pkgOpsAgentSelect')?.value || '').trim();
  if (!aid || !Array.isArray(state.pkgOpsInstalled) || state.pkgOpsInstalled.length === 0) return;
  if (typeof clearTimeout === 'function' && state.pkgOpsVulnRefreshTimer) {
    clearTimeout(state.pkgOpsVulnRefreshTimer);
  }
  if (typeof setTimeout === 'function') {
    state.pkgOpsVulnRefreshTimer = setTimeout(() => {
      state.pkgOpsVulnRefreshTimer = null;
      void refreshPkgOpsInstalledVulns();
    }, 150);
  }
}

async function refreshPkgOpsInstalledVulns() {
  const aid = (byId('pkgOpsAgentSelect')?.value || '').trim();
  if (!aid || !Array.isArray(state.pkgOpsInstalled) || state.pkgOpsInstalled.length === 0) return;
  const agt = (state.agents || []).find(a => a.agent_id === aid);
  const pickedRepos = getSelectedMirrorRepos('pkgOps');
  const vulnUrl = `/api/v1/node-ops/agents/${encodeURIComponent(aid)}/installed-vulns`
    + (pickedRepos.length > 0 ? `?repos=${encodeURIComponent(pickedRepos.join(','))}` : '');
  const vulnRes = await apiFetch(vulnUrl);
  if (!vulnRes || !vulnRes.ok) return;
  const vulnData = await vulnRes.json().catch(() => ({}));
  state.pkgOpsInstalledVulns = (vulnData && vulnData.by_package && typeof vulnData.by_package === 'object')
    ? vulnData.by_package
    : {};
  state.pkgOpsInstalledRepoChecked = Array.isArray(vulnData?.checked_repos) && vulnData.checked_repos.length > 0;
  const updatableCount = Number(vulnData?.updatable_packages || 0);
  const vulnPkgCount = Object.values(state.pkgOpsInstalledVulns).filter(v => Number(v?.cve_count || 0) > 0).length;
  const statusEl = byId('pkgOpsStatus');
  if (statusEl) {
    const updText = state.pkgOpsInstalledRepoChecked ? ` · 업데이트 가능 ${updatableCount}개` : '';
    statusEl.textContent = `${agt?.hostname || aid} (RHEL ${agt?.os_version || '?'}) · 설치 패키지 ${state.pkgOpsInstalled.length}개${updText} · CVE 매칭 ${vulnPkgCount}개`;
  }
  renderPkgOpsInstalled();
}

async function loadPkgOpsInstalled() {
  const aid = (byId('pkgOpsAgentSelect')?.value || '').trim();
  const statusEl = byId('pkgOpsStatus');
  if (!aid) {
    state.pkgOpsInstalled = [];
    state.pkgOpsInstalledVulns = {};
    state.pkgOpsInstalledRepoChecked = false;
    renderPkgOpsInstalled();
    renderOsUpgradeControls('pkgOps');
    return;
  }
  const agt = (state.agents || []).find(a => a.agent_id === aid);
  if (agt && !state.pkgOpsReposInitialized) {
    const defaults = defaultReposForAgent(agt);
    state.pkgOpsReposInitialized = true;
    setMirrorRepoSelection('pkgOps', defaults, false);
  }
  renderOsUpgradeControls('pkgOps');
  const pickedRepos = getSelectedMirrorRepos('pkgOps');
  const vulnUrl = `/api/v1/node-ops/agents/${encodeURIComponent(aid)}/installed-vulns`
    + (pickedRepos.length > 0 ? `?repos=${encodeURIComponent(pickedRepos.join(','))}` : '');
  if (statusEl) statusEl.textContent = `${agt?.hostname || aid}의 설치 패키지 및 업데이트·CVE 매칭 정보를 불러오는 중...`;
  const [res, vulnRes] = await Promise.all([
    apiFetch(`/api/v1/agents/${encodeURIComponent(aid)}/snapshot`),
    apiFetch(vulnUrl)
  ]);
  if (!res || !res.ok) {
    state.pkgOpsInstalled = [];
    state.pkgOpsInstalledVulns = {};
    state.pkgOpsInstalledRepoChecked = false;
    if (statusEl) statusEl.textContent = '설치 패키지 목록을 불러오지 못했습니다. 로그인 상태를 확인하세요.';
    renderPkgOpsInstalled();
    return;
  }
  const snap = await res.json().catch(() => ({}));
  const vulnData = (vulnRes && vulnRes.ok) ? await vulnRes.json().catch(() => ({})) : {};
  state.pkgOpsInstalledVulns = (vulnData && vulnData.by_package && typeof vulnData.by_package === 'object')
    ? vulnData.by_package
    : {};
  state.pkgOpsInstalledRepoChecked = Array.isArray(vulnData?.checked_repos) && vulnData.checked_repos.length > 0;
  const pkgs = Array.isArray(snap.packages) ? snap.packages : [];
  state.pkgOpsInstalled = pkgs
    .filter(p => p && p.name && p.name !== 'gpg-pubkey')
    .sort((a, b) => nameOrder.compare(String(a.name), String(b.name)));
  const updatableCount = Number(vulnData?.updatable_packages || 0);
  const vulnPkgCount = Object.values(state.pkgOpsInstalledVulns).filter(v => Number(v?.cve_count || 0) > 0).length;
  if (statusEl) {
    const updText = state.pkgOpsInstalledRepoChecked ? ` · 업데이트 가능 ${updatableCount}개` : '';
    statusEl.textContent = `${agt?.hostname || aid} (RHEL ${snap.os_version || agt?.os_version || '?'}) · 설치 패키지 ${state.pkgOpsInstalled.length}개${updText} · CVE 매칭 ${vulnPkgCount}개`;
  }
  renderPkgOpsInstalled();
  loadHostPatchHistoryForScope(aid, 'pkgOps').catch(() => {});
}

function renderPkgOpsInstalled() {
  const tbody = byId('pkgOpsInstalledBody');
  const countEl = byId('pkgOpsInstalledCount');
  if (!tbody) return;
  const q = (byId('pkgOpsInstalledFilter')?.value || '').trim().toLowerCase();
  const vulnOnly = Boolean(byId('pkgOpsVulnOnly')?.checked);
  const updatableOnly = Boolean(byId('pkgOpsUpdatableOnly')?.checked);
  const vulnMap = state.pkgOpsInstalledVulns || {};
  const repoChecked = Boolean(state.pkgOpsInstalledRepoChecked);
  const list = (state.pkgOpsInstalled || []).filter(p => {
    const v = vulnMap[p.name] || null;
    if (updatableOnly && !(v && v.update_available)) return false;
    if (vulnOnly && !(v && Number(v.cve_count || 0) > 0)) return false;
    if (!q) return true;
    const evr = `${p.epoch || 0}:${p.version || ''}-${p.release || ''}`;
    const cveText = v && Array.isArray(v.cves) ? v.cves.map(c => c.cve_id || '').join(' ').toLowerCase() : '';
    return String(p.name).toLowerCase().includes(q) || evr.toLowerCase().includes(q) || cveText.includes(q);
  });
  const updatablePkgCount = (state.pkgOpsInstalled || []).filter(p => Boolean(vulnMap[p.name]?.update_available)).length;
  const vulnPkgCount = (state.pkgOpsInstalled || []).filter(p => Number(vulnMap[p.name]?.cve_count || 0) > 0).length;
  if (countEl) {
    const parts = [`${list.length} / ${(state.pkgOpsInstalled || []).length}개`];
    if (repoChecked) parts.push(`업데이트 가능 ${updatablePkgCount}개`);
    if (vulnPkgCount > 0) parts.push(`CVE 영향 ${vulnPkgCount}개`);
    countEl.textContent = parts.join(' · ');
  }
  if (list.length === 0) {
    const tr = domEl('tr');
    const emptyMsg = updatableOnly
      ? '선택된 리포지토리에 업데이트 가능한 설치 패키지가 없습니다.'
      : (vulnOnly ? 'CVE가 매칭된 설치 패키지가 없습니다.' : '표시할 설치 패키지가 없습니다.');
    const td = domEl('td', { text: emptyMsg });
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    return;
  }
  const rows = list.slice(0, 500).map(p => {
    const tr = domEl('tr');
    const evr = `${p.epoch || 0}:${p.version || ''}-${p.release || ''}`;
    const v = vulnMap[p.name] || null;
    const hasUpdate = Boolean(v && v.update_available);
    const canUpgrade = repoChecked ? hasUpdate : true;
    const inBasket = isInPkgOpsBasket(p.name);
    const tdName = domEl('td', {}, buildPkgLink(p.name, byId('pkgOpsAgentSelect')?.value || ''));
    const tdEvr = domEl('td', { className: 'mono' }, domEl('div', { text: evr }));
    if (hasUpdate && v.available_evr) {
      tdEvr.appendChild(domEl('div', {
        style: 'font-size:11px;color:var(--safe);font-weight:600;margin-top:2px;',
        title: v.available_repo ? `제공 리포: ${v.available_repo}` : '',
        text: `→ ${v.available_evr}`
      }));
    }
    const tdArch = domEl('td', { className: 'mono', text: p.arch || 'x86_64' });
    const tdCve = buildPkgCveCell(p.name, v, [], { installedContext: true, repoChecked });
    const act = domEl('div', { className: 'toolbar-group' });
    act.appendChild(domEl('button', {
      type: 'button',
      className: 'sm',
      text: '상세',
      title: `${p.name} 실행파일 · 파일 목록 · 의존성 상세 모달 열기`,
      dataset: { click: 'openPackageDetailModal', args: JSON.stringify([p.name, byId('pkgOpsAgentSelect')?.value || '']) }
    }));
    if (canUpgrade) {
      act.appendChild(domEl('button', {
        type: 'button',
        className: inBasket ? 'sm primary' : 'sm',
        text: inBasket ? '✓ 담김' : '+ 담기',
        title: inBasket ? '장바구니에서 제거' : '업그레이드 장바구니에 담기',
        dataset: {
          click: 'togglePkgOpsBasketItem',
          args: JSON.stringify(['pkg_upgrade', p.name, v?.available_evr || evr, v?.available_repo || '', Number(v?.cve_count || 0)])
        }
      }));
      act.appendChild(domEl('button', {
        type: 'button',
        className: (v && Number(v.cve_count || 0) > 0) ? 'sm primary' : 'sm',
        text: '업그레이드',
        dataset: { click: 'runPkgOpsRowAction', args: JSON.stringify(['pkg_upgrade', p.name]) }
      }));
    } else {
      act.appendChild(domEl('span', {
        className: 'pill pill-muted has-tip',
        title: '선택된 리포지토리에 더 높은 버전이 없어 업그레이드할 수 없습니다.',
        text: '최신 버전'
      }));
    }
    if (isProtectedPackageName(p.name)) {
      act.appendChild(domEl('span', { className: 'pill pill-muted', text: '보호 패키지' }));
    } else {
      act.appendChild(domEl('button', {
        type: 'button',
        className: 'sm danger',
        text: '제거',
        dataset: { click: 'runPkgOpsRowAction', args: JSON.stringify(['pkg_remove', p.name]) }
      }));
    }
    tr.append(tdName, tdEvr, tdArch, tdCve, domEl('td', {}, act));
    return tr;
  });
  tbody.replaceChildren(...rows);
}

function renderPkgOpsMirrorRows() {
  const tbody = byId('pkgOpsMirrorBody');
  if (!tbody) return;
  const items = state.pkgOpsMirrorResults || [];
  if (items.length === 0) return;
  const installedSet = new Set((state.pkgOpsInstalled || []).map(x => x.name).filter(Boolean));
  const hasInstalledList = installedSet.size > 0;
  const rows = items.map(p => {
    const tr = domEl('tr');
    const name = p.name || '';
    const evr = p.evr || `${p.epoch || 0}:${p.version || ''}-${p.release || ''}`;
    const repoName = p.repo_name || p.repo || '';
    const inBasket = isInPkgOpsBasket(name);
    const isInstalled = installedSet.has(name);
    const tdCve = buildPkgCveCell(name, p, p.resolves_cves || []);
    const act = domEl('div', { className: 'toolbar-group' });
    act.appendChild(domEl('button', {
      type: 'button',
      className: 'sm',
      text: '상세',
      title: `${name} 실행파일 · 파일 목록 · 의존성 상세 모달 열기`,
      dataset: { click: 'openPackageDetailModal', args: JSON.stringify([name, byId('pkgOpsAgentSelect')?.value || '']) }
    }));
    act.appendChild(domEl('button', {
      type: 'button',
      className: inBasket ? 'sm primary' : 'sm',
      text: inBasket ? '✓ 담김' : '+ 담기',
      title: inBasket ? '장바구니에서 제거' : (isInstalled ? '업그레이드 장바구니에 담기' : '설치 장바구니에 담기'),
      dataset: {
        click: 'togglePkgOpsBasketItem',
        args: JSON.stringify([isInstalled ? 'pkg_upgrade' : 'pkg_install', name, evr, repoName, Number(p.cve_count || 0)])
      }
    }));
    if (!hasInstalledList || !isInstalled) {
      act.appendChild(domEl('button', {
        type: 'button',
        className: 'sm primary',
        text: '설치',
        dataset: { click: 'runPkgOpsRowAction', args: JSON.stringify(['pkg_install', name]) }
      }));
    }
    if (!hasInstalledList || isInstalled) {
      act.appendChild(domEl('button', {
        type: 'button',
        className: isInstalled ? 'sm primary' : 'sm',
        text: '업그레이드',
        dataset: { click: 'runPkgOpsRowAction', args: JSON.stringify(['pkg_upgrade', name]) }
      }));
    }
    const nameCell = domEl('td', {},
      buildPkgLink(name, byId('pkgOpsAgentSelect')?.value || ''),
      hasInstalledList
        ? domEl('span', {
            className: isInstalled ? 'pill pill-safe' : 'pill pill-muted',
            style: 'margin-left:6px;font-size:10px;',
            text: isInstalled ? '설치됨' : '미설치'
          })
        : null
    );
    tr.append(
      nameCell,
      domEl('td', { className: 'mono', text: evr }),
      domEl('td', { className: 'mono', text: repoName || '-' }),
      tdCve,
      domEl('td', {}, act)
    );
    return tr;
  });
  tbody.replaceChildren(...rows);
}

function pkgOpsBasketActionLabel(action) {
  if (action === 'pkg_upgrade') return '일괄 업그레이드';
  if (action === 'pkg_remove') return '일괄 제거';
  return '신규 설치(통합)';
}

function isInPkgOpsBasket(pkgName) {
  const target = String(pkgName || '').trim();
  if (!target) return false;
  return (state.pkgOpsBasket?.items || []).some(it => it.name === target);
}

function resolveBasketRepos(aid) {
  const agt = (state.agents || []).find(a => a.agent_id === aid);
  const picked = getSelectedMirrorRepos('pkgOps');
  const set = new Set(picked);
  for (const it of (state.pkgOpsBasket?.items || [])) {
    if (it.repo_name) set.add(it.repo_name);
  }
  if (set.size > 0) return Array.from(set);
  return defaultReposForOsVersion(agt?.os_version).split(/[\s,]+/).filter(Boolean);
}

function renderPkgOpsBasket() {
  const basket = state.pkgOpsBasket || { action: 'pkg_install', items: [], preview: null };
  const items = basket.items || [];
  const badge = byId('pkgOpsBasketBadge');
  const sel = byId('pkgOpsBasketAction');
  const chips = byId('pkgOpsBasketChips');
  const previewBtn = byId('pkgOpsBasketPreviewBtn');
  const execBtn = byId('pkgOpsBasketExecuteBtn');
  const previewBox = byId('pkgOpsBasketPreviewBox');
  const previewSummary = byId('pkgOpsBasketPreviewSummary');
  const previewBody = byId('pkgOpsBasketPreviewBody');

  if (sel && sel.value !== basket.action) sel.value = basket.action;
  if (badge) {
    badge.textContent = items.length > 0
      ? `${items.length}개 담김 · ${pkgOpsBasketActionLabel(basket.action)}`
      : '0개 담김';
    badge.className = items.length > 0 ? 'pill pill-dep' : 'pill pill-muted';
  }
  const targetCount = getSelectedPkgOpsTargetAgents().length;
  if (previewBtn) previewBtn.disabled = items.length === 0;
  if (execBtn) {
    execBtn.disabled = items.length === 0;
    const serverTag = targetCount > 1 ? `서버 ${targetCount}대 · ` : '';
    execBtn.textContent = items.length > 0
      ? `장바구니 일괄 실행 (${serverTag}${items.length}개 · ${pkgOpsBasketActionLabel(basket.action)})`
      : '장바구니 일괄 실행';
  }

  if (chips) {
    if (items.length === 0) {
      chips.replaceChildren(domEl('span', {
        style: 'font-size:12.5px;color:var(--muted);',
        text: "아래 검색 결과나 설치 목록에서 '+ 담기'를 눌러 함께 처리할 패키지(예: docker-ce, docker-ce-cli, docker-compose-plugin)를 담으세요. 하나의 DNF 트랜잭션으로 의존성을 맞춰 한 번에 설치·업그레이드합니다."
      }));
    } else {
      const chipNodes = items.map(it => {
        const meta = [it.evr, it.repo_name].filter(Boolean).join(' · ');
        const chip = domEl('span', { className: 'chip chip-removable', title: meta || it.name });
        chip.appendChild(domEl('span', { className: 'mono', text: it.name }));
        if (it.cve_count > 0) {
          chip.appendChild(domEl('span', {
            className: 'pill pill-important',
            style: 'font-size:10px;padding:1px 5px;margin-left:4px;',
            text: `CVE ${it.cve_count}`
          }));
        }
        chip.appendChild(domEl('button', {
          type: 'button',
          className: 'chip-remove-btn',
          title: `${it.name} 빼기`,
          text: '×',
          dataset: { click: 'removePkgOpsBasketItem', args: JSON.stringify([it.name]) }
        }));
        return chip;
      });
      chips.replaceChildren(...chipNodes);
    }
  }

  const multiBox = byId('pkgOpsBasketMultiPreviewBox');
  const multiBody = byId('pkgOpsBasketMultiPreviewBody');
  const multiList = Array.isArray(basket.multiPreviews) ? basket.multiPreviews : [];
  if (multiBox) {
    multiBox.hidden = multiList.length < 2;
    if (multiBody && multiList.length >= 2) {
      const mRows = multiList.map(mp => {
        const tr = domEl('tr');
        const tdHost = domEl('td', {},
          domEl('strong', { text: mp.hostname || mp.agent_id }),
          domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `RHEL ${mp.os_version || '?'} · ${mp.agent_id}` })
        );
        if (mp.error) {
          tr.append(
            tdHost,
            domEl('td', { text: '-' }),
            domEl('td', {}, domEl('span', { className: 'pill pill-critical', text: '오류' })),
            domEl('td', { text: '-' }),
            domEl('td', { style: 'color:var(--crit);font-size:11.5px;', text: mp.error })
          );
          return tr;
        }
        const resCnt = Array.isArray(mp.total_resolves_cves) ? mp.total_resolves_cves.length : 0;
        tr.append(
          tdHost,
          domEl('td', { className: 'mono', style: 'font-size:11px;', text: (mp.repos || []).join(', ') || '-' }),
          domEl('td', { className: 'mono', text: `${mp.requested_count || 0} + 의존성 ${mp.dependency_count || 0} (총 ${mp.total_packages || 0})` }),
          domEl('td', { className: 'mono', text: formatPlannerBytes(mp.total_bytes || 0) }),
          domEl('td', {},
            domEl('span', {
              className: mp.gpg_ok === false ? 'pill pill-critical' : 'pill pill-safe',
              text: `${resCnt > 0 ? `CVE ${resCnt}건 해소 · ` : ''}${mp.gpg_ok === false ? 'GPG 차단' : 'GPG 확인'}`
            })
          )
        );
        return tr;
      });
      multiBody.replaceChildren(...mRows);
    }
  }

  const pv = basket.preview;
  if (!previewBox) return;
  if (!pv) {
    previewBox.hidden = true;
    return;
  }
  previewBox.hidden = false;
  if (previewSummary) {
    const badges = [
      domEl('span', { className: 'pill pill-dep', text: `직접 요청 ${pv.requested_count || 0}개` }),
      domEl('span', { className: 'pill pill-muted', text: `자동 의존성 ${pv.dependency_count || 0}개` }),
      domEl('span', { className: 'pill pill-muted', text: `총 ${pv.total_packages || 0}개 RPM · ${formatPlannerBytes(pv.total_bytes || 0)}` })
    ];
    const resolvesCnt = Array.isArray(pv.total_resolves_cves) ? pv.total_resolves_cves.length : 0;
    if (resolvesCnt > 0) {
      badges.push(domEl('span', {
        className: 'pill pill-safe has-tip',
        title: `해소 예상 CVE:\n${pv.total_resolves_cves.slice(0, 30).join(', ')}`,
        text: `예상 CVE ${resolvesCnt}건 해소`
      }));
    }
    if (pv.gpg_ok === false) {
      badges.push(domEl('span', {
        className: 'pill pill-critical has-tip',
        title: pv.gpg_error || 'GPG 키 검증 실패',
        text: `GPG 서명 차단: ${pv.gpg_error || '미승인 키'}`
      }));
    } else if (pv.action_kind !== 'pkg_remove') {
      badges.push(domEl('span', {
        className: 'pill pill-safe',
        text: `GPG 서명 확인 (${pv.gpg_key_count || 0}개 키)`
      }));
    }
    if (Array.isArray(pv.blocked_protected) && pv.blocked_protected.length > 0) {
      badges.push(domEl('span', {
        className: 'pill pill-critical',
        text: `보호 패키지 제거 차단: ${pv.blocked_protected.join(', ')}`
      }));
    }
    previewSummary.replaceChildren(...badges);
  }
  if (previewBody) {
    const pvItems = Array.isArray(pv.items) ? pv.items : [];
    const pvRows = pvItems.map(it => {
      const tr = domEl('tr');
      const kindPill = it.requested
        ? domEl('span', { className: 'pill pill-dep', text: '직접 요청' })
        : domEl('span', { className: 'pill pill-muted', text: '자동 의존성' });
      const verText = it.change === 'remove'
        ? `${it.installed_evr || '-'} → 제거`
        : it.change === 'not_installed'
          ? '미설치'
          : it.installed_evr
            ? `${it.installed_evr} → ${it.target_evr}`
            : `(신규) → ${it.target_evr}`;
      const tdCve = buildPkgCveCell(it.name || '', it, it.resolves_cves || []);
      tr.append(
        domEl('td', {}, domEl('strong', { className: 'mono', text: `${it.name || ''}${it.arch ? `.${it.arch}` : ''}` })),
        domEl('td', {}, kindPill),
        domEl('td', { className: 'mono', text: verText }),
        domEl('td', { className: 'mono', text: it.size ? formatPlannerBytes(it.size) : '-' }),
        tdCve
      );
      return tr;
    });
    previewBody.replaceChildren(...pvRows);
  }
}

function togglePkgOpsBasketItem(actionKind, pkgName, evr = '', repoName = '', cveCount = 0) {
  const name = String(pkgName || '').trim();
  if (!name) return;
  const basket = state.pkgOpsBasket;
  const idx = basket.items.findIndex(it => it.name === name);
  if (idx >= 0) {
    basket.items.splice(idx, 1);
    basket.preview = null;
    renderPkgOpsBasket();
    renderPkgOpsMirrorRows();
    renderPkgOpsInstalled();
    return;
  }
  if (actionKind === 'pkg_remove' && isProtectedPackageName(name)) {
    notify(`보호 패키지 '${name}'는 제거 장바구니에 담을 수 없습니다.`);
    return;
  }
  if (basket.items.length === 0) {
    basket.action = actionKind;
  } else if (
    (basket.action === 'pkg_remove' && actionKind !== 'pkg_remove') ||
    (basket.action !== 'pkg_remove' && actionKind === 'pkg_remove')
  ) {
    notify('제거 장바구니와 설치/업그레이드 장바구니는 분리해서 실행해야 합니다. 먼저 비우거나 모드를 변경하세요.');
    return;
  } else if (basket.action === 'pkg_upgrade' && actionKind === 'pkg_install') {
    basket.action = 'pkg_install';
    notify("신규 설치와 업그레이드가 함께 담겨 '신규 설치(통합)' 모드로 전환했습니다.");
  }
  basket.items.push({
    name,
    evr: String(evr || ''),
    repo_name: String(repoName || ''),
    cve_count: Number(cveCount || 0)
  });
  basket.preview = null;
  if (repoName && !state.pkgOpsSelectedRepos.has(repoName)) {
    const merged = Array.from(new Set([...getSelectedMirrorRepos('pkgOps'), repoName]));
    setMirrorRepoSelection('pkgOps', merged, true);
  }
  renderPkgOpsBasket();
  renderPkgOpsMirrorRows();
  renderPkgOpsInstalled();
}

function removePkgOpsBasketItem(pkgName) {
  const name = String(pkgName || '').trim();
  state.pkgOpsBasket.items = (state.pkgOpsBasket.items || []).filter(it => it.name !== name);
  state.pkgOpsBasket.preview = null;
  renderPkgOpsBasket();
  renderPkgOpsMirrorRows();
  renderPkgOpsInstalled();
}

function clearPkgOpsBasket() {
  state.pkgOpsBasket.items = [];
  state.pkgOpsBasket.preview = null;
  state.pkgOpsBasket.multiPreviews = [];
  const st = byId('pkgOpsBasketStatus');
  if (st) st.textContent = '';
  renderPkgOpsBasket();
  renderPkgOpsMirrorRows();
  renderPkgOpsInstalled();
}

function onPkgOpsBasketActionChange() {
  const next = byId('pkgOpsBasketAction')?.value || 'pkg_install';
  state.pkgOpsBasket.action = next;
  state.pkgOpsBasket.preview = null;
  if (next === 'pkg_remove') {
    const before = state.pkgOpsBasket.items.length;
    state.pkgOpsBasket.items = state.pkgOpsBasket.items.filter(it => !isProtectedPackageName(it.name));
    if (state.pkgOpsBasket.items.length < before) {
      notify('보호 패키지는 일괄 제거 대상에서 자동으로 제외했습니다.');
    }
  }
  renderPkgOpsBasket();
  renderPkgOpsMirrorRows();
  renderPkgOpsInstalled();
}

function addInputToPkgOpsBasket() {
  const input = byId('pkgOpsInstallInput');
  const raw = (input?.value || '').trim();
  const names = raw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
  if (names.length === 0) {
    notify('장바구니에 담을 패키지 이름을 입력하세요.');
    return;
  }
  const action = state.pkgOpsBasket.items.length > 0 && state.pkgOpsBasket.action !== 'pkg_remove'
    ? state.pkgOpsBasket.action
    : 'pkg_install';
  let added = 0;
  for (const name of names) {
    if (!isInPkgOpsBasket(name)) {
      togglePkgOpsBasketItem(action, name, '', '', 0);
      added += 1;
    }
  }
  if (input && added > 0) input.value = '';
  if (added > 0) notify(`장바구니에 ${added}개 패키지를 담았습니다.`);
}

function addVulnInstalledToBasket() {
  const vulnMap = state.pkgOpsInstalledVulns || {};
  const repoChecked = Boolean(state.pkgOpsInstalledRepoChecked);
  const q = (byId('pkgOpsInstalledFilter')?.value || '').trim().toLowerCase();
  let skippedNoUpdate = 0;
  const candidates = (state.pkgOpsInstalled || []).filter(p => {
    const v = vulnMap[p.name];
    if (!v || Number(v.cve_count || 0) <= 0) return false;
    if (repoChecked && !v.update_available) {
      skippedNoUpdate += 1;
      return false;
    }
    if (!q) return true;
    const evr = `${p.epoch || 0}:${p.version || ''}-${p.release || ''}`;
    const cveText = Array.isArray(v.cves) ? v.cves.map(c => c.cve_id || '').join(' ').toLowerCase() : '';
    return String(p.name).toLowerCase().includes(q) || evr.toLowerCase().includes(q) || cveText.includes(q);
  });
  if (candidates.length === 0) {
    notify(skippedNoUpdate > 0
      ? `선택된 리포지토리에 업데이트 가능한 취약 패키지가 없습니다 (패치 버전 없음 ${skippedNoUpdate}개 제외).`
      : '담을 수 있는 업데이트 가능 취약 패키지가 없습니다.');
    return;
  }
  if (state.pkgOpsBasket.items.length > 0 && state.pkgOpsBasket.action === 'pkg_remove') {
    state.pkgOpsBasket.items = [];
  }
  if (state.pkgOpsBasket.items.length === 0) {
    state.pkgOpsBasket.action = 'pkg_upgrade';
  }
  let added = 0;
  for (const p of candidates) {
    if (isInPkgOpsBasket(p.name)) continue;
    const evr = `${p.epoch || 0}:${p.version || ''}-${p.release || ''}`;
    const v = vulnMap[p.name];
    state.pkgOpsBasket.items.push({
      name: p.name,
      evr: v?.available_evr || evr,
      repo_name: v?.available_repo || '',
      cve_count: Number(v?.cve_count || 0)
    });
    added += 1;
  }
  state.pkgOpsBasket.preview = null;
  renderPkgOpsBasket();
  renderPkgOpsInstalled();
  const skipNote = skippedNoUpdate > 0 ? ` (패치 없음 ${skippedNoUpdate}개 제외)` : '';
  notify(`업데이트 가능 취약 패키지 ${added}개를 업그레이드 장바구니에 담았습니다.${skipNote}`);
}

async function previewPkgOpsBasket() {
  const targetIds = getSelectedPkgOpsTargetAgents();
  const st = byId('pkgOpsBasketStatus');
  const items = state.pkgOpsBasket?.items || [];
  if (targetIds.length === 0) {
    notify('대상 서버를 먼저 선택하세요.');
    return;
  }
  if (items.length === 0) {
    notify('장바구니에 패키지를 먼저 담으세요.');
    return;
  }
  const action = state.pkgOpsBasket.action || 'pkg_install';
  const packages = items.map(it => it.name);
  const autoMatch = Boolean(byId('pkgOpsAutoMatchOsRepo')?.checked ?? true);

  if (targetIds.length === 1) {
    const aid = targetIds[0];
    const repos = action === 'pkg_remove' ? [] : resolveBasketRepos(aid);
    if (st) st.textContent = `${packages.length}개 패키지의 의존성과 CVE 해소 효과를 계산하는 중...`;
    const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/agents/${encodeURIComponent(aid)}/plan-preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action_kind: action, repos, packages, auto_match_os_repos: autoMatch })
    });
    if (!res) return;
    const out = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = out.error || `의존성 미리보기 실패 (HTTP ${res.status})`;
      state.pkgOpsBasket.preview = null;
      state.pkgOpsBasket.multiPreviews = [];
      if (st) st.textContent = '미리보기 오류: ' + msg;
      renderPkgOpsBasket();
      notify(msg);
      return;
    }
    state.pkgOpsBasket.preview = out;
    state.pkgOpsBasket.multiPreviews = [];
    const resCveCnt = Array.isArray(out.total_resolves_cves) ? out.total_resolves_cves.length : 0;
    if (st) {
      st.textContent = `미리보기 완료: 직접 요청 ${out.requested_count || 0}개 + 자동 의존성 ${out.dependency_count || 0}개 (총 ${formatPlannerBytes(out.total_bytes || 0)}${resCveCnt > 0 ? `, CVE ${resCveCnt}건 해소 예상` : ''})`;
    }
    renderPkgOpsBasket();
    return;
  }

  if (st) st.textContent = `서버 ${targetIds.length}대의 의존성과 CVE 해소 효과를 동시 계산 중...`;
  const baseRepos = action === 'pkg_remove' ? [] : resolveBasketRepos(targetIds[0]);
  const multi = await Promise.all(targetIds.map(async aid => {
    const agt = (state.agents || []).find(a => a.agent_id === aid);
    const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/agents/${encodeURIComponent(aid)}/plan-preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action_kind: action, repos: baseRepos, packages, auto_match_os_repos: autoMatch })
    });
    if (!res) return { agent_id: aid, hostname: agt?.hostname || aid, os_version: agt?.os_version || '', error: '요청 취소' };
    const out = await res.json().catch(() => ({}));
    if (!res.ok) {
      return { agent_id: aid, hostname: agt?.hostname || aid, os_version: agt?.os_version || '', error: out.error || `HTTP ${res.status}` };
    }
    return out;
  }));
  state.pkgOpsBasket.multiPreviews = multi;
  state.pkgOpsBasket.preview = multi.find(m => !m.error) || null;
  const okCnt = multi.filter(m => !m.error).length;
  if (st) st.textContent = `다중 서버 미리보기 완료: ${okCnt}/${targetIds.length}대 준비됨 (아래 표에서 서버별 리포·의존성·용량·CVE 해소를 확인하세요).`;
  renderPkgOpsBasket();
}

async function executePkgOpsBasket() {
  const targetIds = getSelectedPkgOpsTargetAgents();
  const items = state.pkgOpsBasket?.items || [];
  if (targetIds.length === 0) {
    notify('대상 서버를 먼저 선택하세요.');
    return;
  }
  if (items.length === 0) {
    notify('장바구니에 패키지를 먼저 담으세요.');
    return;
  }
  const action = state.pkgOpsBasket.action || 'pkg_install';
  const packages = items.map(it => it.name);
  const customReason = (byId('pkgOpsBasketReason')?.value || '').trim();
  const reason = customReason || `pkg-basket:${action}:${packages.join(',')}`;

  if (targetIds.length === 1) {
    const aid = targetIds[0];
    const repos = action === 'pkg_remove' ? [] : resolveBasketRepos(aid);
    const ok = await dispatchPkgOps(action, packages, { repos, reason });
    if (ok) {
      clearPkgOpsBasket();
      const reasonEl = byId('pkgOpsBasketReason');
      if (reasonEl) reasonEl.value = '';
    }
    return;
  }

  const rolloutMode = byId('pkgOpsRolloutMode')?.value || 'parallel';
  const autoMatch = Boolean(byId('pkgOpsAutoMatchOsRepo')?.checked ?? true);
  const runIds = rolloutMode === 'canary' ? [targetIds[0]] : targetIds;
  const baseRepos = action === 'pkg_remove' ? [] : resolveBasketRepos(runIds[0]);
  const st = byId('pkgOpsBasketStatus');

  if (st) {
    st.textContent = rolloutMode === 'canary'
      ? `선발대 1대 먼저 배포 등록 중... (총 ${targetIds.length}대 중 1대)`
      : `서버 ${runIds.length}대에 동시 서명 작업을 일괄 등록 중...`;
  }
  const payload = {
    batch_reason: reason,
    auto_match_os_repos: autoMatch,
    targets: runIds.map(aid => ({
      agent_id: aid,
      action_kind: action,
      repos: baseRepos,
      packages,
      reason
    }))
  };
  const res = await maintenanceFetch('superadmin', '/api/v1/node-ops/batch-jobs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `다중 서버 배포 실패 (HTTP ${res.status})`;
    if (st) st.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  const okResults = (out.results || []).filter(r => r.ok);
  const failResults = (out.results || []).filter(r => !r.ok);
  const lastJob = okResults.length > 0 ? okResults[okResults.length - 1].job_id : '';
  if (lastJob) state.selectedNodeOpsJobId = lastJob;

  if (rolloutMode === 'canary' && okResults.length > 0) {
    state.pkgOpsTargetAgents.delete(runIds[0]);
    state.pkgOpsBasket.preview = null;
    state.pkgOpsBasket.multiPreviews = [];
    renderPkgOpsMultiAgentList();
    renderPkgOpsBasket();
    const remain = getSelectedPkgOpsTargetAgents().length;
    if (st) st.textContent = `선발대 ${okResults[0].hostname} 등록됨 (${okResults[0].job_id}). 결과 확인 후 남은 ${remain}대에 다시 실행하세요.`;
    notify(`선발대 1대 배포 등록 완료 (${okResults[0].job_id})`);
    await loadNodeOpsJobs();
    return;
  }

  if (st) {
    st.textContent = `일괄 배포 등록 [${out.batch_id || ''}]: 성공 ${out.succeeded || 0}대 · 실패 ${out.failed || 0}대`
      + (failResults.length > 0 ? ` (${failResults.map(f => `${f.hostname}: ${f.error}`).join(' / ')})` : '');
  }
  notify(`서버 ${out.succeeded || 0}/${out.total || runIds.length}대에 동시 배포 작업을 등록했습니다.`);
  if ((out.failed || 0) === 0) {
    clearPkgOpsBasket();
    const reasonEl = byId('pkgOpsBasketReason');
    if (reasonEl) reasonEl.value = '';
  }
  await switchTab('rollout');
  if (lastJob) await inspectNodeOpsJob(lastJob);
}

async function searchPkgOpsMirror() {
  const q = (byId('pkgOpsMirrorQuery')?.value || '').trim();
  const tbody = byId('pkgOpsMirrorBody');
  const statusEl = byId('pkgOpsStatus');
  if (!tbody) return;
  const aid = (byId('pkgOpsAgentSelect')?.value || '').trim();
  const agt = (state.agents || []).find(a => a.agent_id === aid);
  const picked = getSelectedMirrorRepos('pkgOps');
  const repos = picked.length > 0
    ? picked
    : defaultReposForOsVersion(agt?.os_version).split(/[\s,]+/).filter(Boolean);
  if (repos.length === 0) {
    notify('먼저 검색할 리포지토리를 하나 이상 체크하세요.');
    return;
  }
  if (statusEl) {
    statusEl.textContent = `선택한 리포 ${repos.length}개에서 '${q || '*'}' 검색 및 CVE 매칭 검사 중...`;
  }
  const params = new URLSearchParams({
    q,
    repos: repos.join(','),
    limit: '60'
  });
  if (aid) params.set('agent_id', aid);
  else if (agt?.os_version) params.set('os_version', agt.os_version);
  const res = await apiFetch('/api/v1/node-ops/repo-packages?' + params.toString());
  if (!res || !res.ok) {
    notify('선택한 리포지토리에서 패키지 검색에 실패했습니다.');
    return;
  }
  const data = await res.json().catch(() => ({}));
  const items = Array.isArray(data.packages) ? data.packages : [];
  const errs = Array.isArray(data.errors) ? data.errors : [];
  state.pkgOpsMirrorResults = items;
  if (statusEl) {
    const vulnHits = items.filter(p => Number(p.cve_count || 0) > 0).length;
    const errNote = errs.length > 0 ? ` · 오류: ${errs.join('; ')}` : '';
    statusEl.textContent = `선택 리포 ${repos.length}개 검색 완료 (기준 RHEL ${data.os_version || '?'}): ${data.total ?? items.length}건 일치 · 후보 중 CVE 매칭 ${vulnHits}건${errNote}`;
  }
  if (items.length === 0) {
    const tr = domEl('tr');
    const td = domEl('td', {
      text: `선택한 리포(${repos.join(', ')})에서 '${q}' 패키지를 찾지 못했습니다. 다른 리포(예: EPEL 9 또는 해당 RHEL 버전)를 체크한 뒤 다시 검색하세요.`
    });
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    return;
  }
  renderPkgOpsMirrorRows();
}

async function dispatchPkgOps(actionKind, packages, opts = {}) {
  const aid = (byId('pkgOpsAgentSelect')?.value || '').trim();
  const statusEl = byId('pkgOpsStatus');
  if (!aid) {
    notify('대상 서버를 먼저 선택하세요.');
    return false;
  }
  if (!packages || packages.length === 0) {
    notify('패키지 이름을 하나 이상 입력하세요.');
    return false;
  }
  const pickedRepos = Array.isArray(opts.repos) && opts.repos.length > 0
    ? opts.repos
    : getSelectedMirrorRepos('pkgOps');
  const agt = (state.agents || []).find(a => a.agent_id === aid);
  const repos = pickedRepos.length > 0
    ? pickedRepos
    : defaultReposForOsVersion(agt?.os_version).split(/[\s,]+/).filter(Boolean);

  const payload = {
    action_kind: actionKind,
    packages,
    reason: opts.reason || `pkg-ops:${actionKind}:${packages.join(',')}`
  };
  if (actionKind !== 'pkg_remove') {
    payload.repos = repos;
  }

  if (statusEl) statusEl.textContent = `${actionKind} (${packages.join(', ')}) 서명 작업 등록 중...`;
  const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/agents/${encodeURIComponent(aid)}/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!res) return false;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `요청 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return false;
  }
  const jobId = out.job_id || '';
  state.selectedNodeOpsJobId = jobId || state.selectedNodeOpsJobId;
  if (statusEl) statusEl.textContent = `서명 작업 등록됨: ${jobId} (${actionKind}: ${packages.join(', ')}) — 5초 내 에이전트가 실행하고 설치 목록을 자동 갱신합니다.`;
  notify(`서명 작업 등록됨: ${jobId} (${actionKind})`);
  await switchTab('rollout');
  if (jobId) await inspectNodeOpsJob(jobId);
  return true;
}

async function submitPkgOpsInstall() {
  const raw = (byId('pkgOpsInstallInput')?.value || '').trim();
  const pkgs = raw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
  await dispatchPkgOps('pkg_install', pkgs);
}

async function submitPkgOpsUpgrade() {
  const raw = (byId('pkgOpsInstallInput')?.value || '').trim();
  const pkgs = raw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
  await dispatchPkgOps('pkg_upgrade', pkgs);
}

async function runPkgOpsRowAction(actionKind, pkgName) {
  await dispatchPkgOps(actionKind, [pkgName]);
}

// --- 서명 스트림 배포 (Node Ops) UI ---
let nodeOpsPollTimer = null;

function defaultReposForOsVersion(osVersion) {
  const m = String(osVersion || '').match(/^(\d+)\.(\d+)/);
  if (m && m[1] === '9' && ['2', '4', '6', '8'].includes(m[2])) {
    return `rhel-9.${m[2]}-eus-baseos-x86_64, rhel-9.${m[2]}-eus-appstream-x86_64`;
  }
  return 'rhel-9-baseos-x86_64, rhel-9-appstream-x86_64';
}

function findCurrentAgentForScan() {
  const host = (state.summary && state.summary.hostname) || '';
  const list = state.agents || [];
  if (host) {
    const exact = list.find(a => !a.revoked && a.hostname === host);
    if (exact) return exact;
  }
  return list.find(a => !a.revoked) || null;
}

function syncNodeOpsAgentSelect() {
  const sel = byId('nodeOpsAgentSelect');
  if (!sel) return;
  const prev = sel.value;
  sel.textContent = '';
  const active = (state.agents || []).filter(a => !a.revoked);
  if (active.length === 0) {
    sel.add(new Option('등록된 에이전트가 없습니다', ''));
    return;
  }
  active.forEach(a => {
    const label = `${a.hostname || a.agent_id} (${a.os_version || 'RHEL'}, ${a.agent_id})`;
    sel.add(new Option(label, a.agent_id));
  });
  if (prev && active.some(a => a.agent_id === prev)) {
    sel.value = prev;
  } else {
    const matched = findCurrentAgentForScan();
    sel.value = matched ? matched.agent_id : active[0].agent_id;
  }
  onNodeOpsAgentChange();
}

function onNodeOpsAgentChange() {
  renderOsUpgradeControls('nodeOps');
  const action = byId('nodeOpsActionSelect')?.value || 'pkg_upgrade';
  if (action === 'os_minor_upgrade' || action === 'pkg_remove' || action === 'config_apply') return;
  const aid = byId('nodeOpsAgentSelect')?.value || '';
  const agt = (state.agents || []).find(a => a.agent_id === aid);
  if (agt && Array.isArray(agt.pinned_repos) && agt.pinned_repos.length > 0) {
    state.nodeOpsReposUserEdited = false;
    setMirrorRepoSelection('nodeOps', agt.pinned_repos, false);
    return;
  }
  if (agt && state.nodeOpsSelectedRepos.size === 0 && !(byId('nodeOpsRepos')?.value || '').trim()) {
    const summaryEl = byId('nodeOpsRepoSummary');
    if (summaryEl) {
      summaryEl.textContent = `자동 선택 (${defaultReposForOsVersion(agt.os_version)})`;
    }
  }
}

function onNodeOpsReleaseverChange() {
  const rv = byId('nodeOpsReleasever')?.value || '9.4';
  setMirrorRepoSelection('nodeOps', reposForTargetReleasever(rv), false);
}

function updateNodeOpsForm() {
  const action = byId('nodeOpsActionSelect')?.value || 'pkg_upgrade';
  const rvWrap = byId('nodeOpsReleaseverWrap');
  const pkgFields = byId('nodeOpsPkgFields');
  const pkgWrap = byId('nodeOpsPackagesWrap');
  const reposWrap = byId('nodeOpsReposWrap');
  const cfgFields = byId('nodeOpsConfigFields');
  if (rvWrap) rvWrap.style.display = action === 'os_minor_upgrade' ? 'flex' : 'none';
  if (cfgFields) cfgFields.style.display = action === 'config_apply' ? 'block' : 'none';
  if (pkgFields) pkgFields.style.display = action === 'config_apply' ? 'none' : 'flex';
  if (pkgWrap) pkgWrap.style.display = (action === 'os_minor_upgrade' || action === 'config_apply') ? 'none' : 'flex';
  if (reposWrap) reposWrap.style.display = (action === 'pkg_remove' || action === 'config_apply') ? 'none' : 'flex';
  if (action === 'os_minor_upgrade' && !state.nodeOpsReposUserEdited) onNodeOpsReleaseverChange();
  else onNodeOpsAgentChange();
}

function collectGraphTargetPackages(explicitPkg = '') {
  const single = String(explicitPkg || '').trim();
  if (single) return [single];
  const sel = [...(state.selectedPkgs || [])].filter(Boolean);
  if (sel.length > 0) return sel;
  if (state.lastInspectedPkg) return [state.lastInspectedPkg];
  const standalone = [...(state.standaloneTargets || [])].filter(Boolean);
  return standalone;
}

function addGraphSelectedToBucket(explicitPkg = '') {
  const pkgs = collectGraphTargetPackages(explicitPkg);
  if (pkgs.length === 0) {
    notify('그래프에서 패치할 패키지를 먼저 클릭해 선택하세요.');
    return;
  }
  const agt = findCurrentAgentForScan();
  if (!agt) {
    notify('현재 스캔과 일치하는 등록 에이전트가 없습니다. 호스트 인벤토리에서 서버를 확인하세요.');
    return;
  }
  const items = pkgs.map(pkg => ({
    agent_id: agt.agent_id,
    hostname: agt.hostname || agt.agent_id,
    os_version: agt.os_version || state.summary?.os_version || '',
    action_kind: 'pkg_upgrade',
    package_name: pkg,
    repos: defaultReposForAgent(agt),
    cves: (state.findings || []).filter(f => f.package_name === pkg).flatMap(f => (f.cves || []).map(c => c.id)).filter(Boolean),
    source: '의존성 그래프'
  }));
  addItemsToPatchBucket(items, true);
  notify(`${agt.hostname || agt.agent_id}의 ${pkgs.join(', ')} (${pkgs.length}개)를 통합 배치 버킷에 담았습니다.`);
}

async function goToPatchFromGraph(explicitPkg = '') {
  const pkgs = collectGraphTargetPackages(explicitPkg);
  const agt = findCurrentAgentForScan();
  if (pkgs.length > 0) {
    pkgs.forEach(p => state.selectedPkgs.add(p));
    updateSelectedKPI();
  }
  await switchTab('rollout');
  if (agt && byId('nodeOpsAgentSelect')) {
    byId('nodeOpsAgentSelect').value = agt.agent_id;
    onNodeOpsAgentChange();
  }
  if (byId('nodeOpsActionSelect')) {
    byId('nodeOpsActionSelect').value = 'pkg_upgrade';
    updateNodeOpsForm();
  }
  if (pkgs.length > 0) {
    const pkgInput = byId('nodeOpsPackages');
    if (pkgInput) pkgInput.value = pkgs.join(', ');
    const reasonInput = byId('nodeOpsReason');
    if (reasonInput) {
      const preview = pkgs.slice(0, 4).join(', ') + (pkgs.length > 4 ? ` 외 ${pkgs.length - 4}개` : '');
      reasonInput.value = `의존성 그래프 패치: ${preview}${agt ? ` (${agt.hostname || agt.agent_id})` : ''}`;
    }
    const statusEl = byId('nodeOpsSubmitStatus');
    if (statusEl) {
      statusEl.textContent = agt
        ? `${agt.hostname || agt.agent_id} 서버에 ${pkgs.join(', ')} 패치가 준비되었습니다. [서명 스트림 배포 실행]을 누르면 즉시 적용됩니다.`
        : `${pkgs.join(', ')} 패키지가 채워졌습니다. 대상 서버를 선택한 뒤 실행하세요.`;
    }
    notify(agt
      ? `${agt.hostname || agt.agent_id} · ${pkgs.join(', ')} 패치 실행 준비 완료`
      : `${pkgs.join(', ')} 패치 배포 화면으로 이동했습니다.`);
  }
  byId('nodeOpsAgentSelect')?.scrollIntoView?.({ behavior: 'smooth', block: 'center' });
}

function fillNodeOpsFromSelected() {
  const pkgs = [...state.selectedPkgs];
  if (pkgs.length === 0) {
    notify('취약점 판정 탭에서 먼저 패치할 패키지를 체크하세요.');
    return;
  }
  const input = byId('nodeOpsPackages');
  if (input) input.value = pkgs.join(', ');
  notify(`선택된 패키지 ${pkgs.length}개를 채웠습니다.`);
}

async function dispatchSingleStreamPatch(pkgName, advisoryId, cveId) {
  const agt = findCurrentAgentForScan();
  if (!agt) {
    notify('스트림 패치를 실행할 등록된 에이전트가 없습니다. 호스트와 관리자 탭에서 에이전트를 먼저 등록하세요.');
    return;
  }
  const res = await maintenanceFetch('superadmin', '/api/v1/vulns/remediate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent_id: agt.agent_id,
      cve_id: cveId || '',
      advisory_id: advisoryId || '',
      packages: [pkgName]
    })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(out.error || '스트림 패치 요청 실패');
    return;
  }
  state.selectedNodeOpsJobId = out.job_id || null;
  notify(`서명된 스트림 패치 작업 등록됨: ${out.job_id} (${pkgName})`);
  await switchTab('rollout');
  if (out.job_id) await inspectNodeOpsJob(out.job_id);
}

async function dispatchSelectedStreamPatch() {
  const pkgs = [...state.selectedPkgs];
  if (pkgs.length === 0) {
    notify('먼저 패치할 패키지를 하나 이상 선택하세요.');
    return;
  }
  const agt = findCurrentAgentForScan();
  if (!agt) {
    notify('등록된 에이전트가 없습니다. 호스트와 관리자 탭에서 에이전트를 먼저 등록하세요.');
    return;
  }
  const res = await maintenanceFetch('superadmin', '/api/v1/vulns/remediate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent_id: agt.agent_id,
      packages: pkgs
    })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(out.error || '선택 패키지 스트림 패치 요청 실패');
    return;
  }
  state.selectedNodeOpsJobId = out.job_id || null;
  notify(`서명된 스트림 패치 작업 등록됨: ${out.job_id} (${pkgs.length}개 패키지)`);
  await switchTab('rollout');
  if (out.job_id) await inspectNodeOpsJob(out.job_id);
}

async function submitNodeOpsJob() {
  const agentId = (byId('nodeOpsAgentSelect')?.value || '').trim();
  const actionKind = (byId('nodeOpsActionSelect')?.value || 'pkg_upgrade').trim();
  const reason = (byId('nodeOpsReason')?.value || '').trim() || `console:${actionKind}`;
  const statusEl = byId('nodeOpsSubmitStatus');
  if (!agentId) {
    notify('먼저 배포할 대상 노드를 선택하세요.');
    return;
  }
  const repos = getSelectedMirrorRepos('nodeOps');
  const pkgsRaw = (byId('nodeOpsPackages')?.value || '').trim();
  const packages = pkgsRaw ? pkgsRaw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean) : [];

  const payload = { action_kind: actionKind, reason };
  if (actionKind === 'os_minor_upgrade') {
    const rv = (byId('nodeOpsReleasever')?.value || '9.4').trim();
    payload.target_releasever = rv;
    payload.repos = repos.length > 0 ? repos : reposForTargetReleasever(rv);
  } else if (actionKind === 'config_apply') {
    const path = (byId('nodeOpsCfgPath')?.value || '').trim();
    const mode = (byId('nodeOpsCfgMode')?.value || '0644').trim();
    const validator = (byId('nodeOpsCfgValidator')?.value || 'json').trim();
    const content = byId('nodeOpsCfgContent')?.value || '';
    if (!path) {
      notify('설정 파일 경로를 입력하세요.');
      return;
    }
    const bytes = new TextEncoder().encode(content);
    let bin = '';
    bytes.forEach(b => { bin += String.fromCharCode(b); });
    payload.config_files = [{
      path,
      content_b64: btoa(bin),
      mode,
      validator
    }];
  } else if (actionKind === 'pkg_remove') {
    if (packages.length === 0) {
      notify('삭제할 패키지 이름을 입력하세요.');
      return;
    }
    payload.packages = packages;
  } else {
    if (packages.length === 0) {
      notify('설치 또는 업그레이드할 패키지 이름을 입력하세요.');
      return;
    }
    if (repos.length === 0) {
      const agt = (state.agents || []).find(a => a.agent_id === agentId);
      payload.repos = defaultReposForOsVersion(agt?.os_version).split(/[\s,]+/).filter(Boolean);
    } else {
      payload.repos = repos;
    }
    payload.packages = packages;
  }

  if (statusEl) statusEl.textContent = 'Ed25519 서명 계획 생성 및 배포 요청 중...';
  const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/agents/${encodeURIComponent(agentId)}/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `배포 요청 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  const jobId = out.job_id || (out.job && out.job.job_id) || '';
  state.selectedNodeOpsJobId = jobId || state.selectedNodeOpsJobId;
  if (statusEl) statusEl.textContent = `서명 배포 작업 등록 완료: ${jobId} (${actionKind})`;
  notify(`서명 스트림 배포 작업이 등록되었습니다: ${jobId}`);
  await loadNodeOpsJobs();
  if (jobId) await inspectNodeOpsJob(jobId);
}

async function loadNodeOpsJobs() {
  clearTimeout(nodeOpsPollTimer);
  const tbody = byId('nodeOpsJobsBody');
  if (!tbody) return;
  const [jobsRes, batchesRes, cacheRes] = await Promise.all([
    apiFetch('/api/v1/node-ops/jobs?limit=100'),
    apiFetch('/api/v1/node-ops/batches?limit=100'),
    apiFetch('/api/v1/node-ops/cache/stats')
  ]);
  if (cacheRes && cacheRes.ok) {
    const c = await cacheRes.json().catch(() => null);
    const badge = byId('nodeOpsCacheBadge');
    if (c && badge) {
      const mb = ((c.cache_bytes || 0) / (1024 * 1024)).toFixed(1);
      badge.textContent = `NVMe 캐시 ${c.cache_entries || 0}건 (${mb} MiB) · 히트 ${c.cache_hits || 0}`;
    }
  }
  if (!jobsRes || !jobsRes.ok) {
    tbody.textContent = '';
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 7;
    td.style.textAlign = 'center';
    td.style.color = 'var(--muted)';
    td.style.padding = '16px';
    td.textContent = '스트림 배포 작업을 보려면 관리자 로그인 또는 토큰이 필요합니다.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  const data = await jobsRes.json().catch(() => ({}));
  state.nodeOpsJobs = Array.isArray(data.jobs) ? data.jobs : (Array.isArray(data) ? data : []);
  if (batchesRes && batchesRes.ok) {
    const bData = await batchesRes.json().catch(() => ({}));
    state.nodeOpsBatches = Array.isArray(bData.batches) ? bData.batches : [];
  } else {
    state.nodeOpsBatches = state.nodeOpsBatches || [];
  }
  updateSidebarBadges();
  renderRolloutHistory();

  const activeStatuses = new Set(['queued', 'dispatched', 'streaming', 'applying', 'configuring', 'verifying']);
  const nowActiveIds = new Set(
    state.nodeOpsJobs
      .filter(j => activeStatuses.has(String(j.status || '').toLowerCase()))
      .map(j => j.job_id)
  );
  const prevActiveIds = state.activeNodeOpsJobIds || new Set();
  const justCompleted = [];
  for (const prevId of prevActiveIds) {
    if (!nowActiveIds.has(prevId)) {
      const finishedJob = state.nodeOpsJobs.find(j => j.job_id === prevId);
      if (finishedJob) justCompleted.push(finishedJob);
    }
  }
  state.activeNodeOpsJobIds = nowActiveIds;

  if (justCompleted.length > 0) {
    const doneOk = justCompleted.filter(j => String(j.status || '').toLowerCase() === 'completed');
    const refreshes = [loadAgents(), loadAgentBinaryStatus()];
    if (state.fleetCves || currentView === 'fleet-cve') refreshes.push(loadFleetCves());
    if (currentView === 'pkg-ops' || (state.pkgOpsInstalled && state.pkgOpsInstalled.length > 0)) {
      refreshes.push(loadPkgOpsInstalled());
    }
    if (typeof loadScans === 'function') refreshes.push(loadScans());
    Promise.all(refreshes).catch(() => {});
    if (doneOk.length > 0) {
      notify(`패치 완료 (${doneOk.map(j => j.job_id).join(', ')}) · 최신 rpmdb와 보안 취약점을 자동 갱신했습니다.`);
    }
  }

  if (nowActiveIds.size > 0) {
    nodeOpsPollTimer = setTimeout(async () => {
      await loadNodeOpsJobs();
      if (currentView === 'rollout') {
        const expanded = state.expandedNodeOpsJobIds instanceof Set ? [...state.expandedNodeOpsJobIds] : [];
        const modalId = state.nodeOpsModalJobId || '';
        const toRefresh = [...new Set([...expanded, ...(modalId ? [modalId] : [])])];
        for (const jid of toRefresh) {
          await fetchNodeOpsJobDetail(jid);
        }
        if (toRefresh.length > 0) renderNodeOpsJobs();
        if (modalId) renderNodeOpsModalContent(modalId);
      }
    }, 2000);
  }
}

const NODE_OPS_ACTION_LABELS = {
  pkg_upgrade: '보안 패치 / 업그레이드',
  pkg_install: '신규 패키지 설치',
  pkg_remove: '패키지 제거',
  pkg_downgrade: '패키지 다운그레이드',
  pkg_reinstall: '패키지 재설치',
  os_minor_upgrade: '배포판 판올림',
  config_apply: '설정 파일 적용',
  service_action: '서비스 제어',
  agent_self_update: '에이전트 셀프 업그레이드',
  force_refresh: '강제 인벤토리 리프레시'
};

function describeAgentServer(agentId) {
  const aid = String(agentId || '');
  const agt = (state.agents || []).find(a => a.agent_id === aid) || null;
  const hostname = (agt && agt.hostname) ? agt.hostname : '';
  const osVersion = (agt && agt.os_version) ? agt.os_version : '';
  const arch = (agt && agt.arch) ? agt.arch : '';
  const ip = (agt && agt.ip) ? agt.ip : '';
  const displayName = hostname
    ? `${hostname}${osVersion ? ` (RHEL ${osVersion})` : ''}`
    : (aid || '-');
  const tipLines = [];
  if (hostname) tipLines.push(`서버: ${hostname}`);
  if (osVersion || arch) tipLines.push(`OS: RHEL ${osVersion || '?'}${arch ? ` (${arch})` : ''}`);
  if (ip) tipLines.push(`IP: ${ip}`);
  if (aid) tipLines.push(`Agent ID: ${aid}`);
  return {
    hostname,
    osVersion,
    arch,
    ip,
    displayName,
    tooltip: tipLines.join('\n')
  };
}

function parseNodeJobSpec(job) {
  if (!job) return {};
  const raw = job.spec_json;
  if (raw && typeof raw === 'object') return raw;
  if (typeof raw === 'string' && raw.trim()) {
    try { return JSON.parse(raw); } catch { return {}; }
  }
  return {};
}

function formatTooltipList(label, items, maxItems = 40) {
  if (!Array.isArray(items) || items.length === 0) return null;
  const shown = items.slice(0, maxItems).join(', ');
  const extra = items.length > maxItems ? ` 외 ${items.length - maxItems}개` : '';
  return `${label} (${items.length}개): ${shown}${extra}`;
}

function buildNodeJobTargetSummary(job) {
  const kind = String(job?.action_kind || '');
  const spec = parseNodeJobSpec(job);
  const pkgs = Array.isArray(spec.packages) ? spec.packages : [];
  const nevras = Array.isArray(spec.resolved_nevras) ? spec.resolved_nevras : [];
  const repos = Array.isArray(spec.repos) ? spec.repos : [];
  const cfgPaths = Array.isArray(spec.config_paths) ? spec.config_paths : [];
  const services = Array.isArray(spec.services) ? spec.services : [];
  const targetRv = String(spec.target_releasever || '').trim();

  const label = NODE_OPS_ACTION_LABELS[kind] || kind;
  let headline = label;
  if (kind === 'os_minor_upgrade' && targetRv) {
    headline = `${label} → RHEL ${targetRv}`;
  }

  let preview = '';
  if (pkgs.length > 0) {
    preview = pkgs.slice(0, 3).join(', ') + (pkgs.length > 3 ? ` 외 ${pkgs.length - 3}개` : '');
  } else if (kind === 'os_minor_upgrade') {
    const cnt = nevras.length || Number(spec.blobs_count || 0);
    preview = cnt > 0
      ? `RHEL ${targetRv || '?'} · RPM ${cnt}개`
      : `RHEL ${targetRv || '?'}`;
  } else if (cfgPaths.length > 0) {
    preview = cfgPaths.slice(0, 2).join(', ') + (cfgPaths.length > 2 ? ` 외 ${cfgPaths.length - 2}개` : '');
  } else if (services.length > 0) {
    preview = `${spec.service_op || 'action'}: ${services.slice(0, 3).join(', ')}`;
  } else if (kind === 'agent_self_update' && spec.agent_update) {
    const au = spec.agent_update;
    const ver = au.version ? `v${au.version}` : (au.filename || 'scanner');
    const sha = au.sha256 ? ` (${String(au.sha256).slice(0, 10)})` : '';
    preview = `${ver}${sha}`;
  }

  const tipLines = [`작업: ${headline} (${kind})`];
  if (targetRv) tipLines.push(`목표 RHEL 버전: ${targetRv}`);
  const pkgLine = formatTooltipList('요청 패키지', pkgs, 40);
  if (pkgLine) tipLines.push(pkgLine);
  const nevraLine = formatTooltipList('실제 적용 RPM', nevras, 30);
  if (nevraLine) tipLines.push(nevraLine);
  const repoLine = formatTooltipList('사용 리포지토리', repos, 20);
  if (repoLine) tipLines.push(repoLine);
  const cfgLine = formatTooltipList('설정 파일', cfgPaths, 20);
  if (cfgLine) tipLines.push(cfgLine);
  const svcLine = formatTooltipList('대상 서비스', services, 20);
  if (svcLine) tipLines.push(svcLine);
  if (spec.agent_update) {
    const au = spec.agent_update;
    tipLines.push(`대상 에이전트 바이너리: ${au.filename || '-'} (${au.version || '-'}, sha256=${String(au.sha256 || '').slice(0, 12)}...)`);
  }
  if (job?.reason) tipLines.push(`사유: ${job.reason}`);

  return { headline, preview, tooltip: tipLines.join('\n') };
}

function formatUnixLocalTime(sec) {
  const n = Number(sec || 0);
  if (!n || !Number.isFinite(n)) return '-';
  const d = new Date(n * 1000);
  const pad = v => String(v).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function formatDurationSecs(secs) {
  const s = Math.max(0, Math.round(Number(secs || 0)));
  if (s < 60) return `${s}초`;
  const m = Math.floor(s / 60);
  const r = s % 60;
  if (m < 60) return r > 0 ? `${m}분 ${r}초` : `${m}분`;
  const h = Math.floor(m / 60);
  return `${h}시간 ${m % 60}분`;
}

function formatNodeJobTiming(job) {
  const created = Number(job?.created_at || 0);
  const started = Number(job?.started_at || 0);
  const finished = Number(job?.finished_at || 0);
  const status = String(job?.status || '');
  const terminal = ['completed', 'failed', 'rejected', 'rolled_back'].includes(status);
  const mainTime = formatUnixLocalTime(created || started || finished);
  let subText = '';
  if (finished > 0 && (started > 0 || created > 0)) {
    const base = started > 0 ? started : created;
    subText = `소요 ${formatDurationSecs(finished - base)}`;
  } else if (!terminal && (started > 0 || created > 0)) {
    const nowSec = Math.floor(Date.now() / 1000);
    const base = started > 0 ? started : created;
    subText = `진행 중 (${formatDurationSecs(Math.max(0, nowSec - base))})`;
  } else if (terminal) {
    subText = '완료';
  }
  const tipLines = [];
  if (created > 0) tipLines.push(`요청 시각: ${formatUnixLocalTime(created)}`);
  if (started > 0) tipLines.push(`실행 시작: ${formatUnixLocalTime(started)}`);
  if (finished > 0) tipLines.push(`완료 시각: ${formatUnixLocalTime(finished)}`);
  return { mainTime, subText, tooltip: tipLines.join('\n') };
}

function buildNodeJobLogContent(job, logs, opts = {}) {
  const isModal = Boolean(opts.isModal);
  const srv = describeAgentServer(job.agent_id);
  const spec = parseNodeJobSpec(job);
  const pkgs = Array.isArray(spec.packages) ? spec.packages : [];
  const nevras = Array.isArray(spec.resolved_nevras) ? spec.resolved_nevras : [];
  const timing = formatNodeJobTiming(job);

  const summary = document.createElement('div');
  summary.style.marginBottom = '8px';
  const lines = [
    `Job: ${job.job_id || ''} (${NODE_OPS_ACTION_LABELS[job.action_kind] || job.action_kind || ''}) · 상태: ${job.status || ''}`,
    `대상 서버: ${srv.displayName} (${job.agent_id || ''}) · 실행자: ${job.actor || '-'} · 사유: ${job.reason || '-'}`,
    `요청: ${formatUnixLocalTime(job.created_at)} · 시작: ${formatUnixLocalTime(job.started_at)} · 완료: ${formatUnixLocalTime(job.finished_at)}${timing.subText ? ` (${timing.subText})` : ''}`,
    `전송량: ${formatPlannerBytes(job.bytes_streamed || 0)} (${job.bytes_streamed || 0} bytes) · DNF TX: ${job.tx_id || '—'} · Plan SHA-256: ${String(job.plan_sha256 || '').slice(0, 16)}`
  ];
  if (pkgs.length > 0) {
    lines.push(`대상 패키지 (${pkgs.length}개): ${pkgs.slice(0, 15).join(', ')}${pkgs.length > 15 ? ` 외 ${pkgs.length - 15}개` : ''}`);
  } else if (nevras.length > 0) {
    lines.push(`적용 RPM (${nevras.length}개): ${nevras.slice(0, 10).join(', ')}${nevras.length > 10 ? ` 외 ${nevras.length - 10}개` : ''}`);
  }
  if (job.error_reason) lines.push(`오류/중단 사유: ${job.error_reason}`);
  lines.forEach(text => {
    const row = document.createElement('div');
    row.className = 'mono';
    row.style.fontSize = '11.5px';
    row.textContent = text;
    summary.appendChild(row);
  });

  const pre = document.createElement('pre');
  pre.className = isModal ? 'log-modal-pre' : 'job-log-pre';
  pre.textContent = logs.length > 0
    ? logs.map(l => `[${l.phase || 'run'}/${l.stream || 'event'}] ${l.message || ''}`).join('\n')
    : '(아직 수집된 실행 로그가 없습니다. 에이전트 폴링 주기 내 실행이 시작됩니다.)';

  return { summary, pre };
}

function buildNodeJobExpandRow(job) {
  const jid = job.job_id || '';
  const detail = (state.nodeOpsJobDetails && state.nodeOpsJobDetails[jid]) || null;
  const fullJob = (detail && detail.job) ? detail.job : job;
  const logs = (detail && Array.isArray(detail.logs)) ? detail.logs : [];

  const headLeft = domEl('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' },
    domEl('strong', { className: 'mono', text: `${jid} 실행 로그 · 검증 상세` }),
    domEl('span', { className: 'pill pill-muted', text: `실행자: ${fullJob.actor || '-'}` }),
    detail ? null : domEl('span', { className: 'pill pill-moderate', text: '로그 불러오는 중...' })
  );
  const headBtns = domEl('div', { className: 'toolbar-group' },
    domEl('button', {
      type: 'button',
      className: 'sm primary',
      text: '크게 보기 (모달)',
      dataset: { click: 'openNodeOpsLogModal', args: JSON.stringify([jid]) }
    }),
    domEl('button', {
      type: 'button',
      className: 'sm',
      text: '로그 복사',
      dataset: { click: 'copyNodeOpsJobLog', args: JSON.stringify([jid]) }
    }),
    domEl('button', {
      type: 'button',
      className: 'sm',
      text: '새로고침',
      dataset: { click: 'refreshNodeOpsJobLog', args: JSON.stringify([jid]) }
    }),
    domEl('button', {
      type: 'button',
      className: 'sm',
      text: '접기 ✕',
      dataset: { click: 'inspectNodeOpsJob', args: JSON.stringify([jid]) }
    })
  );

  const { summary, pre } = buildNodeJobLogContent(fullJob, logs, { isModal: false });
  const panel = domEl('div', { className: 'expand-detail-panel' },
    domEl('div', { className: 'expand-detail-head' }, headLeft, headBtns),
    summary,
    pre
  );
  const td = domEl('td', {}, panel);
  td.colSpan = 7;
  return domEl('tr', { className: 'expand-detail-row' }, td);
}

function renderNodeOpsJobs() {
  const tbody = byId('nodeOpsJobsBody');
  if (!tbody) return;
  tbody.textContent = '';
  const q = (byId('nodeOpsFilterInput')?.value || '').trim().toLowerCase();
  const stFilter = (byId('nodeOpsStatusFilter')?.value || '').trim().toLowerCase();
  const items = (state.nodeOpsJobs || []).filter(j => {
    const st = String(j.status || '').toLowerCase();
    if (stFilter === 'running' && ['completed', 'failed', 'rejected', 'rolled_back'].includes(st)) return false;
    if (stFilter === 'completed' && st !== 'completed') return false;
    if (stFilter === 'failed' && !['failed', 'rejected', 'rolled_back'].includes(st)) return false;
    if (!q) return true;
    const srv = describeAgentServer(j.agent_id);
    return [j.job_id, j.batch_id, j.agent_id, srv.displayName, j.actor, j.reason, j.action_kind].join(' ').toLowerCase().includes(q);
  });
  if (items.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 7;
    td.style.textAlign = 'center';
    td.style.color = 'var(--muted)';
    td.style.padding = '18px';
    td.textContent = '등록된 스트림 배포 작업이 없습니다. 위 패널에서 패치나 설치 작업을 실행해 보세요.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  const expandedSet = state.expandedNodeOpsJobIds instanceof Set ? state.expandedNodeOpsJobIds : new Set();
  items.forEach(j => {
    const tr = document.createElement('tr');
    const srv = describeAgentServer(j.agent_id);
    const target = buildNodeJobTargetSummary(j);
    const timing = formatNodeJobTiming(j);
    const isExpanded = expandedSet.has(j.job_id || '');

    const tdId = document.createElement('td');
    const hostTip = [
      srv.tooltip,
      j.batch_id ? `배치 ID: ${j.batch_id}` : '',
      j.actor ? `실행자: ${j.actor}` : '',
      j.reason ? `사유: ${j.reason}` : ''
    ]
      .filter(Boolean)
      .join('\n');
    tdId.title = hostTip;
    const idRow = domEl('div', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;' },
      buildJobLink(j.job_id || ''),
      j.batch_id ? buildBatchLink(j.batch_id) : null
    );
    const srvLine = document.createElement('div');
    srvLine.className = 'has-tip';
    srvLine.style.fontSize = '12px';
    srvLine.style.fontWeight = '600';
    srvLine.title = hostTip;
    srvLine.append(buildHostLink(j.agent_id, srv.displayName), buildHostInfoIcon(j.agent_id));
    const sub = document.createElement('div');
    sub.className = 'mono';
    sub.style.fontSize = '11px';
    sub.style.color = 'var(--muted)';
    sub.textContent = j.agent_id || '';
    tdId.append(idRow, srvLine, sub);

    const tdKind = document.createElement('td');
    tdKind.title = target.tooltip;
    const kindMain = document.createElement('div');
    kindMain.style.fontSize = '12.5px';
    kindMain.style.fontWeight = '600';
    kindMain.textContent = target.headline;
    const kindCode = document.createElement('div');
    kindCode.className = 'mono' + (target.preview ? ' has-tip' : '');
    kindCode.style.fontSize = '11.5px';
    kindCode.style.color = 'var(--muted)';
    kindCode.title = target.tooltip;
    kindCode.textContent = target.preview || (j.action_kind || '');
    tdKind.append(kindMain, kindCode);

    const tdActor = document.createElement('td');
    const actorMain = document.createElement('div');
    actorMain.style.fontSize = '12.5px';
    actorMain.style.fontWeight = '600';
    actorMain.textContent = j.actor || '-';
    const reasonSub = document.createElement('div');
    reasonSub.style.fontSize = '11.5px';
    reasonSub.style.color = 'var(--muted)';
    reasonSub.style.maxWidth = '220px';
    reasonSub.style.overflow = 'hidden';
    reasonSub.style.textOverflow = 'ellipsis';
    reasonSub.style.whiteSpace = 'nowrap';
    reasonSub.title = j.reason || '';
    reasonSub.textContent = j.reason || '-';
    tdActor.append(actorMain, reasonSub);

    const tdTime = document.createElement('td');
    tdTime.title = timing.tooltip;
    const timeMain = document.createElement('div');
    timeMain.className = 'mono';
    timeMain.style.fontSize = '11.5px';
    timeMain.textContent = timing.mainTime;
    const timeSub = document.createElement('div');
    timeSub.style.fontSize = '11px';
    timeSub.style.color = 'var(--muted)';
    timeSub.textContent = timing.subText || '';
    tdTime.append(timeMain, timeSub);

    const tdStatus = document.createElement('td');
    const pill = document.createElement('span');
    const st = String(j.status || 'unknown');
    pill.className = 'pill ' + (st === 'completed' ? 'pill-safe' : (st === 'failed' || st === 'rejected' ? 'pill-critical' : (st === 'rolled_back' ? 'pill-important' : 'pill-moderate')));
    pill.textContent = st;
    if (j.error_reason) pill.title = `오류: ${j.error_reason}`;
    tdStatus.appendChild(pill);

    const tdTx = document.createElement('td');
    tdTx.className = 'mono';
    tdTx.style.fontSize = '11.5px';
    tdTx.textContent = `${formatPlannerBytes(j.bytes_streamed || 0)}${j.tx_id ? ` · tx#${j.tx_id}` : ''}`;

    const tdAct = document.createElement('td');
    const actWrap = domEl('div', { className: 'toolbar-group' });
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = isExpanded ? 'sm primary' : 'sm';
    btn.dataset.click = 'inspectNodeOpsJob';
    btn.dataset.args = JSON.stringify([j.job_id]);
    btn.textContent = isExpanded ? '로그 접기 ▾' : '로그 보기 ▸';
    const modalBtn = document.createElement('button');
    modalBtn.type = 'button';
    modalBtn.className = 'sm';
    modalBtn.dataset.click = 'openNodeOpsLogModal';
    modalBtn.dataset.args = JSON.stringify([j.job_id]);
    modalBtn.title = '큰 모달 창으로 실행 로그 전체 보기';
    modalBtn.textContent = '모달';
    const evBtn = document.createElement('button');
    evBtn.type = 'button';
    evBtn.className = 'sm';
    evBtn.dataset.click = 'downloadJobEvidence';
    evBtn.dataset.args = JSON.stringify([j.job_id, 'csv']);
    evBtn.title = '이 작업의 감사 대응 증적(CSV) 다운로드';
    evBtn.textContent = '증적';
    actWrap.append(btn, modalBtn, evBtn);
    tdAct.appendChild(actWrap);

    tr.append(tdId, tdKind, tdActor, tdTime, tdStatus, tdTx, tdAct);
    tbody.appendChild(tr);
    if (isExpanded) {
      tbody.appendChild(buildNodeJobExpandRow(j));
    }
  });
}

async function fetchNodeOpsJobDetail(jobId) {
  if (!jobId) return null;
  if (!state.nodeOpsJobDetails || typeof state.nodeOpsJobDetails !== 'object') {
    state.nodeOpsJobDetails = {};
  }
  const [jobRes, logsRes] = await Promise.all([
    apiFetch(`/api/v1/node-ops/jobs/${encodeURIComponent(jobId)}`),
    apiFetch(`/api/v1/node-ops/jobs/${encodeURIComponent(jobId)}/logs`)
  ]);
  if (!jobRes || !jobRes.ok) return null;
  const jobData = await jobRes.json().catch(() => ({}));
  const job = jobData.job || jobData;
  const logsData = (logsRes && logsRes.ok) ? await logsRes.json().catch(() => ({})) : {};
  const logs = Array.isArray(logsData.logs) ? logsData.logs : [];
  state.nodeOpsJobDetails[jobId] = { job, logs };
  return state.nodeOpsJobDetails[jobId];
}

function renderNodeOpsModalContent(jobId) {
  const box = byId('nodeOpsLogDetail');
  const titleEl = byId('nodeOpsLogModalTitle');
  const detail = state.nodeOpsJobDetails && state.nodeOpsJobDetails[jobId];
  if (!box) return;
  if (!detail) {
    box.textContent = '작업 상세를 불러오지 못했습니다.';
    return;
  }
  if (titleEl) {
    const srv = describeAgentServer(detail.job.agent_id);
    titleEl.textContent = `${jobId} · ${srv.displayName} 실행 로그 & 검증`;
  }
  box.textContent = '';
  const { summary, pre } = buildNodeJobLogContent(detail.job, detail.logs, { isModal: true });
  box.append(summary, pre);
}

async function inspectNodeOpsJob(jobId) {
  if (!jobId) return;
  if (!(state.expandedNodeOpsJobIds instanceof Set)) {
    state.expandedNodeOpsJobIds = new Set();
  }
  if (state.expandedNodeOpsJobIds.has(jobId)) {
    state.expandedNodeOpsJobIds.delete(jobId);
    renderNodeOpsJobs();
    return;
  }
  state.selectedNodeOpsJobId = jobId;
  state.expandedNodeOpsJobIds.add(jobId);
  renderNodeOpsJobs();
  const detail = await fetchNodeOpsJobDetail(jobId);
  renderNodeOpsJobs();
  if (detail) {
    renderNodeOpsModalContent(jobId);
  }
}

async function refreshNodeOpsJobLog(jobId) {
  if (!jobId) return;
  await fetchNodeOpsJobDetail(jobId);
  renderNodeOpsJobs();
  if (state.nodeOpsModalJobId === jobId) {
    renderNodeOpsModalContent(jobId);
  }
}

async function openNodeOpsLogModal(jobId) {
  if (!jobId) return;
  state.selectedNodeOpsJobId = jobId;
  state.nodeOpsModalJobId = jobId;
  const modal = byId('nodeOpsLogModal');
  if (modal) modal.hidden = false;
  const box = byId('nodeOpsLogDetail');
  if (box && !(state.nodeOpsJobDetails && state.nodeOpsJobDetails[jobId])) {
    box.textContent = '실행 로그를 불러오는 중...';
  }
  await fetchNodeOpsJobDetail(jobId);
  renderNodeOpsModalContent(jobId);
  if (state.expandedNodeOpsJobIds instanceof Set && state.expandedNodeOpsJobIds.has(jobId)) {
    renderNodeOpsJobs();
  }
}

function closeNodeOpsLogModal() {
  state.nodeOpsModalJobId = null;
  const modal = byId('nodeOpsLogModal');
  if (modal) modal.hidden = true;
}

function onNodeOpsLogModalBackdrop(e) {
  const modal = byId('nodeOpsLogModal');
  if (modal && e && e.target === modal) {
    closeNodeOpsLogModal();
  }
}

async function copyNodeOpsJobLog(jobId) {
  const detail = state.nodeOpsJobDetails && state.nodeOpsJobDetails[jobId];
  if (!detail) {
    notify('복사할 로그가 없습니다.');
    return;
  }
  const text = (detail.logs || [])
    .map(l => `[${l.phase || 'run'}/${l.stream || 'event'}] ${l.message || ''}`)
    .join('\n');
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text || '(로그 없음)');
      notify(`${jobId} 실행 로그를 클립보드에 복사했습니다.`);
    } else {
      notify('브라우저 클립보드 복사가 지원되지 않습니다.');
    }
  } catch {
    notify('로그 복사에 실패했습니다.');
  }
}

async function copyNodeOpsModalLog() {
  if (state.nodeOpsModalJobId) {
    await copyNodeOpsJobLog(state.nodeOpsModalJobId);
  }
}

// --- 통합 배치 버킷 (Unified Patch Bucket), 전사 새 업그레이드(Scenario 3), 배치 묶음/분할 조회, 감사 증적 ---
const SCENARIO_LABELS = {
  fleet_cve: '전사 보안(CVE) 일괄',
  single_vuln: '개별 호스트 보안',
  upgrade_check: '전사 새 업그레이드',
  pkg_ops: '패키지 · 배포판 관리',
  agent_update: '에이전트 바이너리 배포',
  batch_ops: '일괄 배치 작업'
};

function ensurePatchBucket() {
  if (!state.patchBucket || !Array.isArray(state.patchBucket.entries)) {
    state.patchBucket = { entries: [], previews: {} };
  }
  return state.patchBucket;
}

function groupPatchBucket() {
  const bucket = ensurePatchBucket();
  const map = new Map();
  for (const e of bucket.entries) {
    const key = `${e.agent_id}::${e.action_kind || 'pkg_upgrade'}`;
    if (!map.has(key)) {
      const agt = (state.agents || []).find(a => a.agent_id === e.agent_id);
      map.set(key, {
        key,
        agent_id: e.agent_id,
        hostname: e.hostname || agt?.hostname || e.agent_id,
        os_version: e.os_version || agt?.os_version || '',
        action_kind: e.action_kind || 'pkg_upgrade',
        packages: [],
        repos: new Set(),
        cves: new Set(),
        sources: new Set()
      });
    }
    const g = map.get(key);
    if (e.package_name && !g.packages.includes(e.package_name)) g.packages.push(e.package_name);
    (e.repos || []).forEach(r => { if (r) g.repos.add(r); });
    (e.cves || []).forEach(c => { if (c) g.cves.add(c); });
    if (e.source) g.sources.add(e.source);
  }
  return [...map.values()].map(g => ({
    ...g,
    repos: [...g.repos],
    cves: [...g.cves],
    sources: [...g.sources]
  }));
}

function updateGlobalBucketBadge() {
  const bucket = ensurePatchBucket();
  const groups = groupPatchBucket();
  const totalPkgs = bucket.entries.length;
  const badge = byId('globalBucketBadge');
  if (badge) {
    badge.textContent = totalPkgs > 0 ? `${groups.length}대 · ${totalPkgs}개` : '0';
    badge.className = totalPkgs > 0 ? 'pill pill-dep' : 'pill pill-muted';
  }
  const modalBadge = byId('patchBucketModalBadge');
  if (modalBadge) {
    modalBadge.textContent = totalPkgs > 0 ? `서버 ${groups.length}대 · 패키지 ${totalPkgs}개` : '비어 있음';
    modalBadge.className = totalPkgs > 0 ? 'pill pill-dep' : 'pill pill-muted';
  }
}

function addItemsToPatchBucket(items, openModal = false) {
  const bucket = ensurePatchBucket();
  let added = 0;
  for (const it of (items || [])) {
    const aid = String(it?.agent_id || '').trim();
    const pkg = String(it?.package_name || '').trim();
    const act = String(it?.action_kind || 'pkg_upgrade').trim();
    if (!aid || !pkg) continue;
    const dup = bucket.entries.find(e => e.agent_id === aid && e.package_name === pkg && e.action_kind === act);
    if (dup) {
      const cveSet = new Set([...(dup.cves || []), ...(it.cves || [])]);
      dup.cves = [...cveSet];
      const repoSet = new Set([...(dup.repos || []), ...(it.repos || [])]);
      dup.repos = [...repoSet];
    } else {
      bucket.entries.push({
        agent_id: aid,
        hostname: it.hostname || '',
        os_version: it.os_version || '',
        action_kind: act,
        package_name: pkg,
        repos: Array.isArray(it.repos) ? it.repos.filter(Boolean) : [],
        cves: Array.isArray(it.cves) ? it.cves.filter(Boolean) : [],
        source: it.source || 'manual'
      });
      added++;
    }
    delete bucket.previews[`${aid}::${act}`];
  }
  updateGlobalBucketBadge();
  renderPatchBucketModal();
  if (openModal) openPatchBucketModal();
  return added;
}

function addVulnSelectedToBucket() {
  const summary = state.summary;
  if (!summary) {
    notify('먼저 호스트를 선택하세요.');
    return;
  }
  const pkgs = [...(state.selectedPkgs || [])];
  if (pkgs.length === 0) {
    notify('취약점 표에서 버킷에 담을 패키지를 먼저 선택하세요.');
    return;
  }
  const agt = (state.agents || []).find(a => a.agent_id === summary.agent_id || a.hostname === summary.hostname);
  if (!agt) {
    notify('등록된 에이전트 호스트만 배치 버킷으로 실행할 수 있습니다.');
    return;
  }
  const findings = Array.isArray(summary.findings) ? summary.findings : [];
  const items = pkgs.map(p => {
    const cves = [...new Set(findings.filter(f => f.package_name === p).flatMap(f => f.cves || []))];
    return {
      agent_id: agt.agent_id,
      hostname: agt.hostname,
      os_version: agt.os_version || summary.os_version || '',
      action_kind: 'pkg_upgrade',
      package_name: p,
      cves,
      source: '호스트 취약점 판정'
    };
  });
  const added = addItemsToPatchBucket(items, true);
  notify(`${agt.hostname}의 ${pkgs.length}개 패키지(신규 ${added}개)를 통합 배치 버킷에 담았습니다.`);
}

function openPatchBucketModal() {
  const modal = byId('patchBucketModal');
  if (modal) modal.hidden = false;
  renderPatchBucketModal();
}

function closePatchBucketModal() {
  const modal = byId('patchBucketModal');
  if (modal) modal.hidden = true;
}

function onPatchBucketBackdrop(e) {
  const modal = byId('patchBucketModal');
  if (modal && e && e.target === modal) closePatchBucketModal();
}

function removePatchBucketPkg(agentId, actionKind, pkgName) {
  const bucket = ensurePatchBucket();
  bucket.entries = bucket.entries.filter(
    e => !(e.agent_id === agentId && e.action_kind === actionKind && e.package_name === pkgName)
  );
  delete bucket.previews[`${agentId}::${actionKind}`];
  updateGlobalBucketBadge();
  renderPatchBucketModal();
}

function removePatchBucketGroup(agentId, actionKind) {
  const bucket = ensurePatchBucket();
  bucket.entries = bucket.entries.filter(e => !(e.agent_id === agentId && e.action_kind === actionKind));
  delete bucket.previews[`${agentId}::${actionKind}`];
  updateGlobalBucketBadge();
  renderPatchBucketModal();
}

function clearPatchBucket() {
  state.patchBucket = { entries: [], previews: {} };
  updateGlobalBucketBadge();
  renderPatchBucketModal();
}

function renderPatchBucketModal() {
  updateGlobalBucketBadge();
  const tbody = byId('patchBucketBody');
  const prevBtn = byId('patchBucketPreviewBtn');
  const execBtn = byId('patchBucketExecuteBtn');
  const groups = groupPatchBucket();
  if (prevBtn) prevBtn.disabled = groups.length === 0;
  if (execBtn) {
    execBtn.disabled = groups.length === 0;
    execBtn.textContent = groups.length > 0 ? `배치 작업 실행 (${groups.length}대)` : '배치 작업 실행';
  }
  if (!tbody) return;
  if (groups.length === 0) {
    const tr = domEl('tr');
    const td = domEl('td', { text: '버킷이 비어 있습니다. 호스트 취약점 판정, 전사 새 업그레이드, 패키지 관리에서 작업을 담아 보세요.' });
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    return;
  }
  const previews = ensurePatchBucket().previews;
  const rows = groups.map(g => {
    const tr = domEl('tr');
    const tdHost = domEl('td', {},
      buildHostLink(g.agent_id, g.hostname),
      buildHostInfoIcon(g.agent_id),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `RHEL ${g.os_version || '?'} · ${g.agent_id}` })
    );
    const tdAct = domEl('td', {},
      domEl('span', { className: 'pill pill-dep', text: NODE_OPS_ACTION_LABELS[g.action_kind] || g.action_kind })
    );
    const chips = domEl('div', { className: 'chip-list' });
    g.packages.forEach(pkg => {
      const chip = domEl('span', { className: 'chip chip-removable' },
        buildPkgLink(pkg, g.agent_id),
        domEl('button', {
          type: 'button',
          className: 'chip-remove-btn',
          title: `${pkg} 제외`,
          text: '×',
          dataset: { click: 'removePatchBucketPkg', args: JSON.stringify([g.agent_id, g.action_kind, pkg]) }
        })
      );
      chips.appendChild(chip);
    });
    const tdPkgs = domEl('td', {}, chips);
    const tdSrc = domEl('td', {},
      g.cves.length > 0
        ? domEl('span', { className: 'pill pill-important', text: `CVE ${g.cves.length}건` })
        : domEl('span', { className: 'pill pill-muted', text: '일반 업데이트/설치' }),
      domEl('div', { style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: g.sources.join(', ') })
    );
    const pv = previews[g.key];
    const tdPv = domEl('td');
    if (pv && pv.error) {
      tdPv.appendChild(domEl('span', { className: 'pill pill-critical', text: pv.error }));
    } else if (pv) {
      const resCnt = Array.isArray(pv.total_resolves_cves) ? pv.total_resolves_cves.length : 0;
      tdPv.appendChild(domEl('span', {
        className: pv.gpg_ok === false ? 'pill pill-critical' : 'pill pill-safe',
        text: `총 ${pv.total_packages || 0}개 (의존성 +${pv.dependency_count || 0}) · ${formatPlannerBytes(pv.total_bytes || 0)}`
      }));
      if (resCnt > 0) {
        tdPv.appendChild(domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: `예상 CVE ${resCnt}건 해소` }));
      }
    } else {
      tdPv.appendChild(domEl('span', { style: 'font-size:11.5px;color:var(--muted);', text: '미리보기 전' }));
    }
    const tdRm = domEl('td', {},
      domEl('button', {
        type: 'button',
        className: 'sm danger',
        text: '제외',
        dataset: { click: 'removePatchBucketGroup', args: JSON.stringify([g.agent_id, g.action_kind]) }
      })
    );
    tr.append(tdHost, tdAct, tdPkgs, tdSrc, tdPv, tdRm);
    return tr;
  });
  tbody.replaceChildren(...rows);
}

async function previewPatchBucket() {
  const groups = groupPatchBucket();
  const st = byId('patchBucketStatus');
  if (groups.length === 0) return;
  if (st) st.textContent = `서버 ${groups.length}대의 의존성 · 용량 · CVE 해소를 시뮬레이션 중...`;
  const bucket = ensurePatchBucket();
  await Promise.all(groups.map(async g => {
    const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/agents/${encodeURIComponent(g.agent_id)}/plan-preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action_kind: g.action_kind, repos: g.repos, packages: g.packages })
    });
    if (!res) return;
    const data = await res.json().catch(() => ({}));
    bucket.previews[g.key] = res.ok ? data : { error: data.error || `HTTP ${res.status}` };
  }));
  if (st) st.textContent = `서버 ${groups.length}대 미리보기 완료. 확인 후 '배치 작업 실행'을 누르세요.`;
  renderPatchBucketModal();
}

async function executePatchBucket() {
  const allGroups = groupPatchBucket();
  if (allGroups.length === 0) return;
  const rolloutMode = byId('patchBucketRolloutMode')?.value || 'parallel';
  const groups = (rolloutMode === 'canary' && allGroups.length > 1) ? [allGroups[0]] : allGroups;
  const title = (byId('patchBucketTitle')?.value || '').trim() || `통합 배치 패치 (${groups.length}대)`;
  const reason = (byId('patchBucketReason')?.value || '').trim() || title;
  const st = byId('patchBucketStatus');
  if (st) st.textContent = `배치 작업 등록 중 (${groups.length}대)...`;

  const targets = groups.map(g => ({
    agent_id: g.agent_id,
    action_kind: g.action_kind,
    repos: g.repos,
    packages: g.packages,
    reason
  }));
  const res = await maintenanceFetch('superadmin', '/api/v1/node-ops/batch-jobs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      batch_title: title,
      batch_reason: reason,
      scenario: groups.some(g => g.sources.includes('전사 새 업그레이드')) ? 'upgrade_check' : 'single_vuln',
      rollout_mode: rolloutMode === 'canary' ? 'canary' : (groups.length === 1 ? 'single' : 'parallel'),
      auto_match_os_repos: true,
      targets
    })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = '배치 실행 실패: ' + (out.error || res.status);
    if (st) st.textContent = msg;
    notify(msg);
    return;
  }
  const doneKeys = new Set(groups.map(g => g.key));
  const bucket = ensurePatchBucket();
  bucket.entries = bucket.entries.filter(e => !doneKeys.has(`${e.agent_id}::${e.action_kind || 'pkg_upgrade'}`));
  doneKeys.forEach(k => delete bucket.previews[k]);
  updateGlobalBucketBadge();
  renderPatchBucketModal();
  const bid = out.batch_id || '';
  notify(`배치 ${bid} 등록 완료 (${out.succeeded || 0}/${out.total || 0}대 성공). 패치 배포 · 이력에서 통합 진행 현황을 확인하세요.`);
  if (bucket.entries.length === 0) closePatchBucketModal();
  if (bid) {
    state.rolloutViewMode = 'batches';
  }
  await switchTab('rollout');
}

// --- Scenario 3: Fleet Updates Explorer ---
async function loadFleetUpdates() {
  const sumEl = byId('fleetUpdatesSummary');
  const wrap = byId('fleetUpdatesTableWrap');
  if (sumEl) sumEl.textContent = '전사 호스트의 저장소 대비 업데이트 가능 패키지를 조회하는 중...';
  const res = await maintenanceFetch('superadmin', '/api/v1/node-ops/fleet-updates');
  if (!res || !res.ok) {
    if (sumEl) sumEl.textContent = '전사 업데이트 현황 조회 권한을 확인하세요.';
    return;
  }
  const data = await res.json().catch(() => ({}));
  state.fleetUpdates = data;
  if (sumEl) {
    sumEl.textContent = `전체 ${Number(data.hosts_total || 0)}대 중 업데이트 가능 ${Number(data.hosts_with_updates || 0)}대 · 총 ${Number(data.total_updatable_packages || 0)}개 패키지 (보안 ${Number(data.total_security_updatable || 0)}개 · 일반 ${Math.max(0, Number(data.total_updatable_packages || 0) - Number(data.total_security_updatable || 0))}개)`;
  }
  if (wrap) wrap.hidden = false;
  renderFleetUpdates();
}

function toggleFleetUpdatesHost(agentId) {
  if (!(state.expandedFleetUpdatesHosts instanceof Set)) state.expandedFleetUpdatesHosts = new Set();
  if (state.expandedFleetUpdatesHosts.has(agentId)) state.expandedFleetUpdatesHosts.delete(agentId);
  else state.expandedFleetUpdatesHosts.add(agentId);
  renderFleetUpdates();
}

function renderFleetUpdates() {
  const tbody = byId('fleetUpdatesBody');
  if (!tbody) return;
  const hosts = (state.fleetUpdates && Array.isArray(state.fleetUpdates.hosts)) ? state.fleetUpdates.hosts : [];
  if (hosts.length === 0) {
    const tr = domEl('tr');
    const td = domEl('td', { text: '조회된 활성 호스트가 없습니다.' });
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    return;
  }
  const expSet = state.expandedFleetUpdatesHosts instanceof Set ? state.expandedFleetUpdatesHosts : new Set();
  const rows = [];
  hosts.forEach(h => {
    const isExp = expSet.has(h.agent_id);
    const tr = domEl('tr');
    tr.append(
      domEl('td', {},
        buildHostLink(h.agent_id, h.hostname || h.agent_id),
        buildHostInfoIcon(h.agent_id),
        domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `RHEL ${h.os_version || '?'} (${h.arch || 'x86_64'})` })
      ),
      domEl('td', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: (h.checked_repos || []).join(', ') || '-' }),
      domEl('td', {},
        h.security_updatable_count > 0
          ? domEl('span', { className: 'pill pill-important', text: `보안 ${h.security_updatable_count}개` })
          : domEl('span', { className: 'pill pill-safe', text: '보안 0개' })
      ),
      domEl('td', {},
        h.bugfix_updatable_count > 0
          ? domEl('span', { className: 'pill pill-dep', text: `일반 ${h.bugfix_updatable_count}개` })
          : domEl('span', { className: 'pill pill-muted', text: '최신' })
      ),
      domEl('td', {}, domEl('div', { className: 'toolbar-group' },
        h.updatable_count > 0 ? domEl('button', {
          type: 'button',
          className: isExp ? 'sm primary' : 'sm',
          text: isExp ? '목록 접기 ▾' : `패키지 ${h.updatable_count}개 보기 ▸`,
          dataset: { click: 'toggleFleetUpdatesHost', args: JSON.stringify([h.agent_id]) }
        }) : domEl('span', { className: 'pill pill-muted', text: '최신 상태' }),
        h.updatable_count > 0 ? domEl('button', {
          type: 'button',
          className: 'sm primary',
          text: '+ 버킷 담기',
          dataset: { click: 'addSingleHostUpdatesToBucket', args: JSON.stringify([h.agent_id]) }
        }) : null
      ))
    );
    rows.push(tr);
    if (isExp && Array.isArray(h.packages) && h.packages.length > 0) {
      const subBody = domEl('tbody');
      h.packages.slice(0, 80).forEach(p => {
        subBody.appendChild(domEl('tr', {},
          domEl('td', {}, buildPkgLink(p.name, h.agent_id)),
          domEl('td', { className: 'mono', text: `${p.installed_evr} → ${p.available_evr}` }),
          domEl('td', { className: 'mono', text: p.repo || '' }),
          domEl('td', {},
            p.cve_count > 0
              ? domEl('span', { className: p.has_kev ? 'pill pill-kev' : 'pill pill-important', text: `CVE ${p.cve_count}건${p.has_kev ? ' · KEV' : ''}` })
              : domEl('span', { className: 'pill pill-muted', text: '버그픽스' })
          )
        ));
      });
      const subTbl = domEl('table', {},
        domEl('thead', {}, domEl('tr', {},
          domEl('th', { text: '패키지' }),
          domEl('th', { text: '현재 → 새 버전' }),
          domEl('th', { text: '제공 리포' }),
          domEl('th', { text: '구분' })
        )),
        subBody
      );
      const td = domEl('td', {}, domEl('div', { className: 'expand-detail-panel' }, domEl('div', { className: 'table-scroll' }, subTbl)));
      td.colSpan = 5;
      rows.push(domEl('tr', { className: 'expand-detail-row' }, td));
    }
  });
  tbody.replaceChildren(...rows);
}

function addSingleHostUpdatesToBucket(agentId) {
  const hosts = (state.fleetUpdates && Array.isArray(state.fleetUpdates.hosts)) ? state.fleetUpdates.hosts : [];
  const h = hosts.find(x => x.agent_id === agentId);
  if (!h || !Array.isArray(h.packages) || h.packages.length === 0) return;
  const items = h.packages.map(p => ({
    agent_id: h.agent_id,
    hostname: h.hostname,
    os_version: h.os_version,
    action_kind: 'pkg_upgrade',
    package_name: p.name,
    repos: h.checked_repos || [],
    cves: p.cve_count > 0 ? [`CVE(${p.cve_count})`] : [],
    source: '전사 새 업그레이드'
  }));
  addItemsToPatchBucket(items, true);
  notify(`${h.hostname}의 업데이트 가능 패키지 ${items.length}개를 통합 배치 버킷에 담았습니다.`);
}

function addFleetUpdatesToBucket(mode = 'security') {
  const hosts = (state.fleetUpdates && Array.isArray(state.fleetUpdates.hosts)) ? state.fleetUpdates.hosts : [];
  const items = [];
  for (const h of hosts) {
    for (const p of (h.packages || [])) {
      if (mode === 'security' && Number(p.cve_count || 0) === 0) continue;
      items.push({
        agent_id: h.agent_id,
        hostname: h.hostname,
        os_version: h.os_version,
        action_kind: 'pkg_upgrade',
        package_name: p.name,
        repos: h.checked_repos || [],
        cves: p.cve_count > 0 ? [`CVE(${p.cve_count})`] : [],
        source: '전사 새 업그레이드'
      });
    }
  }
  if (items.length === 0) {
    notify(mode === 'security' ? '업데이트 가능한 보안 패키지가 없습니다.' : '업데이트 가능한 패키지가 없습니다.');
    return;
  }
  addItemsToPatchBucket(items, true);
  notify(`전사 ${mode === 'security' ? '보안 ' : ''}업데이트 ${items.length}건을 통합 배치 버킷에 담았습니다.`);
}

// --- Step 5: Rollout Batch-Grouped vs Split-Job View + Retry + Audit Evidence ---
function setRolloutViewMode(mode) {
  state.rolloutViewMode = mode === 'jobs' ? 'jobs' : 'batches';
  renderRolloutHistory();
}

function renderRolloutHistory() {
  const mode = state.rolloutViewMode || 'batches';
  const batchWrap = byId('nodeOpsBatchesTableWrap');
  const jobsWrap = byId('nodeOpsJobsTableWrap');
  const bBtn = byId('rolloutViewBatchesBtn');
  const jBtn = byId('rolloutViewJobsBtn');
  const hasBatches = Array.isArray(state.nodeOpsBatches) && state.nodeOpsBatches.length > 0;
  const effectiveMode = (mode === 'batches' && hasBatches) ? 'batches' : (mode === 'batches' && !hasBatches && (state.nodeOpsJobs || []).length > 0 ? 'jobs' : mode);
  if (batchWrap) batchWrap.hidden = effectiveMode !== 'batches';
  if (jobsWrap) jobsWrap.hidden = effectiveMode !== 'jobs';
  if (bBtn) bBtn.className = effectiveMode === 'batches' ? 'sm primary' : 'sm';
  if (jBtn) jBtn.className = effectiveMode === 'jobs' ? 'sm primary' : 'sm';
  renderNodeOpsBatches();
  renderNodeOpsJobs();
}

function toggleBatchSplitView(batchId) {
  if (!(state.expandedBatchIds instanceof Set)) state.expandedBatchIds = new Set();
  if (state.expandedBatchIds.has(batchId)) state.expandedBatchIds.delete(batchId);
  else state.expandedBatchIds.add(batchId);
  renderNodeOpsBatches();
}

function renderNodeOpsBatches() {
  const tbody = byId('nodeOpsBatchesBody');
  if (!tbody) return;
  const q = (byId('nodeOpsFilterInput')?.value || '').trim().toLowerCase();
  const stFilter = (byId('nodeOpsStatusFilter')?.value || '').trim().toLowerCase();
  const batches = (state.nodeOpsBatches || []).filter(b => {
    if (stFilter === 'running' && b.status !== 'running' && b.status !== 'queued') return false;
    if (stFilter === 'completed' && b.status !== 'completed') return false;
    if (stFilter === 'failed' && b.status !== 'failed' && b.status !== 'partial') return false;
    if (!q) return true;
    return [b.batch_id, b.title, b.scenario, b.actor, b.reason, ...(b.job_ids || [])].join(' ').toLowerCase().includes(q);
  });
  if (batches.length === 0) {
    tbody.textContent = '';
    const tr = domEl('tr');
    const td = domEl('td', { text: '등록된 배치 작업이 없습니다. 버킷이나 보안 화면에서 패치를 실행하면 여기에 배치 단위로 기록됩니다.' });
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  const expSet = state.expandedBatchIds instanceof Set ? state.expandedBatchIds : new Set();
  const allJobs = state.nodeOpsJobs || [];
  const rows = [];
  batches.forEach(b => {
    const isExp = expSet.has(b.batch_id);
    const childJobs = allJobs.filter(j => j.batch_id === b.batch_id);
    const stCls = b.status === 'completed' ? 'pill-safe'
      : (b.status === 'failed' ? 'pill-critical' : (b.status === 'partial' ? 'pill-important' : 'pill-moderate'));
    const durText = b.duration_secs != null ? `소요 ${formatDurationSecs(b.duration_secs)}` : (b.running > 0 ? '진행 중' : '');

    // Build inline summary of target hosts and packages directly on the batch row
    const uniqueHosts = [];
    const seenHosts = new Set();
    const pkgSet = new Set();
    childJobs.forEach(j => {
      if (j.agent_id && !seenHosts.has(j.agent_id)) {
        seenHosts.add(j.agent_id);
        uniqueHosts.push({ agent_id: j.agent_id, label: describeAgentServer(j.agent_id).displayName });
      }
      const pkgs = Array.isArray(j.spec_json?.packages) ? j.spec_json.packages : [];
      pkgs.forEach(p => { if (p) pkgSet.add(p); });
    });
    const hostSummaryRow = uniqueHosts.length > 0
      ? domEl('div', { style: 'display:flex;gap:4px;flex-wrap:wrap;align-items:center;margin-top:4px;font-size:11px;' },
          domEl('span', { style: 'color:var(--muted);', text: `대상(${uniqueHosts.length}대):` }),
          ...uniqueHosts.slice(0, 5).map(h => domEl('span', { className: 'chip', style: 'padding:0 5px;font-size:10.5px;' }, buildHostLink(h.agent_id, h.label))),
          uniqueHosts.length > 5 ? domEl('span', { style: 'color:var(--muted);', text: `외 ${uniqueHosts.length - 5}대` }) : null
        )
      : null;
    const pkgList = [...pkgSet];
    const pkgSummaryLine = pkgList.length > 0
      ? domEl('div', {
          className: 'mono',
          style: 'font-size:11px;color:var(--muted);margin-top:2px;',
          title: pkgList.join(', '),
          text: `패키지 ${pkgList.length}종: ${pkgList.slice(0, 5).join(', ')}${pkgList.length > 5 ? ` 외 ${pkgList.length - 5}종` : ''}`
        })
      : null;

    const tr = domEl('tr', {},
      domEl('td', {},
        domEl('button', {
          type: 'button',
          className: 'entity-link mono',
          title: '이 배치의 서버별 상세 결과 펼치기/접기',
          text: b.batch_id,
          dataset: { click: 'toggleBatchSplitView', args: JSON.stringify([b.batch_id]) }
        }),
        domEl('span', { className: 'pill pill-muted', style: 'margin-left:6px;font-size:10.5px;', text: SCENARIO_LABELS[b.scenario] || b.scenario || '배치' }),
        domEl('div', { style: 'font-size:12.5px;font-weight:600;margin-top:2px;', text: b.title || b.reason || '-' }),
        hostSummaryRow,
        pkgSummaryLine
      ),
      domEl('td', {},
        domEl('div', { style: 'font-size:12.5px;font-weight:600;', text: b.actor || '-' }),
        domEl('div', { style: 'font-size:11.5px;color:var(--muted);', text: b.reason || '-' })
      ),
      domEl('td', {},
        domEl('div', { className: 'mono', style: 'font-size:11.5px;', text: formatUnixLocalTime(b.created_at) }),
        domEl('div', { style: 'font-size:11px;color:var(--muted);', text: durText })
      ),
      domEl('td', {},
        domEl('span', { className: `pill ${stCls}`, text: `${b.status} (${b.completed}/${b.total} 완료${b.failed > 0 ? ` · 실패 ${b.failed}` : ''})` })
      ),
      domEl('td', { className: 'mono', style: 'font-size:11.5px;', text: formatPlannerBytes(b.bytes_streamed || 0) }),
      domEl('td', {}, domEl('div', { className: 'toolbar-group' },
        domEl('button', {
          type: 'button',
          className: 'sm primary',
          text: '통합 로그',
          title: '이 배치에 속한 전체 서버의 실행 로그를 한 화면에서 보기',
          dataset: { click: 'openBatchCombinedLogModal', args: JSON.stringify([b.batch_id]) }
        }),
        domEl('button', {
          type: 'button',
          className: isExp ? 'sm primary' : 'sm',
          text: isExp ? '서버별 상세 접기 ▾' : `서버별 상세 (${childJobs.length || b.total}대) ▸`,
          dataset: { click: 'toggleBatchSplitView', args: JSON.stringify([b.batch_id]) }
        }),
        b.failed > 0 ? domEl('button', {
          type: 'button',
          className: 'sm danger',
          text: `실패 ${b.failed}대 재시도`,
          dataset: { click: 'retryFailedBatch', args: JSON.stringify([b.batch_id]) }
        }) : null,
        domEl('button', {
          type: 'button',
          className: 'sm',
          text: '증적 CSV',
          title: '감사 대응용 배치 증적 보고서(CSV) 다운로드',
          dataset: { click: 'downloadBatchEvidence', args: JSON.stringify([b.batch_id, 'csv']) }
        }),
        domEl('button', {
          type: 'button',
          className: 'sm',
          text: 'JSON',
          title: '감사 대응용 배치 증적 원본(JSON · 로그/서명 포함) 다운로드',
          dataset: { click: 'downloadBatchEvidence', args: JSON.stringify([b.batch_id, 'json']) }
        })
      ))
    );
    rows.push(tr);

    if (isExp) {
      const subBody = domEl('tbody');
      if (childJobs.length === 0) {
        const etr = domEl('tr');
        const etd = domEl('td', { text: '이 배치에 속한 서버별 실행 기록을 불러오는 중이거나 없습니다.' });
        etd.colSpan = 6;
        etr.appendChild(etd);
        subBody.appendChild(etr);
      } else {
        childJobs.forEach(j => {
          const srv = describeAgentServer(j.agent_id);
          const target = buildNodeJobTargetSummary(j);
          const timing = formatNodeJobTiming(j);
          const jCls = j.status === 'completed' ? 'pill-safe' : (j.status === 'failed' || j.status === 'rejected' ? 'pill-critical' : 'pill-moderate');
          subBody.appendChild(domEl('tr', {},
            domEl('td', {}, buildHostLink(j.agent_id, srv.displayName), domEl('div', { style: 'font-size:11px;margin-top:2px;' }, buildJobLink(j.job_id))),
            domEl('td', {}, domEl('div', { style: 'font-weight:600;', text: target.headline }), domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: target.preview || j.action_kind })),
            domEl('td', { className: 'mono', style: 'font-size:11px;', text: `${timing.mainTime} (${timing.subText || '-'})` }),
            domEl('td', {}, domEl('span', { className: `pill ${jCls}`, text: j.status, title: j.error_reason || '' })),
            domEl('td', { className: 'mono', style: 'font-size:11px;', text: `${formatPlannerBytes(j.bytes_streamed || 0)}${j.tx_id ? ` · tx#${j.tx_id}` : ''}` }),
            domEl('td', {}, domEl('div', { className: 'toolbar-group' },
              domEl('button', { type: 'button', className: 'sm primary', text: '서버 로그', dataset: { click: 'openNodeOpsLogModal', args: JSON.stringify([j.job_id]) } }),
              domEl('button', { type: 'button', className: 'sm', text: '증적 CSV', dataset: { click: 'downloadJobEvidence', args: JSON.stringify([j.job_id, 'csv']) } })
            ))
          ));
        });
      }
      const subTbl = domEl('table', {},
        domEl('thead', {}, domEl('tr', {},
          domEl('th', { text: '대상 서버 / Job ID' }),
          domEl('th', { text: '작업 / 패키지' }),
          domEl('th', { text: '시각 / 소요' }),
          domEl('th', { text: '상태' }),
          domEl('th', { text: '전송량 / TX' }),
          domEl('th', { text: '로그 · 증적' })
        )),
        subBody
      );
      const td = domEl('td', {}, domEl('div', { className: 'expand-detail-panel' }, domEl('div', { className: 'table-scroll' }, subTbl)));
      td.colSpan = 6;
      rows.push(domEl('tr', { className: 'expand-detail-row' }, td));
    }
  });
  tbody.textContent = '';
  rows.forEach(r => tbody.appendChild(r));
}

async function openBatchCombinedLogModal(batchId) {
  const modal = byId('nodeOpsLogModal');
  const titleEl = byId('nodeOpsLogModalTitle');
  const metaEl = byId('nodeOpsLogModalMeta');
  const boxEl = byId('nodeOpsLogModalBox');
  state.nodeOpsModalJobId = batchId;
  if (titleEl) titleEl.textContent = `${batchId} 배치 통합 실행 로그`;
  if (metaEl) metaEl.textContent = '배치 내 전체 서버의 실행 로그를 불러오는 중...';
  if (boxEl) boxEl.textContent = '로딩 중...';
  if (modal) modal.hidden = false;

  const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/batches/${encodeURIComponent(batchId)}/evidence?format=json`);
  if (!res || !res.ok) {
    if (boxEl) boxEl.textContent = '배치 통합 로그를 불러오지 못했습니다.';
    return;
  }
  const ev = await res.json().catch(() => ({}));
  const b = ev.batch || {};
  const jobs = Array.isArray(ev.jobs) ? ev.jobs : [];
  const okCnt = jobs.filter(x => (x.job?.status || x.status) === 'completed').length;
  const failCnt = jobs.filter(x => ['failed', 'rejected', 'rolled_back'].includes(String(x.job?.status || x.status || ''))).length;
  if (metaEl) {
    metaEl.textContent = `제목: ${b.title || '-'} · 실행자: ${b.actor || '-'} · 총 ${jobs.length}대 (완료 ${okCnt} · 실패 ${failCnt}) · 요청 시각: ${formatUnixLocalTime(b.created_at)}`;
  }
  const sections = jobs.map(entry => {
    const j = entry.job || entry;
    const logs = Array.isArray(entry.logs) ? entry.logs : [];
    const srv = describeAgentServer(j.agent_id);
    const header = `==================== [${srv.displayName}] (${j.job_id} · ${j.status}${j.tx_id ? ` · tx#${j.tx_id}` : ''}) ====================`;
    const body = logs.length > 0
      ? logs.map(l => `[${l.phase}/${l.stream}] ${l.message}`).join('\n')
      : (j.error_reason ? `[error] ${j.error_reason}` : '(기록된 실행 로그가 아직 없습니다)');
    return `${header}\n${body}`;
  });
  if (boxEl) boxEl.textContent = sections.length > 0 ? sections.join('\n\n') : '(이 배치에 기록된 작업이 없습니다)';
}

async function retryFailedBatch(batchId) {
  const res = await maintenanceFetch('superadmin', `/api/v1/node-ops/batches/${encodeURIComponent(batchId)}/retry-failed`, { method: 'POST' });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify('실패 재시도 오류: ' + (out.error || res.status));
    return;
  }
  notify(`재시도 배치 ${out.batch_id || ''} 생성됨 (${out.retried || 0}대 재실행).`);
  if (out.batch_id) {
    if (!(state.expandedBatchIds instanceof Set)) state.expandedBatchIds = new Set();
    state.expandedBatchIds.add(out.batch_id);
  }
  await loadNodeOpsJobs();
}

async function downloadEvidenceFile(url, fallbackFilename) {
  const res = await maintenanceFetch('superadmin', url);
  if (!res || !res.ok) {
    notify('감사 증적 다운로드에 실패했습니다.');
    return;
  }
  const blob = await res.blob();
  const a = document.createElement('a');
  const objUrl = URL.createObjectURL(blob);
  a.href = objUrl;
  a.download = fallbackFilename;
  document.body?.appendChild?.(a);
  a.click();
  a.remove?.();
  URL.revokeObjectURL(objUrl);
  notify(`감사 증적 파일(${fallbackFilename})을 내려받았습니다.`);
}

async function downloadBatchEvidence(batchId, format = 'csv') {
  const fmt = format === 'json' ? 'json' : 'csv';
  await downloadEvidenceFile(
    `/api/v1/node-ops/batches/${encodeURIComponent(batchId)}/evidence?format=${fmt}`,
    `audit-evidence-${batchId}.${fmt}`
  );
}

async function downloadJobEvidence(jobId, format = 'csv') {
  const fmt = format === 'json' ? 'json' : 'csv';
  await downloadEvidenceFile(
    `/api/v1/node-ops/jobs/${encodeURIComponent(jobId)}/evidence?format=${fmt}`,
    `audit-evidence-${jobId}.${fmt}`
  );
}

async function jumpToBatchFromAudit(batchId) {
  if (!(state.expandedBatchIds instanceof Set)) state.expandedBatchIds = new Set();
  state.expandedBatchIds.add(batchId);
  state.rolloutViewMode = 'batches';
  await switchTab('rollout');
  const inp = byId('nodeOpsFilterInput');
  if (inp) inp.value = batchId;
  renderRolloutHistory();
}

async function jumpToJobFromAudit(jobId) {
  state.rolloutViewMode = 'jobs';
  await switchTab('rollout');
  await openNodeOpsLogModal(jobId);
}

// --- 자동 패치 정책 & 서버 모의 계산 승인 대기열 (W06+W07) ---
const PLANNER_REASON_LABELS = {
  reboot_required: '재부팅',
  kernel_change: '커널 변경',
  gpu_driver_check: 'GPU 호환성',
  service_restart_required: '서비스 재시작',
  package_removal: '패키지 삭제',
  stale_scan: '오래된 스캔',
  core_package: '핵심 패키지'
};

function formatPlannerBytes(bytes) {
  const n = Number(bytes || 0);
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(n / 1024).toFixed(1)} KiB`;
}

function resolveAgentHostLabel(agentId) {
  const agt = (state.agents || []).find(a => a.agent_id === agentId);
  return agt && agt.hostname ? `${agt.hostname} (${agentId})` : (agentId || '');
}

async function loadPatchPlanner() {
  const tbody = byId('plannerProposalsBody');
  if (!tbody) return;
  const statusFilter = (byId('plannerStatusFilter')?.value || '').trim();
  const qs = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : '';
  const [polRes, propRes] = await Promise.all([
    apiFetch('/api/v1/planner/policies'),
    apiFetch('/api/v1/planner/proposals' + qs)
  ]);

  if (polRes && polRes.ok) {
    const pData = await polRes.json().catch(() => null);
    const g = pData && (pData.global || (Array.isArray(pData.policies) ? pData.policies.find(p => p.scope_key === 'global') : null));
    if (g) {
      state.plannerPolicy = g;
      const chk = byId('plannerAutoPatchEnabled');
      if (chk) chk.checked = Boolean(g.auto_patch_enabled);
      const fresh = byId('plannerMaxFreshnessSecs');
      if (fresh && g.max_scan_freshness_secs) fresh.value = String(g.max_scan_freshness_secs);
    }
  }

  if (!propRes || !propRes.ok) {
    const tr = domEl('tr');
    const td = domEl('td', {
      style: 'text-align:center;color:var(--muted);padding:16px;',
      text: '자동 패치 제안 대기열을 조회하려면 관리자 인증이 필요합니다.'
    });
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    return;
  }

  const data = await propRes.json().catch(() => ({}));
  state.plannerProposals = Array.isArray(data.proposals) ? data.proposals : [];
  updateSidebarBadges();
  state.plannerMirrorSig = data.mirror_signature || '';
  const badge = byId('plannerMirrorBadge');
  if (badge) {
    badge.textContent = state.plannerMirrorSig
      ? `미러 서명 ${String(state.plannerMirrorSig).slice(0, 12)}`
      : '미러 메타데이터 없음';
  }
  renderPlannerProposals();
}

async function savePlannerPolicy() {
  const autoPatchEnabled = Boolean(byId('plannerAutoPatchEnabled')?.checked);
  const rawFresh = Number(byId('plannerMaxFreshnessSecs')?.value || 86400);
  if (!Number.isFinite(rawFresh) || rawFresh < 1) {
    notify('스캔 유효 시간(초)은 1 이상의 정수여야 합니다.');
    return;
  }
  const statusEl = byId('plannerEvalStatus');
  const res = await maintenanceFetch('superadmin', '/api/v1/planner/policies/global', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      auto_patch_enabled: autoPatchEnabled,
      max_scan_freshness_secs: Math.floor(rawFresh)
    })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `정책 저장 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  state.plannerPolicy = out;
  if (statusEl) {
    statusEl.textContent = `전역 정책 저장 완료: auto_patch_enabled=${Boolean(out.auto_patch_enabled)}, max_scan_freshness_secs=${out.max_scan_freshness_secs}초`;
  }
  notify('자동 패치 전역 정책이 저장되었습니다.');
  await loadPatchPlanner();
}

async function evaluatePatchPlanner() {
  const statusEl = byId('plannerEvalStatus');
  if (statusEl) statusEl.textContent = 'NAS 미러 기준 서버 모의 계산 실행 중...';
  const res = await maintenanceFetch('superadmin', '/api/v1/planner/evaluate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({})
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `재평가 실행 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  const summary = `서버 모의 계산 완료: 평가 ${out.evaluated_hosts || 0}대 · 제안 ${out.proposals_created || 0}건 · 자동실행 ${out.auto_dispatched_count || 0}건 · 승인대기 ${out.pending_approval_count || 0}건`;
  if (statusEl) statusEl.textContent = summary;
  notify(summary);
  await Promise.all([loadPatchPlanner(), loadNodeOpsJobs()]);
}

async function approvePatchProposal(proposalId) {
  if (!proposalId) return;
  const res = await maintenanceFetch('superadmin', `/api/v1/planner/proposals/${encodeURIComponent(proposalId)}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({})
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(out.error || `승인 실패 (HTTP ${res.status})`);
    return;
  }
  const jobId = out.job_id || (out.proposal && out.proposal.dispatched_job_id) || '';
  if (jobId) state.selectedNodeOpsJobId = jobId;
  notify(`패치 제안 승인 및 서명 스트림 실행됨: ${proposalId} -> ${jobId}`);
  await Promise.all([loadPatchPlanner(), loadNodeOpsJobs()]);
  if (jobId) await inspectNodeOpsJob(jobId);
}

async function rejectPatchProposal(proposalId) {
  if (!proposalId) return;
  const res = await maintenanceFetch('superadmin', `/api/v1/planner/proposals/${encodeURIComponent(proposalId)}/reject`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason: '운영자 콘솔에서 거부됨' })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(out.error || `거부 실패 (HTTP ${res.status})`);
    return;
  }
  notify(`패치 제안 거부됨: ${proposalId}`);
  await loadPatchPlanner();
}

function renderPlannerProposals() {
  const tbody = byId('plannerProposalsBody');
  if (!tbody) return;
  const items = state.plannerProposals || [];
  if (items.length === 0) {
    const tr = domEl('tr');
    const td = domEl('td', {
      style: 'text-align:center;color:var(--muted);padding:18px;',
      text: '표시할 패치 모의 계산 제안이 없습니다.'
    });
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    return;
  }

  const rows = items.map(p => {
    const tr = domEl('tr');
    const srv = describeAgentServer(p.agent_id);
    const hostTip = [srv.tooltip, `제안 ID: ${p.proposal_id || ''}`, `스캔 경과: ${p.scan_age_secs || 0}초`]
      .filter(Boolean)
      .join('\n');

    const tdId = domEl('td', { title: hostTip },
      domEl('strong', { className: 'mono', text: p.proposal_id || '' }),
      domEl('div', { className: 'has-tip', style: 'font-size:12px;font-weight:600;', title: hostTip },
        buildHostLink(p.agent_id, srv.displayName),
        buildHostInfoIcon(p.agent_id)
      ),
      domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `${p.agent_id || ''} · 스캔 경과 ${p.scan_age_secs || 0}초` })
    );

    const isLow = p.risk_tier === 'low_auto';
    const tdTier = domEl('td', {},
      domEl('span', {
        className: 'pill ' + (isLow ? 'pill-safe' : 'pill-critical'),
        text: isLow ? '저위험 자동' : '고위험 승인필요'
      })
    );

    const reasons = Array.isArray(p.risk_reasons) ? p.risk_reasons : [];
    const reasonChips = reasons.length > 0
      ? reasons.map(r => domEl('span', { className: 'chip', text: PLANNER_REASON_LABELS[r] || r }))
      : [domEl('span', { className: 'pill pill-safe', text: '저위험 통과' })];
    let gpuBadge = null;
    if (p.gpu_compat_status === 'incompatible_blocked') {
      gpuBadge = domEl('span', { className: 'pill pill-critical', text: 'GPU 비호환 차단' });
    } else if (p.gpu_compat_status === 'compatible') {
      gpuBadge = domEl('span', { className: 'pill pill-safe', text: 'GPU 호환 확인' });
    }
    const tdReasons = domEl('td', {},
      domEl('div', { className: 'chip-list' }, ...reasonChips, gpuBadge),
      p.gpu_compat_detail
        ? domEl('div', { style: 'font-size:11px;color:var(--muted);margin-top:4px;', text: p.gpu_compat_detail })
        : null
    );

    const svcs = Array.isArray(p.affected_services) ? p.affected_services : [];
    const svcTip = formatTooltipList('영향 서비스', svcs, 40) || '영향 서비스 없음';
    const tdSvcs = domEl('td', { title: svcTip },
      svcs.length > 0
        ? domEl('div', { className: 'chip-list' }, ...svcs.map(s => domEl('span', { className: 'chip mono', text: s })))
        : domEl('span', { style: 'color:var(--muted);', text: '영향 서비스 없음' })
    );

    const pkgs = Array.isArray(p.packages) ? p.packages : [];
    const cves = Array.isArray(p.cve_ids) ? p.cve_ids : [];
    const pkgPreview = pkgs.slice(0, 3).join(', ') + (pkgs.length > 3 ? ` 외 ${pkgs.length - 3}개` : '');
    const cvePreview = cves.slice(0, 3).join(', ') + (cves.length > 3 ? ` 외 ${cves.length - 3}건` : '');
    const pkgTipLines = [
      `대상 서버: ${srv.displayName}`,
      `예상 전송량: ${formatPlannerBytes(p.estimated_bytes)}`,
      formatTooltipList('대상 패키지', pkgs, 60),
      formatTooltipList('관련 CVE', cves, 40)
    ].filter(Boolean);
    const pkgTip = pkgTipLines.join('\n');
    const tdPkgs = domEl('td', { title: pkgTip },
      domEl('div', { className: 'mono has-tip', title: pkgTip, text: `${pkgs.length}개 · ${formatPlannerBytes(p.estimated_bytes)}` }),
      pkgs.length > 0 ? domEl('div', { className: 'mono has-tip', style: 'font-size:11px;color:var(--muted);display:flex;gap:5px;flex-wrap:wrap;', title: pkgTip },
        ...pkgs.slice(0, 3).map(pkg => buildPkgLink(pkg, p.agent_id)),
        pkgs.length > 3 ? domEl('span', { text: `외 ${pkgs.length - 3}개` }) : null
      ) : null,
      cves.length > 0 ? domEl('div', { className: 'mono has-tip', style: 'font-size:11px;color:var(--muted);display:flex;gap:5px;flex-wrap:wrap;', title: pkgTip },
        ...cves.slice(0, 3).map(cid => buildCveLink(cid)),
        cves.length > 3 ? domEl('span', { text: `외 ${cves.length - 3}건` }) : null
      ) : null
    );

    const st = String(p.status || 'unknown');
    const stCls = (st === 'approved' || st === 'auto_dispatched')
      ? 'pill-safe'
      : (st === 'rejected' ? 'pill-critical' : (st === 'pending_approval' ? 'pill-important' : 'pill-muted'));
    const actGroup = domEl('div', { className: 'toolbar-group', style: 'margin-top:6px;' });
    if (st === 'pending_approval' || st === 'auto_eligible') {
      actGroup.append(
        domEl('button', {
          type: 'button',
          className: 'sm primary',
          text: '승인 및 스트림 실행',
          dataset: { click: 'approvePatchProposal', args: JSON.stringify([p.proposal_id || '']) }
        }),
        domEl('button', {
          type: 'button',
          className: 'sm danger',
          text: '거부',
          dataset: { click: 'rejectPatchProposal', args: JSON.stringify([p.proposal_id || '']) }
        })
      );
    } else if (p.dispatched_job_id) {
      actGroup.appendChild(domEl('button', {
        type: 'button',
        className: 'sm',
        text: '로그 모달',
        dataset: { click: 'openNodeOpsLogModal', args: JSON.stringify([p.dispatched_job_id]) }
      }));
    }

    const tdStatus = domEl('td', {},
      domEl('span', { className: 'pill ' + stCls, text: st }),
      p.dispatched_job_id
        ? domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);margin-top:2px;', text: p.dispatched_job_id })
        : null,
      p.rejection_reason
        ? domEl('div', { style: 'font-size:11px;color:var(--crit);margin-top:2px;', text: p.rejection_reason })
        : null,
      actGroup
    );

    tr.append(tdId, tdTier, tdReasons, tdSvcs, tdPkgs, tdStatus);
    return tr;
  });

  tbody.replaceChildren(...rows);
}

// --- 키 · 서명 관리 (Root 신뢰 체인 · GPG 키링 고정 · 사내 커스텀 RPM 서명) ---
function formatTrustUnixUtc(ts) {
  const n = Number(ts || 0);
  if (!Number.isFinite(n) || n <= 0) return '무기한';
  try {
    return new Date(n * 1000).toISOString().replace('T', ' ').slice(0, 16) + 'Z';
  } catch {
    return String(n);
  }
}

async function loadTrustSummary() {
  const keysBody = byId('trustSigningKeysBody');
  const gpgBody = byId('trustGpgKeysBody');
  const res = await apiFetch('/api/v1/trust/summary');
  if (!res || !res.ok) {
    if (keysBody) {
      const tr = domEl('tr');
      const td = domEl('td', { text: '키·서명 정보를 보려면 최고 관리자 로그인이 필요합니다.' });
      td.colSpan = 5;
      tr.appendChild(td);
      keysBody.replaceChildren(tr);
    }
    if (gpgBody) {
      const tr = domEl('tr');
      const td = domEl('td', { text: 'GPG 신뢰 목록을 보려면 최고 관리자 로그인이 필요합니다.' });
      td.colSpan = 6;
      tr.appendChild(td);
      gpgBody.replaceChildren(tr);
    }
    return;
  }
  state.trustSummary = await res.json().catch(() => null);
  renderTrustSummary();
}

function renderTrustSummary() {
  const data = state.trustSummary;
  if (!data) return;

  const rootPub = String(data.root_pubkey_hex || '');
  const pol = data.policy || {};
  if (byId('trustRootShort')) {
    byId('trustRootShort').textContent = rootPub ? `${rootPub.slice(0, 16)}…` : '—';
    byId('trustRootShort').title = rootPub;
  }
  if (byId('trustPolicyMeta')) {
    byId('trustPolicyMeta').textContent = `정책 세대 #${pol.generation || 1} · 활성키 ${pol.active_key_id || '—'} · 폐기 ${(pol.revoked_key_ids || []).length}건`;
  }

  const kr = data.gpg_keyring || {};
  if (byId('trustGpgApproved')) {
    byId('trustGpgApproved').textContent = `${kr.approved_keys ?? 0} / ${kr.total_keys ?? 0}개`;
  }
  if (byId('trustGpgMeta')) {
    byId('trustGpgMeta').textContent = `세대 #${kr.generation || 1} · 승인대기 ${kr.pending_keys ?? 0} · 폐기 ${kr.revoked_keys ?? 0}`;
  }
  const sigBadge = byId('trustGpgSigBadge');
  if (sigBadge) {
    sigBadge.className = 'pill ' + (kr.root_signature_valid ? 'pill-safe' : 'pill-critical');
    sigBadge.textContent = kr.root_signature_valid ? 'Root Ed25519 서명 검증됨' : '서명 검증 실패';
  }

  const ig = data.internal_gpg || null;
  if (byId('trustInternalGpgState')) {
    byId('trustInternalGpgState').textContent = ig ? `${ig.algorithm || 'RSA-4096'} 활성` : '미생성';
  }
  if (byId('trustInternalGpgFp')) {
    byId('trustInternalGpgFp').textContent = ig ? `${ig.fingerprint || ''} (${ig.uid || ''})` : '사내 서명키를 생성하면 자동 활성화됩니다.';
  }
  const dlBtn = byId('trustDownloadInternalGpgBtn');
  if (dlBtn) dlBtn.disabled = !ig;

  const keysBody = byId('trustSigningKeysBody');
  if (keysBody) {
    const dkeys = Array.isArray(pol.delegated_keys) ? pol.delegated_keys : [];
    const revokedSet = new Set(Array.isArray(pol.revoked_key_ids) ? pol.revoked_key_ids : []);
    if (dkeys.length === 0) {
      const tr = domEl('tr');
      const td = domEl('td', { text: '등록된 서버 서명키가 없습니다.' });
      td.colSpan = 5;
      tr.appendChild(td);
      keysBody.replaceChildren(tr);
    } else {
      const rows = [...dkeys].reverse().map(k => {
        const isActive = k.key_id === pol.active_key_id;
        const isRevoked = Boolean(k.revoked || revokedSet.has(k.key_id));
        const stLabel = isRevoked ? '폐기됨' : (isActive ? '활성 (현재 서명중)' : '유예 (이전 키)');
        const stCls = isRevoked ? 'pill-critical' : (isActive ? 'pill-safe' : 'pill-important');
        const tr = domEl('tr');
        const act = domEl('div', { className: 'toolbar-group' });
        if (!isRevoked) {
          act.appendChild(domEl('button', {
            type: 'button',
            className: 'sm danger',
            text: isActive ? '폐기 및 즉시 교체' : '즉시 폐기',
            dataset: { click: 'revokeServerSigningKey', args: JSON.stringify([k.key_id || '']) }
          }));
        } else {
          act.appendChild(domEl('span', { style: 'font-size:11.5px;color:var(--muted);', text: '영구 차단됨' }));
        }
        tr.append(
          domEl('td', {},
            domEl('strong', { className: 'mono', text: k.key_id || '' }),
            domEl('div', { style: 'font-size:11.5px;color:var(--muted);', text: k.label || '' })
          ),
          domEl('td', { className: 'mono', title: k.pubkey_hex || '', text: `${String(k.pubkey_hex || '').slice(0, 24)}…` }),
          domEl('td', { className: 'mono', style: 'font-size:11.5px;', text: `${formatTrustUnixUtc(k.not_before)} ~ ${formatTrustUnixUtc(k.not_after)}` }),
          domEl('td', {}, domEl('span', { className: `pill ${stCls}`, text: stLabel })),
          domEl('td', {}, act)
        );
        return tr;
      });
      keysBody.replaceChildren(...rows);
    }
  }

  const gpgBody = byId('trustGpgKeysBody');
  if (gpgBody) {
    const gkeys = Array.isArray(kr.keys) ? kr.keys : [];
    if (gkeys.length === 0) {
      const tr = domEl('tr');
      const td = domEl('td', { text: '등록된 GPG 신뢰 키가 없습니다. 상단의 [NAS 미러 GPG 키 동기화·고정]을 누르세요.' });
      td.colSpan = 6;
      tr.appendChild(td);
      gpgBody.replaceChildren(tr);
    } else {
      const srcLabels = { nas_mirror: 'NAS 미러', custom: '커스텀', internal_signing: '사내 서명키' };
      const rows = gkeys.map(k => {
        const st = String(k.status || 'pending');
        const stCls = st === 'approved' ? 'pill-safe' : (st === 'revoked' ? 'pill-critical' : 'pill-important');
        const stTxt = st === 'approved' ? '승인 · 고정됨' : (st === 'revoked' ? '폐기됨' : '승인 대기');
        const act = domEl('div', { className: 'toolbar-group' });
        if (st !== 'approved') {
          act.appendChild(domEl('button', {
            type: 'button',
            className: 'sm primary',
            text: '승인',
            dataset: { click: 'decideGpgKeyStatus', args: JSON.stringify([k.repo_id || '', k.fingerprint || '', 'approve']) }
          }));
        }
        if (st !== 'revoked') {
          act.appendChild(domEl('button', {
            type: 'button',
            className: 'sm danger',
            text: '폐기',
            dataset: { click: 'decideGpgKeyStatus', args: JSON.stringify([k.repo_id || '', k.fingerprint || '', 'revoke']) }
          }));
        }
        const tr = domEl('tr');
        tr.append(
          domEl('td', {},
            domEl('strong', { className: 'mono', text: k.repo_id || '' }),
            domEl('div', {}, domEl('span', { className: 'pill pill-muted', text: srcLabels[k.source] || k.source || '' }))
          ),
          domEl('td', { style: 'font-size:12px;', text: k.uid || '-' }),
          domEl('td', {},
            domEl('div', { className: 'mono', style: 'font-size:11.5px;', text: k.fingerprint || '' }),
            domEl('div', { className: 'mono', style: 'font-size:11px;color:var(--muted);', text: `${k.algorithm || 'PGP'} · SHA256 ${String(k.pem_sha256 || '').slice(0, 12)}` })
          ),
          domEl('td', { className: 'mono', style: 'font-size:11.5px;', text: formatTrustUnixUtc(k.expires_at) }),
          domEl('td', {}, domEl('span', { className: `pill ${stCls}`, text: stTxt })),
          domEl('td', {}, act)
        );
        return tr;
      });
      gpgBody.replaceChildren(...rows);
    }
  }
}

async function rotateServerSigningKey() {
  const label = (byId('trustRotateLabel')?.value || '').trim();
  const validDays = Number(byId('trustRotateDays')?.value || 180);
  const statusEl = byId('trustChainStatus');
  if (statusEl) statusEl.textContent = '새 Ed25519 서버 서명키 생성 및 Root 위임 서명 중...';
  const res = await maintenanceFetch('superadmin', '/api/v1/trust/signing-keys/rotate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ label, valid_days: Math.max(7, Math.floor(validDays || 180)) })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `서명키 교체 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  if (byId('trustRotateLabel')) byId('trustRotateLabel').value = '';
  const msg = `서버 서명키 교체 완료: ${out.new_key?.key_id || ''} (정책 세대 #${out.policy?.generation || ''})`;
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
  await loadTrustSummary();
}

async function revokeServerSigningKey(keyId) {
  if (!keyId) return;
  const statusEl = byId('trustChainStatus');
  const res = await maintenanceFetch('superadmin', `/api/v1/trust/signing-keys/${encodeURIComponent(keyId)}/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}'
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `서명키 폐기 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  const msg = `서명키 '${keyId}' 영구 폐기 완료 (세대 #${out.policy?.generation || ''} · 현 활성키 ${out.policy?.active_key_id || ''})`;
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
  await loadTrustSummary();
}

async function syncMirrorGpgKeys() {
  const statusEl = byId('trustGpgStatus');
  if (statusEl) statusEl.textContent = 'NAS 미러 GPG 키 지문 검사 및 Root 서명 고정 중...';
  const res = await maintenanceFetch('superadmin', '/api/v1/trust/gpg-keys/sync-mirror', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ auto_approve: true })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `동기화 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  const warnCnt = Array.isArray(out.tamper_warnings) ? out.tamper_warnings.length : 0;
  const msg = `동기화 완료: 검사 ${out.scanned || 0}건 · 신규 고정 ${out.added || 0}건 · 기존 일치 ${out.unchanged || 0}건`
    + (warnCnt > 0 ? ` · 변조 경고 ${warnCnt}건: ${out.tamper_warnings.join('; ')}` : '');
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
  await loadTrustSummary();
}

async function importCustomGpgKey() {
  const repoId = (byId('trustGpgImportRepo')?.value || '').trim();
  const pem = (byId('trustGpgImportPem')?.value || '').trim();
  const statusEl = byId('trustGpgStatus');
  if (!repoId || !pem) {
    notify('리포 ID와 PGP 공개키 블록(PEM)을 모두 입력하세요.');
    return;
  }
  const res = await maintenanceFetch('superadmin', '/api/v1/trust/gpg-keys/import', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repo_id: repoId, pem, approve: true })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `GPG 키 등록 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  if (byId('trustGpgImportRepo')) byId('trustGpgImportRepo').value = '';
  if (byId('trustGpgImportPem')) byId('trustGpgImportPem').value = '';
  const msg = `GPG 키 등록·승인 완료: ${out.key?.repo_id || repoId} (${out.key?.fingerprint || ''})`;
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
  await loadTrustSummary();
}

async function decideGpgKeyStatus(repoId, fingerprint, action) {
  if (!fingerprint) return;
  const res = await maintenanceFetch('superadmin', `/api/v1/trust/gpg-keys/${encodeURIComponent(fingerprint)}/${encodeURIComponent(action)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repo_id: repoId || '' })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    notify(out.error || `키 상태 변경 실패 (HTTP ${res.status})`);
    return;
  }
  notify(`GPG 키 ${action === 'approve' ? '승인' : '폐기'} 완료: ${fingerprint.slice(0, 16)}…`);
  await loadTrustSummary();
}

async function initInternalGpgKey() {
  const name = (byId('trustInternalName')?.value || '').trim();
  const email = (byId('trustInternalEmail')?.value || '').trim();
  const expireDays = Number(byId('trustInternalExpire')?.value || 1095);
  const statusEl = byId('trustInternalInitStatus');
  if (statusEl) statusEl.textContent = '사내 RSA-4096 GPG 키 생성 및 신뢰 목록 고정 중...';
  const res = await maintenanceFetch('superadmin', '/api/v1/trust/internal-gpg/init', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, email, expire_days: Math.max(30, Math.floor(expireDays || 1095)) })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `사내 GPG 키 생성 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  const msg = `사내 GPG 서명키 생성 완료: ${out.internal_gpg?.fingerprint || ''}`;
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
  await loadTrustSummary();
}

async function downloadInternalGpgPubkey() {
  const res = await maintenanceFetch('superadmin', '/api/v1/trust/internal-gpg/pubkey');
  if (!res || !res.ok) {
    notify('사내 GPG 공개키가 아직 생성되지 않았습니다.');
    return;
  }
  saveBlob(await res.blob(), 'RPM-GPG-KEY-rhel-manager-internal.asc');
  notify('사내 GPG 공개키(.asc)를 다운로드했습니다.');
}

async function signUploadedRpmFile() {
  const fileInput = byId('trustSignRpmFile');
  const file = fileInput && fileInput.files ? fileInput.files[0] : null;
  const statusEl = byId('trustSignRpmStatus');
  if (!file) {
    notify('서명할 .rpm 파일을 먼저 선택하세요.');
    return;
  }
  if (statusEl) statusEl.textContent = `'${file.name}'에 사내 GPG 서명 중...`;
  const res = await maintenanceFetch('superadmin', '/api/v1/trust/internal-gpg/sign-rpm', {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: file
  });
  if (!res) return;
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    const msg = err.error || `RPM 서명 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  const blob = await res.blob();
  const signedName = file.name.endsWith('.rpm') ? file.name.replace(/\.rpm$/i, '.signed.rpm') : `${file.name}.signed.rpm`;
  saveBlob(blob, signedName);
  const fp = (res.headers && res.headers.get && res.headers.get('X-RPM-GPG-Fingerprint')) || '';
  const msg = `서명 완료: ${signedName}${fp ? ` (GPG ${fp.slice(0, 16)}…)` : ''}`;
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
}

async function signLocalCustomRepo() {
  const repoId = (byId('trustSignLocalRepoId')?.value || '').trim();
  const statusEl = byId('trustSignRpmStatus');
  if (!repoId) {
    notify('서명할 로컬 커스텀 리포 ID를 입력하세요.');
    return;
  }
  if (statusEl) statusEl.textContent = `로컬 커스텀 리포 '${repoId}' 내 RPM 일괄 서명 및 메타데이터 갱신 중...`;
  const res = await maintenanceFetch('superadmin', '/api/v1/trust/internal-gpg/sign-repo', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repo_id: repoId })
  });
  if (!res) return;
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = out.error || `로컬 리포 서명 실패 (HTTP ${res.status})`;
    if (statusEl) statusEl.textContent = '오류: ' + msg;
    notify(msg);
    return;
  }
  const msg = `로컬 리포 '${repoId}' 서명 완료: ${out.signed_count || 0}개 RPM 서명 및 repodata 갱신됨`;
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
}

async function loadAgentBinaryStatus() {
  const sumEl = byId('agentBinarySummary');
  const toggleEl = byId('agentAutoUpdateToggle');
  const res = await maintenanceFetch('superadmin', '/api/v1/node-ops/agent-binary/status');
  if (!res || !res.ok) return;
  const data = await res.json().catch(() => null);
  if (!data) return;
  state.agentBinaryStatus = data;
  if (toggleEl && data.policy) {
    toggleEl.checked = Boolean(data.policy.auto_update_enabled);
  }
  if (sumEl) {
    const arts = Array.isArray(data.artifacts) ? data.artifacts : [];
    const artSummary = arts.length > 0
      ? arts.map(a => `${a.arch}: ${a.version || 'binary'} (${String(a.sha256 || '').slice(0, 10)}, ${formatPlannerBytes(a.size_bytes || 0)})`).join(' · ')
      : '서버에 배포용 에이전트 바이너리 없음';
    const counts = `전체 ${Number(data.agents_total || 0)}대 · 최신 ${Number(data.agents_up_to_date || 0)}대 · 업데이트 필요 ${Number(data.agents_outdated || 0)}대${Number(data.agents_unknown || 0) > 0 ? ` · 미보고 ${Number(data.agents_unknown || 0)}대` : ''}`;
    sumEl.textContent = `${artSummary} | ${counts}`;
  }
}

async function toggleAgentAutoUpdate() {
  const toggleEl = byId('agentAutoUpdateToggle');
  const statusEl = byId('agentBinaryActionStatus');
  if (!toggleEl) return;
  const enabled = Boolean(toggleEl.checked);
  const res = await maintenanceFetch('superadmin', '/api/v1/node-ops/agent-binary/policy', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ auto_update_enabled: enabled })
  });
  if (!res || !res.ok) {
    toggleEl.checked = !enabled;
    const err = res ? await res.json().catch(() => ({})) : {};
    const msg = '자동 업데이트 정책 저장 실패: ' + (err.error || (res ? res.status : '연결 오류'));
    if (statusEl) statusEl.textContent = msg;
    notify(msg);
    return;
  }
  const msg = enabled
    ? '에이전트 바이너리 자동 셀프 업그레이드가 활성화되었습니다. 새 바이너리가 서버에 배치되면 구버전 노드가 다음 폴링 때 자동 교체합니다.'
    : '에이전트 바이너리 자동 셀프 업그레이드가 비활성화되었습니다. 필요 시 수동 배포 버튼을 사용하세요.';
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
  await loadAgentBinaryStatus();
}

async function deployAgentBinary(mode = 'parallel', singleAgentId = '') {
  const statusEl = byId('agentBinaryActionStatus');
  const payload = { mode: mode === 'canary' ? 'canary' : 'parallel' };
  if (singleAgentId) {
    payload.agent_ids = [singleAgentId];
    payload.force = true;
  }
  if (statusEl) statusEl.textContent = '서명된 에이전트 셀프 업그레이드 작업을 배포하는 중...';
  const res = await maintenanceFetch('superadmin', '/api/v1/node-ops/agent-binary/deploy', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!res) return;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = '에이전트 배포 실패: ' + (data.error || res.status);
    if (statusEl) statusEl.textContent = msg;
    notify(msg);
    return;
  }
  const dispatched = Number(data.dispatched || 0);
  const remaining = Array.isArray(data.remaining_agent_ids) ? data.remaining_agent_ids.length : 0;
  const errCnt = Array.isArray(data.errors) ? data.errors.length : 0;
  const msg = dispatched === 0
    ? '업데이트가 필요한 구버전 에이전트가 없습니다.'
    : `에이전트 셀프 업그레이드 ${dispatched}대 배포됨${remaining > 0 ? ` (카나리 대기 ${remaining}대)` : ''}${errCnt > 0 ? ` · 오류 ${errCnt}건` : ''}. 완료 시 에이전트가 무중단 재시작됩니다.`;
  if (statusEl) statusEl.textContent = msg;
  notify(msg);
  await Promise.all([loadAgentBinaryStatus(), loadNodeOpsJobs()]);
}

const consoleActions = new Map(Object.entries({
  analyzeStandalonePackage, openStandaloneFromRepo, resolveMissingWithRepos, prefillRecommendedRepo,
  searchStandaloneCandidates, toggleStandaloneTarget, clearStandaloneTargets, pickAndAnalyzeStandalone, focusGraphCard,
  applyStandaloneGraphFilters, resetStandaloneGraphExpansion, rerootStandaloneFromFocused,
  inspectPackageDetail, closePkgDetail,
  openPackageDetailModal, closePkgDetailModal, onPkgDetailModalBackdrop,
  searchFileOwners,
  loginSession, logoutSession, openLoginModal,
  startSecDbJob, refreshSecDbJobs, showSecDbLog, downloadSecDbArtifact, publishSecDbJob, cancelSecDbJob, deleteSecDbJob,
  importSecDb, importSecDbPackage, refreshSecDbPackage, switchSecDbEdition, exportSecDbEdition, rescanAllInventoriesNow, updateSecDbCollectForm,
  assignHostAdmin,
  selectHostProfile,
  reloadSelectedHostProfile,
  renderSelectedHostPatchHistory,
  reloadSelectedHostHistory,
  loadAgentBinaryStatus,
  toggleAgentAutoUpdate,
  deployAgentBinary,
  saveHostMetadata,
  exportHostMetadataCsv,
  importHostMetadataCsv,
  clearSelection,
  copyBootstrapCommand,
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
  loadFleetCves,
  loadRepoSources,
  loadSystemStatus,
  prefillFleetException,
  createFleetException,
  revokeFleetException,
  remediateFleetCve,
  remediateFleetCveAll,
  toggleFleetCveBasket,
  toggleFleetHostBasket,
  addSelectedFleetCveToBasket,
  addPatchableFleetCvesToBasket,
  addFilteredFleetCvesToBasket,
  removeFleetBasketPkg,
  removeFleetBasketAgent,
  clearFleetBasket,
  previewFleetBasket,
  executeFleetBasket,
  upgradeHostMinorFromFleet,
  selectFleetCveImpact,
  setFleetCveGroupMode,
  toggleFleetPkgExpand,
  toggleFleetPkgBasket,
  remediateFleetPkgAll,
  renderFleetCves,
  submitPkgOpsInstall,
  submitPkgOpsUpgrade,
  runPkgOpsRowAction,
  togglePkgOpsBasketItem,
  removePkgOpsBasketItem,
  clearPkgOpsBasket,
  onPkgOpsBasketActionChange,
  addInputToPkgOpsBasket,
  addVulnInstalledToBasket,
  previewPkgOpsBasket,
  executePkgOpsBasket,
  togglePkgOpsTargetAgent,
  selectPkgOpsTargetAgents,
  filterPkgOpsServerPicker,
  setPkgOpsRepoPreset,
  toggleMirrorRepo,
  filterMirrorRepoPicker,
  applyRepoPickerPreset,
  addCustomMirrorRepo,
  dispatchOsMinorUpgrade,
  dispatchSameOsFullUpdate,
  savePkgOpsPinnedRepos,
  onPkgOpsAgentChange,
  loadPkgOpsInstalled,
  renderPkgOpsInstalled,
  searchPkgOpsMirror,
  updateNodeOpsForm,
  onNodeOpsAgentChange,
  onNodeOpsReleaseverChange,
  fillNodeOpsFromSelected,
  goToPatchFromGraph,
  addGraphSelectedToBucket,
  dispatchSingleStreamPatch,
  dispatchSelectedStreamPatch,
  submitNodeOpsJob,
  loadNodeOpsJobs,
  inspectNodeOpsJob,
  refreshNodeOpsJobLog,
  openNodeOpsLogModal,
  closeNodeOpsLogModal,
  onNodeOpsLogModalBackdrop,
  copyNodeOpsJobLog,
  copyNodeOpsModalLog,
  openPatchBucketModal,
  closePatchBucketModal,
  onPatchBucketBackdrop,
  previewPatchBucket,
  executePatchBucket,
  clearPatchBucket,
  removePatchBucketPkg,
  removePatchBucketGroup,
  addVulnSelectedToBucket,
  loadFleetUpdates,
  toggleFleetUpdatesHost,
  addFleetUpdatesToBucket,
  addSingleHostUpdatesToBucket,
  toggleHostClusterSelect,
  selectAllHostsCluster,
  openSelectedHostsInSecurity,
  openSelectedHostsInPkgOps,
  forceRefreshHosts,
  forceRefreshSelectedHosts,
  forceRefreshAllHosts,
  forceRefreshSelectedProfile,
  jumpHostToSecurity,
  jumpHostToPkgOps,
  setRolloutViewMode,
  renderRolloutHistory,
  toggleBatchSplitView,
  openBatchCombinedLogModal,
  retryFailedBatch,
  downloadBatchEvidence,
  downloadJobEvidence,
  jumpToBatchFromAudit,
  jumpToJobFromAudit,
  openHostDetailPage,
  openHostInfoModal,
  closeHostInfoModal,
  onHostInfoBackdrop,
  openPackageEntity,
  openCveDetail,
  closeCveDetailModal,
  onCveDetailBackdrop,
  jumpToFleetCve,
  jumpToFleetCveException,
  loadPatchPlanner,
  savePlannerPolicy,
  evaluatePatchPlanner,
  approvePatchProposal,
  rejectPatchProposal,
  loadTrustSummary,
  rotateServerSigningKey,
  revokeServerSigningKey,
  syncMirrorGpgKeys,
  importCustomGpgKey,
  decideGpgKeyStatus,
  initInternalGpgKey,
  downloadInternalGpgPubkey,
  signUploadedRpmFile,
  signLocalCustomRepo,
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
  loadMirrorSyncStatus,
  runRemoteMirrorSync,
  loadMirrorSnapshots,
  createMirrorSnapshot,
  previewMirrorSnapshotDiff,
  exportMirrorPackZip,
  importMirrorPackUpload,
  importMirrorPackFromPath,
  pinMirrorSnapshotForSite,
  loadSecDbPackSnapshots,
  createSecDbPackSnapshot,
  exportSecDbPackZip,
  exportReleasePackZip,
  loadMirrorVault,
  setMirrorVaultTab,
  renderMirrorVault,
  deleteMirrorExportPack,
  deployMirrorSnapshot,
  deploySecDbSnapshot,
  applyMirrorExportPack,
  cancelMirrorJobById,
  cancelActiveMirrorJob,
  loadMirrorActiveJobs,
  setMirrorGitGraphMode,
  scanMirrorGitLiveDiff,
  showMirrorGitDiff,
  closeMirrorGitDiff,
  pruneOldMirrorSnapshots,
  cleanupMirrorStaleParts,
  inspectMirrorSnapshot,
  quickExportMirrorSnapshot,
  deleteMirrorSnapshot,
  quickExportSecDbSnapshot,
  deleteSecDbSnapshot,
  quickSnapshotLocalRepo,
  deleteLocalMirrorRepo,
  gcLocalMirrorPool,
  loadFleetNonRpm,
  triggerFleetDeepNonRpmScan,
  compactSystemDb,
  downloadStateBackup,
  loadAlertWebhookConfig,
  saveAlertWebhookConfig,
  testAlertWebhook,
  setRepoRegisterMode,
  discoverOfflineMirror,
  importOfflineMirror,
  toggleOfflineMirrorRepo,
  selectOfflineMirrorRepos,
  probeOfflineSingleMirror,
  registerOfflineSingleMirror,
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
    lastSecDbJobsHtml = '';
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
    if (name === 'openHostInfoModal') {
      e.preventDefault();
      e.stopPropagation();
    }
    if (name === 'onNodeOpsLogModalBackdrop' || name === 'onPatchBucketBackdrop' || name === 'onCveDetailBackdrop' || name === 'onHostInfoBackdrop' || name === 'onPkgDetailModalBackdrop') args.push(e);
    if (name === 'assignHostAdmin') args.push(el.value);
    if (name === 'toggleRepoSource') args.push(el);
    if (name === 'toggleMirrorRepo' && el.type === 'checkbox') args.push(Boolean(el.checked));
    if (name === 'togglePkgOpsTargetAgent' && el.type === 'checkbox') args.push(Boolean(el.checked));
    if (name === 'toggleHostClusterSelect' && el.type === 'checkbox') args.push(Boolean(el.checked));
    if (name === 'toggleOfflineMirrorRepo' && el.type === 'checkbox') args.push(Boolean(el.checked));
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

document.addEventListener('keydown', e => {
  if (e && e.key === 'Escape') {
    const pkgModal = byId('pkgDetailModal');
    if (pkgModal && !pkgModal.hidden) closePkgDetailModal();
    if (state.hostInfoModalKey) closeHostInfoModal();
    if (state.cveDetailModalId) closeCveDetailModal();
    if (state.nodeOpsModalJobId) closeNodeOpsLogModal();
    const bucketModal = byId('patchBucketModal');
    if (bucketModal && !bucketModal.hidden) closePatchBucketModal();
  }
});

document.addEventListener('click', e => {
  if (!e || !e.target || typeof document.querySelectorAll !== 'function') return;
  if (e.target.isConnected === false) return;
  const path = typeof e.composedPath === 'function' ? e.composedPath() : [];
  document.querySelectorAll('details.repo-picker[open]').forEach(d => {
    if (path.includes(d)) return;
    if (typeof d.contains === 'function' && d.contains(e.target)) return;
    d.removeAttribute('open');
  });
});

syncTokenInputs();
setupListTools();
setupTableHeaderSorting();
updateSecDbCollectForm();
checkSession().then(() => {
  refreshAll().catch(reportRequestError);
  if (hasAccess('superadmin')) {
    if (!state.fleetCves) loadFleetCves().catch(reportRequestError);
    loadNodeOpsJobs().catch(reportRequestError);
  }
  if (hasAccess('reload')) loadRepoSources().catch(reportRequestError);
});
