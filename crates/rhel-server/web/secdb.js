const field = id => document.getElementById(id);
let sessionAuthed = false;

async function checkSession() {
  try {
    const res = await fetch('/api/v1/auth/me', { credentials: 'same-origin' });
    if (res.ok) {
      const me = await res.json();
      sessionAuthed = Boolean(me.authenticated);
      const label = field('credential')?.closest('label');
      if (label) label.hidden = sessionAuthed;
    }
  } catch { /* ignore */ }
}

function authHeaders(extra = {}) {
  const headers = { 'X-Requested-With': 'rhel-console', ...extra };
  if (sessionAuthed) return headers;
  const credential = field('credential');
  if (credential && credential.value) {
    headers.Authorization = 'Bearer ' + credential.value;
    credential.value = '';
  }
  return headers;
}

async function api(action, options = {}) {
  const response = await fetch('/api/v1/secdb/' + action, { credentials: 'same-origin', ...options });
  let data = null;
  try { data = await response.json(); } catch { /* non-JSON error */ }
  if (!response.ok) throw new Error((data && data.error) || ('HTTP ' + response.status));
  return data;
}

async function catalog() {
  const data = await api('catalog');
  field('version').textContent = data.version;
  field('digest').textContent = data.active;
  const editions = field('editions');
  editions.replaceChildren();
  for (const item of data.editions) {
    const option = new Option(item.version + ' · ' + item.sha256.slice(0, 12), item.sha256);
    option.selected = item.sha256 === data.active;
    editions.add(option);
  }
  field('switch').disabled = field('export').disabled = !editions.length;
}

async function apply(action) {
  const headers = authHeaders();
  let body;
  if (action === 'import') {
    body = field('package').files[0];
    if (!body) throw new Error('가져올 파일을 선택하세요.');
  } else {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(action === 'switch'
      ? { sha256: field('editions').value }
      : { file: field('name').value, force: field('force').checked });
  }
  await api(action, { method: 'POST', headers, body });
  await catalog();
  field('message').textContent = '선택한 보안 자료를 적용했습니다.';
}

function report(error) { field('message').textContent = error.message; }
for (const action of ['import', 'refresh', 'switch']) {
  field(action).addEventListener('click', () => apply(action).catch(report));
}
checkSession().then(() => catalog()).catch(report);
window.addEventListener('focus', () => catalog().catch(report));

field('export').addEventListener('click', async () => {
  try {
    const headers = authHeaders();
    const id = field('editions').value;
    const response = await fetch('/api/v1/secdb/export?sha256=' + encodeURIComponent(id), {
      credentials: 'same-origin',
      headers
    });
    if (!response.ok) throw new Error((await response.json()).error);
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = id + '.secdb';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) { report(error); }
});
