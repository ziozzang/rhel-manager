const field = id => document.getElementById(id);

async function api(action, options) {
  const response = await fetch('/api/v1/secdb/' + action, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || String(response.status));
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
  const credential = field('credential');
  const headers = { Authorization: 'Bearer ' + credential.value };
  credential.value = '';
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
catalog().catch(report);
window.addEventListener('focus', () => catalog().catch(report));

field('export').addEventListener('click', async () => {
  try {
    const credential = field('credential');
    const headers = { Authorization: 'Bearer ' + credential.value };
    credential.value = '';
    const id = field('editions').value;
    const response = await fetch('/api/v1/secdb/export?sha256=' + encodeURIComponent(id), { headers });
    if (!response.ok) throw new Error((await response.json()).error);
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = id + '.secdb';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) { report(error); }
});
