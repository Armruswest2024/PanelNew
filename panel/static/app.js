const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem('relay-token');
let hosts = [];
let sources = [];
let subscribers = [];
let editing = null;

async function api(path, method = 'GET', body) {
  const response = await fetch(path, {
    method,
    headers: {
      'Authorization': `Bearer ${token}`,
      ...(body === undefined ? {} : {'Content-Type': 'application/json'}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 401 && path !== '/api/v1/auth/login') showLogin();
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    const detail = data.detail;
    throw new Error(typeof detail === 'string' ? detail : `Ошибка ${response.status}`);
  }
  return response.status === 204 ? null : response.json();
}

function showLogin() {
  token = null;
  sessionStorage.removeItem('relay-token');
  $('workspace').hidden = true;
  $('login-screen').hidden = false;
}

function showWorkspace() {
  $('login-screen').hidden = true;
  $('workspace').hidden = false;
}

function toast(message) {
  const el = $('toast');
  el.textContent = message;
  el.classList.add('visible');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => el.classList.remove('visible'), 3500);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function button(label, className, handler) {
  const node = el('button', className, label);
  node.type = 'button';
  node.addEventListener('click', handler);
  return node;
}

function setView(name) {
  for (const view of ['hosts', 'sources', 'harvester', 'subscribers', 'appearance', 'bot', 'api']) {
    const el = $('view-' + view);
    if (el) el.hidden = view !== name;
  }
  document.querySelectorAll('.nav-item').forEach((item) => item.classList.toggle('active', item.dataset.view === name));
  $('section-path').textContent = {hosts: 'Хосты', sources: 'Источники', harvester: 'Парсер подписок', subscribers: 'Подписчики', appearance: 'Оформление подписки', bot: 'Телеграм бот', api: 'API'}[name];
  if (name === 'harvester') loadHarvesterStatus();
}

function statusPill(active, label) {
  return el('span', `pill ${active ? 'active' : 'inactive'}`, label || (active ? 'Активен' : 'Отключён'));
}

function actionGroup() { return el('div', 'row-actions'); }

async function copyText(value) {
  if (navigator.clipboard) {
    try { await navigator.clipboard.writeText(value); return true; } catch {}
  }
  const field = document.createElement('textarea');
  field.value = value;
  field.style.position = 'fixed';
  field.style.opacity = '0';
  document.body.append(field);
  field.select();
  const copied = document.execCommand('copy');
  field.remove();
  return copied;
}

function renderHosts() {
  $('nav-host-count').textContent = String(hosts.length);
  $('host-empty').hidden = hosts.length > 0;
  $('host-list').replaceChildren();
  for (const host of hosts) {
    const row = el('div', 'row');
    const identity = el('div', 'identity');
    identity.append(el('strong', '', host.name), el('small', '', `${host.address}:${host.port}`));
    row.append(identity, el('span', 'protocol', `VLESS · ${host.network.toUpperCase()} · ${host.security.toUpperCase()}`), statusPill(!!host.enabled));
    const actions = actionGroup();
    actions.append(
      button('Изменить', 'small-button', () => openEdit('host', host)),
      button(host.enabled ? 'Отключить' : 'Включить', 'small-button', async () => {
        try { await api(`/api/v1/hosts/${host.id}`, 'PATCH', {enabled: !host.enabled}); await refresh(); toast('Статус хоста изменён'); }
        catch (error) { toast(error.message); }
      }),
      button('Удалить', 'small-button danger', async () => {
        if (!confirm(`Удалить хост «${host.name}»?`)) return;
        try { await api(`/api/v1/hosts/${host.id}`, 'DELETE'); await refresh(); toast('Хост удалён'); }
        catch (error) { toast(error.message); }
      }),
    );
    row.append(actions);
    $('host-list').append(row);
  }
}

function renderSubscribers() {
  $('nav-sub-count').textContent = String(subscribers.length);
  $('subscriber-empty').hidden = subscribers.length > 0;
  $('subscriber-list').replaceChildren();
  for (const subscriber of subscribers) {
    const wrap = el('div', 'subscriber-item');
    const row = el('div', 'row');
    const identity = el('div', 'identity');
    identity.append(el('strong', '', subscriber.name), el('small', '', `${subscriber.title} · ID ${subscriber.id}`));
    const expiry = subscriber.expires_at ? new Date(subscriber.expires_at).toLocaleDateString('ru-RU') : 'Без срока';
    const expired = subscriber.expires_at && new Date(subscriber.expires_at) <= new Date();
    const limited = subscriber.traffic_limit_gb && subscriber.used_bytes >= subscriber.traffic_limit_gb * 1024 ** 3;
    const active = subscriber.enabled && !expired && !limited;
    const traffic = subscriber.traffic_limit_gb
      ? `${(subscriber.used_bytes / 1024 ** 3).toFixed(1)} / ${subscriber.traffic_limit_gb} ГБ`
      : 'Без лимита';
    const status = !subscriber.enabled ? 'Отключён' : expired ? 'Истёк' : limited ? 'Лимит' : 'Активен';
    row.append(identity, el('span', 'protocol', `${expiry} · ${traffic}`), statusPill(active, status));
    const actions = actionGroup();
    actions.append(
      button('Изменить', 'small-button', () => openEdit('subscriber', subscriber)),
      button('Устройства', 'small-button', () => openDevices(subscriber)),
      button(subscriber.enabled ? 'Отключить' : 'Включить', 'small-button', async () => {
        try { await api(`/api/v1/subscribers/${subscriber.id}`, 'PATCH', {enabled: !subscriber.enabled}); await refresh(); toast('Статус подписчика изменён'); }
        catch (error) { toast(error.message); }
      }),
      button('Новая ссылка', 'small-button', async () => {
        if (!confirm(`Обновить ссылку для «${subscriber.name}»? Старая перестанет работать.`)) return;
        try { await api(`/api/v1/subscribers/${subscriber.id}/rotate`, 'POST'); await refresh(); toast('Ссылка обновлена'); }
        catch (error) { toast(error.message); }
      }),
      button('Удалить', 'small-button danger', async () => {
        if (!confirm(`Удалить подписчика «${subscriber.name}»?`)) return;
        try { await api(`/api/v1/subscribers/${subscriber.id}`, 'DELETE'); await refresh(); toast('Подписчик удалён'); }
        catch (error) { toast(error.message); }
      }),
    );
    row.append(actions);
    const url = subscriber.subscription_url || `${location.origin}/sub/${subscriber.token}`;
    const linkline = el('div', 'subscription-link');
    const urlText = el('span', '', url);
    urlText.title = url;
    const pageLink = el('a', 'copy-button', 'Страница');
    pageLink.href = url;
    pageLink.target = '_blank';
    pageLink.rel = 'noopener';
    linkline.append(urlText, pageLink, button('Копировать', 'copy-button', async () => {
      if (await copyText(url)) toast('Ссылка скопирована');
      else toast('Не удалось скопировать ссылку');
    }));
    wrap.append(row, linkline);
    $('subscriber-list').append(wrap);
  }
}

function renderSources() {
  $('nav-source-count').textContent = String(sources.length);
  $('source-empty').hidden = sources.length > 0;
  $('source-list').replaceChildren();
  for (const src of sources) {
    const row = el('div', 'row');
    const identity = el('div', 'identity');
    identity.append(el('strong', '', src.name), el('small', '', src.url));
    const statusText = src.last_status ? `Ошибка: ${src.last_status}` : (src.enabled ? 'Активен' : 'Отключён');
    row.append(
      identity,
      el('span', 'protocol', `Каждые ${src.refresh_interval_minutes} мин`),
      statusPill(src.enabled && !src.last_status, statusText)
    );
    const actions = actionGroup();
    actions.append(
      button('Обновить сейчас', 'small-button', async () => {
        try {
          const res = await api(`/api/v1/sources/${src.id}/refresh`, 'POST');
          await refresh();
          toast(`Источник обновлён: хостов ${res.hosts_count}`);
        } catch (error) { toast(error.message); }
      }),
      button('Изменить', 'small-button', () => openSourceDialog(src)),
      button(src.enabled ? 'Отключить' : 'Включить', 'small-button', async () => {
        try {
          await api(`/api/v1/sources/${src.id}`, 'PATCH', {enabled: !src.enabled});
          await refresh();
          toast('Статус источника изменён');
        } catch (error) { toast(error.message); }
      }),
      button('Удалить', 'small-button danger', async () => {
        if (!confirm(`Удалить источник «${src.name}»? Все хосты из этого источника также будут удалены.`)) return;
        try {
          await api(`/api/v1/sources/${src.id}`, 'DELETE');
          await refresh();
          toast('Источник удалён');
        } catch (error) { toast(error.message); }
      }),
    );
    row.append(actions);
    $('source-list').append(row);
  }
}

function openSourceDialog(src) {
  $('source-dialog-title').textContent = src ? 'Изменить источник' : 'Добавить источник';
  $('source-id').value = src ? src.id : '';
  $('source-name').value = src ? src.name : '';
  $('source-url').value = src ? src.url : '';
  $('source-interval').value = src ? src.refresh_interval_minutes : '60';
  $('source-error').textContent = '';
  $('source-dialog').showModal();
}

async function refresh() {
  const [hostResult, sourceResult, subscriberResult, keyResult, appearance, botSettings] = await Promise.all([
    api('/api/v1/hosts'), api('/api/v1/sources'), api('/api/v1/subscribers'), api('/api/v1/api-keys'),
    api('/api/v1/appearance'), api('/api/v1/bot-settings'),
  ]);
  hosts = hostResult.hosts;
  sources = sourceResult.sources;
  subscribers = subscriberResult.subscribers;
  renderHosts();
  renderSources();
  renderSubscribers();
  renderApiKeys(keyResult.api_keys);
  $('appearance-form').elements.title.value = appearance.title;
  $('appearance-form').elements.support_url.value = appearance.support_url || '';
  const botForm = $('bot-form').elements;
  botForm.enabled.checked = botSettings.enabled;
  botForm.admin_telegram_id.value = botSettings.admin_telegram_id || '';
  botForm.offer_url.value = botSettings.offer_url || '';
  botForm.tutorial_text.value = botSettings.tutorial_text || '';
  botForm.default_device_limit.value = botSettings.default_device_limit || '';
  for (const [key, price] of Object.entries(botSettings.prices)) botForm['price_' + key].value = price;
  botForm.bot_token.value = '';
  botForm.merchant_id.value = '';
  botForm.merchant_secret.value = '';
  $('bot-secret-state').textContent = `Сохранено: токен бота — ${botSettings.bot_token_configured ? 'да' : 'нет'}, X-MerchantId — ${botSettings.merchant_id_configured ? 'да' : 'нет'}, X-Secret — ${botSettings.merchant_secret_configured ? 'да' : 'нет'}.`;
  showWorkspace();
}

async function openDevices(subscriber) {
  try {
    const result = await api(`/api/v1/subscribers/${subscriber.id}/devices`);
    const box = $('admin-device-list');
    box.replaceChildren();
    if (!result.devices.length) box.append(el('p', 'settings-note', 'Пока нет зарегистрированных устройств.'));
    for (const device of result.devices) {
      const row = el('div', 'device-row');
      row.append(el('span', '', device.label), button('Удалить', 'small-button danger', async () => {
        if (!confirm(`Удалить устройство «${device.label}»?`)) return;
        try {
          await api(`/api/v1/subscribers/${subscriber.id}/devices/${device.id}`, 'DELETE');
          row.remove();
          toast('Устройство удалено');
        } catch (error) { toast(error.message); }
      }));
      box.append(row);
    }
    $('devices-dialog').showModal();
  } catch (error) { toast(error.message); }
}

function renderApiKeys(keys) {
  $('api-key-list').replaceChildren();
  for (const key of keys) {
    const row = el('div', 'api-key-row');
    row.append(el('span', '', key.name), button('Отозвать', 'small-button danger', async () => {
      if (!confirm(`Отозвать ключ «${key.name}»? Бот перестанет работать с API.`)) return;
      try { await api(`/api/v1/api-keys/${key.id}`, 'DELETE'); await refresh(); toast('Ключ отозван'); }
      catch (error) { toast(error.message); }
    }));
    $('api-key-list').append(row);
  }
}

function openEdit(kind, item) {
  editing = {kind, id: item.id};
  $('edit-title').textContent = kind === 'host' ? 'Изменить хост' : 'Изменить подписчика';
  $('edit-form').elements.name.value = item.name;
  $('edit-subscription-fields').hidden = kind === 'host';
  $('edit-form').elements.expires_at.value = kind === 'subscriber' && item.expires_at
    ? new Date(item.expires_at).toLocaleString('sv-SE').slice(0, 16).replace(' ', 'T') : '';
  $('edit-form').elements.traffic_limit_gb.value = kind === 'subscriber' ? item.traffic_limit_gb || '' : '';
  $('edit-form').elements.device_limit.value = kind === 'subscriber' ? item.device_limit || '' : '';
  $('edit-error').textContent = '';
  $('edit-dialog').showModal();
}

function isoFromLocal(value) { return value ? new Date(value).toISOString() : null; }

document.querySelectorAll('.nav-item').forEach((item) => item.addEventListener('click', () => setView(item.dataset.view)));
document.querySelectorAll('.close-dialog').forEach((item) => item.addEventListener('click', () => item.closest('dialog').close()));
for (const [id, dialog] of [['open-import', 'import-dialog'], ['empty-import', 'import-dialog'], ['open-subscriber', 'subscriber-dialog'], ['empty-subscriber', 'subscriber-dialog']]) {
  $(id).addEventListener('click', () => { $(dialog).showModal(); $(dialog).querySelector('.error').textContent = ''; });
}
for (const id of ['open-source', 'empty-source']) {
  $(id).addEventListener('click', () => openSourceDialog(null));
}

$('delete-all-hosts').addEventListener('click', async () => {
  if (!confirm('Вы уверены, что хотите полностью удалить ВСЕ хосты?')) return;
  try {
    await api('/api/v1/hosts', 'DELETE');
    await refresh();
    toast('Все хосты удалены');
  } catch (error) { toast(error.message); }
});

$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('login-error').textContent = '';
  const form = new FormData(event.target);
  try {
    const response = await api('/api/v1/auth/login', 'POST', {username: form.get('username'), password: form.get('password')});
    token = response.token;
    sessionStorage.setItem('relay-token', token);
    event.target.reset();
    await refresh();
  } catch (error) { $('login-error').textContent = error.message; }
});

$('logout').addEventListener('click', async () => {
  try { await api('/api/v1/auth/logout', 'POST'); } catch {}
  showLogin();
});

$('import-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('import-error').textContent = '';
  try {
    const result = await api('/api/v1/hosts/import', 'POST', {text: event.target.elements.text.value});
    event.target.reset();
    $('import-dialog').close();
    await refresh();
    toast(`Добавлено хостов: ${result.hosts.length}`);
  } catch (error) { $('import-error').textContent = error.message; }
});

$('subscriber-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('subscriber-error').textContent = '';
  try {
    await api('/api/v1/subscribers', 'POST', {
      name: event.target.elements.name.value.trim(),
      expires_at: isoFromLocal(event.target.elements.expires_at.value),
      traffic_limit_gb: event.target.elements.traffic_limit_gb.value ? Number(event.target.elements.traffic_limit_gb.value) : null,
      device_limit: event.target.elements.device_limit.value ? Number(event.target.elements.device_limit.value) : null,
    });
    event.target.reset();
    $('subscriber-dialog').close();
    await refresh();
    setView('subscribers');
    toast('Ссылка подписчика создана');
  } catch (error) { $('subscriber-error').textContent = error.message; }
});

$('edit-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('edit-error').textContent = '';
  const body = {name: event.target.elements.name.value.trim()};
  if (editing.kind === 'subscriber') {
    body.expires_at = isoFromLocal(event.target.elements.expires_at.value);
    body.traffic_limit_gb = event.target.elements.traffic_limit_gb.value ? Number(event.target.elements.traffic_limit_gb.value) : null;
    body.device_limit = event.target.elements.device_limit.value ? Number(event.target.elements.device_limit.value) : null;
  }
  const path = editing.kind === 'host' ? 'hosts' : 'subscribers';
  try {
    await api(`/api/v1/${path}/${editing.id}`, 'PATCH', body);
    $('edit-dialog').close();
    await refresh();
    toast('Изменения сохранены');
  } catch (error) { $('edit-error').textContent = error.message; }
});

$('api-key-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('api-key-error').textContent = '';
  try {
    const result = await api('/api/v1/api-keys', 'POST', {name: event.target.elements.name.value.trim()});
    $('api-key-value').value = result.key;
    $('new-api-key').hidden = false;
    await refresh();
    $('api-key-value').select();
    toast('Сохраните ключ: позже он не показывается');
  } catch (error) { $('api-key-error').textContent = error.message; }
});

$('appearance-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('appearance-error').textContent = '';
  try {
    await api('/api/v1/appearance', 'PUT', {
      title: event.target.elements.title.value.trim(),
      support_url: event.target.elements.support_url.value.trim() || null,
    });
    await refresh();
    toast('Оформление подписки сохранено');
  } catch (error) { $('appearance-error').textContent = error.message; }
});

$('bot-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('bot-error').textContent = '';
  const form = event.target.elements;
  const prices = {};
  for (const months of [1, 3, 6, 12]) for (const suffix of ['', '_unlimited']) {
    const key = String(months) + suffix;
    if (form['price_' + key].value) prices[key] = Number(form['price_' + key].value);
  }
  try {
    await api('/api/v1/bot-settings', 'PUT', {
      enabled: form.enabled.checked,
      bot_token: form.bot_token.value.trim() || null,
      merchant_id: form.merchant_id.value.trim() || null,
      merchant_secret: form.merchant_secret.value.trim() || null,
      admin_telegram_id: form.admin_telegram_id.value ? Number(form.admin_telegram_id.value) : null,
      offer_url: form.offer_url.value.trim() || null,
      tutorial_text: form.tutorial_text.value.trim(),
      default_device_limit: form.default_device_limit.value ? Number(form.default_device_limit.value) : null,
      prices,
    });
    await refresh();
    toast('Настройки бота сохранены');
  } catch (error) { $('bot-error').textContent = error.message; }
});

$('source-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('source-error').textContent = '';
  const id = $('source-id').value;
  const body = {
    name: event.target.elements.name.value.trim(),
    url: event.target.elements.url.value.trim(),
    refresh_interval_minutes: Number(event.target.elements.refresh_interval_minutes.value),
  };
  try {
    if (id) {
      await api(`/api/v1/sources/${id}`, 'PATCH', body);
      toast('Источник обновлён');
    } else {
      await api('/api/v1/sources', 'POST', body);
      toast('Источник добавлен');
    }
    $('source-dialog').close();
    await refresh();
    setView('sources');
  } catch (error) { $('source-error').textContent = error.message; }
});


// Harvester controls
$('harvester-run-btn').addEventListener('click', async () => {
  try {
    await api('/api/v1/harvester/run', 'POST');
    toast('Запуск парсера');
    await loadHarvesterStatus();
  } catch (e) { toast('Ошибка запуска: ' + e.message); }
});

$('harvester-save-settings').addEventListener('click', async () => {
  try {
    const enabled = $('harvester-auto-enabled').checked;
    const interval = Number($('harvester-interval').value);
    await api('/api/v1/harvester/settings', 'PUT', { enabled, interval_minutes: interval });
    toast('Настройки сохранены');
  } catch (e) { toast('Ошибка сохранения настроек: ' + e.message); }
});

async function loadHarvesterStatus() {
  try {
    const res = await api('/api/v1/harvester/status');
    $('harvester-status-text').textContent = res.status === 'running' ? 'Выполняется' : 'Ожидание';
    let formattedTime = '—';
    if (res.last_run) {
      try {
        formattedTime = new Date(res.last_run).toLocaleString('ru-RU', { timeZone: 'Europe/Moscow', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
      } catch {
        formattedTime = res.last_run;
      }
    }
    $('harvester-last-run').textContent = formattedTime;
    $('harvester-log').textContent = res.logs || 'Логи пока пусты...';
    $('harvester-auto-enabled').checked = res.enabled;
    const interval = String(res.interval_minutes);
    if (res.interval_minutes) $('harvester-interval').value = interval;
  } catch { }
}

if (token) refresh().catch(() => showLogin());
