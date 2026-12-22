'use strict';
const api = '/api/admin/federation';
const byId = (id) => document.getElementById(id);
const fieldset = document.querySelector('fieldset');
const roles = ['Disabled', 'Viewer', 'Editor', 'Admin'];
const fields = [
  ['issuer', 'Identity provider'],
  ['metadata', 'Service provider metadata'],
  ['acs', 'Assertion consumer'],
  ['logout', 'Single logout'],
  ['soap', 'Keycloak logout service'],
  ['scim', 'SCIM service'],
  ['certificate_expires', 'Service provider certificate expiry'],
];
let current;
const selects = new Map();
function append(parent, tag, text) {
  const element = document.createElement(tag);
  element.textContent = text;
  parent.appendChild(element);
  return element;
}
function render(data) {
  current = data;
  byId('source').textContent = data.overridden ? 'Saved override' : 'File defaults';
  byId('enabled').checked = data.settings.saml_enabled;
  byId('auto').checked = data.settings.auto_login;
  byId('bulk').value = data.settings.scim_bulk_max_operations;
  byId('timeout').value = data.settings.request_timeout_seconds;
  byId('name').value = data.settings.display_name;
  byId('reset').disabled = !data.overridden;
  byId('groups').replaceChildren();
  selects.clear();
  for (const group of data.groups) {
    const row = append(byId('groups'), 'tr', '');
    append(row, 'td', group.name);
    append(row, 'td', group.members);
    append(row, 'td', group.maximum);
    const select = append(append(row, 'td', ''), 'select', '');
    select.setAttribute('aria-label', group.name + ' role');
    for (const role of roles.slice(0, roles.indexOf(group.maximum) + 1)) {
      select.add(new Option(role, role));
    }
    select.value = group.effective;
    selects.set(group.name, select);
  }
  byId('endpoints').replaceChildren();
  for (const [key, label] of fields) {
    append(byId('endpoints'), 'dt', label);
    append(byId('endpoints'), 'dd', data[key]);
  }
  fieldset.disabled = false;
}
async function load(note = '') {
  fieldset.disabled = true;
  try {
    const res = await fetch(api + '/status', { cache: 'no-store' });
    if (!res.ok) throw new Error();
    render(await res.json());
    byId('message').textContent = note;
  } catch {
    byId('message').textContent = 'Settings unavailable. Check your administrator session and refresh the page.';
  }
}
async function save(reset) {
  const values = {
    saml_enabled: byId('enabled').checked,
    auto_login: byId('auto').checked,
    display_name: byId('name').value.trim(),
    scim_bulk_max_operations: byId('bulk').valueAsNumber,
    request_timeout_seconds: byId('timeout').valueAsNumber,
    scim_group_roles: Object.fromEntries(current.groups.filter((g) =>
      selects.get(g.name).value !== g.maximum).map((g) => [g.name, selects.get(g.name).value])),
  };
  const next = reset ? current.defaults : values;
  const changed = current.groups.filter((g) => (next.scim_group_roles[g.name] ?? g.maximum) !== g.effective);
  const prompt = [reset ? 'Restore file defaults?' : 'Apply access changes?'];
  if (!next.saml_enabled) prompt.push('New SAML sign-ins will be blocked.');
  for (const g of changed) prompt.push(g.name + ' → ' + (next.scim_group_roles[g.name] ?? g.maximum));
  if (changed.length) prompt.push('Affected sessions will end. Lowering your own role may require the local administrator to restore access.');
  if ((reset || !next.saml_enabled || changed.length) && !window.confirm(prompt.join('\n'))) return;
  fieldset.disabled = true;
  try {
    const res = await fetch(api, {
      method: reset ? 'DELETE' : 'PUT',
      headers: { 'Content-Type': 'application/json', 'If-Match': current.revision, 'X-Grafana-Federation': '1' },
      body: reset ? undefined : JSON.stringify(values),
    });
    if (res.status === 412) {
      byId('message').textContent = 'Another administrator changed the settings. Reload before editing.';
    } else if (!res.ok || res.redirected) {
      byId('message').textContent = 'Could not save. Check the settings and your administrator session.';
    } else {
      await load(reset ? 'File defaults restored.' : 'Settings saved.');
      return;
    }
  } catch {
    byId('message').textContent = 'Connection interrupted. Reload to check whether the change was saved.';
  }
  fieldset.disabled = false;
}
byId('policy').addEventListener('submit', (event) => { event.preventDefault(); save(false); });
byId('reset').onclick = () => save(true);
byId('reload').onclick = () => load();
load();
