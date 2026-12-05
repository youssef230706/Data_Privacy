'use strict';

//
// Developer: Shubham
// File: app.js
// Purpose: Main JS for Employee Management System
// Last updated: May 2026
// TODO: Add more dashboard widgets, improve accessibility
//
// Personalized greeting in the sidebar profile section
function showGreeting() {
  const hour = new Date().getHours();
  let greet = 'Hello';
  if (hour < 12) greet = 'Good morning';
  else if (hour < 18) greet = 'Good afternoon';
  else greet = 'Good evening';
  return greet;
}
//
// End of developer customizations (May 2026)
//
'use strict';

// ── State ──────────────────────────────────────────────────────────────────
const S = {
  employees:   [],
  departments: [],
  projects:    [],
  dependents:  [],
  activeTab:   'dashboard',
  revealSensitive: false,
  user:        null,            // { username, role, name } from /api/me
  empEdit: null, deptEdit: null, projEdit: null, depEdit: null,
  empSort: { col: 'name', asc: true },
  auditData: [], auditFilter: 'all',
};

// ── Helpers ────────────────────────────────────────────────────────────────
const $  = id => document.getElementById(id);
const inr = n  => '₹' + Number(n || 0).toLocaleString('en-IN');
const AV_COLORS = ['av-blue','av-green','av-amber','av-purple','av-red'];
const CHART_COLORS = ['#5b7cfa','#34c98b','#f5a623','#a07cf0','#f25c5c','#22d3ee','#fb923c'];

const isAdmin = () => S.user?.role === 'admin';

async function api(method, url, body) {
  const r = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (r.status === 401) { window.location = '/login'; return {}; }   // session expired
  return r.json();   // 403 returns { error: 'Admins only…' }
}

function flash(id, ok, msg) {
  const el = $(id);
  el.className = 'flash ' + (ok ? 'ok' : 'err');
  el.innerHTML = `<span class="flash-dot"></span>${msg}`;
  setTimeout(() => { el.className = 'flash'; el.innerHTML = ''; }, 3200);
}

// ── Date chip ──────────────────────────────────────────────────────────────
(function setDate() {
  const d = new Date();
  const s = d.toLocaleDateString('en-IN', { weekday:'short', day:'numeric', month:'short', year:'numeric' });
  $('topbar-date').textContent = s;
})();

// ── Navigation ─────────────────────────────────────────────────────────────
const TAB_LABELS = {
  dashboard:   'Overview',
  employees:   'Employees',
  departments: 'Departments',
  projects:    'Projects',
  dependents:  'Dependents',
  audit:       'Audit Log',
};

function navigate(tab) {
  S.activeTab = tab;
  document.querySelectorAll('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.add('hidden'));
  $('tab-' + tab).classList.remove('hidden');
  $('bc-current').textContent = TAB_LABELS[tab];
  $('sb-tab').textContent = TAB_LABELS[tab];
  const wh = $('welcome-message'); if (wh) wh.style.display = (tab === 'dashboard') ? '' : 'none';
  if (tab === 'audit') renderAudit();
}

document.querySelectorAll('.nav-item[data-tab]').forEach(btn =>   // real links (e.g. Security Alerts) navigate normally
  btn.addEventListener('click', () => navigate(btn.dataset.tab))
);

// ── Load all data ──────────────────────────────────────────────────────────
async function reload() {
  const [depts, emps, projs, deps] = await Promise.all([
    api('GET', '/api/departments'),
    api('GET', '/api/employees'),
    api('GET', '/api/projects'),
    api('GET', '/api/dependents'),
  ]);
  S.departments = depts;
  S.employees   = emps;
  S.projects    = projs;
  S.dependents  = deps;

  $('global-loader').classList.add('hidden');
  $('tab-' + S.activeTab).classList.remove('hidden');

  syncSelects();
  renderAll();
}

function syncSelects() {
  const dOpts = S.departments.map(d => `<option value="${d.id}">${d.name}</option>`).join('');
  $('emp-dept').innerHTML  = '<option value="">— Select —</option>' + dOpts;
  $('proj-dept').innerHTML = '<option value="">— None —</option>' + dOpts;
  $('dep-emp').innerHTML   =
    '<option value="">— Select —</option>' +
    S.employees.map(e => `<option value="${e.id}">${e.first_name} ${e.last_name}</option>`).join('');
}

// ── Render all ─────────────────────────────────────────────────────────────
function renderAll() {
  updatePills();
  renderDashboard();
  renderEmployees();
  renderDepartments();
  renderProjects();
  renderDependents();
}

function updatePills() {
  $('pill-employees').textContent   = S.employees.length;
  $('pill-departments').textContent = S.departments.length;
  $('pill-projects').textContent    = S.projects.length;
  $('sb-records').textContent = `${S.employees.length} emp · ${S.departments.length} dept · ${S.projects.length} proj`;
}

// ═══════════════════════════════════════════════════════════════
// DASHBOARD
// ═══════════════════════════════════════════════════════════════
function renderDashboard() {
  if (!isAdmin()) return;   // stats are for admins only
  const payroll = S.employees.reduce((s, e) => s + Number(e.salary), 0);
  const active  = S.projects.filter(p => p.status === 'active').length;

  $('kpi-emp').textContent  = S.employees.length;
  $('kpi-dept').textContent = S.departments.length;
  $('kpi-proj').textContent = active;
  // compact payroll e.g. ₹7.2L
  const lakh = payroll / 1e5;
  $('kpi-sal').textContent  = lakh >= 100
    ? '₹' + (payroll / 1e7).toFixed(1) + 'Cr'
    : '₹' + lakh.toFixed(1) + 'L';

  drawDonut();
  drawBar();
  drawRecent();
}

function drawDonut() {
  const canvas = $('donut-canvas');
  const ctx = canvas.getContext('2d');
  const W = canvas.width, H = canvas.height;
  const cx = W / 2, cy = H / 2;
  const outer = 60, inner = 36;

  ctx.clearRect(0, 0, W, H);

  const segments = S.departments.map((d, i) => ({
    name:  d.name,
    count: S.employees.filter(e => e.department_id === d.id).length,
    color: CHART_COLORS[i % CHART_COLORS.length],
  })).filter(s => s.count > 0);

  const total = segments.reduce((s, x) => s + x.count, 0);
  if (!total) return;

  let angle = -Math.PI / 2;
  segments.forEach(seg => {
    const sweep = (seg.count / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, outer, angle, angle + sweep);
    ctx.closePath();
    ctx.fillStyle = seg.color;
    ctx.fill();
    angle += sweep;
  });

  // gap lines
  angle = -Math.PI / 2;
  segments.forEach(seg => {
    const sweep = (seg.count / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, outer + 2, angle, angle + sweep);
    ctx.strokeStyle = '#1a1d26';
    ctx.lineWidth = 2;
    ctx.stroke();
    angle += sweep;
  });

  // inner hole
  ctx.beginPath();
  ctx.arc(cx, cy, inner, 0, Math.PI * 2);
  ctx.fillStyle = '#1a1d26';
  ctx.fill();

  // center label
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillStyle = '#e4e8f4';
  ctx.font = "bold 18px 'DM Sans', sans-serif";
  ctx.fillText(total, cx, cy - 5);
  ctx.fillStyle = '#4e5470';
  ctx.font = "9px 'DM Sans', sans-serif";
  ctx.fillText('staff', cx, cy + 9);

  // legend with bar
  const legend = $('donut-legend');
  legend.innerHTML = segments.map(seg => `
    <div class="leg-item">
      <span class="leg-name">${seg.name.split(' ')[0]}</span>
      <div class="leg-bar-track">
        <div class="leg-bar-fill" style="width:${(seg.count/total*100).toFixed(0)}%;background:${seg.color}"></div>
      </div>
      <span class="leg-count">${seg.count}</span>
    </div>`
  ).join('');
}

function drawBar() {
  const canvas = $('bar-canvas');
  // make canvas fill its container
  const parent = canvas.parentElement;
  canvas.width  = parent.clientWidth || 400;
  canvas.height = 190;

  const ctx = canvas.getContext('2d');
  const W = canvas.width, H = canvas.height;
  ctx.clearRect(0, 0, W, H);

  const projs = S.projects.slice(0, 7);
  if (!projs.length) return;

  const pad = { t: 10, r: 10, b: 44, l: 10 };
  const cW  = W - pad.l - pad.r;
  const cH  = H - pad.t - pad.b;
  const max = Math.max(...projs.map(p => p.budget), 1);
  const bw  = cW / projs.length;
  const gap = bw * 0.28;

  // subtle grid lines
  ctx.strokeStyle = '#2e3347';
  ctx.lineWidth   = 1;
  [0.25, 0.5, 0.75, 1].forEach(frac => {
    const y = pad.t + cH - frac * cH;
    ctx.beginPath();
    ctx.moveTo(pad.l, y);
    ctx.lineTo(W - pad.r, y);
    ctx.stroke();
  });

  projs.forEach((p, i) => {
    const barH = (p.budget / max) * cH;
    const x    = pad.l + i * bw + gap / 2;
    const y    = pad.t + cH - barH;
    const w    = bw - gap;
    const col  = CHART_COLORS[i % CHART_COLORS.length];

    // ghost bar
    ctx.fillStyle = col + '18';
    ctx.fillRect(x, pad.t, w, cH);

    // actual bar with rounded top
    const r = Math.min(4, w / 2, barH);
    ctx.fillStyle = col;
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.lineTo(x + w, y + barH);
    ctx.lineTo(x, y + barH);
    ctx.lineTo(x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.closePath();
    ctx.fill();

    // label
    const label = p.name.length > 10 ? p.name.slice(0, 9) + '…' : p.name;
    ctx.fillStyle = '#4e5470';
    ctx.font = "10px 'DM Mono', monospace";
    ctx.textAlign = 'center';
    ctx.fillText(label, x + w / 2, H - pad.b + 14);

    // value
    if (barH > 20) {
      const val = p.budget >= 1e6
        ? '₹' + (p.budget / 1e5).toFixed(0) + 'L'
        : '₹' + (p.budget / 1e3).toFixed(0) + 'K';
      ctx.fillStyle = '#a8afc7';
      ctx.font = "9px 'DM Mono', monospace";
      ctx.fillText(val, x + w / 2, y - 4);
    }
  });
}

function drawRecent() {
  const ul = $('recent-list');
  ul.innerHTML = S.employees.slice(0, 6).map((e, i) => {
    const init = (e.first_name[0] + e.last_name[0]).toUpperCase();
    const dept = e.department?.name ?? 'No dept';
    const cls  = AV_COLORS[i % AV_COLORS.length];
    return `
      <li class="recent-row">
        <div class="avatar ${cls}">${init}</div>
        <div class="recent-info">
          <div class="recent-name">${e.first_name} ${e.last_name}</div>
          <div class="recent-dept">${dept}</div>
        </div>
        <div class="recent-sal">${inr(e.salary)}</div>
      </li>`;
  }).join('');
}

// ═══════════════════════════════════════════════════════════════
// EMPLOYEES
// ═══════════════════════════════════════════════════════════════
function sortedEmps() {
  const { col, asc } = S.empSort;
  return [...S.employees].sort((a, b) => {
    let va, vb;
    switch (col) {
      case 'name':   va = `${a.first_name} ${a.last_name}`; vb = `${b.first_name} ${b.last_name}`; break;
      case 'email':  va = a.email;  vb = b.email;  break;
      case 'phone':  va = a.phone;  vb = b.phone;  break;
      case 'dept':   va = a.department?.name ?? ''; vb = b.department?.name ?? ''; break;
      case 'salary': return asc ? a.salary - b.salary : b.salary - a.salary;
      default:       va = ''; vb = '';
    }
    return asc ? (va||'').localeCompare(vb||'') : (vb||'').localeCompare(va||'');
  });
}

// Detect a record left behind by the data-tampering attack (Youssef):
// the attacker overwrites names with "CORRUPTED DATA" and emails with hacked_*@evil.com
function isCorrupted(e) {
  const fn = (e.first_name || '').toUpperCase();
  const ln = (e.last_name  || '').toUpperCase();
  const mail = (e.email || '').toLowerCase();
  return (fn === 'CORRUPTED' && ln === 'DATA') || mail.startsWith('hacked_');
}

function deptPillClass(name) {
  const map = {
    'Engineering': 'dp-blue', 'Information Technology': 'dp-purple',
    'Marketing': 'dp-amber', 'Finance': 'dp-green',
    'Human Resources': 'dp-pink', 'Operations': 'dp-cyan',
  };
  if (map[name]) return map[name];
  const cls = ['dp-blue','dp-green','dp-amber','dp-purple','dp-cyan','dp-pink'];
  let h = 0; for (const c of (name || '')) h = (h + c.charCodeAt(0)) % cls.length;
  return cls[h];
}

function empFiltered() {
  let rows = sortedEmps();
  const q = (S.empQuery || '').trim().toLowerCase();
  if (q) rows = rows.filter(e =>
    `${e.first_name} ${e.last_name} ${e.email || ''} ${e.phone || ''}`.toLowerCase().includes(q));
  if (S.empFilterDept) rows = rows.filter(e => (e.department_id || '') === S.empFilterDept);
  return rows;
}

const EMP_PAGE_SIZE = 8;

function renderEmployees() {
  // stat cards (real numbers)
  if ($('stat-emp'))  $('stat-emp').textContent  = S.employees.length;
  if ($('stat-dept')) $('stat-dept').textContent = S.departments.length;
  if ($('stat-pay'))  $('stat-pay').textContent  = inr(S.employees.reduce((t, e) => t + Number(e.salary || 0), 0));

  // department filter options (keep current selection)
  const filterSel = $('emp-dept-filter');
  if (filterSel) {
    const cur = S.empFilterDept || '';
    filterSel.innerHTML = '<option value="">All Departments</option>' +
      S.departments.map(d => `<option value="${d.id}">${d.name}</option>`).join('');
    filterSel.value = cur;
  }

  const all   = empFiltered();
  const nBad  = all.filter(isCorrupted).length;
  updateBreachMode(all, nBad);
  const pages = Math.max(1, Math.ceil(all.length / EMP_PAGE_SIZE));
  if (!S.empPage || S.empPage < 1) S.empPage = 1;
  if (S.empPage > pages) S.empPage = pages;
  const start = (S.empPage - 1) * EMP_PAGE_SIZE;
  const rows  = all.slice(start, start + EMP_PAGE_SIZE);

  const countEl = $('emp-count');
  countEl.textContent = nBad ? `☠ ${nBad} TAMPERED / ${all.length}` : `${all.length} employees`;
  countEl.classList.toggle('count-breached', nBad > 0);

  const tbody = $('emp-tbody');
  if (!all.length) {
    tbody.innerHTML = `<tr><td class="empty-cell" colspan="6">No employee records found</td></tr>`;
  } else {
    tbody.innerHTML = rows.map(e => {
      const bad   = isCorrupted(e);
      const dept  = e.department?.name ?? '—';
      const sel   = S.empEdit?.id === e.id;
      const init  = bad ? '☠' : ((e.first_name[0] || '?') + (e.last_name[0] || '')).toUpperCase();
      const avCls = bad ? 'av-breach' : AV_COLORS[Math.abs(e.id.charCodeAt(0) - 97) % AV_COLORS.length];
      const email = e.email ? e.email : '—';
      const reveal = S.revealSensitive;
      const phone = e.phone ? (reveal ? e.phone : '•••• ••••') : '—';
      const salary = (e.salary === null || e.salary === undefined) ? '—'
                     : (reveal ? inr(e.salary) : '₹ ••••');
      const deptCell = e.department?.name
        ? `<span class="badge-pill ${deptPillClass(dept)}">${dept}</span>` : '<span class="muted">—</span>';
      return `
      <tr class="${sel ? 'row-selected' : ''} ${bad ? 'corrupted' : ''}" data-id="${e.id}">
        <td>
          <div class="cell-emp">
            <div class="avatar ${avCls}">${init}</div>
            <div>
              <div class="td-name">${bad ? '💀 ' : ''}${e.first_name} ${e.last_name}${bad ? ' <span class="tamper-tag">TAMPERED</span>' : ''}</div>
              <div class="td-id">…${e.id.slice(-6)}</div>
            </div>
          </div>
        </td>
        <td><span class="cell-ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 5L2 7"/></svg></span>${email}</td>
        <td class="td-mono"><span class="cell-ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.13.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.57 2.81.7A2 2 0 0 1 22 16.92z"/></svg></span>${phone}</td>
        <td>${deptCell}</td>
        <td class="td-right td-green">${salary}</td>
        <td class="td-right">
          <div class="row-acts" id="era-${e.id}">
            <button class="act-btn act-edit" data-edit="${e.id}" title="Edit">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
            </button>
            <button class="act-btn act-del" data-del="${e.id}" title="Delete">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6M9 6V4h6v2"/></svg>
            </button>
          </div>
        </td>
      </tr>`;
    }).join('');
  }

  $('emp-foot-info').textContent = all.length
    ? `Showing ${start + 1} to ${Math.min(start + EMP_PAGE_SIZE, all.length)} of ${all.length} employees`
    : 'No employees';
  renderEmpPager(pages);

  document.querySelectorAll('#tab-employees th.sortable').forEach(th => {
    th.classList.remove('asc', 'desc');
    if (th.dataset.col === S.empSort.col) th.classList.add(S.empSort.asc ? 'asc' : 'desc');
  });

  // edit
  tbody.querySelectorAll('[data-edit]').forEach(btn =>
    btn.addEventListener('click', () => {
      const emp = S.employees.find(e => e.id === btn.dataset.edit);
      if (emp) beginEditEmp(emp);
    }));
  // double-click a row also edits
  tbody.querySelectorAll('tr[data-id]').forEach(row =>
    row.addEventListener('dblclick', () => {
      const emp = S.employees.find(e => e.id === row.dataset.id);
      if (emp) beginEditEmp(emp);
    }));
  // delete with inline confirm
  tbody.querySelectorAll('[data-del]').forEach(btn =>
    btn.addEventListener('click', ev => {
      ev.stopPropagation();
      const id  = btn.dataset.del;
      const box = $('era-' + id);
      box.innerHTML = `
        <span class="confirm-row">
          <span>Delete?</span>
          <button class="btn btn-danger btn-sm" data-yes="${id}">Yes</button>
          <button class="btn btn-ghost btn-sm" data-no>No</button>
        </span>`;
      box.querySelector('[data-yes]').onclick = () => deleteEmp(id);
      box.querySelector('[data-no]').onclick  = () => renderEmployees();
    }));
}

function renderEmpPager(pages) {
  const el = $('emp-pager');
  if (!el) return;
  if (pages <= 1) { el.innerHTML = ''; return; }
  let html = `<button class="pg-btn" data-pg="prev" ${S.empPage <= 1 ? 'disabled' : ''}>&lsaquo;</button>`;
  for (let i = 1; i <= pages; i++)
    html += `<button class="pg-btn ${i === S.empPage ? 'active' : ''}" data-pg="${i}">${i}</button>`;
  html += `<button class="pg-btn" data-pg="next" ${S.empPage >= pages ? 'disabled' : ''}>&rsaquo;</button>`;
  el.innerHTML = html;
  el.querySelectorAll('[data-pg]').forEach(b => b.onclick = () => {
    const v = b.dataset.pg;
    if (v === 'prev') S.empPage--;
    else if (v === 'next') S.empPage++;
    else S.empPage = +v;
    renderEmployees();
  });
}

// sort clicks
document.querySelectorAll('#tab-employees th.sortable').forEach(th =>
  th.addEventListener('click', () => {
    S.empSort.asc = S.empSort.col === th.dataset.col ? !S.empSort.asc : true;
    S.empSort.col = th.dataset.col;
    renderEmployees();
  })
);

function clearEmpForm() {
  ['emp-fname','emp-lname','emp-email','emp-phone','emp-salary'].forEach(id => $(id).value = '');
  $('emp-dept').value = '';
  S.empEdit = null;
  $('emp-add-btn').classList.remove('hidden');
  $('emp-upd-btn').classList.add('hidden');
  $('emp-cancel').classList.add('hidden');
  $('emp-mode-badge').textContent = 'New';
  $('emp-mode-badge').classList.remove('edit-mode');
  const fp = $('emp-form-panel'); if (fp) fp.classList.add('hidden');
}

function beginEditEmp(e) {
  if (!isAdmin()) return;   // employees are read-only
  const fp = $('emp-form-panel'); if (fp) fp.classList.remove('hidden');
  S.empEdit = e;
  $('emp-fname').value  = e.first_name;
  $('emp-lname').value  = e.last_name;
  $('emp-email').value  = e.email;
  $('emp-phone').value  = e.phone || '';
  $('emp-salary').value = e.salary;
  $('emp-dept').value   = e.department_id || '';
  $('emp-add-btn').classList.add('hidden');
  $('emp-upd-btn').classList.remove('hidden');
  $('emp-cancel').classList.remove('hidden');
  $('emp-mode-badge').textContent = 'Editing';
  $('emp-mode-badge').classList.add('edit-mode');
  renderEmployees();
  const panel = $('emp-form-panel'); if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'center' });
  $('emp-fname').focus();
}

$('emp-cancel').onclick = () => { clearEmpForm(); renderEmployees(); };

$('emp-add-btn').onclick = async () => {
  const fn = $('emp-fname').value.trim();
  const ln = $('emp-lname').value.trim();
  const em = $('emp-email').value.trim();
  if (!fn || !ln || !em) { flash('emp-flash', false, 'First name, last name and email are required'); return; }
  const res = await api('POST', '/api/employees', {
    first_name: fn, last_name: ln, email: em,
    phone: $('emp-phone').value.trim(),
    salary: Number($('emp-salary').value) || 0,
    department_id: $('emp-dept').value || null,
  });
  if (res.error) { flash('emp-flash', false, res.error); return; }
  flash('emp-flash', true, 'Employee added successfully');
  clearEmpForm();
  await reload();
};

$('emp-upd-btn').onclick = async () => {
  if (!S.empEdit) return;
  const res = await api('PUT', `/api/employees/${S.empEdit.id}`, {
    first_name: $('emp-fname').value.trim(),
    last_name:  $('emp-lname').value.trim(),
    email:      $('emp-email').value.trim(),
    phone:      $('emp-phone').value.trim(),
    salary:     Number($('emp-salary').value) || 0,
    department_id: $('emp-dept').value || null,
  });
  if (res.error) { flash('emp-flash', false, res.error); return; }
  flash('emp-flash', true, 'Record updated');
  clearEmpForm();
  await reload();
};

async function deleteEmp(id) {
  await api('DELETE', `/api/employees/${id}`);
  if (S.empEdit?.id === id) clearEmpForm();
  await reload();
}

// ═══════════════════════════════════════════════════════════════
// DEPARTMENTS
// ═══════════════════════════════════════════════════════════════
function renderDepartments() {
  const tbody = $('dept-tbody');
  $('dept-count').textContent    = S.departments.length + ' records';
  $('dept-foot-info').textContent = `${S.departments.length} department${S.departments.length !== 1 ? 's' : ''}`;

  if (!S.departments.length) {
    tbody.innerHTML = `<tr><td class="empty-cell" colspan="4">No departments found</td></tr>`;
    return;
  }

  tbody.innerHTML = S.departments.map(d => {
    const ec = S.employees.filter(e => e.department_id === d.id).length;
    const sel = S.deptEdit?.id === d.id;
    return `
      <tr class="${sel ? 'row-selected' : ''}" data-id="${d.id}">
        <td>
          <div class="td-name">${d.name}</div>
          <div class="td-id">…${d.id.slice(-6)}</div>
        </td>
        <td class="td-right td-mono td-green">${inr(d.budget)}</td>
        <td><span class="badge badge-dept">${ec} employee${ec !== 1 ? 's' : ''}</span></td>
        <td class="td-right">
          <div class="row-acts" id="dra-${d.id}">
            <button class="btn btn-ghost btn-sm" data-edit="${d.id}">Edit</button>
            <button class="icon-btn" data-del="${d.id}" title="Delete">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6M9 6V4h6v2"/></svg>
            </button>
          </div>
        </td>
      </tr>`;
  }).join('');

  tbody.querySelectorAll('[data-edit]').forEach(btn =>
    btn.onclick = () => {
      const d = S.departments.find(x => x.id === btn.dataset.edit);
      if (d) beginEditDept(d);
    }
  );

  tbody.querySelectorAll('[data-del]').forEach(btn =>
    btn.addEventListener('click', ev => {
      ev.stopPropagation();
      const id  = btn.dataset.del;
      const box = $('dra-' + id);
      box.innerHTML = `
        <span class="confirm-row">
          <span>Delete?</span>
          <button class="btn btn-danger btn-sm" data-yes="${id}">Yes</button>
          <button class="btn btn-ghost btn-sm" data-no>No</button>
        </span>`;
      box.querySelector('[data-yes]').onclick = () => deleteDept(id);
      box.querySelector('[data-no]').onclick  = () => renderDepartments();
    })
  );
}

function clearDeptForm() {
  $('dept-name').value = ''; $('dept-budget').value = '';
  S.deptEdit = null;
  $('dept-add-btn').classList.remove('hidden');
  $('dept-upd-btn').classList.add('hidden');
  $('dept-cancel').classList.add('hidden');
  $('dept-mode-badge').textContent = 'New';
  $('dept-mode-badge').classList.remove('edit-mode');
}

function beginEditDept(d) {
  S.deptEdit = d;
  $('dept-name').value   = d.name;
  $('dept-budget').value = d.budget;
  $('dept-add-btn').classList.add('hidden');
  $('dept-upd-btn').classList.remove('hidden');
  $('dept-cancel').classList.remove('hidden');
  $('dept-mode-badge').textContent = 'Editing';
  $('dept-mode-badge').classList.add('edit-mode');
  renderDepartments();
  $('dept-name').focus();
}

$('dept-cancel').onclick = () => { clearDeptForm(); renderDepartments(); };

$('dept-add-btn').onclick = async () => {
  const name = $('dept-name').value.trim();
  if (!name) { flash('dept-flash', false, 'Department name is required'); return; }
  const res = await api('POST', '/api/departments', { name, budget: Number($('dept-budget').value) || 0 });
  if (res.error) { flash('dept-flash', false, res.error); return; }
  flash('dept-flash', true, 'Department added');
  clearDeptForm();
  await reload();
};

$('dept-upd-btn').onclick = async () => {
  if (!S.deptEdit) return;
  await api('PUT', `/api/departments/${S.deptEdit.id}`, {
    name:   $('dept-name').value.trim(),
    budget: Number($('dept-budget').value) || 0,
  });
  flash('dept-flash', true, 'Record updated');
  clearDeptForm();
  await reload();
};

async function deleteDept(id) {
  await api('DELETE', `/api/departments/${id}`);
  if (S.deptEdit?.id === id) clearDeptForm();
  await reload();
}

// ═══════════════════════════════════════════════════════════════
// PROJECTS
// ═══════════════════════════════════════════════════════════════
function renderProjects() {
  const tbody = $('proj-tbody');
  $('proj-count').textContent    = S.projects.length + ' records';
  $('proj-foot-info').textContent = `${S.projects.length} project${S.projects.length !== 1 ? 's' : ''}`;

  if (!S.projects.length) {
    tbody.innerHTML = `<tr><td class="empty-cell" colspan="6">No projects found</td></tr>`;
    return;
  }

  tbody.innerHTML = S.projects.map(p => {
    const sel = S.projEdit?.id === p.id;
    return `
      <tr class="${sel ? 'row-selected' : ''}" data-id="${p.id}">
        <td>
          <div class="td-name">${p.name}</div>
          <div class="td-id">…${p.id.slice(-6)}</div>
        </td>
        <td class="td-right td-mono td-green">${inr(p.budget)}</td>
        <td><span class="badge badge-${p.status}">${p.status.replace('_', ' ')}</span></td>
        <td>${p.department?.name ?? '—'}</td>
        <td class="td-mono" style="font-size:12px">${p.start_date ?? '—'}</td>
        <td class="td-right">
          <div class="row-acts" id="pra-${p.id}">
            <button class="btn btn-ghost btn-sm" data-edit="${p.id}">Edit</button>
            <button class="icon-btn" data-del="${p.id}" title="Delete">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6M9 6V4h6v2"/></svg>
            </button>
          </div>
        </td>
      </tr>`;
  }).join('');

  tbody.querySelectorAll('[data-edit]').forEach(btn =>
    btn.onclick = () => {
      const p = S.projects.find(x => x.id === btn.dataset.edit);
      if (p) beginEditProj(p);
    }
  );

  tbody.querySelectorAll('[data-del]').forEach(btn =>
    btn.addEventListener('click', ev => {
      ev.stopPropagation();
      const id  = btn.dataset.del;
      const box = $('pra-' + id);
      box.innerHTML = `
        <span class="confirm-row">
          <span>Delete?</span>
          <button class="btn btn-danger btn-sm" data-yes="${id}">Yes</button>
          <button class="btn btn-ghost btn-sm" data-no>No</button>
        </span>`;
      box.querySelector('[data-yes]').onclick = () => deleteProj(id);
      box.querySelector('[data-no]').onclick  = () => renderProjects();
    })
  );
}

function clearProjForm() {
  ['proj-name','proj-budget','proj-start','proj-end'].forEach(id => $(id).value = '');
  $('proj-status').value = 'active'; $('proj-dept').value = '';
  S.projEdit = null;
  $('proj-add-btn').classList.remove('hidden');
  $('proj-upd-btn').classList.add('hidden');
  $('proj-cancel').classList.add('hidden');
  $('proj-mode-badge').textContent = 'New';
  $('proj-mode-badge').classList.remove('edit-mode');
}

function beginEditProj(p) {
  S.projEdit = p;
  $('proj-name').value   = p.name;
  $('proj-budget').value = p.budget;
  $('proj-status').value = p.status;
  $('proj-dept').value   = p.department_id || '';
  $('proj-start').value  = p.start_date || '';
  $('proj-end').value    = p.end_date   || '';
  $('proj-add-btn').classList.add('hidden');
  $('proj-upd-btn').classList.remove('hidden');
  $('proj-cancel').classList.remove('hidden');
  $('proj-mode-badge').textContent = 'Editing';
  $('proj-mode-badge').classList.add('edit-mode');
  renderProjects();
  $('proj-name').focus();
}

$('proj-cancel').onclick = () => { clearProjForm(); renderProjects(); };

$('proj-add-btn').onclick = async () => {
  const name = $('proj-name').value.trim();
  if (!name) { flash('proj-flash', false, 'Project name is required'); return; }
  const res = await api('POST', '/api/projects', {
    name,
    budget: Number($('proj-budget').value) || 0,
    status: $('proj-status').value,
    department_id: $('proj-dept').value || null,
    start_date:    $('proj-start').value || null,
    end_date:      $('proj-end').value   || null,
  });
  if (res.error) { flash('proj-flash', false, res.error); return; }
  flash('proj-flash', true, 'Project added');
  clearProjForm();
  await reload();
};

$('proj-upd-btn').onclick = async () => {
  if (!S.projEdit) return;
  await api('PUT', `/api/projects/${S.projEdit.id}`, {
    name:          $('proj-name').value.trim(),
    budget:        Number($('proj-budget').value) || 0,
    status:        $('proj-status').value,
    department_id: $('proj-dept').value || null,
    start_date:    $('proj-start').value || null,
    end_date:      $('proj-end').value   || null,
  });
  flash('proj-flash', true, 'Record updated');
  clearProjForm();
  await reload();
};

async function deleteProj(id) {
  await api('DELETE', `/api/projects/${id}`);
  if (S.projEdit?.id === id) clearProjForm();
  await reload();
}

// ═══════════════════════════════════════════════════════════════
// DEPENDENTS
// ═══════════════════════════════════════════════════════════════
function renderDependents() {
  const tbody = $('dep-tbody');
  $('dep-count').textContent    = S.dependents.length + ' records';
  $('dep-foot-info').textContent = `${S.dependents.length} dependent${S.dependents.length !== 1 ? 's' : ''}`;

  if (!S.dependents.length) {
    tbody.innerHTML = `<tr><td class="empty-cell" colspan="5">No dependent records found</td></tr>`;
    return;
  }

  tbody.innerHTML = S.dependents.map(d => {
    const sel = S.depEdit?.id === d.id;
    return `
      <tr class="${sel ? 'row-selected' : ''}" data-id="${d.id}">
        <td class="td-name">${d.name}</td>
        <td>${d.emp_name}</td>
        <td><span class="badge badge-rel">${d.relationship}</span></td>
        <td class="td-mono" style="font-size:12px">${d.date_of_birth}</td>
        <td class="td-right">
          <div class="row-acts" id="depa-${d.id}">
            <button class="btn btn-ghost btn-sm" data-edit="${d.id}">Edit</button>
            <button class="icon-btn" data-del="${d.id}" title="Delete">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6M9 6V4h6v2"/></svg>
            </button>
          </div>
        </td>
      </tr>`;
  }).join('');

  tbody.querySelectorAll('[data-edit]').forEach(btn =>
    btn.onclick = () => {
      const d = S.dependents.find(x => x.id === btn.dataset.edit);
      if (d) beginEditDep(d);
    }
  );

  tbody.querySelectorAll('[data-del]').forEach(btn =>
    btn.addEventListener('click', ev => {
      ev.stopPropagation();
      const id  = btn.dataset.del;
      const box = $('depa-' + id);
      box.innerHTML = `
        <span class="confirm-row">
          <span>Delete?</span>
          <button class="btn btn-danger btn-sm" data-yes="${id}">Yes</button>
          <button class="btn btn-ghost btn-sm" data-no>No</button>
        </span>`;
      box.querySelector('[data-yes]').onclick = () => deleteDep(id);
      box.querySelector('[data-no]').onclick  = () => renderDependents();
    })
  );
}

function clearDepForm() {
  $('dep-emp').value = ''; $('dep-name').value = '';
  $('dep-rel').value = ''; $('dep-dob').value   = '';
  S.depEdit = null;
  $('dep-add-btn').classList.remove('hidden');
  $('dep-upd-btn').classList.add('hidden');
  $('dep-cancel').classList.add('hidden');
  $('dep-mode-badge').textContent = 'New';
  $('dep-mode-badge').classList.remove('edit-mode');
}

function beginEditDep(d) {
  S.depEdit = d;
  $('dep-emp').value  = d.employee_id;
  $('dep-name').value = d.name;
  $('dep-rel').value  = d.relationship;
  $('dep-dob').value  = d.date_of_birth;
  $('dep-add-btn').classList.add('hidden');
  $('dep-upd-btn').classList.remove('hidden');
  $('dep-cancel').classList.remove('hidden');
  $('dep-mode-badge').textContent = 'Editing';
  $('dep-mode-badge').classList.add('edit-mode');
  renderDependents();
  $('dep-name').focus();
}

$('dep-cancel').onclick = () => { clearDepForm(); renderDependents(); };

$('dep-add-btn').onclick = async () => {
  const empId = $('dep-emp').value;
  const name  = $('dep-name').value.trim();
  const rel   = $('dep-rel').value;
  const dob   = $('dep-dob').value;
  if (!empId || !name || !rel || !dob) { flash('dep-flash', false, 'All fields are required'); return; }
  const res = await api('POST', '/api/dependents', { employee_id: empId, name, relationship: rel, date_of_birth: dob });
  if (res.error) { flash('dep-flash', false, res.error); return; }
  flash('dep-flash', true, 'Dependent added');
  clearDepForm();
  await reload();
};

$('dep-upd-btn').onclick = async () => {
  if (!S.depEdit) return;
  await api('PUT', `/api/dependents/${S.depEdit.id}`, {
    employee_id:   $('dep-emp').value,
    name:          $('dep-name').value.trim(),
    relationship:  $('dep-rel').value,
    date_of_birth: $('dep-dob').value,
  });
  flash('dep-flash', true, 'Record updated');
  clearDepForm();
  await reload();
};

async function deleteDep(id) {
  await api('DELETE', `/api/dependents/${id}`);
  if (S.depEdit?.id === id) clearDepForm();
  await reload();
}

// ── Boot ───────────────────────────────────────────────────────────────────
async function boot() {
  S.user = await api('GET', '/api/me');
  if (!S.user.role) return;

  const initials = (S.user.name || 'U').split(/\s+/).map(w => w[0]).slice(0, 2).join('').toUpperCase();
  $('profile-name').textContent = S.user.name;
  $('profile-role').textContent = isAdmin() ? 'Administrator' : 'Employee';
  $('profile-role').classList.add(isAdmin() ? 'role-admin' : 'role-employee');
  ['user-ava', 'sp-ava'].forEach(id => { if ($(id)) $(id).textContent = initials; });
  if ($('um-name')) $('um-name').textContent = S.user.name;
  if ($('um-role')) $('um-role').textContent = isAdmin() ? 'Administrator' : 'Employee';

  if (!isAdmin()) {
    // read-only mode: hide forms, edit/delete buttons and the stats dashboard
    document.body.classList.add('read-only');
    document.querySelector('.nav-item[data-tab="dashboard"]').remove();
    $('tab-dashboard').remove();
    document.querySelectorAll('.table-foot span:first-child').forEach(s => s.textContent = 'Read-only access');
    $('welcome-message').querySelector('p').textContent = 'You are signed in as an employee. You can view records but not change them.';
    navigate('employees');
  } else {
    navigate('dashboard');
  }
  reload();
}
boot();


/* ════════════════════════════════════════════════════════════════════════════
   UI add-ons (Youssef): collapsible sidebar + live table search.
   Fully additive — no existing function is modified.
   ════════════════════════════════════════════════════════════════════════════ */
(function () {
  // Collapsible sidebar (remembers the choice per browser)
  const KEY = 'ems.sidebarCollapsed';
  try { if (localStorage.getItem(KEY) === '1') document.body.classList.add('sidebar-collapsed'); } catch (e) {}
  const toggle = document.getElementById('sidebar-toggle');
  if (toggle) toggle.addEventListener('click', () => {
    const collapsed = document.body.classList.toggle('sidebar-collapsed');
    try { localStorage.setItem(KEY, collapsed ? '1' : '0'); } catch (e) {}
  });

  // Live search: filters the rows of whichever table tab is open
  const search = document.getElementById('global-search');
  if (search) {
    const activeTbody = () => {
      const panel = document.querySelector('.tab-panel:not(.hidden)');
      return panel ? panel.querySelector('tbody') : null;
    };
    const apply = () => {
      const q = search.value.trim().toLowerCase();
      const tb = activeTbody();
      if (!tb) return;
      tb.querySelectorAll('tr').forEach(tr => {
        if (tr.querySelector('.empty-cell')) return;
        tr.style.display = (!q || tr.textContent.toLowerCase().includes(q)) ? '' : 'none';
      });
    };
    search.addEventListener('input', apply);
    // clear the box when switching tabs so filters don't carry over
    document.querySelectorAll('.nav-item').forEach(n =>
      n.addEventListener('click', () => { search.value = ''; }));
  }
})();


/* ════════════════════════════════════════════════════════════════════════════
   Employees page controls (Youssef): search, dept filter, export, add, user menu
   ════════════════════════════════════════════════════════════════════════════ */
function exportEmployeesCSV() {
  const rows = empFiltered();
  const head = ['First name', 'Last name', 'Email', 'Phone', 'Department', 'Salary'];
  const body = rows.map(e => [e.first_name, e.last_name, e.email || '', e.phone || '',
                              e.department?.name || '', e.salary ?? '']);
  const esc = c => `"${String(c).replace(/"/g, '""')}"`;
  const csv = [head, ...body].map(r => r.map(esc).join(',')).join('\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  const a = document.createElement('a');
  a.href = url; a.download = 'employees.csv'; a.click();
  URL.revokeObjectURL(url);
}

(function empControls() {
  const search = document.getElementById('emp-search');
  if (search) search.addEventListener('input', () => { S.empQuery = search.value; S.empPage = 1; renderEmployees(); });

  const filter = document.getElementById('emp-dept-filter');
  if (filter) filter.addEventListener('change', () => { S.empFilterDept = filter.value; S.empPage = 1; renderEmployees(); });

  const exportBtn = document.getElementById('emp-export');
  if (exportBtn) exportBtn.addEventListener('click', exportEmployeesCSV);

  const filterBtn = document.getElementById('emp-filter-btn');
  if (filterBtn) filterBtn.addEventListener('click', () => {
    S.empQuery = ''; S.empFilterDept = ''; S.empPage = 1;
    if (search) search.value = '';
    renderEmployees();
  });

  const addBtn = document.getElementById('emp-add-trigger');
  if (addBtn) addBtn.addEventListener('click', () => {
    if (typeof clearEmpForm === 'function') clearEmpForm();
    const fp = document.getElementById('emp-form-panel');
    if (fp) { fp.classList.remove('hidden'); fp.scrollIntoView({ behavior: 'smooth', block: 'center' }); }
    const f = document.getElementById('emp-fname'); if (f) f.focus();
  });

  // user chip dropdown
  const chip = document.getElementById('user-chip');
  const menu = document.getElementById('user-menu');
  if (chip && menu) {
    const close = () => menu.classList.add('hidden');
    chip.addEventListener('click', e => {
      if (e.target.closest('.um-logout')) return;        // let the logout link work
      e.stopPropagation();
      menu.classList.toggle('hidden');
    });
    document.addEventListener('click', e => { if (!chip.contains(e.target)) close(); });
  }
})();


/* ════════════════════════════════════════════════════════════════════════════
   Data-tampering "security incident" mode (Youssef)
   When corrupted records are present, the app enters an emergency red state:
   a CRITICAL incident banner, a security event log, glitching names and a
   red screen glow. Everything is driven by the real isCorrupted() detection.
   ════════════════════════════════════════════════════════════════════════════ */
function pad2(n) { return String(n).padStart(2, '0'); }

function incidentBannerHTML(nBad, total, integrity) {
  const shield = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>';
  const warn = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>';
  return `
    <div class="incident">
      <div class="incident-top">
        <div class="incident-brand">${shield} ShubhamCorp</div>
        <span class="incident-badge">${warn} SECURITY INCIDENT</span>
      </div>
      <div class="incident-alert">
        <div class="incident-icon">${shield}</div>
        <div>
          <div class="incident-title">CRITICAL: DATA TAMPERING DETECTED</div>
          <div class="incident-sub">Database integrity violation detected. Employee records have been modified. Immediate administrator attention required.</div>
        </div>
      </div>
      <div class="incident-stats">
        <div><div class="is-label">Affected records</div><div class="is-value">${pad2(nBad)} / ${pad2(total)}</div></div>
        <div><div class="is-label">Data integrity</div><div class="is-value">${integrity}%</div></div>
        <div><div class="is-label">Threat severity</div><div class="is-value">CRITICAL</div></div>
      </div>
    </div>`;
}

function securityLogHTML(nBad, total) {
  const term = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>';
  return `
    <div class="panel seclog">
      <div class="panel-head">${term} Security event log <span class="seclog-note">Illustrative events</span></div>
      <div class="panel-body seclog-body">
        <div class="log-line crit">[CRITICAL] Employee record integrity check failed.</div>
        <div class="log-line warn">[WARNING] Suspicious employee data detected.</div>
        <div class="log-line alert">[ALERT] ${nBad} of ${total} employee records affected.</div>
        <div class="log-line sys">[SYSTEM] Awaiting administrator action.</div>
      </div>
    </div>`;
}

function updateBreachMode(rows, nBad) {
  const banner = document.getElementById('breach-banner');
  const log = document.getElementById('breach-log');
  if (!banner || !log) return;
  if (nBad > 0) {
    const total = rows.length;
    const integrity = total ? Math.round((1 - nBad / total) * 100) : 0;
    if (!document.body.classList.contains('breach-mode')) {
      document.body.classList.add('breach-mode');
      banner.innerHTML = incidentBannerHTML(nBad, total, integrity);   // rebuild (re-triggers slide-in)
    } else {
      banner.innerHTML = incidentBannerHTML(nBad, total, integrity);
    }
    log.innerHTML = securityLogHTML(nBad, total);
  } else {
    document.body.classList.remove('breach-mode');
    banner.innerHTML = '';
    log.innerHTML = '';
  }
}


/* ════════════════════════════════════════════════════════════════════════════
   Account & privacy add-ons (Youssef): session idle-logout, field masking
   toggle, change-password + admin account-unlock modal.
   ════════════════════════════════════════════════════════════════════════════ */

// --- Session inactivity auto-logout (matches the server session timeout) ---
(function idleLogout() {
  const MINUTES = 15;
  let timer = null;
  const reset = () => {
    clearTimeout(timer);
    timer = setTimeout(() => { window.location = '/logout'; }, MINUTES * 60 * 1000);
  };
  ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'].forEach(ev =>
    document.addEventListener(ev, reset, { passive: true }));
  reset();
})();

// --- Field masking toggle (salary & phone) ---
(function maskToggle() {
  const btn = document.getElementById('emp-reveal-btn');
  if (!btn) return;
  btn.addEventListener('click', () => {
    S.revealSensitive = !S.revealSensitive;
    btn.classList.toggle('active', S.revealSensitive);
    if (typeof renderEmployees === 'function') renderEmployees();
  });
})();

// --- Account modal: change password + (admin) unlock locked accounts ---
(function accountModal() {
  const modal = document.getElementById('account-modal');
  const openBtn = document.getElementById('um-account');
  const closeBtn = document.getElementById('account-close');
  if (!modal || !openBtn) return;

  const open = () => {
    modal.classList.remove('hidden');
    document.getElementById('user-menu')?.classList.add('hidden');
    ['pw-current', 'pw-new', 'pw-confirm'].forEach(id => { const el = $(id); if (el) el.value = ''; });
    flash('pw-flash', true, '');
    if (S.user && S.user.role === 'admin') {
      document.getElementById('admin-locked-wrap').classList.remove('hidden');
      loadLocked();
    }
  };
  const close = () => modal.classList.add('hidden');
  openBtn.addEventListener('click', open);
  closeBtn.addEventListener('click', close);
  modal.addEventListener('click', e => { if (e.target === modal) close(); });

  document.getElementById('pw-save').addEventListener('click', async () => {
    const cur = $('pw-current').value, nw = $('pw-new').value, cf = $('pw-confirm').value;
    if (nw !== cf) { flash('pw-flash', false, 'New passwords do not match'); return; }
    const r = await api('POST', '/api/change-password', { current: cur, new: nw });
    if (r && r.ok) {
      flash('pw-flash', true, 'Password updated');
      ['pw-current', 'pw-new', 'pw-confirm'].forEach(id => $(id).value = '');
    } else {
      flash('pw-flash', false, (r && r.error) || 'Could not change password');
    }
  });

  async function loadLocked() {
    const list = document.getElementById('locked-list');
    const items = await api('GET', '/api/admin/locked');
    if (!Array.isArray(items) || !items.length) {
      list.innerHTML = '<div class="locked-empty">Nothing is locked.</div>';
      return;
    }
    list.innerHTML = items.map(it => `
      <div class="locked-row">
        <div><strong>${it.type}</strong> ${it.value}
          <span class="locked-min">${it.minutes_left} min left</span></div>
        <button class="btn btn-ghost btn-sm" data-type="${it.type}" data-value="${it.value}">Unlock</button>
      </div>`).join('');
    list.querySelectorAll('[data-type]').forEach(b => b.addEventListener('click', async () => {
      await api('POST', '/api/admin/unlock', { type: b.dataset.type, value: b.dataset.value });
      loadLocked();
    }));
  }
})();


// ── Audit Log viewer (Youssef) ───────────────────────────────────────────────
const AUDIT_CAT = {
  LOGIN_SUCCESS: 'auth', LOGIN_FAILED: 'auth', LOGOUT: 'auth', PASSWORD_CHANGED: 'auth',
  DATA_CREATED: 'data', DATA_MODIFIED: 'data', DATA_DELETED: 'data',
  WRITE_DENIED: 'denied', UNAUTHORIZED: 'denied', RATE_LIMITED: 'denied',
  ACCOUNT_LOCKED: 'denied', ACCOUNT_UNLOCKED: 'auth', APP_START: 'sys',
};
const AUDIT_LABEL = {
  LOGIN_SUCCESS: 'Login', LOGIN_FAILED: 'Login failed', LOGOUT: 'Logout',
  PASSWORD_CHANGED: 'Password changed', DATA_CREATED: 'Record added',
  DATA_MODIFIED: 'Record edited', DATA_DELETED: 'Record deleted',
  WRITE_DENIED: 'Write denied', UNAUTHORIZED: 'Unauthorized', RATE_LIMITED: 'Rate limited',
  ACCOUNT_LOCKED: 'Account locked', ACCOUNT_UNLOCKED: 'Account unlocked', APP_START: 'App start',
};
function escHtml(v) {
  return String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
async function renderAudit() {
  const tbody = $('audit-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="5" class="audit-empty">Loading…</td></tr>';
  const items = await api('GET', '/api/admin/audit-log');
  S.auditData = Array.isArray(items) ? items : [];
  paintAudit();
}
function paintAudit() {
  const tbody = $('audit-tbody');
  if (!tbody) return;
  const f = S.auditFilter || 'all';
  const rows = S.auditData.filter(e => f === 'all' || AUDIT_CAT[e.event] === f);
  const cnt = $('audit-count'); if (cnt) cnt.textContent = rows.length + ' events';
  const foot = $('audit-foot-info'); if (foot) foot.textContent = rows.length + ' shown';
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="audit-empty">No events for this filter.</td></tr>';
    return;
  }
  tbody.innerHTML = rows.map(e => {
    const cat = AUDIT_CAT[e.event] || 'sys';
    const label = AUDIT_LABEL[e.event] || e.event;
    return `<tr>
      <td class="audit-time">${escHtml(e.time)}</td>
      <td><span class="audit-badge audit-${cat}">${escHtml(label)}</span></td>
      <td>${escHtml(e.user || '—')}</td>
      <td class="audit-ip">${escHtml(e.ip || '—')}</td>
      <td class="audit-detail">${escHtml(e.info || '')}</td>
    </tr>`;
  }).join('');
}
(function initAudit() {
  const filters = $('audit-filters');
  if (filters) filters.addEventListener('click', e => {
    const b = e.target.closest('.tt-filter');
    if (!b) return;
    S.auditFilter = b.dataset.f;
    filters.querySelectorAll('.tt-filter').forEach(x => x.classList.toggle('active', x === b));
    paintAudit();
  });
  const rb = $('audit-refresh');
  if (rb) rb.addEventListener('click', renderAudit);
})();
