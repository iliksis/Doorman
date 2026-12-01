// Please see documentation at https://learn.microsoft.com/aspnet/core/client-side/bundling-and-minification
// for details on configuring this project to bundle and minify static web assets.

// Write your JavaScript code.

// App shell: mobile drawer and user menu.
(() => {
  const shell = document.querySelector('.app-shell');
  if (!shell) return;
  const um = shell.querySelector('.um');
  const setMenu = open => {
    um?.toggleAttribute('data-open', open);
    um?.querySelector('[data-menu-toggle]')?.setAttribute('aria-expanded', open);
  };
  const setDrawer = open => {
    shell.toggleAttribute('data-open', open);
    shell.querySelector('.menu-btn')?.setAttribute('aria-expanded', open);
  };
  shell.addEventListener('click', e => {
    if (e.target.closest('[data-drawer]')) setDrawer(!shell.hasAttribute('data-open'));
    const toggle = e.target.closest('[data-menu-toggle]');
    setMenu(toggle ? !um.hasAttribute('data-open') : false);
  });
  document.addEventListener('keydown', e => {
    if (e.key !== 'Escape') return;
    setMenu(false);
    setDrawer(false);
  });
})();

// Admin apps: the create form becomes three steps; without JS all fields show at once.
(function () {
  var f = document.querySelector('[data-wizard]');
  if (!f) return;
  var steps = [].slice.call(f.querySelectorAll('[data-step]')), dots = [].slice.call(f.querySelectorAll('.wiz-dots i'));
  var back = f.querySelector('[data-back]'), next = f.querySelector('[data-next]'), go = f.querySelector('[data-go]'), i = 0;
  function show(n, focus) {
    i = n;
    steps.forEach(function (s, j) { s.hidden = j !== n; });
    dots.forEach(function (d, j) { d.classList.toggle('on', j <= n); });
    back.hidden = n === 0; next.hidden = n === steps.length - 1; go.hidden = n !== steps.length - 1;
    var el = steps[n].querySelector('input,textarea');
    if (focus && el) el.focus();
  }
  function advance() {
    if ([].every.call(steps[i].querySelectorAll('input,textarea'), function (e) { return e.reportValidity(); })) show(i + 1, true);
  }
  next.addEventListener('click', advance);
  back.addEventListener('click', function () { show(i - 1, true); });
  f.addEventListener('keydown', function (e) {
    if (e.key === 'Enter' && i < steps.length - 1 && e.target.tagName !== 'TEXTAREA') { e.preventDefault(); advance(); }
  });
  f.classList.add('wiz-js');
  show(0, false);
})();

document.addEventListener('click', function (e) {
  var b = e.target.closest('[data-copy]');
  if (!b) return;
  navigator.clipboard.writeText(document.getElementById('secret').textContent);
  b.textContent = 'Copied';
});

// Admin invites: builder rows (App + Rolle) and day presets. Field names stay Roles[<app>] and Days.
(function () {
  var f = document.querySelector('[data-builder]');
  if (!f) return;
  var roles = JSON.parse(f.dataset.roles), chosen = JSON.parse(f.dataset.chosen), apps = Object.keys(roles);
  var rows = f.querySelector('[data-rows]'), add = f.querySelector('[data-add]'), days = f.querySelector('[data-days]');
  function used() { return [].map.call(rows.querySelectorAll('[data-app]'), function (s) { return s.value; }); }
  function opt(v, t, sel) { var o = document.createElement('option'); o.value = v; o.textContent = t; o.selected = !!sel; return o; }
  function fill(appSel) {
    var taken = used();
    appSel.replaceChildren(opt('', 'App wählen…'));
    apps.forEach(function (a) { if (a === appSel.dataset.value || taken.indexOf(a) < 0) appSel.appendChild(opt(a, a, a === appSel.dataset.value)); });
  }
  function refresh() {
    [].forEach.call(rows.querySelectorAll('[data-app]'), function (s) { if (s.options.length) s.dataset.value = s.value; fill(s); });
    add.disabled = used().length >= apps.length;
  }
  function setRole(row, app, role) {
    var r = row.querySelector('[data-role]');
    r.replaceChildren();
    r.disabled = !app;
    r.name = app ? 'Roles[' + app + ']' : '';
    (app ? roles[app] : ['Rolle']).forEach(function (x) { r.appendChild(opt(x, x, x === role)); });
  }
  function addRow(app, role) {
    var row = document.createElement('div');
    row.className = 'inv-row';
    row.innerHTML = '<select class="form-select" data-app aria-label="App"></select><select class="form-select" data-role aria-label="Rolle"></select><button type="button" class="inv-rm" aria-label="Entfernen">×</button>';
    var a = row.querySelector('[data-app]');
    a.dataset.value = app || '';
    rows.appendChild(row);
    setRole(row, app, role);
    refresh();
    a.addEventListener('change', function () { setRole(row, a.value, a.value && roles[a.value][0]); refresh(); });
    row.querySelector('.inv-rm').addEventListener('click', function () { row.remove(); if (!rows.children.length) addRow(); else refresh(); });
  }
  add.addEventListener('click', function () { addRow(); });
  f.addEventListener('click', function (e) {
    var b = e.target.closest('[data-set-days]');
    if (!b) return;
    days.value = b.dataset.setDays;
    [].forEach.call(f.querySelectorAll('[data-set-days]'), function (x) { x.setAttribute('aria-pressed', x === b); });
  });
  var keys = Object.keys(chosen);
  if (keys.length) keys.forEach(function (k) { addRow(k, chosen[k]); }); else addRow();
})();

document.addEventListener('click', function (e) {
  var b = e.target.closest('[data-copy-from]');
  if (!b) return;
  navigator.clipboard.writeText(document.getElementById(b.dataset.copyFrom).textContent);
  b.textContent = 'Kopiert';
});
