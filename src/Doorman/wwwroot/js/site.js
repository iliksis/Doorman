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
  shell.addEventListener('click', e => {
    if (e.target.closest('[data-drawer]')) shell.toggleAttribute('data-open');
    const toggle = e.target.closest('[data-menu-toggle]');
    setMenu(toggle ? !um.hasAttribute('data-open') : false);
  });
  document.addEventListener('keydown', e => {
    if (e.key !== 'Escape') return;
    setMenu(false);
    shell.removeAttribute('data-open');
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
