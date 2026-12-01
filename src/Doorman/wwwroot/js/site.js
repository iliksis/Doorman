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
