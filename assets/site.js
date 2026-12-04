'use strict';
document.documentElement.classList.add('js');
const menuButton = document.querySelector('.menu-toggle');
const menu = document.querySelector('#primary-navigation');
function closeMenu(restoreFocus = false) {
  if (!menuButton || !menu) return;
  menuButton.setAttribute('aria-expanded', 'false');
  menu.classList.remove('is-open');
  if (restoreFocus) menuButton.focus();
}
if (menuButton && menu) {
  menuButton.addEventListener('click', () => {
    const open = menuButton.getAttribute('aria-expanded') === 'true';
    menuButton.setAttribute('aria-expanded', String(!open));
    menu.classList.toggle('is-open', !open);
  });
  menu.querySelectorAll('a').forEach(link => link.addEventListener('click', () => closeMenu()));
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && menuButton.getAttribute('aria-expanded') === 'true') closeMenu(true);
  });
  window.matchMedia('(min-width: 601px)').addEventListener('change', event => {
    if (event.matches) closeMenu();
  });
}
const views = {
  local: {
    title: 'YOUR MOUNTED FOLDER',
    location: 'Mounted folder',
    detail: 'Example files',
    rows: [['travel-notes.txt', 'Readable name'], ['photos/', 'Folder structure'], ['home-records.pdf', 'Readable content']],
    caption: 'Open and edit these files through the mounted folder.'
  },
  remote: {
    title: 'IN YOUR TELEGRAM GROUP',
    location: 'Encrypted storage',
    detail: 'Example objects',
    rows: [['7c1f…a92e', 'Encrypted object'], ['b6e8…03d4', 'Encrypted object'], ['19a2…f670', 'Encrypted object']],
    caption: 'File contents, names and folders are stored as encrypted objects with random names.'
  }
};
const examplePanel = document.querySelector('#storage-example');
const viewButtons = document.querySelectorAll('[data-storage-view]');
if (examplePanel && viewButtons.length) {
  viewButtons.forEach(button => button.addEventListener('click', () => {
    const view = views[button.dataset.storageView];
    if (!view) return;
    viewButtons.forEach(item => item.setAttribute('aria-pressed', String(item === button)));
    examplePanel.dataset.view = button.dataset.storageView;
    examplePanel.querySelector('[data-example-title]').textContent = view.title;
    const location = examplePanel.querySelector('[data-example-location]');
    if (location) location.textContent = view.location;
    const detail = examplePanel.querySelector('[data-example-detail]');
    if (detail) detail.textContent = view.detail;
    const rows = examplePanel.querySelectorAll('.file-row');
    rows.forEach((row, index) => {
      row.querySelector('[data-file-name]').textContent = view.rows[index][0];
      row.querySelector('small').textContent = view.rows[index][1];
    });
    examplePanel.querySelector('[data-example-caption]').textContent = view.caption;
  }));
}
for (const button of document.querySelectorAll('[data-copy]')) {
  button.addEventListener('click', async () => {
    const code = document.getElementById(button.dataset.copy);
    const status = button.closest('.code-block').querySelector('.copy-status');
    if (!code || !status) return;
    try {
      if (!navigator.clipboard || !window.isSecureContext) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(code.textContent);
      status.textContent = 'Commands copied.';
    } catch {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(code);
      selection.removeAllRanges();
      selection.addRange(range);
      status.textContent = 'The commands are selected. Press your copy shortcut to copy them.';
    }
  });
}
