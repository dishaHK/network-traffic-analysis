/* Shared helpers on every page: CSRF header, toast messages, account menu, change-password box */
(function () {
  const meta = document.querySelector('meta[name="csrf-token"]');
  window.csrfHeaders = extra => Object.assign({ 'X-CSRF-Token': meta ? meta.content : '' }, extra || {});

  window.toast = function (text, kind) {
    let box = document.getElementById('toasts');
    if (!box) { box = document.createElement('div'); box.id = 'toasts'; box.setAttribute('aria-live', 'polite'); document.body.append(box); }
    const t = document.createElement('div');
    t.className = 'toast ' + (kind || 'info');
    t.textContent = text;
    box.append(t);
    setTimeout(() => { t.classList.add('out'); setTimeout(() => t.remove(), 300); }, 4500);
  };

  const btn = document.getElementById('acct-btn'), menu = document.getElementById('acct-menu');
  if (!btn) return;
  const setMenu = open => { menu.classList.toggle('hidden', !open); btn.setAttribute('aria-expanded', open); };
  btn.addEventListener('click', e => { e.stopPropagation(); setMenu(menu.classList.contains('hidden')); });
  document.addEventListener('click', () => setMenu(false));
  document.addEventListener('keydown', e => { if (e.key === 'Escape') { setMenu(false); closeModal(); } });

  const modal = document.getElementById('pw-modal'), form = document.getElementById('pw-form'), msg = document.getElementById('pw-msg');
  function openModal() { setMenu(false); msg.textContent = ''; form.reset(); modal.classList.remove('hidden'); document.getElementById('pw-old').focus(); }
  function closeModal() { if (modal) modal.classList.add('hidden'); }
  document.getElementById('open-pw').addEventListener('click', openModal);
  document.getElementById('pw-cancel').addEventListener('click', closeModal);
  modal.addEventListener('click', e => { if (e.target === modal) closeModal(); });

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const old = document.getElementById('pw-old').value, nw = document.getElementById('pw-new').value;
    if (nw !== document.getElementById('pw-new2').value) { msg.className = 'msg'; msg.textContent = 'The new passwords do not match.'; return; }
    const go = document.getElementById('pw-save'); go.disabled = true;
    try {
      const res = await fetch('/api/change-password', { method: 'POST', headers: csrfHeaders({ 'Content-Type': 'application/json' }), body: JSON.stringify({ old, new: nw }) });
      const data = await res.json();
      if (res.ok && data.success) { closeModal(); toast('Password updated.', 'ok'); }
      else { msg.className = 'msg'; msg.textContent = data.message || 'Could not change the password.'; }
    } catch (err) { msg.className = 'msg'; msg.textContent = 'Cannot reach the server.'; }
    go.disabled = false;
  });
})();