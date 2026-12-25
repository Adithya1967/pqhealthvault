// Mobile sidebar drawer toggle
(() => {
  const toggleBtn = document.getElementById('sidebarToggle');
  const backdrop = document.getElementById('sidebarBackdrop');

  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      document.body.classList.toggle('sidebar-open');
    });
  }
  if (backdrop) {
    backdrop.addEventListener('click', () => {
      document.body.classList.remove('sidebar-open');
    });
  }

  // Loading button feedback for forms with [data-loading-text]
  document.querySelectorAll('form[data-show-loading]').forEach((form) => {
    form.addEventListener('submit', () => {
      if (!form.checkValidity()) return;
      const btn = form.querySelector('button[type="submit"]');
      if (btn) {
        const loadingText = btn.dataset.loadingText || 'Processing...';
        btn.disabled = true;
        btn.innerHTML = `<span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span>${loadingText}`;
      }
    });
  });

  // Native <dialog> fallback for light-dismiss where closedBy is missing
  document.querySelectorAll('dialog[data-open-trigger]').forEach((dialog) => {
    dialog.addEventListener('close', () => {
      dialog.returnValue = '';
    });
  });

  document.querySelectorAll('[data-dialog-target]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.dataset.dialogTarget;
      const dlg = targetId ? document.getElementById(targetId) : null;
      if (dlg && typeof dlg.showModal === 'function') {
        dlg.showModal();
      }
    });
  });

  document.querySelectorAll('[data-dialog-close]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const dlg = btn.closest('dialog');
      if (dlg) dlg.close('cancel');
    });
  });

  // Sync aria-invalid with native :user-invalid state
  document.querySelectorAll('input, select, textarea').forEach((el) => {
    if (!el.hasAttribute('aria-invalid')) el.setAttribute('aria-invalid', 'false');
  });
  const syncAria = (el) => {
    if (!el.matches?.('input, select, textarea')) return;
    el.setAttribute('aria-invalid', el.matches(':user-invalid') ? 'true' : 'false');
  };
  document.addEventListener('blur', (e) => syncAria(e.target), true);
  document.addEventListener('input', (e) => syncAria(e.target));
  document.addEventListener('invalid', (e) => syncAria(e.target), true);
})();
