// PqHealthVault — Accessible Vanilla JS Interaction Layer
(() => {
  const STORAGE_KEY = 'pv.sidebarCollapsed';
  const body = document.body;

  // 1. Sidebar collapse (desktop/tablet) + mobile drawer
  const toggleBtn = document.getElementById('sidebarToggle');
  const backdrop = document.getElementById('pvBackdrop');

  const isMobile = () => window.matchMedia('(max-width: 767.98px)').matches;

  if (!isMobile() && localStorage.getItem(STORAGE_KEY) === '1') {
    body.classList.add('sidebar-collapsed');
  }

  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      if (isMobile()) {
        body.classList.toggle('mobile-nav-open');
      } else {
        const collapsed = body.classList.toggle('sidebar-collapsed');
        try { localStorage.setItem(STORAGE_KEY, collapsed ? '1' : '0'); } catch {}
      }
    });
  }

  if (backdrop) {
    backdrop.addEventListener('click', () => body.classList.remove('mobile-nav-open'));
  }

  // 2. Contextual Menus (Ellipsis & Profile popover)
  const closeAllMenus = () => {
    document.querySelectorAll('.pv-menu.open, .pv-profile-menu.open').forEach((m) => {
      m.classList.remove('open');
    });
    document.querySelectorAll('[data-menu-toggle]').forEach((b) => {
      b.setAttribute('aria-expanded', 'false');
    });
  };

  document.addEventListener('click', (e) => {
    const trigger = e.target.closest('[data-menu-toggle]');
    if (trigger) {
      e.preventDefault();
      e.stopPropagation();
      const targetId = trigger.dataset.menuToggle;
      const menu = targetId ? document.getElementById(targetId) : null;
      if (!menu) return;
      const wasOpen = menu.classList.contains('open');
      closeAllMenus();
      if (!wasOpen) {
        menu.classList.add('open');
        trigger.setAttribute('aria-expanded', 'true');
      }
      return;
    }
    if (!e.target.closest('.pv-menu, .pv-profile-menu')) {
      closeAllMenus();
    }
  });

  // Escape closes menus, mobile drawer
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      closeAllMenus();
      body.classList.remove('mobile-nav-open');
    }
  });

  // 3. Tabs ([data-tab-group])
  document.querySelectorAll('[data-tab-group]').forEach((group) => {
    const tabs = group.querySelectorAll('[role="tab"][data-tab-target]');
    const activate = (tab) => {
      const targetId = tab.dataset.tabTarget;
      tabs.forEach((t) => {
        const selected = t === tab;
        t.classList.toggle('active', selected);
        t.setAttribute('aria-selected', selected ? 'true' : 'false');
        const panel = document.getElementById(t.dataset.tabTarget);
        if (panel) panel.hidden = !selected;
      });
      if (targetId && history.replaceState) {
        history.replaceState(null, '', `#${targetId}`);
      }
    };

    tabs.forEach((tab) => {
      tab.addEventListener('click', () => activate(tab));
    });

    // Honor URL hash on load
    const hashId = location.hash ? location.hash.slice(1) : '';
    const match = hashId ? [...tabs].find((t) => t.dataset.tabTarget === hashId) : null;
    if (match) activate(match);
  });

  // 4. Native <dialog> modal helpers with light-dismiss fallback
  document.querySelectorAll('[data-dialog-target]').forEach((btn) => {
    btn.addEventListener('click', () => {
      closeAllMenus();
      const dlg = document.getElementById(btn.dataset.dialogTarget);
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

  document.querySelectorAll('dialog.pv-dialog').forEach((dlg) => {
    let pressedOutside = false;
    const isOutside = (e) => {
      const r = dlg.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    dlg.addEventListener('pointerdown', (e) => { pressedOutside = isOutside(e); });
    dlg.addEventListener('pointerup', (e) => { if (pressedOutside && isOutside(e)) dlg.close('cancel'); });
    dlg.addEventListener('close', () => { dlg.returnValue = ''; });
  });

  // 5. Expandable table rows ([data-expand-target])
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-expand-target]');
    if (!btn) return;
    const row = document.getElementById(btn.dataset.expandTarget);
    if (!row) return;
    const open = row.classList.toggle('open');
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  });

  // 6. Drag-and-drop file attachment zone
  const formatBytes = (b) => {
    if (b < 1024) return `${b.toLocaleString()} B`;
    if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
    return `${(b / 1048576).toFixed(2)} MB`;
  };

  document.querySelectorAll('[data-dropzone]').forEach((zone) => {
    const input = zone.querySelector('input[type="file"]');
    const prompt = zone.querySelector('[data-dz-prompt]');
    const preview = zone.querySelector('[data-dz-preview]');
    const nameEl = zone.querySelector('[data-dz-name]');
    const metaEl = zone.querySelector('[data-dz-meta]');
    const removeBtn = zone.querySelector('[data-dz-remove]');
    if (!input) return;

    const updatePreview = () => {
      const file = input.files && input.files[0];
      if (file) {
        if (nameEl) nameEl.textContent = file.name;
        if (metaEl) metaEl.textContent = `${formatBytes(file.size)} · ${file.type || 'Unknown type'}`;
        if (preview) preview.classList.add('visible');
        if (prompt) prompt.style.display = 'none';
      } else {
        if (preview) preview.classList.remove('visible');
        if (prompt) prompt.style.display = '';
      }
    };

    input.addEventListener('change', updatePreview);
    if (removeBtn) {
      removeBtn.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        input.value = '';
        updatePreview();
      });
    }

    ['dragenter', 'dragover'].forEach((evt) => {
      zone.addEventListener(evt, (e) => { e.preventDefault(); zone.classList.add('dragover'); });
    });
    ['dragleave', 'drop'].forEach((evt) => {
      zone.addEventListener(evt, (e) => { e.preventDefault(); zone.classList.remove('dragover'); });
    });
    zone.addEventListener('drop', (e) => {
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        input.files = e.dataTransfer.files;
        updatePreview();
      }
    });
  });

  // 7. Password visibility toggles
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-password-toggle]');
    if (!btn) return;
    const input = document.getElementById(btn.dataset.passwordToggle);
    if (!input) return;
    const showing = input.type === 'text';
    input.type = showing ? 'password' : 'text';
    btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
    btn.setAttribute('aria-pressed', showing ? 'false' : 'true');
  });

  // 8. Duplicate submission prevention & real loading state
  document.querySelectorAll('form[data-show-loading]').forEach((form) => {
    form.addEventListener('submit', () => {
      if (!form.checkValidity()) return;
      const btn = form.querySelector('button[type="submit"]');
      if (btn && !btn.disabled) {
        const label = btn.dataset.loadingText || 'Processing...';
        btn.disabled = true;
        btn.innerHTML = `<span class="pv-spinner" aria-hidden="true"></span><span>${label}</span>`;
      }
    });
  });

  // 9. Client-side search filtering inside tables
  document.querySelectorAll('[data-table-search]').forEach((input) => {
    const table = document.getElementById(input.dataset.tableSearch);
    const emptyEl = input.dataset.emptyTarget ? document.getElementById(input.dataset.emptyTarget) : null;
    if (!table) return;
    input.addEventListener('input', () => {
      const q = input.value.trim().toLowerCase();
      let visible = 0;
      table.querySelectorAll('tbody tr[data-search-row]').forEach((row) => {
        const hay = (row.dataset.searchText || row.textContent || '').toLowerCase();
        const show = !q || hay.includes(q);
        row.style.display = show ? '' : 'none';
        if (show) visible++;
      });
      if (emptyEl) emptyEl.hidden = visible > 0 || !q;
    });
  });

  // 10. Recipient search filter inside Grant Access dialog
  document.querySelectorAll('[data-select-filter]').forEach((searchInput) => {
    const select = document.getElementById(searchInput.dataset.selectFilter);
    if (!select) return;
    const allOptions = [...select.options].map((o) => ({ value: o.value, text: o.text, disabled: o.disabled }));
    searchInput.addEventListener('input', () => {
      const q = searchInput.value.trim().toLowerCase();
      const prev = select.value;
      select.innerHTML = '';
      allOptions
        .filter((o) => !o.value || !q || o.text.toLowerCase().includes(q))
        .forEach((o) => {
          const opt = document.createElement('option');
          opt.value = o.value;
          opt.textContent = o.text;
          opt.disabled = o.disabled;
          if (o.value === prev) opt.selected = true;
          select.appendChild(opt);
        });
    });
  });

  // 11. Bottom-right toast auto-dismiss
  document.querySelectorAll('[data-toast-close]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const toast = btn.closest('.pv-toast');
      if (!toast) return;
      toast.classList.add('hiding');
      setTimeout(() => toast.remove(), 220);
    });
  });
  document.querySelectorAll('.pv-toast[data-auto-dismiss]').forEach((toast) => {
    setTimeout(() => {
      toast.classList.add('hiding');
      setTimeout(() => toast.remove(), 220);
    }, 5500);
  });

  // 12. Unsaved-change warning on dirty forms
  document.querySelectorAll('form[data-warn-unsaved]').forEach((form) => {
    let dirty = false;
    form.addEventListener('input', () => { dirty = true; });
    form.addEventListener('change', () => { dirty = true; });
    form.addEventListener('submit', () => { dirty = false; });
    window.addEventListener('beforeunload', (e) => {
      if (dirty) {
        e.preventDefault();
        e.returnValue = '';
      }
    });
  });
  // 13. Clickable document table rows (preserves text selection, links, menus, dialogs & buttons)
  document.addEventListener('click', (e) => {
    const row = e.target.closest('tr[data-href]');
    if (!row) return;
    if (e.target.closest('a, button, input, select, textarea, label, form, dialog, .pv-menu, .pv-menu-wrap')) {
      return;
    }
    const selection = window.getSelection ? window.getSelection().toString() : '';
    if (selection && selection.length > 0) {
      return;
    }
    const href = row.dataset.href;
    if (!href) return;
    if (e.ctrlKey || e.metaKey) {
      window.open(href, '_blank', 'noopener');
    } else {
      window.location.href = href;
    }
  });
})();
