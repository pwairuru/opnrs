/* OPNrs UI behaviour — vanilla ES2020, no dependencies, no inline handlers. */
(function () {
  'use strict';

  const TOAST_DURATION = 4000;
  const MOBILE_NAV_QUERY = '(max-width: 959.98px)';
  const TOAST_KINDS = ['success', 'danger', 'error', 'warning', 'info'];
  let toastTimer = null;

  function toArray(list) {
    return Array.prototype.slice.call(list);
  }

  function isMobileNav() {
    if (typeof window.matchMedia === 'function') {
      return window.matchMedia(MOBILE_NAV_QUERY).matches;
    }
    return window.innerWidth < 960;
  }

  /* ------------------------------------------------------------------
     Account menu and appearance
     ------------------------------------------------------------------ */

  function initAppearance() {
    const wrap = document.querySelector('.account-menu-wrap');
    const toggle = document.getElementById('account-toggle');
    const menu = document.getElementById('account-menu');
    const api = window.opnrsAppearance;
    if (!wrap || !toggle || !menu) return;

    function setOpen(open, restoreFocus) {
      menu.hidden = !open;
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (!open && restoreFocus) toggle.focus();
    }

    toggle.addEventListener('click', function () {
      setOpen(menu.hidden, false);
    });

    document.addEventListener('click', function (event) {
      if (menu.hidden) return;
      const target = event.target;
      if (!(target instanceof Node)) return;
      if (wrap.contains(target)) return;
      setOpen(false, false);
    });

    document.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape' || menu.hidden) return;
      event.preventDefault();
      setOpen(false, true);
    });

    if (!api) return;

    const themeButtons = toArray(document.querySelectorAll('[data-theme-option]'));
    const swatches = toArray(document.querySelectorAll('[data-accent]'));
    const customInput = document.getElementById('accent-custom');
    const resetButton = document.getElementById('accent-reset');
    const accentValue = document.getElementById('account-accent-value');
    const densityToggle = document.getElementById('density-compact');

    function presetFor(accent) {
      const normalized = String(accent || '').toUpperCase();
      return api.PRESETS.find(function (preset) {
        return preset.value.toUpperCase() === normalized;
      }) || null;
    }

    function sync() {
      const state = api.state();
      themeButtons.forEach(function (button) {
        const active = button.getAttribute('data-theme-option') === state.theme;
        button.setAttribute('aria-checked', active ? 'true' : 'false');
        button.tabIndex = active ? 0 : -1;
      });

      const accent = String(state.accent || api.DEFAULT_ACCENT).toUpperCase();
      let activeSwatch = null;
      swatches.forEach(function (button) {
        const active = String(button.getAttribute('data-accent') || '').toUpperCase() === accent;
        button.setAttribute('aria-checked', active ? 'true' : 'false');
        button.tabIndex = active ? 0 : -1;
        if (active) activeSwatch = button;
      });
      if (!activeSwatch && swatches.length) swatches[0].tabIndex = 0;

      if (customInput) {
        const value = String(state.accent || api.DEFAULT_ACCENT).toLowerCase();
        if (customInput.value.toLowerCase() !== value) customInput.value = value;
      }
      if (resetButton) resetButton.disabled = Boolean(state.accentIsDefault);
      if (accentValue) {
        const preset = presetFor(accent);
        accentValue.textContent = preset ? preset.name : 'Custom ' + accent;
      }
      if (densityToggle) densityToggle.checked = state.density === 'compact';
    }

    function stepOption(options, currentIndex, key) {
      if (key === 'ArrowRight' || key === 'ArrowDown') return (currentIndex + 1) % options.length;
      if (key === 'ArrowLeft' || key === 'ArrowUp') return (currentIndex - 1 + options.length) % options.length;
      if (key === 'Home') return 0;
      if (key === 'End') return options.length - 1;
      return currentIndex;
    }

    themeButtons.forEach(function (button) {
      button.addEventListener('click', function () {
        api.setTheme(button.getAttribute('data-theme-option'));
      });
      button.addEventListener('keydown', function (event) {
        if (['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End'].indexOf(event.key) === -1) return;
        event.preventDefault();
        const current = themeButtons.indexOf(button);
        const next = themeButtons[stepOption(themeButtons, current, event.key)];
        api.setTheme(next.getAttribute('data-theme-option'));
        next.focus();
      });
    });

    swatches.forEach(function (button) {
      button.addEventListener('click', function () {
        api.setAccent(button.getAttribute('data-accent'));
      });
      button.addEventListener('keydown', function (event) {
        if (['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End'].indexOf(event.key) === -1) return;
        event.preventDefault();
        const current = swatches.indexOf(button);
        const next = swatches[stepOption(swatches, current, event.key)];
        api.setAccent(next.getAttribute('data-accent'));
        next.focus();
      });
    });

    if (customInput) {
      customInput.addEventListener('input', function () {
        api.setAccent(customInput.value);
      });
    }
    if (resetButton) {
      resetButton.addEventListener('click', function () {
        api.resetAccent();
      });
    }
    if (densityToggle) {
      densityToggle.addEventListener('change', function () {
        api.setDensity(densityToggle.checked ? 'compact' : 'standard');
      });
    }

    api.onChange(sync);
    sync();
  }

  /* ------------------------------------------------------------------
     Toasts
     ------------------------------------------------------------------ */

  function getToastElement() {
    let toast = document.getElementById('toast');
    if (toast) return toast;
    if (!document.body) return null;
    toast = document.createElement('div');
    toast.id = 'toast';
    toast.className = 'toast';
    toast.setAttribute('role', 'status');
    toast.setAttribute('aria-live', 'polite');
    toast.setAttribute('aria-atomic', 'true');
    document.body.appendChild(toast);
    return toast;
  }

  function scheduleToastHide() {
    if (toastTimer !== null) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(function () {
      toastTimer = null;
      const toast = document.getElementById('toast');
      if (toast) toast.classList.remove('show');
    }, TOAST_DURATION);
  }

  function showToast(message, kind) {
    const toast = getToastElement();
    if (!toast) return;
    const text = message === null || message === undefined ? '' : String(message);
    if (!text) {
      if (toastTimer !== null) {
        window.clearTimeout(toastTimer);
        toastTimer = null;
      }
      toast.classList.remove('show');
      return;
    }
    toArray(toast.classList).forEach(function (cls) {
      if (cls.indexOf('toast-') === 0) toast.classList.remove(cls);
    });
    const normalizedKind = typeof kind === 'string'
      ? kind.toLowerCase().replace(/[^a-z0-9_-]+/g, '')
      : '';
    if (normalizedKind) toast.classList.add('toast-' + normalizedKind);
    toast.textContent = text;
    const isAlert = normalizedKind === 'danger' || normalizedKind === 'error';
    toast.setAttribute('role', isAlert ? 'alert' : 'status');
    toast.setAttribute('aria-live', isAlert ? 'assertive' : 'polite');
    toast.classList.add('show');
    scheduleToastHide();
  }

  /* Public API used by copy buttons and future page enhancements. */
  window.opnrsToast = showToast;

  function initToastFlash() {
    const toast = document.getElementById('toast');
    if (!toast || toast.textContent.trim() === '') return;
    const flashKind = TOAST_KINDS.find(function (kind) {
      return toast.classList.contains('toast-' + kind);
    });
    const isAlert = flashKind === 'danger' || flashKind === 'error';
    toast.setAttribute('role', isAlert ? 'alert' : 'status');
    toast.setAttribute('aria-live', isAlert ? 'assertive' : 'polite');
    toast.classList.add('show');
    scheduleToastHide();
  }

  /* ------------------------------------------------------------------
     Mobile navigation drawer
     ------------------------------------------------------------------ */

  function setNavOpen(open) {
    const toggle = document.getElementById('nav-toggle');
    document.body.classList.toggle('nav-open', open);
    if (toggle) toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  function initNav() {
    const toggle = document.getElementById('nav-toggle');
    const side = document.getElementById('navigation');

    if (toggle) {
      toggle.setAttribute('aria-expanded', document.body.classList.contains('nav-open') ? 'true' : 'false');
      toggle.addEventListener('click', function () {
        setNavOpen(!document.body.classList.contains('nav-open'));
      });
    }

    if (side) {
      side.addEventListener('click', function (event) {
        const target = event.target;
        if (!(target instanceof Element)) return;
        if (target.closest('a') && isMobileNav()) setNavOpen(false);
      });
    }

    /* Clicking the dimmed backdrop (or anywhere outside the drawer) closes it. */
    document.addEventListener('click', function (event) {
      if (!document.body.classList.contains('nav-open')) return;
      const target = event.target;
      if (toggle && target instanceof Node && toggle.contains(target)) return;
      if (side && target instanceof Node && side.contains(target)) return;
      setNavOpen(false);
    });

    document.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape') return;
      if (!document.body.classList.contains('nav-open')) return;
      setNavOpen(false);
      if (toggle) toggle.focus();
    });
  }

  /* ------------------------------------------------------------------
     Sidebar accordion
     ------------------------------------------------------------------ */

  function getMenuItems(title, group) {
    const next = title.nextElementSibling;
    if (next && next.classList.contains('menu-items')) return next;
    return group ? group.querySelector('.menu-items') : null;
  }

  function initAccordion() {
    toArray(document.querySelectorAll('.menu-group-title')).forEach(function (title) {
      title.addEventListener('click', function () {
        const group = title.closest('.menu-group');
        if (!group) return;
        const items = getMenuItems(title, group);
        const isOpen = title.getAttribute('aria-expanded') === 'true'
          || group.classList.contains('open')
          || Boolean(items && items.classList.contains('open'));
        const nextOpen = !isOpen;
        group.classList.toggle('open', nextOpen);
        if (items) items.classList.toggle('open', nextOpen);
        title.setAttribute('aria-expanded', nextOpen ? 'true' : 'false');
      });
    });
  }

  /* ------------------------------------------------------------------
     Menu search
     ------------------------------------------------------------------ */

  function initMenuSearch() {
    const input = document.getElementById('menu-search');
    if (!input) return;

    const entries = toArray(document.querySelectorAll('.menu-group')).map(function (group) {
      const title = group.querySelector('.menu-group-title');
      const items = (title && getMenuItems(title, group)) || group.querySelector('.menu-items');
      return {
        group: group,
        title: title,
        items: items,
        itemsList: items ? toArray(items.querySelectorAll('.menu-item')) : []
      };
    });

    /* Captured the first time a non-empty query is applied, restored on clear. */
    let snapshot = null;

    function captureState() {
      snapshot = entries.map(function (entry) {
        return {
          entry: entry,
          groupOpen: entry.group.classList.contains('open'),
          itemsOpen: Boolean(entry.items && entry.items.classList.contains('open')),
          expanded: entry.title ? entry.title.getAttribute('aria-expanded') : null
        };
      });
    }

    function clearItemVisibility(entry) {
      entry.group.classList.remove('search-hidden');
      entry.itemsList.forEach(function (item) {
        item.hidden = false;
      });
    }

    function restoreState() {
      if (!snapshot) {
        entries.forEach(clearItemVisibility);
        return;
      }
      snapshot.forEach(function (saved) {
        const entry = saved.entry;
        entry.group.classList.remove('search-hidden');
        entry.group.classList.toggle('open', saved.groupOpen);
        if (entry.items) entry.items.classList.toggle('open', saved.itemsOpen);
        entry.itemsList.forEach(function (item) {
          item.hidden = false;
        });
        if (entry.title) {
          if (saved.expanded === null) entry.title.removeAttribute('aria-expanded');
          else entry.title.setAttribute('aria-expanded', saved.expanded);
        }
      });
      snapshot = null;
    }

    function applyFilter() {
      const query = input.value.trim().toLowerCase();
      if (!query) {
        restoreState();
        return;
      }
      if (!snapshot) captureState();

      entries.forEach(function (entry) {
        let hasMatch = false;
        entry.itemsList.forEach(function (item) {
          const text = (item.textContent || '').toLowerCase();
          const matches = text.indexOf(query) !== -1;
          item.hidden = !matches;
          if (matches) hasMatch = true;
        });

        if (hasMatch) {
          entry.group.classList.remove('search-hidden');
          entry.group.classList.add('open');
          if (entry.items) entry.items.classList.add('open');
          if (entry.title) entry.title.setAttribute('aria-expanded', 'true');
        } else {
          entry.group.classList.add('search-hidden');
        }
      });
    }

    input.addEventListener('input', applyFilter);
    input.addEventListener('search', applyFilter);
    input.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape') return;
      if (input.value !== '' || snapshot) {
        event.preventDefault();
        input.value = '';
        restoreState();
      }
    });
  }

  /* ------------------------------------------------------------------
     Confirmation dialogs
     ------------------------------------------------------------------ */

  function initConfirm() {
    const buttonSelector = 'button[data-confirm], input[type="submit"][data-confirm], input[type="button"][data-confirm]';

    /* Delegated so server-rendered and dynamically inserted elements behave alike. */
    document.addEventListener('submit', function (event) {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      if (!form.matches('form[data-confirm], form.js-confirm')) return;
      if (form.dataset.opnrsConfirmPassed === '1') {
        delete form.dataset.opnrsConfirmPassed;
        return;
      }
      const message = form.getAttribute('data-confirm') || 'Are you sure?';
      if (!window.confirm(message)) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    });

    document.addEventListener('click', function (event) {
      const target = event.target;
      if (!(target instanceof Element)) return;
      const button = target.closest(buttonSelector);
      if (!button) return;
      const message = button.getAttribute('data-confirm') || 'Are you sure?';
      if (!window.confirm(message)) {
        event.preventDefault();
        event.stopImmediatePropagation();
        return;
      }
      /* Avoid asking twice when both the button and its form carry a prompt. */
      const form = button.form;
      const type = (button.getAttribute('type') || (button.tagName === 'BUTTON' ? 'submit' : 'button')).toLowerCase();
      if (form && type === 'submit' && form.matches('form[data-confirm], form.js-confirm')) {
        form.dataset.opnrsConfirmPassed = '1';
        window.setTimeout(function () {
          delete form.dataset.opnrsConfirmPassed;
        }, 0);
      }
    });
  }

  /* ------------------------------------------------------------------
     Copy buttons ([data-copy])
     ------------------------------------------------------------------ */

  function resolveCopyValue(rawValue) {
    const raw = rawValue === null || rawValue === undefined ? '' : String(rawValue);
    const selector = raw.trim();
    if (!selector) return raw;

    let target = null;
    try {
      target = document.querySelector(selector);
    } catch (_error) {
      target = null; /* Not a valid selector: treat the attribute as literal text. */
    }
    if (!target) return raw;

    if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement) {
      return target.value;
    }
    return (target.textContent || '').trim();
  }

  function legacyCopy(text) {
    if (!document.body) return false;
    const area = document.createElement('textarea');
    area.value = text;
    area.className = 'clipboard-helper';
    area.setAttribute('readonly', '');
    area.setAttribute('aria-hidden', 'true');
    area.setAttribute('tabindex', '-1');
    document.body.appendChild(area);

    const selection = typeof document.getSelection === 'function' ? document.getSelection() : null;
    const previousRange = selection && selection.rangeCount > 0 ? selection.getRangeAt(0) : null;
    let copied = false;
    try {
      area.focus();
      area.select();
      area.setSelectionRange(0, area.value.length);
      copied = typeof document.execCommand === 'function' && document.execCommand('copy');
    } catch (_error) {
      copied = false;
    }
    area.remove();
    if (selection) {
      selection.removeAllRanges();
      if (previousRange) selection.addRange(previousRange);
    }
    return copied;
  }

  async function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_error) {
        /* Clipboard permission unavailable (often plain HTTP); use the fallback. */
      }
    }
    return legacyCopy(text);
  }

  function isNaturallyInteractive(element) {
    return /^(BUTTON|A|INPUT|TEXTAREA|SELECT|SUMMARY)$/.test(element.tagName);
  }

  function initCopy() {
    /* Make non-interactive copy targets (for example a secret box) keyboard reachable. */
    toArray(document.querySelectorAll('[data-copy]')).forEach(function (element) {
      if (isNaturallyInteractive(element)) return;
      if (!element.hasAttribute('tabindex')) element.setAttribute('tabindex', '0');
      if (!element.hasAttribute('role')) element.setAttribute('role', 'button');
    });

    document.addEventListener('click', function (event) {
      const target = event.target;
      if (!(target instanceof Element)) return;
      const trigger = target.closest('[data-copy]');
      if (!trigger) return;
      event.preventDefault();
      const text = resolveCopyValue(trigger.getAttribute('data-copy'));
      copyText(text).then(function (copied) {
        if (copied) showToast('Copied', 'success');
        else showToast('Copy failed', 'danger');
      });
    });

    document.addEventListener('keydown', function (event) {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      const target = event.target;
      if (!(target instanceof Element)) return;
      const trigger = target.closest('[data-copy]');
      if (!trigger || isNaturallyInteractive(trigger)) return;
      event.preventDefault();
      trigger.click();
    });
  }

  /* ------------------------------------------------------------------
     CSRF-aware JSON API helper
     ------------------------------------------------------------------ */

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? (meta.getAttribute('content') || '').trim() : '';
  }

  window.opnrsApi = async function opnrsApi(path, options = {}) {
    const token = getCsrfToken();
    let extraHeaders = options.headers || {};
    if (typeof Headers !== 'undefined' && extraHeaders instanceof Headers) {
      extraHeaders = Object.fromEntries(extraHeaders.entries());
    } else if (Array.isArray(extraHeaders)) {
      extraHeaders = Object.fromEntries(extraHeaders);
    }

    const headers = {
      'Content-Type': 'application/json',
      'X-CSRF-Token': token,
      ...extraHeaders
    };

    const response = await fetch(path, {
      credentials: 'same-origin',
      ...options,
      headers: headers
    });

    if (response && response.status === 204) return null;

    let data = null;
    let parsed = true;
    try {
      data = await response.json();
    } catch (_error) {
      parsed = false;
    }

    const failed = !response || response.ok === false;
    if (!parsed) throw new Error('Request failed');

    const errorMessage = data && data.error && data.error.message ? String(data.error.message) : '';
    if (failed || (data && data.error)) {
      throw new Error(errorMessage || 'Request failed');
    }
    return data;
  };

  /* ------------------------------------------------------------------
     Live dashboard charts
     ------------------------------------------------------------------ */

  const LIVE_CHARTS_INTERVAL = 5000;
  const SVG_NS = 'http://www.w3.org/2000/svg';
  /* Mirrors the plot bounds in ui/dashboard.rs and dashboard.html. */
  const CHART_BOUNDS = { left: 68, right: 666, top: 12, bottom: 198, xLabelY: 219 };

  function svgNode(name, attrs, text) {
    const el = document.createElementNS(SVG_NS, name);
    Object.keys(attrs).forEach(function (key) {
      el.setAttribute(key, String(attrs[key]));
    });
    if (text !== undefined) el.textContent = String(text);
    return el;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function rebuildYTicks(card, ticks) {
    const group = card.querySelector('[data-chart-y-ticks]');
    if (!group || !Array.isArray(ticks)) return;
    clearNode(group);
    ticks.forEach(function (tick) {
      const g = svgNode('g', { 'class': 'chart-y-tick' });
      g.appendChild(svgNode('line', {
        'class': 'chart-grid-line',
        x1: CHART_BOUNDS.left,
        y1: tick.pos,
        x2: CHART_BOUNDS.right,
        y2: tick.pos
      }));
      g.appendChild(svgNode('text', {
        'class': 'chart-tick-label',
        x: CHART_BOUNDS.left - 8,
        y: tick.pos,
        dy: '0.32em',
        'text-anchor': 'end'
      }, tick.label));
      group.appendChild(g);
    });
  }

  function rebuildXTicks(card, ticks) {
    const group = card.querySelector('[data-chart-x-ticks]');
    if (!group || !Array.isArray(ticks)) return;
    clearNode(group);
    ticks.forEach(function (tick) {
      const g = svgNode('g', { 'class': 'chart-x-tick' });
      g.appendChild(svgNode('line', {
        'class': 'chart-axis-tick',
        x1: tick.pos,
        y1: CHART_BOUNDS.bottom,
        x2: tick.pos,
        y2: CHART_BOUNDS.bottom + 5
      }));
      g.appendChild(svgNode('text', {
        'class': 'chart-tick-label',
        x: tick.pos,
        y: CHART_BOUNDS.xLabelY,
        'text-anchor': tick.anchor || 'middle'
      }, tick.label));
      group.appendChild(g);
    });
  }

  function updateChartAxes(card, data) {
    rebuildYTicks(card, data.y_ticks);
    rebuildXTicks(card, data.x_ticks);
  }

  function updateDot(card, key, x, y) {
    const dot = card.querySelector('[data-chart-dot="' + key + '"]');
    if (!dot) return;
    if (typeof x === 'number' && typeof y === 'number') {
      dot.setAttribute('cx', String(x));
      dot.setAttribute('cy', String(y));
    }
  }

  function localClock(date) {
    function pad(n) { return String(n).padStart(2, '0'); }
    return pad(date.getHours()) + ':' + pad(date.getMinutes()) + ':' + pad(date.getSeconds());
  }

  function markUpdated() {
    const stamp = document.querySelector('[data-live-updated]');
    if (stamp) stamp.textContent = localClock(new Date());
  }

  function setTextWithin(root, selector, value) {
    if (value === undefined || value === null) return;
    const el = root.querySelector(selector);
    if (el) el.textContent = String(value);
  }

  function setHidden(el, hidden) {
    if (!el) return;
    if (hidden) el.setAttribute('hidden', '');
    else el.removeAttribute('hidden');
  }

  function updateTrafficCard(root, data) {
    const card = root.querySelector('[data-chart-card="traffic"]');
    if (!card || !data) return;
    const svg = card.querySelector('[data-chart-svg]');
    const meta = card.querySelector('[data-chart-meta]');
    const empty = card.querySelector('[data-chart-empty]');
    const hasData = Boolean(data.has_data);
    setHidden(svg, !hasData);
    setHidden(meta, !hasData);
    setHidden(empty, hasData);
    setTextWithin(card, '[data-chart-rx-now]', data.rx_now);
    setTextWithin(card, '[data-chart-tx-now]', data.tx_now);
    setTextWithin(card, '[data-chart-peak]', data.max_label);
    setTextWithin(card, '[data-chart-samples]', data.sample_label);
    if (!hasData) return;
    const rx = card.querySelector('[data-chart-line="rx"]');
    const tx = card.querySelector('[data-chart-line="tx"]');
    if (rx) rx.setAttribute('points', data.rx_points || '');
    if (tx) tx.setAttribute('points', data.tx_points || '');
    updateChartAxes(card, data);
    updateDot(card, 'rx', data.rx_last_x, data.rx_last_y);
    updateDot(card, 'tx', data.tx_last_x, data.tx_last_y);
  }

  function updatePfCard(root, data) {
    const card = root.querySelector('[data-chart-card="pf"]');
    if (!card || !data) return;
    const svg = card.querySelector('[data-chart-svg]');
    const meta = card.querySelector('[data-chart-meta]');
    const empty = card.querySelector('[data-chart-empty]');
    const hasData = Boolean(data.has_data);
    setHidden(svg, !hasData);
    setHidden(meta, !hasData);
    setHidden(empty, hasData);
    setTextWithin(card, '[data-chart-current]', data.current);
    setTextWithin(card, '[data-chart-peak]', data.max_label);
    setTextWithin(card, '[data-chart-samples]', data.sample_label);
    if (!hasData) return;
    const line = card.querySelector('[data-chart-line="pf"]');
    if (line) line.setAttribute('points', data.points || '');
    updateChartAxes(card, data);
    updateDot(card, 'pf', data.last_x, data.last_y);
  }

  function buildBarTrack(cls, pct, human, labelPrefix) {
    const track = document.createElement('span');
    track.className = 'bar-track';
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', 'bar-svg');
    svg.setAttribute('viewBox', '0 0 100 8');
    svg.setAttribute('preserveAspectRatio', 'none');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', labelPrefix + ' ' + human);
    const rect = document.createElementNS(SVG_NS, 'rect');
    rect.setAttribute('class', cls);
    rect.setAttribute('data-bar', cls === 'bar-rx' ? 'rx' : 'tx');
    rect.setAttribute('width', String(pct));
    rect.setAttribute('height', '8');
    rect.setAttribute('rx', '2');
    svg.appendChild(rect);
    track.appendChild(svg);
    return track;
  }

  function buildBarRow(bar) {
    const row = document.createElement('div');
    row.className = 'bar-row';
    row.setAttribute('data-iface-row', bar.name);
    const label = document.createElement('span');
    label.className = 'bar-label mono';
    label.textContent = bar.name;
    const lines = document.createElement('div');
    lines.className = 'bar-lines';
    lines.appendChild(buildBarTrack('bar-rx', bar.rx_pct, bar.rx_human, 'RX'));
    lines.appendChild(buildBarTrack('bar-tx', bar.tx_pct, bar.tx_human, 'TX'));
    const values = document.createElement('span');
    values.className = 'bar-values mono';
    const rxText = document.createElement('span');
    rxText.className = 'rx-text';
    rxText.setAttribute('data-bar-rx-text', '');
    rxText.textContent = 'RX ' + bar.rx_human;
    const txText = document.createElement('span');
    txText.className = 'tx-text';
    txText.setAttribute('data-bar-tx-text', '');
    txText.textContent = 'TX ' + bar.tx_human;
    values.appendChild(rxText);
    values.appendChild(document.createTextNode(' '));
    values.appendChild(txText);
    row.appendChild(label);
    row.appendChild(lines);
    row.appendChild(values);
    return row;
  }

  function updateIfaceBars(root, bars) {
    const container = root.querySelector('[data-iface-bars]');
    if (!container || !Array.isArray(bars)) return;
    const empty = root.querySelector('[data-iface-empty]');
    setHidden(container, bars.length === 0);
    setHidden(empty, bars.length !== 0);
    const existing = toArray(container.querySelectorAll('[data-iface-row]'));
    const namesMatch = existing.length === bars.length && existing.every(function (row, index) {
      return row.getAttribute('data-iface-row') === bars[index].name;
    });
    if (!namesMatch) {
      container.textContent = '';
      bars.forEach(function (bar) {
        container.appendChild(buildBarRow(bar));
      });
      return;
    }
    bars.forEach(function (bar, index) {
      const row = existing[index];
      const rxRect = row.querySelector('[data-bar="rx"]');
      const txRect = row.querySelector('[data-bar="tx"]');
      if (rxRect) rxRect.setAttribute('width', String(bar.rx_pct));
      if (txRect) txRect.setAttribute('width', String(bar.tx_pct));
      const rxSvg = row.querySelector('.bar-rx');
      const txSvg = row.querySelector('.bar-tx');
      if (rxSvg && rxSvg.parentNode) rxSvg.parentNode.setAttribute('aria-label', 'RX ' + bar.rx_human);
      if (txSvg && txSvg.parentNode) txSvg.parentNode.setAttribute('aria-label', 'TX ' + bar.tx_human);
      const rxText = row.querySelector('[data-bar-rx-text]');
      const txText = row.querySelector('[data-bar-tx-text]');
      if (rxText) rxText.textContent = 'RX ' + bar.rx_human;
      if (txText) txText.textContent = 'TX ' + bar.tx_human;
    });
  }

  function applyLiveCharts(root, data) {
    if (!data) return;
    if (data.traffic_chart) updateTrafficCard(root, data.traffic_chart);
    if (data.pf_chart) updatePfCard(root, data.pf_chart);
    if (data.iface_bars) updateIfaceBars(root, data.iface_bars);
    markUpdated();
  }

  function initLiveCharts() {
    const root = document.querySelector('[data-live-charts]');
    if (!root || typeof window.opnrsApi !== 'function') return;
    const url = root.getAttribute('data-charts-url');
    if (!url) return;
    let timer = null;
    let inFlight = false;
    let stopped = false;

    function schedule() {
      if (stopped) return;
      if (timer !== null) window.clearTimeout(timer);
      timer = window.setTimeout(refresh, LIVE_CHARTS_INTERVAL);
    }

    function refresh() {
      timer = null;
      if (stopped || inFlight) return;
      if (document.hidden) {
        schedule();
        return;
      }
      inFlight = true;
      window.opnrsApi(url)
        .then(function (payload) {
          if (payload && payload.data) applyLiveCharts(root, payload.data);
          inFlight = false;
          schedule();
        })
        .catch(function (error) {
          inFlight = false;
          if (error && error.message === 'authentication required') {
            stopped = true;
            return;
          }
          schedule();
        });
    }

    document.addEventListener('visibilitychange', function () {
      if (document.hidden) return;
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
      if (!inFlight) refresh();
    });

    schedule();
  }

  /* ------------------------------------------------------------------
     Conditional form fields
     ------------------------------------------------------------------ */

  function fieldConditionControls(root, field) {
    const controls = [];
    const push = function (control) {
      if (control && controls.indexOf(control) === -1) controls.push(control);
    };
    if (root && root.querySelectorAll) {
      toArray(root.querySelectorAll('[name="' + field.replace(/"/g, '\\"') + '"]')).forEach(push);
    }
    const byId = document.getElementById(field);
    if (byId && (!root || root.contains(byId))) push(byId);
    return controls;
  }

  function controlMatches(control, expected) {
    const tag = control.tagName;
    if (tag === 'INPUT') {
      const type = (control.getAttribute('type') || 'text').toLowerCase();
      if (type === 'checkbox' || type === 'radio') {
        if (!control.checked) return false;
        if (expected === 'checked' || expected === 'selected') return true;
        if (expected === '1' || expected === 'on' || expected === 'true') {
          if (control.value === '1' || control.value === 'on' || control.value === 'true' || control.value === '') return true;
        }
        return control.value === expected;
      }
    }
    if (tag === 'SELECT' && control.multiple) {
      return toArray(control.options).some(function (option) {
        return option.selected && (expected === '*' || option.value === expected);
      });
    }
    if (expected === '*') return String(control.value || '').trim() !== '';
    return String(control.value || '') === expected;
  }

  function evaluateShowWhen(spec, element) {
    const root = element.closest('form') || document;
    const alternatives = String(spec || '').split('||');
    return alternatives.some(function (alternative) {
      const clauses = alternative.split('&&');
      return clauses.every(function (rawClause) {
        let clause = rawClause.trim();
        if (!clause) return true;
        let negate = false;
        if (clause.charAt(0) === '!') {
          negate = true;
          clause = clause.slice(1).trim();
        }
        const sep = clause.indexOf(':');
        const field = (sep === -1 ? clause : clause.slice(0, sep)).trim();
        const expectedRaw = sep === -1 ? 'checked' : clause.slice(sep + 1);
        const expected = expectedRaw.split(',').map(function (value) {
          return value.trim();
        }).filter(function (value) {
          return value !== '';
        });
        const controls = fieldConditionControls(root, field);
        const matched = controls.some(function (control) {
          return expected.some(function (value) {
            return controlMatches(control, value);
          });
        });
        return negate ? !matched : matched;
      });
    });
  }

  function setConditionalDisabled(container, disabled) {
    const controls = [];
    if (container.matches && container.matches('input, select, textarea')) controls.push(container);
    toArray(container.querySelectorAll('input, select, textarea')).forEach(function (control) {
      controls.push(control);
    });
    controls.forEach(function (control) {
      const type = (control.getAttribute('type') || '').toLowerCase();
      if (type === 'hidden') return;
      if (disabled) {
        if (!control.disabled) {
          control.disabled = true;
          control.setAttribute('data-conditional-disabled', '1');
        }
      } else if (control.getAttribute('data-conditional-disabled') === '1') {
        control.disabled = false;
        control.removeAttribute('data-conditional-disabled');
      }
    });
  }

  function syncConditionalFields() {
    const elements = toArray(document.querySelectorAll('[data-show-when]'));
    const visibility = new Map();
    elements.forEach(function (element) {
      visibility.set(element, evaluateShowWhen(element.getAttribute('data-show-when'), element));
    });
    elements.forEach(function (element) {
      let ancestorHidden = false;
      let parent = element.parentElement;
      while (parent) {
        if (visibility.has(parent) && !visibility.get(parent)) {
          ancestorHidden = true;
          break;
        }
        parent = parent.parentElement;
      }
      const visible = visibility.get(element) && !ancestorHidden;
      element.hidden = !visible;
      if (element.hasAttribute('data-disable-when-hidden')) {
        setConditionalDisabled(element, !visible);
      }
    });
  }

  function initConditionalFields() {
    if (!document.querySelector('[data-show-when]')) return;
    syncConditionalFields();
    document.addEventListener('change', syncConditionalFields);
    document.addEventListener('input', syncConditionalFields);
  }

  /* ------------------------------------------------------------------
     Per-page documentation drawer
     ------------------------------------------------------------------ */

  function initDocs() {
    const drawer = document.getElementById('docs-drawer');
    const viewer = document.getElementById('docs-viewer');
    if (!drawer || !viewer) return;

    const triggers = toArray(document.querySelectorAll('[data-docs-open]'));
    const closeButton = drawer.querySelector('[data-docs-close]');
    const footerLink = drawer.querySelector('[data-docs-external]');
    const tabs = toArray(drawer.querySelectorAll('[data-doc-tab]'));
    const cache = new Map();
    let activeTrigger = null;
    let requestToken = 0;

    function setFooterLink(href, text) {
      if (!footerLink) return;
      footerLink.setAttribute('href', href || '');
      footerLink.textContent = text;
    }

    function docLabel(tab) {
      const raw = tab.dataset.docLabel || '';
      return raw.trim() || 'documentation';
    }

    function showPlaceholder(message) {
      viewer.textContent = '';
      const placeholder = document.createElement('div');
      placeholder.className = 'docs-placeholder';
      placeholder.textContent = message;
      viewer.appendChild(placeholder);
    }

    function showExternal(tab) {
      const href = tab.dataset.docHref || '';
      const label = (tab.dataset.docLabel || '').trim();
      setFooterLink(href, 'Open external documentation');
      viewer.textContent = '';

      const card = document.createElement('div');
      card.className = 'docs-external-card';

      const title = document.createElement('h3');
      title.className = 'docs-external-title';
      title.textContent = label || 'External documentation';

      const note = document.createElement('p');
      note.className = 'docs-external-note';
      note.textContent = 'This page is available from an external documentation site.';

      const link = document.createElement('a');
      link.className = 'btn btn-primary btn-sm';
      link.setAttribute('href', href);
      link.setAttribute('target', '_blank');
      link.setAttribute('rel', 'noopener noreferrer');
      link.textContent = 'Open external documentation';

      const url = document.createElement('code');
      url.className = 'docs-external-url';
      url.textContent = href;

      card.appendChild(title);
      card.appendChild(note);
      card.appendChild(link);
      card.appendChild(url);
      viewer.appendChild(card);
    }

    function showError(tab, message) {
      const label = docLabel(tab);
      const href = tab.dataset.docHref || '';
      viewer.textContent = '';

      const alert = document.createElement('div');
      alert.className = 'alert alert-warning';
      alert.setAttribute('role', 'alert');

      const text = document.createElement('p');
      text.className = 'docs-error-message';
      text.textContent = 'Could not load ' + label + ': ' + message;
      alert.appendChild(text);

      if (href) {
        const link = document.createElement('a');
        link.className = 'btn btn-default btn-sm';
        link.setAttribute('href', href);
        link.setAttribute('target', '_blank');
        link.setAttribute('rel', 'noopener noreferrer');
        link.textContent = 'Open online manual';
        alert.appendChild(link);
      }

      viewer.appendChild(alert);
    }

    function renderInternal(tab, data) {
      const externalUrl = typeof data.external_url === 'string' ? data.external_url : '';
      setFooterLink(externalUrl || tab.dataset.docHref || '', 'Open online manual');
      viewer.textContent = '';

      const prose = document.createElement('div');
      prose.className = 'docs-prose';
      prose.innerHTML = typeof data.html === 'string' ? data.html : '';

      const sections = Array.isArray(data.sections) ? data.sections : [];
      let sectionBar = null;
      if (sections.length > 1) {
        sectionBar = document.createElement('div');
        sectionBar.className = 'docs-section-bar';

        const label = document.createElement('span');
        label.className = 'docs-section-label';
        label.textContent = 'Sections';
        sectionBar.appendChild(label);

        sections.forEach(function (section) {
          if (!section) return;
          const sectionId = section.id === undefined || section.id === null ? '' : String(section.id);
          const chip = document.createElement('button');
          chip.type = 'button';
          chip.className = 'docs-section-chip';
          chip.setAttribute('data-doc-section', sectionId);
          chip.textContent = section.label === undefined || section.label === null ? sectionId : String(section.label);
          sectionBar.appendChild(chip);
        });

        sectionBar.addEventListener('click', function (event) {
          const target = event.target;
          if (!(target instanceof Element)) return;
          const chip = target.closest('.docs-section-chip');
          if (!chip || !sectionBar.contains(chip)) return;
          const sectionId = chip.getAttribute('data-doc-section') || '';
          const match = toArray(prose.querySelectorAll('[id]')).find(function (element) {
            return element.id === sectionId;
          });
          if (match && typeof match.scrollIntoView === 'function') {
            match.scrollIntoView({ block: 'start' });
          }
        });
      }

      if (sectionBar) viewer.appendChild(sectionBar);
      viewer.appendChild(prose);
    }

    function loadTab(tab) {
      const token = ++requestToken;
      if (tab.dataset.docSource === 'external') {
        showExternal(tab);
        return;
      }

      const endpoint = tab.dataset.docEndpoint || '';
      const href = tab.dataset.docHref || '';
      setFooterLink(href, 'Open online manual');

      if (endpoint && cache.has(endpoint)) {
        renderInternal(tab, cache.get(endpoint));
        return;
      }

      if (!endpoint || typeof window.opnrsApi !== 'function') {
        const message = !endpoint ? 'documentation endpoint is missing' : 'API client is unavailable';
        showError(tab, message);
        return;
      }

      showPlaceholder('Loading ' + docLabel(tab) + '...');

      let request;
      try {
        request = Promise.resolve(window.opnrsApi(endpoint));
      } catch (error) {
        const message = error && error.message ? String(error.message) : 'Request failed';
        showError(tab, message);
        return;
      }

      request
        .then(function (payload) {
          const data = payload && payload.data ? payload.data : payload;
          if (!data || typeof data !== 'object') throw new Error('Invalid documentation response');
          cache.set(endpoint, data);
          if (token !== requestToken) return;
          renderInternal(tab, data);
        })
        .catch(function (error) {
          if (token !== requestToken) return;
          const message = error && error.message ? String(error.message) : 'Request failed';
          showError(tab, message);
        });
    }

    function activateTab(tab) {
      if (!tab) return;
      tabs.forEach(function (candidate) {
        const active = candidate === tab;
        candidate.classList.toggle('is-active', active);
        candidate.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      loadTab(tab);
    }

    function openDrawer(trigger) {
      activeTrigger = trigger || activeTrigger;
      drawer.hidden = false;
      drawer.setAttribute('aria-hidden', 'false');
      triggers.forEach(function (candidate) {
        candidate.setAttribute('aria-expanded', 'true');
      });
      if (closeButton) closeButton.focus();
      const activeTab = tabs.find(function (tab) {
        return tab.classList.contains('is-active');
      }) || tabs[0];
      if (activeTab) activateTab(activeTab);
    }

    function closeDrawer() {
      drawer.hidden = true;
      drawer.setAttribute('aria-hidden', 'true');
      triggers.forEach(function (candidate) {
        candidate.setAttribute('aria-expanded', 'false');
      });
      const focusTarget = activeTrigger || triggers[0];
      activeTrigger = null;
      if (focusTarget && typeof focusTarget.focus === 'function') focusTarget.focus();
    }

    triggers.forEach(function (trigger) {
      trigger.addEventListener('click', function () {
        if (!drawer.hidden) {
          closeDrawer();
          return;
        }
        openDrawer(trigger);
      });
    });

    if (closeButton) closeButton.addEventListener('click', closeDrawer);

    tabs.forEach(function (tab) {
      tab.addEventListener('click', function () {
        activateTab(tab);
      });
    });

    document.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape') return;
      if (drawer.hidden) return;
      closeDrawer();
    });
  }

  /* ------------------------------------------------------------------
     Boot
     ------------------------------------------------------------------ */

  function init() {
    initAppearance();
    initToastFlash();
    initNav();
    initAccordion();
    initMenuSearch();
    initConfirm();
    initCopy();
    initLiveCharts();
    initConditionalFields();
    initDocs();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init, { once: true });
  } else {
    init();
  }
})();
