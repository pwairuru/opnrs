/* Apply per-browser appearance preferences before the stylesheet paints the page. */
(function () {
  'use strict';

  var root = document.documentElement;
  var THEME_KEY = 'opnrs.theme';
  var ACCENT_KEY = 'opnrs.accent';
  var DENSITY_KEY = 'opnrs.density';
  var DEFAULT_ACCENT = '#C03E14';
  var LIGHT_THEME = 'opnsense';
  var DARK_THEME = 'opnsense-dark';
  var SYSTEM_THEME = 'system';
  var THEMES = [LIGHT_THEME, DARK_THEME, SYSTEM_THEME];
  var DENSITIES = ['standard', 'compact'];
  var PRESETS = [
    { id: 'opnrs', name: 'OPNrs Orange', value: '#C03E14' },
    { id: 'ocean', name: 'Ocean Blue', value: '#1F6FB2' },
    { id: 'forest', name: 'Forest', value: '#2E7D4F' },
    { id: 'indigo', name: 'Indigo', value: '#4F46E5' },
    { id: 'plum', name: 'Plum', value: '#8E3B8A' },
    { id: 'slate', name: 'Slate', value: '#475569' }
  ];
  var ACCENT_PROPS = [
    '--opn-primary', '--opn-primary-hover', '--opn-primary-active', '--opn-primary-contrast',
    '--opn-primary-soft', '--opn-primary-soft-hover', '--opn-brand-accent', '--opn-link',
    '--opn-link-hover', '--opn-focus', '--opn-focus-ring', '--opn-selection-bg',
    '--opn-table-hover-bg', '--opn-role-bg', '--opn-role-text', '--opn-role-border',
    '--opn-apply-accent', '--opn-login-bg'
  ];
  var WHITE = { r: 255, g: 255, b: 255 };
  var BLACK = { r: 0, g: 0, b: 0 };
  var DARK_TEXT = { r: 36, g: 36, b: 35 };
  var LIGHT_PAGE = { r: 247, g: 247, b: 247 };
  var LIGHT_SURFACE = { r: 255, g: 255, b: 255 };
  var DARK_BG = { r: 24, g: 28, b: 32 };
  var DARK_SURFACE = { r: 34, g: 39, b: 45 };
  var listeners = [];

  function readStorage(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (_error) {
      return null;
    }
  }

  function writeStorage(key, value) {
    try {
      if (value === null) window.localStorage.removeItem(key);
      else window.localStorage.setItem(key, value);
    } catch (_error) {
      /* Storage can be unavailable; preferences still apply for this page. */
    }
  }

  function normalizeHex(raw) {
    if (typeof raw !== 'string') return null;
    var match = /^#?([0-9a-fA-F]{6})$/.exec(raw.trim());
    if (!match) return null;
    return '#' + match[1].toUpperCase();
  }

  function hexToRgb(hex) {
    var value = normalizeHex(hex);
    if (!value) return { r: 0, g: 0, b: 0 };
    var number = parseInt(value.slice(1), 16);
    return { r: (number >> 16) & 255, g: (number >> 8) & 255, b: number & 255 };
  }

  function clampChannel(value) {
    return Math.max(0, Math.min(255, Math.round(value)));
  }

  function rgbToHex(rgb) {
    var r = clampChannel(rgb.r);
    var g = clampChannel(rgb.g);
    var b = clampChannel(rgb.b);
    return '#' + [r, g, b].map(function (channel) {
      return channel.toString(16).padStart(2, '0');
    }).join('').toUpperCase();
  }

  function rgba(rgb, alpha) {
    return 'rgba(' + clampChannel(rgb.r) + ', ' + clampChannel(rgb.g) + ', ' + clampChannel(rgb.b) + ', ' + alpha + ')';
  }

  /* Mix `weight` of `left` with `1 - weight` of `right`. */
  function mix(left, right, weight) {
    return {
      r: clampChannel(left.r * weight + right.r * (1 - weight)),
      g: clampChannel(left.g * weight + right.g * (1 - weight)),
      b: clampChannel(left.b * weight + right.b * (1 - weight))
    };
  }

  function relativeLuminance(rgb) {
    function channel(value) {
      var normalized = value / 255;
      return normalized <= 0.03928
        ? normalized / 12.92
        : Math.pow((normalized + 0.055) / 1.055, 2.4);
    }
    return 0.2126 * channel(rgb.r) + 0.7152 * channel(rgb.g) + 0.0722 * channel(rgb.b);
  }

  function contrast(left, right) {
    var first = relativeLuminance(left);
    var second = relativeLuminance(right);
    if (first < second) {
      var swap = first;
      first = second;
      second = swap;
    }
    return (first + 0.05) / (second + 0.05);
  }

  function readableOn(background) {
    var whiteRatio = contrast(background, WHITE);
    var blackRatio = contrast(background, BLACK);
    if (whiteRatio >= blackRatio) return rgbToHex(WHITE);
    if (contrast(background, DARK_TEXT) >= 4.5 && contrast(background, DARK_TEXT) >= whiteRatio) {
      return rgbToHex(DARK_TEXT);
    }
    return rgbToHex(BLACK);
  }

  function ensureContrast(foreground, background, minimum, direction) {
    if (contrast(foreground, background) >= minimum) return foreground;
    var target = direction === 'lighten' ? WHITE : BLACK;
    for (var step = 100; step >= 0; step -= 1) {
      var candidate = mix(foreground, target, step / 100);
      if (contrast(candidate, background) >= minimum) return candidate;
    }
    return target;
  }

  function deriveTokens(accent, theme) {
    var base = hexToRgb(accent);
    var isDark = theme === DARK_THEME;
    var primary, link, brand, focus, soft, softHover, roleText, roleBorder, hover, active;
    var selection, tableHover, linkHover, glow, loginBackground;

    if (isDark) {
      primary = ensureContrast(base, DARK_SURFACE, 3, 'lighten');
      link = ensureContrast(mix(base, WHITE, 0.08), DARK_SURFACE, 4.5, 'lighten');
      brand = ensureContrast(base, DARK_SURFACE, 4.5, 'lighten');
      focus = brand;
      hover = mix(primary, BLACK, 0.08);
      active = mix(primary, BLACK, 0.17);
      soft = mix(primary, DARK_BG, 0.18);
      softHover = mix(primary, DARK_BG, 0.27);
      selection = mix(primary, DARK_BG, 0.36);
      tableHover = mix(primary, DARK_SURFACE, 0.06);
      linkHover = mix(link, WHITE, 0.16);
      roleText = ensureContrast(brand, soft, 4.5, 'lighten');
      roleBorder = mix(primary, DARK_BG, 0.38);
      glow = brand;
      loginBackground = 'radial-gradient(circle at 16% 16%, ' + rgba(glow, 0.16) + ', transparent 46%),\n    radial-gradient(circle at 84% 82%, rgba(60, 130, 190, 0.10), transparent 48%),\n    linear-gradient(145deg, #181C20 0%, #1B2025 50%, #161A1E 100%)';
    } else {
      primary = ensureContrast(base, LIGHT_SURFACE, 3, 'darken');
      link = ensureContrast(mix(base, BLACK, 0.07), LIGHT_PAGE, 4.5, 'darken');
      brand = ensureContrast(base, LIGHT_PAGE, 4.5, 'darken');
      focus = ensureContrast(base, LIGHT_SURFACE, 3, 'darken');
      hover = mix(primary, BLACK, 0.10);
      active = mix(primary, BLACK, 0.20);
      soft = mix(primary, WHITE, 0.085);
      softHover = mix(primary, WHITE, 0.145);
      selection = mix(primary, WHITE, 0.24);
      tableHover = mix(primary, WHITE, 0.04);
      linkHover = mix(link, BLACK, 0.16);
      roleText = ensureContrast(base, soft, 4.5, 'darken');
      roleBorder = mix(primary, WHITE, 0.28);
      glow = primary;
      loginBackground = 'radial-gradient(circle at 16% 16%, ' + rgba(glow, 0.10) + ', transparent 44%),\n    radial-gradient(circle at 84% 82%, rgba(55, 55, 54, 0.07), transparent 46%),\n    linear-gradient(145deg, #FAF7F4 0%, #F4F4F3 50%, #EEF0F2 100%)';
    }

    return {
      '--opn-primary': rgbToHex(primary),
      '--opn-primary-hover': rgbToHex(hover),
      '--opn-primary-active': rgbToHex(active),
      '--opn-primary-contrast': readableOn(primary),
      '--opn-primary-soft': rgbToHex(soft),
      '--opn-primary-soft-hover': rgbToHex(softHover),
      '--opn-brand-accent': rgbToHex(brand),
      '--opn-link': rgbToHex(link),
      '--opn-link-hover': rgbToHex(linkHover),
      '--opn-focus': rgbToHex(focus),
      '--opn-focus-ring': rgba(focus, isDark ? 0.30 : 0.24),
      '--opn-selection-bg': rgbToHex(selection),
      '--opn-table-hover-bg': rgbToHex(tableHover),
      '--opn-role-bg': rgbToHex(soft),
      '--opn-role-text': rgbToHex(roleText),
      '--opn-role-border': rgbToHex(roleBorder),
      '--opn-apply-accent': rgbToHex(brand),
      '--opn-login-bg': loginBackground
    };
  }

  var mediaQuery = null;
  try {
    if (typeof window.matchMedia === 'function') {
      mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
    }
  } catch (_error) {
    mediaQuery = null;
  }

  var serverDefault = root.getAttribute('data-theme') === DARK_THEME ? DARK_THEME : LIGHT_THEME;
  var storedTheme = readStorage(THEME_KEY);
  var storedAccent = normalizeHex(readStorage(ACCENT_KEY));
  var storedDensity = readStorage(DENSITY_KEY);
  var state = {
    theme: THEMES.indexOf(storedTheme) !== -1 ? storedTheme : serverDefault,
    accent: storedAccent && storedAccent !== DEFAULT_ACCENT ? storedAccent : null,
    density: storedDensity === 'compact' ? 'compact' : 'standard'
  };

  function resolveTheme(preference) {
    if (preference === SYSTEM_THEME) {
      return mediaQuery && mediaQuery.matches ? DARK_THEME : LIGHT_THEME;
    }
    return preference === DARK_THEME ? DARK_THEME : LIGHT_THEME;
  }

  function applyAccent(accent, theme) {
    ACCENT_PROPS.forEach(function (name) {
      root.style.removeProperty(name);
    });
    if (!accent || normalizeHex(accent) === DEFAULT_ACCENT) return;
    var tokens = deriveTokens(accent, theme);
    Object.keys(tokens).forEach(function (name) {
      root.style.setProperty(name, tokens[name]);
    });
  }

  function apply() {
    var resolved = resolveTheme(state.theme);
    root.setAttribute('data-theme', resolved);
    root.setAttribute('data-theme-preference', state.theme);
    root.setAttribute('data-density', state.density);
    applyAccent(state.accent, resolved);
  }

  function snapshot() {
    return {
      theme: state.theme,
      resolvedTheme: resolveTheme(state.theme),
      accent: state.accent || DEFAULT_ACCENT,
      accentIsDefault: !state.accent,
      density: state.density
    };
  }

  function notify() {
    var current = snapshot();
    listeners.slice().forEach(function (listener) {
      try {
        listener(current);
      } catch (_error) {
        /* A broken listener must not stop appearance updates. */
      }
    });
  }

  function onChange(listener) {
    if (typeof listener !== 'function') return function () {};
    listeners.push(listener);
    return function () {
      var index = listeners.indexOf(listener);
      if (index !== -1) listeners.splice(index, 1);
    };
  }

  function setTheme(theme) {
    if (THEMES.indexOf(theme) === -1) return false;
    state.theme = theme;
    writeStorage(THEME_KEY, theme);
    apply();
    notify();
    return true;
  }

  function setAccent(raw) {
    var normalized = normalizeHex(raw);
    if (!normalized) return false;
    state.accent = normalized === DEFAULT_ACCENT ? null : normalized;
    writeStorage(ACCENT_KEY, state.accent);
    apply();
    notify();
    return true;
  }

  function resetAccent() {
    state.accent = null;
    writeStorage(ACCENT_KEY, null);
    apply();
    notify();
  }

  function setDensity(density) {
    if (DENSITIES.indexOf(density) === -1) return false;
    state.density = density;
    writeStorage(DENSITY_KEY, density === 'compact' ? 'compact' : null);
    apply();
    notify();
    return true;
  }

  function handleSystemChange() {
    if (state.theme !== SYSTEM_THEME) return;
    apply();
    notify();
  }

  if (mediaQuery) {
    if (typeof mediaQuery.addEventListener === 'function') mediaQuery.addEventListener('change', handleSystemChange);
    else if (typeof mediaQuery.addListener === 'function') mediaQuery.addListener(handleSystemChange);
  }

  apply();

  window.opnrsAppearance = {
    DEFAULT_ACCENT: DEFAULT_ACCENT,
    PRESETS: PRESETS.slice(),
    state: snapshot,
    setTheme: setTheme,
    setAccent: setAccent,
    resetAccent: resetAccent,
    setDensity: setDensity,
    onChange: onChange
  };
})();
