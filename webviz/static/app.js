// ========================================
// API AUTH WRAPPER
// ========================================
// Backend optionally requires an API token (Bearer / X-Api-Token).
// We wrap window.fetch so every same-origin /api/* call attaches whatever
// token the user has entered. Three properties this needs to handle:
//
//   1. Persistence across reloads + tabs — store in localStorage so a
//      page refresh doesn't re-prompt.
//   2. Single-flight prompt — when the dashboard fires N concurrent
//      requests on first load and all N hit 401, only ONE prompt should
//      appear; the rest queue on the same in-flight token promise.
//   3. Surface a 401 once and stop prompting if the user cancels —
//      otherwise we'd loop forever.
(function () {
    const TOKEN_KEY = 'webvizApiToken';
    const origFetch = window.fetch.bind(window);

    const isApiUrl = (input) => {
        const url = typeof input === 'string' ? input : (input && input.url) || '';
        return url.indexOf('/api/') === 0;
    };

    // sessionStorage only: a long-lived localStorage token is what an XSS
    // would steal. Storage can throw (blocked site data), so guard it.
    const safe = (fn, fallback) => { try { return fn(); } catch (_e) { return fallback; } };
    // One-time migration: drop any token an older build left in localStorage.
    const legacy = safe(() => localStorage.getItem(TOKEN_KEY), null);
    if (legacy) {
        safe(() => { if (!sessionStorage.getItem(TOKEN_KEY)) sessionStorage.setItem(TOKEN_KEY, legacy); });
        safe(() => localStorage.removeItem(TOKEN_KEY));
    }

    const readToken = () => (safe(() => sessionStorage.getItem(TOKEN_KEY), '') || '').trim();

    const writeToken = (value) => {
        if (!value) {
            safe(() => sessionStorage.removeItem(TOKEN_KEY));
            return;
        }
        safe(() => sessionStorage.setItem(TOKEN_KEY, value));
    };

    const attachToken = (init, token) => {
        init = init || {};
        init.headers = new Headers(init.headers || {});
        if (token && !init.headers.has('Authorization')) {
            init.headers.set('Authorization', 'Bearer ' + token);
        }
        return init;
    };

    // Single-flight prompt. Concurrent 401s all await the same promise
    // instead of stacking up `window.prompt` dialogs.
    let pendingPrompt = null;
    // If the user cancels, remember it for this page lifetime so further
    // 401s pass through cleanly and let the caller's UI render its error.
    let promptCancelled = false;

    const promptForToken = () => {
        if (promptCancelled) return Promise.resolve('');
        if (pendingPrompt) return pendingPrompt;
        pendingPrompt = new Promise((resolve) => {
            // Defer so the prompt doesn't compete with the current micro-task
            // (avoids weird stacking when 4 fetches all hit 401 simultaneously).
            setTimeout(() => {
                const entered = (window.prompt(
                    'Enter Fleet Hound API token (WEBVIZ_API_TOKEN). Leave blank to cancel.'
                ) || '').trim();
                if (entered) {
                    writeToken(entered);
                } else {
                    promptCancelled = true;
                }
                pendingPrompt = null;
                resolve(entered);
            }, 0);
        });
        return pendingPrompt;
    };

    window.fetch = function (input, init) {
        if (!isApiUrl(input)) return origFetch(input, init);
        const url = typeof input === 'string' ? input : (input && input.url) || '';
        const token = readToken();
        const initWithToken = attachToken(init, token);

        return origFetch(input, initWithToken).then((response) => {
            if (response.status !== 401 || (init && init.__webvizAuthRetry)) {
                return response;
            }
            // /api/health is always public; a 401 there means something
            // genuinely broke — surface it instead of prompting.
            if (url.indexOf('/api/health') === 0) return response;
            if (promptCancelled) return response;

            return promptForToken().then((entered) => {
                if (!entered) return response;
                const retryInit = attachToken(
                    { ...(init || {}), __webvizAuthRetry: true },
                    entered,
                );
                retryInit.headers.set('Authorization', 'Bearer ' + entered);
                return origFetch(input, retryInit);
            });
        });
    };

    // Expose a "forget token" hook so admins can reset from devtools.
    window.fleetHoundClearToken = () => {
        writeToken('');
        promptCancelled = false;
        console.log('Fleet Hound token cleared. Reload to be re-prompted.');
    };
})();

// ========================================
// CSS VAR HELPER
// ========================================
const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

// ========================================
// HOUND — shared motion / format / UI primitives
// ========================================
// No framework, no build step: plain functions on one namespace so new
// code doesn't add more globals to an already-global file.
const HOUND = window.HOUND = (() => {
    const reduceQuery = window.matchMedia
        ? window.matchMedia('(prefers-reduced-motion: reduce)')
        : null;
    const reduceMotion = () => !!(reduceQuery && reduceQuery.matches);

    // ---- formatting ----
    const int = (n) => Number(n || 0).toLocaleString();
    const compact = (n) => {
        const v = Number(n || 0);
        if (Math.abs(v) < 1000) return String(v);
        try {
            return new Intl.NumberFormat(undefined, {
                notation: 'compact', maximumFractionDigits: 1,
            }).format(v);
        } catch (e) { return int(v); }
    };
    const relativeTime = (iso) => {
        if (!iso) return '—';
        const then = new Date(iso).getTime();
        if (!Number.isFinite(then)) return '—';
        const secs = Math.round((Date.now() - then) / 1000);
        if (secs < 60) return `${secs}s ago`;
        const mins = Math.round(secs / 60);
        if (mins < 90) return `${mins}m ago`;
        const hours = Math.round(mins / 60);
        if (hours < 36) return `${hours}h ago`;
        return `${Math.round(hours / 24)}d ago`;
    };
    const percent = (part, whole) => {
        const w = Number(whole || 0);
        if (!w) return 0;
        return Math.round((Number(part || 0) / w) * 100);
    };

    // ---- motion ----
    // Count-up animates the visible digits; the caller keeps an
    // aria-live element with the final value so screen readers don't
    // hear every frame.
    const countUp = (el, to, opts) => {
        if (!el) return;
        const o = opts || {};
        const format = o.format || int;
        const duration = o.duration == null ? 500 : o.duration;
        const target = Number(to) || 0;
        const from = Number(el.dataset.countValue || 0);
        el.dataset.countValue = String(target);
        if (el._houndRAF) { cancelAnimationFrame(el._houndRAF); el._houndRAF = null; }
        if (reduceMotion() || from === target || duration === 0) {
            el.textContent = format(target);
            return;
        }
        const start = performance.now();
        const ease = (t) => 1 - Math.pow(1 - t, 3);
        const step = (now) => {
            const p = Math.min(1, (now - start) / duration);
            el.textContent = format(Math.round(from + (target - from) * ease(p)));
            if (p < 1) el._houndRAF = requestAnimationFrame(step);
            else { el._houndRAF = null; el.textContent = format(target); }
        };
        el._houndRAF = requestAnimationFrame(step);
    };

    // ---- storage (private mode safe) ----
    const store = {
        get(k, fallback) {
            try {
                const v = window.localStorage.getItem(k);
                return v === null ? (fallback === undefined ? null : fallback) : v;
            } catch (e) { return fallback === undefined ? null : fallback; }
        },
        set(k, v) { try { window.localStorage.setItem(k, v); } catch (e) { /* ignore */ } },
    };

    // ---- toasts ----
    const TOAST_ICON = {
        info: 'i-info', success: 'i-check', warning: 'i-alert', error: 'i-alert',
    };
    let toastSeq = 0;

    const dismissToast = (el) => {
        if (!el || !el.isConnected || el.classList.contains('leaving')) return;
        el.classList.add('leaving');
        const done = () => el.remove();
        if (reduceMotion()) done();
        else setTimeout(done, 170);
    };

    const toast = (message, opts) => {
        const root = document.getElementById('toast-root');
        if (!root) return null;
        const o = opts || {};
        const type = o.type || 'info';
        const duration = o.duration === undefined
            ? (type === 'error' ? 8000 : 4000)
            : o.duration;
        while (root.children.length >= 3) root.removeChild(root.firstElementChild);

        const el = document.createElement('div');
        el.className = 'toast';
        el.dataset.type = type;
        el.dataset.id = String(++toastSeq);
        el.innerHTML = `
            <svg class="toast-icon" aria-hidden="true" focusable="false"><use href="#${TOAST_ICON[type] || 'i-info'}"></use></svg>
            <div class="toast-body"></div>
            <button class="toast-close" type="button" aria-label="Dismiss notification">
                <svg width="12" height="12" aria-hidden="true" focusable="false"><use href="#i-x"></use></svg>
            </button>`;
        el.querySelector('.toast-body').textContent = String(message);
        el.querySelector('.toast-close').addEventListener('click', () => dismissToast(el));

        if (duration > 0) {
            const bar = document.createElement('div');
            bar.className = 'toast-progress';
            bar.style.animationDuration = duration + 'ms';
            el.appendChild(bar);

            let remaining = duration;
            let startedAt = Date.now();
            let timer = null;
            const startTimer = () => {
                if (timer) clearTimeout(timer);
                startedAt = Date.now();
                timer = setTimeout(() => dismissToast(el), remaining);
            };
            const pause = () => {
                if (!timer) return;
                clearTimeout(timer);
                timer = null;
                remaining -= Date.now() - startedAt;
            };
            el.addEventListener('mouseenter', pause);
            el.addEventListener('mouseleave', () => { if (remaining > 0) startTimer(); });
            el.addEventListener('focusin', pause);
            el.addEventListener('focusout', () => { if (remaining > 0) startTimer(); });
            startTimer();
        }

        root.appendChild(el);
        return el;
    };

    // ---- tooltip (one shared layer) ----
    const tooltip = (() => {
        let el = null;
        const node = () => {
            if (!el) el = document.getElementById('tooltip-root');
            return el;
        };
        const hide = () => {
            const n = node();
            if (!n) return;
            n.classList.remove('visible');
            n.setAttribute('aria-hidden', 'true');
        };
        const place = (clientX, clientY, anchorRect) => {
            const n = node();
            if (!n) return;
            const pad = 12;
            const rect = n.getBoundingClientRect();
            let x = clientX + pad;
            let y = clientY + pad;
            if (anchorRect) { x = anchorRect.left; y = anchorRect.bottom + 8; }
            if (x + rect.width > window.innerWidth - 8) x = window.innerWidth - rect.width - 8;
            if (y + rect.height > window.innerHeight - 8) {
                y = anchorRect ? anchorRect.top - rect.height - 8 : clientY - rect.height - pad;
            }
            n.style.left = Math.max(8, x) + 'px';
            n.style.top = Math.max(8, y) + 'px';
        };
        const show = (clientX, clientY, html, anchorRect) => {
            const n = node();
            if (!n) return;
            if (html != null) n.innerHTML = `<div class="tooltip-card">${html}</div>`;
            n.classList.add('visible');
            n.setAttribute('aria-hidden', 'false');
            place(clientX, clientY, anchorRect);
        };
        const move = (clientX, clientY) => place(clientX, clientY);
        return { show, move, hide };
    })();

    // ---- modal focus management ----
    // Existing modals are toggled by adding `.visible`. Rather than
    // rewriting every call site, observe the class and handle focus,
    // Escape and Tab here so all of them behave consistently.
    let lastFocused = null;
    const focusables = (root) => Array.from(root.querySelectorAll(
        'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), ' +
        'textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )).filter((n) => n.offsetParent !== null || n === document.activeElement);

    const installModalBehaviour = () => {
        document.addEventListener('keydown', (e) => {
            const open = document.querySelector('.modal-overlay.visible');
            if (!open) return;
            if (e.key === 'Escape') {
                // App-specific close hooks own cleanup beyond removing
                // .visible: the posture report's print class (a stuck
                // body.posture-open turns a stray Ctrl+P into a blank
                // page) and the extension modal's removal-job poll.
                if (open.id === 'posture-overlay') closePostureReport();
                else if (open.id === 'extension-details-modal') closeExtensionDetails();
                else open.classList.remove('visible');
                e.preventDefault();
                return;
            }
            if (e.key !== 'Tab') return;
            const items = focusables(open);
            if (items.length === 0) return;
            const first = items[0];
            const last = items[items.length - 1];
            if (!open.contains(document.activeElement)) {
                e.preventDefault();
                (e.shiftKey ? last : first).focus();
                return;
            }
            if (e.shiftKey && document.activeElement === first) {
                e.preventDefault(); last.focus();
            } else if (!e.shiftKey && document.activeElement === last) {
                e.preventDefault(); first.focus();
            }
        });

        const observer = new MutationObserver((mutations) => {
            mutations.forEach((m) => {
                const target = m.target;
                if (!target.classList || !target.classList.contains('modal-overlay')) return;
                const isOpen = target.classList.contains('visible');
                if (isOpen && !target.dataset.houndOpened) {
                    target.dataset.houndOpened = '1';
                    lastFocused = document.activeElement;
                    requestAnimationFrame(() => {
                        if (target.contains(document.activeElement)) return;
                        const items = focusables(target);
                        (items[0] || target).focus();
                    });
                } else if (!isOpen && target.dataset.houndOpened) {
                    delete target.dataset.houndOpened;
                    if (lastFocused && lastFocused.isConnected) lastFocused.focus();
                }
            });
        });
        document.querySelectorAll('.modal-overlay').forEach((m) =>
            observer.observe(m, { attributes: true, attributeFilter: ['class'] }));
    };

    // ---- skeletons ----
    const skeletonLines = (count, widths) => {
        const w = widths || ['w-75', 'w-60', 'w-40'];
        return Array.from({ length: count }, (_, i) =>
            `<div class="skeleton skeleton-line ${w[i % w.length]}"></div>`).join('');
    };

    // ---- donut ----
    // Segments are [{value, color}]. The ring draws in on first paint;
    // reduced motion gets the final ring immediately. Size, stroke and
    // label size derive from the SVG viewBox so one helper covers the
    // 64px overview rings and the 128px Shadow IT ring.
    const donut = (svg, segments, total, label, opts) => {
        if (!svg) return;
        const o = opts || {};
        const vb = svg.viewBox && svg.viewBox.baseVal;
        const size = o.size || (vb && vb.width) || svg.clientWidth || 64;
        const stroke = o.stroke || Math.max(5, size * 0.11);
        const r = (size - stroke) / 2 - 1;
        const c = 2 * Math.PI * r;
        const mid = size / 2;
        const ns = 'http://www.w3.org/2000/svg';

        svg.innerHTML = '';

        const track = document.createElementNS(ns, 'circle');
        track.setAttribute('cx', mid); track.setAttribute('cy', mid);
        track.setAttribute('r', r);
        track.setAttribute('fill', 'none');
        track.style.stroke = 'var(--bg-tertiary)';
        track.setAttribute('stroke-width', stroke);
        svg.appendChild(track);

        const sum = segments.reduce((acc, s) => acc + Number(s.value || 0), 0);
        let offset = 0;
        segments.forEach((seg) => {
            const value = Number(seg.value || 0);
            if (!value || !sum) return;
            const len = (value / sum) * c;
            const arc = document.createElementNS(ns, 'circle');
            arc.setAttribute('cx', mid); arc.setAttribute('cy', mid);
            arc.setAttribute('r', r);
            arc.setAttribute('fill', 'none');
            arc.style.stroke = seg.color;
            arc.setAttribute('stroke-width', stroke);
            arc.setAttribute('stroke-linecap', 'butt');
            const finalDash = `${len} ${c - len}`;
            arc.setAttribute('stroke-dashoffset', String(-offset));
            arc.setAttribute('transform', `rotate(-90 ${mid} ${mid})`);
            arc.style.transition = reduceMotion()
                ? 'none'
                : 'stroke-dasharray 700ms var(--ease-out)';
            if (reduceMotion()) {
                arc.setAttribute('stroke-dasharray', finalDash);
            } else {
                // Start empty, then grow each arc into place. Offset is
                // fixed per segment, so every arc expands from its own
                // start instead of all of them growing from 12 o'clock.
                arc.setAttribute('stroke-dasharray', `0 ${c}`);
                requestAnimationFrame(() => arc.setAttribute('stroke-dasharray', finalDash));
            }
            svg.appendChild(arc);
            offset += len;
        });

        if (!sum) track.style.stroke = 'var(--border)';

        if (!o.noLabel) {
            const text = document.createElementNS(ns, 'text');
            text.setAttribute('x', mid);
            text.setAttribute('y', mid + size * 0.06);
            text.setAttribute('text-anchor', 'middle');
            text.setAttribute('fill', 'var(--text-primary)');
            text.setAttribute('font-family', 'var(--font-mono)');
            text.setAttribute('font-size', String(Math.round(size * 0.2)));
            text.textContent = total > 999 ? compact(total) : String(total);
            svg.appendChild(text);
        }

        if (label) svg.setAttribute('aria-label', label);
    };

    return {
        reduceMotion,
        fmt: { int, compact, relativeTime, percent },
        countUp,
        donut,
        store,
        toast,
        dismissToast,
        tooltip,
        skeletonLines,
        installModalBehaviour,
    };
})();

// showStatus() predates toasts. Keep the name as a shim so the ~40
// existing call sites keep working; new code should call HOUND.toast.
function showStatus(message, isError) {
    return HOUND.toast(message, { type: isError ? 'error' : 'info' });
}

// Transient loading notifications are keyed so the matching response can
// dismiss them; otherwise "Loading data..." lingered next to the result toast.
const _loadingToasts = new Map();
function _beginLoading(key, message) {
    _endLoading(key);
    const el = HOUND.toast(message, { type: 'info', duration: 0 });
    if (el) _loadingToasts.set(key, el);
    return el;
}
function _endLoading(key) {
    const el = _loadingToasts.get(key);
    if (!el) return;
    _loadingToasts.delete(key);
    HOUND.dismissToast(el);
}

// ========================================
// CONSTANTS & STATE
// ========================================
const DEFAULT_ACCOUNTS = ['root', 'Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount'];
let customExclusions = [];

let currentData = { nodes: [], links: [] };
// Payload handed to renderGraph() while #graph was hidden (0×0).
let _graphPending = null;
let _graphSize = null;
// A fresh layout is fitted once it settles; tab re-entry restarts the
// simulation but must keep the operator's own zoom.
let _graphNeedsFit = false;
let allGraphData = { nodes: [], links: [] };
let simulation;
let _graphZoomTransform = null;
let _graphZoom = null;
let _graphSelected = null;
let _graphFocusId = null;

// Search mode state
let searchMode = 'wildcard';
let caseSensitive = false;

// ========================================
// SEARCH CONTROLS
// ========================================
function toggleCaseSensitive() {
    caseSensitive = !caseSensitive;
    const btn = document.getElementById('toggle-case');
    btn.classList.toggle('active', caseSensitive);
    if (btn) btn.setAttribute('aria-pressed', String(caseSensitive));
    const searchTerm = document.getElementById('search-input').value.trim();
    if (searchTerm) searchNodes();
}

function setSearchMode(mode) {
    searchMode = mode;
    document.getElementById('mode-wildcard').classList.toggle('active', mode === 'wildcard');
    document.getElementById('mode-exact').classList.toggle('active', mode === 'exact');
    document.getElementById('mode-wildcard').setAttribute('aria-pressed', String(mode === 'wildcard'));
    document.getElementById('mode-exact').setAttribute('aria-pressed', String(mode === 'exact'));
    const searchTerm = document.getElementById('search-input').value.trim();
    if (searchTerm) searchNodes();
}

// _syncSearchModeButtons mirrors searchMode/caseSensitive onto the toggle
// buttons after a scope restore or clear (the setters above re-search, which
// a restore must not do mid-apply).
function _syncSearchModeButtons() {
    const w = document.getElementById('mode-wildcard');
    const x = document.getElementById('mode-exact');
    const c = document.getElementById('toggle-case');
    if (w) w.classList.toggle('active', searchMode === 'wildcard');
    if (x) x.classList.toggle('active', searchMode === 'exact');
    if (c) c.classList.toggle('active', caseSensitive);
}

function matchesSearch(value, searchTerm) {
    if (!value || !searchTerm) return !searchTerm;

    const testValue = caseSensitive ? value : value.toLowerCase();
    const testTerm = caseSensitive ? searchTerm : searchTerm.toLowerCase();

    switch (searchMode) {
        case 'exact':
            return testValue === testTerm;
        case 'regex':
            try {
                const re = new RegExp(searchTerm, caseSensitive ? '' : 'i');
                return re.test(value);
            } catch (e) {
                console.warn('Invalid regex:', e);
                return false;
            }
        case 'wildcard':
        default:
            return testValue.includes(testTerm);
    }
}

// ========================================
// THEME
// ========================================
function toggleTheme() {
    const html = document.documentElement;
    const currentTheme = html.getAttribute('data-theme');
    const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
    const apply = () => {
        html.setAttribute('data-theme', newTheme);
        HOUND.store.set('theme', newTheme);
        const meta = document.querySelector('meta[name="theme-color"]');
        if (meta) meta.setAttribute('content', newTheme === 'light' ? '#f8f9fa' : '#0c0d10');
        if (currentData.nodes.length > 0) {
            renderGraph(currentData, _graphRenderOpts.filterDisconnected, _graphRenderOpts.keepBuiltins, true);
        }
        // The constellation and blast diagrams bake colours at draw
        // time, so re-render whichever is on screen. Donuts and CSS
        // swatches use var(--…) and repaint on their own.
        const overviewActive = document.getElementById('overview-view').classList.contains('active');
        if (overviewActive && HOUND.overview) HOUND.overview.reload();
        const blastActive = !!document.querySelector('#blast-radius-view.active');
        if (blastActive && typeof _blastLastData !== 'undefined' && _blastLastData
            && typeof renderBlastDiagram === 'function') {
            renderBlastDiagram(_blastLastData);
        }
    };
    if (HOUND.reduceMotion()) {
        apply();
        return;
    }
    // Short colour crossfade on the big surfaces only. Doing this on
    // every element would repaint the whole dashboard for a toggle.
    html.classList.add('theme-fade');
    apply();
    setTimeout(() => html.classList.remove('theme-fade'), 260);
}

function loadThemePreference() {
    // The saved value was already applied pre-paint by the inline head
    // script; this only fills in the default for first-time visitors.
    if (!document.documentElement.getAttribute('data-theme')) {
        document.documentElement.setAttribute('data-theme', 'dark');
    }
}

// ========================================
// GRAPH
// ========================================
// Build the URL params for /api/graph/full from the visible Graph view
// controls (team filter dropdown) + the cross-view SessionLabelScope.
// The graph view doesn't have its own label widget; it inherits the
// scope from whatever the user picked on Blast Radius / Shadow IT,
// surfaced via the Active Scope banner. This is how the "the apps
// shown aren't part of the label" bug got fixed (May 2026).
function _buildGraphScopeParams() {
    const params = new URLSearchParams();
    // Team / platform come from the shared scope, not the dropdowns:
    // a #scope= hash applies before the selects are populated, and the
    // query builder must see the scope immediately (B1 deep links).
    const tp = TeamPlatformScope.get();
    if (tp.team && tp.team !== 'all') params.set('team', tp.team);
    if (tp.platform && tp.platform !== 'all') params.set('platform', tp.platform);
    const scope = SessionLabelScope.get();
    if (scope.labels && scope.labels.length > 0) {
        params.set('labels', scope.labels.join(','));
        params.set('label_op', scope.label_op || 'AND');
    }
    const swScope = SoftwareScope.get();
    SoftwareScope.fields.forEach((f) => {
        if (swScope[f]) params.set(f, swScope[f]);
    });
    return params;
}

// _scopeQuerySuffix appends the shared scope (team/platform/labels/…) to a
// URL that already has a query string — used by the /api/correlate calls so
// ego networks respect B1 scope. Empty when no scope is active.
function _scopeQuerySuffix() {
    const qs = _buildGraphScopeParams().toString();
    return qs ? `&${qs}` : '';
}

// _softwareScopeQuerySuffix is _scopeQuerySuffix restricted to the
// software-side scope fields (category/family/vendor/kinds/source) — for
// endpoints that already carry team/platform/labels from their own
// (mirrored) selects: /api/shadow-it and the search view.
function _softwareScopeQuerySuffix() {
    const params = new URLSearchParams();
    const swScope = SoftwareScope.get();
    SoftwareScope.fields.forEach((f) => {
        if (swScope[f]) params.set(f, swScope[f]);
    });
    const qs = params.toString();
    return qs ? `&${qs}` : '';
}

function loadGraph() {
    // When the filter bar holds a search term or node-type filter, the
    // truthful current graph is the /api/search result: route there so
    // scope refreshes, saved-view restores and stale-flag reloads respect
    // the active search instead of silently replacing it with the full
    // graph (which also removes the old full-vs-search fetch race).
    const qEl = document.getElementById('search-input');
    const tEl = document.getElementById('node-type-filter');
    if ((qEl && qEl.value.trim()) || (tEl && tEl.value !== 'all')) {
        searchNodes();
        return;
    }
    const isLatest = beginRequest('graph');
    _beginLoading('graph', 'Loading data...');

    const params = _buildGraphScopeParams();
    const qs = params.toString();
    const url = qs ? `/api/graph/full?${qs}` : '/api/graph/full';

    fetch(url)
        .then(response => {
            if (!response.ok) {
                return response.json().then(errorData => {
                    throw new Error(errorData.message || errorData.error || `HTTP ${response.status}`);
                }).catch(() => {
                    throw new Error(`HTTP ${response.status}`);
                });
            }
            return response.json();
        })
        .then(data => {
            if (!isLatest()) return;
            _endLoading('graph');
            if (data.error) throw new Error(data.message || data.error);
            allGraphData = data;
            _resetGraphTrail();
            // Performance guardrail: SVG-based force layouts melt at ~800
            // nodes. Beyond that we render the most-connected slice and
            // surface a clear status so the user knows it's a partial view.
            let renderData = data;
            if (data.nodes.length > GRAPH_RENDER_BUDGET) {
                renderData = capGraphForRender(data, GRAPH_RENDER_BUDGET);
                showStatus(`Loaded ${data.nodes.length} nodes — showing top ${renderData.nodes.length} by connections. Use search to drill in.`, false);
            } else {
                showStatus(`Loaded ${data.nodes.length} nodes, ${data.links.length} relationships`);
            }
            currentData = renderData;
            renderGraph(renderData);
        })
        .catch(error => {
            if (!isLatest()) return;
            _endLoading('graph');
            console.error('Error loading graph:', error);
            let errorMsg = error.message;
            if (errorMsg.includes('Memory limit exceeded') || errorMsg.includes('too large')) {
                errorMsg = 'Dataset too large: ' + errorMsg + ' Please increase Memgraph memory limit in docker-compose.yml';
            }
            showStatus('Error loading data: ' + errorMsg, true);
        });
}

/**
 * Reduce a graph to its `budget` most-connected nodes plus the links
 * between them. Used as a soft cap for the initial overview render so
 * SVG force layouts stay smooth on real-world fleets (≥1k nodes).
 */
const GRAPH_RENDER_BUDGET = 800;  // SVG force layouts degrade beyond this

function capGraphForRender(data, budget) {
    const degree = new Map();
    data.links.forEach(l => {
        const src = typeof l.source === 'object' ? l.source.id : l.source;
        const tgt = typeof l.target === 'object' ? l.target.id : l.target;
        degree.set(src, (degree.get(src) || 0) + 1);
        degree.set(tgt, (degree.get(tgt) || 0) + 1);
    });
    const ranked = [...data.nodes].sort((a, b) => (degree.get(b.id) || 0) - (degree.get(a.id) || 0));
    const keep = new Set(ranked.slice(0, budget).map(n => n.id));
    const nodes = data.nodes.filter(n => keep.has(n.id));
    const links = data.links.filter(l => {
        const src = typeof l.source === 'object' ? l.source.id : l.source;
        const tgt = typeof l.target === 'object' ? l.target.id : l.target;
        return keep.has(src) && keep.has(tgt);
    });
    return { ...data, nodes, links, capped: true, original_count: data.nodes.length };
}

let _graphRenderOpts = { filterDisconnected: true, keepBuiltins: false };
function renderGraph(data, filterDisconnected = true, keepBuiltins = false, preserveCard = false) {
    const container = d3.select("#graph");
    const width = container.node().clientWidth;
    const height = container.node().clientHeight;
    _graphRenderOpts = { filterDisconnected, keepBuiltins };

    // The channels card belongs to the host/software-expand flows only;
    // every other render path clears it (those branches re-show it after
    // renderGraph). Theme/resize redraws preserve it.
    const channelsCard = document.getElementById('graph-channels-card');
    if (channelsCard && !preserveCard) channelsCard.hidden = true;

    // Kick the cached Shadow-IT flag fetch (A4 rings); the promise makes
    // this a no-op after the first call, and _applyShadowFlagRings
    // repaints circles when it resolves after a paint.
    ensureShadowFlags();

    // Taxonomy-hub legend entries (Category/Vendor), shown only while the
    // current graph carries them.
    const _hubTypes = new Set((data.nodes || []).map((n) => n.type));
    _ensureHubLegend(_hubTypes.has('category'), _hubTypes.has('vendor'));

    // Edge-type legend entries for the pivot edges (category/vendor/team) the
    // current graph carries; uses/installed ship in the static markup.
    const _edgeTypes = new Set((data.links || []).map((l) => l.type).filter(Boolean));
    _ensureEdgeLegend(_edgeTypes);

    // Graph loads at boot while its view is still hidden, so the
    // container measures 0×0 and every node gets pinned to the
    // top-left corner of an invisible canvas. Remember the payload
    // and let switchView('graph') draw it once the view has size.
    if (!width || !height) {
        _graphPending = { data, filterDisconnected, keepBuiltins, preserveCard };
        return;
    }
    _graphPending = null;
    _graphSize = { w: width, h: height };

    // Refresh the canonical built-in account set from any payload that
    // carries it (graph/full, search), then optionally strip built-in user
    // nodes and their edges. data is copied, never mutated, so toggling the
    // filter back on restores everything.
    if (Array.isArray(data.builtin_users) && data.builtin_users.length) {
        _builtinUserSet = new Set(data.builtin_users.map(u => String(u).toLowerCase()));
    }
    if (!keepBuiltins && _hideBuiltinUsers && _builtinUserSet.size) {
        const keptNodes = data.nodes.filter(n =>
            !(n && n.type === 'user' && _builtinUserSet.has(String(n.name || '').toLowerCase())));
        const keptIds = new Set(keptNodes.map(n => n.id));
        data = {
            ...data,
            nodes: keptNodes,
            links: data.links.filter(l => {
                const s = typeof l.source === 'object' ? l.source.id : l.source;
                const t = typeof l.target === 'object' ? l.target.id : l.target;
                return keptIds.has(s) && keptIds.has(t);
            }),
        };
    }

    container.selectAll("*").remove();

    let nodesToRender;

    if (filterDisconnected && data.links.length > 0) {
        const connectedNodeIds = new Set();
        data.links.forEach(link => {
            connectedNodeIds.add(typeof link.source === 'object' ? link.source.id : link.source);
            connectedNodeIds.add(typeof link.target === 'object' ? link.target.id : link.target);
        });
        nodesToRender = data.nodes.filter(node => connectedNodeIds.has(node.id));
    } else {
        nodesToRender = data.nodes;
    }

    // Defensive dedupe by node id. Server endpoints should already
    // return unique node ids, but if any payload slips through with
    // duplicates (e.g. an unfixed endpoint, or duplicate INSTALLED_ON
    // edges hitting a non-DISTINCT cypher), D3 happily renders one
    // SVG <g> per array entry — so 4 entries with the same id become
    // 4 stacked circles with identical labels. Coalesce here so the
    // viz can't lie about cardinality.
    const _seen = new Map();
    for (const n of nodesToRender) {
        if (n && n.id != null && !_seen.has(n.id)) _seen.set(n.id, n);
    }
    if (_seen.size !== nodesToRender.length) {
        console.warn(
            `renderGraph: deduped ${nodesToRender.length - _seen.size} duplicate node id(s); ` +
            `the API payload should not contain duplicates.`
        );
    }
    nodesToRender = Array.from(_seen.values());

    // Client-side display_name fallback. Endpoints that emit
    // display_name (graph/full, search, software/hosts) already
    // disambiguate hostname collisions. For payloads that don't
    // (older snapshots, unfixed endpoints), synthesize the same
    // `name #fleet_host_id` label here so distinct hosts sharing a
    // hostname remain visually distinguishable in any view.
    const _nameCounts = new Map();
    for (const n of nodesToRender) {
        if (n.type === 'host' && n.name) {
            _nameCounts.set(n.name, (_nameCounts.get(n.name) || 0) + 1);
        }
    }
    for (const n of nodesToRender) {
        if (n.type !== 'host') continue;
        if (n.display_name) continue;
        if (n.name && _nameCounts.get(n.name) > 1 && n.fleet_host_id != null) {
            n.display_name = `${n.name} #${n.fleet_host_id}`;
        } else {
            n.display_name = n.name;
        }
    }

    const svg = container.append("svg")
        .attr("width", width)
        .attr("height", height)
        .attr("role", "application")
        .attr("aria-label", "Fleet graph. Scroll to zoom, drag to pan, click a node to inspect.");

    // Zoom/pan lives on one root group. Node drag stops propagation so
    // dragging a node doesn't pan the canvas under it.
    const root = svg.append("g").attr("class", "graph-root");

    // Degree drives size: hub hosts and widely-installed software read
    // as the important things without needing a label on every node.
    const degree = new Map();
    nodesToRender.forEach((n) => degree.set(n.id, 0));
    data.links.forEach((l) => {
        const s = typeof l.source === 'object' ? l.source.id : l.source;
        const t = typeof l.target === 'object' ? l.target.id : l.target;
        if (degree.has(s)) degree.set(s, degree.get(s) + 1);
        if (degree.has(t)) degree.set(t, degree.get(t) + 1);
    });
    const maxDegree = Math.max(1, ...degree.values());

    function nodeRadius(d) {
        const deg = degree.get(d.id) || 0;
        const base = 4 + Math.sqrt(deg / maxDegree) * 17;
        return Math.max(5, Math.min(22, base + (d.type === 'host' ? 2 : 0)));
    }

    if (simulation) simulation.stop();
    simulation = d3.forceSimulation(nodesToRender)
        .force("link", d3.forceLink(data.links).id(d => d.id).distance(90).strength(0.2))
        .force("charge", d3.forceManyBody().strength(-320).distanceMax(600))
        .force("center", d3.forceCenter(width / 2, height / 2))
        .force("collision", d3.forceCollide().radius(d => nodeRadius(d) + 8))
        .alphaDecay(0.035)
        .velocityDecay(0.65);

    // Ego-radial layout (B5): optional alternative to the force gravity well.
    // The force path above is byte-identical when the mode is 'force'.
    if (_graphLayoutMode === 'radial') {
        _applyRadialLayout(simulation, nodesToRender, data.links, degree, width, height);
    } else if (_graphPinnedSeed) {
        _graphPinnedSeed.fx = null;
        _graphPinnedSeed.fy = null;
        _graphPinnedSeed = null;
    }

    // A 204-node cloud can extend past the SVG box, and a phone-sized
    // viewport reshapes it after the fact. Once a fresh layout settles,
    // zoom to its actual bounds; re-entering the tab doesn't refit, so
    // the operator's zoom survives tab switches.
    _graphNeedsFit = true;
    simulation.on("end", () => {
        if (_graphNeedsFit) {
            _graphNeedsFit = false;
            fitGraph();
        }
        // fitGraph animates the zoom for 400ms; measure labels once
        // the transform has landed.
        setTimeout(declutterGraphLabels, 450);
    });

    // Read theme-aware colors. Type is identity; risk is a halo.
    const typeHost = cssVar('--type-host');
    const typeUser = cssVar('--type-user');
    const typeSoftware = cssVar('--type-software');
    const typeCategory = cssVar('--type-category');
    const typeVendor = cssVar('--type-vendor');
    const textTertiary = cssVar('--text-tertiary');
    const bgPrimary = cssVar('--bg-primary');

    // Category color mode: software nodes take the color of their derived
    // category bucket; hosts and identities keep their type colors. The
    // scale is rebuilt per render so the palette covers exactly the
    // buckets present in this payload.
    const bucketColor = d3.scaleOrdinal()
        .domain([...new Set(nodesToRender.filter((n) => n.bucket).map((n) => n.bucket))].sort())
        .range(d3.schemeTableau10.concat(d3.schemeSet3));

    // Team / vendor color modes (B pillar): same recipe — a palette that
    // covers exactly the values present in this payload. Hosts carry
    // team_name; software carries vendor; everyone else keeps type color.
    const teamColor = d3.scaleOrdinal()
        .domain([...new Set(nodesToRender.filter((n) => n.team_name).map((n) => n.team_name))].sort())
        .range(d3.schemeTableau10.concat(d3.schemeSet3));
    const vendorColor = d3.scaleOrdinal()
        .domain([...new Set(nodesToRender.filter((n) => n.type === 'software' && n.vendors && n.vendors.length).map((n) => n.vendors[0]))].sort())
        .range(d3.schemeTableau10.concat(d3.schemeSet3));

    // Edge typing: identity edges are solid teal, install edges are dashed
    // slate, anything else (has_label, …) stays neutral. Presentation only —
    // the payload is untouched, and CSS classes (highlight/dim) still win.
    // Edge typing (B5): every relationship reads without labels. Solid teal
    // = identity uses; short-dash slate = installed-on; the taxonomy/team
    // pivots get their own dash pattern plus a hint of the hub's colour, so
    // hub-and-spoke and same-team graphs are legible at a glance. Anything
    // else (has_label, in_category, …) stays a faint neutral line.
    const linkStroke = (d) => {
        switch (d.type) {
            case 'uses': return typeUser;
            case 'installed': return typeSoftware;
            case 'category': return typeCategory;
            case 'vendor': return typeVendor;
            case 'team': return typeHost;
            default: return textTertiary;
        }
    };
    const linkDash = (d) => {
        switch (d.type) {
            case 'installed': return '4 3';
            case 'category': return '2 4';
            case 'vendor': return '8 3';
            case 'team': return '12 3 3 3';
            default: return null;
        }
    };
    const linkWidth = (d) => (d.type === 'uses' ? 1.2
        : (d.type === 'category' || d.type === 'vendor' || d.type === 'team') ? 1.0 : 0.9);
    const linkOpacity = (d) => {
        switch (d.type) {
            case 'uses': return 0.22;
            case 'installed': return 0.14;
            case 'category': return 0.20;
            case 'vendor': return 0.20;
            case 'team': return 0.16;
            default: return 0.10;
        }
    };

    const link = root.append("g")
        .attr("class", "links")
        .selectAll("line")
        .data(data.links)
        .enter().append("line")
        .attr("class", "link")
        .attr("stroke", linkStroke)
        .attr("stroke-dasharray", linkDash)
        .attr("stroke-width", linkWidth)
        .attr("stroke-opacity", linkOpacity);

    const node = root.append("g")
        .attr("class", "nodes")
        .selectAll("g")
        .data(nodesToRender)
        .enter().append("g")
        .attr("class", "node")
        .attr("tabindex", 0)
        .attr("role", "button")
        .on("click", (event, d) => {
            if (typeof pathfinder !== 'undefined' && pathfinder.active) return;
            selectGraphNode(d);
        })
        .on("dblclick", (event, d) => {
            if (typeof pathfinder !== 'undefined' && pathfinder.active) return;
            event.preventDefault();
            expandNodeConnections(d);
        })
        .on("keydown", (event, d) => {
            if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                selectGraphNode(d);
            }
        })
        .on("contextmenu", (event, d) => {
            event.preventDefault();
            _openNodeCtxMenu(event, d);
        })
        .call(d3.drag()
            .on("start", dragstarted)
            .on("drag", dragged)
            .on("end", dragended));

    node.append("circle")
        .attr("class", "node-core")
        .attr("r", nodeRadius)
        .attr("fill", d => {
            // Risk colour mode: at-risk software takes its risk colour as the
            // fill — the worst of the stored risk_band (an A4 stamp that rides
            // the graph payload) and the live Shadow-IT detection join. Everything
            // else falls through to the type palette, so a risk view reads as
            // "at-risk software glows, the fleet stays quiet".
            if (_graphColorMode === 'risk' && d.type === 'software') {
                const risk = _shadowFlagColor(_effectiveRisk(d));
                if (risk) return risk;
            }
            if (_graphColorMode === 'bucket' && d.type === 'software' && d.bucket) {
                return bucketColor(d.bucket);
            }
            if (_graphColorMode === 'team' && d.team_name) return teamColor(d.team_name);
            if (_graphColorMode === 'vendor' && d.type === 'software' && d.vendors && d.vendors.length) {
                return vendorColor(d.vendors[0]);
            }
            if (d.type === 'host') return typeHost;
            if (d.type === 'user') return typeUser;
            if (d.type === 'category') return typeCategory;
            if (d.type === 'vendor') return typeVendor;
            return typeSoftware;
        })
        .attr("fill-opacity", 0.92)
        .attr("stroke", (d) => _shadowFlagStroke(d) || bgPrimary)
        .attr("stroke-width", (d) => (_shadowFlagStroke(d) ? 2.5 : 2));

    // Labels: only the busiest nodes at overview zoom. Everything else
    // labels on hover/selection, which is what kills the hairball.
    const labelled = new Set(
        [...nodesToRender]
            .sort((a, b) => (degree.get(b.id) || 0) - (degree.get(a.id) || 0))
            .slice(0, 12)
            .map((n) => n.id)
    );
    // A software-side scope (vendor/category/family/…) narrows the payload to
    // the operator's pick, so every software node in the view IS the thing
    // they clicked: label it. Degree ranking otherwise drowns five scoped
    // packages under thirty-five host labels (the "I clicked 5 packages and
    // saw two" report).
    const swScopeActive = SoftwareScope.fields.some((f) => SoftwareScope.get()[f]);
    if (swScopeActive) {
        nodesToRender.forEach((n) => {
            if (n.type === 'software') labelled.add(n.id);
        });
    }

    // A separate layer drawn after the nodes: labels are inside the
    // node radius field, and a sibling circle would otherwise paint
    // over them. The 3px halo makes text legible on a node fill.
    const labelLayer = root.append("g").attr("class", "node-labels");
    const graphLabels = labelLayer.selectAll("text")
        .data(nodesToRender)
        .enter().append("text")
        .attr("class", "node-label")
        .attr("text-anchor", "middle")
        .attr("paint-order", "stroke")
        .attr("stroke", "var(--bg-primary)")
        .attr("stroke-linejoin", "round")
        .attr("pointer-events", "none")
        .style("display", d => labelled.has(d.id) ? null : 'none')
        .text(d => {
            const name = d.display_name || d.name || '';
            return name.length > 18 ? name.slice(0, 17) + '…' : name;
        });

    // Zooming out shrinks the graph but not the screen, so a 10px
    // label at k=0.5 was a 5px smudge with a halo thicker than its
    // stems. Counter-scale the type (and its offset) to keep every
    // label 10 screen pixels tall at any zoom level.
    function sizeGraphLabels() {
        const k = (_graphZoomTransform && _graphZoomTransform.k) || 1;
        graphLabels
            .attr('font-size', 11 / k)
            .attr('stroke-width', 2 / k)
            .attr('dy', (d) => -(nodeRadius(d) + 6 / k));
    }
    sizeGraphLabels();

    // The busiest nodes are not always neighbours: on the Fleet graph
    // a dozen indexers can share one 100px cluster, where twelve
    // labels stack into an unreadable block. Keep the highest-degree
    // labels and drop only the ones that physically collide. Zooming
    // in buys the space back, so this reruns when a zoom ends.
    function declutterGraphLabels() {
        const candidates = [...nodesToRender]
            .filter((d) => labelled.has(d.id))
            .sort((a, b) => (degree.get(b.id) || 0) - (degree.get(a.id) || 0));
        const byId = new Map(graphLabels.nodes().map((el) => [d3.select(el).datum().id, el]));
        graphLabels.style('display', (d) => labelled.has(d.id) ? null : 'none');
        const placed = [];
        candidates.forEach((d) => {
            const el = byId.get(d.id);
            if (!el) return;
            el.style.display = '';
            const box = el.getBoundingClientRect();
            // Display bounds already include the node transform, so a
            // zero-size box means the label is off-layer and unmeasured.
            const clash = placed.some((p) =>
                box.left < p.right + 2 && box.right > p.left - 2 &&
                box.top < p.bottom + 2 && box.bottom > p.top - 2);
            if (clash) el.style.display = 'none';
            else placed.push(box);
        });
    }

    // Hover: light the neighbourhood, dim the rest. One shared tooltip
    // layer instead of per-node <title> (slow and invisible to AT).
    const neighbours = new Map();
    data.links.forEach((l) => {
        const s = typeof l.source === 'object' ? l.source.id : l.source;
        const t = typeof l.target === 'object' ? l.target.id : l.target;
        if (!neighbours.has(s)) neighbours.set(s, new Set());
        if (!neighbours.has(t)) neighbours.set(t, new Set());
        neighbours.get(s).add(t);
        neighbours.get(t).add(s);
    });

    function clearGraphHover() {
        node.style('opacity', null);
        graphLabels.style('opacity', null);
        link.attr('stroke-opacity', linkOpacity);
        link.attr('stroke-width', linkWidth);
        node.classed('highlight-node', false);
        link.classed('highlight-link', false);
        HOUND.tooltip.hide();
    }

    node
        .on('mouseenter', function (event, d) {
            const near = neighbours.get(d.id) || new Set();
            node.style('opacity', n => (n.id === d.id || near.has(n.id) ? 1 : 0.12));
            graphLabels.style('opacity', n => (n.id === d.id || near.has(n.id) ? 1 : 0.12));
            // The glow lands ONLY on this node's connection points and the
            // edges it shares with its direct neighbours. Anything wider
            // (the old depth-2 correlation wash) lit the whole hairball and
            // explained nothing.
            node.classed('highlight-node', n => (n.id === d.id || near.has(n.id)));
            link.classed('highlight-link', l => {
                const s = typeof l.source === 'object' ? l.source.id : l.source;
                const t = typeof l.target === 'object' ? l.target.id : l.target;
                return s === d.id || t === d.id;
            });
            link.attr('stroke-opacity', l => {
                const s = typeof l.source === 'object' ? l.source.id : l.source;
                const t = typeof l.target === 'object' ? l.target.id : l.target;
                return (s === d.id || t === d.id) ? 0.85 : 0.03;
            });
            link.attr('stroke-width', l => {
                const s = typeof l.source === 'object' ? l.source.id : l.source;
                const t = typeof l.target === 'object' ? l.target.id : l.target;
                return (s === d.id || t === d.id) ? 1.8 : 0.6;
            });
            HOUND.tooltip.show(event.clientX, event.clientY, graphTooltipHtml(d, degree.get(d.id) || 0));
        })
        .on('mousemove', (event) => {
            HOUND.tooltip.move(event.clientX, event.clientY);
        })
        .on('mouseleave', clearGraphHover)
        .on('focus', function (event, d) {
            HOUND.tooltip.show(0, 0, graphTooltipHtml(d, degree.get(d.id) || 0), this.getBoundingClientRect());
        })
        .on('blur', () => HOUND.tooltip.hide());

    simulation.on("tick", () => {
        link
            .attr("x1", d => d.source.x)
            .attr("y1", d => d.source.y)
            .attr("x2", d => d.target.x)
            .attr("y2", d => d.target.y);

        node.attr("transform", d => `translate(${d.x},${d.y})`);
        labelLayer.selectAll('text').attr("transform", d => `translate(${d.x},${d.y})`);
    });

    function dragstarted(event, d) {
        if (!event.active) simulation.alphaTarget(0.1).restart();
        d.fx = d.x;
        d.fy = d.y;
    }

    function dragged(event, d) {
        d.fx = event.x;
        d.fy = event.y;
    }

    function dragended(event, d) {
        if (!event.active) simulation.alphaTarget(0);
        d.fx = event.x;
        d.fy = event.y;
    }

    // ---- zoom / pan ----
    // Without this, an 800-node graph on a 1440px screen is a fixed
    // postage stamp. Wheel zooms, drag pans, double-click is reserved
    // for expanding a node.
    _graphZoom = d3.zoom()
        .scaleExtent([0.15, 4])
        .on('zoom', (event) => {
            root.attr('transform', event.transform);
            _graphZoomTransform = event.transform;
            sizeGraphLabels();
        })
        .on('end', () => {
            if (typeof declutterGraphLabels === 'function') declutterGraphLabels();
        });

    svg.call(_graphZoom).on('dblclick.zoom', null);
    if (_graphZoomTransform) svg.call(_graphZoom.transform, _graphZoomTransform);

    svg.on('click', (event) => {
        if (event.target !== svg.node()) return;
        clearGraphSelection();
    });

    // Re-attach pathfinder click binding after re-render so the
    // click.pathfinder namespace stays alive across legitimate
    // re-renders (cluster toggle, host expand outside pick mode,
    // etc.). See debug/pathfinder-broken.md.
    if (typeof pathfinder !== 'undefined' && pathfinder.active) {
        _bindPathfinderClicks();
    }

    // Preserve selection across re-renders when the node survived.
    if (_graphSelected) {
        const still = nodesToRender.find((n) => n.id === _graphSelected.id);
        if (still) selectGraphNode(still);
        else clearGraphSelection();
    }
    _applyPinGlyphs();
}

// ---- graph selection / focus ----

function graphTooltipHtml(d, deg) {
    const name = d.display_name || d.name || d.id;
    let html = `<div class="tooltip-title">${escapeHtml(name)}</div>`;
    html += `<div class="tooltip-row"><span>Type</span><strong>${escapeHtml(d.type)}</strong></div>`;
    html += `<div class="tooltip-row"><span>Connections</span><strong>${HOUND.fmt.int(deg || 0)}</strong></div>`;
    if (d.category && d.category.length) {
        html += `<div class="tooltip-row"><span>Category</span><strong>${escapeHtml(String(d.category).slice(0, 40))}</strong></div>`;
    }
    return html;
}

function showGraphSelection(d) {
    const card = document.getElementById('graph-selection');
    if (!card) return;
    const name = d.display_name || d.name || d.id;
    const typeLabel = d.type === 'host' ? 'Host' : d.type === 'user' ? 'Identity'
        : d.type === 'category' ? 'Category' : d.type === 'vendor' ? 'Vendor' : 'Software';
    document.getElementById('graph-selection-name').textContent = name;
    document.getElementById('graph-selection-type').textContent = typeLabel;
    document.getElementById('graph-selection-details').textContent = d.details || d.description || '—';
    _renderSelectionFacts(d);
    card.hidden = false;
    card.dataset.nodeId = d.id;
    // Blast Radius keys software/users by d.name (software names are
    // lowercased server-side; display_name is presentation only).
    card.dataset.nodeName = d.name != null ? d.name : name;
    card.dataset.nodeType = d.type;
    updateGraphSelectionPivots(d);
    _syncPinButton();
    _syncAuthorizeButton(d);
}

// _syncAuthorizeButton shows the Authorize action only for software the
// Shadow-IT flag map currently flags — authorizing an unflagged title is
// noise, and the action exists to clear the flag the card just showed.
// (If the flag fetch resolves after a selection, the ring still repaints;
// the button appears on the next selection.)
function _syncAuthorizeButton(d) {
    const btn = document.getElementById('graph-selection-authorize');
    if (!btn) return;
    btn.hidden = !(d && d.type === 'software' && _shadowFlagMap && _shadowFlagMap.has(d.name));
}

// _ENRICH_SOURCE_LABELS maps categorization_source values to display names.
const _ENRICH_SOURCE_LABELS = {
    catalog: 'Curated catalog',
    wikipedia: 'Wikipedia',
    vscode_marketplace: 'VS Code Marketplace',
    homebrew_formula: 'Homebrew',
    homebrew_cask: 'Homebrew Cask',
};

const _RISK_LABELS = { critical: 'Critical risk', high: 'High risk', medium: 'Medium risk', low: 'Low risk' };

// _nodeDegree counts a node's connections in the CURRENT payload — link
// endpoints are node objects once the simulation has run, plain ids before.
function _nodeDegree(d) {
    if (!currentData || !currentData.links || !d) return 0;
    let n = 0;
    for (const l of currentData.links) {
        const s = typeof l.source === 'object' ? l.source.id : l.source;
        const t = typeof l.target === 'object' ? l.target.id : l.target;
        if (s === d.id || t === d.id) n++;
    }
    return n;
}

// _neighborBreakdown summarises WHAT a node connects to in the current
// payload — "493 software, 6 users" — most-connected type first. Returns ''
// when there are no neighbours so the caller can omit it.
function _neighborBreakdown(d) {
    if (!currentData || !currentData.links || !d) return '';
    const typeById = new Map((currentData.nodes || []).map((n) => [n.id, n.type]));
    const label = { host: 'hosts', user: 'users', software: 'software', category: 'categories', vendor: 'vendors' };
    const counts = new Map();
    for (const l of currentData.links) {
        const s = typeof l.source === 'object' ? l.source.id : l.source;
        const t = typeof l.target === 'object' ? l.target.id : l.target;
        let other = null;
        if (s === d.id) other = t;
        else if (t === d.id) other = s;
        if (other == null) continue;
        const ty = typeById.get(other) || 'node';
        counts.set(ty, (counts.get(ty) || 0) + 1);
    }
    return [...counts.entries()]
        .sort((a, b) => b[1] - a[1])
        .map(([ty, n]) => `${n} ${label[ty] || ty}`)
        .join(', ');
}

// _neighborFieldTop counts one field across the neighbours of a given type
// in the current payload and returns the top values as "value (n), …"
// (limit + "+N more"). Powers the B6 neighbour summary: for software and
// users, whose neighbours are hosts, it answers "which teams run this" and
// "on which platforms". Returns '' when no neighbour carries the field.
function _neighborFieldTop(d, neighborType, field, limit) {
    if (!currentData || !currentData.links || !d) return '';
    const nodeById = new Map((currentData.nodes || []).map((n) => [n.id, n]));
    const seen = new Set();
    const counts = new Map();
    for (const l of currentData.links) {
        const s = typeof l.source === 'object' ? l.source.id : l.source;
        const t = typeof l.target === 'object' ? l.target.id : l.target;
        let other = null;
        if (s === d.id) other = t;
        else if (t === d.id) other = s;
        if (other == null || seen.has(other)) continue;
        const n = nodeById.get(other);
        if (!n || n.type !== neighborType) continue;
        seen.add(other);
        const v = n[field];
        if (!v) continue;
        counts.set(v, (counts.get(v) || 0) + 1);
    }
    if (!counts.size) return '';
    const top = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, limit || 3);
    const rest = counts.size - top.length;
    return top.map(([v, n]) => `${v} (${n})`).join(', ') + (rest > 0 ? ` +${rest} more` : '');
}

// _renderSelectionFacts shows local context (Shadow-IT flag, team, connection
// count) plus resolver-sourced enrichment facts (vendor, license, homepage,
// provenance) on the selection card. Rows render only for fields the node
// actually carries, so it stays hidden for bare nodes. Homepage is rendered as
// a link only when it parses to http/https; the Shadow-IT value is tinted by
// risk.
function _renderSelectionFacts(d) {
    const el = document.getElementById('graph-selection-facts');
    if (!el) return;
    el.textContent = '';
    const rows = [];
    // Local context first — readable from the node + current payload, no fetch.
    if (d.type === 'software' && d.risk_band) {
        const band = String(d.risk_band).toLowerCase();
        rows.push(['Stored risk', _RISK_LABELS[band] || d.risk_band, false, band]);
    }
    if (d.type === 'software' && _shadowFlagMap) {
        const risk = _shadowFlagMap.get(d.name);
        if (risk) rows.push(['Shadow IT', _RISK_LABELS[risk] || risk, false, risk]);
    }
    if (d.type === 'host' && d.team_name) rows.push(['Team', d.team_name, false]);
    if (d.type === 'host' && d.platform) {
        rows.push(['Platform', d.os_version ? `${d.platform} · ${d.os_version}` : d.platform, false]);
    }
    const deg = _nodeDegree(d);
    if (deg > 0) {
        const breakdown = _neighborBreakdown(d);
        rows.push(['Connections', breakdown ? `${deg} · ${breakdown}` : String(deg), false]);
    }
    // B6 neighbour summary: software and users connect to hosts, so their
    // neighbours answer "which teams run this" / "on which platforms". Hosts'
    // neighbours are software, which carries no category data yet, so they
    // keep the Connections breakdown as their summary.
    if (d.type === 'software' || d.type === 'user') {
        const teams = _neighborFieldTop(d, 'host', 'team_name', 3);
        if (teams) rows.push(['Top teams', teams, false]);
        const plats = _neighborFieldTop(d, 'host', 'platform', 3);
        if (plats) rows.push(['Top platforms', plats, false]);
    }
    // Enrichment facts (resolver-sourced).
    if (d.vendor) rows.push(['Vendor', d.vendor, false]);
    if (d.license) rows.push(['License', d.license, false]);
    if (d.homepage) {
        let href = null;
        try {
            const u = new URL(d.homepage);
            if (u.protocol === 'http:' || u.protocol === 'https:') href = u.href;
        } catch (e) { /* not a URL — show as plain text below */ }
        rows.push(['Homepage', href || d.homepage, href !== null]);
    }
    if (d.categorization_source) {
        rows.push(['Source', _ENRICH_SOURCE_LABELS[d.categorization_source] || d.categorization_source, false]);
    }
    if (!rows.length) { el.hidden = true; return; }
    el.hidden = false;
    for (const [label, value, isLink, risk] of rows) {
        const row = document.createElement('div');
        row.className = 'graph-selection-fact';
        const key = document.createElement('span');
        key.className = 'graph-selection-fact-key';
        key.textContent = label;
        const val = document.createElement(isLink ? 'a' : 'span');
        val.className = 'graph-selection-fact-value';
        if (risk) val.classList.add('graph-selection-risk--' + risk);
        if (isLink) {
            val.href = value;
            val.target = '_blank';
            val.rel = 'noopener noreferrer';
        }
        val.textContent = value;
        row.appendChild(key);
        row.appendChild(val);
        el.appendChild(row);
    }
}

function clearGraphSelection() {
    _graphSelected = null;
    _graphFocusId = null;
    const card = document.getElementById('graph-selection');
    if (card) card.hidden = true;
    d3.selectAll('#graph .node').classed('focus-dim', false).classed('selected', false);
    d3.selectAll('#graph .node-label').classed('focus-dim', false);
    d3.selectAll('#graph .link').classed('focus-dim', false);
}

function selectGraphNode(d) {
    _graphSelected = d;
    d3.selectAll('#graph .node').classed('selected', n => n.id === d.id);
    showGraphSelection(d);
    if (_graphFocusId) applyGraphFocus(d.id);
}

function applyGraphFocus(id) {
    _graphFocusId = id;
    const near = new Set([id]);
    (currentData.links || []).forEach((l) => {
        const s = typeof l.source === 'object' ? l.source.id : l.source;
        const t = typeof l.target === 'object' ? l.target.id : l.target;
        if (s === id) near.add(t);
        if (t === id) near.add(s);
    });
    d3.selectAll('#graph .node').classed('focus-dim', n => !near.has(n.id));
    d3.selectAll('#graph .node-label').classed('focus-dim', (n) => !near.has(n.id));
    d3.selectAll('#graph .link').classed('focus-dim', (l) => {
        const s = typeof l.source === 'object' ? l.source.id : l.source;
        const t = typeof l.target === 'object' ? l.target.id : l.target;
        return !(s === id || t === id);
    });
}

function clearGraphFocus() {
    _graphFocusId = null;
    d3.selectAll('#graph .node').classed('focus-dim', false);
    d3.selectAll('#graph .node-label').classed('focus-dim', false);
    d3.selectAll('#graph .link').classed('focus-dim', false);
}

function zoomGraphBy(factor) {
    const svgEl = document.querySelector('#graph svg');
    if (!svgEl || !_graphZoom) return;
    d3.select(svgEl).transition().duration(200).call(_graphZoom.scaleBy, factor);
}

function fitGraph() {
    const svgEl = document.querySelector('#graph svg');
    if (!svgEl || !_graphZoom || !simulation) return;
    const nodes = simulation.nodes().filter((n) => Number.isFinite(n.x) && Number.isFinite(n.y));
    if (!nodes.length) return;
    const pad = 56;
    const minX = Math.min(...nodes.map((n) => n.x));
    const maxX = Math.max(...nodes.map((n) => n.x));
    const minY = Math.min(...nodes.map((n) => n.y));
    const maxY = Math.max(...nodes.map((n) => n.y));
    const w = svgEl.clientWidth;
    const h = svgEl.clientHeight;
    const scale = Math.max(0.15, Math.min(2.5,
        Math.min((w - pad * 2) / Math.max(1, maxX - minX), (h - pad * 2) / Math.max(1, maxY - minY))
    ));
    const tx = w / 2 - scale * (minX + (maxX - minX) / 2);
    const ty = h / 2 - scale * (minY + (maxY - minY) / 2);
    const t = d3.zoomIdentity.translate(tx, ty).scale(scale);
    d3.select(svgEl).transition().duration(400).call(_graphZoom.transform, t);
}

function expandNodeConnections(clickedNode) {
    // Pathfinder mode owns node clicks — don't re-render the graph
    // mid-pick or the .click.pathfinder binding gets wiped along
    // with the old DOM. See debug/pathfinder-broken.md.
    if (typeof pathfinder !== 'undefined' && pathfinder.active) return;
    d3.selectAll('.node').classed('highlight-node', false);
    d3.selectAll('.link').classed('highlight-link', false);

    const isLatestExpand = beginRequest('expand');
    if (clickedNode.type === 'host') {
        _beginLoading('expand', `Loading software for ${clickedNode.name}...`);
        const fidQS = clickedNode.fleet_host_id != null ? `?fleet_host_id=${encodeURIComponent(clickedNode.fleet_host_id)}` : '';
        fetch(`/api/host/${encodeURIComponent(clickedNode.name)}/software${fidQS}`)
            .then(response => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
            .then(hostData => {
                if (!isLatestExpand()) return;
                _endLoading('expand');
                hostData = hostData.nodes.length > GRAPH_RENDER_BUDGET ? capGraphForRender(hostData, GRAPH_RENDER_BUDGET) : hostData;
                _pushGraphTrail(clickedNode.display_name || clickedNode.name || 'host');
                currentData = hostData;
                renderGraph(hostData);
                _renderChannelsCard(hostData.channels, clickedNode.display_name || clickedNode.name);
                setTimeout(() => {
                    d3.selectAll('.node').classed('highlight-node', d => d.id === clickedNode.id);
                }, 100);
                showStatus(`${clickedNode.name}: ${hostData.nodes.filter(n => n.type === 'software').length} software packages`);
            })
            .catch(error => {
                if (!isLatestExpand()) return;
                _endLoading('expand');
                console.error('Error loading host data:', error);
                showStatus('Error loading host details', true);
                findAndShowConnections(clickedNode, allGraphData);
            });

    } else if (clickedNode.type === 'software') {
        const softwareLabel = clickedNode.display_name || clickedNode.name;
        _beginLoading('expand', `Loading hosts with ${softwareLabel}...`);
        fetch(`/api/software/${encodeURIComponent(clickedNode.name)}/hosts`)
            .then(response => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
            .then(softwareData => {
                if (!isLatestExpand()) return;
                _endLoading('expand');
                softwareData = softwareData.nodes.length > GRAPH_RENDER_BUDGET ? capGraphForRender(softwareData, GRAPH_RENDER_BUDGET) : softwareData;
                _pushGraphTrail(softwareLabel + ' hosts');
                currentData = softwareData;
                renderGraph(softwareData);
                _renderChannelsCard(softwareData.channels, softwareLabel);
                setTimeout(() => {
                    d3.selectAll('.node').classed('highlight-node', d => d.id === clickedNode.id);
                }, 100);
                const hostCount = softwareData.nodes.filter(n => n.type === 'host').length;
                showStatus(`${softwareLabel} on ${hostCount} hosts`);
            })
            .catch(error => {
                if (!isLatestExpand()) return;
                _endLoading('expand');
                console.error('Error loading software data:', error);
                showStatus('Error loading software details', true);
                findAndShowConnections(clickedNode, allGraphData);
            });

    } else if (clickedNode.type === 'category' || clickedNode.type === 'vendor') {
        // Taxonomy hub: expand into the hub's software members — the same
        // walk-out the inspector/right-click "members" pivot uses. Hubs only
        // exist inline inside peer/member payloads, so the generic
        // findAndShowConnections fallback below would find nothing for them.
        const hubLabel = clickedNode.display_name || clickedNode.name || clickedNode.id;
        _beginLoading('expand', `Loading software in ${hubLabel}...`);
        fetch(`/api/correlate?id=${encodeURIComponent(clickedNode.id)}&peers=members`)
            .then(response => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
            .then(hubData => {
                if (!isLatestExpand()) return;
                _endLoading('expand');
                hubData = hubData.nodes.length > GRAPH_RENDER_BUDGET ? capGraphForRender(hubData, GRAPH_RENDER_BUDGET) : hubData;
                _pushGraphTrail(hubLabel + ' members');
                currentData = hubData;
                renderGraph(hubData);
                setTimeout(() => {
                    d3.selectAll('.node').classed('highlight-node', d => d.id === clickedNode.id);
                }, 100);
                const memberCount = hubData.nodes.filter(n => n.type === 'software').length;
                showStatus(`${hubLabel}: ${memberCount} software`);
            })
            .catch(error => {
                if (!isLatestExpand()) return;
                _endLoading('expand');
                console.error('Error loading hub members:', error);
                showStatus('Error loading hub members', true);
                findAndShowConnections(clickedNode, allGraphData);
            });

    } else {
        findAndShowConnections(clickedNode, allGraphData);
    }
}

function findAndShowConnections(clickedNode, dataSource) {
    const connectedLinks = dataSource.links.filter(link => {
        const sourceId = (typeof link.source === 'object') ? link.source.id : link.source;
        const targetId = (typeof link.target === 'object') ? link.target.id : link.target;
        return sourceId === clickedNode.id || targetId === clickedNode.id;
    });

    const connectedNodeIds = new Set([clickedNode.id]);
    connectedLinks.forEach(link => {
        connectedNodeIds.add((typeof link.source === 'object') ? link.source.id : link.source);
        connectedNodeIds.add((typeof link.target === 'object') ? link.target.id : link.target);
    });

    const connectedNodes = dataSource.nodes.filter(node => connectedNodeIds.has(node.id));

    if (connectedNodes.length > 1 && connectedLinks.length > 0) {
        const expandedData = { nodes: connectedNodes, links: connectedLinks };
        currentData = expandedData;
        renderGraph(expandedData);
        setTimeout(() => {
            d3.selectAll('.node').classed('highlight-node', d => d.id === clickedNode.id);
        }, 100);
        showStatus(`${connectedNodes.length} nodes, ${connectedLinks.length} connections for ${clickedNode.name}`);
    } else {
        highlightNode(clickedNode);
        showStatus(`${clickedNode.name} has no connections in current data`);
    }
}

function highlightNode(targetNode) {
    d3.selectAll('.node').classed('highlight-node', false);
    d3.selectAll('.link').classed('highlight-link', false);

    const connectedLinks = currentData.links.filter(link =>
        (link.source.id || link.source) === targetNode.id ||
        (link.target.id || link.target) === targetNode.id
    );

    const connectedNodeIds = new Set([targetNode.id]);
    connectedLinks.forEach(link => {
        connectedNodeIds.add(link.source.id || link.source);
        connectedNodeIds.add(link.target.id || link.target);
    });

    d3.selectAll('.node').classed('highlight-node', d => connectedNodeIds.has(d.id));
    d3.selectAll('.link').classed('highlight-link', d =>
        (d.source.id || d.source) === targetNode.id ||
        (d.target.id || d.target) === targetNode.id
    );
}

// ========================================
// SEARCH & FILTER
// ========================================
function searchNodes() {
    const searchTerm = document.getElementById('search-input').value.trim();
    const nodeTypeFilter = document.getElementById('node-type-filter').value;
    // Read the shared scope module: on a deep link the selects are still
    // unpopulated when loadGraph routes here, so the DOM value would drop
    // team/platform from the query.
    const _tp = TeamPlatformScope.get();
    const platformFilter = (_tp.platform && _tp.platform !== 'all') ? _tp.platform : 'all';
    const teamFilter = (_tp.team && _tp.team !== 'all') ? _tp.team : 'all';

    // Cross-view label scope. Read FIRST so the early-return below
    // can include it — otherwise a user with active label scope
    // but no other filter would hit clearSearch and lose the scope.
    const _scope = SessionLabelScope.get();
    const _hasLabelScope = _scope.labels && _scope.labels.length > 0;

    if (!searchTerm && nodeTypeFilter === 'all'
        && platformFilter === 'all' && teamFilter === 'all'
        && !_hasLabelScope) {
        clearSearch();
        return;
    }

    // Keep the #scope= hash truthful so the active search is shareable and
    // captured by saved views the moment it is applied.
    _writeScopeHash();

    if (nodeTypeFilter !== 'all' || searchTerm || teamFilter !== 'all' || _hasLabelScope) {
        const searchParam = searchTerm ? `q=${encodeURIComponent(searchTerm)}` : 'q=';
        const typeParam = `&type=${encodeURIComponent(nodeTypeFilter)}`;
        const platformParam = platformFilter !== 'all' ? `&platform=${encodeURIComponent(platformFilter)}` : '';
        const teamParam = teamFilter !== 'all' ? `&team=${encodeURIComponent(teamFilter)}` : '';
        const labelsParam = _hasLabelScope
            ? `&labels=${encodeURIComponent(_scope.labels.join(','))}&label_op=${encodeURIComponent(_scope.label_op || 'AND')}`
            : '';
        const modeParam = `&mode=${searchMode}`;
        const caseParam = `&case=${caseSensitive}`;

        let statusMsg = searchTerm ? `Searching for "${searchTerm}"` : `Loading ${nodeTypeFilter}s`;
        if (searchMode !== 'wildcard') statusMsg += ` (${searchMode})`;
        if (caseSensitive) statusMsg += ` (case sensitive)`;
        if (nodeTypeFilter !== 'all' && searchTerm) statusMsg += ` in ${nodeTypeFilter}s`;
        if (platformFilter !== 'all') statusMsg += ` on ${platformFilter}`;
        if (_hasLabelScope) statusMsg += ` (scoped to ${_scope.labels.length} label${_scope.labels.length === 1 ? '' : 's'})`;
        _beginLoading('graph', statusMsg + '...');

        const isLatest = beginRequest('graph');
        fetch(`/api/search?${searchParam}${typeParam}${platformParam}${teamParam}${labelsParam}${modeParam}${caseParam}${_softwareScopeQuerySuffix()}`)
            .then(response => response.json())
            .then(data => {
                if (!isLatest()) return;
                _endLoading('graph');
                if (data.error) {
                    showStatus(`Search Error: ${data.message || data.error}`, true);
                    return;
                }

                _resetGraphTrail();
                if (data.nodes && data.nodes.length > 0) {
                    currentData = { nodes: data.nodes, links: data.links };
                    renderGraph(currentData, false);
                    let msg = `Found ${data.node_count} nodes`;
                    if (searchTerm) msg += ` matching "${searchTerm}"`;
                    msg += ` with ${data.link_count} connections`;
                    showStatus(msg);
                } else {
                    currentData = { nodes: [], links: [] };
                    renderGraph(currentData);
                    let msg = 'No results found';
                    if (searchTerm) msg += ` for "${searchTerm}"`;
                    showStatus(msg);
                }
            })
            .catch(error => {
                if (!isLatest()) return;
                _endLoading('graph');
                console.error('Error searching:', error);
                // The local fallback only knows type/platform/text — it
                // cannot honor team or label scope, so refuse to silently
                // widen results beyond the active scope.
                if (teamFilter !== 'all' || _hasLabelScope) {
                    showStatus('Search failed. Local fallback cannot apply the active team/label scope.', true);
                    return;
                }
                showStatus('Error searching, using local data', true);
                performLocalFiltering(searchTerm, nodeTypeFilter, platformFilter);
            });
    } else {
        performLocalFiltering(searchTerm, nodeTypeFilter, platformFilter);
    }
}

function performLocalFiltering(searchTerm, nodeTypeFilter, platformFilter) {
    let platformFilteredHosts = allGraphData.nodes.filter(node => {
        if (node.type !== 'host') return false;
        return platformFilter === 'all' || (node.details && node.details.toLowerCase().includes(platformFilter));
    });

    const platformFilteredHostIds = new Set(platformFilteredHosts.map(h => h.id));
    let connectedNodeIds = new Set(platformFilteredHostIds);

    allGraphData.links.forEach(link => {
        const sourceId = link.source.id || link.source;
        const targetId = link.target.id || link.target;
        if (link.type === 'uses' && platformFilteredHostIds.has(targetId)) connectedNodeIds.add(sourceId);
        if (link.type === 'installed' && platformFilteredHostIds.has(targetId)) connectedNodeIds.add(sourceId);
    });

    let matchingNodes = allGraphData.nodes.filter(node => {
        if (platformFilter !== 'all' && !connectedNodeIds.has(node.id)) return false;
        return !searchTerm || matchesSearch(node.name, searchTerm) || matchesSearch(node.display_name, searchTerm) || (node.details && matchesSearch(node.details, searchTerm));
    });

    let filteredNodes;
    if (nodeTypeFilter === 'all') {
        filteredNodes = matchingNodes;
    } else if (nodeTypeFilter === 'host') {
        filteredNodes = matchingNodes.filter(node => node.type === 'host');
    } else if (nodeTypeFilter === 'software') {
        const platformHostIds = new Set(platformFilteredHosts.map(h => h.id));
        const connectedSoftwareIds = new Set();
        allGraphData.links.forEach(link => {
            const sourceId = link.source.id || link.source;
            const targetId = link.target.id || link.target;
            if (link.type === 'installed' && platformHostIds.has(targetId)) connectedSoftwareIds.add(sourceId);
        });

        let matchingSoftware = searchTerm
            ? allGraphData.nodes.filter(node =>
                node.type === 'software' && connectedSoftwareIds.has(node.id) &&
                (matchesSearch(node.name, searchTerm) || matchesSearch(node.display_name, searchTerm) || (node.details && matchesSearch(node.details, searchTerm))))
            : allGraphData.nodes.filter(node => node.type === 'software' && connectedSoftwareIds.has(node.id));

        const softwareIds = new Set(matchingSoftware.map(s => s.id));
        const hostsConnectedToSoftware = new Set();
        allGraphData.links.forEach(link => {
            const sourceId = link.source.id || link.source;
            const targetId = link.target.id || link.target;
            if (link.type === 'installed' && softwareIds.has(sourceId) && platformHostIds.has(targetId)) {
                hostsConnectedToSoftware.add(targetId);
            }
        });
        filteredNodes = allGraphData.nodes.filter(node => softwareIds.has(node.id) || hostsConnectedToSoftware.has(node.id));
    } else if (nodeTypeFilter === 'user') {
        const platformHostIds = new Set(platformFilteredHosts.map(h => h.id));
        const connectedUserIds = new Set();
        allGraphData.links.forEach(link => {
            const sourceId = link.source.id || link.source;
            const targetId = link.target.id || link.target;
            if (link.type === 'uses' && platformHostIds.has(targetId)) connectedUserIds.add(sourceId);
        });

        let matchingUsers = allGraphData.nodes.filter(node => {
            if (node.type !== 'user' || !connectedUserIds.has(node.id)) return false;
            if (!searchTerm) return true;
            return matchesSearch(node.name, searchTerm) || (node.details && matchesSearch(node.details, searchTerm));
        });

        const userIds = new Set(matchingUsers.map(u => u.id));
        const hostsConnectedToUsers = new Set();
        allGraphData.links.forEach(link => {
            const sourceId = link.source.id || link.source;
            const targetId = link.target.id || link.target;
            if (link.type === 'uses' && userIds.has(sourceId) && platformHostIds.has(targetId)) {
                hostsConnectedToUsers.add(targetId);
            }
        });
        filteredNodes = allGraphData.nodes.filter(node => userIds.has(node.id) || hostsConnectedToUsers.has(node.id));
    } else {
        filteredNodes = matchingNodes.filter(node => node.type === nodeTypeFilter);
    }

    const nodeIds = new Set(filteredNodes.map(n => n.id));
    let filteredLinks = allGraphData.links.filter(link =>
        nodeIds.has(link.source.id || link.source) && nodeIds.has(link.target.id || link.target)
    );

    currentData = { nodes: filteredNodes, links: filteredLinks };
    _resetGraphTrail();
    renderGraph(currentData, false);
    showStatus(`Found ${filteredNodes.length} nodes, ${filteredLinks.length} connections`);
}

function clearSearch() {
    document.getElementById('search-input').value = '';
    document.getElementById('node-type-filter').value = 'all';
    searchMode = 'wildcard';
    caseSensitive = false;
    _syncSearchModeButtons();
    // Reset the shared team/platform scope without scheduling a second
    // refresh, then re-fetch the unscoped graph so Clear can never show the
    // previous scope's cached allGraphData (the old code reused a scoped
    // cache and labelled it "All data").
    TeamPlatformScope.set({ team: 'all', platform: 'all' }, 'hash');
    _writeScopeHash();
    d3.selectAll('.node').classed('highlight-node', false);
    d3.selectAll('.link').classed('highlight-link', false);
    loadGraph();
}

function centerGraph() {
    if (simulation) {
        simulation.nodes().forEach(node => {
            if (!node.fx && !node.fy) {
                node.x = 400 + (Math.random() - 0.5) * 200;
                node.y = 300 + (Math.random() - 0.5) * 200;
                node.vx = 0;
                node.vy = 0;
            }
        });
        simulation.alpha(0.3).restart();
        showStatus('Graph centered');
    }
}

function resetToOverview() {
    clearSearch();
    if (typeof switchView === 'function') switchView('overview');
}

function resetPositions() {
    if (simulation) {
        simulation.nodes().forEach(node => {
            node.x = 400 + (Math.random() - 0.5) * 400;
            node.y = 300 + (Math.random() - 0.5) * 400;
            node.vx = 0;
            node.vy = 0;
            node.fx = null;
            node.fy = null;
        });
        simulation.alpha(0.5).restart();
        showStatus('Positions reset');
    }
}

// ========================================
// EXPORT
// ========================================
function exportAsJSON() {
    if (!currentData || currentData.nodes.length === 0) { showStatus('No data to export', true); return; }
    const dataStr = JSON.stringify(currentData, null, 2);
    const dataBlob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(dataBlob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `fleet-hound-export-${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showStatus(`Exported ${currentData.nodes.length} nodes as JSON`);
}

function exportAsCSV() {
    if (!currentData || currentData.nodes.length === 0) { showStatus('No data to export', true); return; }
    let csv = '# NODES\nid,name,type,details\n';
    currentData.nodes.forEach(node => {
        csv += [_csvCell(node.id), _csvCell(node.name), _csvCell(node.type), _csvCell(node.details || '')].join(',') + '\n';
    });
    csv += '\n# RELATIONSHIPS\nsource,target,type\n';
    currentData.links.forEach(link => {
        const sourceId = typeof link.source === 'object' ? link.source.id : link.source;
        const targetId = typeof link.target === 'object' ? link.target.id : link.target;
        csv += [_csvCell(sourceId), _csvCell(targetId), _csvCell(link.type || 'CONNECTED')].join(',') + '\n';
    });
    const dataBlob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(dataBlob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `fleet-hound-export-${new Date().toISOString().split('T')[0]}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showStatus(`Exported ${currentData.nodes.length} nodes as CSV`);
}

// ========================================
// VIEW ROUTER
// ========================================
// Single source of truth for tab state. Each view declares its own
// enter/exit work; nothing monkey-patches switchView from the bottom
// of the file anymore (that pattern silently broke whenever a tab was
// added). Adding a view = add a tab with data-view + an entry here.
const VIEWS = {
    overview: {
        onEnter() { if (HOUND.overview) HOUND.overview.enter(); },
        onExit() { if (HOUND.overview) HOUND.overview.exit(); },
    },
    graph: {
        onEnter() {
            if (_graphPending) {
                const pending = _graphPending;
                _graphPending = null;
                renderGraph(pending.data, pending.filterDisconnected, pending.keepBuiltins, pending.preserveCard);
            } else if (simulation) {
                const host = document.getElementById('graph');
                const resized = !_graphSize || !host
                    || host.clientWidth !== _graphSize.w
                    || host.clientHeight !== _graphSize.h;
                // SVG coordinates are absolute, so a container sized on
                // a desktop viewport clips the graph on a phone until
                // it is laid out again.
                if (resized) renderGraph(currentData);
                else simulation.alpha(0.1).restart();
            }
            // If the cross-view label scope changed while the user was
            // on another tab, flush the stale graph now.
            if (typeof _graphScopeStale !== 'undefined' && _graphScopeStale) {
                _graphScopeStale = false;
                if (typeof loadGraph === 'function') loadGraph();
            }
        },
        onExit() { if (simulation) simulation.stop(); },
    },
    'blast-radius': {
        onEnter() {
            if (typeof loadLabels === 'function') loadLabels();
            if (typeof _blastEntitiesStale !== 'undefined' && _blastEntitiesStale) {
                _blastEntitiesStale = false;
                if (typeof loadBlastEntities === 'function') loadBlastEntities();
                return;
            }
            if (typeof _blastLastData !== 'undefined' && _blastLastData
                && typeof renderBlastDiagram === 'function') {
                renderBlastDiagram(_blastLastData);
            }
            const list = document.getElementById('blast-entity-list');
            if (list && list.children.length <= 1) loadBlastEntities();
            // Pending pick from Graph → Blast radius: make sure the list is
            // actually scoped to the seed's type, then pre-select it.
            if (_blastPendingSeed && typeof loadBlastEntities === 'function') {
                const typeSel = document.getElementById('blast-type-selector');
                if (typeSel && typeSel.value !== _blastPendingSeed.type) {
                    typeSel.value = _blastPendingSeed.type;
                    loadBlastEntities();
                } else {
                    _applyPendingBlastSeed();
                }
            }
        },
    },
    software: {
        onEnter() {
            // The treemap measures its container; a first render while the
            // view was hidden measures 0×0, so re-render on every enter.
            if (!_swData) loadSoftwareUniverse();
            else renderSoftwareTreemap();
        },
    },
    'shadow-it': {
        onEnter() {
            if (typeof loadLabels === 'function') loadLabels();
            if (!window.shadowITLoaded) {
                window.shadowITLoaded = true;
                loadShadowITDetections();
            }
        },
    },
    extensions: {
        onEnter() {
            window._extensionsLoaded = true;
            loadExtensions();
        },
    },
    'ide-extensions': {
        onEnter() {
            window._ideExtensionsLoaded = true;
            loadIDEExtensions();
        },
    },
    changes: {
        onEnter() {
            // Wiring happens once; the data load may retry. A failed or
            // empty first fetch used to deadlock the tab on "No snapshots
            // yet" until a full page reload.
            if (!window._changesWired) {
                window._changesWired = true;
                const btn = document.getElementById('diff-run-btn');
                if (btn) btn.addEventListener('click', runDiff);
                _wireChangesFilterUI();
            }
            if (!window._changesLoaded) {
                window._changesLoaded = true;
                loadSnapshots().then((snaps) => {
                    _populateSnapshotPickers(snaps);
                    if (!snaps || snaps.length === 0) window._changesLoaded = false;
                });
            }
        },
    },
};

let activeView = null;

function switchView(view) {
    const target = document.getElementById(view + '-view');
    if (!target) return;

    if (activeView === view) {
        if (VIEWS[view] && VIEWS[view].onEnter) VIEWS[view].onEnter();
        return;
    }

    const previous = activeView;
    if (previous && VIEWS[previous] && VIEWS[previous].onExit) {
        try { VIEWS[previous].onExit(); } catch (e) { console.warn('view exit failed', e); }
    }

    document.querySelectorAll('.view-container').forEach((el) => el.classList.remove('active'));
    target.classList.add('active');

    document.querySelectorAll('[role="tab"][data-view]').forEach((tab) => {
        const active = tab.dataset.view === view;
        tab.classList.toggle('active', active);
        tab.setAttribute('aria-selected', active ? 'true' : 'false');
        tab.setAttribute('tabindex', active ? '0' : '-1');
    });

    const graphToolbar = document.getElementById('graph-toolbar');
    if (graphToolbar) graphToolbar.style.display = view === 'graph' ? 'flex' : 'none';
    const graphView = document.getElementById('graph-view');
    if (graphView) graphView.classList.toggle('with-toolbar', view === 'graph');

    activeView = view;
    HOUND.store.set('hound.lastView', view);

    if (VIEWS[view] && VIEWS[view].onEnter) {
        try { VIEWS[view].onEnter(); } catch (e) { console.error('view enter failed', e); }
    }
}

// ========================================
// BLAST RADIUS
// ========================================
let blastEntities = [];
let blastSeedLabel = '';
let searchTimeout;
// Pending seed carried from Graph → "Blast radius" until loadBlastEntities
// can pre-select it in the sidebar list (was dropped before: the diagram
// recalculated but nothing was highlighted).
let _blastPendingSeed = null;

// Build the team + label scope params shared by both
// loadBlastEntities and filterBlastEntities. Without this the
// Blast Radius sidebar listed every software/user in the graph
// even when the operator had scoped to "Domain Controllers" —
// making the list useless for picking entities that are actually
// in the active scope. (May 2026 fix.)
function _blastScopeQS() {
    const params = new URLSearchParams();
    const teamEl = document.getElementById('blast-team-filter');
    if (teamEl && teamEl.value && teamEl.value !== 'all') {
        params.set('team', teamEl.value);
    }
    const scope = SessionLabelScope.get();
    if (scope.labels && scope.labels.length > 0) {
        params.set('labels', scope.labels.join(','));
        params.set('label_op', scope.label_op || 'AND');
    }
    return params;
}

function loadBlastEntities() {
    clearTimeout(searchTimeout);
    const type = document.getElementById('blast-type-selector').value;
    const listContainer = document.getElementById('blast-entity-list');
    listContainer.innerHTML = '<div class="loading-state">Loading...</div>';
    document.getElementById('blast-search').value = '';

    const scopeQs = _blastScopeQS();
    scopeQs.set('type', type);
    scopeQs.set('limit', '1000');
    // Carried pick from Graph → Blast radius: search the API for it so the
    // server can return it even when it sits beyond the first 1000 results.
    if (_blastPendingSeed && _blastPendingSeed.type === type) {
        scopeQs.set('q', _blastPendingSeed.id);
        scopeQs.set('limit', '100');
    }

    const isLatest = beginRequest('blastList');
    fetch(`/api/search?${scopeQs.toString()}`)
        .then(res => res.json())
        .then(data => {
            if (!isLatest()) return;
            blastEntities = data.nodes.filter(n => n.type === type);
            renderBlastList(blastEntities, true);
            _applyPendingBlastSeed();
        })
        .catch(err => {
            if (!isLatest()) return;
            console.error("Error loading entities:", err);
            listContainer.innerHTML = '<div class="loading-state" style="color: var(--danger);">Error loading entities</div>';
        });
}

function renderBlastList(entities, autoSelect) {
    const listContainer = document.getElementById('blast-entity-list');
    listContainer.innerHTML = '';

    if (entities.length === 0) {
        listContainer.innerHTML = '<div class="loading-state">No entities found</div>';
        return;
    }

    entities.sort((a, b) => a.name.localeCompare(b.name));

    entities.forEach(entity => {
        const item = document.createElement('div');
        item.className = 'entity-item';
        item.innerHTML = `
            <div class="flex-1">
                <div class="entity-name">${escapeHtml(entity.name)}</div>
                <div class="entity-meta">${escapeHtml(entity.details || '')}</div>
            </div>
        `;
        item.tabIndex = 0;
        item.setAttribute('role', 'button');
        item.classList.toggle('active', entity.name === selectedEntityId);
        item.onclick = () => selectBlastEntity(entity, item);
        item.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ' || e.key === 'Spacebar') {
                e.preventDefault();
                selectBlastEntity(entity, item);
            }
        });
        listContainer.appendChild(item);
    });

    // Opening Blast Radius used to land on 1,000 entities and an empty
    // diagram until something was clicked. Seed the first entity on
    // the initial load; an explicit pick (Graph → Blast radius) has
    // already set selectedEntityId and wins.
    const hasSelected = entities.some((e) => e.name === selectedEntityId);
    if (autoSelect && !hasSelected) {
        // Skip UUIDs and names with no visible letter/digit (Fleet reports
        // some software named just U+200E).
        const starter = entities.find((e) => /[\p{L}\p{N}]/u.test(e.name) && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(e.name)) || entities[0];
        const item = listContainer.querySelectorAll('.entity-item')[entities.indexOf(starter)];
        if (item && starter) selectBlastEntity(starter, item);
    }
}

// Pre-select the entity the operator came from (Graph selection → Blast
// radius). Called after every list render: a seed whose type matches the
// current list wins, and the search input is NOT touched — the operator's
// filter stays intact.
function _applyPendingBlastSeed() {
    if (!_blastPendingSeed) return;
    const seed = _blastPendingSeed;
    const want = String(seed.id || '').toLowerCase();
    const idx = blastEntities.findIndex((e) => e.type === seed.type
        && (e.name === seed.id || String(e.name || '').toLowerCase() === want));
    if (idx === -1) {
        // Seed absent from this scope: clear it and restore the unscoped
        // list so the sidebar is not stuck showing a one-result search.
        _blastPendingSeed = null;
        loadBlastEntities();
        return;
    }
    const listContainer = document.getElementById('blast-entity-list');
    const items = listContainer.querySelectorAll('.entity-item');
    if (!items[idx]) return;
    selectBlastEntity(blastEntities[idx], items[idx]);
    // 1000 rows means the seed can sit far below the fold — bring it into view.
    items[idx].scrollIntoView({ block: 'nearest' });
    _blastPendingSeed = null;
}

function filterBlastEntities() {
    const term = document.getElementById('blast-search').value.toLowerCase();
    const type = document.getElementById('blast-type-selector').value;

    clearTimeout(searchTimeout);
    if (!term) { loadBlastEntities(); return; }

    searchTimeout = setTimeout(() => {
        const listContainer = document.getElementById('blast-entity-list');
        listContainer.innerHTML = '<div class="loading-state">Searching...</div>';

        const scopeQs = _blastScopeQS();
        scopeQs.set('type', type);
        scopeQs.set('q', term);
        scopeQs.set('limit', '100');
        const isLatest = beginRequest('blastList');
        fetch(`/api/search?${scopeQs.toString()}`)
            .then(res => res.json())
            .then(data => {
                if (!isLatest()) return;
                const results = data.nodes.filter(n => n.type === type);
                renderBlastList(results);
            })
            .catch(err => {
                if (!isLatest()) return;
                listContainer.innerHTML = '<div class="loading-state" style="color: var(--danger);">Error searching</div>';
            });
    }, 300);
}

let selectedEntityId = null;

function selectBlastEntity(entity, domElement) {
    document.querySelectorAll('.entity-item').forEach(el => el.classList.remove('active'));
    domElement.classList.add('active');
    selectedEntityId = entity.name;
    blastSeedLabel = entity.display_name || entity.name;
    calculateBlastRadius(entity.type, entity.name, blastSeedLabel);
}

function calculateBlastRadius(type, id, label) {
    if (!type || !id) {
        if (!selectedEntityId) return;
        type = document.getElementById('blast-type-selector').value;
        id = selectedEntityId;
    }
    // The API returns no name for the seed, so remember the label the
    // operator picked; falling back to the id would show a raw UUID.
    blastSeedLabel = label || id;
    selectedEntityId = id;

    const teamFilter = document.getElementById('blast-team-filter').value;
    const ignoreDefaults = document.getElementById('ignore-defaults-toggle').checked;
    const blastWidget = document.querySelector('.label-widget[data-view="blast"]');
    const labelScope = readLabelFilter(blastWidget);

    let exclusionParams = '';
    if (ignoreDefaults) {
        const allExcluded = [...new Set([...DEFAULT_ACCOUNTS, ...customExclusions])];
        if (allExcluded.length > 0) exclusionParams = `&excluded_users=${encodeURIComponent(allExcluded.join(','))}`;
    }

    const labelParams = labelScope.labels
        ? `&labels=${encodeURIComponent(labelScope.labels)}&label_op=${encodeURIComponent(labelScope.label_op)}`
        : '';

    // NOTE: do NOT clear _blastPendingSeed here — b21 sets it right before
    // this call, and onEnter needs it to scope the sidebar list + pre-select.
    // It is cleared once the sidebar list actually applies it, or when the
    // sidebar list itself picks an entity.
    const isLatest = beginRequest('blast');
    _beginLoading('blast', `Calculating blast radius for ${id}...`);
    fetch(`/api/blast-radius?type=${encodeURIComponent(type)}&id=${encodeURIComponent(id)}&team=${encodeURIComponent(teamFilter)}&ignore_defaults=${ignoreDefaults}${exclusionParams}${labelParams}`)
        .then(async (res) => {
            const data = await res.json().catch(() => ({}));
            if (!res.ok || data.error) {
                throw new Error(data.message || data.error || `HTTP ${res.status}`);
            }
            return data;
        })
        .then(data => {
            if (!isLatest()) return;
            _endLoading('blast');
            updateBlastMetrics(data);
            renderBlastDiagram(data);
            updateBlastDetails(data);
            updateBlastSeedContext(data);
            showStatus(`Blast radius calculated for ${id}`);
        })
        .catch(err => {
            if (!isLatest()) return;
            _endLoading('blast');
            console.error("Blast radius error:", err);
            _clearBlastResults();
            showStatus(err.message ? `Error calculating blast radius: ${err.message}` : 'Error calculating blast radius', true);
        });
}

// A failed calculation must not leave the previous seed's metrics, diagram
// or enabled CSV export on screen under the newly highlighted seed.
function _clearBlastResults() {
    _blastLastData = null;
    const exp = document.getElementById('blast-export-csv-btn');
    if (exp) exp.disabled = true;
    ['metric-host-reach', 'metric-user-impact', 'metric-lateral-movement', 'metric-platform-diversity'].forEach((id) => {
        const v = document.getElementById(id);
        if (v) v.textContent = '—';
        const b = document.getElementById(id + '-bar');
        if (b) b.style.width = '0%';
    });
    const cascade = document.getElementById('impact-cascade');
    if (cascade) cascade.innerHTML = '';
    const radar = document.getElementById('radar-chart');
    if (radar) radar.innerHTML = '';
    const details = document.getElementById('blast-details-content');
    if (details) details.innerHTML = '';
    const ctx = document.getElementById('blast-seed-context');
    if (ctx) ctx.hidden = true;
    const title = document.getElementById('blast-seed-title');
    if (title) title.textContent = '—';
}

function openExclusionSettings() {
    document.getElementById('custom-exclusion-list').value = customExclusions.join(', ');
    document.getElementById('exclusion-modal').classList.add('visible');
}

function closeExclusionSettings() {
    document.getElementById('exclusion-modal').classList.remove('visible');
}

function saveExclusionSettings() {
    const input = document.getElementById('custom-exclusion-list').value;
    customExclusions = input.split(',').map(s => s.trim()).filter(s => s.length > 0);
    try { localStorage.setItem('customExclusions', JSON.stringify(customExclusions)); } catch (e) { /* storage blocked */ }
    closeExclusionSettings();
    if (document.getElementById('ignore-defaults-toggle').checked) calculateBlastRadius();
    showStatus(`Saved ${customExclusions.length} custom exclusions`);
}

// ---- Fleet Posture Report (printable ops summary) ----
// Aggregates existing read-only endpoints client-side; no new backend
// surface. Failed fetches render "unavailable", never a fake zero.
// Plain fetch (not the overview IIFE's cached getJSON, which is out of
// scope here): the window.fetch wrapper attaches the API token, and a
// report should always show fresh numbers.

async function postureFetch(url) {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
}

async function openPostureReport() {
    const overlay = document.getElementById('posture-overlay');
    const body = document.getElementById('posture-body');
    overlay.classList.add('visible');
    // Print CSS keys off this class so a stray Ctrl+P without the report
    // open behaves like ordinary printing instead of a blank page.
    document.body.classList.add('posture-open');
    body.innerHTML = '<p class="posture-note">Gathering fleet posture…</p>';
    const [metaR, shadowR, oodaR, enrichR] = await Promise.allSettled([
        postureFetch('/api/meta'),
        postureFetch('/api/shadow-it?team=all&risk=all'),
        postureFetch('/api/ooda/status'),
        postureFetch('/api/enricher/status'),
    ]);
    body.innerHTML = renderPostureReport(
        metaR.status === 'fulfilled' ? metaR.value : null,
        shadowR.status === 'fulfilled' ? shadowR.value : null,
        oodaR.status === 'fulfilled' ? oodaR.value : null,
        enrichR.status === 'fulfilled' ? enrichR.value : null);
}

function closePostureReport() {
    document.getElementById('posture-overlay').classList.remove('visible');
    document.body.classList.remove('posture-open');
}

function postureNum(v) {
    return (typeof v === 'number' && isFinite(v)) ? v.toLocaleString() : '—';
}

function postureWhen(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    return isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

function postureUnavailable(label) {
    return `<section class="posture-section"><h3>${escapeHtml(label)}</h3>` +
        '<p class="posture-note">unavailable — endpoint did not respond</p></section>';
}

function renderPostureReport(meta, shadow, ooda, enrich) {
    const parts = [];
    parts.push(`<p class="posture-note">Generated ${escapeHtml(new Date().toLocaleString())}` +
        ' · point-in-time snapshot; reopen to refresh.</p>');

    // ---- Fleet scale ----
    if (meta && typeof meta.hosts === 'number') {
        parts.push('<section class="posture-section"><h3>Fleet scale</h3><dl class="posture-grid">' +
            `<div><dt>Hosts</dt><dd>${postureNum(meta.hosts)}</dd></div>` +
            `<div><dt>Identities</dt><dd>${postureNum(meta.users)}</dd></div>` +
            `<div><dt>Software titles</dt><dd>${postureNum(meta.software)}</dd></div>` +
            '</dl></section>');
    } else {
        parts.push(postureUnavailable('Fleet scale'));
    }

    // ---- Shadow IT posture ----
    if (shadow && shadow.summary) {
        const s = shadow.summary;
        const items = Array.isArray(shadow.detections) ? shadow.detections : [];
        const top = items.slice().sort((a, b) => (b.host_count || 0) - (a.host_count || 0)).slice(0, 8);
        let rows = '';
        for (const t of top) {
            rows += '<tr>' +
                `<td>${escapeHtml(t.display_name)}</td>` +
                `<td>${escapeHtml(t.detection_type)}</td>` +
                `<td class="num">${postureNum(t.host_count)}</td>` +
                `<td>${escapeHtml(t.risk_level || '—')}</td></tr>`;
        }
        parts.push('<section class="posture-section"><h3>Shadow IT</h3><dl class="posture-grid">' +
            `<div><dt>Detections</dt><dd>${postureNum(s.total_detections)}</dd></div>` +
            `<div><dt>High risk</dt><dd>${postureNum(s.high_risk)}</dd></div>` +
            `<div><dt>Medium risk</dt><dd>${postureNum(s.medium_risk)}</dd></div>` +
            `<div><dt>Low risk</dt><dd>${postureNum(s.low_risk)}</dd></div>` +
            `<div><dt>Affected hosts</dt><dd>${postureNum(s.affected_hosts)}</dd></div>` +
            `<div><dt>Affected users</dt><dd>${postureNum(s.affected_users)}</dd></div>` +
            '</dl>' +
            (rows ? '<h4>Widest exposures</h4><table class="posture-table"><thead><tr>' +
                '<th>Finding</th><th>Type</th><th class="num">Hosts</th><th>Risk</th>' +
                '</tr></thead><tbody>' + rows + '</tbody></table>' : '') +
            '</section>');
    } else {
        parts.push(postureUnavailable('Shadow IT'));
    }

    // ---- Shadow AI footprint (per-host, scope §4) ----
    // Reads the shadow_ai_summary the detector computes plus the shadow_ai
    // detections. Unavailable (endpoint down or no AI tools) never fakes zeros.
    const aiSummary = shadow && shadow.shadow_ai_summary;
    if (aiSummary && typeof aiSummary === 'object') {
        const aiDets = (Array.isArray(shadow.detections) ? shadow.detections : [])
            .filter((t) => t.detection_type === 'shadow_ai')
            .sort((a, b) => (b.host_count || 0) - (a.host_count || 0))
            .slice(0, 8);
        let aiRows = '';
        for (const t of aiDets) {
            aiRows += '<tr>' +
                `<td>${escapeHtml(t.display_name)}</td>` +
                `<td>${escapeHtml(t.ai_subcategory || '—')}</td>` +
                `<td>${escapeHtml(t.data_flow || '—')}</td>` +
                `<td class="num">${postureNum(t.host_count)}</td>` +
                `<td>${escapeHtml(t.risk_level || '—')}</td></tr>`;
        }
        const fleet = postureNum(aiSummary.fleet_hosts);
        const withAi = postureNum(aiSummary.hosts_with_ai);
        const pct = aiSummary.fleet_hosts > 0
            ? Math.round((aiSummary.hosts_with_ai / aiSummary.fleet_hosts) * 1000) / 10
            : null;
        parts.push('<section class="posture-section"><h3>Shadow AI</h3><dl class="posture-grid">' +
            `<div><dt>AI tools</dt><dd>${postureNum(aiSummary.ai_tool_count)}</dd></div>` +
            `<div><dt>Hosts with AI</dt><dd>${withAi} / ${fleet}` +
            (pct != null ? ` (${pct}%)` : '') + '</dd></div>' +
            `<div><dt>Users with AI</dt><dd>${postureNum(aiSummary.users_with_ai)}</dd></div>` +
            `<div><dt>Cloud LLM / chat</dt><dd>${postureNum(aiSummary.cloud_llm_tools)}</dd></div>` +
            `<div><dt>AI coding agents</dt><dd>${postureNum(aiSummary.coding_agents)}</dd></div>` +
            `<div><dt>Local models</dt><dd>${postureNum(aiSummary.local_models)}</dd></div>` +
            '</dl>' +
            (aiRows ? '<h4>Widest AI footprint</h4><table class="posture-table"><thead><tr>' +
                '<th>Tool</th><th>Class</th><th>Data flow</th><th class="num">Hosts</th><th>Risk</th>' +
                '</tr></thead><tbody>' + aiRows + '</tbody></table>' : '') +
            '</section>');
    } else {
        parts.push(postureUnavailable('Shadow AI'));
    }

    // ---- Autonomy (OODA loop) ----
    if (ooda) {
        const lc = ooda.last_cycle || {};
        const fs = lc.findings_summary || {};
        parts.push('<section class="posture-section"><h3>Autonomy</h3><dl class="posture-grid">' +
            `<div><dt>OODA loop</dt><dd>${ooda.enabled ? 'enabled' : 'disabled'}</dd></div>` +
            `<div><dt>Cadence</dt><dd>${postureNum(ooda.interval_sec)}s` +
            (ooda.full_scan_every ? ` · full scan every ${postureNum(ooda.full_scan_every)}` : '') +
            '</dd></div>' +
            `<div><dt>Last cycle</dt><dd>${lc.cycle_id != null ? '#' + postureNum(lc.cycle_id) : '—'}` +
            ` · ${escapeHtml(postureWhen(lc.finished_iso))}</dd></div>` +
            '<div><dt>Last cycle result</dt><dd>' +
            (lc.error ? 'error: ' + escapeHtml(String(lc.error)) : 'ok') + '</dd></div>' +
            `<div><dt>Cycles total / failed</dt><dd>${postureNum(ooda.cycles_total)} / ${postureNum(ooda.cycles_failed)}</dd></div>` +
            `<div><dt>Shadow-IT stamped</dt><dd>${postureNum(fs.shadow_it_count)}</dd></div>` +
            `<div><dt>Uncategorized software</dt><dd>${postureNum(fs.uncategorized)}</dd></div>` +
            '</dl></section>');
    } else {
        parts.push(postureUnavailable('Autonomy'));
    }

    // ---- Enrichment coverage ----
    if (enrich && typeof enrich.software_total === 'number') {
        const cat = enrich.categorized_live || 0;
        const total = enrich.software_total || (meta && meta.software) || 0;
        const pct = total > 0 ? Math.round((cat / total) * 1000) / 10 : null;
        parts.push('<section class="posture-section"><h3>Enrichment coverage</h3><dl class="posture-grid">' +
            `<div><dt>Categorized</dt><dd>${postureNum(cat)} / ${postureNum(total)}` +
            (pct != null ? ` (${pct}%)` : '') + '</dd></div>' +
            `<div><dt>Actionable candidates</dt><dd>${postureNum(enrich.queue_candidates)}` +
            ` (${postureNum(enrich.queue_ready)} ready · ${postureNum(enrich.queue_cooldown)} queued for retry)</dd></div>` +
            `<div><dt>Out of scope</dt><dd>${postureNum(enrich.queue_out_of_scope)}</dd></div>` +
            `<div><dt>System packages</dt><dd>${postureNum(enrich.queue_system_packages)}</dd></div>` +
            `<div><dt>Browser extensions</dt><dd>${postureNum(enrich.queue_extensions)}</dd></div>` +
            `<div><dt>Last tick</dt><dd>${escapeHtml(postureWhen(enrich.last_tick_iso))}</dd></div>` +
            '<div><dt>Last error</dt><dd>' +
            (enrich.last_error ? escapeHtml(String(enrich.last_error)) : 'none') + '</dd></div>' +
            '</dl></section>');
    } else {
        parts.push(postureUnavailable('Enrichment coverage'));
    }

    return parts.join('');
}

function loadExclusionSettings() {
    // Storage can be blocked entirely (Safari "block all cookies",
    // private windows, enterprise policy). A throw here would abort
    // the whole DOMContentLoaded handler and leave a blank shell.
    customExclusions = [];
    try {
        const saved = localStorage.getItem('customExclusions');
        if (saved) {
            try {
                const parsed = JSON.parse(saved);
                if (Array.isArray(parsed)) {
                    customExclusions = parsed.filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim());
                }
            } catch (e) { customExclusions = []; }
        }
    } catch (e) {
        customExclusions = [];
    }
}

// ========================================
// TEAMS & PLATFORMS
// ========================================
function loadTeams() {
    fetch('/api/teams')
        .then(response => {
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            return response.json();
        })
        .then(teams => {
            const teamFilter = document.getElementById('team-filter');
            const blastTeamFilter = document.getElementById('blast-team-filter');
            const shadowTeamFilter = document.getElementById('shadow-team-filter-new');

            if (!teamFilter) return;

            while (teamFilter.options.length > 1) teamFilter.remove(1);
            if (blastTeamFilter) while (blastTeamFilter.options.length > 1) blastTeamFilter.remove(1);
            if (shadowTeamFilter) {
                // Default to the whole fleet: an empty Scope on first
                // visit reads as a broken panel, and "All Teams" is a
                // real, labelled scope — never inferred data.
                shadowTeamFilter.innerHTML = `<option value="" disabled>Select Team (${teams.length})</option><option value="all" selected>All Teams</option>`;
            }

            teams.forEach(team => {
                const option = document.createElement('option');
                option.value = team.id;
                option.textContent = team.name;
                teamFilter.appendChild(option);
                if (blastTeamFilter) blastTeamFilter.appendChild(option.cloneNode(true));
                if (shadowTeamFilter) shadowTeamFilter.appendChild(option.cloneNode(true));
            });

            // Mirror the shared scope onto the freshly populated
            // selects (a #scope= hash may have applied while the
            // options did not exist yet).
            TeamPlatformScope.resync();

            // Deep-link straight into Shadow IT: its first load ran
            // before the team list arrived and saw no scope.
            if (activeView === 'shadow-it') loadShadowITDetections();
        })
        .catch(error => console.error('Error loading teams:', error));
}

// ========================================
// LABELS — Variant C widget (plan-design-review approved 2026-05-07)
// ========================================
// Searchable checkbox list + segmented AND/OR + scope readout with
// pre-flight host count. Replaces the prior <select multiple> impl.
//
// The module exports:
//   - createLabelWidget(container, opts)  — bind one widget to a
//     `.label-widget` container; returns an instance with getScope()
//     and refresh() methods.
//   - readLabelFilter(widget)             — backward-compat helper
//     used by calculateBlastRadius / loadShadowITDetections to
//     produce the {labels, label_op} pair for URL params.
//   - loadLabels()                        — fetches /api/labels and
//     refreshes every widget on the page.
//
// State per widget instance: { labels[], selected:Set, mode, search,
// hostCount, altCount, altMode, lastLabelLoad }. State is local —
// selection does NOT persist cross-view (per existing team/platform
// pattern; cross-view persistence is TODO-3).
// ========================================

const _labelWidgetRegistry = new Map();
let _labelDataCache = null;
let _labelDataLoadedAt = 0;

// ========================================
// SessionLabelScope (TODO-3) — cross-view label selection
// ========================================
// Single source of truth for the active label scope across views.
// Backed by sessionStorage so the scope survives in-SPA tab switches
// but resets on a fresh page load (intentional — full reload =
// clean slate). Each `.label-widget` reads on mount, writes on
// change, and subscribes to changes from sibling widgets so all
// instances stay in lockstep.
// ========================================
const SessionLabelScope = (function () {
    const KEY = 'fleethound.labelScope';
    let listeners = [];
    function read() {
        try {
            const raw = sessionStorage.getItem(KEY);
            if (raw) {
                const parsed = JSON.parse(raw);
                if (parsed && Array.isArray(parsed.labels)) {
                    return {
                        labels: parsed.labels,
                        label_op: parsed.label_op === 'OR' ? 'OR' : 'AND',
                    };
                }
            }
        } catch (e) { /* ignore — fall through to default */ }
        return { labels: [], label_op: 'AND' };
    }
    function write(scope) {
        try {
            if (!scope.labels || scope.labels.length === 0) {
                sessionStorage.removeItem(KEY);
            } else {
                sessionStorage.setItem(KEY, JSON.stringify(scope));
            }
        } catch (e) { /* sessionStorage may be disabled — degrade gracefully */ }
        notify(scope);
    }
    function notify(scope) {
        listeners.forEach(fn => {
            try { fn(scope); } catch (e) { console.warn('SessionLabelScope listener:', e); }
        });
    }
    return {
        get() { return read(); },
        set(scope) { write(scope); },
        clear() { write({ labels: [], label_op: 'AND' }); },
        subscribe(fn) {
            listeners.push(fn);
            return () => { listeners = listeners.filter(l => l !== fn); };
        },
    };
})();

// ========================================
// SoftwareScope — cross-view software taxonomy scope
// ========================================
// The software-side half of the shared scope: category / family / vendor /
// kinds / source, the params /api/graph/full understands. Same
// sessionStorage pattern as SessionLabelScope: views read it when building
// query params, the chip rail renders it, the graph reloads on change.
const SoftwareScope = (function () {
    const KEY = 'fleethound.softwareScope';
    const FIELDS = ['category', 'family', 'vendor', 'kinds', 'source', 'risk_bands'];
    let listeners = [];
    function read() {
        const out = { category: '', family: '', vendor: '', kinds: '', source: '', risk_bands: '' };
        try {
            const raw = sessionStorage.getItem(KEY);
            if (raw) {
                const parsed = JSON.parse(raw) || {};
                FIELDS.forEach((f) => {
                    if (typeof parsed[f] === 'string') out[f] = parsed[f];
                });
            }
        } catch (e) { /* ignore — fall through to default */ }
        return out;
    }
    function write(scope) {
        const empty = FIELDS.every((f) => !scope[f]);
        try {
            if (empty) sessionStorage.removeItem(KEY);
            else sessionStorage.setItem(KEY, JSON.stringify(scope));
        } catch (e) { /* sessionStorage may be disabled — degrade gracefully */ }
        const snapshot = read();
        listeners.forEach((fn) => {
            try { fn(snapshot); } catch (e) { console.warn('SoftwareScope listener:', e); }
        });
    }
    return {
        fields: FIELDS,
        get() { return read(); },
        set(patch) { write(Object.assign(read(), patch)); },
        clearField(field) { const s = read(); s[field] = ''; write(s); },
        clear() { write({ category: '', family: '', vendor: '', kinds: '', source: '', risk_bands: '' }); },
        isActive() { return FIELDS.some((f) => read()[f]); },
        subscribe(fn) {
            listeners.push(fn);
            return () => { listeners = listeners.filter((l) => l !== fn); };
        },
    };
})();

// ========================================
// Scope rail — visible cross-view scope indicator (labels + software)
// ========================================
// ========================================
// TeamPlatformScope — B1: team + platform as one global scope
// ========================================
// Same pattern as SessionLabelScope / SoftwareScope: the scope lives in
// sessionStorage, the toolbar selects are mirrors of it, and every view
// reads the same two values. A change on any select syncs the others;
// the scope-rail chips and the #scope= hash ride on notify().
// origin: 'ui'    = user picked a select (full side effects),
//         'hash'  = deep link applied at boot (no graph refetch —
//                   loadGraph runs right after and reads the module),
//         'local' = clearSearch() (no graph refetch — it re-renders
//                   from cache).
const TEAM_SELECT_IDS = ['team-filter', 'blast-team-filter', 'shadow-team-filter-new'];
const PLATFORM_SELECT_IDS = ['platform-filter', 'shadow-platform-filter-new'];

const TeamPlatformScope = (function () {
    const KEY = 'fleethound.teamPlatformScope';
    let listeners = [];

    function read() {
        try {
            const raw = sessionStorage.getItem(KEY);
            if (raw) {
                const p = JSON.parse(raw);
                if (p && typeof p.team === 'string' && typeof p.platform === 'string') {
                    return { team: p.team, platform: p.platform };
                }
            }
        } catch (e) { /* ignore — fall through to default */ }
        return { team: 'all', platform: 'all' };
    }

    function syncDropdowns() {
        const scope = read();
        const apply = (id, value) => {
            const el = document.getElementById(id);
            if (!el) return;
            for (const opt of el.options) {
                if (opt.value === value && !opt.disabled) { el.value = value; return; }
            }
        };
        TEAM_SELECT_IDS.forEach((id) => apply(id, scope.team));
        PLATFORM_SELECT_IDS.forEach((id) => apply(id, scope.platform));
    }

    function notify(scope, origin) {
        listeners.forEach((fn) => {
            try { fn(scope, origin); } catch (e) { console.warn('TeamPlatformScope listener:', e); }
        });
    }

    function write(next, origin) {
        try {
            if (next.team === 'all' && next.platform === 'all') sessionStorage.removeItem(KEY);
            else sessionStorage.setItem(KEY, JSON.stringify(next));
        } catch (e) { /* sessionStorage may be disabled — degrade gracefully */ }
        syncDropdowns();
        notify(next, origin);
    }

    return {
        get: read,
        set(patch, origin) {
            write(Object.assign(read(), patch), origin || 'ui');
        },
        clear() { write({ team: 'all', platform: 'all' }, 'ui'); },
        subscribe(fn) { listeners.push(fn); },
        syncDropdowns,
        // Mirror the scope onto freshly populated selects AND tell the
        // rail to re-render with real option labels (a deep link can
        // apply before /api/teams has populated anything). Origin
        // 'sync' is refresh-quiet like 'hash'.
        resync() {
            syncDropdowns();
            notify(read(), 'sync');
        },
    };
})();

// Any shared scope change must invalidate/reload the secondary views that
// also read it: Shadow IT (team/platform/software scope) and Blast Radius
// (team/platform/labels), even when the change came from Clear scope or a
// saved view while the view was active.
function _scopeChangedInvalidateViews() {
    const shadowView = document.getElementById('shadow-it-view');
    const shadowActive = !!(shadowView && shadowView.classList.contains('active'));
    if (window.shadowITLoaded) {
        if (shadowActive && typeof loadShadowITDetections === 'function') {
            loadShadowITDetections();
        } else {
            window.shadowITLoaded = false;
        }
    }
    if (typeof _scheduleBlastEntitiesRefresh === 'function') _scheduleBlastEntitiesRefresh();
}

function _initTeamPlatformScope() {
    const wire = (id, field) => {
        const el = document.getElementById(id);
        if (!el || el.dataset.tpWired) return;
        el.dataset.tpWired = '1';
        el.addEventListener('change', () => {
            const patch = {};
            patch[field] = el.value;
            TeamPlatformScope.set(patch, 'ui');
        });
    };
    TEAM_SELECT_IDS.forEach((id) => wire(id, 'team'));
    PLATFORM_SELECT_IDS.forEach((id) => wire(id, 'platform'));
    TeamPlatformScope.subscribe((scope, origin) => {
        // Graph refetch: active view reloads now, hidden view marks
        // stale so the next switch-to-Graph picks the new scope up.
        if (origin !== 'hash' && origin !== 'local' && origin !== 'sync'
            && typeof _scheduleGraphRefresh === 'function') {
            _scheduleGraphRefresh('team-platform-scope');
        }
        if (origin !== 'sync') _scopeChangedInvalidateViews();
    });
}
if (document.readyState !== 'loading') {
    _initTeamPlatformScope();
} else {
    document.addEventListener('DOMContentLoaded', _initTeamPlatformScope);
}

const _SCOPE_FIELD_LABELS = {
    label: 'label', category: 'category', family: 'family',
    vendor: 'vendor', kinds: 'kinds', source: 'source',
    team: 'team', platform: 'platform', risk_bands: 'risk',
};

function _initScopeRail() {
    const banner = document.getElementById('active-scope-banner');
    const chipsEl = document.getElementById('active-scope-chips');
    const clearBtn = document.getElementById('active-scope-clear');
    if (!banner || !chipsEl || !clearBtn) return;

    function chipEl(kind, text, onRemove) {
        const el = document.createElement('span');
        el.className = 'scope-chip scope-chip-' + kind;
        const tag = document.createElement('span');
        tag.className = 'scope-chip-kind';
        tag.textContent = _SCOPE_FIELD_LABELS[kind] || kind;
        const val = document.createElement('strong');
        val.textContent = text;
        const x = document.createElement('button');
        x.type = 'button';
        x.className = 'scope-chip-x';
        x.setAttribute('aria-label', 'Remove ' + kind + ' scope: ' + text);
        x.textContent = '×';
        x.addEventListener('click', onRemove);
        el.append(tag, val, x);
        return el;
    }

    function render() {
        chipsEl.textContent = '';
        const labelScope = SessionLabelScope.get();
        const sw = SoftwareScope.get();
        let count = 0;
        (labelScope.labels || []).forEach((label) => {
            count += 1;
            chipsEl.appendChild(chipEl('label', label, () => {
                const s = SessionLabelScope.get();
                s.labels = (s.labels || []).filter((l) => l !== label);
                SessionLabelScope.set(s);
            }));
        });
        SoftwareScope.fields.forEach((field) => {
            if (!sw[field]) return;
            count += 1;
            chipsEl.appendChild(chipEl(field, sw[field], () => SoftwareScope.clearField(field)));
        });
        const tp = TeamPlatformScope.get();
        if (tp.team && tp.team !== 'all') {
            count += 1;
            let teamName = tp.team;
            const teamEl = document.getElementById('team-filter');
            if (teamEl) {
                for (const opt of teamEl.options) {
                    if (opt.value === tp.team) { teamName = opt.textContent; break; }
                }
            }
            chipsEl.appendChild(chipEl('team', teamName, () => TeamPlatformScope.set({ team: 'all' })));
        }
        if (tp.platform && tp.platform !== 'all') {
            count += 1;
            chipsEl.appendChild(chipEl('platform',
                tp.platform.charAt(0).toUpperCase() + tp.platform.slice(1),
                () => TeamPlatformScope.set({ platform: 'all' })));
        }
        if (count === 0) {
            // Empty state — the rail stays in the DOM with muted styling
            // so toolbar position stays stable (no layout shift on clear,
            // which used to read as "everything reset").
            banner.classList.add('empty');
            clearBtn.hidden = true;
            const hint = document.createElement('span');
            hint.className = 'scope-rail-hint';
            hint.textContent = 'none — pick labels, team or platform on Graph / Blast Radius / Shadow IT, or click a tile on the Software tab';
            chipsEl.appendChild(hint);
            return;
        }
        banner.classList.remove('empty');
        clearBtn.hidden = false;
    }

    clearBtn.addEventListener('click', () => {
        // CONTRACT: Clear scope removes the LABEL scope, the software
        // taxonomy scope, and the team / platform scope — everything on
        // the rail. Type / search filters in the toolbar stay as set.
        SessionLabelScope.clear();
        SoftwareScope.clear();
        TeamPlatformScope.clear();
        if (typeof showStatus === 'function') {
            showStatus('Scope cleared — labels, software taxonomy, team and platform reset.');
        }
    });
    SessionLabelScope.subscribe(render);
    SoftwareScope.subscribe(render);
    TeamPlatformScope.subscribe(render);
    render();
}
// Wire the rail once at module-load time. Safe to call multiple times
// — early-returns when DOM is not yet present.
if (document.readyState !== 'loading') {
    _initScopeRail();
} else {
    document.addEventListener('DOMContentLoaded', _initScopeRail);
}

// The graph toolbar's risk-band select mirrors SoftwareScope.risk_bands.
// Writing the field drives the resolver (?risk_bands=), the scope-rail chip,
// the #scope= hash and saved views for free; a software-scope change already
// schedules a graph refresh via SoftwareScope.subscribe.
function _initRiskScope() {
    const sel = document.getElementById('risk-filter');
    if (!sel || sel.dataset.riskWired) return;
    sel.dataset.riskWired = '1';
    const sync = () => {
        const v = SoftwareScope.get().risk_bands || 'all';
        for (const opt of sel.options) {
            if (opt.value === v) { sel.value = v; return; }
        }
        sel.value = 'all';
    };
    sel.addEventListener('change', () => {
        SoftwareScope.set({ risk_bands: sel.value === 'all' ? '' : sel.value });
    });
    SoftwareScope.subscribe(sync);
    sync();
}
if (document.readyState !== 'loading') {
    _initRiskScope();
} else {
    document.addEventListener('DOMContentLoaded', _initRiskScope);
}

// ========================================
// Scope hash deep links — #scope=labels:a,b&category=x&family=y
// ========================================
// Shareable state: the active scope serialises into location.hash so a
// link reproduces the exact filtered view. replaceState keeps filter
// fiddling out of the browser history.
let _scopeHashPaused = false;

// _currentScopeParams serialises the three scope modules into one
// URLSearchParams (the #scope= hash format). Shared by the hash writer and
// saved views (B4), so a saved view captures exactly what a deep link would.
function _currentScopeParams() {
    const params = new URLSearchParams();
    const labelScope = SessionLabelScope.get();
    if (labelScope.labels && labelScope.labels.length) {
        params.set('labels', labelScope.labels.join(','));
        if (labelScope.label_op === 'OR') params.set('label_op', 'OR');
    }
    const sw = SoftwareScope.get();
    SoftwareScope.fields.forEach((f) => { if (sw[f]) params.set(f, sw[f]); });
    const tp = TeamPlatformScope.get();
    if (tp.team && tp.team !== 'all') params.set('team', tp.team);
    if (tp.platform && tp.platform !== 'all') params.set('platform', tp.platform);
    // B1: the filter bar's search term and node type are scope too — a
    // saved view or deep link must restore what the graph was narrowed to.
    const typeSel = document.getElementById('node-type-filter');
    if (typeSel && typeSel.value && typeSel.value !== 'all') params.set('type', typeSel.value);
    const searchEl = document.getElementById('search-input');
    const q = searchEl ? searchEl.value.trim() : '';
    if (q) {
        params.set('q', q);
        if (searchMode !== 'wildcard') params.set('mode', searchMode);
        if (caseSensitive) params.set('case', '1');
    }
    return params;
}

function _writeScopeHash() {
    if (_scopeHashPaused) return;
    const qs = _currentScopeParams().toString();
    const hash = qs ? '#scope=' + encodeURIComponent(qs) : '';
    try {
        history.replaceState(null, '', hash || location.pathname + location.search);
    } catch (e) { /* ignore */ }
}

// _applyScopeParams writes a scope param set into the three scope modules.
// Callers keep _scopeHashPaused around it so the hash writer and the graph
// refresh subscribers stay quiet while a scope is being applied.
// `clear` resets fields absent from params to their defaults (saved-view
// restore must reproduce the scope exactly, including "no scope"); without
// it only present fields are written (boot deep-link semantics).
function _applyScopeParams(params, clear) {
    const labels = (params.get('labels') || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (labels.length || clear) {
        SessionLabelScope.set({ labels, label_op: params.get('label_op') === 'OR' ? 'OR' : 'AND' });
    }
    if (clear) SoftwareScope.clear();
    const swPatch = {};
    SoftwareScope.fields.forEach((f) => { const v = params.get(f); if (v) swPatch[f] = v; });
    if (Object.keys(swPatch).length) SoftwareScope.set(swPatch);
    const tpPatch = {};
    if (params.get('team')) tpPatch.team = params.get('team');
    if (params.get('platform')) tpPatch.platform = params.get('platform');
    if (clear) {
        tpPatch.team = params.get('team') || 'all';
        tpPatch.platform = params.get('platform') || 'all';
    }
    if (Object.keys(tpPatch).length) TeamPlatformScope.set(tpPatch, 'hash');
    // B1: restore the filter bar's search term / node type (and match mode).
    // Inputs only — the caller's refresh (loadGraph) routes to searchNodes
    // when a search is active, so no fetch happens here mid-apply.
    const typeSel = document.getElementById('node-type-filter');
    if (typeSel) typeSel.value = params.get('type') || 'all';
    const searchEl = document.getElementById('search-input');
    if (searchEl) searchEl.value = params.get('q') || '';
    searchMode = params.get('mode') || 'wildcard';
    caseSensitive = params.get('case') === '1';
    _syncSearchModeButtons();
}

function _readScopeHash() {
    if (!location.hash.startsWith('#scope=')) return;
    let qs;
    try { qs = decodeURIComponent(location.hash.slice('#scope='.length)); } catch (e) { return; }
    const params = new URLSearchParams(qs);
    _scopeHashPaused = true;
    try {
        _applyScopeParams(params, false);
    } finally {
        _scopeHashPaused = false;
    }
}
SessionLabelScope.subscribe(() => _writeScopeHash());
SoftwareScope.subscribe(() => _writeScopeHash());
TeamPlatformScope.subscribe(() => _writeScopeHash());

// Graph view auto-refresh: when the cross-view label scope changes
// (e.g., user picks labels on Shadow IT, switches to Graph), re-fetch
// the graph so node/edge visibility matches the active scope.
//
// The visibility check uses .classList.contains('active') because
// the view-container hide mechanism is CSS-class-based (`.active`
// toggles `display: block`). The earlier `style.display === 'none'`
// check read inline style — which is empty regardless — so it always
// reported "visible" and refreshed even when the user wasn't on the
// Graph view. Worse, when the user later SWITCHED to Graph, no
// refresh fired because the scope-change event was already
// consumed. Result: stale unfiltered graph.
//
// Fix is two-fold:
//   1. Use the right visibility check.
//   2. Track a `_graphScopeStale` flag when scope changes while
//      Graph view is hidden, and force a reload on switchView('graph').
let _graphRefreshTimer = null;
let _graphScopeStale = false;
function _isGraphViewActive() {
    const graphView = document.getElementById('graph-view');
    return !!(graphView && graphView.classList.contains('active'));
}
function _scheduleGraphRefresh(reason) {
    if (typeof loadGraph !== 'function') return;
    if (!_isGraphViewActive()) {
        // Defer: mark stale so the next switch-to-Graph picks it up.
        _graphScopeStale = true;
        return;
    }
    if (_graphRefreshTimer) clearTimeout(_graphRefreshTimer);
    _graphRefreshTimer = setTimeout(() => {
        _graphRefreshTimer = null;
        _graphScopeStale = false;
        loadGraph();
    }, 250);
}
// Subscribe Graph-view refresh to SessionLabelScope changes.
// SessionLabelScope is defined earlier in this module; safe to call
// at module load time.
SessionLabelScope.subscribe(() => {
    if (!_scopeHashPaused) _scheduleGraphRefresh('label-scope-change');
    _scopeChangedInvalidateViews();
});
// Same for the software taxonomy scope (category/family/vendor/...).
SoftwareScope.subscribe(() => {
    if (!_scopeHashPaused) _scheduleGraphRefresh('software-scope-change');
    _scopeChangedInvalidateViews();
});

// Graph view label picker — popover toggled from the toolbar
// "Labels" button. Closes on outside click and Escape.
function toggleGraphLabelsPopover(forceState) {
    const pop = document.getElementById('graph-labels-popover');
    const btn = document.getElementById('graph-labels-toggle');
    if (!pop || !btn) return;
    const willOpen = (forceState !== undefined)
        ? !!forceState
        : pop.hidden;
    pop.hidden = !willOpen;
    btn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
    if (willOpen) {
        const search = pop.querySelector('.label-search');
        if (search) search.focus();
    } else if (pop.contains(document.activeElement) || document.activeElement === btn) {
        btn.focus();
    }
}
document.addEventListener('click', e => {
    const pop = document.getElementById('graph-labels-popover');
    const btn = document.getElementById('graph-labels-toggle');
    if (!pop || pop.hidden) return;
    if (pop.contains(e.target) || (btn && btn.contains(e.target))) return;
    toggleGraphLabelsPopover(false);
});
document.addEventListener('keydown', e => {
    const pop = document.getElementById('graph-labels-popover');
    if (e.key === 'Escape' && pop && !pop.hidden) {
        e.stopImmediatePropagation();
        toggleGraphLabelsPopover(false);
    }
});

// Toolbar count badge — shows the active label count next to the
// "Labels" button so the user sees scope state at a glance even
// when the popover is closed.
function _updateGraphLabelsCount(scope) {
    const badge = document.getElementById('graph-labels-count');
    if (!badge) return;
    const n = (scope && scope.labels && scope.labels.length) || 0;
    if (n === 0) {
        badge.hidden = true;
    } else {
        badge.hidden = false;
        badge.textContent = String(n);
    }
}
SessionLabelScope.subscribe(_updateGraphLabelsCount);
if (document.readyState !== 'loading') {
    _updateGraphLabelsCount(SessionLabelScope.get());
} else {
    document.addEventListener('DOMContentLoaded', () =>
        _updateGraphLabelsCount(SessionLabelScope.get()));
}

// Blast Radius sidebar: reload the entity list when label scope or
// team filter changes so the picker reflects only entities actually
// in scope. Without this, the operator picks "Domain Controllers"
// and still sees `acl`, `adduser`, `Adobe Refresh Manager`, etc. —
// none of which are on a DC. Debounced; only fires when the entity
// list is actually mounted.
let _blastEntitiesRefreshTimer = null;
let _blastEntitiesStale = false;
function _isBlastViewActive() {
    const view = document.getElementById('blast-radius-view');
    return !!(view && view.classList.contains('active'));
}
function _scheduleBlastEntitiesRefresh() {
    if (typeof loadBlastEntities !== 'function') return;
    if (!document.getElementById('blast-entity-list')) return;
    // Same fix as the Graph view: visibility is class-based, not
    // inline-style-based. Mark stale and flush on next switchView.
    if (!_isBlastViewActive()) {
        _blastEntitiesStale = true;
        return;
    }
    if (_blastEntitiesRefreshTimer) clearTimeout(_blastEntitiesRefreshTimer);
    _blastEntitiesRefreshTimer = setTimeout(() => {
        _blastEntitiesRefreshTimer = null;
        _blastEntitiesStale = false;
        loadBlastEntities();
    }, 250);
}
SessionLabelScope.subscribe(_scheduleBlastEntitiesRefresh);
function _wireBlastTeamRefresh() {
    const teamEl = document.getElementById('blast-team-filter');
    if (teamEl && !teamEl.dataset.wiredBlastRefresh) {
        teamEl.addEventListener('change', _scheduleBlastEntitiesRefresh);
        teamEl.dataset.wiredBlastRefresh = '1';
    }
}
if (document.readyState !== 'loading') {
    _wireBlastTeamRefresh();
} else {
    document.addEventListener('DOMContentLoaded', _wireBlastTeamRefresh);
}

// Wire the team-filter dropdown to also trigger a Graph refresh when
// the user changes selection. The team-filter is the Graph view's
// primary scope control today; without this hook, switching teams
// didn't actually re-query the graph.
function _wireGraphFilterRefresh() {
    const teamEl = document.getElementById('team-filter');
    if (teamEl && !teamEl.dataset.wiredGraphRefresh) {
        teamEl.addEventListener('change', () => _scheduleGraphRefresh('team-filter-change'));
        teamEl.dataset.wiredGraphRefresh = '1';
    }
}
if (document.readyState !== 'loading') {
    _wireGraphFilterRefresh();
} else {
    document.addEventListener('DOMContentLoaded', _wireGraphFilterRefresh);
}


async function _fetchLabels(force) {
    const now = Date.now();
    if (!force && _labelDataCache && (now - _labelDataLoadedAt) < 30000) {
        return _labelDataCache;
    }
    const resp = await fetch('/api/labels');
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    _labelDataCache = await resp.json();
    _labelDataLoadedAt = now;
    return _labelDataCache;
}

async function _fetchScopeCount(scope) {
    // Pre-flight count for zero-host UX. Returns
    // {count, alt_count, alt_label_op} so the widget can render
    // the "Switch to OR (matches N hosts)" CTA without a 2nd round-trip.
    const params = new URLSearchParams();
    if (scope.labels) {
        params.set('labels', scope.labels);
        params.set('label_op', scope.label_op);
        params.set('include_alt', 'true');
    }
    const resp = await fetch(`/api/labels/scope-count?${params}`);
    if (!resp.ok) return null;
    return await resp.json();
}

function createLabelWidget(container, opts) {
    const onChange = (opts && opts.onChange) || function () {};
    const view = container.dataset.view || 'unknown';

    // Restore from cross-view session scope (TODO-3) on mount.
    const sessionScope = SessionLabelScope.get();

    const state = {
        labels: [],
        selected: new Set(sessionScope.labels || []),
        mode: sessionScope.label_op || 'AND',
        search: '',
        count: null,
        altCount: null,
        altMode: null,
        error: null,
        loading: true,
        _suppressNextSessionWrite: false,
    };

    // Lookup elements once.
    const elList = container.querySelector('.label-list');
    const elSearch = container.querySelector('.label-search');
    const elSegmented = container.querySelector('.segmented');
    const elSegBtns = elSegmented
        ? Array.from(elSegmented.querySelectorAll('button[data-op]'))
        : [];
    const elReadout = container.querySelector('.scope-readout');
    const elClear = container.querySelector('.label-widget-clear');
    const elStaleBanner = container.querySelector('.label-stale-banner');
    const elAnnouncer = container.querySelector('.sr-only');

    function getScope() {
        const names = Array.from(state.selected);
        return {
            labels: names.join(','),
            label_op: state.mode,
            count: names.length,
        };
    }

    function announce(msg) {
        if (elAnnouncer) elAnnouncer.textContent = msg;
    }

    function renderList() {
        if (!elList) return;
        // A listbox may only contain options; loading/error/empty panels are
        // not options, so drop the listbox role while they are displayed.
        const _setListRole = (hasOptions) => {
            if (hasOptions) {
                elList.setAttribute('role', 'listbox');
                elList.setAttribute('aria-multiselectable', 'true');
            } else {
                elList.setAttribute('role', 'presentation');
                elList.removeAttribute('aria-multiselectable');
            }
        };
        if (state.loading) {
            _setListRole(false);
            elList.innerHTML = `
                <div class="label-skeleton">
                    <div class="label-skeleton-row"></div>
                    <div class="label-skeleton-row" style="width:80%"></div>
                    <div class="label-skeleton-row" style="width:65%"></div>
                    <div class="label-skeleton-row" style="width:90%"></div>
                </div>`;
            return;
        }
        if (state.error) {
            _setListRole(false);
            elList.innerHTML = `
                <div class="label-stale-banner" style="border-left-color:var(--danger);background:rgba(229,72,77,0.1);">
                    <strong style="color:var(--danger);">Backend unavailable.</strong><br>
                    ${escapeHtml(state.error)}
                </div>`;
            return;
        }
        if (state.labels.length === 0) {
            _setListRole(false);
            elList.innerHTML = `
                <div class="label-empty">
                    <strong>No labels yet</strong>
                    Define labels in Fleet to scope investigations by Shadow IT, asset criticality, or any custom grouping.
                </div>`;
            return;
        }
        const q = state.search.trim().toLowerCase();
        const filtered = q
            ? state.labels.filter(l => l.name.toLowerCase().includes(q))
            : state.labels;
        if (filtered.length === 0) {
            _setListRole(false);
            elList.innerHTML = `
                <div class="label-search-empty">
                    No labels match &ldquo;${escapeHtml(state.search)}&rdquo;.
                    <button type="button" class="label-search-clear">Clear search</button>
                </div>`;
            return;
        }
        _setListRole(true);
        elList.innerHTML = filtered.map(lbl => {
            const sel = state.selected.has(lbl.name);
            const stale = lbl.last_label_sync_status &&
                          lbl.last_label_sync_status !== 'ok';
            const staleAria = stale
                ? ` Sync stale; last successful sync ${escapeHtml(lbl.last_synced_iso || 'unknown')}.`
                : '';
            return `
                <li class="label-row${sel ? ' selected' : ''}"
                    role="option"
                    aria-selected="${sel ? 'true' : 'false'}"
                    tabindex="0"
                    data-name="${escapeHtml(lbl.name)}"
                    title="${escapeHtml(lbl.name)}${staleAria}">
                    <span class="label-cb" aria-hidden="true"></span>
                    <span class="label-name">${escapeHtml(lbl.name)}</span>
                    <span class="label-count">${lbl.host_count || 0}</span>
                    ${stale
                        ? `<span class="stale-dot" role="img" aria-label="Sync stale; last sync ${escapeHtml(lbl.last_synced_iso || 'unknown')}"></span>`
                        : ''}
                </li>`;
        }).join('');
    }

    function renderClear() {
        if (!elClear) return;
        elClear.hidden = state.selected.size === 0;
    }

    function renderSegmented() {
        if (!elSegmented) return;
        elSegmented.hidden = state.selected.size < 2;
        elSegBtns.forEach(b => {
            const active = b.dataset.op === state.mode;
            b.classList.toggle('active', active);
            b.setAttribute('aria-checked', active ? 'true' : 'false');
            b.tabIndex = active ? 0 : -1;
        });
    }

    function renderReadout() {
        if (!elReadout) return;

        if (state.selected.size === 0) {
            elReadout.classList.add('empty');
            elReadout.innerHTML = `
                <strong>Pick labels to scope this view.</strong><br>
                Match all = narrow (AND), Match any = broad (OR).`;
            return;
        }

        elReadout.classList.remove('empty');
        const total = state.labels.length;
        const sel = state.selected.size;
        const modeLabel = state.mode === 'AND' ? 'AND mode' : 'OR mode';

        if (state.count === 0 && state.altCount && state.altCount > 0) {
            // Zero-host result with non-zero alt
            const altLabel = state.altMode === 'AND' ? 'all' : 'any';
            elReadout.innerHTML = `
                <strong>0 hosts</strong> match this filter.
                Try <strong>${state.altMode}</strong> to broaden the scope.
                <button type="button" class="switch-cta">
                    Switch to Match ${altLabel} (${state.altCount} hosts)
                </button>`;
            return;
        }

        const countText = state.count == null
            ? '…'
            : `${state.count} host${state.count === 1 ? '' : 's'}`;

        elReadout.innerHTML = `
            <strong>${sel} of ${total} labels</strong> selected, ${modeLabel}
            <span class="count-pill">${countText}</span>`;
    }

    function renderStaleBanner() {
        if (!elStaleBanner) return;
        const failedCount = state.labels.filter(
            l => l.last_label_sync_status === 'failed' &&
                 (l.consecutive_failures || 0) >= 3
        ).length;
        if (failedCount > 0) {
            elStaleBanner.hidden = false;
            elStaleBanner.innerHTML = `
                <strong>Label data may be stale.</strong>
                ${failedCount} label${failedCount === 1 ? '' : 's'} failed to sync recently.
                Selections still work; refreshes on next ETL.`;
        } else {
            elStaleBanner.hidden = true;
        }
    }

    function renderAll() {
        renderList();
        renderClear();
        renderSegmented();
        renderReadout();
        renderStaleBanner();
    }

    async function refreshCount() {
        state.count = null;
        state.altCount = null;
        state.altMode = null;
        renderReadout();
        if (state.selected.size === 0) {
            return;
        }
        try {
            const data = await _fetchScopeCount(getScope());
            if (data) {
                state.count = data.count;
                state.altCount = data.alt_count;
                state.altMode = data.alt_label_op;
            }
        } catch (e) {
            // Non-fatal — readout falls back to "…" placeholder.
            console.warn('scope-count fetch failed:', e);
        }
        renderReadout();
    }

    async function commitChange() {
        renderAll();
        // Push to cross-view session scope (TODO-3). Skip when the
        // change came FROM a session-scope event (avoids infinite
        // notify loop).
        if (!state._suppressNextSessionWrite) {
            SessionLabelScope.set({
                labels: Array.from(state.selected),
                label_op: state.mode,
            });
        } else {
            state._suppressNextSessionWrite = false;
        }
        await refreshCount();
        renderReadout();
        onChange(getScope(), { source: view });
    }

    function toggleLabel(name) {
        if (state.selected.has(name)) {
            state.selected.delete(name);
            announce(`${name} unselected. ${state.selected.size} of ${state.labels.length} labels selected.`);
        } else {
            state.selected.add(name);
            announce(`${name} selected. ${state.selected.size} of ${state.labels.length} labels selected, ${state.mode} mode.`);
        }
        commitChange();
    }

    function setMode(newMode) {
        if (newMode !== 'AND' && newMode !== 'OR') return;
        if (newMode === state.mode) return;
        state.mode = newMode;
        announce(`${newMode} mode.`);
        commitChange();
    }

    function clearAll() {
        if (state.selected.size === 0) return;
        state.selected.clear();
        announce('All labels cleared.');
        commitChange();
    }

    // Event wiring (delegated on the list to handle dynamic rows).
    elList.addEventListener('click', e => {
        const row = e.target.closest('.label-row');
        if (row) {
            toggleLabel(row.dataset.name);
            return;
        }
        if (e.target.classList.contains('label-search-clear')) {
            state.search = '';
            if (elSearch) elSearch.value = '';
            renderList();
        }
    });
    elList.addEventListener('keydown', e => {
        const row = e.target.closest('.label-row');
        if (!row) return;
        if (e.key === ' ' || e.key === 'Enter') {
            e.preventDefault();
            toggleLabel(row.dataset.name);
            return;
        }
        if (e.key === 'ArrowDown') {
            e.preventDefault();
            const next = row.nextElementSibling;
            if (next && next.classList.contains('label-row')) next.focus();
        }
        if (e.key === 'ArrowUp') {
            e.preventDefault();
            const prev = row.previousElementSibling;
            if (prev && prev.classList.contains('label-row')) prev.focus();
        }
    });

    if (elSearch) {
        elSearch.addEventListener('input', e => {
            state.search = e.target.value;
            renderList();
        });
    }

    elSegBtns.forEach(b => {
        b.addEventListener('click', () => setMode(b.dataset.op));
        b.addEventListener('keydown', e => {
            if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
                e.preventDefault();
                const idx = elSegBtns.indexOf(b);
                const next = elSegBtns[(idx + 1) % elSegBtns.length];
                next.focus();
                setMode(next.dataset.op);
            }
        });
    });

    if (elClear) {
        elClear.addEventListener('click', clearAll);
    }

    if (elReadout) {
        elReadout.addEventListener('click', e => {
            if (e.target.classList.contains('switch-cta')) {
                setMode(state.altMode || (state.mode === 'AND' ? 'OR' : 'AND'));
            }
        });
    }

    async function refresh() {
        state.loading = true;
        state.error = null;
        renderList();
        try {
            state.labels = await _fetchLabels(false);
            state.loading = false;
            // Drop selections for labels that no longer exist (Fleet
            // deletion / 7-day reap), and publish the pruned set back to
            // the shared scope so the rail/URL/API do not keep a ghost label.
            const live = new Set(state.labels.map(l => l.name));
            const beforePrune = state.selected.size;
            Array.from(state.selected).forEach(n => {
                if (!live.has(n)) state.selected.delete(n);
            });
            if (state.selected.size !== beforePrune) {
                SessionLabelScope.set({
                    labels: Array.from(state.selected),
                    label_op: state.mode,
                });
            }
        } catch (e) {
            state.loading = false;
            state.error = 'Memgraph is unreachable. Retry shortly.';
        }
        renderAll();
        refreshCount();
    }

    // Subscribe to cross-view scope changes. When another widget
    // (or the active-scope banner's "Clear" button) mutates the
    // session scope, mirror the change here without re-broadcasting.
    const _unsub = SessionLabelScope.subscribe((scope) => {
        const newSelected = new Set(scope.labels || []);
        const newMode = scope.label_op || 'AND';
        // Skip if our state already matches — this widget is the source.
        const sameLabels =
            newSelected.size === state.selected.size &&
            Array.from(newSelected).every(n => state.selected.has(n));
        const sameMode = newMode === state.mode;
        if (sameLabels && sameMode) return;
        state.selected = newSelected;
        state.mode = newMode;
        state._suppressNextSessionWrite = true;
        commitChange();
    });

    const inst = {
        refresh,
        getScope,
        getElement: () => container,
        destroy: () => _unsub(),
    };
    _labelWidgetRegistry.set(container, inst);
    refresh();
    return inst;
}

// Backward-compat shim used by calculateBlastRadius and
// loadShadowITDetections — they still call readLabelFilter().
// The new signature accepts EITHER (selectEl, opEl) tuple (legacy)
// OR a single `.label-widget` container element. Resolve via the
// registry when given a container.
function readLabelFilter(elOrContainer, _opEl_unused) {
    // Legacy: passed a <select> element directly. Read selectedOptions.
    if (elOrContainer && elOrContainer.tagName === 'SELECT') {
        const names = Array.from(elOrContainer.selectedOptions)
            .map(o => o.value).filter(v => v);
        const opEl = _opEl_unused;
        return {
            labels: names.join(','),
            label_op: (opEl && opEl.value) ? opEl.value : 'AND',
        };
    }
    // New: passed the .label-widget container.
    if (elOrContainer && elOrContainer.classList &&
        elOrContainer.classList.contains('label-widget')) {
        const inst = _labelWidgetRegistry.get(elOrContainer);
        return inst
            ? inst.getScope()
            : { labels: '', label_op: 'AND' };
    }
    return { labels: '', label_op: 'AND' };
}

function loadLabels() {
    // Discovery + binding. Each `.label-widget` container becomes its
    // own widget instance bound to its parent view's data fetch.
    document.querySelectorAll('.label-widget').forEach(container => {
        if (_labelWidgetRegistry.has(container)) {
            _labelWidgetRegistry.get(container).refresh();
            return;
        }
        const view = container.dataset.view;
        createLabelWidget(container, {
            onChange: () => {
                if (view === 'blast') {
                    if (typeof calculateBlastRadius === 'function') {
                        calculateBlastRadius();
                    }
                } else if (view === 'shadow') {
                    if (typeof loadShadowITDetections === 'function') {
                        loadShadowITDetections();
                    }
                }
            },
        });
    });
}

function loadPlatforms() {
    fetch('/api/platforms')
        .then(response => {
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            return response.json();
        })
        .then(platforms => {
            const graphPlatformFilter = document.getElementById('platform-filter');
            const shadowPlatformFilter = document.getElementById('shadow-platform-filter-new');

            if (graphPlatformFilter) {
                while (graphPlatformFilter.options.length > 1) graphPlatformFilter.remove(1);
                platforms.forEach(platform => {
                    const option = document.createElement('option');
                    option.value = platform;
                    option.textContent = platform.charAt(0).toUpperCase() + platform.slice(1);
                    graphPlatformFilter.appendChild(option);
                });
            }

            if (shadowPlatformFilter) {
                shadowPlatformFilter.innerHTML = `<option value="all">All Platforms (${platforms.length})</option>`;
                platforms.forEach(platform => {
                    const option = document.createElement('option');
                    option.value = platform;
                    option.textContent = platform.charAt(0).toUpperCase() + platform.slice(1);
                    shadowPlatformFilter.appendChild(option);
                });
            }
            TeamPlatformScope.resync();
        })
        .catch(error => console.error('Error loading platforms:', error));
}

function updateBlastMetrics(data) {
    const metrics = data.metrics || {};
    const totals = (data.scope && data.scope.totals) || {};
    const setMetric = (id, value, denom, unit) => {
        const valueEl = document.getElementById(id);
        HOUND.countUp(valueEl, value);
        const sub = document.getElementById(id + '-sub');
        if (sub && denom !== undefined) {
            sub.textContent = `${value} of ${denom} ${unit}`;
        }
        const bar = document.getElementById(id + '-bar');
        if (bar) {
            const pct = denom ? Math.min(100, Math.round((value / denom) * 100)) : 0;
            // Start from 0 so the bar always animates, even on a re-select.
            bar.style.width = '0%';
            requestAnimationFrame(() => { bar.style.width = pct + '%'; });
        }
    };
    setMetric('metric-host-reach', metrics.host_reach || 0, totals.hosts, 'hosts impacted');
    setMetric('metric-user-impact', metrics.user_impact || 0, totals.users, 'users affected');
    // Lateral movement uses GLOBAL host count for normalization (cross-team danger).
    setMetric('metric-lateral-movement', metrics.lateral_movement || 0,
        totals.global_hosts || totals.hosts, '2nd-degree hosts');
    // Platform diversity caps at 3 conceptually (windows/darwin/linux).
    setMetric('metric-platform-diversity', metrics.platform_diversity || 0, 3, 'OS platforms');
}

// ---- Blast seed risk context + co-install spread + CSV export ----
// The metrics answer "how far does it reach"; this answers "what is the
// seed itself" (extension band, built-in/superuser flags, vendor, seen
// window) and "what else lives on those machines" (co-install overlap).
const _BLAST_BAND_CLASS = { critical: 'high', high: 'high', medium: 'medium', low: 'low' };

function updateBlastSeedContext(data) {
    const ctx = document.getElementById('blast-seed-context');
    const title = document.getElementById('blast-seed-title');
    const expBtn = document.getElementById('blast-export-csv-btn');
    if (!ctx || !title) return;
    const seed = data.seed || {};
    const chips = [];
    // Raw inner HTML; the append loop below adds the chip wrapper once.
    const chip = (html) => chips.push(html);

    title.textContent = seed.display_name || blastSeedLabel || seed.id || '—';

    if (seed.risk_band) {
        const cls = _BLAST_BAND_CLASS[String(seed.risk_band).toLowerCase()] || 'low';
        const score = seed.risk_score != null ? ` · ${Math.round(Number(seed.risk_score))}/100` : '';
        chip(`<span class="badge badge-${cls}">extension ${escapeHtml(String(seed.risk_band).toUpperCase())}</span>${escapeHtml(score)}`);
    }
    if (seed.builtin) chip('<span class="badge badge-medium">built-in</span>');
    if (seed.superuser) chip('<span class="badge badge-high">superuser</span>');
    if (seed.vendor) chip(`vendor ${escapeHtml(String(seed.vendor))}`);
    const first = _fmtSeen(seed.first_seen);
    const last = _fmtSeen(seed.last_seen);
    if (first || last) chip(`seen ${escapeHtml(first || '—')} → ${escapeHtml(last || '—')}`);

    const related = data.related_software || [];
    if (related.length) {
        // Ranked by co-install Jaccard (backend): name (shared hosts, similarity%).
        chip(`co-installed: ${related.slice(0, 3).map((r) => {
            const sim = r.jaccard != null ? `, ${Math.round(Number(r.jaccard) * 100)}%` : '';
            return `${escapeHtml(String(r.name))} (${Number(r.overlap) || 0}${sim})`;
        }).join(', ')}${related.length > 3 ? `, +${related.length - 3} more` : ''}`);
    }

    ctx.textContent = '';
    if (chips.length) {
        ctx.hidden = false;
        chips.forEach((c) => {
            const el = document.createElement('span');
            el.className = 'blast-seed-chip';
            el.innerHTML = c;
            ctx.appendChild(el);
        });
    } else {
        ctx.hidden = true;
    }
    if (expBtn) expBtn.disabled = false;
}

// Sectioned CSV: the payload mixes lists and scalars, so rows are
// (section, name, value) triples — machine-readable and Excel-friendly.
function exportBlastCsv() {
    const data = _blastLastData;
    if (!data || !data.metrics) {
        showStatus('Nothing to export — calculate a blast radius first.', true);
        return;
    }
    const seed = data.seed || {};
    const rows = [['section', 'name', 'value']];
    const push = (section, name, value) => rows.push([section, name, value]);
    push('seed', 'type', seed.type || '');
    push('seed', 'id', seed.id || '');
    push('seed', 'display_name', seed.display_name || blastSeedLabel || '');
    if (seed.risk_band) push('seed', 'risk_band', seed.risk_band);
    if (seed.risk_score != null) push('seed', 'risk_score', seed.risk_score);
    if (seed.builtin) push('seed', 'builtin', 'true');
    if (seed.superuser) push('seed', 'superuser', 'true');
    if (seed.vendor) push('seed', 'vendor', seed.vendor);
    if (seed.first_seen) push('seed', 'first_seen', seed.first_seen);
    if (seed.last_seen) push('seed', 'last_seen', seed.last_seen);
    Object.entries(data.metrics || {}).forEach(([k, v]) => {
        if (v == null || typeof v === 'object') return;
        push('metric', k, v);
    });
    Object.entries(data.scores || {}).forEach(([k, v]) => push('score', k, v));
    const details = data.details || {};
    (details.hosts || []).forEach((h) => push('detail', 'host', h));
    (details.users || []).forEach((u) => push('detail', 'user', u));
    (details.platforms || []).forEach((p) => push('detail', 'platform', p));
    (details.teams || []).forEach((t) => push('detail', 'team', t));
    (data.related_software || []).forEach((r) => {
        push('related_software', r.name, r.overlap);
        if (r.jaccard != null) push('related_software_jaccard', r.name, Math.round(Number(r.jaccard) * 100) / 100);
    });

    const csv = rows.map((r) => r.map(_csvCell).join(',')).join('\r\n');
    const blob = new Blob(['﻿' + csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const today = new Date().toISOString().slice(0, 10);
    const safeSeed = String(seed.id || 'entity').replace(/[^a-z0-9._-]+/gi, '_').slice(0, 60);
    a.href = url;
    a.download = `fleet-hound-blast-${safeSeed}-${today}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showStatus(`Exported blast radius for ${seed.id || 'entity'} (${rows.length - 1} rows)`);
}

// ========================================
// IMPACT CASCADE
// ========================================
// Replaces the abstract four-axis radar as the default diagram. It
// shows what was actually reached: seed → impacted hosts → impacted
// identities → platform arcs. The radar stays available because some
// analysts prefer the shape, but it is no longer the first thing a
// newcomer sees.
let _blastChartMode = 'cascade';
let _blastLastData = null;

function renderBlastDiagram(data) {
    // No-arg calls re-render the last payload (e.g. theme toggle).
    // Without this fallback they used to blank the cache and crash.
    data = data || _blastLastData || {};
    _blastLastData = data;
    const radar = document.getElementById('radar-chart');
    const cascade = document.getElementById('impact-cascade');
    if (!radar || !cascade) return;
    if (_blastChartMode === 'radar') {
        cascade.hidden = true;
        radar.hidden = false;
        drawRadarChart(data.scores || {});
    } else {
        radar.hidden = true;
        cascade.hidden = false;
        drawImpactCascade(data);
    }
}

function setBlastChartMode(mode) {
    _blastChartMode = mode === 'radar' ? 'radar' : 'cascade';
    document.querySelectorAll('.chart-switch-btn').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.chart === _blastChartMode);
        btn.setAttribute('aria-pressed', String(btn.dataset.chart === _blastChartMode));
    });
    if (_blastLastData && _isBlastViewActive()) renderBlastDiagram(_blastLastData);
}

function drawImpactCascade(data) {
    data = data || {};
    const host = document.getElementById('impact-cascade');
    if (!host) return;
    host.innerHTML = '';

    const details = data.details || {};
    const metrics = data.metrics || {};
    const seed = data.seed || {};
    const hosts = details.hosts || [];
    const users = details.users || [];
    const platforms = details.platforms || [];
    const seedName = (seed.display_name || metrics.display_name || metrics.name || blastSeedLabel || seed.id || data.id || 'Selected entity');
    const seedType = (seed.type || metrics.type || (String(seed.id || data.id || '').startsWith('user_') ? 'user' : 'software'));

    const rect = host.getBoundingClientRect();
    const w = Math.max(320, rect.width || 520);
    const h = Math.max(360, rect.height || 440);
    const cx = w / 2;
    const cy = h / 2;
    const reduce = HOUND.reduceMotion();

    const svg = d3.select(host).append('svg')
        .attr('viewBox', `0 0 ${w} ${h}`)
        .attr('preserveAspectRatio', 'xMidYMid meet')
        .attr('aria-hidden', 'true');

    const root = svg.append('g');
    const unit = Math.min(w, h);
    const r1 = unit * 0.24;
    const r2 = unit * 0.39;
    // 0.44, not 0.47: the platform captions orbit outside r3+10, and at
    // 0.47 their text ran past the card edge on a 680px pane.
    const r3 = unit * 0.44;
    const hostColor = cssVar('--type-host');
    const userColor = cssVar('--type-user');

    // Ghost rings are always drawn, so an empty result still reads as
    // a diagram rather than a blank card.
    [r1, r2, r3].forEach((r, i) => {
        root.append('circle')
            .attr('cx', cx).attr('cy', cy).attr('r', r)
            .attr('fill', 'none')
            .attr('stroke', 'var(--border)')
            .attr('stroke-width', 1)
            .attr('stroke-dasharray', i === 2 ? '3 6' : '2 5')
            .attr('opacity', i === 2 ? 0.55 : 0.9);
    });

    // Ring captions, placed at the top of each ring.
    const caption = (r, text, color) => {
        root.append('text')
            .attr('x', cx)
            .attr('y', cy - r - 6)
            .attr('text-anchor', 'middle')
            .attr('class', 'cascade-ring-label')
            .attr('fill', color || 'var(--text-tertiary)')
            .text(text);
    };
    caption(r1, `HOSTS · ${HOUND.fmt.int(hosts.length)}`, cssVar('--text-tertiary'));
    caption(r2, `IDENTITIES · ${HOUND.fmt.int(users.length)}`, cssVar('--text-tertiary'));

    // Platform arcs: one segment per distinct platform. Never fake
    // proportions — segment count is the data.
    if (platforms.length) {
        const arcSpan = Math.PI / Math.max(2, platforms.length) * 0.9;
        const startBase = -Math.PI * 0.75;
        platforms.slice(0, 6).forEach((platform, i) => {
            const a0 = startBase + i * (Math.PI * 2 / Math.max(2, platforms.length));
            const a1 = a0 + arcSpan;
            const arc = d3.arc()
                .innerRadius(r3 + 4)
                .outerRadius(r3 + 10)
                .startAngle(a0)
                .endAngle(a1);
            root.append('path')
                .attr('transform', `translate(${cx},${cy})`)
                .attr('d', arc())
                .attr('fill', 'var(--accent)')
                .attr('opacity', 0.55);
            const mid = (a0 + a1) / 2;
            // d3.arc measures angles from 12 o'clock clockwise; the
            // trig caption has to use the same convention or the
            // platform name lands on the opposite side of the ring.
            // Sit just inside the arc: at r3+22 a left-side caption
            // ran off the card edge.
            const labelR = r3 - 14;
            root.append('text')
                .attr('x', cx + Math.sin(mid) * labelR)
                .attr('y', cy - Math.cos(mid) * labelR)
                .attr('text-anchor', 'middle')
                .attr('dominant-baseline', 'middle')
                .attr('class', 'cascade-ring-label')
                .attr('font-size', 7.5)
                .text(String(platform).toUpperCase());
        });
    }

    // Lateral halo: the API returns a count, not names, so show a
    // numeric halo rather than inventing nodes.
    const lateral = Number(metrics.lateral_movement || 0);
    if (lateral > 0) {
        const haloR = r3 + 26;
        root.append('circle')
            .attr('cx', cx).attr('cy', cy).attr('r', haloR)
            .attr('fill', 'none')
            .attr('stroke', 'var(--warning)')
            .attr('stroke-width', 1)
            .attr('stroke-dasharray', '1 7')
            .attr('opacity', 0.6);
        root.append('text')
            .attr('x', cx)
            // Inside the halo: below it, the dashed ring sat on the
            // card's bottom edge and the caption was clipped.
            .attr('y', cy + haloR - 10)
            .attr('text-anchor', 'middle')
            .attr('class', 'cascade-ring-label')
            .attr('fill', 'var(--warning)')
            .text(`+${HOUND.fmt.int(lateral)} reachable next`);
    }

    const hasReach = hosts.length || users.length || lateral;
    if (!hasReach) {
        root.append('text')
            .attr('x', cx).attr('y', cy + 74)
            .attr('text-anchor', 'middle')
            .attr('class', 'cascade-ring-label')
            .text('NO REACH IN THIS SCOPE');
    }

    // Seed.
    const seedGroup = root.append('g').attr('class', 'cascade-seed');
    seedGroup.append('circle')
        .attr('cx', cx).attr('cy', cy).attr('r', 30)
        .attr('fill', 'var(--accent-muted)')
        .attr('stroke', 'var(--accent)')
        .attr('stroke-width', 1.5);
    seedGroup.append('text')
        .attr('x', cx).attr('y', cy - 3)
        .attr('text-anchor', 'middle')
        .attr('class', 'cascade-center-type')
        .text(String(seedType).toUpperCase());
    seedGroup.append('text')
        .attr('x', cx).attr('y', cy + 15)
        .attr('text-anchor', 'middle')
        .attr('class', 'cascade-center-name')
        .text(seedName.length > 18 ? seedName.slice(0, 17) + '…' : seedName);

    // Spokes + nodes. Cap at 24 per ring so labels stay readable; the
    // remainder is reported as a +N chip.
    const CAP = 24;
    const spokeLayer = root.append('g');
    const nodeLayer = root.append('g');

    const drawRing = (items, radius, color, typeLabel, delayBase) => {
        const shown = items.slice(0, CAP);
        shown.forEach((name, i) => {
            const angle = (i / Math.max(1, shown.length)) * Math.PI * 2 - Math.PI / 2;
            const x = cx + Math.cos(angle) * radius;
            const y = cy + Math.sin(angle) * radius;

            const spoke = spokeLayer.append('line')
                .attr('x1', cx).attr('y1', cy).attr('x2', x).attr('y2', y)
                .attr('stroke', color)
                .attr('stroke-width', 1)
                .attr('opacity', 0.28);

            if (!reduce) {
                const len = Math.hypot(x - cx, y - cy);
                spoke.attr('stroke-dasharray', `${len} ${len}`)
                    .attr('stroke-dashoffset', len)
                    .transition().delay(delayBase).duration(420)
                    .attr('stroke-dashoffset', 0);
            }

            const g = nodeLayer.append('g')
                .attr('class', 'cascade-node')
                .attr('transform', `translate(${x},${y})`);
            g.append('circle')
                .attr('r', 3.5)
                .attr('fill', color)
                .attr('fill-opacity', 0.9)
                .attr('stroke', 'var(--bg-secondary)')
                .attr('stroke-width', 1);
            g.append('title').text(`${typeLabel}: ${name}`);

            if (!reduce) {
                g.style('opacity', 0);
                g.transition().delay(delayBase + i * 18).duration(240).style('opacity', 1);
            }
        });

        if (items.length > CAP) {
            // Bottom of the ring, not the top: the ring caption and
            // the platform arcs already live there.
            const angle = Math.PI / 2;
            nodeLayer.append('text')
                .attr('x', cx + Math.cos(angle) * (radius + 14))
                .attr('y', cy + Math.sin(angle) * (radius + 14))
                .attr('text-anchor', 'middle')
                .attr('class', 'cascade-ring-label')
                .text(`+${items.length - CAP}`);
        }
    };

    drawRing(hosts, r1, hostColor, 'Host', 120);
    drawRing(users, r2, userColor, 'Identity', 260);

    host.setAttribute('aria-label',
        `Impact cascade for ${seedName}: ${hosts.length} hosts, ${users.length} identities, ` +
        `${platforms.length} platforms, ${lateral} reachable next.`);
}

function updateBlastDetails(data) {
    const details = data.details;
    const metrics = data.metrics;
    const container = document.getElementById('blast-details-content');
    container.innerHTML = '';

    if (metrics.category || metrics.description) {
        const infoSection = document.createElement('div');
        infoSection.className = 'detail-section';
        infoSection.innerHTML = `<h4>Entity Info</h4>`;

        const infoContent = document.createElement('div');
        infoContent.className = 'info-block';

        if (metrics.category) {
            const cats = Array.isArray(metrics.category) ? metrics.category : [metrics.category];
            if (cats.length > 0) {
                infoContent.innerHTML += `
                <div style="margin-bottom: var(--space-2);">
                    <div class="info-label">Categories</div>
                    <div style="display: flex; flex-wrap: wrap; gap: var(--space-1); margin-top: var(--space-1);">
                        ${cats.map(cat => `<span class="tag">${escapeHtml(cat)}</span>`).join('')}
                    </div>
                </div>
            `;
            }
        }

        if (metrics.description) {
            infoContent.innerHTML += `
                <div>
                    <div class="info-label">Description</div>
                    <div style="font-size: var(--text-xs); margin-top: 2px; line-height: 1.4;">${escapeHtml(metrics.description)}</div>
                </div>
            `;
        }

        infoSection.appendChild(infoContent);
        container.appendChild(infoSection);
    }

    const addSection = (title, items) => {
        if (!items || items.length === 0) return;
        const section = document.createElement('div');
        section.className = 'detail-section';
        section.innerHTML = `<h4>${title} <span class="count-badge">${items.length}</span></h4>`;

        const list = document.createElement('div');
        list.className = 'detail-list';
        const displayItems = items.slice(0, 50);

        displayItems.forEach(item => {
            const el = document.createElement('div');
            el.className = 'detail-item';
            el.textContent = item;
            list.appendChild(el);
        });

        if (items.length > 50) {
            const more = document.createElement('div');
            more.className = 'detail-item';
            more.style.fontStyle = 'italic';
            more.style.color = 'var(--text-tertiary)';
            more.textContent = `...and ${items.length - 50} more`;
            list.appendChild(more);
        }

        section.appendChild(list);
        container.appendChild(section);
    };

    addSection('Impacted Teams', details.teams);
    addSection('Impacted Platforms', details.platforms);
    addSection('Impacted Hosts', details.hosts);
    addSection('Impacted Users', details.users);
}

function drawRadarChart(scores) {
    const container = d3.select("#radar-chart");
    container.selectAll("*").remove();

    const containerEl = document.getElementById('radar-chart');
    const fullWidth = containerEl.clientWidth;
    const maxSize = 720;
    const width = Math.min(fullWidth, maxSize);
    const height = Math.min(containerEl.clientHeight, maxSize);
    // Room for the axis captions: they sit outside the outer ring, so
    // a 60px margin clipped "User Impact" on a 700px-wide pane.
    const margin = 84;
    const radius = Math.min(width, height) / 2 - margin;
    if (!fullWidth || !height || radius <= 0) return;
    const labelRadius = radius + 18;

    const svg = container.append("svg")
        .attr("width", "100%")
        .attr("height", height)
        .attr("class", "radar-chart")
        .append("g")
        .attr("transform", `translate(${fullWidth / 2},${height / 2})`);

    const features = Object.keys(scores);
    const rScale = d3.scaleLinear().range([0, radius]).domain([0, 100]);
    const angleSlice = Math.PI * 2 / features.length;

    const levels = 5;
    for (let i = 0; i < levels; i++) {
        const levelFactor = radius * ((i + 1) / levels);
        svg.append("circle")
            .attr("r", levelFactor)
            .style("fill", "none")
            .style("stroke", "var(--border)")
            .style("stroke-opacity", "0.5");
    }

    for (let i = 0; i < levels; i++) {
        const levelFactor = radius * ((i + 1) / levels);
        svg.append("text")
            .attr("x", 4)
            .attr("y", -levelFactor)
            .attr("dy", "0.4em")
            .style("font-size", "10px")
            .attr("fill", "var(--text-tertiary)")
            .text(Math.round((i + 1) * 100 / levels));
    }

    const axis = svg.selectAll(".axis")
        .data(features)
        .enter()
        .append("g")
        .attr("class", "axis");

    axis.append("line")
        .attr("x1", 0).attr("y1", 0)
        .attr("x2", (d, i) => rScale(100) * Math.cos(angleSlice * i - Math.PI / 2))
        .attr("y2", (d, i) => rScale(100) * Math.sin(angleSlice * i - Math.PI / 2))
        .style("stroke", "var(--border)")
        .style("stroke-width", "1px");

    axis.append("text")
        .style("font-size", "11px")
        .attr("text-anchor", "middle")
        .attr("dy", "0.35em")
        .attr("x", (d, i) => labelRadius * Math.cos(angleSlice * i - Math.PI / 2))
        .attr("y", (d, i) => labelRadius * Math.sin(angleSlice * i - Math.PI / 2))
        .text(d => d)
        .style("fill", "var(--text-primary)")
        .style("font-weight", "600")
        // The axis line ends at the data vertex, which is inside a
        // wide label such as "Lateral Movement"; a page-coloured
        // halo keeps the caption readable where the line crosses it.
        .style("paint-order", "stroke")
        .style("stroke", "var(--bg-secondary)")
        .style("stroke-width", "4px")
        .style("stroke-linejoin", "round");

    const radarLine = d3.lineRadial()
        .curve(d3.curveLinearClosed)
        .radius(d => rScale(d.value))
        .angle((d, i) => i * angleSlice);

    const data = Object.keys(scores).map(key => ({ axis: key, value: scores[key] }));

    svg.append("path")
        .datum(data)
        .attr("d", radarLine)
        .style("fill", "var(--accent)")
        .style("fill-opacity", 0.15)
        .style("stroke", "var(--accent)")
        .style("stroke-width", 2);

    svg.selectAll(".radar-circle")
        .data(data)
        .enter()
        .append("circle")
        .attr("r", 4)
        .attr("cx", (d, i) => rScale(d.value) * Math.cos(angleSlice * i - Math.PI / 2))
        .attr("cy", (d, i) => rScale(d.value) * Math.sin(angleSlice * i - Math.PI / 2))
        .style("fill", "var(--accent)")
        .style("fill-opacity", 0.8)
        .append("title")
        .text(d => `${d.value}%`);

    // The filled polygon is appended after the axes and otherwise
    // paints straight through the captions at 100%. Raise the whole
    // axis group (its texts alone stay under a later sibling).
    axis.raise();
}

// ========================================
// SHADOW IT
// ========================================
let shadowITData = null;
// ========================================
// SHADOW IT — CSV export of currently-loaded detections
// ========================================
function _csvCell(value) {
    if (value === null || value === undefined) return '';
    let s = Array.isArray(value) ? value.join('; ') : String(value);
    // Neutralize spreadsheet formula injection (=, +, -, @) from host,
    // software and user names before RFC 4180 quoting.
    if (/^[=+\-@]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
}

function exportShadowDetectionsCsv() {
    if (!shadowITData || !Array.isArray(shadowITData.detections) || shadowITData.detections.length === 0) {
        showStatus('Nothing to export.', true);
        return;
    }
    // Honor any per-column filtering the user applied (filterShadowTable hides
    // rows). Rows are matched by detection id, not display-name text: two
    // detections can share a display name, and a table filter that hides every
    // row must export nothing rather than silently falling back to the full
    // unfiltered dataset.
    const tbody = document.getElementById('shadow-detections-tbody');
    const dataRows = tbody ? Array.from(tbody.querySelectorAll('tr[data-detection-id]')) : [];
    const visibleIds = new Set();
    dataRows.forEach((tr) => {
        if (tr.style.display !== 'none') visibleIds.add(tr.dataset.detectionId);
    });
    if (dataRows.length > 0 && visibleIds.size === 0) {
        showStatus('No rows match the current table filters.', true);
        return;
    }
    const rows = visibleIds.size > 0
        ? shadowITData.detections.filter(d => visibleIds.has(d.id))
        : shadowITData.detections;

    const headers = [
        'software_name', 'display_name', 'software_type', 'risk_level', 'category',
        'detection_type', 'host_count', 'user_count', 'version',
        'first_seen', 'last_seen', 'channels', 'vendor',
        'recommendation', 'affected_hosts', 'affected_users', 'platforms',
    ];
    const lines = [headers.join(',')];
    rows.forEach((d) => {
        lines.push([
            _csvCell(d.software_name),
            _csvCell(softwareTitle(d)),
            _csvCell(d.software_type),
            _csvCell(d.risk_level),
            _csvCell(d.category),
            _csvCell(d.detection_type),
            _csvCell(d.host_count),
            _csvCell((d.affected_users || []).length),
            _csvCell(d.version),
            _csvCell(d.first_seen),
            _csvCell(d.last_seen),
            _csvCell((d.channels || []).join(';')),
            _csvCell(d.vendor),
            _csvCell(d.recommendation),
            _csvCell(d.affected_hosts),
            _csvCell(d.affected_users),
            _csvCell(d.platforms),
        ].join(','));
    });
    const csv = lines.join('\r\n');
    // BOM so Excel detects UTF-8 correctly on first open.
    const blob = new Blob(['﻿' + csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const today = new Date().toISOString().slice(0, 10);
    a.href = url;
    a.download = `fleet-hound-shadow-it-${today}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showStatus(`Exported ${rows.length} detection${rows.length === 1 ? '' : 's'} to CSV`);
}

// Signal-first ordering for the detection list. The API returns rows grouped
// by type with the 600+ bulk outliers first, which buries the few findings
// that actually matter. Re-sort client-side so the strongest signal leads;
// Array.sort is stable, so the backend's intra-type order (e.g. outliers by
// host_count asc) is preserved within each rank. Presentation only — the
// payload, the API contract and the composition counts are untouched.
const _SHADOW_SIGNAL_RANK = {
    rare_next_to_bad: 0, // rare title co-resident with flagged software
    new_swarm: 1,        // mass first-seen burst on one host (recent activity)
    high_risk: 2,        // security-sensitive category
    builtin_account: 3,  // default/service accounts (hygiene)
    version_sprawl: 4,   // poor patch management (hygiene)
    outlier: 5,          // bulk rarity — the long tail
};
function _shadowSignalRank(d) {
    const r = _SHADOW_SIGNAL_RANK[d && d.detection_type];
    return r === undefined ? 6 : r;
}

async function loadShadowITDetections() {
    const teamFilter = document.getElementById('shadow-team-filter-new').value;

    if (!teamFilter) {
        // No scope = no numbers. Zero the composition too, otherwise
        // the ring keeps the last team's counts while the table says
        // "select a team".
        renderShadowComposition({ summary: {}, detections: [] });
        const tbody = document.getElementById('shadow-detections-tbody');
        tbody.innerHTML = `
            <tr><td colspan="8">
                <div class="empty-state">
                    <div class="empty-state-icon">&#8592;</div>
                    <div>Select a Team to view detections</div>
                </div>
            </td></tr>`;
        return;
    }

    const platformFilter = document.getElementById('shadow-platform-filter-new').value;
    const riskFilter = document.getElementById('shadow-risk-filter').value;
    const detectionTypeFilter = document.getElementById('shadow-detection-type-filter').value;
    const softwareTypeFilter = document.getElementById('shadow-software-type-filter').value;
    const hostCountFilter = document.getElementById('shadow-host-count-filter').value;
    const userCountFilter = document.getElementById('shadow-user-count-filter').value;
    const newWithinFilter = document.getElementById('shadow-new-filter').value;

    const shadowWidget = document.querySelector('.label-widget[data-view="shadow"]');
    const labelScope = readLabelFilter(shadowWidget);

    const params = new URLSearchParams({
        team: teamFilter, platform: platformFilter, risk: riskFilter,
        detection_type: detectionTypeFilter, software_type: softwareTypeFilter,
        host_count: hostCountFilter, user_count: userCountFilter
    });
    if (newWithinFilter && newWithinFilter !== 'all') {
        params.set('new_within_days', newWithinFilter);
    }
    if (labelScope.labels) {
        params.set('labels', labelScope.labels);
        params.set('label_op', labelScope.label_op);
    }

    try {
        const isLatest = beginRequest('shadow');
        const response = await fetch(`/api/shadow-it?${params}${_softwareScopeQuerySuffix()}`);
        const data = await response.json();
        if (!isLatest()) return;
        if (!response.ok || data.error) throw new Error(data.error || `HTTP ${response.status}`);
        if (Array.isArray(data.detections)) {
            data.detections.sort((a, b) => _shadowSignalRank(a) - _shadowSignalRank(b));
        }
        shadowITData = data;

        renderShadowComposition(data);
        renderShadowITTable(data.detections);
        filterShadowTable();
        const exportBtn = document.getElementById('shadow-export-csv-btn');
        if (exportBtn) exportBtn.disabled = !(data.detections && data.detections.length > 0);
    } catch (error) {
        console.error('Error loading Shadow IT detections:', error);
        window.shadowITLoaded = false;
        shadowITData = null;
        renderShadowComposition({ summary: {}, detections: [] });
        showEmptyState('Error loading detections. Please try again.');
        const exportBtn = document.getElementById('shadow-export-csv-btn');
        if (exportBtn) exportBtn.disabled = true;
    }
}

// ---- Shadow IT composition ----
// Severity ring + detection-mix ribbon. Counts come from the same
// payload as the table, so the diagram and the rows can never disagree.
const SHADOW_MIX = [
    { key: 'outlier', label: 'Outlier software', color: 'var(--accent)' },
    { key: 'high_risk', label: 'High-risk categories', color: 'var(--danger)' },
    { key: 'version_sprawl', label: 'Version sprawl', color: 'var(--caution)' },
    { key: 'rare_next_to_bad', label: 'Rare next to bad', color: 'var(--warning)' },
    { key: 'new_swarm', label: 'New-install swarms', color: 'var(--success)' },
    { key: 'shadow_ai', label: 'Shadow AI', color: 'var(--type-vendor)' },
    { key: 'builtin_account', label: 'Default accounts', color: 'var(--type-user)' },
];

// _filterShadowByType narrows the detection table to one detection type by
// driving the existing type filter, then reloading. Used by the mix-ribbon
// segments so the composition chart doubles as navigation.
function _filterShadowByType(type) {
    const sel = document.getElementById('shadow-detection-type-filter');
    if (sel) sel.value = type;
    if (typeof loadShadowITDetections === 'function') loadShadowITDetections();
}

function renderShadowComposition(data) {
    const summary = (data && data.summary) || {};
    const detections = (data && data.detections) || [];
    const total = Number(summary.total_detections || 0);
    const high = Number(summary.high_risk || 0);
    const medium = Number(summary.medium_risk || 0);
    const low = Number(summary.low_risk || 0);

    HOUND.countUp(document.getElementById('shadow-total-detections'), total);
    HOUND.countUp(document.getElementById('shadow-high-risk'), high);
    HOUND.countUp(document.getElementById('shadow-medium-risk'), medium);
    HOUND.countUp(document.getElementById('shadow-low-risk'), low);
    HOUND.countUp(document.getElementById('shadow-affected-hosts'), Number(summary.affected_hosts || 0));
    HOUND.countUp(document.getElementById('shadow-affected-users'), Number(summary.affected_users || 0));

    HOUND.donut(document.getElementById('shadow-sev-donut'), [
        { value: high, color: 'var(--danger)' },
        { value: medium, color: 'var(--warning)' },
        { value: low, color: 'var(--caution)' },
    ], total, `${total} detections: ${high} high, ${medium} medium, ${low} low`, { noLabel: true });

    // ---- detection-mix ribbon ----
    const known = new Set(SHADOW_MIX.map((m) => m.key));
    const segments = SHADOW_MIX.map((m) => ({
        ...m,
        count: detections.filter((d) => (d.detection_type || '') === m.key).length,
    }));
    const other = detections.filter((d) => !known.has(d.detection_type || '')).length;
    if (other) segments.push({ key: 'other', label: 'Other', color: 'var(--text-tertiary)', count: other });

    const bar = document.getElementById('shadow-mix-bar');
    const legend = document.getElementById('shadow-mix-legend');
    const totalEl = document.getElementById('shadow-mix-total');
    const shown = segments.reduce((acc, s) => acc + s.count, 0);

    if (totalEl) totalEl.textContent = shown ? `${HOUND.fmt.int(shown)} shown` : '';

    if (bar) {
        bar.innerHTML = '';
        if (!shown) {
            bar.setAttribute('aria-label', 'No detections in this scope');
        } else {
            bar.setAttribute('aria-label', segments
                .filter((s) => s.count)
                .map((s) => `${s.label}: ${s.count}`)
                .join(', '));
            segments.forEach((seg) => {
                if (!seg.count) return;
                const el = document.createElement('div');
                el.className = 'mix-seg';
                el.style.background = seg.color;
                // Known detection types become a filter shortcut; the catch-all
                // "other" bucket maps to no single type, so it stays inert.
                if (seg.key !== 'other') {
                    el.classList.add('mix-seg--clickable');
                    el.setAttribute('role', 'button');
                    el.setAttribute('tabindex', '0');
                    el.title = `Filter to ${seg.label} (${seg.count})`;
                    el.setAttribute('aria-label', `Filter detections to ${seg.label}: ${seg.count}`);
                    const filterTo = () => _filterShadowByType(seg.key);
                    el.addEventListener('click', filterTo);
                    el.addEventListener('keydown', (e) => {
                        if (e.key === 'Enter' || e.key === ' ' || e.key === 'Spacebar') {
                            e.preventDefault();
                            filterTo();
                        }
                    });
                }
                bar.appendChild(el);
                const pct = (seg.count / shown) * 100;
                requestAnimationFrame(() => { el.style.width = pct + '%'; });
            });
        }
    }

    if (legend) {
        legend.innerHTML = segments
            .filter((s) => s.count)
            .map((s) => {
                const clickable = s.key !== 'other';
                const cls = clickable ? 'mix-legend-item mix-legend-item--clickable' : 'mix-legend-item';
                const extra = clickable
                    ? ` data-key="${escapeHtml(s.key)}" role="button" tabindex="0"` +
                      ` title="Filter to ${escapeHtml(s.label)} (${s.count})"` +
                      ` aria-label="Filter detections to ${escapeHtml(s.label)}: ${s.count}"`
                    : '';
                return `
                <span class="${cls}"${extra}>
                    <span class="comp-swatch" style="background: ${s.color}"></span>
                    ${escapeHtml(s.label)} <strong>${HOUND.fmt.int(s.count)}</strong>
                </span>`;
            })
            .join('') || '<span class="mix-legend-item">No detections in this scope</span>';
        // Delegated filter shortcuts: the legend is a bigger, easier target
        // than a thin ribbon segment, so it doubles as navigation. Handler is
        // attached once per container (the innerHTML above only swaps children).
        if (!legend.dataset.delegated) {
            legend.dataset.delegated = '1';
            const act = (e) => {
                const item = e.target.closest('.mix-legend-item--clickable');
                if (item && item.dataset.key) _filterShadowByType(item.dataset.key);
            };
            legend.addEventListener('click', act);
            legend.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ' || e.key === 'Spacebar') { e.preventDefault(); act(e); }
            });
        }
    }
}

function softwareTitle(detection) {            return detection.display_name || detection.software_name || '';
}

async function authorizeSoftware(softwareName, displayName, onAuthorized) {
    const title = displayName || softwareName;
    if (!confirm(`Authorize "${title}"?\nIt will be whitelisted and excluded from future scans.`)) return;

    try {
        const response = await fetch('/api/authorize-software', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ software_name: softwareName })
        });
        const result = await response.json();
        if (response.ok) {
            closeDetectionDetails();
            loadShadowITDetections();
            showStatus(`${title} authorized`);
            // Optional post-success hook (the graph inspector uses it to drop
            // the Shadow-IT flag in place); Shadow IT callers pass nothing.
            if (onAuthorized) {
                try { onAuthorized(); } catch (e) { console.warn('authorize hook:', e); }
            }
        } else {
            alert('Error: ' + result.error);
        }
    } catch (error) {
        console.error('Error authorizing software:', error);
        alert('Error authorizing software');
    }
}

// Compact date for the graph's ISO seen timestamps
// ("2026-11-27T16:01:11.696301+00:00" → "2026-11-27").
function _fmtSeen(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toISOString().slice(0, 10);
}

// Muted sub-line under a detection name: first/last seen dates and the
// observation channels. '' when the detection carries no time dimension
// (e.g. built-in accounts).
function _shadowSeenLine(detection) {
    const first = _fmtSeen(detection.first_seen);
    if (!first) return '';
    const last = _fmtSeen(detection.last_seen);
    const parts = [`first ${first}`];
    if (last && last !== first) parts.push(`last ${last}`);
    const channels = (detection.channels || []).join(', ');
    if (channels) parts.push(channels);
    return `<div class="shadow-seen-line">${escapeHtml(parts.join(' · '))}</div>`;
}

function renderShadowITTable(detections) {
    const tbody = document.getElementById('shadow-detections-tbody');

    if (!detections || detections.length === 0) {
        tbody.innerHTML = `
            <tr><td colspan="8">
                <div class="empty-state">
                    <div class="empty-state-icon">&#10003;</div>
                    <div>No Shadow IT detections found</div>
                    <div class="empty-state-text">Your environment looks clean.</div>
                </div>
            </td></tr>`;
        return;
    }

    tbody.innerHTML = '';
    detections.forEach(detection => {
        const row = document.createElement('tr');
        row.onclick = () => showDetectionDetails(detection);
        // CSV export matches visible rows by detection id; keyboard users
        // open details with Enter/Space just like a click.
        if (detection.id) row.dataset.detectionId = detection.id;
        row.tabIndex = 0;
        row.setAttribute('aria-label', `Open details for ${softwareTitle(detection)}`);
        row.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ' || e.key === 'Spacebar') {
                e.preventDefault();
                showDetectionDetails(detection);
            }
        });
        // I4: prefer the persisted 4-band risk (low/medium/high/critical) and
        // the 0-100 score, coloured like the graph; fall back to the coarse
        // triage level for detections that name no software (accounts, swarms).
        const band = ['critical', 'high', 'medium', 'low'].includes(detection.risk_band) ? detection.risk_band : '';
        const riskClass = band || (['high', 'medium', 'low'].includes(detection.risk_level) ? detection.risk_level : 'low');
        const hasScore = band && detection.risk_score !== null && detection.risk_score !== undefined;
        const riskLabel = band ? band.toUpperCase() : (detection.risk_level || '').toUpperCase();
        const riskScoreTxt = hasScore ? ` &middot; ${Number(detection.risk_score)}` : '';
        row.innerHTML = `
            <td><strong>${escapeHtml(softwareTitle(detection))}</strong>${_shadowSeenLine(detection)}</td>
            <td class="text-sm" style="color: var(--text-secondary);">${escapeHtml(detection.software_type || 'Unknown')}</td>
            <td><span class="badge badge-${riskClass}" title="${escapeHtml(detection.risk_reason || '')}">${escapeHtml(riskLabel)}${riskScoreTxt}</span></td>
            <td><span class="detection-category">${escapeHtml(detection.category || '')}</span></td>
            <td class="text-sm">${escapeHtml((detection.detection_type || '').replace('_', ' ').toUpperCase())}</td>
            <td>${Number(detection.host_count) || 0}</td>
            <td>${(detection.affected_users || []).length}</td>
            <td class="text-sm">${escapeHtml(truncateText(detection.version, 30))}</td>
        `;
        tbody.appendChild(row);
    });
    filterShadowTable();
}

function filterShadowTable() {
    const table = document.getElementById("shadow-detections-table");
    if (!table) return;
    const tr = table.getElementsByTagName("tr");
    const inputs = document.getElementsByClassName("table-filter-input");

    for (let i = 2; i < tr.length; i++) {
        if (tr[i].cells.length < inputs.length) continue;
        let showRow = true;
        for (let j = 0; j < inputs.length; j++) {
            const filter = inputs[j].value.toUpperCase();
            if (filter === "") continue;
            // Numeric columns (hosts/users) have no filter box, so the
            // input's data-col is the real cell index.
            const col = inputs[j].dataset.col === undefined ? j : Number(inputs[j].dataset.col);
            const td = tr[i].getElementsByTagName("td")[col];
            if (td) {
                const txtValue = td.textContent || td.innerText;
                if (txtValue.toUpperCase().indexOf(filter) === -1) { showRow = false; break; }
            }
        }
        tr[i].style.display = showRow ? "" : "none";
    }
}

function showDetectionDetails(detection) {
    const modal = document.getElementById('detection-details-modal');
    const body = document.getElementById('detection-details-body');

    // Pillar D: findings deep-link into the graph. Builtin accounts are
    // users, everything else that names software links to it; swarm rows
    // carry the host's fleet_host_id, so they link to the host seed
    // (host_<id>) and the analyst lands on the machine the burst happened
    // on. Swarms without a fleet_host_id still get no jump.
    let graphId = '';
    if (detection.detection_type === 'new_swarm' && detection.host_fleet_id != null) {
        graphId = 'host_' + detection.host_fleet_id;
    } else if (detection.software_name && detection.detection_type === 'builtin_account') {
        graphId = 'user_' + detection.software_name;
    } else if (detection.software_name && detection.detection_type !== 'new_swarm') {
        graphId = 'software_' + detection.software_name;
    }

    const safeBand = ['critical', 'high', 'medium', 'low'].includes(detection.risk_band) ? detection.risk_band : '';
    const safeRiskClass = safeBand || (['high', 'medium', 'low'].includes(detection.risk_level) ? detection.risk_level : 'low');
    const safeRiskLabel = safeBand ? safeBand.toUpperCase() : (detection.risk_level || '').toUpperCase();
    const safeScoreTxt = safeBand && detection.risk_score !== null && detection.risk_score !== undefined ? ` &middot; ${Number(detection.risk_score)}` : '';
    // Default-account and swarm rows name a user/host, not software: the
    // whitelist endpoint matches software titles, so offering Authorize there
    // would silently whitelist a username or hostname instead.
    const canAuthorize = detection.detection_type !== 'builtin_account'
        && detection.detection_type !== 'new_swarm';
    const platforms = (detection.platforms || []).filter(Boolean).map(escapeHtml).join(', ');
    const hostsHtml = (detection.affected_hosts || []).map(h => `<div style="padding: 1px 0;">&#8226; ${escapeHtml(h)}</div>`).join('');
    const usersList = detection.affected_users || [];
    const usersHtml = usersList.length > 0
        ? usersList.map(u => `<div style="padding: 1px 0;">&#8226; ${escapeHtml(u)}</div>`).join('')
        : '<span style="color: var(--text-tertiary);">No user data</span>';

    body.innerHTML = `
        <div class="detail-row">
            <div class="detail-label">Software Name</div>
            <div class="detail-value"><strong>${escapeHtml(softwareTitle(detection))}</strong></div>
        </div>
        <div class="detail-row">
            <div class="detail-label">Risk Level</div>
            <div class="detail-value"><span class="badge badge-${safeRiskClass}">${escapeHtml(safeRiskLabel)}${safeScoreTxt}</span></div>
        </div>
        <div class="detail-row">
            <div class="detail-label">Risk Reason</div>
            <div class="detail-value risk-quote">${escapeHtml(detection.risk_reason || 'Reason not available')}</div>
        </div>
        <div class="detail-row">
            <div class="detail-label">Detection Category</div>
            <div class="detail-value">${escapeHtml(detection.category || '')}</div>
        </div>
        ${detection.db_category && detection.db_category.length > 0 ? `
        <div class="detail-row">
            <div class="detail-label">Wikidata Categories</div>
            <div class="detail-value" style="display: flex; flex-wrap: wrap; gap: var(--space-1); margin-top: var(--space-1);">
                ${detection.db_category.map(cat => `<span class="tag">${escapeHtml(cat)}</span>`).join('')}
            </div>
        </div>` : ''}
        ${detection.wikidata_description ? `
        <div class="detail-row">
            <div class="detail-label">Description</div>
            <div class="detail-value" style="font-size: var(--text-sm); color: var(--text-secondary); line-height: 1.5;">${escapeHtml(detection.wikidata_description)}</div>
        </div>` : ''}
        <div class="detail-row">
            <div class="detail-label">Detection Type</div>
            <div class="detail-value">${escapeHtml((detection.detection_type || '').replace('_', ' '))}</div>
        </div>
        ${detection.detection_type === 'shadow_ai' ? `
        <div class="detail-row">
            <div class="detail-label">AI Class / Data Flow</div>
            <div class="detail-value">${escapeHtml(detection.ai_subcategory || '—')} ·
                <span class="tag">${escapeHtml(detection.data_flow || '—')}</span></div>
        </div>` : ''}
        <div class="detail-row">
            <div class="detail-label">Version</div>
            <div class="detail-value">${escapeHtml(detection.version)}</div>
        </div>
        ${(detection.first_seen || detection.channels || detection.vendor) ? `
        <div class="detail-row">
            <div class="detail-label">First / Last Seen</div>
            <div class="detail-value">${escapeHtml((_fmtSeen(detection.first_seen) || '—') + ' → ' + (_fmtSeen(detection.last_seen) || '—'))}</div>
        </div>` : ''}
        ${graphId.startsWith('software_') ? `
        <div class="detail-row">
            <div class="detail-label">Adoption</div>
            <div class="detail-value" id="detection-adoption">Loading…</div>
        </div>` : ''}
        ${(detection.channels && detection.channels.length) ? `
        <div class="detail-row">
            <div class="detail-label">Channels</div>
            <div class="detail-value" style="display: flex; flex-wrap: wrap; gap: var(--space-1); margin-top: var(--space-1);">
                ${detection.channels.map(c => `<span class="tag">${escapeHtml(c)}</span>`).join('')}
            </div>
        </div>` : ''}
        ${detection.vendor ? `
        <div class="detail-row">
            <div class="detail-label">Vendor</div>
            <div class="detail-value">${escapeHtml(detection.vendor)}</div>
        </div>` : ''}
        <div class="detail-row">
            <div class="detail-label">Affected Hosts (${Number(detection.host_count) || 0})</div>
            <div class="detail-value scroll-y">${hostsHtml}</div>
        </div>
        <div class="detail-row">
            <div class="detail-label">Affected Users (${usersList.length})</div>
            <div class="detail-value scroll-y">${usersHtml}</div>
        </div>
        ${platforms ? `
        <div class="detail-row">
            <div class="detail-label">Platforms</div>
            <div class="detail-value">${platforms}</div>
        </div>` : ''}
        <div class="detail-row">
            <div class="detail-label">Details</div>
            <div class="detail-value">${escapeHtml(detection.details)}</div>
        </div>
        <div class="recommendation-box">
            <div class="rec-title">Recommendation</div>
            <div>${escapeHtml(detection.recommendation)}</div>
        </div>
        <div style="margin-top: var(--space-5); text-align: right;">
            ${graphId ? `<button class="btn btn-ghost" id="graph-jump-btn">View on graph →</button>` : ''}
            ${canAuthorize ? `<button class="btn btn-success" id="authorize-btn"${graphId ? ' style="margin-left: var(--space-2);"' : ''}>
                Authorize Software
            </button>
            <div style="font-size: var(--text-xs); color: var(--text-tertiary); margin-top: var(--space-1);">
                Whitelists this software from future alerts
            </div>` : ''}
        </div>
    `;

    // Attach the click handler programmatically so the software name is
    // never spliced into a JS string literal (no inline-handler injection).
    const authorizeBtn = body.querySelector('#authorize-btn');
    if (authorizeBtn) {
        authorizeBtn.onclick = () => authorizeSoftware(detection.software_name, softwareTitle(detection));
    }
    const graphJumpBtn = body.querySelector('#graph-jump-btn');
    if (graphJumpBtn) {
        graphJumpBtn.onclick = () => {
            modal.classList.remove('visible');
            if (typeof switchView === 'function') switchView('graph');
            setTimeout(() => _jumpToCorrelation(graphId), 60);
        };
    }
    if (graphId.startsWith('software_')) {
        _loadAdoptionSparkline(detection.software_name);
    }

    modal.classList.add('visible');
}

// A3's adoption sparkline: hosts carrying this title across evenly-sampled
// snapshots, drawn as a plain SVG line (no D3 needed for 24 points).
function _loadAdoptionSparkline(name) {
    const el = document.getElementById('detection-adoption');
    if (!el) return;
    _fetchJSONOrThrow(`/api/snapshots/adoption?name=${encodeURIComponent(name)}&points=24`)
        .then((data) => {
            if (!el.isConnected) return; // modal reopened for another detection
            _renderAdoptionSparkline(el, data);
        })
        .catch(() => {
            if (el.isConnected) el.textContent = 'Adoption history unavailable';
        });
}

function _renderAdoptionSparkline(el, data) {
    const pts = (data && data.points) || [];
    if (pts.length < 2) {
        el.textContent = 'Not enough snapshot history';
        return;
    }
    const maxV = Math.max(1, ...pts.map((p) => Number(p.hosts) || 0));
    const W = 240, H = 40, PAD = 3;
    const xs = (i) => PAD + (i * (W - 2 * PAD)) / (pts.length - 1);
    const ys = (v) => H - PAD - ((Number(v) || 0) * (H - 2 * PAD)) / maxV;
    const line = pts.map((p, i) => `${xs(i).toFixed(1)},${ys(p.hosts).toFixed(1)}`).join(' ');
    const first = Number(pts[0].hosts) || 0;
    const last = Number(pts[pts.length - 1].hosts) || 0;
    const delta = last - first;
    el.innerHTML = `
        <svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img"
             aria-label="Hosts carrying this software across ${pts.length} sampled snapshots">
            <polygon points="${xs(0).toFixed(1)},${H - PAD} ${line} ${xs(pts.length - 1).toFixed(1)},${H - PAD}"
                     fill="var(--accent-muted)" opacity="0.5"></polygon>
            <polyline points="${line}" fill="none" stroke="var(--accent)" stroke-width="1.5"></polyline>
            <circle cx="${xs(pts.length - 1).toFixed(1)}" cy="${ys(last).toFixed(1)}" r="2.5" fill="var(--accent)"></circle>
        </svg>
        <span style="margin-left: var(--space-2); font-size: var(--text-xs); color: var(--text-secondary);">
            ${first} → ${last} host${last === 1 ? '' : 's'} (${delta >= 0 ? '+' : ''}${delta}) ·
            ${data.sampled} of ${data.snapshots_total} snapshots
        </span>`;
}

function closeDetectionDetails(event) {
    document.getElementById('detection-details-modal').classList.remove('visible');
}

function showEmptyState(message) {
    const tbody = document.getElementById('shadow-detections-tbody');
    tbody.innerHTML = `
        <tr><td colspan="8">
            <div class="empty-state">
                <div class="empty-state-icon">!</div>
                <div>${escapeHtml(message)}</div>
            </div>
        </td></tr>`;
}

// ========================================
// UTILITIES
// ========================================
// Clipboard copy with an execCommand fallback for non-secure HTTP origins
// where navigator.clipboard is undefined (LAN dashboard deployments).
function copyTextToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
        return navigator.clipboard.writeText(text);
    }
    return new Promise((resolve, reject) => {
        try {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.style.position = 'fixed';
            ta.style.left = '-9999px';
            document.body.appendChild(ta);
            ta.select();
            const ok = document.execCommand && document.execCommand('copy');
            document.body.removeChild(ta);
            if (ok) resolve(); else reject(new Error('copy command refused'));
        } catch (e) { reject(e); }
    });
}

// Per-view request sequencing: a slow earlier response must not paint
// over a newer one. Usage: const isLatest = beginRequest('key');
// then bail out of the response handler when !isLatest().
const _reqSeq = {};
function beginRequest(key) {
    const n = (_reqSeq[key] = (_reqSeq[key] || 0) + 1);
    return () => _reqSeq[key] === n;
}

// Quotes must be escaped too: results land inside attr="..." values.
function escapeHtml(text) {
    if (text == null) return '';
    return String(text)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function truncateText(text, maxLength) {
    if (!text || text.length <= maxLength) return text || '';
    return text.substring(0, maxLength) + '...';
}

// ========================================
// TAB / NAV — accessible click + keyboard handling
// ========================================
function wireTabs() {
    const tabs = Array.from(document.querySelectorAll('[role="tab"][data-view]'));
    tabs.forEach((tab, idx) => {
        tab.addEventListener('click', () => switchView(tab.dataset.view));
        tab.addEventListener('keydown', (e) => {
            if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft' && e.key !== 'Home' && e.key !== 'End') return;
            e.preventDefault();
            let next;
            if (e.key === 'Home') next = tabs[0];
            else if (e.key === 'End') next = tabs[tabs.length - 1];
            else {
                const dir = e.key === 'ArrowRight' ? 1 : -1;
                next = tabs[(idx + dir + tabs.length) % tabs.length];
            }
            next.focus();
            switchView(next.dataset.view);
        });
    });
}

// ========================================
// SYNC METADATA PILL — total nodes + last health-check time
// ========================================
async function refreshTopbarMeta() {
    const pill = document.getElementById('topbar-meta');
    if (!pill) return;
    try {
        const r = await fetch('/api/meta');
        if (!r.ok) { pill.hidden = true; return; }
        const data = await r.json();
        if (!data || typeof data.hosts !== 'number') { pill.hidden = true; return; }
        pill.innerHTML = `
            <strong>${escapeHtml(Number(data.hosts).toLocaleString())}</strong> hosts ·
            <strong>${escapeHtml(Number(data.users).toLocaleString())}</strong> users ·
            <strong>${escapeHtml(Number(data.software).toLocaleString())}</strong> software`;
        pill.hidden = false;
    } catch (_e) {
        pill.hidden = true;
    }
}

// ========================================
// PATHFINDER + CLUSTERS + HOVER CORRELATION
// ========================================
const _reduceMotion = window.matchMedia
    ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
    : false;

const pathfinder = {
    active: false,
    pickedFrom: null,
    pickedTo: null,
};
let _pathfinderClickHandler = null;
let _clustersOn = false;

function _pathStatus(msg) {
    const el = document.getElementById('pathfinder-status');
    if (!el) return;
    if (!msg) { el.hidden = true; el.textContent = ''; return; }
    el.hidden = false;
    el.textContent = msg;
}

function togglePathfinder() {
    pathfinder.active = !pathfinder.active;
    pathfinder.pickedFrom = null;
    pathfinder.pickedTo = null;
    const btn = document.getElementById('pathfinder-toggle');
    if (btn) { btn.classList.toggle('active', pathfinder.active); btn.setAttribute('aria-pressed', String(pathfinder.active)); }
    if (pathfinder.active) {
        _pathStatus('Click two nodes to animate the shortest path (Esc to cancel)');
        _bindPathfinderClicks();
        _bindPathfinderEsc();
    } else {
        _pathStatus(null);
        _unbindPathfinderClicks();
        _unbindPathfinderEsc();
        _clearPathHighlights();
        d3.selectAll('#graph .node').classed('path-pick', false);
    }
}

function _bindPathfinderClicks() {
    _unbindPathfinderClicks();
    _pathfinderClickHandler = function (event, d) {
        if (!pathfinder.active || !d || !d.id) return;
        event.stopPropagation();
        event.preventDefault();
        // No pick yet → set first.
        if (!pathfinder.pickedFrom) {
            pathfinder.pickedFrom = d;
            d3.selectAll('#graph .node')
                .classed('path-pick', n => n.id === d.id);
            _pathStatus(`From: ${d.name} — pick destination (click again or Esc to cancel)`);
            return;
        }
        // Re-click same node → cancel selection.
        if (d.id === pathfinder.pickedFrom.id) {
            pathfinder.pickedFrom = null;
            pathfinder.pickedTo = null;
            d3.selectAll('#graph .node').classed('path-pick', false);
            _pathStatus('Click two nodes to animate the shortest path (Esc to cancel)');
            return;
        }
        // Different node → second pick → run pathfinder.
        if (!pathfinder.pickedTo) {
            pathfinder.pickedTo = d;
            _runPathfinder(pathfinder.pickedFrom, pathfinder.pickedTo);
        }
    };
    d3.selectAll('#graph .node').on('click.pathfinder', _pathfinderClickHandler);
}

function _unbindPathfinderClicks() {
    d3.selectAll('#graph .node').on('click.pathfinder', null);
    _pathfinderClickHandler = null;
}

let _pathfinderEscHandler = null;
function _bindPathfinderEsc() {
    _unbindPathfinderEsc();
    _pathfinderEscHandler = function (e) {
        if (e.key !== 'Escape' || !pathfinder.active) return;
        pathfinder.pickedFrom = null;
        pathfinder.pickedTo = null;
        d3.selectAll('#graph .node').classed('path-pick', false);
        _clearPathHighlights();
        _pathStatus('Click two nodes to animate the shortest path (Esc to cancel)');
    };
    document.addEventListener('keydown', _pathfinderEscHandler);
}

function _unbindPathfinderEsc() {
    if (_pathfinderEscHandler) {
        document.removeEventListener('keydown', _pathfinderEscHandler);
        _pathfinderEscHandler = null;
    }
}

async function _runPathfinder(a, b) {
    _pathStatus(`Querying path: ${a.name} → ${b.name}…`);
    try {
        const url = `/api/path?from=${encodeURIComponent(a.id)}&to=${encodeURIComponent(b.id)}&max_hops=4`;
        const r = await fetch(url);
        if (!r.ok) {
            const err = await r.json().catch(() => ({}));
            _pathStatus(err.message || err.error || `Path lookup failed (HTTP ${r.status})`);
            d3.selectAll('#graph .node').classed('path-pick', false);
            return;
        }
        const data = await r.json();
        if (!data.ordered_ids || data.ordered_ids.length < 2) {
            _pathStatus('No path between selected nodes');
            d3.selectAll('#graph .node').classed('path-pick', false);
            _clearPathHighlights();
            return;
        }
        _animatePath(data);
        _pathStatus(`Path: ${data.ordered_ids.length} nodes, ${data.links.length} edges`);
    } catch (e) {
        console.error('pathfinder error', e);
        _pathStatus('Path lookup failed');
    } finally {
        pathfinder.pickedFrom = null;
        pathfinder.pickedTo = null;
    }
}

// Top-layer pathfinder overlay — drawn as fresh elements ABOVE base
// links so the highlight is unaffected by base-link CSS lifecycle,
// theme-overrides, or cluster-mode renders. Tick handler keeps the
// overlay aligned with the moving simulation. See debug/pathfinder-broken.md.
function _animatePath(data, opts) {
    _clearPathHighlights();
    const orderedIds = (data.ordered_ids || []).slice();
    if (orderedIds.length < 2) return;
    const orderedSet = new Set(orderedIds);

    // Backdrop: dim everything off-path so the overlay reads clearly.
    // Relationship pair views with shared neighbours opt out: the shared
    // set IS the answer there, dimming it would hide the point.
    const noDim = !!(opts && opts.noDim);
    if (!noDim) {
        d3.selectAll('#graph .node').classed('dim', d => !orderedSet.has(d.id));
        d3.selectAll('#graph .node-label').classed('dim', d => !orderedSet.has(d.id));
        d3.selectAll('#graph .link').classed('dim', true);
    }
    // Mark ALL path nodes (including intermediate hops) with path-pick
    // so the entire chain glows red, not just the picked endpoints.
    d3.selectAll('#graph .node').classed('path-pick', d => orderedSet.has(d.id));

    // Resolve ordered_ids -> rendered node objects (carries .x/.y from sim).
    const nodeById = new Map();
    d3.selectAll('#graph .node').each(function (d) {
        if (d && d.id) nodeById.set(d.id, d);
    });
    const orderedNodes = orderedIds.map(id => nodeById.get(id)).filter(Boolean);
    if (orderedNodes.length < 2) {
        // Couldn't resolve at least two endpoints in current view; fall
        // back to status only — no overlay possible without coords.
        return;
    }

    const svg = d3.select('#graph svg');
    if (svg.empty()) return;
    // Insert overlay LAST so it sits on top of <g class="links"> and
    // <g class="nodes">. d3 append on the svg root achieves this.
    const overlay = svg.append('g').attr('class', 'path-overlay');

    // Edges between consecutive path nodes.
    const edges = [];
    for (let i = 0; i < orderedNodes.length - 1; i++) {
        edges.push({ a: orderedNodes[i], b: orderedNodes[i + 1] });
    }
    const edgeSel = overlay.selectAll('line.path-overlay-edge')
        .data(edges)
        .enter().append('line')
        .attr('class', 'path-overlay-edge');

    // Numeric hop badges on intermediate nodes (skip endpoints — they
    // already have the .path-pick glow + are visually anchored by the user's clicks).
    const intermediates = orderedNodes.slice(1, -1).map((n, idx) => ({ node: n, order: idx + 1 }));
    const badgeG = overlay.selectAll('g.path-overlay-hop-badge-g')
        .data(intermediates)
        .enter().append('g')
        .attr('class', 'path-overlay-hop-badge-g');
    badgeG.append('circle')
        .attr('class', 'path-overlay-hop-badge')
        .attr('r', 9);
    badgeG.append('text')
        .attr('class', 'path-overlay-hop-badge-text')
        .attr('dy', '0.35em')
        .text(d => String(d.order));

    const _positionOverlay = () => {
        edgeSel
            .attr('x1', d => d.a.x || 0)
            .attr('y1', d => d.a.y || 0)
            .attr('x2', d => d.b.x || 0)
            .attr('y2', d => d.b.y || 0);
        badgeG.attr('transform', d => {
            // Offset badge slightly up-right of the node so it doesn't
            // sit on top of the node label.
            const x = (d.node.x || 0) + 14;
            const y = (d.node.y || 0) - 14;
            return `translate(${x},${y})`;
        });
    };

    // Initial paint and ongoing tick alignment.
    _positionOverlay();
    if (typeof simulation !== 'undefined' && simulation) {
        simulation.on('tick.path-overlay', _positionOverlay);
    }
}

function _clearPathHighlights() {
    d3.selectAll('#graph .node').classed('dim', false).classed('path-pick', false);
    d3.selectAll('#graph .node-label').classed('dim', false);
    d3.selectAll('#graph .link').classed('dim', false).classed('path-edge', false);
    d3.selectAll('#graph .pulse-ring').remove();
    d3.select('#graph svg .path-overlay').remove();
    if (typeof simulation !== 'undefined' && simulation) {
        simulation.on('tick.path-overlay', null);
    }
}

// ---- Hover pulse ring ----
// The old depth-2 correlation fetch painted highlight-node/highlight-link
// over the whole two-hop neighbourhood — on a dense co-install graph that
// is the entire graph, so every edge glowed orange and nothing was
// explained. Hover highlighting now lives in renderGraph's own mouseenter
// handler, scoped to the hovered node's direct edges. All that is left
// here is the pulse-ring affordance.
function _wireHoverPulse() {
    d3.selectAll('#graph .node')
        .on('mouseenter.correlate', function (event, d) {
            if (pathfinder.active) return;
            _addPulseRing(d);
        })
        .on('mouseleave.correlate', function () {
            d3.selectAll('#graph .pulse-ring').remove();
        });
}

function _addPulseRing(d) {
    d3.selectAll('#graph .pulse-ring').remove();
    // Ring lives INSIDE the node's <g>, so it rides the node's transform:
    // a standalone circle pinned once at hover time drifted off the node
    // whenever the simulation (or zoom) moved it. pointer-events:none keeps
    // the radiating ring from enlarging the node's hover hit-region.
    const nodeG = d3.selectAll('#graph .node').filter(n => n.id === d.id);
    if (nodeG.empty()) return;
    nodeG.append('circle')
        .attr('class', 'pulse-ring')
        .attr('pointer-events', 'none')
        .attr('r', 12);
}

// ---- Cluster grouping ----
function toggleClusters() {
    _clustersOn = !_clustersOn;
    const btn = document.getElementById('clusters-toggle');
    if (btn) { btn.classList.toggle('active', _clustersOn); btn.setAttribute('aria-pressed', String(_clustersOn)); }
    if (!simulation || !currentData) return;
    if (_clustersOn) {
        _applyClusterForces();
    } else {
        _removeClusterForces();
    }
    // Groups land somewhere new; refit once the layout settles.
    _graphNeedsFit = true;
    simulation.alpha(0.6).restart();
}

function _clusterKey(node) {
    if (node.type === 'host') {
        return `team:${node.team_name || node.team_id || 'no-team'}`;
    }
    if (node.type === 'software') {
        const cat = Array.isArray(node.category) && node.category.length ? node.category[0] : 'uncategorized';
        return `cat:${cat}`;
    }
    return 'users';
}

// Display text for a _clusterKey(); the raw key stays the d3 data key.
function _clusterLabel(key) {
    if (key === 'users') return 'Users';
    const [kind, ...rest] = key.split(':');
    const name = rest.join(':');
    if (kind === 'team') return name === 'no-team' ? 'Hosts · No team' : `Hosts · ${name}`;
    if (kind === 'cat') return `Software · ${name === 'uncategorized' ? 'Uncategorized' : name}`;
    return key;
}

function _applyClusterForces() {
    // Group the nodes the simulation actually renders. The raw dataset
    // also holds nodes dropped by filterDisconnected, whose stale x/y
    // from an earlier layout drew hulls around empty space.
    const groups = new Map();
    simulation.nodes().forEach(n => {
        const k = _clusterKey(n);
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(n);
    });
    const groupKeys = Array.from(groups.keys());
    // One colour per team, assigned by sorted name so a team keeps its
    // colour across re-renders. Category, user and no-team hulls stay
    // on the neutral accent from app.css.
    const teamKeys = groupKeys.filter(k => k.startsWith('team:') && k !== 'team:no-team').sort();
    const teamColor = k => {
        const i = teamKeys.indexOf(k);
        return i < 0 ? null : `var(--team-${(i % 6) + 1})`;
    };
    const cols = Math.ceil(Math.sqrt(groupKeys.length || 1));
    const rows = Math.ceil((groupKeys.length || 1) / cols);
    const container = document.getElementById('graph');
    const w = container ? container.clientWidth : 1000;
    const h = container ? container.clientHeight : 700;
    // Size cells to the largest group, not the viewport: a 100-node
    // group packed by forceCollide needs far more room than a
    // viewport/3 cell, and undersized cells made neighbours overlap.
    // fitGraph() zooms to whatever extent this produces.
    // Packed area ~ sum of collision discs; 1.2 covers packing slack.
    const collide = simulation.force('collision');
    const collideR = collide ? collide.radius() : () => 20;
    const groupRadius = nodes => 1.2 * Math.sqrt(d3.sum(nodes, n => collideR(n) ** 2));
    const maxR = Math.max(1, ...Array.from(groups.values(), groupRadius));
    const cell = Math.max(200, 2 * maxR + 120);

    const centroids = new Map();
    groupKeys.forEach((k, idx) => {
        const cx = w / 2 + ((idx % cols) - (cols - 1) / 2) * cell;
        const cy = h / 2 + (Math.floor(idx / cols) - (rows - 1) / 2) * cell;
        centroids.set(k, { x: cx, y: cy });
    });

    simulation
        .force('clusterX', d3.forceX(d => (centroids.get(_clusterKey(d)) || { x: w / 2 }).x).strength(0.3))
        .force('clusterY', d3.forceY(d => (centroids.get(_clusterKey(d)) || { y: h / 2 }).y).strength(0.3));
    // Global repulsion at -320 spreads each group wider than its cell;
    // forceCollide alone keeps nodes from stacking.
    const chargeForce = simulation.force('charge');
    if (chargeForce) chargeForce.strength(-40);
    // Host-software links span groups and strength is per edge, so a
    // host with 100 installs out-pulls its cluster even at 0.03. Edges
    // still draw; they just stop shaping the layout while grouped.
    const linkForce = simulation.force('link');
    if (linkForce) linkForce.strength(0);

    // Hulls + labels — recomputed on tick but throttled to ~10fps so the
    // O(N + group_count * pts log pts) hull pass doesn't shadow the main
    // d3 simulation tick at 60fps. Reduced-motion: render hulls once,
    // skip subsequent recomputes to avoid jitter.
    // Hulls live inside the zoom root so they pan and zoom with the
    // nodes; on the bare <svg> they stayed in screen space and drifted
    // off their nodes after fitGraph() or any zoom.
    const root = d3.select('#graph svg .graph-root');
    root.selectAll('.cluster-hull-layer').remove();
    root.selectAll('.cluster-label-layer').remove();
    const hullLayer = root.insert('g', ':first-child').attr('class', 'cluster-hull-layer');
    const labelLayer = root.append('g').attr('class', 'cluster-label-layer');

    const _renderHulls = () => {
        const polygons = [];
        groups.forEach((nodes, key) => {
            const placed = nodes.filter(n => Number.isFinite(n.x) && Number.isFinite(n.y));
            if (!placed.length) return;
            // Ring each node with 8 points so the hull wraps the circles
            // instead of running through their centres, and so 1-2 node
            // groups still get an outline. collideR is radius + 8, so big
            // hub circles stay inside too.
            const pts = [];
            placed.forEach(n => {
                const pad = collideR(n) + 4;
                for (let i = 0; i < 8; i++) {
                    const a = (i / 8) * 2 * Math.PI;
                    pts.push([n.x + pad * Math.cos(a), n.y + pad * Math.sin(a)]);
                }
            });
            const hull = d3.polygonHull(pts);
            polygons.push({ key, hull, pts });
        });
        const sel = hullLayer.selectAll('path.cluster-hull').data(polygons.filter(p => p.hull), p => p.key);
        sel.exit().remove();
        sel.enter().append('path').attr('class', 'cluster-hull')
            .merge(sel)
            .style('fill', p => teamColor(p.key))
            .style('fill-opacity', p => (teamColor(p.key) ? 0.12 : null))
            .style('stroke', p => teamColor(p.key))
            .attr('d', p => 'M' + p.hull.map(c => c.join(',')).join('L') + 'Z');

        const lblSel = labelLayer.selectAll('text.cluster-label').data(polygons, p => p.key);
        lblSel.exit().remove();
        lblSel.enter().append('text').attr('class', 'cluster-label')
            .merge(lblSel)
            .attr('x', p => d3.mean(p.pts, c => c[0]))
            .style('fill', p => teamColor(p.key))
            .text(p => _clusterLabel(p.key));
        _sizeClusterLabels();
    };
    // Labels sit in the zoom root, so counter-scale them like node
    // labels: fitGraph() zooms a large layout out to ~0.4 and 11px
    // headings shrank to 4px.
    const _clusterZoomK = () => (_graphZoomTransform && _graphZoomTransform.k) || 1;
    const _sizeClusterLabels = () => {
        const k = _clusterZoomK();
        labelLayer.selectAll('text.cluster-label')
            // 16 screen px clears the top node's own label (r + 6/k up);
            // set here because fitGraph() zooms after the last tick.
            .attr('y', p => d3.min(p.pts, c => c[1]) - 16 / k)
            .style('font-size', `${12 / k}px`)
            .style('stroke-width', `${3 / k}px`);
    };
    if (_graphZoom) _graphZoom.on('zoom.cluster', _sizeClusterLabels);

    // Initial render so hulls are visible immediately.
    _renderHulls();

    if (_reduceMotion) {
        // Reduced-motion: don't re-render hulls during simulation, only on demand.
        simulation.on('tick.cluster', null);
    } else {
        let _lastHullTick = 0;
        const _hullThrottleMs = 100; // ~10fps
        simulation.on('tick.cluster', () => {
            const now = (typeof performance !== 'undefined' && performance.now)
                ? performance.now()
                : Date.now();
            if (now - _lastHullTick < _hullThrottleMs) return;
            _lastHullTick = now;
            _renderHulls();
        });
    }
}

function _removeClusterForces() {
    if (!simulation) return;
    simulation.force('clusterX', null);
    simulation.force('clusterY', null);
    simulation.on('tick.cluster', null);
    if (_graphZoom) _graphZoom.on('zoom.cluster', null);
    const linkForce = simulation.force('link');
    if (linkForce) linkForce.strength(0.2); // renderGraph's default
    const chargeForce = simulation.force('charge');
    if (chargeForce) chargeForce.strength(-320); // renderGraph's default
    const root = d3.select('#graph svg .graph-root');
    root.selectAll('.cluster-hull-layer').remove();
    root.selectAll('.cluster-label-layer').remove();
}

// Re-wire the hover pulse ring after every renderGraph(); patch the global.
// Rest args so every signature change (e.g. keepBuiltins) passes through.
const _origRenderGraph = renderGraph;
renderGraph = function (...args) {
    _origRenderGraph(...args);
    _wireHoverPulse();
    if (pathfinder.active) _bindPathfinderClicks();
    // simulation stays null on renderGraph's hidden-view early return
    // (_graphPending); the replay goes through this wrapper once it has size.
    if (_clustersOn && simulation) {
        _applyClusterForces();
        simulation.alpha(0.4).restart();
    }
};

// ========================================
// CHANGES TAB — snapshot diff
// ========================================
async function loadSnapshots() {
    try {
        // Full retention window: the timeline renders one bar per snapshot and
        // the track scrolls horizontally (overflow-x), so the Changes tab
        // follows whatever SNAPSHOT_RETAIN_DAYS keeps. The endpoint only caps
        // (at 500) when ?limit= is passed, so no param is how we get all of them.
        const r = await fetch('/api/snapshots');
        if (!r.ok) return [];
        return await r.json();
    } catch (_e) { return []; }
}

// ---- snapshot timeline ----
let _timelineSnaps = [];

function renderSnapshotTimeline(snaps) {
    const panel = document.getElementById('snapshot-timeline');
    const track = document.getElementById('timeline-track');
    const hint = document.getElementById('timeline-hint');
    if (!panel || !track) return;

    _timelineSnaps = (snaps || []).slice().reverse();  // oldest → newest
    if (!_timelineSnaps.length) {
        panel.hidden = true;
        return;
    }
    panel.hidden = false;
    if (hint) {
        hint.textContent = `${_timelineSnaps.length} snapshots · click a point to diff it against the next newer one`;
    }

    const totals = _timelineSnaps.map((s) =>
        Number(s.hosts || 0) + Number(s.users || 0) + Number(s.software || 0));
    const max = Math.max(1, ...totals);

    track.innerHTML = '';
    _timelineSnaps.forEach((s, i) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'timeline-bar';
        btn.dataset.index = String(i);
        btn.setAttribute('role', 'option');
        btn.setAttribute('aria-selected', 'false');
        btn.setAttribute('tabindex', i === _timelineSnaps.length - 1 ? '0' : '-1');
        btn.style.setProperty('--h', Math.round(18 + (totals[i] / max) * 82) + '%');
        const label = `${s.ts} — ${HOUND.fmt.int(s.hosts)} hosts, `
            + `${HOUND.fmt.int(s.users)} identities, ${HOUND.fmt.int(s.software)} software`;
        btn.title = label;
        btn.setAttribute('aria-label', label);
        track.appendChild(btn);
    });

    track.onclick = (event) => {
        const btn = event.target.closest('.timeline-bar');
        if (btn) _pickTimelineSnapshot(Number(btn.dataset.index));
    };

    track.onkeydown = (event) => {
        const btn = event.target.closest('.timeline-bar');
        if (!btn) return;
        const i = Number(btn.dataset.index);
        if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            _pickTimelineSnapshot(i);
            return;
        }
        const step = event.key === 'ArrowLeft' ? -1 : (event.key === 'ArrowRight' ? 1 : 0);
        if (!step) return;
        event.preventDefault();
        const next = track.children[Math.min(track.children.length - 1, Math.max(0, i + step))];
        if (!next) return;
        Array.from(track.children).forEach((el) => el.setAttribute('tabindex', '-1'));
        next.setAttribute('tabindex', '0');
        next.focus();
    };

    _syncTimelineSelection();
}

function _syncTimelineSelection(reveal) {
    const track = document.getElementById('timeline-track');
    if (!track) return;
    const from = _diffSelection.from;
    const to = _diffSelection.to;
    Array.from(track.children).forEach((el) => {
        const snap = _timelineSnaps[Number(el.dataset.index)];
        const slug = snap ? (snap.slug || snap.ts) : '';
        const isFrom = !!slug && slug === from;
        const isTo = !!slug && slug === to;
        el.classList.toggle('is-from', isFrom);
        el.classList.toggle('is-to', isTo);
        el.setAttribute('aria-selected', isFrom || isTo ? 'true' : 'false');
        // Picker/swap selections should bring the interval into view;
        // timeline clicks and arrow-key nav already scroll to the focused
        // bar, so they pass reveal=false and don't get re-centered.
        if (reveal && isFrom) {
            el.scrollIntoView({ block: 'nearest', inline: 'center' });
        }
    });
}

function _pickTimelineSnapshot(index) {
    if (!_timelineSnaps[index]) return;
    // Diff this snapshot against the next newer one. Clicking the
    // newest point has no "after", so it diffs the previous snapshot
    // into it — the interval ending at the click, never a self-diff.
    let older = _timelineSnaps[index];
    let newer = _timelineSnaps[index + 1];
    if (!newer) {
        newer = _timelineSnaps[index];
        older = _timelineSnaps[index - 1] || newer;
    }
    _diffSelection = { from: _snapKey(older), to: _snapKey(newer) };
    _renderPickerTrigger('from');
    _renderPickerTrigger('to');
    _syncTimelineSelection(false);
    runDiff();
}

// ---- snapshot picker (searchable popover) ----
// A native <select> holding 1,500+ raw ISO timestamps is unusable, so the
// From/To pickers are trigger buttons opening one shared popover: search
// (date, time, age, counts), quick presets, and day-grouped rows carrying
// each snapshot's delta against the previous run. _diffSelection {from,to}
// (slugs) is the single source of truth for the interval; the timeline,
// the swap button, and Compute diff all read from it.
let _snapList = [];                    // newest first; derived: dayLabel/hay/deltaHtml
let _diffSelection = { from: '', to: '' };
let _popRole = null;                   // 'from' | 'to' | null — open popover owner
let _popRows = [];                     // snapshots behind the rendered rows
let _diffAutoTimer = null;
const _SNAP_ROW_CAP = 150;             // platform convention: cap lists, push search

const _snapTimeFmt = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
const _snapDateFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' });
const _snapMonthFmt = new Intl.DateTimeFormat(undefined, { month: 'long' });
const _snapDayFmt = new Intl.DateTimeFormat(undefined, { weekday: 'short', month: 'short', day: 'numeric' });
const _snapDayFmtYear = new Intl.DateTimeFormat(undefined, { year: 'numeric', month: 'short', day: 'numeric' });

function _snapKey(s) { return s.slug || s.ts; }

function _snapDayLabel(iso) {
    const d = new Date(iso);
    const now = new Date();
    const startOf = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const dayDiff = Math.round((startOf(now) - startOf(d)) / 86400000);
    if (dayDiff === 0) return 'Today';
    if (dayDiff === 1) return 'Yesterday';
    return d.getFullYear() === now.getFullYear() ? _snapDayFmt.format(d) : _snapDayFmtYear.format(d);
}

// Compact counts for rows: "35 hosts · 126 users · 3.6k software".
function _snapCounts(s) {
    return HOUND.fmt.int(s.hosts) + ' hosts · ' + HOUND.fmt.int(s.users)
        + ' users · ' + HOUND.fmt.compact(s.software) + ' software';
}

// "Δ vs previous run" chip — neutral tone on purpose: added and removed
// are both findings here, neither is inherently good news.
function _snapDeltaHtml(s, older) {
    if (!older) return '';
    const parts = [];
    const dh = Number(s.hosts || 0) - Number(older.hosts || 0);
    const du = Number(s.users || 0) - Number(older.users || 0);
    const ds = Number(s.software || 0) - Number(older.software || 0);
    if (dh) parts.push((dh > 0 ? '+' : '') + dh + ' hosts');
    if (du) parts.push((du > 0 ? '+' : '') + du + ' users');
    if (ds) parts.push((ds > 0 ? '+' : '') + ds + ' software');
    if (!parts.length) return '';
    return '<span class="snap-pop-delta" title="vs the previous snapshot">Δ '
        + escapeHtml(parts.join(' · ')) + '</span>';
}

// Local calendar date, zero-padded. The haystack and the numeric-token
// date check must use the LOCAL date, not s.ts.slice(0, 10): an operator
// in UTC-5 looking at "Sun, Dec 13 23:54" (04:54Z on Dec 14) searches
// "dec 13", not the UTC date.
function _snapLocalDate(d) {
    const p = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
}

// Search haystack built from date fragments only — never the raw ts with
// microseconds or the slug, where a stray "14" inside fractional seconds
// would make "dec 14" match the wrong day. Local date forms ("Dec 14",
// "December") match what the rows display; counts keep their units so
// "3640 software" hits but "3640" alone doesn't match a random number.
function _snapHay(s) {
    const d = new Date(s.ts);
    return (_snapLocalDate(d) + ' ' + _snapDateFmt.format(d) + ' ' + _snapMonthFmt.format(d) + ' '
        + _snapDayLabel(s.ts) + ' ' + _snapTimeFmt.format(d) + ' '
        + HOUND.fmt.relativeTime(s.ts) + ' '
        + s.hosts + ' hosts ' + s.users + ' users ' + s.software + ' software ' + s.edges + ' edges'
        ).toLowerCase();
}

// Purely numeric tokens ("14", "3640") are ambiguous — they would match
// any clock time or count containing those digits, so "dec 14" would drag
// in every snapshot taken at 10:14. They only match in date context (the
// local ISO date) or count context ("3640 software"); everything else is
// a plain substring of the haystack.
const _SNAP_NUMERIC_TOKEN = /^\d+$/;

function _snapHayMatch(s, tokens) {
    const hay = s.hay;
    const dateLocal = _snapLocalDate(new Date(s.ts));
    return tokens.every((t) => {
        if (_SNAP_NUMERIC_TOKEN.test(t)) {
            if (dateLocal.indexOf(t) !== -1) return true;
            return ['hosts', 'users', 'software', 'edges'].some(
                (u) => hay.indexOf(' ' + t + ' ' + u) !== -1);
        }
        return hay.indexOf(t) !== -1;
    });
}

function _snapBySlug(slug) {
    for (let i = 0; i < _snapList.length; i++) {
        if (_snapKey(_snapList[i]) === slug) return _snapList[i];
    }
    return null;
}

// Quick presets: newest snapshot at or before the cutoff. Falls back to
// the oldest snapshot when the fleet's history is shorter than the span.
function _resolvePreset(kind) {
    if (!_snapList.length) return null;
    if (kind === 'latest') return _snapList[0];
    if (kind === 'oldest') return _snapList[_snapList.length - 1];
    const cutoff = Date.now() - (kind === '24h' ? 86400000 : 7 * 86400000);
    for (let i = 0; i < _snapList.length; i++) {
        if (new Date(_snapList[i].ts).getTime() <= cutoff) return _snapList[i];
    }
    return _snapList[_snapList.length - 1];
}

function _renderPickerTrigger(role) {
    const trigger = document.getElementById(role === 'from' ? 'diff-from-picker' : 'diff-to-picker');
    if (!trigger) return;
    const valueEl = trigger.querySelector('.snap-picker-value');
    if (!valueEl) return;
    const s = _snapBySlug(_diffSelection[role]);
    if (!s) {
        valueEl.innerHTML = '<span class="snap-picker-empty">'
            + (_snapList.length ? 'Not selected' : 'No snapshots yet') + '</span>';
        return;
    }
    const d = new Date(s.ts);
    const main = _snapDateFmt.format(d) + ', ' + _snapTimeFmt.format(d);
    const sub = HOUND.fmt.relativeTime(s.ts) + ' · ' + HOUND.fmt.int(s.hosts)
        + ' hosts · ' + HOUND.fmt.compact(s.software) + ' software';
    valueEl.innerHTML = '<span class="snap-picker-main">' + escapeHtml(main) + '</span>'
        + '<span class="snap-picker-sub">' + escapeHtml(sub) + '</span>';
}

function _ensurePopover() {
    let pop = document.getElementById('snap-popover');
    if (pop) return pop;
    pop = document.createElement('div');
    pop.id = 'snap-popover';
    pop.className = 'snap-popover';
    pop.hidden = true;
    pop.innerHTML =
        '<input type="search" class="snap-pop-search" aria-label="Filter snapshots" '
        + 'placeholder="Filter — date, time, age, counts…" autocomplete="off" spellcheck="false">'
        + '<div class="snap-pop-presets" role="group" aria-label="Quick picks">'
        + '<button type="button" class="snap-pop-preset" data-preset="latest">Latest</button>'
        + '<button type="button" class="snap-pop-preset" data-preset="24h">−24h</button>'
        + '<button type="button" class="snap-pop-preset" data-preset="7d">−7d</button>'
        + '<button type="button" class="snap-pop-preset" data-preset="oldest">Oldest</button>'
        + '</div>'
        + '<div class="snap-pop-meta" aria-live="polite"></div>'
        + '<div class="snap-pop-list" role="listbox" aria-label="Snapshots, newest first"></div>'
        + '<div class="snap-pop-foot" hidden></div>';
    document.body.appendChild(pop);
    return pop;
}

function _renderPopoverList() {
    const pop = document.getElementById('snap-popover');
    if (!pop) return;
    const list = pop.querySelector('.snap-pop-list');
    const meta = pop.querySelector('.snap-pop-meta');
    const foot = pop.querySelector('.snap-pop-foot');
    const query = (pop.querySelector('.snap-pop-search').value || '').trim().toLowerCase();
    const tokens = query.split(/\s+/).filter(Boolean);
    const matches = tokens.length
        ? _snapList.filter((s) => _snapHayMatch(s, tokens))
        : _snapList;
    _popRows = matches.slice(0, _SNAP_ROW_CAP);
    if (meta) {
        meta.textContent = tokens.length
            ? matches.length + ' of ' + _snapList.length + ' match'
            : _snapList.length + ' snapshots · newest first';
    }
    let html = '';
    let lastDay = null;
    _popRows.forEach((s, i) => {
        if (s.dayLabel !== lastDay) {
            html += '<div class="snap-pop-day" role="presentation">' + escapeHtml(s.dayLabel) + '</div>';
            lastDay = s.dayLabel;
        }
        const key = _snapKey(s);
        const isFrom = key === _diffSelection.from;
        const isTo = key === _diffSelection.to;
        const marks = (isFrom ? '<span class="snap-pop-mark is-from">FROM</span>' : '')
            + (isTo ? '<span class="snap-pop-mark is-to">TO</span>' : '');
        html += '<button type="button" role="option" aria-selected="' + (isFrom || isTo ? 'true' : 'false') + '"'
            + ' title="' + escapeHtml(s.ts) + '"'
            + ' class="snap-pop-row' + (isFrom ? ' is-from' : '') + (isTo ? ' is-to' : '') + '"'
            + ' data-index="' + i + '">'
            + '<span class="snap-pop-line1">'
            + '<span class="snap-pop-time">' + escapeHtml(_snapTimeFmt.format(new Date(s.ts))) + '</span>'
            + '<span class="snap-pop-age">' + escapeHtml(HOUND.fmt.relativeTime(s.ts)) + '</span>'
            + '<span class="snap-pop-marks">' + marks + '</span>'
            + '</span>'
            + '<span class="snap-pop-line2">'
            + '<span class="snap-pop-counts">' + escapeHtml(_snapCounts(s)) + '</span>'
            + s.deltaHtml
            + '</span>'
            + '</button>';
    });
    if (!matches.length) {
        html = '<div class="snap-pop-none">No snapshots match “' + escapeHtml(query) + '”.</div>';
    }
    list.innerHTML = html;
    if (foot) {
        foot.hidden = matches.length <= _popRows.length;
        foot.textContent = 'Showing ' + _popRows.length + ' of ' + matches.length
            + ' — keep typing to narrow down.';
    }
}

function _positionPopover(trigger) {
    const pop = document.getElementById('snap-popover');
    if (!pop) return;
    const r = trigger.getBoundingClientRect();
    const maxW = Math.max(240, window.innerWidth - 16);
    pop.style.width = Math.min(maxW, Math.max(300, Math.min(460, r.width + 60))) + 'px';
    // Content is rendered first so offsetHeight is final, then clamp into
    // the viewport (flip above the trigger when there's no room below).
    let left = r.left;
    let top = r.bottom + 6;
    const pw = pop.offsetWidth;
    const ph = pop.offsetHeight;
    if (left + pw > window.innerWidth - 8) left = Math.max(8, window.innerWidth - 8 - pw);
    if (top + ph > window.innerHeight - 8) {
        top = r.top - ph - 6;
        if (top < 8) top = Math.max(8, window.innerHeight - 8 - ph);
    }
    pop.style.left = left + 'px';
    pop.style.top = top + 'px';
}

function _openPicker(role) {
    const trigger = document.getElementById(role === 'from' ? 'diff-from-picker' : 'diff-to-picker');
    if (!trigger || trigger.disabled) return;
    if (_popRole && _popRole !== role) _closePicker(false);
    _popRole = role;
    const pop = _ensurePopover();
    pop.hidden = false;
    trigger.classList.add('is-open');
    trigger.setAttribute('aria-expanded', 'true');
    const search = pop.querySelector('.snap-pop-search');
    search.value = '';
    _renderPopoverList();
    _positionPopover(trigger);
    search.focus();
}

function _closePicker(refocusTrigger) {
    if (!_popRole) return;
    const role = _popRole;
    _popRole = null;
    _popRows = [];
    const trigger = document.getElementById(role === 'from' ? 'diff-from-picker' : 'diff-to-picker');
    const pop = document.getElementById('snap-popover');
    if (pop) pop.hidden = true;
    if (trigger) {
        trigger.classList.remove('is-open');
        trigger.setAttribute('aria-expanded', 'false');
        if (refocusTrigger) trigger.focus();
    }
}

function _togglePicker(role) {
    if (_popRole === role) { _closePicker(true); return; }
    _openPicker(role);
}

function _selectSnapshot(role, slug) {
    if (role !== 'from' && role !== 'to') return;
    _diffSelection[role] = slug;
    _renderPickerTrigger(role);
    _closePicker(true);
    _syncTimelineSelection(true);
    // Debounced so picking From then To quickly computes one diff, not two.
    clearTimeout(_diffAutoTimer);
    _diffAutoTimer = setTimeout(runDiff, 150);
}

function _swapDiffSelection() {
    const from = _diffSelection.from;
    _diffSelection = { from: _diffSelection.to, to: from };
    _renderPickerTrigger('from');
    _renderPickerTrigger('to');
    _syncTimelineSelection(true);
    runDiff();
}

function _wirePopoverEvents() {
    const pop = _ensurePopover();
    const search = pop.querySelector('.snap-pop-search');
    const presets = pop.querySelector('.snap-pop-presets');
    const list = pop.querySelector('.snap-pop-list');
    const popRows = () => Array.prototype.slice.call(list.querySelectorAll('.snap-pop-row'));

    search.addEventListener('input', _renderPopoverList);
    pop.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') { e.preventDefault(); _closePicker(true); }
    });
    search.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') { e.preventDefault(); _closePicker(true); return; }
        const rows = popRows();
        if (e.key === 'ArrowDown' && rows.length) { e.preventDefault(); rows[0].focus(); }
        else if (e.key === 'Enter' && rows.length) { e.preventDefault(); rows[0].click(); }
    });
    presets.addEventListener('click', (e) => {
        const btn = e.target.closest('.snap-pop-preset');
        if (!btn || !_popRole) return;
        const s = _resolvePreset(btn.dataset.preset);
        if (s) _selectSnapshot(_popRole, _snapKey(s));
    });
    list.addEventListener('click', (e) => {
        const row = e.target.closest('.snap-pop-row');
        if (!row || !_popRole) return;
        const s = _popRows[Number(row.dataset.index)];
        if (s) _selectSnapshot(_popRole, _snapKey(s));
    });
    list.addEventListener('keydown', (e) => {
        const rows = popRows();
        const i = rows.indexOf(document.activeElement);
        if (e.key === 'Escape') { e.preventDefault(); _closePicker(true); return; }
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault();
            const next = rows[Math.min(rows.length - 1, Math.max(0, i + (e.key === 'ArrowDown' ? 1 : -1)))];
            if (next) { next.focus(); next.scrollIntoView({ block: 'nearest' }); }
        } else if (e.key === 'Home' && rows.length) { e.preventDefault(); rows[0].focus(); }
        else if (e.key === 'End' && rows.length) { e.preventDefault(); rows[rows.length - 1].focus(); }
    });
    // Focus leaving the popover closes it — except transitions owned by the
    // trigger toggle (clicking an open trigger) or moves inside the popover
    // (selecting a row/preset), which must survive until the click fires.
    pop.addEventListener('focusout', (e) => {
        if (!_popRole) return;
        const rt = e.relatedTarget;
        if (rt && (pop.contains(rt) || (rt.closest && rt.closest('.snap-picker-trigger')))) return;
        _closePicker(false);
    });
    // Outside pointer-down closes (the trigger itself toggles via its own
    // click handler), and so does scrolling — the popover is fixed, so it
    // would drift away from its trigger otherwise.
    if (!pop.dataset.docWired) {
        pop.dataset.docWired = '1';
        document.addEventListener('pointerdown', (e) => {
            if (!_popRole) return;
            const p = document.getElementById('snap-popover');
            if (p && p.contains(e.target)) return;
            if (e.target.closest && e.target.closest('.snap-picker-trigger')) return;
            _closePicker(false);
        });
        window.addEventListener('scroll', (e) => {
            if (!_popRole) return;
            const p = document.getElementById('snap-popover');
            // Scrolling inside the picker's own list must not close it
            // (ArrowDown's scrollIntoView also fires a scroll event).
            if (p && e.target && (e.target === p || (e.target.nodeType && p.contains(e.target)))) return;
            _closePicker(false);
        }, true);
    }
}

function _populateSnapshotPickers(snaps) {
    const fromBtn = document.getElementById('diff-from-picker');
    const toBtn = document.getElementById('diff-to-picker');
    const swapBtn = document.getElementById('diff-swap-btn');
    if (!fromBtn || !toBtn) return;
    // The API returns newest first; sort defensively anyway so day
    // grouping, presets, and deltas never depend on server order.
    _snapList = (snaps || []).slice()
        .sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime());
    _snapList.forEach((s, i) => {
        s.dayLabel = _snapDayLabel(s.ts);
        s.deltaHtml = _snapDeltaHtml(s, _snapList[i + 1] || null);  // vs the previous (older) run
        s.hay = _snapHay(s);
    });
    const has = _snapList.length > 0;
    fromBtn.disabled = !has;
    toBtn.disabled = !has;
    if (swapBtn) swapBtn.disabled = _snapList.length < 2;
    if (!has) {
        _diffSelection = { from: '', to: '' };
        _renderPickerTrigger('from');
        _renderPickerTrigger('to');
        renderSnapshotTimeline(snaps);
        return;
    }
    // Default: previous → latest (the same interval the old selects picked).
    const second = _snapList[Math.min(1, _snapList.length - 1)];
    _diffSelection = { from: _snapKey(second), to: _snapKey(_snapList[0]) };
    _renderPickerTrigger('from');
    _renderPickerTrigger('to');
    if (!fromBtn.dataset.pickerWired) {
        fromBtn.dataset.pickerWired = '1';
        fromBtn.addEventListener('click', () => _togglePicker('from'));
        toBtn.addEventListener('click', () => _togglePicker('to'));
        if (swapBtn) swapBtn.addEventListener('click', _swapDiffSelection);
        _wirePopoverEvents();
    }
    renderSnapshotTimeline(_snapList);
    // The pickers already default to previous → latest, so show that
    // interval instead of an empty panel demanding a second click.
    // A single snapshot has no interval — never run a self-diff.
    if (_snapList.length > 1) runDiff();
}

async function runDiff() {
    const results = document.getElementById('changes-results');
    const bar = document.getElementById('changes-filter-bar');
    if (!results) return;
    const from = _diffSelection.from;
    const to = _diffSelection.to;
    if (!from || !to) {
        results.innerHTML = '<div class="changes-empty">Pick two snapshots first.</div>';
        if (bar) bar.hidden = true;
        _lastDiffData = null;
        return;
    }
    if (from === to) {
        results.innerHTML = '<div class="changes-empty">From and To are the same snapshot — pick two different points in the timeline.</div>';
        if (bar) bar.hidden = true;
        _lastDiffData = null;
        return;
    }
    results.innerHTML = '<div class="changes-empty">Computing diff…</div>';
    if (bar) bar.hidden = true;
    _lastDiffData = null;
    const isLatest = beginRequest('diff');
    try {
        const r = await fetch(`/api/diff?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
        if (!isLatest()) return;
        if (!r.ok) {
            results.innerHTML = `<div class="changes-empty">Diff failed (${r.status})</div>`;
            return;
        }
        const data = await r.json();
        if (!isLatest()) return;
        _renderDiff(data);
    } catch (e) {
        if (!isLatest()) return;
        console.error(e);
        results.innerHTML = '<div class="changes-empty">Diff request failed</div>';
    }
}

let _changesFilterDebounce = null;
function _wireChangesFilterUI() {
    const input = document.getElementById('changes-search-input');
    const clearBtn = document.getElementById('changes-search-clear');
    const cs = document.getElementById('changes-case-sensitive');
    const rx = document.getElementById('changes-regex-mode');
    const sd = document.getElementById('changes-search-drift-values');
    const bucketGroup = document.getElementById('changes-bucket-chips');
    const typeGroup = document.getElementById('changes-type-chips');
    if (!input || !bucketGroup || !typeGroup) return;

    input.addEventListener('input', () => {
        _changesFilter.text = input.value;
        clearTimeout(_changesFilterDebounce);
        _changesFilterDebounce = setTimeout(_applyChangesFilter, 120);
    });
    input.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            input.value = '';
            _changesFilter.text = '';
            _applyChangesFilter();
        }
    });
    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            _resetChangesFilter();
            _applyChangesFilter();
        });
    }
    if (cs) cs.addEventListener('change', () => {
        _changesFilter.caseSensitive = cs.checked;
        _applyChangesFilter();
    });
    if (rx) rx.addEventListener('change', () => {
        _changesFilter.regex = rx.checked;
        _applyChangesFilter();
    });
    if (sd) sd.addEventListener('change', () => {
        _changesFilter.searchDriftValues = sd.checked;
        _applyChangesFilter();
    });
    bucketGroup.addEventListener('click', (e) => {
        const chip = e.target.closest('.changes-chip[data-bucket]');
        if (!chip) return;
        const key = chip.getAttribute('data-bucket');
        _changesFilter.buckets[key] = !_changesFilter.buckets[key];
        chip.classList.toggle('active', _changesFilter.buckets[key]);
        chip.setAttribute('aria-pressed', String(_changesFilter.buckets[key]));
        _applyChangesFilter();
    });
    typeGroup.addEventListener('click', (e) => {
        const chip = e.target.closest('.changes-chip[data-type]');
        if (!chip) return;
        const key = chip.getAttribute('data-type');
        _changesFilter.types[key] = !_changesFilter.types[key];
        chip.classList.toggle('active', _changesFilter.types[key]);
        chip.setAttribute('aria-pressed', String(_changesFilter.types[key]));
        _applyChangesFilter();
    });
}

// Holds the most recent /api/diff payload so the filter UI can re-render
// without refetching. Reset whenever runDiff() fires a new fetch.
let _lastDiffData = null;
const _CHANGES_DEFAULT_CAP = 200;
const _changesFilter = {
    text: '',
    caseSensitive: false,
    regex: false,
    searchDriftValues: false,
    buckets: { added: true, removed: true, changed: true },
    types: { hosts: true, users: true, software: true, edges: true },
};

function _resetChangesFilter() {
    _changesFilter.text = '';
    _changesFilter.caseSensitive = false;
    _changesFilter.regex = false;
    _changesFilter.searchDriftValues = false;
    _changesFilter.buckets = { added: true, removed: true, changed: true };
    _changesFilter.types = { hosts: true, users: true, software: true, edges: true };
    const input = document.getElementById('changes-search-input');
    if (input) input.value = '';
    const cs = document.getElementById('changes-case-sensitive');
    if (cs) cs.checked = false;
    const rx = document.getElementById('changes-regex-mode');
    if (rx) rx.checked = false;
    const sd = document.getElementById('changes-search-drift-values');
    if (sd) sd.checked = false;
    document.querySelectorAll('#changes-bucket-chips .changes-chip').forEach(c => c.classList.add('active'));
    document.querySelectorAll('#changes-type-chips .changes-chip').forEach(c => c.classList.add('active'));
}

function _changesFilterIsActive() {
    if (_changesFilter.text.trim()) return true;
    if (!_changesFilter.buckets.added || !_changesFilter.buckets.removed || !_changesFilter.buckets.changed) return true;
    if (!_changesFilter.types.hosts || !_changesFilter.types.users
        || !_changesFilter.types.software || !_changesFilter.types.edges) return true;
    return false;
}

function _buildChangesMatcher() {
    const raw = _changesFilter.text.trim();
    if (!raw) return { ok: true, match: () => true, error: null };
    if (_changesFilter.regex) {
        try {
            const re = new RegExp(raw, _changesFilter.caseSensitive ? '' : 'i');
            return { ok: true, match: (s) => re.test(String(s)), error: null };
        } catch (e) {
            return { ok: false, match: () => false, error: e.message };
        }
    }
    const needle = _changesFilter.caseSensitive ? raw : raw.toLowerCase();
    const fn = _changesFilter.caseSensitive
        ? (s) => String(s).includes(needle)
        : (s) => String(s).toLowerCase().includes(needle);
    return { ok: true, match: fn, error: null };
}

function _highlight(text, matcher) {
    const raw = _changesFilter.text.trim();
    if (!raw) return escapeHtml(text);
    try {
        let re;
        if (_changesFilter.regex) {
            re = new RegExp(raw, _changesFilter.caseSensitive ? 'g' : 'gi');
        } else {
            const esc = raw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            re = new RegExp(esc, _changesFilter.caseSensitive ? 'g' : 'gi');
        }
        const str = String(text);
        let out = '';
        let last = 0;
        for (const m of str.matchAll(re)) {
            out += escapeHtml(str.slice(last, m.index));
            out += `<mark class="match-hit">${escapeHtml(m[0])}</mark>`;
            last = m.index + m[0].length;
            if (!m[0].length) break; // guard against zero-width regex
        }
        out += escapeHtml(str.slice(last));
        return out;
    } catch (_e) {
        return escapeHtml(text);
    }
}

// Totals for the interval, independent of the active filter. The
// sections below can be filtered down to nothing, so without this the
// page can look empty while 900 nodes actually changed.
function _changesDeltaRibbon(data) {
    const countBucket = (b) => {
        if (!b) return 0;
        return ['hosts', 'users', 'software']
            .reduce((acc, k) => acc + ((b[k] || []).length), 0)
            + (b.edges || []).length;
    };
    const added = countBucket(data.added);
    const removed = countBucket(data.removed);
    const changed = (data.changed || []).length;
    const total = added + removed + changed;
    const pct = (n) => (total ? (n / total) * 100 : 0);
    const seg = (n, color) => (n > 0
        ? `<div class="delta-ribbon-seg" data-width="${pct(n).toFixed(2)}" style="background: ${color}"></div>`
        : '');

    return `<div class="delta-ribbon" role="group"
                 aria-label="${added} added, ${removed} removed, ${changed} changed">
        <div class="delta-ribbon-cell added"><span>Added</span><strong>${HOUND.fmt.int(added)}</strong></div>
        <div class="delta-ribbon-cell removed"><span>Removed</span><strong>${HOUND.fmt.int(removed)}</strong></div>
        <div class="delta-ribbon-cell changed"><span>Property drift</span><strong>${HOUND.fmt.int(changed)}</strong></div>
        <div class="delta-ribbon-bar">${seg(added, 'var(--success)')}${seg(removed, 'var(--danger)')}${seg(changed, 'var(--warning)')}</div>
    </div>`;
}

let _animateDeltaRibbon = false;

function _renderDiff(data) {
    _lastDiffData = data || null;
    _resetChangesFilter();
    _animateDeltaRibbon = true;
    const bar = document.getElementById('changes-filter-bar');
    if (bar) bar.hidden = !_lastDiffData;
    _applyChangesFilter();
}

function _applyChangesFilter() {
    const results = document.getElementById('changes-results');
    if (!results) return;
    if (!_lastDiffData) {
        results.innerHTML = '<div class="changes-empty">Pick two snapshots and run diff.</div>';
        return;
    }
    const matcherInfo = _buildChangesMatcher();
    const summary = document.getElementById('changes-filter-summary');
    const data = _lastDiffData;
    const filterActive = _changesFilterIsActive();
    const cap = filterActive ? Infinity : _CHANGES_DEFAULT_CAP;

    const sections = [
        { key: 'added', label: 'Added', badge: 'badge-added' },
        { key: 'removed', label: 'Removed', badge: 'badge-removed' },
    ];
    let html = '';
    let totalShown = 0;
    let totalMatched = 0;

    sections.forEach(({ key, label, badge }) => {
        if (!_changesFilter.buckets[key]) return;
        const bucket = data[key] || {};
        let sectionMatched = 0;
        let sectionShown = 0;
        let sectionTotal = 0;
        let body = '';

        ['hosts', 'users', 'software'].forEach(k => {
            const items = bucket[k] || [];
            sectionTotal += items.length;
            if (!_changesFilter.types[k]) return;
            const filtered = matcherInfo.ok
                ? items.filter(id => matcherInfo.match(id))
                : [];
            if (!filtered.length) return;
            sectionMatched += filtered.length;
            const slice = filtered.slice(0, cap);
            sectionShown += slice.length;
            body += `<div style="padding:8px 14px;color:var(--text-tertiary);font-size:12px;text-transform:uppercase;letter-spacing:0.05em;">${k} (${filtered.length}${filtered.length !== items.length ? ` of ${items.length}` : ''})</div>`;
            body += '<ul class="changes-list">';
            slice.forEach(id => {
                body += `<li>
                    <span class="id-badge">${_highlight(id, matcherInfo)}</span>
                    <span class="view-link" data-jump-id="${escapeHtml(id)}">View on graph →</span>
                </li>`;
            });
            if (filtered.length > slice.length) {
                body += `<li><span class="id-badge">… ${filtered.length - slice.length} more</span></li>`;
            }
            body += '</ul>';
        });

        if (_changesFilter.types.edges) {
            const edges = bucket.edges || [];
            sectionTotal += edges.length;
            const filteredEdges = matcherInfo.ok
                ? edges.filter(e => matcherInfo.match(e.label) || matcherInfo.match(e.from) || matcherInfo.match(e.to))
                : [];
            if (filteredEdges.length) {
                sectionMatched += filteredEdges.length;
                const slice = filteredEdges.slice(0, cap);
                sectionShown += slice.length;
                body += `<div style="padding:8px 14px;color:var(--text-tertiary);font-size:12px;text-transform:uppercase;letter-spacing:0.05em;">edges (${filteredEdges.length}${filteredEdges.length !== edges.length ? ` of ${edges.length}` : ''})</div>`;
                body += '<ul class="changes-list">';
                slice.forEach(e => {
                    body += `<li><span class="id-badge">${_highlight(e.label, matcherInfo)}: ${_highlight(e.from, matcherInfo)} → ${_highlight(e.to, matcherInfo)}</span></li>`;
                });
                if (filteredEdges.length > slice.length) {
                    body += `<li><span class="id-badge">… ${filteredEdges.length - slice.length} more</span></li>`;
                }
                body += '</ul>';
            }
        }

        html += `<section class="changes-section">
            <header>${label}
                <span class="badge ${badge}">${filterActive ? `${sectionMatched} of ${sectionTotal}` : `${sectionTotal}`} match${sectionMatched === 1 && filterActive ? '' : 'es'}</span>
            </header>`;
        if (sectionMatched === 0) {
            html += filterActive
                ? '<div class="changes-empty">No matches in this bucket.</div>'
                : '<div class="changes-empty">Nothing.</div>';
        } else {
            html += body;
        }
        html += '</section>';

        totalMatched += sectionMatched;
        totalShown += sectionShown;
    });

    if (_changesFilter.buckets.changed) {
        const changed = data.changed || [];
        let changedMatched = 0;
        let body = '';
        const filtered = matcherInfo.ok
            ? changed.filter(c => {
                const typeBucket = c.type === 'host' ? 'hosts'
                    : c.type === 'user' ? 'users'
                    : c.type === 'software' ? 'software'
                    : c.type === 'edge' ? 'edges' : null;
                if (typeBucket && !_changesFilter.types[typeBucket]) return false;
                if (matcherInfo.match(c.id)) return true;
                if (!_changesFilter.searchDriftValues) return false;
                const props = c.props_changed || {};
                for (const k of Object.keys(props)) {
                    if (matcherInfo.match(k)) return true;
                    const v = props[k] || {};
                    try {
                        if (matcherInfo.match(JSON.stringify(v.old))) return true;
                        if (matcherInfo.match(JSON.stringify(v.new))) return true;
                    } catch (_e) { /* skip */ }
                }
                return false;
            })
            : [];
        changedMatched = filtered.length;
        const slice = filtered.slice(0, cap);
        if (slice.length) {
            body += '<ul class="changes-list">';
            slice.forEach(c => {
                const propKeys = Object.keys(c.props_changed || {});
                const summaryStr = propKeys.slice(0, 3).map(k => {
                    const v = c.props_changed[k];
                    const fmt = (x) => x === undefined ? 'undefined' : JSON.stringify(x);
                    return `${_highlight(k, matcherInfo)}: ${_highlight(fmt(v.old), matcherInfo)} → ${_highlight(fmt(v.new), matcherInfo)}`;
                }).join(' · ');
                body += `<li>
                    <div>
                        <div class="id-badge">${_highlight(c.id, matcherInfo)}</div>
                        <div style="font-size:11px;color:var(--text-tertiary);margin-top:2px;">${summaryStr}</div>
                    </div>
                    <span class="view-link" data-jump-id="${escapeHtml(c.id)}">View on graph →</span>
                </li>`;
            });
            if (filtered.length > slice.length) {
                body += `<li><span class="id-badge">… ${filtered.length - slice.length} more</span></li>`;
            }
            body += '</ul>';
        }
        html += `<section class="changes-section">
            <header>Property drift
                <span class="badge badge-changed">${filterActive ? `${changedMatched} of ${changed.length}` : `${changed.length}`} nodes</span>
            </header>`;
        if (!changedMatched) {
            html += filterActive
                ? '<div class="changes-empty">No matches in property drift.</div>'
                : '<div class="changes-empty">No property drift detected.</div>';
        } else {
            html += body;
        }
        html += '</section>';
        totalMatched += changedMatched;
        totalShown += slice.length;
    }

    results.innerHTML = _changesDeltaRibbon(data) + html;

    // Grow the ribbon only for a freshly computed diff. A filter
    // keystroke re-renders the same numbers, so animating there would
    // flash the bar on every character typed.
    const ribbonSegs = results.querySelectorAll('.delta-ribbon-seg');
    if (_animateDeltaRibbon) {
        requestAnimationFrame(() => {
            ribbonSegs.forEach((el) => {
                el.style.width = (el.dataset.width || 0) + '%';
            });
        });
    } else {
        ribbonSegs.forEach((el) => {
            el.style.width = (el.dataset.width || 0) + '%';
        });
    }
    _animateDeltaRibbon = false;

    if (summary) {
        if (!matcherInfo.ok) {
            summary.innerHTML = `<span class="changes-filter-error">Regex error: ${escapeHtml(matcherInfo.error || '')}</span>`;
        } else if (filterActive) {
            summary.innerHTML = `Showing <strong>${totalShown}</strong> of <strong>${totalMatched}</strong> match${totalMatched === 1 ? '' : 'es'}.`;
        } else {
            summary.innerHTML = `No filter. Each list capped at <strong>${_CHANGES_DEFAULT_CAP}</strong> — type to search all.`;
        }
    }

    results.querySelectorAll('[data-jump-id]').forEach(el => {
        el.addEventListener('click', () => {
            const id = el.getAttribute('data-jump-id');
            if (typeof switchView === 'function') switchView('graph');
            setTimeout(() => _jumpToCorrelation(id), 60);
        });
    });
}

async function _jumpToCorrelation(typedId) {
    try {
        const r = await fetch(`/api/correlate?id=${encodeURIComponent(typedId)}&depth=1${_scopeQuerySuffix()}`);
        if (!r.ok) return;
        const data = await r.json();
        if (!data.nodes || !data.nodes.length) return;
        currentData = data;
        renderGraph(data);
        setTimeout(() => {
            d3.selectAll('#graph .node').classed('highlight-node', d => d.id === typedId);
        }, 80);
    } catch (_e) { /* swallow */ }
}

// ========================================
// ENRICHER STATUS PILL
// ========================================
async function refreshEnricherStatus() {
    const pill = document.getElementById('enricher-pill');
    if (!pill) return;
    try {
        const r = await fetch('/api/enricher/status');
        if (!r.ok) { pill.hidden = true; return; }
        const s = await r.json();
        pill.hidden = false;
        pill.classList.remove('is-running', 'is-error', 'is-disabled');
        if (!s.enabled) pill.classList.add('is-disabled');
        else if (s.last_error) pill.classList.add('is-error');
        else if (s.running) pill.classList.add('is-running');
        const text = document.getElementById('enricher-pill-text');
        if (text) {
            // Live DB counts, not the lifetime counter: the pill must never
            // claim more (or fewer) categorized items than the graph shows.
            const cat = s.categorized_live || 0;
            const cand = s.queue_candidates || 0;
            text.textContent = `${cat.toLocaleString()} categorized · ${cand.toLocaleString()} candidates`;
        }
        const setTxt = (id, v) => {
            const el = document.getElementById(id);
            if (el) el.textContent = (v || 0).toLocaleString();
        };
        document.getElementById('enricher-last-tick').textContent = s.last_tick_iso || '—';
        const totalEl = document.getElementById('enricher-total');
        if (totalEl) totalEl.textContent =
            `${(s.categorized_live || 0).toLocaleString()} / ${(s.software_total || 0).toLocaleString()}`;
        setTxt('enricher-ready', s.queue_ready);
        setTxt('enricher-queued', s.queue_cooldown);
        setTxt('enricher-system', s.queue_system_packages);
        setTxt('enricher-out-of-scope', s.queue_out_of_scope);
        setTxt('enricher-extensions', s.queue_extensions);
        setTxt('enricher-lifetime', s.items_categorized_total);
        // While a forced pass runs, the button says so (the 30s poll feeds
        // this; the click handler only manages its own transient states).
        const runBtn = document.getElementById('enricher-run-now-btn');
        if (runBtn && !runBtn.disabled) {
            runBtn.textContent = s.forced_active ? 'Rechecking…' : 'Run now';
        }
        const errRow = document.getElementById('enricher-error-row');
        const errSpan = document.getElementById('enricher-error');
        if (s.last_error) {
            errRow.hidden = false;
            errSpan.textContent = s.last_error;
        } else {
            errRow.hidden = true;
        }
        renderEnricherSourceHealth(s.source_health);
    } catch (_e) {
        pill.hidden = true;
    }
}

// V3 source health: a dead source must read as "down", never as missing data.
// The API derives status + age fresh per request; this just paints them.
const _ENRICHER_SOURCE_NAMES = {
    vscode_marketplace: 'VS Code Marketplace',
    homebrew_formula: 'Homebrew formula',
    homebrew_cask: 'Homebrew cask',
    winget: 'winget',
    wikipedia: 'Wikipedia',
};

function _formatSourceAge(seconds) {
    if (seconds === null || seconds === undefined) return 'never fetched';
    const s = Number(seconds);
    if (!Number.isFinite(s) || s < 0) return '';
    if (s < 90) return `${Math.round(s)}s ago`;
    if (s < 5400) return `${Math.round(s / 60)}m ago`;
    if (s < 172800) return `${Math.round(s / 3600)}h ago`;
    return `${Math.round(s / 86400)}d ago`;
}

function renderEnricherSourceHealth(sh) {
    const list = document.getElementById('enricher-sources-list');
    if (!list) return;
    list.innerHTML = '';
    if (!sh || typeof sh !== 'object') return;
    // Render in the canonical order the API reports (object key order is the
    // insertion order from SourceHealthView, which follows observedSources).
    Object.keys(sh).forEach((key) => {
        const info = sh[key] || {};
        const status = ['ok', 'degraded', 'down', 'unknown'].includes(info.status) ? info.status : 'unknown';
        const row = document.createElement('div');
        row.className = `enricher-source-row is-${status}`;
        const dot = document.createElement('span');
        dot.className = `enricher-source-dot is-${status}`;
        const name = document.createElement('span');
        name.className = 'enricher-source-name';
        name.textContent = _ENRICHER_SOURCE_NAMES[key] || key;
        const meta = document.createElement('span');
        meta.className = 'enricher-source-meta';
        if (status === 'down' || status === 'degraded') {
            meta.textContent = info.last_error ? String(info.last_error) : status;
            meta.title = meta.textContent;
        } else if (status === 'ok') {
            meta.textContent = _formatSourceAge(info.age_seconds);
        } else {
            meta.textContent = 'not seen yet';
        }
        row.appendChild(dot);
        row.appendChild(name);
        row.appendChild(meta);
        list.appendChild(row);
    });
}

function _wireEnricherUI() {
    const pill = document.getElementById('enricher-pill');
    const popover = document.getElementById('enricher-popover');
    const runBtn = document.getElementById('enricher-run-now-btn');
    if (!pill || !popover || !runBtn) return;
    pill.addEventListener('click', (e) => {
        e.stopPropagation();
        popover.hidden = !popover.hidden;
    });
    document.addEventListener('click', (e) => {
        if (popover.hidden) return;
        if (e.target === pill || pill.contains(e.target)) return;
        if (!popover.contains(e.target)) popover.hidden = true;
    });
    runBtn.addEventListener('click', async () => {
        runBtn.disabled = true;
        runBtn.textContent = 'Triggering…';
        try {
            const r = await fetch('/api/enricher/trigger', { method: 'POST' });
            if (r.status === 204) {
                // The worker wakes within ~1s and runs a forced pass (up to
                // 250 items, rechecking cooled-down misses); the status poll
                // flips the button to "Rechecking…" while it runs.
                runBtn.textContent = 'Recheck started';
                setTimeout(refreshEnricherStatus, 1500);
            } else if (r.status === 429) {
                const data = await r.json().catch(() => ({}));
                runBtn.textContent = data.retry_after_sec
                    ? `Cooldown — try in ${data.retry_after_sec}s`
                    : 'Cooldown — try later';
            } else {
                const data = await r.json().catch(() => ({}));
                runBtn.textContent = data.error ? `Failed: ${data.error}` : `Failed (${r.status})`;
            }
        } catch (_e) {
            runBtn.textContent = 'Failed';
        }
        setTimeout(() => {
            runBtn.disabled = false;
            refreshEnricherStatus();
        }, 4000);
    });
}

// ========================================
// EXTENSIONS VIEW
// ========================================
const _EXT_SIGNAL_GOOD = new Set([
    'browser-builtin', 'reputable-publisher', 'store-listed',
    'verified-developer', 'manifest-v3', 'crx-hash-verified',
    'install-popularity', 'store-rating', 'store-updated',
    'low-installs-reputable-publisher',
]);

function _extSignalClass(signal) {
    const code = signal.code || '';
    if (_EXT_SIGNAL_GOOD.has(code)) return 'good';
    const weight = Number(signal.weight) || 0;
    if (weight >= 25) return 'bad';
    if (weight > 0) return 'warn';
    if (weight < 0) return 'good';
    return '';
}

// ---- extension family configuration ----
// Browser Extensions and IDE Extensions share one controller. Each family
// owns its list view DOM ids and API base; the detail modal and per-host
// removal state are shared because only one modal can be open at a time.
const EXT_VIEWS = {
    browser: {
        family: 'browser',
        api: '/api/extensions',
        requestKey: 'extensions',
        title: 'Extensions',
        emptyTable: 'No browser extensions match the filters',
        emptyMatrix: 'No extensions match the current filters',
        ids: {
            search: 'ext-search-input', risk: 'ext-risk-filter', store: 'ext-store-filter',
            builtin: 'ext-include-builtin', refresh: 'ext-refresh-btn', worker: 'ext-worker-line',
            total: 'ext-total', hosts: 'ext-hosts', critical: 'ext-critical', high: 'ext-high',
            medium: 'ext-medium', low: 'ext-low', unassessed: 'ext-unassessed',
            matrix: 'ext-matrix', matrixHint: 'ext-matrix-hint', tbody: 'extensions-tbody',
        },
    },
    ide: {
        family: 'ide',
        api: '/api/ide-extensions',
        requestKey: 'ide-extensions',
        title: 'IDE Extensions',
        emptyTable: 'No IDE extensions match the filters',
        emptyMatrix: 'No IDE extensions match the current filters',
        ids: {
            search: 'ide-ext-search-input', risk: 'ide-ext-risk-filter', store: 'ide-ext-store-filter',
            builtin: null, refresh: 'ide-ext-refresh-btn', worker: 'ide-ext-worker-line',
            total: 'ide-ext-total', hosts: 'ide-ext-hosts', critical: 'ide-ext-critical',
            high: 'ide-ext-high', medium: 'ide-ext-medium', low: 'ide-ext-low',
            unassessed: 'ide-ext-unassessed', matrix: 'ide-ext-matrix', matrixHint: 'ide-ext-matrix-hint',
            tbody: 'ide-extensions-tbody',
        },
    },
};

function _extCfg(family) { return EXT_VIEWS[family] || EXT_VIEWS.browser; }

function _extBadge(band) {
    const safe = ['critical', 'high', 'medium', 'low'].includes(band) ? band : 'unassessed';
    return `<span class="badge badge-${safe}">${escapeHtml((band || 'unassessed').toUpperCase())}</span>`;
}

function loadExtensions() { return _loadExtensionFamily('browser'); }
function loadIDEExtensions() { return _loadExtensionFamily('ide'); }

async function _loadExtensionFamily(family) {
    const cfg = _extCfg(family);
    const ids = cfg.ids;
    const riskEl = document.getElementById(ids.risk);
    const storeEl = document.getElementById(ids.store);
    const searchEl = ids.search ? document.getElementById(ids.search) : null;
    const builtinEl = ids.builtin ? document.getElementById(ids.builtin) : null;
    const params = new URLSearchParams({
        risk: riskEl ? riskEl.value : 'all',
        store: storeEl ? storeEl.value : 'all',
        search: searchEl ? searchEl.value.trim() : '',
        include_builtin: builtinEl && builtinEl.checked ? '1' : '0',
    });

    try {
        const isLatest = beginRequest(cfg.requestKey);
        const resp = await fetch(`${cfg.api}?${params}`);
        const data = await resp.json();
        if (!isLatest()) return;
        if (!resp.ok) throw new Error(data.error || 'query failed');

        const summary = data.summary || {};
        HOUND.countUp(document.getElementById(ids.critical), Number(summary.critical ?? 0));
        HOUND.countUp(document.getElementById(ids.high), Number(summary.high ?? 0));
        HOUND.countUp(document.getElementById(ids.medium), Number(summary.medium ?? 0));
        HOUND.countUp(document.getElementById(ids.low), Number(summary.low ?? 0));
        HOUND.countUp(document.getElementById(ids.unassessed), Number(summary.unassessed ?? 0));
        HOUND.countUp(document.getElementById(ids.total), Number(summary.total ?? 0));
        HOUND.countUp(document.getElementById(ids.hosts), Number(summary.affected_hosts ?? 0));

        _renderExtensionWorkerLine(data.worker, ids.worker);
        _renderExtensionsTable(data.extensions || [], cfg);
        _renderExtensionMatrix(data.extensions || [], cfg);
    } catch (error) {
        console.error(`Error loading ${cfg.title}:`, error);
        if (cfg.family === 'ide') window._ideExtensionsLoaded = false;
        else window._extensionsLoaded = false;
        // Do not leave previous summary/matrix looking like this query's data.
        [ids.total, ids.hosts, ids.critical, ids.high, ids.medium, ids.low, ids.unassessed].forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.textContent = '—';
        });
        const matrix = document.getElementById(ids.matrix);
        if (matrix) matrix.innerHTML = '<div class="ext-matrix-label" style="padding:8px 0;">Unavailable</div>';
        const line = document.getElementById(ids.worker);
        if (line) line.textContent = 'Worker: unavailable';
        const tbody = document.getElementById(ids.tbody);
        if (tbody) {
            tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state"><div class="empty-state-icon">&#9888;</div><div>${escapeHtml(error.message || 'Failed to load extensions')}</div></div></td></tr>`;
        }
    }
}

// ---- prevalence × risk matrix ----
// Rows are risk bands, columns are host-count buckets. A cell is a
// count of extensions, not a score: "3 high-risk extensions are each on
// 5–9 hosts" is the fact an operator needs to prioritise a sweep.
const EXT_BANDS = [
    { key: 'critical', label: 'Critical', tone: 'var(--danger)' },
    { key: 'high', label: 'High', tone: 'var(--warning)' },
    { key: 'medium', label: 'Medium', tone: 'var(--caution)' },
    { key: 'low', label: 'Low', tone: 'var(--success)' },
    { key: 'unassessed', label: 'Unassessed', tone: 'var(--text-tertiary)' },
];

const EXT_PREVALENCE = [
    { key: 'one', label: '1 host', match: (n) => n === 1 },
    { key: 'few', label: '2–4 hosts', match: (n) => n >= 2 && n <= 4 },
    { key: 'some', label: '5–9 hosts', match: (n) => n >= 5 && n <= 9 },
    { key: 'many', label: '10+ hosts', match: (n) => n >= 10 },
];

function _renderExtensionMatrix(extensions, cfg) {
    const host = document.getElementById(cfg.ids.matrix);
    if (!host) return;
    host.innerHTML = '';

    if (!extensions.length) {
        host.innerHTML = `<div class="ext-matrix-label" style="padding:8px 0;">${escapeHtml(cfg.emptyMatrix)}</div>`;
        return;
    }

    const counts = new Map();
    let unknownHosts = 0;
    extensions.forEach((ext) => {
        const band = EXT_BANDS.some((b) => b.key === ext.risk_band) ? ext.risk_band : 'unassessed';
        const hosts = Number(ext.host_count || 0);
        const bucket = EXT_PREVALENCE.find((p) => p.match(hosts));
        if (!bucket) { unknownHosts += 1; return; }
        const key = `${band}:${bucket.key}`;
        counts.set(key, (counts.get(key) || 0) + 1);
    });

    const hintEl = document.getElementById(cfg.ids.matrixHint);
    if (hintEl) {
        hintEl.textContent = unknownHosts
            ? `How widely each risk band has spread · ${HOUND.fmt.int(unknownHosts)} with no host count omitted`
            : 'How widely each risk band has spread';
    }

    const max = Math.max(1, ...counts.values());

    // Header row.
    const head = document.createElement('div');
    head.className = 'ext-matrix-row';
    head.setAttribute('role', 'row');
    const riskHead = Object.assign(document.createElement('div'), { className: 'ext-matrix-headcell', textContent: 'Risk' });
    riskHead.setAttribute('role', 'columnheader');
    head.appendChild(riskHead);
    EXT_PREVALENCE.forEach((p) => {
        const cell = Object.assign(document.createElement('div'), {
            className: 'ext-matrix-headcell',
            textContent: p.label,
        });
        cell.setAttribute('role', 'columnheader');
        head.appendChild(cell);
    });
    host.appendChild(head);

    EXT_BANDS.forEach((band) => {
        const rowTotal = EXT_PREVALENCE.reduce(
            (acc, p) => acc + (counts.get(`${band.key}:${p.key}`) || 0), 0
        );
        if (!rowTotal) return;

        const row = document.createElement('div');
        row.className = 'ext-matrix-row';
        row.setAttribute('role', 'row');

        const label = document.createElement('div');
        label.className = 'ext-matrix-label';
        label.innerHTML = `<span class="comp-swatch" style="background: ${band.tone}"></span>${band.label}`
            + ` <span class="ext-cell-note">${HOUND.fmt.int(rowTotal)}</span>`;
        row.appendChild(label);

        EXT_PREVALENCE.forEach((p) => {
            const n = counts.get(`${band.key}:${p.key}`) || 0;
            const cell = document.createElement('div');
            cell.className = 'ext-cell' + (n ? ' has-value' : '');
            cell.setAttribute('role', 'cell');
            cell.setAttribute('aria-label', `${n} ${band.label} extensions on ${p.label}`);
            if (n) {
                cell.style.setProperty('--cell-tone', band.tone);
                cell.style.setProperty('--cell-alpha', String(Math.min(0.9, 0.14 + (n / max) * 0.7)));
                cell.textContent = HOUND.fmt.int(n);
            } else {
                cell.textContent = '·';
            }
            row.appendChild(cell);
        });

        host.appendChild(row);
    });
}

function _renderExtensionWorkerLine(worker, lineId) {
    const line = document.getElementById(lineId || 'ext-worker-line');
    if (!line) return;
    if (!worker) { line.textContent = 'Worker: unavailable'; return; }
    const state = worker.enabled ? (worker.running ? 'running' : 'idle') : 'disabled';
    const lastTick = worker.last_tick_iso
        || (worker.last_cycle && worker.last_cycle.tick_iso)
        || '';
    const tick = lastTick ? lastTick.replace('T', ' ').slice(0, 16) : 'never';
    const err = worker.last_error ? ` · last error: ${worker.last_error}` : '';
    const feeds = (worker.threat_feeds || []).map(f =>
        `${f.name} ${Number(f.entries || 0).toLocaleString()} IDs${f.error ? ` (${f.error})` : ''}`).join(', ');
    // Fill rates per store: a store whose numbers drop is a broken adapter.
    const cov = (worker.coverage || []).filter(c => c.total).map(c =>
        `${c.store} ${c.listed || 0}/${c.total} listed, ${c.with_users || 0}/${c.total} installs, ` +
        `${c.with_rating || 0}/${c.total} ratings` +
        (c.manifest_parsed ? `, ${c.manifest_parsed}/${c.total} manifests` : '') +
        (c.uninspected ? `, ${c.uninspected} uninspected` : '') + (c.feed_hits ? `, ${c.feed_hits} feed hits` : ''));
    line.textContent = `Worker: ${state} · last run ${tick}${err}` +
        (feeds ? ` · feeds: ${feeds}` : ' · feeds: none configured');
    line.title = cov.length ? `Enrichment coverage\n${cov.join('\n')}` : '';
}

function _renderExtensionsTable(extensions, cfg) {
    const tbody = document.getElementById(cfg.ids.tbody);
    if (!tbody) return;
    if (!extensions.length) {
        tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state"><div class="empty-state-icon">&#10003;</div><div>${escapeHtml(cfg.emptyTable)}</div></div></td></tr>`;
        return;
    }
    tbody.innerHTML = '';
    extensions.forEach(ext => {
        const row = document.createElement('tr');
        row.onclick = () => showExtensionDetail(ext.extension_key, cfg.family);
        // Keyboard parity with the click: rows open details on Enter/Space.
        row.tabIndex = 0;
        row.setAttribute('aria-label', `Open details for ${ext.display_name || ext.name || ext.extension_key}`);
        row.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ' || e.key === 'Spacebar') {
                e.preventDefault();
                showExtensionDetail(ext.extension_key, cfg.family);
            }
        });
        // Risk drivers first; trust signals (negative weights) fill the rest.
        const all = ext.risk_signals || [];
        const ordered = [...all.filter(s => Number(s.weight) > 0), ...all.filter(s => !(Number(s.weight) > 0))];
        const signals = ordered.slice(0, 4).map(s =>
            `<span class="extension-signal ${_extSignalClass(s)}">${escapeHtml(s.code)}${s.weight ? ` ${s.weight > 0 ? '+' : ''}${Number(s.weight)}` : ''}</span>`
        ).join(' ');
        const installs = ext.install_users == null ? '—' : Number(ext.install_users).toLocaleString();
        const publisher = ext.publisher || ext.vendor || '—';
        const storeCell = cfg.family === 'ide'
            ? `${escapeHtml(ext.store || '—')}${ext.extension_for ? `<div class="text-sm" style="color: var(--text-tertiary);">${escapeHtml(ext.extension_for)}</div>` : ''}`
            : escapeHtml(ext.store || '—');
        row.innerHTML = `
            <td><strong>${escapeHtml(ext.display_name || ext.name || ext.extension_key)}</strong>
                <div class="text-sm" style="color: var(--text-tertiary);">${escapeHtml(truncateText(ext.extension_id || '', 34))}</div></td>
            <td class="text-sm">${storeCell}</td>
            <td>${_extBadge(ext.risk_band)}${ext.risk_score != null ? ` <span class="text-sm text-secondary">${escapeHtml(String(ext.risk_score))}</span>` : ''}</td>
            <td class="text-sm">${escapeHtml(String(installs))}</td>
            <td>${escapeHtml(String(ext.host_count || 0))}</td>
            <td class="text-sm">${escapeHtml(truncateText(publisher, 28))}${ext.publisher_reputable ? ' <span class="extension-signal good">known</span>' : ''}</td>
            <td class="text-sm">${signals || '<span style="color: var(--text-tertiary);">—</span>'}</td>
        `;
        tbody.appendChild(row);
    });
}

async function showExtensionDetail(key, family) {
    if (!key) return;
    const cfg = _extCfg(family);
    const isDetailLatest = beginRequest('extDetail');
    const modal = document.getElementById('extension-details-modal');
    const body = document.getElementById('extension-details-body');
    try {
        const resp = await fetch(`${cfg.api}/detail?key=${encodeURIComponent(key)}`);
        const data = await resp.json();
        if (!isDetailLatest()) return;
        if (!resp.ok) throw new Error(data.error || 'not found');
        const ext = data.extension || {};
        const isIDE = cfg.family === 'ide' || ext.kind === 'ide_extension' || ['vscode', 'jetbrains', 'atom'].includes(String(ext.store || ''));
        document.getElementById('ext-modal-title').textContent = ext.display_name || ext.name || key;

        const signals = (ext.risk_signals || []).map(s => {
            const cls = _extSignalClass(s);
            return `<div class="signal-row">
                <span class="extension-signal ${cls}">${cls || 'info'}</span>
                <span class="signal-weight">${s.weight != null ? (s.weight > 0 ? `+${s.weight}` : s.weight) : '0'}</span>
                <strong>${escapeHtml(s.code)}</strong> — <span class="text-sm" style="color: var(--text-secondary);">${escapeHtml(s.detail || '')}</span>
            </div>`;
        }).join('') || '<p class="text-secondary">No signals recorded yet. Run "Refresh intel".</p>';

        const vulns = (ext.vulnerabilities || []).map(v =>
            `<div class="signal-row"><span class="extension-signal ${Number(v.cvss_score) >= 7 ? 'bad' : 'warn'}">${escapeHtml(v.cve || 'CVE')}</span>
             CVSS ${v.cvss_score != null ? escapeHtml(String(v.cvss_score)) : '?'} ${v.details ? `— ${escapeHtml(truncateText(v.details, 120))}` : ''}</div>`
        ).join('') || '<p class="text-secondary">No Fleet-reported vulnerabilities.</p>';

        const hosts = (data.hosts || []).map(h => `
            <tr>
                <td class="text-sm">${escapeHtml(h.hostname || '')}</td>
                <td class="text-sm">${escapeHtml(h.version || '')}</td>
                <td class="text-sm" style="color: var(--text-tertiary);">${escapeHtml(truncateText(h.installed_path || h.source || '', 60))}</td>
            </tr>`).join('');

        const identityMeta = isIDE
            ? `store <strong>${escapeHtml(ext.store || '—')}</strong> (${escapeHtml(ext.store_status || 'unknown')}) ·
               edition <strong>${escapeHtml(ext.extension_for || '—')}</strong> ·
               latest ${escapeHtml(ext.latest_version || '—')}`
            : `store <strong>${escapeHtml(ext.store || '—')}</strong> (${escapeHtml(ext.store_status || 'unknown')}) ·
               latest ${escapeHtml(ext.latest_version || '—')} · MV${escapeHtml(String(ext.manifest_version ?? '—'))}`;

        const capsHtml = isIDE
            ? ([
                ext.executes_code === true ? '<span class="extension-signal warn">executes code</span>' : '',
                ext.executes_code === false ? '<span class="extension-signal">declares no code execution</span>' : '',
                ext.extension_kind ? `<span class="extension-signal">${escapeHtml(ext.extension_kind)}</span>` : '',
                ...(ext.ide_categories || []).map(c => `<span class="extension-signal">${escapeHtml(c)}</span>`),
                ...(ext.ide_tags || []).filter(t => !(ext.ide_categories || []).includes(t)).map(t => `<span class="extension-signal">${escapeHtml(t)}</span>`),
            ].filter(Boolean).join(' ') || '<span class="text-secondary text-sm">no marketplace categories recorded</span>')
            : ((ext.permissions || []).map(p => `<span class="extension-signal">${escapeHtml(p)}</span>`).join(' ') || '<span class="text-secondary text-sm">no permissions recorded</span>') +
              ' ' + (ext.host_permissions || []).map(p => `<span class="extension-signal warn">${escapeHtml(p)}</span>`).join(' ');

        body.innerHTML = `
            <div class="detail-row">
                <div class="detail-label">Risk</div>
                <div class="detail-value">${_extBadge(ext.risk_band)} <strong style="margin-left:6px;">${ext.risk_score != null ? escapeHtml(String(ext.risk_score)) : 'unassessed'}</strong>
                    <span class="text-sm" style="color: var(--text-secondary); margin-left:8px;">
                        capability ${escapeHtml(String(ext.capability_score ?? '—'))} · trust ${escapeHtml(String(ext.trust_score ?? '—'))} · threat ${escapeHtml(String(ext.threat_score ?? '—'))} · exposure ${escapeHtml(String(ext.exposure_score ?? '—'))}
                    </span></div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Identity</div>
                <div class="detail-value text-sm">
                    key <code>${escapeHtml(ext.extension_key || key)}</code><br>
                    ${identityMeta}<br>
                    publisher <strong>${escapeHtml(ext.publisher || ext.vendor || '—')}</strong>${ext.publisher_reputable ? ' <span class="extension-signal good">known vendor</span>' : ''}
                    ${ext.install_users != null ? ` · ${Number(ext.install_users).toLocaleString()} installs` : ' · install count unavailable'}
                </div>
            </div>
            ${/^https:\/\//i.test(ext.store_url || '') ? `<div class="detail-row"><div class="detail-label">Store listing</div><div class="detail-value"><a href="${escapeHtml(ext.store_url)}" target="_blank" rel="noopener noreferrer" class="text-sm">${escapeHtml(ext.store_url)}</a></div></div>` : ''}
            ${_extReputationRow(ext)}
            <div class="detail-row">
                <div class="detail-label">Why this score</div>
                <div class="detail-value">${signals}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Capabilities</div>
                <div class="detail-value">${capsHtml}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Vulnerabilities</div>
                <div class="detail-value">${vulns}</div>
            </div>
            <div class="detail-row" style="border-bottom:none;">
                <div class="detail-label">Hosts (${data.host_count || 0})</div>
                <div class="detail-value" id="ext-hosts-cell">
                    <div style="max-height: 200px; overflow-y: auto;">
                        <table class="detections-table"><thead><tr><th>Host</th><th>Version</th><th>Path / source</th></tr></thead><tbody>${hosts || '<tr><td colspan="3" class="text-sm text-secondary">No hosts</td></tr>'}</tbody></table>
                    </div>
                </div>
            </div>
            <div style="margin-top: var(--space-5); text-align: right;">
                <button class="btn btn-ghost" id="ext-graph-jump-btn">View on graph →</button>
            </div>
        `;
        modal.classList.add('visible');
        // Deep-link into the graph, same as Shadow IT / OODA findings: the
        // extension is a Software node (software_<extension_key>), so the
        // analyst lands on its ego network from the risk detail.
        const extJumpBtn = body.querySelector('#ext-graph-jump-btn');
        if (extJumpBtn) {
            extJumpBtn.onclick = () => {
                modal.classList.remove('visible');
                if (typeof switchView === 'function') switchView('graph');
                setTimeout(() => _jumpToCorrelation('software_' + (ext.extension_key || key)), 60);
            };
        }
        // The plain host table above stays if the removal preflight fails.
        _extRemovalLoad(ext.extension_key || key, data.hosts || [], cfg.family);
    } catch (error) {
        if (!isDetailLatest()) return;
        showStatus(`Extension detail failed: ${error.message}`, true);
    }
}

function _extReputationRow(ext) {
    const link = u => /^https?:\/\//i.test(u || '')
        ? `<a href="${escapeHtml(u)}" target="_blank" rel="noopener noreferrer">${escapeHtml(truncateText(u, 48))}</a>` : '';
    const badges = [
        ext.store_featured ? '<span class="extension-signal good">featured</span>' : '',
        ext.established_publisher ? '<span class="extension-signal good">no history of violations</span>' : '',
        ext.developer_verified ? '<span class="extension-signal good">verified developer</span>' : '',
        ext.trader === true ? '<span class="extension-signal">EU trader</span>' : '',
        ext.trader === false ? '<span class="extension-signal">non-trader</span>' : '',
    ].filter(Boolean).join(' ');
    const parts = [
        ext.publisher_domain ? `publisher domain <code>${escapeHtml(ext.publisher_domain)}</code>` : '',
        ext.rating != null ? `rated <strong>${Number(ext.rating).toFixed(1)}</strong>/5${ext.rating_count != null ? ` (${Number(ext.rating_count).toLocaleString()} ratings)` : ''}` : '',
        ext.store_updated_at ? `updated ${escapeHtml(String(ext.store_updated_at).slice(0, 10))}` : '',
        ext.developer_email ? `email <a href="mailto:${escapeHtml(ext.developer_email)}">${escapeHtml(ext.developer_email)}</a>` : '',
        link(ext.developer_website) ? `website ${link(ext.developer_website)}` : '',
        ext.privacy_disclosure ? escapeHtml(ext.privacy_disclosure) : '',
        link(ext.privacy_policy_url) ? `privacy policy ${link(ext.privacy_policy_url)}` : '',
    ].filter(Boolean);
    if (!badges && !parts.length) return '';
    return `<div class="detail-row"><div class="detail-label">Reputation</div>
        <div class="detail-value text-sm">${badges}${badges && parts.length ? '<br>' : ''}${parts.join(' · ')}</div></div>`;
}

function closeExtensionDetails(event) {
    const modal = document.getElementById('extension-details-modal');
    if (event && event.target !== modal) return;
    modal.classList.remove('visible');
    _extRemovalStop();
}

// ---- extension removal (Fleet script per host) ----
// One state object for the open detail modal. `pre` is the last uninstall
// preflight reply; everything renders from it.
const _extRemoval = {
    key: null, family: 'browser', endpoint: '/api/extensions', seq: 0,
    pre: null, paths: {}, selected: new Set(), block: true,
    confirming: false, busy: false, timer: null, openOutput: new Set(), scripts: null,
};

const _EXT_JOB_LABEL = {
    queued: 'Queued', removed: 'Removed', not_found: 'Not found', failed: 'Failed', rejected: 'Rejected',
};
const _EXT_JOB_CLASS = { queued: 'warn', removed: 'good', not_found: '', failed: 'bad', rejected: 'bad' };
const _EXT_OS_LABEL = { macos: 'macOS', linux: 'Linux', windows: 'Windows' };

function _extRemovalStop() {
    if (_extRemoval.timer) clearInterval(_extRemoval.timer);
    _extRemoval.timer = null;
    _extRemoval.seq++;
    _extRemoval.key = null;
}

async function _extRemovalLoad(key, detailHosts, family) {
    const cfg = _extCfg(family);
    _extRemovalStop();
    const seq = _extRemoval.seq;
    Object.assign(_extRemoval, {
        key, family: cfg.family, endpoint: cfg.api, seq,
        pre: null, paths: {}, selected: new Set(), block: true,
        confirming: false, busy: false, openOutput: new Set(), scripts: null,
    });
    (detailHosts || []).forEach(h => { _extRemoval.paths[h.hostname] = h.installed_path || h.source || ''; });
    await _extRemovalRefresh(true);
}

// Re-reads the preflight. preselect=true ticks every eligible host, so the
// common case is one click on Remove plus one on Confirm.
async function _extRemovalRefresh(preselect) {
    const key = _extRemoval.key;
    const seq = _extRemoval.seq;
    if (!key) return;
    try {
        const resp = await fetch(`${_extRemoval.endpoint}/uninstall/preflight?key=${encodeURIComponent(key)}`);
        const data = await resp.json();
        if (_extRemoval.key !== key || _extRemoval.seq !== seq) return;
        if (!resp.ok) throw new Error(data.error || 'preflight failed');
        _extRemoval.pre = data;
        const eligible = (data.hosts || []).filter(h => h.eligible).map(h => h.fleet_host_id);
        if (preselect) {
            _extRemoval.selected = new Set(eligible.slice(0, data.max_hosts || 50));
        } else {
            _extRemoval.selected = new Set([..._extRemoval.selected].filter(id => eligible.includes(id)));
        }
        _extRemovalRender();
        _extRemovalPollIfPending();
    } catch (error) {
        console.error('Extension removal preflight failed:', error);
        // Re-render so a submit waiting on this refresh cannot stay stuck on
        // disabled "Sending…" when the internal state has already cleared.
        if (_extRemoval.pre && _extRemoval.key === key && _extRemoval.seq === seq) _extRemovalRender();
    }
}

function _extRemovalPollIfPending() {
    const pending = ((_extRemoval.pre || {}).hosts || []).some(h => h.job && h.job.status === 'queued');
    if (!pending) {
        if (_extRemoval.timer) clearInterval(_extRemoval.timer);
        _extRemoval.timer = null;
        return;
    }
    if (_extRemoval.timer) return;
    _extRemoval.timer = setInterval(async () => {
        const key = _extRemoval.key;
        const seq = _extRemoval.seq;
        const modal = document.getElementById('extension-details-modal');
        if (!key || !modal.classList.contains('visible')) { _extRemovalStop(); return; }
        try {
            const resp = await fetch(`${_extRemoval.endpoint}/uninstall/jobs?key=${encodeURIComponent(key)}`);
            const data = await resp.json();
            if (!resp.ok || _extRemoval.key !== key || _extRemoval.seq !== seq) return;
            const byHost = new Map((data.jobs || []).map(j => [j.fleet_host_id, j]));
            let finished = false;
            (_extRemoval.pre.hosts || []).forEach(h => {
                const job = byHost.get(h.fleet_host_id);
                if (!job) return;
                if (h.job && h.job.status === 'queued' && job.status !== 'queued') finished = true;
                h.job = job;
            });
            // A finished run changes eligibility: read the preflight again.
            if (finished) await _extRemovalRefresh(false);
            else _extRemovalRender();
        } catch (error) {
            console.error('Extension removal poll failed:', error);
        }
    }, 4000);
}

function _extJobCell(h) {
    const job = h.job;
    if (!job) {
        return h.eligible ? '<span class="text-sm" style="color: var(--text-tertiary);">—</span>'
            : `<span class="text-sm ext-remove-why">${escapeHtml(h.reason || 'Not available')}</span>`;
    }
    const preExt = (_extRemoval.pre || {}).extension || {};
    const store = String(preExt.store || '');
    const cls = _EXT_JOB_CLASS[job.status] || '';
    let label = _EXT_JOB_LABEL[job.status] || job.status;
    if (job.status === 'queued' && h.status === 'offline') label += ' · host offline';
    if (job.status === 'removed' && job.block_state === 'written') label += ' · reinstall blocked';
    const notes = [];
    if (job.detail) notes.push(job.detail);
    if (!h.eligible && h.reason && job.status !== 'queued' && h.reason !== job.detail) {
        notes.push(h.reason);
    }
    if (job.block_state === 'skipped_existing_policy') {
        notes.push(store === 'vscode'
            ? 'Block skipped: an editor policy on this host already sets AllowedExtensions. Add the extension there.'
            : 'Block skipped: a browser policy on this host already sets ExtensionSettings. Add the ID there.');
    } else if (job.block_state === 'failed') {
        notes.push(store === 'vscode'
            ? 'The VS Code AllowedExtensions policy could not be written.'
            : 'The block policy could not be written.');
    } else if (job.block_state === 'unsupported_on_macos' && job.block_reinstall) {
        notes.push('Reinstall cannot be blocked on macOS without an MDM configuration profile.');
    } else if (job.block_state === 'unsupported_store' && job.block_reinstall) {
        notes.push('Reinstall blocking is not supported for this extension type.');
    }
    const open = _extRemoval.openOutput.has(h.fleet_host_id);
    const toggle = job.output
        ? ` <button type="button" class="btn btn-ghost btn-sm" data-ext-act="output" data-host="${h.fleet_host_id}">${open ? 'Hide output' : 'Output'}</button>` : '';
    return `<span class="extension-signal ${cls}">${escapeHtml(label)}</span>${toggle}`
        + notes.map(n => `<div class="text-sm ext-remove-why">${escapeHtml(n)}</div>`).join('')
        + (open && job.output ? `<pre class="ext-remove-pre">${escapeHtml(job.output)}</pre>` : '');
}

function _extRemovalRender(focusInfo) {
    const cell = document.getElementById('ext-hosts-cell');
    const pre = _extRemoval.pre;
    if (!cell || !pre) return;
    const isIDE = _extRemoval.family === 'ide';
    const preExt = pre.extension || {};
    const store = String(preExt.store || '');
    const hosts = pre.hosts || [];
    const sel = _extRemoval.selected;
    const eligible = hosts.filter(h => h.eligible);
    const chosen = hosts.filter(h => sel.has(h.fleet_host_id));
    const canBlock = chosen.some(h => h.can_block);
    const hasMac = chosen.some(h => h.os === 'macos');
    const n = chosen.length;
    const plural = n === 1 ? 'host' : 'hosts';

    const rows = hosts.map(h => {
        const dot = h.status === 'online' ? 'good' : (h.status === 'offline' ? 'warn' : '');
        const box = pre.ready
            ? `<td><input type="checkbox" data-ext-act="pick" data-host="${h.fleet_host_id}" aria-label="Select ${escapeHtml(h.hostname || '')}"
                   title="${escapeHtml(h.eligible ? '' : (h.reason || ''))}"
                   ${sel.has(h.fleet_host_id) ? 'checked' : ''} ${h.eligible ? '' : 'disabled'}></td>` : '';
        return `<tr>
            ${box}
            <td class="text-sm" title="${escapeHtml(_extRemoval.paths[h.hostname] || '')}">${escapeHtml(h.hostname || '')}</td>
            <td class="text-sm">${escapeHtml(_EXT_OS_LABEL[h.os] || h.platform || '—')}</td>
            <td class="text-sm">${escapeHtml(h.version || '')}</td>
            <td class="text-sm">${pre.ready ? `<span class="extension-signal ${dot}">${escapeHtml(h.status || 'unknown')}</span>` : '—'}</td>
            <td>${_extJobCell(h)}</td>
        </tr>`;
    }).join('');

    const allPicked = eligible.length > 0 && eligible.every(h => sel.has(h.fleet_host_id));
    const head = `<tr>
        ${pre.ready ? `<th><input type="checkbox" data-ext-act="all" aria-label="Select all hosts" ${allPicked ? 'checked' : ''} ${eligible.length ? '' : 'disabled'}></th>` : ''}
        <th>Host</th><th>OS</th><th>Version</th><th>Fleet</th><th>Removal</th></tr>`;

    let bar = '';
    if (!pre.ready) {
        bar = `<div class="ext-remove-note">${escapeHtml(pre.reason || 'Removal is not available.')}</div>`;
    } else if (_extRemoval.confirming) {
        // Cancel sits where the Remove button was, so a double click cannot confirm.
        let macNote = '';
        if (hasMac) {
            if (isIDE && store === 'vscode') {
                macNote = '<div class="text-sm ext-remove-why">macOS: the files are deleted, but only an MDM configuration profile (com.microsoft.VSCode AllowedExtensions) stops the user from installing it again.</div>';
            } else if (!isIDE) {
                macNote = '<div class="text-sm ext-remove-why">macOS: the files are deleted, but only a configuration profile stops the user from installing it again.</div>';
            }
        }
        bar = `<div class="ext-remove-confirm" role="alertdialog" aria-label="Confirm removal">
            <div><strong>Remove ${escapeHtml(preExt.display_name || 'this extension')} from ${n} ${plural}?</strong>
                <div class="text-sm ext-remove-why">Fleet runs one script on each host as root. Offline hosts run it when they next check in. The ${isIDE ? 'IDE picks the extension change up at its next restart.' : 'browser drops the extension at its next restart.'}</div>
                ${macNote}
            </div>
            <div class="ext-remove-actions">
                <button type="button" class="btn btn-danger btn-sm" data-ext-act="confirm" ${_extRemoval.busy ? 'disabled' : ''}>${_extRemoval.busy ? 'Sending…' : `Remove from ${n} ${plural}`}</button>
                <button type="button" class="btn btn-secondary btn-sm" data-ext-act="cancel" ${_extRemoval.busy ? 'disabled' : ''}>Cancel</button>
            </div>
        </div>`;
    } else {
        const blockHelp = isIDE && store === 'vscode'
            ? 'Writes the VS Code AllowedExtensions policy so the extension cannot be installed again. Linux and Windows only; macOS needs an MDM configuration profile.'
            : 'Writes a browser policy so the extension cannot be installed again. Linux and Windows only.';
        const blockUnsupported = isIDE && store !== 'vscode'
            ? '<span class="text-sm ext-remove-why">Reinstall blocking is not supported for this IDE.</span>' : '';
        const allAlreadyGone = eligible.length === 0 && hosts.length > 0 &&
            hosts.every(h => h.job && (h.job.status === 'removed' || h.job.status === 'not_found') && !h.eligible);
        const removeLabel = n ? `Remove from ${n} ${plural}`
            : (allAlreadyGone ? 'Already removed — awaiting sync' : 'Select hosts to remove');
        const removeTitle = allAlreadyGone
            ? 'Already removed on this host; waiting for Fleet software sync.' : '';
        bar = `<div class="ext-remove-bar">
            <label class="text-sm ext-remove-opt" ${canBlock ? '' : 'hidden'} title="${escapeHtml(blockHelp)}">
                <input type="checkbox" data-ext-act="block" ${_extRemoval.block ? 'checked' : ''}> Also block reinstall</label>
            ${blockUnsupported}
            <span class="ext-remove-actions">
                <button type="button" class="btn btn-ghost btn-sm" data-ext-act="script" ${n ? '' : 'disabled'}>${_extRemoval.scripts ? 'Hide script' : 'View script'}</button>
                <button type="button" class="btn btn-danger btn-sm" data-ext-act="remove" ${n ? '' : 'disabled'}${removeTitle ? ` title="${escapeHtml(removeTitle)}"` : ''}>${removeLabel}</button>
            </span>
        </div>`;
    }
    const scripts = (_extRemoval.scripts || []).map(sc =>
        `<div class="text-sm ext-remove-why" style="margin-top:6px;">Script sent to ${escapeHtml(sc.label)} hosts</div><pre class="ext-remove-pre">${escapeHtml(sc.script)}</pre>`).join('');
    const anyQueued = hosts.some(h => h.job && h.job.status === 'queued');
    const anyRemoved = hosts.some(h => h.job && h.job.status === 'removed');
    const after = [
        anyQueued ? 'Queued: an online host picks the script up within about a minute; an offline host runs it when it next checks in.' : '',
        anyRemoved ? 'Removed hosts leave this list after Fleet next refreshes their software and Fleet Hound syncs.'
            + (store === 'firefox' ? ' Firefox finishes the removal when it next starts, so it stays listed until then.'
                : isIDE ? ' The editor picks the removal up at its next restart.' : '') : '',
    ].filter(Boolean).map(t => `<div class="text-sm ext-remove-why" style="margin-top:6px;">${t}</div>`).join('');
    const fleetLine = pre.ready && pre.fleet && pre.fleet.role
        ? `<div class="text-sm ext-remove-why" style="margin-bottom:6px;">Fleet API token role: ${escapeHtml(pre.fleet.role)}</div>` : '';

    cell.innerHTML = `${fleetLine}
        <div style="max-height: 240px; overflow-y: auto;">
            <table class="detections-table ext-remove-table"><thead>${head}</thead><tbody>${rows || '<tr><td colspan="6" class="text-sm text-secondary">No hosts</td></tr>'}</tbody></table>
        </div>${bar}${after}${scripts}`;
    // Replacing innerHTML drops focus on the checkbox just toggled; put it
    // back so keyboard multi-select works and the focus trap stays engaged.
    if (focusInfo) {
        const sel = focusInfo.host
            ? `[data-ext-act="${focusInfo.act}"][data-host="${focusInfo.host}"]`
            : `[data-ext-act="${focusInfo.act}"]`;
        const el = cell.querySelector(sel);
        if (el) el.focus();
    }
}

async function _extRemovalToggleScript() {
    if (_extRemoval.scripts) { _extRemoval.scripts = null; _extRemovalRender(); return; }
    const pre = _extRemoval.pre;
    const chosen = pre.hosts.filter(h => _extRemoval.selected.has(h.fleet_host_id));
    // One script per distinct (OS, block) pair among the selected hosts.
    const wanted = new Map();
    chosen.forEach(h => {
        const block = _extRemoval.block && h.can_block;
        wanted.set(`${h.os}:${block}`, { os: h.os, block });
    });
    try {
        const out = [];
        for (const w of wanted.values()) {
            const q = new URLSearchParams({ key: _extRemoval.key, os: w.os, block: w.block ? '1' : '0' });
            const resp = await fetch(`${_extRemoval.endpoint}/uninstall/script?${q}`);
            const data = await resp.json();
            if (!resp.ok) throw new Error(data.error || 'script unavailable');
            out.push({ label: _EXT_OS_LABEL[w.os] || w.os, script: data.script });
        }
        _extRemoval.scripts = out;
        _extRemovalRender();
    } catch (error) {
        showStatus(`Script preview failed: ${error.message}`, true);
    }
}

async function _extRemovalSubmit() {
    const key = _extRemoval.key;
    _extRemoval.busy = true;
    _extRemovalRender();
    try {
        const resp = await fetch(`${_extRemoval.endpoint}/uninstall`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                extension_key: key,
                host_ids: [..._extRemoval.selected],
                block_reinstall: _extRemoval.block,
            }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || 'request failed');
        const plural = data.queued === 1 ? 'host' : 'hosts';
        if (data.rejected) showStatus(`Removal queued on ${data.queued} ${plural}; ${data.rejected} refused. See the Removal column.`, true);
        else showStatus(`Removal queued on ${data.queued} ${plural}`);
    } catch (error) {
        showStatus(`Removal failed: ${error.message}`, true);
    }
    if (_extRemoval.key !== key) return;
    _extRemoval.busy = false;
    _extRemoval.confirming = false;
    _extRemoval.scripts = null;
    await _extRemovalRefresh(false);
}

// One delegated listener on the modal body: its rows are re-rendered often.
function _extRemovalOnEvent(event) {
    const el = event.target.closest('[data-ext-act]');
    if (!el || !_extRemoval.pre) return;
    const act = el.dataset.extAct;
    const isBox = el.tagName === 'INPUT';
    if (isBox !== (event.type === 'change')) return;
    const hostId = Number(el.dataset.host);
    const max = _extRemoval.pre.max_hosts || 50;
    if (act === 'pick') {
        if (el.checked && _extRemoval.selected.size >= max) {
            showStatus(`At most ${max} hosts per removal`, true);
        } else if (el.checked) {
            _extRemoval.selected.add(hostId);
        } else {
            _extRemoval.selected.delete(hostId);
        }
        _extRemoval.scripts = null;
    } else if (act === 'all') {
        const eligible = _extRemoval.pre.hosts.filter(h => h.eligible).map(h => h.fleet_host_id);
        _extRemoval.selected = new Set(el.checked ? eligible.slice(0, max) : []);
        _extRemoval.scripts = null;
    } else if (act === 'block') {
        _extRemoval.block = el.checked;
        _extRemoval.scripts = null;
    } else if (act === 'output') {
        if (!_extRemoval.openOutput.delete(hostId)) _extRemoval.openOutput.add(hostId);
    } else if (act === 'remove') {
        _extRemoval.confirming = true;
    } else if (act === 'cancel') {
        _extRemoval.confirming = false;
    } else if (act === 'script') {
        _extRemovalToggleScript();
        return;
    } else if (act === 'confirm') {
        _extRemovalSubmit();
        return;
    }
    _extRemovalRender((act === 'pick' || act === 'block') ? { act, host: el.dataset.host } : { act });
}

function _wireExtensionsUI() {
    const detailBody = document.getElementById('extension-details-body');
    if (detailBody) {
        detailBody.addEventListener('click', _extRemovalOnEvent);
        detailBody.addEventListener('change', _extRemovalOnEvent);
    }
    Object.entries(EXT_VIEWS).forEach(([family, cfg]) => {
        const ids = cfg.ids;
        ['risk', 'store'].forEach(key => {
            const el = document.getElementById(ids[key]);
            if (el) el.addEventListener('change', () => _loadExtensionFamily(family));
        });
        const builtin = ids.builtin ? document.getElementById(ids.builtin) : null;
        if (builtin) builtin.addEventListener('change', () => _loadExtensionFamily(family));
        const search = ids.search ? document.getElementById(ids.search) : null;
        if (search) search.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') _loadExtensionFamily(family);
        });
        const refresh = document.getElementById(ids.refresh);
        if (refresh) refresh.addEventListener('click', async () => {
            try {
                const resp = await fetch(`${cfg.api}/refresh`, { method: 'POST' });
                if (resp.status === 429) {
                    const data = await resp.json();
                    showStatus(`Already refreshing — retry in ${data.retry_after_sec}s`);
                } else if (resp.ok) {
                    showStatus(family === 'ide' ? 'IDE extension intel refresh queued' : 'Extension intel refresh queued');
                    const viewId = family === 'ide' ? 'ide-extensions' : 'extensions';
                    [2000, 6000].forEach((ms) => setTimeout(() => {
                        if (activeView === viewId) _loadExtensionFamily(family);
                    }, ms));
                } else {
                    const data = await resp.json();
                    showStatus(data.error || 'Refresh failed', true);
                }
                _loadExtensionFamily(family);
            } catch (error) {
                showStatus('Refresh failed', true);
            }
        });
    });
}

// ========================================
// OVERVIEW / COMMAND DECK
// ========================================
// Summary view. Fans out to the endpoints that already exist, caches
// for 60s, and fails per-card so one dead query can't blank the page.
(function () {
    const CACHE_TTL = 60000;
    const cache = new Map();
    const inflight = new Map();
    let pollTimer = null;
    let constellationData = null;
    let riskSoftware = new Set();
    let mounted = false;

    const $ = (id) => document.getElementById(id);

    async function getJSON(url, ttl) {
        const hit = cache.get(url);
        if (hit && Date.now() - hit.at < (ttl || CACHE_TTL)) return hit.data;
        if (inflight.has(url)) return inflight.get(url);
        const p = fetch(url)
            .then(async (res) => {
                if (!res.ok) throw new Error(`HTTP ${res.status}`);
                const data = await res.json();
                cache.set(url, { at: Date.now(), data });
                return data;
            })
            .finally(() => inflight.delete(url));
        inflight.set(url, p);
        return p;
    }

    // ---- stat / delta helpers ----
    function setStat(id, value) {
        const node = $(id);
        if (!node) return;
        if (value === null || value === undefined) {
            node.textContent = '—';
            return;
        }
        HOUND.countUp(node, value);
    }

    function setDelta(key, diff) {
        const node = document.querySelector(`[data-delta="${key}"]`);
        if (!node) return;
        if (diff === null || diff === undefined) {
            node.textContent = '—';
            node.className = 'flat';
            return;
        }
        const sign = diff > 0 ? '+' : '';
        node.textContent = `${sign}${diff}`;
        node.className = diff > 0 ? 'up' : (diff < 0 ? 'down' : 'flat');
    }

    // ---- constellation ----
    // Deterministic radial layout, not the force simulation: the hero
    // must be stable, cheap, and visually distinct from the working
    // graph. Rings are ordered software → identities → hosts.
    const RING = { software: 0.36, user: 0.58, host: 0.80 };
    const TYPE_LABEL = { host: 'Hosts', user: 'Identities', software: 'Software' };
    const TYPE_COLOR = {
        host: () => cssVar('--type-host') || '#8b9cff',
        user: () => cssVar('--type-user') || '#6ee7d8',
        software: () => cssVar('--type-software') || '#9aa3b8',
    };

    function renderConstellation(payload) {
        const host = $('fleet-constellation');
        const caption = $('constellation-caption');
        if (!host) return;
        constellationData = payload;

        const nodes = (payload.nodes || []);
        const links = (payload.links || []);
        const totalNodes = payload.total_nodes || nodes.length;

        if (caption) {
            caption.textContent = payload.sample
                ? `Sample · ${nodes.length} of ${HOUND.fmt.int(totalNodes)} nodes · all teams`
                : `${HOUND.fmt.int(nodes.length)} nodes · all teams`;
        }

        host.innerHTML = '';
        if (!nodes.length) {
            host.innerHTML = '<div class="constellation-empty">No fleet data yet.<br>Connect Fleet to populate the graph.</div>';
            return;
        }

        const rect = host.getBoundingClientRect();
        const w = Math.max(280, rect.width || 420);
        const h = Math.max(230, rect.height || 320);
        const cx = w / 2;
        const cy = h / 2;
        const R = Math.min(w, h) * 0.44;

        const idOf = (v) => (v && typeof v === 'object' ? v.id : v);
        const degree = new Map();
        nodes.forEach((n) => degree.set(n.id, 0));
        links.forEach((l) => {
            const s = idOf(l.source), t = idOf(l.target);
            if (degree.has(s)) degree.set(s, degree.get(s) + 1);
            if (degree.has(t)) degree.set(t, degree.get(t) + 1);
        });

        // Cap each ring so 300 nodes can't turn the hero back into a
        // hairball. Highest degree survives.
        const perType = { host: 44, user: 40, software: 40 };
        const placed = [];
        ['software', 'user', 'host'].forEach((type, ringIdx) => {
            const bucket = nodes
                .filter((n) => n.type === type)
                .sort((a, b) => (degree.get(b.id) || 0) - (degree.get(a.id) || 0))
                .slice(0, perType[type]);
            const count = bucket.length;
            bucket.forEach((n, i) => {
                const angle = (i / Math.max(1, count)) * Math.PI * 2 + ringIdx * 0.4;
                const jitter = Math.sin(i * 1.7) * 4;
                const r = R * RING[type] + jitter;
                placed.push({
                    ...n,
                    x: cx + Math.cos(angle) * r,
                    y: cy + Math.sin(angle) * r,
                    degree: degree.get(n.id) || 0,
                });
            });
        });

        const byId = new Map(placed.map((n) => [n.id, n]));
        // 1.3k edges between 120 nodes is a hairball, not a hero. Keep
        // identity edges first, then fill with software edges, and cap
        // the total so the diagram stays a composition.
        const keptLinks = links
            .filter((l) => byId.has(idOf(l.source)) && byId.has(idOf(l.target)))
            .sort((a, b) => (a.type === 'uses' ? 0 : 1) - (b.type === 'uses' ? 0 : 1))
            .slice(0, 320);
        const maxDeg = Math.max(1, ...placed.map((n) => n.degree));
        const radius = (n) => Math.max(3, Math.min(9, 3 + Math.sqrt(n.degree / maxDeg) * 6.5 + (n.type === 'host' ? 1.5 : 0)));

        const svg = d3.select(host).append('svg')
            .attr('viewBox', `0 0 ${w} ${h}`)
            .attr('preserveAspectRatio', 'xMidYMid meet')
            .attr('aria-hidden', 'true')
            .attr('focusable', 'false');

        const reduce = HOUND.reduceMotion();
        const gRoot = svg.append('g');

        // Orbit rings + mono tick labels.
        const rings = gRoot.append('g').attr('class', 'ring-group');
        [
            { type: 'software', r: R * RING.software, label: 'SOFTWARE' },
            { type: 'user', r: R * RING.user, label: 'IDENTITIES' },
            { type: 'host', r: R * RING.host, label: 'HOSTS' },
        ].forEach((ring) => {
            rings.append('circle')
                .attr('cx', cx).attr('cy', cy).attr('r', ring.r)
                .attr('fill', 'none')
                .attr('stroke', 'var(--border)')
                .attr('stroke-width', 1)
                .attr('stroke-dasharray', '2 5')
                .attr('opacity', 0.75);
            rings.append('text')
                .attr('x', cx + 4)
                .attr('y', cy - ring.r + 11)
                .attr('fill', 'var(--text-tertiary)')
                .attr('font-family', 'var(--font-mono)')
                .attr('font-size', 8)
                .attr('letter-spacing', '0.12em')
                .text(ring.label);
        });

        // Edges: quadratic curves bowed toward the centre so links read
        // as chord lines, not a spider web of straight spokes.
        const linkLayer = gRoot.append('g').attr('class', 'link-layer');
        const linkSel = linkLayer.selectAll('path')
            .data(keptLinks)
            .join('path')
            .attr('d', (d) => {
                const s = byId.get(idOf(d.source));
                const t = byId.get(idOf(d.target));
                if (!s || !t) return null;
                const mx = (s.x + t.x) / 2;
                const my = (s.y + t.y) / 2;
                const qx = mx + (cx - mx) * 0.22;
                const qy = my + (cy - my) * 0.22;
                return `M${s.x},${s.y} Q${qx},${qy} ${t.x},${t.y}`;
            })
            .attr('fill', 'none')
            .attr('stroke', (d) => (d.type === 'uses' ? cssVar('--type-user') : cssVar('--type-software')))
            .attr('stroke-width', (d) => (d.type === 'uses' ? 1.1 : 0.8))
            .attr('opacity', (d) => (d.type === 'uses' ? 0.22 : 0.10));

        if (!reduce) {
            linkSel.attr('opacity', 0)
                .transition().delay(360).duration(420)
                .attr('opacity', (d) => (d.type === 'uses' ? 0.22 : 0.10));
        }

        // Nodes.
        const nodeLayer = gRoot.append('g').attr('class', 'node-layer');
        const nodeSel = nodeLayer.selectAll('g')
            .data(placed)
            .join('g')
            .attr('class', 'constellation-node')
            .attr('transform', (d) => `translate(${d.x},${d.y})`)
            .attr('tabindex', 0)
            .attr('role', 'button')
            .attr('aria-label', (d) => `${d.type} ${d.display_name || d.name || d.id}`);

        nodeSel.append('circle')
            .attr('class', 'halo')
            .attr('r', (d) => radius(d) + 5)
            .attr('fill', 'none')
            .attr('stroke', 'var(--danger)')
            .attr('stroke-width', 1)
            .attr('opacity', (d) => (riskSoftware.has(String(d.name || '').toLowerCase()) ? 0.55 : 0));

        nodeSel.append('circle')
            .attr('class', 'core')
            .attr('r', radius)
            .attr('fill', (d) => (TYPE_COLOR[d.type] || TYPE_COLOR.software)())
            .attr('fill-opacity', 0.9)
            .attr('stroke', 'var(--bg-primary)')
            .attr('stroke-width', 1);

        if (!reduce) {
            nodeSel.style('opacity', 0);
            nodeSel.each(function (d) {
                const ringDelay = d.type === 'software' ? 120 : (d.type === 'user' ? 210 : 300);
                const order = placed.filter((p) => p.type === d.type).indexOf(d);
                d3.select(this)
                    .transition()
                    .delay(ringDelay + Math.min(order * 12, 260))
                    .duration(320)
                    .style('opacity', 1);
            });
        }

        // Labels: only the eight busiest nodes, plus hover, and skip
        // any that would collide with a label already placed.
        const labelText = (d) => {
            const name = d.display_name || d.name || d.id;
            return name.length > 18 ? name.slice(0, 17) + '…' : name;
        };
        const labelBoxes = [];
        // Six desktop / three phone: the hero is a 300px-wide graphic,
        // and a label per hub turned the outer ring into noise.
        const maxLabels = w < 420 ? 3 : 6;
        const labelled = [...placed]
            .sort((a, b) => b.degree - a.degree)
            .filter((d) => {
                const text = labelText(d);
                const bw = text.length * 5.2;
                const box = { x: d.x - bw / 2, y: d.y - radius(d) - 17, w: bw, h: 13 };
                const hit = labelBoxes.some(
                    (b) => box.x < b.x + b.w && box.x + box.w > b.x
                        && box.y < b.y + b.h && box.y + box.h > b.y
                );
                if (!hit) labelBoxes.push(box);
                return !hit;
            })
            .slice(0, maxLabels);
        nodeLayer.selectAll('text.constellation-label')
            .data(labelled)
            .join('text')
            .attr('class', 'constellation-label')
            .attr('x', (d) => d.x)
            .attr('y', (d) => d.y - radius(d) - 6)
            .attr('text-anchor', 'middle')
            .attr('font-family', 'var(--font-mono)')
            .attr('font-size', 9)
            .attr('fill', 'var(--text-secondary)')
            .attr('paint-order', 'stroke')
            .attr('stroke', 'var(--bg-secondary)')
            .attr('stroke-width', 3)
            .attr('stroke-linejoin', 'round')
            .attr('opacity', reduce ? 1 : 0)
            .text(labelText);
        if (!reduce) {
            nodeLayer.selectAll('text.constellation-label')
                .transition().delay(680).duration(280).attr('opacity', 1);
        }

        // Hover: dim everything, light the neighbours.
        const neighbours = new Map();
        keptLinks.forEach((l) => {
            const s = idOf(l.source), t = idOf(l.target);
            if (!neighbours.has(s)) neighbours.set(s, new Set());
            if (!neighbours.has(t)) neighbours.set(t, new Set());
            neighbours.get(s).add(t);
            neighbours.get(t).add(s);
        });

        const clearHover = () => {
            nodeSel.style('opacity', 1);
            linkSel.attr('opacity', (d) => (d.type === 'uses' ? 0.22 : 0.10));
            HOUND.tooltip.hide();
        };

        nodeSel
            .on('mouseenter', function (event, d) {
                const near = neighbours.get(d.id) || new Set();
                nodeSel.style('opacity', (n) => (n.id === d.id || near.has(n.id) ? 1 : 0.18));
                linkSel.attr('opacity', (l) => {
                    const s = idOf(l.source), t = idOf(l.target);
                    return (s === d.id || t === d.id) ? 0.75 : 0.04;
                });
                const name = d.display_name || d.name || d.id;
                HOUND.tooltip.show(event.clientX, event.clientY, `
                    <div class="tooltip-title">${escapeHtml(name)}</div>
                    <div class="tooltip-row"><span>Type</span><strong>${escapeHtml(TYPE_LABEL[d.type] || d.type)}</strong></div>
                    <div class="tooltip-row"><span>Connections</span><strong>${HOUND.fmt.int(d.degree)}</strong></div>`);
            })
            .on('mousemove', (event) => {
                HOUND.tooltip.move(event.clientX, event.clientY);
            })
            .on('mouseleave', clearHover)
            .on('focus', function (event, d) {
                const name = d.display_name || d.name || d.id;
                HOUND.tooltip.show(0, 0, `
                    <div class="tooltip-title">${escapeHtml(name)}</div>
                    <div class="tooltip-row"><span>Type</span><strong>${escapeHtml(TYPE_LABEL[d.type] || d.type)}</strong></div>`,
                    this.getBoundingClientRect());
            })
            .on('blur', clearHover)
            .on('click', (event, d) => {
                const name = d.display_name || d.name || '';
                jumpToGraph(name);
            })
            .on('keydown', function (event, d) {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    jumpToGraph(d.display_name || d.name || '');
                }
            });
    }

    function jumpToGraph(name) {
        switchView('graph');
        const input = document.getElementById('search-input');
        if (input && name) {
            input.value = name;
            if (typeof searchNodes === 'function') searchNodes();
        }
    }

    // ---- OODA ----
    function renderOoda(status) {
        const steps = document.querySelectorAll('#ooda-steps .ooda-step');
        const meta = $('ooda-meta');
        const runBtn = $('ooda-run-btn');
        if (!meta) return;

        const enabled = !!status.enabled;
        const cycle = status.last_cycle || null;
        const phases = (cycle && cycle.phases) || [];
        const doneNames = new Set(phases.filter((p) => p.ok).map((p) => p.name));
        const failed = phases.find((p) => !p.ok) || null;
        // status.running means the supervisor loop is alive (always true for
        // the leader); cycle_running/status.last_phase mean a cycle is
        // actually in flight. Treating the two as one disabled Run now forever
        // and left the last step highlighted as "active".
        const cycleRunning = !!(status.cycle_running
            ?? (status.running && status.last_phase));

        steps.forEach((step) => {
            const name = step.dataset.phase;
            step.className = 'ooda-step';
            const icon = step.querySelector('.ooda-icon');
            if (icon) icon.remove();
            if (!enabled) {
                step.classList.add('off');
                return;
            }
            if (failed && failed.name === name) {
                step.classList.add('failed');
            } else if (doneNames.has(name)) {
                step.classList.add(cycleRunning && name === 'act' ? 'active' : 'done');
            } else if (cycleRunning && phases.length && name === phases[phases.length - 1].name) {
                step.classList.add('active');
            }
        });

        renderDecideChips(cycle);

        if (!enabled) {
            meta.textContent = 'Autonomy off — enable OODA_ENABLED to run cycles.';
            if (runBtn) runBtn.disabled = true;
            return;
        }

        if (runBtn) runBtn.disabled = cycleRunning;
        if (runBtn) runBtn.textContent = cycleRunning ? 'Running…' : 'Run now';

        if (!cycle) {
            meta.textContent = `Cycle #${status.next_cycle_id || 1} queued · interval ${Math.round((status.interval_sec || 0) / 60)}m`;
            return;
        }

        const parts = [];
        if (cycleRunning) parts.push('cycle running');
        parts.push(`cycle #${HOUND.fmt.int(cycle.cycle_id)}`);
        if (cycle.duration_sec != null) parts.push(`${cycle.duration_sec.toFixed(1)}s`);
        if (cycle.finished_iso) parts.push(HOUND.fmt.relativeTime(cycle.finished_iso));
        if (status.cycles_failed) parts.push(`${status.cycles_failed} failed`);
        meta.textContent = parts.join(' · ');
    }

    // Decide-phase finding counts from the last cycle, as jump chips into
    // the Shadow IT view. Counts absent from older cycle rows are skipped;
    // with nothing to show the strip hides itself.
    function renderDecideChips(cycle) {
        const box = $('ooda-decide');
        if (!box) return;
        const decide = ((cycle && cycle.phases) || []).find((p) => p.name === 'decide');
        const s = (decide && decide.ok && decide.summary) || null;
        const chips = [];
        if (s) {
            if (Number(s.shadow_it_count) > 0) chips.push({ n: s.shadow_it_count, label: 'shadow findings', type: 'all' });
            if (Number(s.new_swarm_count) > 0) chips.push({ n: s.new_swarm_count, label: 'new swarms', type: 'new_swarm' });
            if (Number(s.rare_next_to_bad_count) > 0) chips.push({ n: s.rare_next_to_bad_count, label: 'rare next to bad', type: 'rare_next_to_bad' });
        }
        box.innerHTML = '';
        box.hidden = chips.length === 0;
        chips.forEach((c) => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'ooda-decide-chip';
            btn.textContent = `${HOUND.fmt.int(c.n)} ${c.label}`;
            btn.title = `Open Shadow IT — ${c.label}`;
            btn.addEventListener('click', () => gotoShadowDetection(c.type));
            box.appendChild(btn);
        });
    }

    // Jump to the Shadow IT view pre-filtered to one detection type. The
    // select is set before the switch so onEnter's first load (if any)
    // already sees the filter; an explicit reload covers the
    // already-loaded case (onEnter only loads once).
    function gotoShadowDetection(type) {
        const sel = document.getElementById('shadow-detection-type-filter');
        if (sel) sel.value = type;
        const wasLoaded = window.shadowITLoaded;
        switchView('shadow-it');
        if (wasLoaded && typeof loadShadowITDetections === 'function') loadShadowITDetections();
    }

    async function loadOoda() {
        try {
            const status = await getJSON('/api/ooda/status', 15000);
            renderOoda(status);
        } catch (e) {
            const meta = $('ooda-meta');
            if (meta) meta.textContent = 'Autonomy status unavailable.';
        }
    }

    function startPolling() {
        stopPolling();
        pollTimer = setInterval(() => {
            if (document.visibilityState !== 'visible') return;
            loadOoda();
        }, 30000);
    }

    function stopPolling() {
        if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    }

    // ---- main load ----
    async function load() {
        const results = await Promise.allSettled([
            getJSON('/api/meta'),
            getJSON('/api/shadow-it?team=all&risk=all'),
            getJSON('/api/extensions?limit=1'),
            getJSON('/api/snapshots?limit=8'),
            getJSON('/api/graph/full?sample=120', 30000),
            getJSON('/api/ooda/status', 15000),
            getJSON('/api/audit?limit=60'),
            getJSON('/api/ooda/cycles?limit=24', 15000),
        ]);

        const [metaR, shadowR, extR, snapR, graphR, oodaR, auditR, cyclesR] = results;

        // ---- meta / header ----
        if (metaR.status === 'fulfilled' && metaR.value && typeof metaR.value.hosts === 'number') {
            setStat('ov-stat-hosts', metaR.value.hosts);
            setStat('ov-stat-users', metaR.value.users);
            setStat('ov-stat-software', metaR.value.software);
        }

        // ---- shadow IT ----
        let shadowTotal = null;
        if (shadowR.status === 'fulfilled' && shadowR.value) {
            const s = shadowR.value.summary || {};
            shadowTotal = Number(s.total_detections || 0);
            const high = Number(s.high_risk || 0);
            const medium = Number(s.medium_risk || 0);
            const low = Number(s.low_risk || 0);
            setStat('ov-stat-findings', shadowTotal);
            const totalEl = $('ov-shadow-total');
            if (totalEl) HOUND.countUp(totalEl, shadowTotal);
            const legend = $('ov-shadow-legend');
            if (legend) {
                legend.querySelector('[data-sev="high"]').textContent = HOUND.fmt.int(high);
                legend.querySelector('[data-sev="medium"]').textContent = HOUND.fmt.int(medium);
                legend.querySelector('[data-sev="low"]').textContent = HOUND.fmt.int(low);
            }
            HOUND.donut($('ov-shadow-donut'), [
                { value: high, color: 'var(--danger)' },
                { value: medium, color: 'var(--warning)' },
                { value: low, color: 'var(--caution)' },
            ], shadowTotal, `${shadowTotal} Shadow IT detections: ${high} high, ${medium} medium, ${low} low`);

            // Real risk signal for the constellation halos.
            riskSoftware = new Set(
                (shadowR.value.detections || [])
                    .map((d) => String(d.software_name || d.software || '').toLowerCase())
                    .filter(Boolean)
            );
        } else {
            setStat('ov-stat-findings', null);
        }

        // ---- extensions ----
        if (extR.status === 'fulfilled' && extR.value) {
            const summary = extR.value.summary || {};
            const total = Number(summary.total || extR.value.total || 0);
            const totalEl = $('ov-ext-total');
            if (totalEl) HOUND.countUp(totalEl, total);
            const legend = $('ov-ext-legend');
            if (legend) {
                legend.querySelector('[data-band="critical"]').textContent = HOUND.fmt.int(summary.critical || 0);
                legend.querySelector('[data-band="high"]').textContent = HOUND.fmt.int(summary.high || 0);
                legend.querySelector('[data-band="medium"]').textContent = HOUND.fmt.int(summary.medium || 0);
                legend.querySelector('[data-band="low"]').textContent = HOUND.fmt.int(summary.low || 0);
                const unEl = legend.querySelector('[data-band="unassessed"]');
                if (unEl) unEl.textContent = HOUND.fmt.int(summary.unassessed || 0);
            }
            const hostsEl = $('ov-ext-hosts');
            if (hostsEl) hostsEl.textContent = `on ${HOUND.fmt.int(summary.affected_hosts || 0)} hosts`;
            HOUND.donut($('ov-ext-donut'), [
                { value: Number(summary.critical || 0), color: 'var(--danger)' },
                { value: Number(summary.high || 0), color: 'var(--warning)' },
                { value: Number(summary.medium || 0), color: 'var(--caution)' },
                { value: Number(summary.low || 0), color: 'var(--success)' },
                { value: Number(summary.unassessed || 0), color: 'var(--text-tertiary)' },
            ], total, `${total} extensions: ${summary.critical || 0} critical, ${summary.high || 0} high, ${summary.unassessed || 0} unassessed`);
        }

        // ---- fleet delta ----
        const snapsAvail = snapR.status === 'fulfilled' && Array.isArray(snapR.value) ? snapR.value : [];
        if (snapsAvail.length) {
            const snaps = snapsAvail;
            const latest = snaps[0];
            const previous = snaps[1] || null;
            const ageEl = $('ov-delta-age');
            if (ageEl) ageEl.textContent = HOUND.fmt.relativeTime(latest.ts);
            ['hosts', 'users', 'software'].forEach((key) => {
                setDelta(key, previous ? Number(latest[key] || 0) - Number(previous[key] || 0) : null);
            });
        }
        // Staleness is a truth signal, even when snapshot listing failed or
        // no snapshot exists: amber after 3h, grey when graph is disconnected
        // or there is no snapshot at all, green when live and fresh.
        {
            const dot = $('overview-live-dot');
            const eye = $('overview-eyebrow-text');
            const latest = snapsAvail.length ? snapsAvail[0] : null;
            const ageMs = latest && latest.ts ? Date.now() - new Date(latest.ts).getTime() : Infinity;
            const offline = metaR.status !== 'fulfilled' || !metaR.value || metaR.value.connected === false;
            if (dot) dot.className = 'live-dot' + (offline ? ' offline' : (!latest ? ' stale' : (ageMs > 3 * 3600 * 1000 ? ' stale' : '')));
            if (eye) {
                eye.textContent = offline ? 'Graph disconnected'
                    : (!latest ? 'No fleet snapshot yet'
                        : (ageMs > 3 * 3600 * 1000 ? `Fleet snapshot · ${HOUND.fmt.relativeTime(latest.ts)}` : 'Live fleet graph'));
            }
        }

        // ---- constellation ----
        if (graphR.status === 'fulfilled' && graphR.value) {
            renderConstellation(graphR.value);
        } else {
            const host = $('fleet-constellation');
            if (host) host.innerHTML = '<div class="constellation-empty">Graph sample unavailable.<br>Check the API token and connection.</div>';
            const caption = $('constellation-caption');
            if (caption) caption.textContent = 'Sample unavailable';
        }

        // ---- OODA ----
        if (oodaR.status === 'fulfilled' && oodaR.value) renderOoda(oodaR.value);
        else {
            const meta = $('ooda-meta');
            if (meta) meta.textContent = 'Autonomy status unavailable.';
        }

        // ---- recent operator actions ----
        if (auditR.status === 'fulfilled' && auditR.value) renderAuditStrip(auditR.value.entries || []);
        else $('ov-audit').hidden = true;

        // ---- autonomy trend ----
        if (cyclesR.status === 'fulfilled') renderOodaTrend(cyclesR.value);
        else $('ooda-trend').hidden = true;
    }

    // renderOodaTrend draws the shadow-IT findings count per OODA cycle as
    // a sparkline: is risk rising or falling? Oldest-first polyline over the
    // recent window with the latest value dotted; hidden until two cycles
    // exist (a single point is not a trend). Hover or focus + arrow keys
    // reads any cycle's exact count and time.
    function renderOodaTrend(cycles) {
        const wrap = $('ooda-trend');
        const svg = $('ooda-trend-svg');
        const label = $('ooda-trend-label');
        const tip = $('ooda-trend-tip');
        if (!wrap || !svg || !label || !tip) return;
        const rows = (Array.isArray(cycles) ? cycles : []).slice().reverse();
        const vals = rows.map((c) => Number((c && c.findings_summary && c.findings_summary.shadow_it_count) || 0));
        if (vals.length < 2) { wrap.hidden = true; return; }
        const W = 120, H = 26, P = 3;
        const max = Math.max(1, ...vals);
        const step = (W - 2 * P) / (vals.length - 1);
        const pts = vals.map((v, i) => [P + i * step, H - P - (v / max) * (H - 2 * P)]);
        const times = rows.map((c) => {
            const d = new Date((c && c.finished_iso) || 0);
            return isNaN(d.getTime()) ? '' : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        });
        const NS = 'http://www.w3.org/2000/svg';
        svg.textContent = '';
        const line = document.createElementNS(NS, 'polyline');
        line.setAttribute('points', pts.map((p) => p[0].toFixed(1) + ',' + p[1].toFixed(1)).join(' '));
        line.setAttribute('fill', 'none');
        line.setAttribute('stroke', 'var(--accent)');
        line.setAttribute('stroke-width', '1.5');
        svg.appendChild(line);
        const last = pts[pts.length - 1];
        const dot = document.createElementNS(NS, 'circle');
        dot.setAttribute('cx', last[0].toFixed(1));
        dot.setAttribute('cy', last[1].toFixed(1));
        dot.setAttribute('r', '2');
        dot.setAttribute('fill', 'var(--accent)');
        svg.appendChild(dot);
        // Hover/focus highlight ring, moved to the active point.
        const hl = document.createElementNS(NS, 'circle');
        hl.setAttribute('r', '3.5');
        hl.setAttribute('fill', 'none');
        hl.setAttribute('stroke', 'var(--accent)');
        hl.setAttribute('stroke-width', '1.5');
        hl.setAttribute('opacity', '0');
        svg.appendChild(hl);

        const clamp = (n) => Math.max(0, Math.min(vals.length - 1, n));
        let active = -1;
        const showAt = (i) => {
            i = clamp(i);
            active = i;
            hl.setAttribute('cx', pts[i][0].toFixed(1));
            hl.setAttribute('cy', pts[i][1].toFixed(1));
            hl.setAttribute('opacity', '1');
            // Position the tooltip under the active point, in wrapper coords.
            const sr = svg.getBoundingClientRect();
            const wr = wrap.getBoundingClientRect();
            const px = (sr.left - wr.left) + (pts[i][0] / W) * sr.width;
            tip.textContent = (times[i] ? times[i] + ' · ' : '') + vals[i] + (vals[i] === 1 ? ' finding' : ' findings');
            tip.style.left = Math.round(px) + 'px';
            tip.hidden = false;
        };
        const hide = () => { active = -1; hl.setAttribute('opacity', '0'); tip.hidden = true; };

        svg.onmousemove = (e) => {
            const sr = svg.getBoundingClientRect();
            const vx = (e.clientX - sr.left) * (W / (sr.width || 1));
            showAt(Math.round((vx - P) / step));
        };
        svg.onmouseleave = hide;
        svg.onfocus = () => showAt(vals.length - 1);
        svg.onblur = hide;
        svg.onkeydown = (e) => {
            if (e.key === 'ArrowRight') { e.preventDefault(); showAt((active < 0 ? vals.length : active) + 1); }
            else if (e.key === 'ArrowLeft') { e.preventDefault(); showAt((active < 0 ? 1 : active) - 1); }
            else if (e.key === 'Home') { e.preventDefault(); showAt(0); }
            else if (e.key === 'End') { e.preventDefault(); showAt(vals.length - 1); }
            else if (e.key === 'Escape') { hide(); }
        };

        const first = vals[0];
        const now = vals[vals.length - 1];
        const delta = now - first;
        label.textContent = 'shadow findings ' + first + ' → ' + now +
            (delta === 0 ? ' · flat' : delta > 0 ? ' · +' + delta : ' · ' + delta);
        wrap.hidden = false;
    }

    // renderAuditStrip paints the newest operator/remediation actions as
    // chips: AUTHORIZE, extension_uninstall, worker triggers, backups. The
    // server already skips OODA_CYCLE telemetry (it has the Autonomy
    // section), so this just renders what comes back. Chips whose action
    // has an owning view render as buttons that jump there.
    const AUDIT_JUMP = {
        AUTHORIZE: 'shadow-it',
        extension_uninstall: 'extensions',
        extensions_refresh: 'extensions',
        ide_extension_uninstall: 'ide-extensions',
        ide_extensions_refresh: 'ide-extensions',
        view_save: 'graph',
        view_delete: 'graph',
    };

    function renderAuditStrip(entries) {
        const strip = $('ov-audit');
        const list = $('ov-audit-list');
        if (!strip || !list) return;
        const items = (entries || []).slice(0, 5);
        list.textContent = '';
        if (!items.length) { strip.hidden = true; return; }
        for (const e of items) {
            const jump = AUDIT_JUMP[e.action];
            const chip = document.createElement(jump ? 'button' : 'span');
            chip.className = 'audit-chip';
            if (jump) {
                chip.type = 'button';
                chip.title = 'Open ' + jump.replace(/-/g, ' ') + ' — ' + e.action;
                chip.addEventListener('click', () => switchView(jump));
            }
            const act = document.createElement('strong');
            act.textContent = e.action;
            chip.appendChild(act);
            const det = document.createElement('span');
            det.className = 'audit-chip-details';
            det.textContent = e.details;
            chip.appendChild(det);
            const when = document.createElement('time');
            when.setAttribute('datetime', e.ts);
            when.textContent = _timeAgo(Date.parse(e.ts) || 0);
            chip.appendChild(when);
            list.appendChild(chip);
        }
        strip.hidden = false;
    }

    // ---- lifecycle ----
    const enter = () => {
        if (!mounted) {
            mounted = true;
            document.querySelectorAll('[data-jump]').forEach((node) => {
                node.addEventListener('click', (event) => {
                    const target = node.dataset.jump;
                    if (!target) return;
                    if (node.tagName === 'A') event.preventDefault();
                    switchView(target);
                });
            });
            const runBtn = $('ooda-run-btn');
            if (runBtn) runBtn.addEventListener('click', async () => {
                runBtn.disabled = true;
                runBtn.textContent = 'Queuing…';
                try {
                    const res = await fetch('/api/ooda/trigger', { method: 'POST' });
                    if (res.status === 429) {
                        const data = await res.json();
                        HOUND.toast(`Cycle already running — retry in ${data.retry_after_sec}s`, { type: 'warning' });
                    } else if (res.ok) {
                        HOUND.toast('OODA cycle queued', { type: 'success' });
                    } else {
                        const data = await res.json().catch(() => ({}));
                        HOUND.toast(data.error || 'Could not queue cycle', { type: 'error' });
                    }
                } catch (e) {
                    HOUND.toast('Could not queue cycle', { type: 'error' });
                }
                cache.delete('/api/ooda/status');
                loadOoda();
            });
            // Re-render on resize (the SVG viewBox is cheap to redraw).
            let resizeRAF = null;
            window.addEventListener('resize', () => {
                if (!constellationData) return;
                cancelAnimationFrame(resizeRAF);
                resizeRAF = requestAnimationFrame(() => renderConstellation(constellationData));
            });

            // The graph is laid out in pixel coordinates, so it needs a
            // real re-render (not a viewBox scale) after a viewport
            // change; otherwise nodes sit outside a phone-sized SVG.
            let graphResizeTimer = null;
            window.addEventListener('resize', () => {
                if (activeView !== 'graph' || !currentData.nodes.length) return;
                clearTimeout(graphResizeTimer);
                graphResizeTimer = setTimeout(() => {
                    if (activeView === 'graph') {
                        renderGraph(currentData, _graphRenderOpts.filterDisconnected, _graphRenderOpts.keepBuiltins, true);
                    }
                }, 250);
            });
        }
        load();
        startPolling();
    };

    const exit = () => {
        stopPolling();
        HOUND.tooltip.hide();
    };

    HOUND.overview = { enter, exit, reload: load };
})();

// ========================================
// INIT
// ========================================
document.addEventListener('DOMContentLoaded', function () {
    loadThemePreference();
    loadExclusionSettings();
    wireTabs();
    HOUND.installModalBehaviour();

    const brand = document.getElementById('brand-home');
    if (brand) brand.addEventListener('click', () => switchView('overview'));

    // Cascade / Radar toggle. Delegated so the buttons can be
    // re-rendered without rebinding.
    const chartSwitch = document.querySelector('.chart-switch');
    if (chartSwitch) chartSwitch.addEventListener('click', (event) => {
        const btn = event.target.closest('.chart-switch-btn');
        if (!btn || !btn.dataset.chart) return;
        setBlastChartMode(btn.dataset.chart);
    });

    const themeBtn = document.getElementById('theme-toggle-btn');
    if (themeBtn) themeBtn.addEventListener('click', toggleTheme);

    const exportBtn = document.getElementById('shadow-export-csv-btn');
    if (exportBtn) exportBtn.addEventListener('click', exportShadowDetectionsCsv);
    // Every Shadow IT filter select is a server-side parameter; reload on
    // change. (Delegated on the view so none of them — risk, detection
    // type, software type, counts, first-seen window — can be forgotten
    // again; previously only Refresh picked up new values.)
    const shadowView = document.getElementById('shadow-it-view');
    if (shadowView) shadowView.addEventListener('change', (e) => {
        if (e.target && e.target.tagName === 'SELECT' &&
            typeof loadShadowITDetections === 'function') {
            loadShadowITDetections();
        }
    });
    const blastExport = document.getElementById('blast-export-csv-btn');
    if (blastExport) blastExport.addEventListener('click', exportBlastCsv);

    const searchInput = document.getElementById('search-input');
    if (searchInput) {
        searchInput.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') searchNodes();
        });
    }

    const nodeTypeFilter = document.getElementById('node-type-filter');
    if (nodeTypeFilter) nodeTypeFilter.addEventListener('change', searchNodes);
    // Team/platform selects are global scope controls: TeamPlatformScope
    // already schedules the graph refresh (and loadGraph routes active
    // searches through searchNodes), so no duplicate change handler here.

    // Esc also closes popovers (modals are handled by HOUND).
    document.addEventListener('keydown', (e) => {
        if (e.key !== 'Escape') return;
        // An open modal or command palette owns Escape; do not also clear
        // the graph selection underneath it.
        if (document.querySelector('.modal-overlay.visible')) return;
        const cmdk = document.getElementById('cmdk');
        if (cmdk && !cmdk.hidden) return;
        const pop = document.getElementById('enricher-popover');
        if (pop) pop.hidden = true;
        HOUND.tooltip.hide();
        if (activeView === 'graph') {
            if (_graphFocusId) clearGraphFocus();
            else clearGraphSelection();
        }
    });

    // Graph keyboard shortcuts: + / - zoom, 0 fits. Ignored while
    // typing so the search box keeps its characters.
    document.addEventListener('keydown', (e) => {
        if (activeView !== 'graph') return;
        const tag = (e.target && e.target.tagName || '').toLowerCase();
        if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.metaKey || e.ctrlKey) return;
        if (e.key === '+' || e.key === '=') { e.preventDefault(); zoomGraphBy(1.35); }
        else if (e.key === '-') { e.preventDefault(); zoomGraphBy(1 / 1.35); }
        else if (e.key === '0') { e.preventDefault(); fitGraph(); }
        else if (e.key === 'p' || e.key === 'P') { e.preventDefault(); togglePin(_graphSelected); }
    });

    const copyBtn = document.getElementById('graph-selection-copy');
    if (copyBtn) copyBtn.addEventListener('click', async () => {
        const card = document.getElementById('graph-selection');
        const id = card && card.dataset.nodeId;
        if (!id) return;
        try {
            await copyTextToClipboard(id);
            HOUND.toast('Node ID copied', { type: 'success', duration: 2400 });
        } catch (err) {
            HOUND.toast('Copy failed — clipboard blocked', { type: 'error' });
        }
    });

    loadTeams();
    loadPlatforms();
    loadLabels();
    // Deep links: a #scope=… hash reproduces the exact filtered view.
    // Applied before the first loadGraph so the initial fetch is scoped
    // and no duplicate reload fires when the Graph tab is entered.
    _readScopeHash();
    loadGraph();
    refreshTopbarMeta();

    _wireEnricherUI();
    refreshEnricherStatus();
    setInterval(refreshEnricherStatus, 30000);

    _wireExtensionsUI();
    _wireSoftwareUniverseUI();
    _initGraphColorMode();
    _initGraphLayoutMode();
    _initGraphViewsUI();
    _initHideBuiltinToggle();
    renderPinTray();
    _renderGraphTrail();
    const pinBtn = document.getElementById('graph-selection-pin');
    if (pinBtn) pinBtn.addEventListener('click', () => togglePin(_graphSelected));
    const authBtn = document.getElementById('graph-selection-authorize');
    if (authBtn) authBtn.addEventListener('click', () => {
        const d = _graphSelected;
        if (!d || d.type !== 'software') return;
        authorizeSoftware(d.name, d.display_name || d.name, () => {
            // Invalidate the cached flag map so the refetch drops the flag,
            // then repaint in place: rings repaint when the fetch resolves,
            // the card re-renders (and hides the button) after.
            _shadowFlagPromise = null;
            ensureShadowFlags().then(() => {
                if (_graphSelected) showGraphSelection(_graphSelected);
            });
        });
    });
    _initRelationshipUI();

    // First visit lands on the Command Deck; returning operators get
    // the tab they left. `hound.lastView` is written by switchView().
    const saved = HOUND.store.get('hound.lastView', null);
    const initial = saved && document.getElementById(saved + '-view') ? saved : 'overview';
    switchView(initial);
});

// ========================================
// SOFTWARE UNIVERSE — repackaged software treemap
// ========================================
// Three ways to slice the fleet's software: category buckets (drillable
// into categories), product families and vendors. Tiles are sized by host
// coverage; clicking one scopes the Graph view through SoftwareScope and
// jumps there, so the taxonomy and the graph are one continuous motion.
let _swData = null;        // {categories, families, vendors}
let _swGroup = 'bucket';   // bucket | family | vendor
let _swDrill = null;       // bucket name when drilled into categories

function _fetchJSONOrThrow(url) {
    return fetch(url).then((response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status} for ${url}`);
        return response.json();
    });
}

function loadSoftwareUniverse() {
    const statusEl = document.getElementById('software-status');
    if (statusEl) statusEl.textContent = 'Loading software universe…';
    Promise.all([
        _fetchJSONOrThrow('/api/categories'),
        _fetchJSONOrThrow('/api/families'),
        _fetchJSONOrThrow('/api/vendors'),
    ]).then(([cats, fams, vends]) => {
        _swData = {
            categories: (cats && cats.buckets) || [],
            families: (fams && fams.families) || [],
            vendors: (vends && vends.vendors) || [],
        };
        renderSoftwareTreemap();
        if (statusEl) statusEl.textContent = '';
    }).catch((err) => {
        console.error('software universe load failed:', err);
        if (statusEl) statusEl.textContent = 'Could not load the software universe: ' + err.message;
    });
}

function _swTiles() {
    if (!_swData) return [];
    if (_swGroup === 'family') {
        return _swData.families
            .filter((f) => (f.host_count || f.software_count || 0) > 0)
            .slice(0, 250)
            .map((f) => ({
                key: 'family:' + f.slug,
                name: f.name || f.slug,
                value: f.host_count || f.software_count,
                sub: f.software_count + ' packages · grouped by ' + (f.confidence || 'stem'),
                scope: { family: f.slug },
            }));
    }
    if (_swGroup === 'vendor') {
        return _swData.vendors
            .filter((v) => v.slug && v.slug !== 'unknown' && (v.host_count || v.software_count || 0) > 0)
            .slice(0, 250)
            .map((v) => ({
                key: 'vendor:' + v.slug,
                name: v.slug,
                value: v.host_count || v.software_count,
                sub: v.software_count + ' packages',
                scope: { vendor: v.slug },
            }));
    }
    if (_swDrill) {
        const bucket = _swData.categories.find((b) => b.name === _swDrill);
        return ((bucket && bucket.categories) || [])
            .filter((c) => (c.software_count || 0) > 0)
            .map((c) => ({
                key: 'category:' + c.slug,
                name: c.name,
                value: c.software_count,
                sub: c.software_count + ' packages · ' + c.host_count + ' hosts',
                scope: { category: c.slug },
            }));
    }
    return _swData.categories
        .filter((b) => (b.software_count || 0) > 0)
        .map((b) => ({
            key: 'bucket:' + b.name,
            name: b.name,
            value: b.software_count,
            sub: b.software_count + ' packages · ' + b.host_count + ' hosts',
            drill: b.name,
        }));
}

function _swTruncate(text, max) {
    if (!text) return '';
    const m = Math.max(4, Math.floor(max));
    return text.length > m ? text.slice(0, m - 1) + '…' : text;
}

function renderSoftwareTreemap() {
    const hostEl = document.getElementById('software-treemap');
    if (!hostEl) return;
    const host = d3.select(hostEl);
    host.selectAll('*').remove();
    _renderSoftwareCrumbs();
    if (!_swData) return;
    const width = hostEl.clientWidth;
    const height = hostEl.clientHeight;
    if (!width || !height) return; // view hidden; VIEWS.software re-renders on enter

    const tiles = _swTiles().sort((a, b) => b.value - a.value);
    if (!tiles.length) {
        host.append('div').attr('class', 'software-empty')
            .text('No software data in this grouping yet — run an ETL cycle first.');
        return;
    }

    const color = d3.scaleOrdinal()
        .domain(tiles.map((t) => t.name))
        .range(d3.schemeTableau10.concat(d3.schemeSet3));

    const root = d3.hierarchy({ children: tiles }).sum((d) => d.value || 0);
    d3.treemap()
        .size([width, height])
        .paddingOuter(2)
        .paddingInner(2)
        .paddingTop(2)
        .round(true)(root);

    const svg = host.append('svg')
        .attr('width', width)
        .attr('height', height)
        .attr('role', 'img')
        .attr('aria-label', 'Software category treemap');

    const active = SoftwareScope.get();
    const cell = svg.selectAll('g.sw-cell')
        .data(root.leaves())
        .enter().append('g')
        .attr('class', 'sw-cell')
        .attr('tabindex', 0)
        .attr('role', 'button')
        .attr('aria-label', (d) => `${d.data.name}: ${d.data.sub || d.data.value || ''}`)
        .attr('transform', (d) => `translate(${d.x0},${d.y0})`)
        .style('cursor', 'pointer')
        .on('click', (event, d) => _swTileClick(d.data))
        .on('keydown', (event, d) => {
            if (event.key === 'Enter' || event.key === ' ' || event.key === 'Spacebar') {
                event.preventDefault();
                _swTileClick(d.data);
            }
        });

    cell.append('rect')
        .attr('width', (d) => Math.max(0, d.x1 - d.x0))
        .attr('height', (d) => Math.max(0, d.y1 - d.y0))
        .attr('rx', 3)
        .attr('fill', (d) => color(d.data.name))
        .attr('fill-opacity', 0.82)
        .attr('stroke', (d) => {
            if (!d.data.scope) return 'none';
            const keys = Object.keys(d.data.scope);
            return keys.every((k) => active[k] === d.data.scope[k]) ? 'var(--accent)' : 'none';
        })
        .attr('stroke-width', 2);

    // Name + counts only when the tile has room for them.
    cell.each(function (d) {
        const w = d.x1 - d.x0;
        const h = d.y1 - d.y0;
        if (w < 46 || h < 24) return;
        const g = d3.select(this);
        g.append('text')
            .attr('class', 'sw-cell-name')
            .attr('x', 6).attr('y', 15)
            .text(_swTruncate(d.data.name, w / 7));
        if (h >= 44 && w >= 90) {
            g.append('text')
                .attr('class', 'sw-cell-sub')
                .attr('x', 6).attr('y', 31)
                .text(_swTruncate(d.data.sub || '', w / 6.4));
        }
    });
}

function _swTileClick(tile) {
    if (tile.drill) {
        _swDrill = tile.drill;
        renderSoftwareTreemap();
        return;
    }
    if (!tile.scope) return;
    // A treemap tile is a complete taxonomy choice; replace prior
    // category/family/vendor fields instead of intersecting them.
    SoftwareScope.set(Object.assign({
        category: '', family: '', vendor: '', kinds: '', source: '', risk_bands: ''
    }, tile.scope));
    const label = Object.entries(tile.scope).map(([k, v]) => `${k}=${v}`).join(', ');
    HOUND.toast('Scoped the Graph to ' + label, { type: 'success', duration: 2200 });
    switchView('graph');
}

function _renderSoftwareCrumbs() {
    const el = document.getElementById('software-crumbs');
    if (!el) return;
    el.textContent = '';
    if (_swGroup !== 'bucket') { el.hidden = true; return; }
    el.hidden = false;
    const mk = (text, onClick, current) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'software-crumb' + (current ? ' current' : '');
        b.textContent = text;
        if (onClick && !current) b.addEventListener('click', onClick);
        return b;
    };
    el.appendChild(mk('All buckets', () => { _swDrill = null; renderSoftwareTreemap(); }, !_swDrill));
    if (_swDrill) {
        const sep = document.createElement('span');
        sep.className = 'software-crumb-sep';
        sep.textContent = '›';
        el.appendChild(sep);
        el.appendChild(mk(_swDrill, null, true));
    }
}

function _wireSoftwareUniverseUI() {
    document.querySelectorAll('[data-sw-group]').forEach((btn) => {
        btn.addEventListener('click', () => {
            _swGroup = btn.dataset.swGroup;
            _swDrill = null;
            document.querySelectorAll('[data-sw-group]').forEach((b) => {
                const active = b === btn;
                b.classList.toggle('active', active);
                b.setAttribute('aria-checked', active ? 'true' : 'false');
            });
            renderSoftwareTreemap();
        });
    });
    // The treemap measures its container; a resize while the view is open
    // has to re-run the layout or the tiles keep the old dimensions.
    window.addEventListener('resize', () => {
        if (activeView === 'software' && _swData) renderSoftwareTreemap();
    });
}

// ========================================
// PINNED NODES — localStorage-backed pin tray
// ========================================
const _PIN_STORE_KEY = 'hound.pinnedNodes';
const _PIN_LIMIT = 24;

function _getPins() {
    try {
        const arr = JSON.parse(HOUND.store.get(_PIN_STORE_KEY, '[]'));
        return Array.isArray(arr) ? arr.filter((p) => p && p.id) : [];
    } catch (e) { return []; }
}

function _setPins(pins) {
    HOUND.store.set(_PIN_STORE_KEY, JSON.stringify(pins.slice(0, _PIN_LIMIT)));
    renderPinTray();
    _applyPinGlyphs();
    _syncPinButton();
}

function togglePin(node) {
    if (!node || !node.id) return;
    const pins = _getPins();
    const idx = pins.findIndex((p) => p.id === node.id);
    const name = node.display_name || node.name || node.id;
    if (idx >= 0) {
        pins.splice(idx, 1);
        HOUND.toast('Unpinned ' + name, { duration: 1800 });
    } else {
        pins.unshift({ id: node.id, name, type: node.type || '' });
        HOUND.toast('Pinned ' + name, { type: 'success', duration: 1800 });
    }
    _setPins(pins);
}

function renderPinTray() {
    const tray = document.getElementById('graph-pin-tray');
    const chipsEl = document.getElementById('graph-pin-tray-chips');
    if (!tray || !chipsEl) return;
    const pins = _getPins();
    tray.hidden = pins.length === 0;
    chipsEl.textContent = '';
    pins.forEach((pin) => {
        const chip = document.createElement('span');
        chip.className = 'pin-chip pin-chip-' + (pin.type || 'node');
        const go = document.createElement('button');
        go.type = 'button';
        go.className = 'pin-chip-go';
        go.textContent = pin.name;
        go.title = 'Select ' + pin.name;
        go.addEventListener('click', () => focusPinnedNode(pin));
        const x = document.createElement('button');
        x.type = 'button';
        x.className = 'pin-chip-x';
        x.setAttribute('aria-label', 'Unpin ' + pin.name);
        x.textContent = '×';
        x.addEventListener('click', () => togglePin(pin));
        chip.append(go, x);
        chipsEl.appendChild(chip);
    });
}

function focusPinnedNode(pin) {
    if (activeView !== 'graph') switchView('graph');
    const nodes = (currentData && currentData.nodes) || [];
    const found = nodes.find((n) => n.id === pin.id);
    if (found) {
        selectGraphNode(found);
        applyGraphFocus(pin.id);
    } else {
        HOUND.toast(pin.name + ' is not in the current graph view', { duration: 2400 });
    }
}

function _applyPinGlyphs() {
    const ids = new Set(_getPins().map((p) => p.id));
    d3.selectAll('#graph .node').classed('pinned', (n) => ids.has(n.id));
}

function _syncPinButton() {
    const btn = document.getElementById('graph-selection-pin');
    if (!btn || !_graphSelected) return;
    const pinned = _getPins().some((p) => p.id === _graphSelected.id);
    btn.textContent = pinned ? 'Unpin' : 'Pin';
}

// ========================================
// SAVED VIEWS (B4) — localStorage-backed named snapshots
// ========================================
// A saved view is {name, ts, scope, layout, colorMode, pins}: the whole
// graph reading state in one entry. V1 lives in localStorage (HOUND.store);
// promote to config/views.json when views deserve sharing. Restoring writes
// the scope through the same _applyScopeParams path a #scope= deep link
// uses, so a saved view and a shared link reproduce the same filtered graph.
const _VIEWS_STORE_KEY = 'hound.savedViews';
const _VIEWS_LIMIT = 20;

// _serverViews holds the shared list from GET /api/views (newest first);
// null means the server store is unreachable and the module falls back to
// the localStorage V1 behaviour. When non-null the popover lists the
// shared views and saves/deletes go to config/views.json on the server.
let _serverViews = null;

function _refreshServerViews() {
    return _fetchJSONOrThrow('/api/views')
        .then((data) => {
            _serverViews = Array.isArray(data && data.views) ? data.views : [];
        })
        .catch(() => { _serverViews = null; })
        .then(() => { renderSavedViewsList(); });
}

function _getSavedViews() {
    try {
        const arr = JSON.parse(HOUND.store.get(_VIEWS_STORE_KEY, '[]'));
        if (!Array.isArray(arr)) return [];
        return arr.filter((v) => v && typeof v.name === 'string' && v.name);
    } catch (e) { return []; }
}

function _setSavedViews(views) {
    HOUND.store.set(_VIEWS_STORE_KEY, JSON.stringify(views.slice(0, _VIEWS_LIMIT)));
    renderSavedViewsList();
}

function _timeAgo(ts) {
    const s = Math.max(0, Math.floor((Date.now() - Number(ts || 0)) / 1000));
    if (s < 60) return 'just now';
    const m = Math.floor(s / 60);
    if (m < 60) return m + 'm ago';
    const h = Math.floor(m / 60);
    if (h < 24) return h + 'h ago';
    return Math.floor(h / 24) + 'd ago';
}

function _saveCurrentView(rawName) {
    const name = String(rawName || '').trim();
    if (!name) {
        HOUND.toast('Name your view first', { duration: 2000 });
        const input = document.getElementById('graph-views-name');
        if (input) input.focus();
        return;
    }
    const view = {
        name,
        ts: Date.now(),
        scope: _currentScopeParams().toString(),
        layout: _graphLayoutMode,
        colorMode: _graphColorMode,
        pins: _getPins().map((p) => ({ id: p.id, name: p.name, type: p.type || '' })),
    };
    const clearInput = () => {
        const input = document.getElementById('graph-views-name');
        if (input) input.value = '';
    };
    // Server first: views live in config/views.json so every operator sees
    // them. The localStorage V1 path stays as the offline fallback.
    fetch('/api/views', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            name: view.name,
            scope: view.scope,
            layout: view.layout,
            colorMode: view.colorMode,
            pins: view.pins,
        }),
    })
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status))))
        .then((res) => {
            _serverViews = Array.isArray(res.views) ? res.views : [];
            clearInput();
            renderSavedViewsList();
            HOUND.toast('Saved view "' + name + '" (shared)', { type: 'success', duration: 1800 });
        })
        .catch(() => {
            const views = _getSavedViews();
            const idx = views.findIndex((v) => v.name.toLowerCase() === name.toLowerCase());
            if (idx >= 0) views[idx] = view; // same name = update in place
            else views.unshift(view);
            _setSavedViews(views);
            // The server list is unavailable: fall back to local storage so
            // the view the user just saved is actually visible in the
            // popover instead of vanishing behind a "(local)" toast.
            _serverViews = null;
            renderSavedViewsList();
            clearInput();
            HOUND.toast((idx >= 0 ? 'Updated view "' : 'Saved view "') + name + '" (local)', { type: 'success', duration: 1800 });
        });
}

function _deleteSavedView(name) {
    if (_serverViews !== null) {
        fetch('/api/views/' + encodeURIComponent(name), { method: 'DELETE' })
            .then((r) => (r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status))))
            .then((res) => {
                _serverViews = Array.isArray(res.views) ? res.views : [];
                renderSavedViewsList();
                HOUND.toast('Deleted view "' + name + '"', { duration: 1800 });
            })
            .catch(() => {
                HOUND.toast('Could not delete view "' + name + '"', { type: 'error', duration: 2400 });
            });
        return;
    }
    _setSavedViews(_getSavedViews().filter((v) => v.name !== name));
    HOUND.toast('Deleted view "' + name + '"', { duration: 1800 });
}

// _copyViewLink copies a #view=<name> deep link so a shared view can be
// sent to another operator: opening it fetches the server list and loads
// the named view (scope, layout, colours, pins) exactly.
function _copyViewLink(name) {
    const url = location.origin + location.pathname + '#view=' + encodeURIComponent(name);
    const done = () => HOUND.toast('Share link copied', { type: 'success', duration: 1800 });
    const fail = () => HOUND.toast('Copy failed — clipboard blocked', { type: 'error', duration: 2400 });
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(url).then(done, fail);
    } else {
        fail();
    }
}

function _viewMeta(v) {
    const bits = [];
    bits.push(v.scope ? (v.scope.length > 48 ? v.scope.slice(0, 48) + '…' : v.scope) : 'no scope');
    if (v.layout && v.layout !== 'force') bits.push(v.layout);
    if (v.colorMode && v.colorMode !== 'type') bits.push('color: ' + v.colorMode);
    const pins = Array.isArray(v.pins) ? v.pins.length : 0;
    if (pins) bits.push(pins + ' pin' + (pins === 1 ? '' : 's'));
    bits.push(_timeAgo(v.ts));
    return bits.join(' · ');
}

function _loadSavedView(v) {
    if (!v) return;
    // Scope: exact restore, including clearing fields the view never had.
    let params;
    try { params = new URLSearchParams(v.scope || ''); } catch (e) { params = new URLSearchParams(); }
    _scopeHashPaused = true;
    try { _applyScopeParams(params, true); } finally { _scopeHashPaused = false; }
    _writeScopeHash();
    // Layout + colour mode: set the module state, its persisted preference
    // and the toolbar select, then re-render the payload already on screen.
    if (_GRAPH_LAYOUT_MODES.includes(v.layout)) {
        _graphLayoutMode = v.layout;
        HOUND.store.set('hound.graphLayoutMode', v.layout);
        const sel = document.getElementById('graph-layout-mode');
        if (sel) sel.value = v.layout;
    }
    if (_GRAPH_COLOR_MODES.includes(v.colorMode)) {
        _graphColorMode = v.colorMode;
        HOUND.store.set('hound.graphColorMode', v.colorMode);
        const sel = document.getElementById('graph-color-mode');
        if (sel) sel.value = v.colorMode;
    }
    // Pins: replace the tray wholesale (the view owns its pins).
    _setPins(Array.isArray(v.pins) ? v.pins.filter((p) => p && p.id) : []);
    toggleGraphViewsPopover(false);
    // Re-fetch under the restored scope (or mark stale so the next
    // switch-to-Graph picks it up); meanwhile re-render what is on screen
    // so layout/colour changes land immediately.
    _scheduleGraphRefresh('saved-view');
    if (currentData && currentData.nodes) renderGraph(currentData);
    HOUND.toast('Loaded view "' + v.name + '"', { type: 'success', duration: 1800 });
}

function renderSavedViewsList() {
    const list = document.getElementById('graph-views-list');
    const empty = document.getElementById('graph-views-empty');
    const count = document.getElementById('graph-views-count');
    const shared = _serverViews !== null;
    const views = shared ? _serverViews : _getSavedViews();
    if (count) {
        count.textContent = String(views.length);
        count.hidden = views.length === 0;
    }
    if (!list) return;
    if (empty) {
        empty.hidden = views.length > 0;
        empty.textContent = shared
            ? 'No shared views yet — save the current graph to share it.'
            : 'No saved views yet.';
    }
    list.textContent = '';
    views.forEach((v) => {
        const row = document.createElement('div');
        row.className = 'view-row';
        const load = document.createElement('button');
        load.type = 'button';
        load.className = 'view-row-main';
        load.title = 'Load view "' + v.name + '"';
        const nameEl = document.createElement('span');
        nameEl.className = 'view-row-name';
        nameEl.textContent = v.name;
        if (shared) {
            const badge = document.createElement('span');
            badge.className = 'view-row-badge';
            badge.textContent = 'shared';
            nameEl.appendChild(badge);
        }
        const metaEl = document.createElement('span');
        metaEl.className = 'view-row-meta';
        metaEl.textContent = _viewMeta(v);
        load.append(nameEl, metaEl);
        load.addEventListener('click', () => _loadSavedView(v));
        const x = document.createElement('button');
        x.type = 'button';
        x.className = 'view-row-x';
        x.setAttribute('aria-label', 'Delete view ' + v.name);
        x.textContent = '×';
        x.addEventListener('click', (e) => { e.stopPropagation(); _deleteSavedView(v.name); });
        if (shared) {
            const link = document.createElement('button');
            link.type = 'button';
            link.className = 'view-row-link';
            link.textContent = '⧉';
            link.title = 'Copy share link';
            link.setAttribute('aria-label', 'Copy share link for view ' + v.name);
            link.addEventListener('click', (e) => { e.stopPropagation(); _copyViewLink(v.name); });
            row.append(load, link, x);
        } else {
            row.append(load, x);
        }
        list.appendChild(row);
    });
}

function toggleGraphViewsPopover(forceState) {
    const pop = document.getElementById('graph-views-popover');
    const btn = document.getElementById('graph-views-toggle');
    if (!pop || !btn) return;
    const willOpen = (forceState !== undefined) ? !!forceState : pop.hidden;
    if (willOpen) {
        renderSavedViewsList();
        // Re-pull the shared list so another operator's saves/deletes show
        // up without a page reload (cached state renders first).
        _refreshServerViews();
        // Fixed positioning under the button (viewport coords), clamped so
        // the panel never hangs off the right edge.
        const r = btn.getBoundingClientRect();
        pop.style.top = (r.bottom + 6) + 'px';
        pop.style.left = Math.max(8, Math.min(r.left, window.innerWidth - 356)) + 'px';
        // Unhide before focusing: focus() on an element inside a hidden
        // subtree is a no-op, so the name input would never take focus.
        pop.hidden = false;
        const input = document.getElementById('graph-views-name');
        if (input) input.focus();
    }
    pop.hidden = !willOpen;
    btn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
}

function _initGraphViewsUI() {
    const btn = document.getElementById('graph-views-toggle');
    const pop = document.getElementById('graph-views-popover');
    if (!btn || !pop) return;
    btn.addEventListener('click', () => toggleGraphViewsPopover());
    const saveBtn = document.getElementById('graph-views-save');
    const nameInput = document.getElementById('graph-views-name');
    if (saveBtn) saveBtn.addEventListener('click', () => _saveCurrentView(nameInput ? nameInput.value : ''));
    if (nameInput) nameInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { e.preventDefault(); _saveCurrentView(nameInput.value); }
    });
    renderSavedViewsList();
    const serverViewsReady = _refreshServerViews();
    // #view=<name> deep link: the other half of sharing — once the server
    // list arrives, load the named view (scope, layout, colours, pins).
    const viewMatch = location.hash.match(/^#view=(.+)$/);
    if (viewMatch) {
        let viewName;
        try { viewName = decodeURIComponent(viewMatch[1]); } catch (e) { viewName = viewMatch[1]; }
        serverViewsReady.then(() => {
            const v = (_serverViews || []).find((x) => x && x.name === viewName);
            if (v) _loadSavedView(v);
            else HOUND.toast('View "' + viewName + '" not found on this server', { type: 'error', duration: 3000 });
        });
    }
    // Outside click + Escape close (same pattern as the labels popover).
    document.addEventListener('click', (e) => {
        if (pop.hidden) return;
        if (pop.contains(e.target) || btn.contains(e.target)) return;
        toggleGraphViewsPopover(false);
    });
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && !pop.hidden) {
            toggleGraphViewsPopover(false);
            btn.focus(); // keyboard users land back on the control that opened it
        }
    });
}

// ========================================
// NODE CONTEXT MENU — right-click = Explore around / pin / copy
// ========================================
// B3's "right-click on the canvas opens Explore around". The menu
// reuses the inspector's presets verbatim, plus Pin/Unpin and Copy ID.
let _nodeCtxMenu = null;

function _closeNodeCtxMenu() {
    if (_nodeCtxMenu) { _nodeCtxMenu.remove(); _nodeCtxMenu = null; }
}

function _openNodeCtxMenu(event, d) {
    _closeNodeCtxMenu();
    const menu = document.createElement('div');
    menu.className = 'node-ctx-menu';
    menu.setAttribute('role', 'menu');
    ( _PIVOT_PRESETS[d.type] || []).forEach((preset) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.setAttribute('role', 'menuitem');
        b.textContent = preset.label;
        b.addEventListener('click', () => { _closeNodeCtxMenu(); pivotGraph(d, preset); });
        menu.appendChild(b);
    });
    const sep = () => {
        const s = document.createElement('div');
        s.className = 'node-ctx-sep';
        menu.appendChild(s);
    };
    if (menu.children.length) sep();
    const pinB = document.createElement('button');
    pinB.type = 'button';
    pinB.setAttribute('role', 'menuitem');
    pinB.textContent = _getPins().some((p) => p.id === d.id) ? 'Unpin' : 'Pin';
    pinB.addEventListener('click', () => { _closeNodeCtxMenu(); togglePin(d); });
    menu.appendChild(pinB);
    const copyB = document.createElement('button');
    copyB.type = 'button';
    copyB.setAttribute('role', 'menuitem');
    copyB.textContent = 'Copy node ID';
    copyB.addEventListener('click', () => {
        _closeNodeCtxMenu();
        copyTextToClipboard(d.id)
            .then(() => HOUND.toast('Node ID copied', { type: 'success', duration: 1800 }))
            .catch(() => HOUND.toast('Copy failed — clipboard blocked', { duration: 1800 }));
    });
    menu.appendChild(copyB);
    document.body.appendChild(menu);
    const pad = 8;
    const w = menu.offsetWidth || 180;
    const h = menu.offsetHeight || 200;
    menu.style.left = Math.min(event.clientX, window.innerWidth - w - pad) + 'px';
    menu.style.top = Math.min(event.clientY, window.innerHeight - h - pad) + 'px';
    _nodeCtxMenu = menu;
}

document.addEventListener('click', (e) => {
    if (_nodeCtxMenu && !_nodeCtxMenu.contains(e.target)) _closeNodeCtxMenu();
});
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') _closeNodeCtxMenu();
});

// ========================================
// RELATIONSHIPS — pairwise paths between pinned nodes
// ========================================
// "Pin a few systems, users or software, then find how they relate in one
// click." The button on the pin tray calls /api/relationships/paths with the
// newest pins (server caps at 8 ids = 28 pairs) and renders the result in a
// modal: summary stats, one chain per pair, and a jump into the graph for
// any pair or for the whole union subgraph.
const _REL_MAX_IDS = 8; // must match the server cap (maxRelationshipIDs)
let _relData = null;
let _relEscHandler = null;

function _relName(id) {
    if (_relData) {
        const n = (_relData.nodes || []).find((x) => x.id === id);
        if (n) return n.display_name || n.name || id;
    }
    const p = _getPins().find((x) => x.id === id);
    return p ? p.name : id;
}

async function findPinnedRelationships() {
    const pins = _getPins();
    if (pins.length < 2) {
        HOUND.toast('Pin at least two nodes, then find relationships', { duration: 2600 });
        return;
    }
    const ids = pins.slice(0, _REL_MAX_IDS).map((p) => p.id);
    const hopsSel = document.getElementById('graph-rel-hops');
    const hops = parseInt(hopsSel ? hopsSel.value : '4', 10) || 4;
    const btn = document.getElementById('graph-find-rels');
    if (btn) { btn.disabled = true; btn.textContent = 'Finding…'; }
    try {
        const r = await fetch(`/api/relationships/paths?ids=${encodeURIComponent(ids.join(','))}&max_hops=${hops}`);
        let data = null;
        try { data = await r.json(); } catch (e) { /* non-JSON error body */ }
        if (!r.ok) {
            const msg = (data && (data.message || data.error)) || `Relationships query failed (HTTP ${r.status})`;
            HOUND.toast(msg, { type: 'error', duration: 3600 });
            return;
        }
        _relData = data;
        _renderRelationshipModal(data);
        openRelationshipModal();
    } catch (e) {
        HOUND.toast('Relationships query failed: ' + e.message, { type: 'error', duration: 3600 });
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Find relationships'; }
    }
}

// "Expand all" (B2): the direct neighbourhood of every pinned node, drawn
// as one merged graph. Each pin contributes its depth-1 ego network from
// /api/correlate (B1 scope rides along); nodes dedupe by id, links by
// source|target|type, so overlapping neighbourhoods collapse instead of
// doubling edges. Pins beyond _REL_MAX_IDS are skipped, like Find
// relationships.
async function _expandAllPinned() {
    const pins = _getPins();
    if (!pins.length) {
        HOUND.toast('Pin at least one node, then expand it', { duration: 2600 });
        return;
    }
    const btn = document.getElementById('graph-expand-pins');
    if (btn) { btn.disabled = true; btn.textContent = 'Expanding…'; }
    try {
        const caps = pins.slice(0, _REL_MAX_IDS);
        const results = await Promise.all(caps.map((p) =>
            _fetchJSONOrThrow(`/api/correlate?id=${encodeURIComponent(p.id)}&depth=1${_scopeQuerySuffix()}`)
                .catch(() => null)));
        const nodeMap = new Map();
        const linkKeys = new Set();
        const links = [];
        let expanded = 0;
        results.forEach((data) => {
            if (!data || data.error || !(data.nodes || []).length) return;
            expanded++;
            (data.nodes || []).forEach((n) => { if (!nodeMap.has(n.id)) nodeMap.set(n.id, n); });
            (data.links || []).forEach((l) => {
                const key = `${l.source}|${l.target}|${l.type}`;
                if (linkKeys.has(key)) return;
                linkKeys.add(key);
                links.push(l);
            });
        });
        if (!expanded) {
            showStatus('No neighbourhood found for the pinned nodes', true);
            return;
        }
        _pushGraphTrail(`Pinned ×${caps.length}`);
        const merged = { nodes: Array.from(nodeMap.values()), links };
        currentData = merged;
        renderGraph(merged);
        showStatus(`${merged.nodes.length} nodes around ${expanded} pinned node(s)`);
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Expand all'; }
    }
}

function _relChip(text, cls) {
    const el = document.createElement('span');
    el.className = 'relationship-chip' + (cls ? ' ' + cls : '');
    el.textContent = text;
    return el;
}

function _renderRelationshipModal(data) {
    const summaryEl = document.getElementById('relationship-summary');
    const pairsEl = document.getElementById('relationship-pairs');
    if (!summaryEl || !pairsEl) return;
    summaryEl.textContent = '';
    pairsEl.textContent = '';

    const s = data.summary || {};
    summaryEl.appendChild(_relChip(`${s.pairs_connected || 0} / ${s.pairs_total || 0} pairs connected`, 'relationship-chip-key'));
    if (s.pairs_connected > 0) {
        summaryEl.appendChild(_relChip(`avg ${s.avg_hops} hops`));
        summaryEl.appendChild(_relChip(`deepest ${s.max_path_hops} hops`));
    }
    if (s.shared_nodes) {
        summaryEl.appendChild(_relChip(`${s.shared_nodes} shared nodes`, 'relationship-chip-shared'));
    }
    summaryEl.appendChild(_relChip(`${(data.nodes || []).length} nodes · ${(data.links || []).length} edges`));
    const unresolved = s.unresolved || [];
    if (unresolved.length) {
        const note = document.createElement('p');
        note.className = 'relationship-unresolved';
        note.textContent = `No path within ${data.max_hops} hops: ` + unresolved.join('; ');
        summaryEl.appendChild(note);
    }

    (data.pairs || []).forEach((pair, idx) => {
        const row = document.createElement('div');
        row.className = 'relationship-pair' + (pair.found ? '' : ' relationship-pair-empty');

        const chain = document.createElement('div');
        chain.className = 'relationship-pair-chain';
        const from = document.createElement('span');
        from.className = 'relationship-pair-node';
        from.textContent = _relName(pair.from);
        chain.appendChild(from);
        if (pair.found) {
            (pair.via || []).forEach((vid) => {
                const sep = document.createElement('span');
                sep.className = 'relationship-pair-arrow';
                sep.textContent = '→';
                chain.appendChild(sep);
                const mid = document.createElement('span');
                mid.className = 'relationship-pair-via';
                mid.textContent = _relName(vid);
                chain.appendChild(mid);
            });
            const sep = document.createElement('span');
            sep.className = 'relationship-pair-arrow';
            sep.textContent = '→';
            chain.appendChild(sep);
        }
        const to = document.createElement('span');
        to.className = 'relationship-pair-node';
        to.textContent = _relName(pair.to);
        chain.appendChild(to);
        row.appendChild(chain);

        if (pair.found) {
            const shared = pair.shared_ids || [];
            if (shared.length) {
                const chip = _relChip(`${shared.length} shared${pair.shared_truncated ? '+' : ''}`, 'relationship-chip-shared');
                chip.title = shared.slice(0, 12).map(_relName).join(', ')
                    + (shared.length > 12 ? ', …' : '');
                row.appendChild(chip);
                const preview = document.createElement('span');
                preview.className = 'relationship-pair-shared-preview';
                preview.textContent = shared.slice(0, 3).map(_relName).join(', ')
                    + (shared.length > 3 ? ` +${shared.length - 3} more` : '');
                row.appendChild(preview);
            }
            row.appendChild(_relChip(`${pair.hops} hop${pair.hops === 1 ? '' : 's'}`, 'relationship-chip-hop'));
            const view = document.createElement('button');
            view.type = 'button';
            view.className = 'btn btn-ghost btn-sm';
            view.textContent = 'View';
            view.title = shared.length
                ? 'Render this pair and everything it shares in the graph'
                : 'Render this path in the graph and highlight it';
            view.addEventListener('click', () => _viewRelationshipPair(idx));
            row.appendChild(view);
        } else {
            row.appendChild(_relChip('no path', 'relationship-chip-none'));
        }
        pairsEl.appendChild(row);
    });

    const unionBtn = document.getElementById('relationship-show-union');
    if (unionBtn) {
        const count = (data.nodes || []).length;
        unionBtn.disabled = !count;
        unionBtn.textContent = count
            ? `Show union in graph (${count} nodes)`
            : 'Show union in graph';
    }
}

function openRelationshipModal() {
    const modal = document.getElementById('relationship-modal');
    if (!modal) return;
    modal.classList.add('visible');
    _relEscHandler = (e) => { if (e.key === 'Escape') closeRelationshipModal(); };
    document.addEventListener('keydown', _relEscHandler);
}

function closeRelationshipModal() {
    const modal = document.getElementById('relationship-modal');
    if (modal) modal.classList.remove('visible');
    if (_relEscHandler) {
        document.removeEventListener('keydown', _relEscHandler);
        _relEscHandler = null;
    }
}

// Render a subgraph into the Graph view (trail keeps the way back), then
// optionally animate one pair's chain on top of it.
function _viewRelationshipSubgraph(nodes, links, label, pair) {
    closeRelationshipModal();
    switchView('graph');
    _pushGraphTrail(label);
    currentData = { nodes: nodes || [], links: links || [] };
    // keepBuiltins: the relationship view shows exactly what was pinned —
    // a pinned built-in account must survive the global hide toggle.
    renderGraph(currentData, true, true);
    if (pair && pair.ordered_ids && pair.ordered_ids.length > 1) {
        _animatePath({ ordered_ids: pair.ordered_ids },
            { noDim: (pair.shared_ids || []).length > 0 });
        _pathStatus(`Relationship: ${pair.hops} hop${pair.hops === 1 ? '' : 's'} — ${_relName(pair.from)} ↔ ${_relName(pair.to)}`);
    } else {
        _pathStatus(null);
    }
}

function _viewRelationshipPair(idx) {
    const pair = _relData && _relData.pairs ? _relData.pairs[idx] : null;
    if (!pair || !pair.found) return;
    _viewRelationshipSubgraph(pair.nodes, pair.links,
        `Relationship: ${_relName(pair.from)} ↔ ${_relName(pair.to)}`, pair);
}

function _viewRelationshipUnion() {
    if (!_relData || !(_relData.nodes || []).length) return;
    _viewRelationshipSubgraph(_relData.nodes, _relData.links,
        `Relationships (${(_relData.nodes || []).length} nodes)`, null);
}

function _initRelationshipUI() {
    const findBtn = document.getElementById('graph-find-rels');
    if (findBtn) findBtn.addEventListener('click', findPinnedRelationships);
    const expandBtn = document.getElementById('graph-expand-pins');
    if (expandBtn) expandBtn.addEventListener('click', _expandAllPinned);
    const close = document.getElementById('relationship-close');
    if (close) close.addEventListener('click', closeRelationshipModal);
    const close2 = document.getElementById('relationship-close-2');
    if (close2) close2.addEventListener('click', closeRelationshipModal);
    const union = document.getElementById('relationship-show-union');
    if (union) union.addEventListener('click', _viewRelationshipUnion);
    const modal = document.getElementById('relationship-modal');
    if (modal) {
        // Click on the backdrop (not the panel) dismisses, like the
        // exclusion modal's data-bind-click pair.
        modal.addEventListener('click', (e) => { if (e.target === modal) closeRelationshipModal(); });
    }
}

// ========================================
// GRAPH TRAIL — breadcrumb of explore states
// ========================================
// Expanding a node or pivoting to its neighbours pushes the state being
// left onto a trail; the breadcrumb bar walks back through it. A fresh
// full-graph load (scope change, Refresh) resets the trail.
// ========================================
// History semantics (B4): the trail is a cursor over one history. Going
// back (crumb click or Back button) moves the on-screen state — and every
// state deeper than the destination — onto _graphTrailForward, so Forward
// (button or Alt+→) can walk them again. A fresh exploration (_pushGraphTrail)
// or a full reload (_resetGraphTrail) drops the forward branch, like a
// browser discarding forward history after a new navigation.
let _graphTrail = [];        // [{label, data}] states behind the cursor
let _graphTrailForward = []; // [{label, data}] states ahead of the cursor
let _graphTrailLabel = '';   // label of the state on screen ('' = full graph)

function _pushGraphTrail(nextLabel) {
    if (!currentData || !currentData.nodes) return;
    _graphTrailForward = []; // new branch — forward history is discarded
    _graphTrail.push({ label: _graphTrailLabel || 'Full graph', data: currentData });
    if (_graphTrail.length > 25) _graphTrail.shift();
    _graphTrailLabel = nextLabel;
    _renderGraphTrail();
}

function _resetGraphTrail() {
    _graphTrail = [];
    _graphTrailForward = [];
    _graphTrailLabel = '';
    _renderGraphTrail();
}

function _renderGraphTrail() {
    const bar = document.getElementById('graph-trail');
    if (!bar) return;
    bar.textContent = '';
    if (!_graphTrail.length && !_graphTrailForward.length) { bar.hidden = true; return; }
    bar.hidden = false;
    // Back / Forward nav buttons first, then the past-state crumbs.
    const navBtn = (glyph, label, disabled, onClick) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'graph-trail-nav';
        b.textContent = glyph;
        b.title = label;
        b.setAttribute('aria-label', label);
        b.disabled = disabled;
        b.addEventListener('click', onClick);
        return b;
    };
    bar.appendChild(navBtn('←', 'Back (Alt+←)', !_graphTrail.length,
        () => _restoreGraphTrail(_graphTrail.length - 1)));
    bar.appendChild(navBtn('→', 'Forward (Alt+→)', !_graphTrailForward.length,
        _goGraphForward));
    _graphTrail.forEach((state, i) => {
        const sep = document.createElement('span');
        sep.className = 'graph-trail-sep';
        sep.textContent = '›';
        bar.appendChild(sep);
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'graph-trail-crumb';
        b.textContent = state.label;
        b.title = 'Return to ' + state.label;
        b.addEventListener('click', () => _restoreGraphTrail(i));
        bar.appendChild(b);
    });
    if (_graphTrailLabel) {
        const sep = document.createElement('span');
        sep.className = 'graph-trail-sep';
        sep.textContent = '›';
        bar.appendChild(sep);
        const cur = document.createElement('span');
        cur.className = 'graph-trail-current';
        cur.textContent = _graphTrailLabel;
        bar.appendChild(cur);
    }
}

function _restoreGraphTrail(index) {
    const state = _graphTrail[index];
    if (!state) return;
    // Everything deeper than the destination — the truncated crumbs plus the
    // state on screen — becomes the forward stack, nearest-first, ahead of
    // whatever was already ahead of the cursor (multi-step backs must not
    // clobber states already in the forward stack).
    _graphTrailForward = _graphTrail.slice(index + 1)
        .concat([{ label: _graphTrailLabel, data: currentData }])
        .concat(_graphTrailForward);
    _graphTrail = _graphTrail.slice(0, index);
    _graphTrailLabel = state.label === 'Full graph' ? '' : state.label;
    currentData = state.data;
    renderGraph(currentData);
    _renderGraphTrail();
    showStatus('Returned to ' + (state.label || 'full graph'));
}

function _goGraphForward() {
    if (!_graphTrailForward.length) return;
    const next = _graphTrailForward.shift();
    _graphTrail.push({ label: _graphTrailLabel || 'Full graph', data: currentData });
    if (_graphTrail.length > 25) _graphTrail.shift();
    _graphTrailLabel = next.label === 'Full graph' ? '' : next.label;
    currentData = next.data;
    renderGraph(currentData);
    _renderGraphTrail();
    showStatus('Forward to ' + (next.label || 'full graph'));
}

// Alt+← / Alt+→ walk the trail (bare arrows stay free for the canvas).
document.addEventListener('keydown', (e) => {
    if (!e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    if (!_isGraphViewActive()) return;
    e.preventDefault();
    if (e.key === 'ArrowLeft') {
        if (_graphTrail.length) _restoreGraphTrail(_graphTrail.length - 1);
    } else {
        _goGraphForward();
    }
});

// ========================================
// PIVOT PRESETS — omnidirectional exploration
// ========================================
// "Explore around" buttons on the selection card. Each preset fetches
// /api/correlate for the selected node narrowed to the pivot's node
// types (the ?types= filter) and renders the ego network in the graph.
const _PIVOT_PRESETS = {
    host: [
        { label: 'Its users', types: 'user', depth: 1 },
        { label: 'Its software', types: 'software', depth: 1 },
        { label: 'Same team', peers: 'team' },
    ],
    user: [
        { label: 'Their hosts', types: 'host', depth: 1 },
        { label: 'Their software', types: 'software', depth: 2 },
    ],
    software: [
        { label: 'Hosts with it', types: 'host', depth: 1 },
        { label: 'Who installed it', types: 'user', depth: 2 },
        { label: 'Co-installed software', types: 'software', depth: 2 },
        { label: 'Same category', peers: 'category' },
        { label: 'Same vendor', peers: 'vendor' },
    ],
    // Taxonomy hubs are launchpads: walk out to everything in the hub.
    category: [{ label: 'Software in this category', peers: 'members' }],
    vendor: [{ label: 'Software from this vendor', peers: 'members' }],
};

function updateGraphSelectionPivots(d) {
    const wrap = document.getElementById('graph-selection-pivots');
    if (!wrap) return;
    wrap.textContent = '';
    const presets = _PIVOT_PRESETS[d.type] || [];
    if (!presets.length) { wrap.hidden = true; return; }
    wrap.hidden = false;
    const label = document.createElement('span');
    label.className = 'graph-selection-pivots-label';
    label.textContent = 'Explore around';
    wrap.appendChild(label);
    presets.forEach((preset) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-ghost btn-sm';
        btn.textContent = preset.label;
        btn.addEventListener('click', () => pivotGraph(d, preset));
        wrap.appendChild(btn);
    });
}

function pivotGraph(node, preset) {
    const name = node.display_name || node.name || node.id;
    showStatus(`Exploring ${preset.label.toLowerCase()} of ${name}...`);
    const url = preset.peers
        ? `/api/correlate?id=${encodeURIComponent(node.id)}&peers=${encodeURIComponent(preset.peers)}`
        : `/api/correlate?id=${encodeURIComponent(node.id)}&depth=${preset.depth || 2}&types=${encodeURIComponent(preset.types)}${_scopeQuerySuffix()}`;
    _fetchJSONOrThrow(url).then((data) => {
        if (data.error) throw new Error(data.message || data.error);
        const nodes = data.nodes || [];
        if (nodes.length < 2) {
            const what = preset.peers ? `peers (${preset.peers})` : preset.types;
            showStatus(`No ${what} found around ${name}`, true);
            return;
        }
        _pushGraphTrail(preset.label);
        currentData = data;
        renderGraph(data);
        showStatus(`${nodes.length} nodes around ${name} — ${preset.label}`);
    }).catch((error) => {
        console.error('pivot failed:', error);
        showStatus('Error exploring around node: ' + error.message, true);
    });
}

// ========================================
// GRAPH COLOR MODE — type or software category
// ========================================
const _GRAPH_COLOR_MODES = ['type', 'bucket', 'team', 'vendor', 'risk'];
let _graphColorMode = _GRAPH_COLOR_MODES.includes(HOUND.store.get('hound.graphColorMode', 'type'))
    ? HOUND.store.get('hound.graphColorMode', 'type') : 'type';

// Layout modes (B5): force (the default gravity well) or ego-radial — the
// busiest node pinned to the canvas centre with concentric rings by BFS hop.
const _GRAPH_LAYOUT_MODES = ['force', 'radial'];
let _graphLayoutMode = _GRAPH_LAYOUT_MODES.includes(HOUND.store.get('hound.graphLayoutMode', 'force'))
    ? HOUND.store.get('hound.graphLayoutMode', 'force') : 'force';
let _graphPinnedSeed = null; // node pinned to the centre while in radial mode

// _bfsHops returns a Map of node-id -> hop distance from seedId over links.
function _bfsHops(seedId, links) {
    const adj = new Map();
    links.forEach((l) => {
        const s = typeof l.source === 'object' ? l.source.id : l.source;
        const t = typeof l.target === 'object' ? l.target.id : l.target;
        if (!adj.has(s)) adj.set(s, []);
        if (!adj.has(t)) adj.set(t, []);
        adj.get(s).push(t);
        adj.get(t).push(s);
    });
    const hops = new Map([[seedId, 0]]);
    const queue = [seedId];
    while (queue.length) {
        const cur = queue.shift();
        for (const nxt of (adj.get(cur) || [])) {
            if (!hops.has(nxt)) { hops.set(nxt, hops.get(cur) + 1); queue.push(nxt); }
        }
    }
    return hops;
}

// _applyRadialLayout re-points the running simulation at an ego-radial
// geometry: the busiest node (the ego centre / hub) is pinned to the canvas
// middle and every other node is pulled onto a ring by its hop distance.
// Mutates the existing forces (no re-init); presentation only — the payload
// and the force-mode path are untouched.
function _applyRadialLayout(sim, nodes, links, degree, width, height) {
    if (_graphPinnedSeed) { _graphPinnedSeed.fx = null; _graphPinnedSeed.fy = null; _graphPinnedSeed = null; }
    if (!nodes.length) return;
    let seed = nodes[0];
    for (const n of nodes) {
        if ((degree.get(n.id) || 0) > (degree.get(seed.id) || 0)) seed = n;
    }
    const hops = _bfsHops(seed.id, links);
    const maxHop = Math.max(1, ...hops.values());
    const usable = Math.max(120, Math.min(width, height) / 2 - 50);
    const ringGap = usable / (maxHop + 1);
    seed.fx = width / 2;
    seed.fy = height / 2;
    _graphPinnedSeed = seed;
    sim.force("center", null);
    sim.force("link").strength(0.03).distance(60);
    sim.force("charge").strength(-90).distanceMax(350);
    sim.force("radial", d3.forceRadial((d) => {
        const h = hops.get(d.id);
        return (h == null ? maxHop + 1 : h) * ringGap;
    }).x(width / 2).y(height / 2).strength(0.92));
}

// Built-in/service accounts (root, Guest, Administrator, ...) are fleet-hygiene
// noise in exploratory views; hidden by default, surfaced as Shadow IT
// "Default Accounts" detections instead. The canonical list ships with every
// graph/search payload (builtin_users); the set persists across renders so
// payloads without the field (correlate, host graph) stay filtered too.
let _hideBuiltinUsers = HOUND.store.get('hound.hideBuiltinUsers', true) !== false;

// ========================================
// SHADOW IT FLAGS ON THE GRAPH (A4, client-side join)
// ========================================
// A4 wants detections stored on Software nodes; until the stamping worker
// exists, the graph joins the live Shadow IT detections instead: one
// cached fetch per session, flagged software gets a risk-coloured ring
// (high = danger, medium = warning, low = caution). Rings are additive —
// the fill still obeys the colour mode.
let _shadowFlagMap = null; // software name -> 'high'|'medium'|'low'
let _shadowFlagPromise = null;

// Band → colour. Covers both detection levels (high/medium/low) and the
// stored extintel bands (critical/high/medium/low); case-insensitive.
const _RISK_RANK = { low: 0, medium: 1, high: 2, critical: 3 };
function _shadowFlagColor(risk) {
    if (!risk) return null;
    switch (String(risk).toLowerCase()) {
        case 'critical':
        case 'high': return 'var(--danger)';
        case 'medium': return 'var(--warning)';
        case 'low': return 'var(--caution)';
        default: return null;
    }
}

// Worst-of the stored risk_band (an A4 stamp that rides the graph payload)
// and the live Shadow-IT detection flag, so a node is never under-coloured.
function _effectiveRisk(d) {
    if (!d || d.type !== 'software') return null;
    let best = null;
    let bestRank = -1;
    const consider = (v) => {
        if (!v) return;
        const b = String(v).toLowerCase();
        const r = _RISK_RANK[b];
        if (r != null && r > bestRank) { best = b; bestRank = r; }
    };
    consider(d.risk_band);
    if (_shadowFlagMap) consider(_shadowFlagMap.get(d.name));
    return best;
}

function ensureShadowFlags() {
    if (_shadowFlagPromise) return _shadowFlagPromise;
    // Deliberately unscoped: the map is a name -> risk superset, so rings
    // stay correct in every scoped view and the cache can never go stale
    // on a scope change. Matching happens per visible node.
    _shadowFlagPromise = _fetchJSONOrThrow('/api/shadow-it')
        .then((data) => {
            const rank = { low: 0, medium: 1, high: 2 };
            const map = new Map();
            ((data && data.detections) || []).forEach((d) => {
                const name = d.software_name;
                const risk = d.risk_level;
                if (!name || !risk) return;
                const prev = map.get(name);
                if (!prev || (rank[risk] || 0) > (rank[prev] || 0)) map.set(name, risk);
            });
            _shadowFlagMap = map;
            _applyShadowFlagRings();
            return map;
        })
        .catch((err) => {
            console.warn('shadow flags unavailable:', err);
            _shadowFlagMap = new Map();
            return _shadowFlagMap;
        });
    return _shadowFlagPromise;
}

function _shadowFlagStroke(d) {
    if (!_shadowFlagMap || !d || d.type !== 'software') return null;
    return _shadowFlagColor(_shadowFlagMap.get(d.name));
}

// Repaint rings on the existing circles (no re-render) when the flag
// fetch resolves after the first paint.
function _applyShadowFlagRings() {
    if (!_shadowFlagMap || !_shadowFlagMap.size) return;
    const bg = cssVar('--bg-primary');
    const cores = d3.selectAll('#graph .node-core');
    cores.attr('stroke', (d) => _shadowFlagStroke(d) || bg)
        .attr('stroke-width', (d) => (_shadowFlagStroke(d) ? 2.5 : 2));
    // Risk colour mode makes the fill the worst of stored band + detection
    // flag, but the first paint may have run before this fetch resolved —
    // recolour the at-risk software now (effective risk, so a stored band is
    // never downgraded by a weaker detection).
    if (_graphColorMode === 'risk') {
        cores.filter((d) => d.type === 'software' && _shadowFlagColor(_effectiveRisk(d)))
            .attr('fill', (d) => _shadowFlagColor(_effectiveRisk(d)));
    }
    _ensureFlagLegend();
}

function _ensureFlagLegend() {
    const legend = document.querySelector('.graph-legend');
    if (!legend || legend.querySelector('.legend-flag')) return;
    const item = document.createElement('span');
    item.className = 'legend-item legend-flag';
    const dot = document.createElement('i');
    dot.className = 'legend-dot';
    dot.style.background = 'transparent';
    dot.style.border = '2px solid var(--danger)';
    const label = document.createElement('span');
    label.textContent = 'Shadow-flagged (ring = risk)';
    item.append(dot, label);
    legend.appendChild(item);
}

// Legend entries for the taxonomy hubs (Category/Vendor), shown only while
// the current graph actually contains them.
function _ensureHubLegend(hasCategory, hasVendor) {
    const legend = document.querySelector('.graph-legend');
    if (!legend) return;
    const ensure = (cls, colorVar, label, show) => {
        let item = legend.querySelector('.' + cls);
        if (!item) {
            item = document.createElement('span');
            item.className = 'legend-item ' + cls;
            const dot = document.createElement('i');
            dot.className = 'legend-dot';
            dot.style.background = 'var(' + colorVar + ')';
            const text = document.createElement('span');
            text.textContent = label;
            item.append(dot, text);
            legend.appendChild(item);
        }
        item.hidden = !show;
    };
    ensure('legend-hub-category', '--type-category', 'Category hub', hasCategory);
    ensure('legend-hub-vendor', '--type-vendor', 'Vendor hub', hasVendor);
}

// Edge-type legend entries for the pivot edges (category/vendor/team), shown
// only while the current graph carries them — the dash swatch mirrors the
// canvas treatment. uses/installed already ship in the static legend markup.
// Mirrors _ensureHubLegend's ensure / show-hide pattern.
const _EDGE_LEGEND_KINDS = [
    { type: 'category', label: 'Category link' },
    { type: 'vendor', label: 'Vendor link' },
    { type: 'team', label: 'Same team' },
];
function _ensureEdgeLegend(presentTypes) {
    const legend = document.querySelector('.graph-legend');
    if (!legend) return;
    _EDGE_LEGEND_KINDS.forEach(({ type, label }) => {
        const cls = 'legend-edge-' + type;
        let item = legend.querySelector('.' + cls);
        const show = presentTypes.has(type);
        if (!item) {
            if (!show) return;
            item = document.createElement('span');
            item.className = 'legend-item legend-edge ' + cls;
            const line = document.createElement('i');
            line.className = 'legend-line legend-line--' + type;
            const text = document.createElement('span');
            text.textContent = label;
            item.append(line, text);
            legend.appendChild(item);
        }
        item.hidden = !show;
    });
}

// C4's per-host and per-software piece: the install-channel mix (distinct
// hosts/software per INSTALLED_ON edge source), shown in a HUD card after
// a host or software node expands.
function _renderChannelsCard(channels, label) {
    const card = document.getElementById('graph-channels-card');
    const title = document.getElementById('graph-channels-title');
    const list = document.getElementById('graph-channels-list');
    if (!card || !title || !list) return;
    if (!channels || !channels.length) {
        card.hidden = true;
        return;
    }
    title.textContent = `${label || 'Host'} · channels`;
    list.textContent = '';
    channels.slice(0, 6).forEach((c) => {
        const row = document.createElement('div');
        row.className = 'graph-channels-row';
        const name = document.createElement('span');
        name.textContent = c.source;
        const count = document.createElement('span');
        count.className = 'graph-channels-count';
        count.textContent = String(c.count);
        row.append(name, count);
        list.appendChild(row);
    });
    card.hidden = false;
}
let _builtinUserSet = new Set();

function _initHideBuiltinToggle() {
    const btn = document.getElementById('graph-builtin-toggle');
    if (!btn) return;
    const sync = () => {
        btn.classList.toggle('active', _hideBuiltinUsers);
        btn.setAttribute('aria-pressed', String(_hideBuiltinUsers));
    };
    sync();
    btn.addEventListener('click', () => {
        _hideBuiltinUsers = !_hideBuiltinUsers;
        HOUND.store.set('hound.hideBuiltinUsers', _hideBuiltinUsers);
        sync();
        if (currentData) renderGraph(currentData);
    });
}

function _initGraphColorMode() {
    const sel = document.getElementById('graph-color-mode');
    if (!sel) return;
    sel.value = _graphColorMode;
    sel.addEventListener('change', () => {
        _graphColorMode = _GRAPH_COLOR_MODES.includes(sel.value) ? sel.value : 'type';
        HOUND.store.set('hound.graphColorMode', _graphColorMode);
        if (_graphColorMode === 'team') {
            const n = new Set((currentData?.nodes || []).filter((d) => d.team_name).map((d) => d.team_name)).size;
            showStatus(`Coloring hosts by team — ${n} team${n === 1 ? '' : 's'} in view`);
        } else if (_graphColorMode === 'vendor') {
            const n = new Set((currentData?.nodes || []).filter((d) => d.type === 'software' && d.vendors && d.vendors.length).map((d) => d.vendors[0])).size;
            showStatus(`Coloring software by vendor — ${n} vendor${n === 1 ? '' : 's'} in view`);
        } else if (_graphColorMode === 'risk') {
            const nodes = currentData?.nodes || [];
            const n = _shadowFlagMap
                ? nodes.filter((d) => d.type === 'software' && _shadowFlagMap.has(d.name)).length
                : 0;
            showStatus(_shadowFlagMap
                ? `Coloring software by Shadow-IT risk — ${n} flagged in view`
                : 'Coloring software by Shadow-IT risk — loading flags…');
        }
        if (currentData && currentData.nodes) renderGraph(currentData);
    });
}

function _initGraphLayoutMode() {
    const sel = document.getElementById('graph-layout-mode');
    if (!sel) return;
    sel.value = _graphLayoutMode;
    sel.addEventListener('change', () => {
        _graphLayoutMode = _GRAPH_LAYOUT_MODES.includes(sel.value) ? sel.value : 'force';
        HOUND.store.set('hound.graphLayoutMode', _graphLayoutMode);
        showStatus(_graphLayoutMode === 'radial'
            ? 'Radial layout — busiest node centred, rings by hop'
            : 'Force layout');
        if (currentData && currentData.nodes) renderGraph(currentData);
    });
}

// ========================================
// EVENT BINDINGS (were inline on* attributes; CSP forbids inline script)
// ========================================
(function bindInlineHandlers() {
    const bind = (ev, id, fn) => {
        const el = document.querySelector(`[data-bind-${ev}="${id}"]`);
        if (el) el.addEventListener(ev, fn);
        else console.error('missing bind target', ev, id);
    };
    bind('click', 'b0', function (event) { toggleCaseSensitive(); });
    bind('click', 'b1', function (event) { setSearchMode('wildcard'); });
    bind('click', 'b2', function (event) { setSearchMode('exact'); });
    bind('click', 'b3', function (event) { searchNodes(); });
    bind('click', 'b4', function (event) { clearSearch(); });
    bind('click', 'b5', function (event) { resetToOverview(); });
    bind('click', 'b6', function (event) { centerGraph(); });
    bind('click', 'b7', function (event) { resetPositions(); });
    bind('click', 'b8', function (event) { loadGraph(); });
    bind('click', 'b9', function (event) { togglePathfinder(); });
    bind('click', 'b10', function (event) { toggleClusters(); });
    bind('click', 'b11', function (event) { toggleGraphLabelsPopover(); });
    bind('click', 'b12', function (event) { exportAsJSON(); });
    bind('click', 'b13', function (event) { exportAsCSV(); });
    bind('click', 'b14', function (event) { zoomGraphBy(1.35); });
    bind('click', 'b15', function (event) { zoomGraphBy(1/1.35); });
    bind('click', 'b16', function (event) { fitGraph(); });
    bind('click', 'b17', function (event) { clearGraphSelection(); });
    bind('click', 'b18', function (event) { applyGraphFocus(document.getElementById('graph-selection').dataset.nodeId); });
    bind('click', 'b19', function (event) { clearGraphFocus(); });
    bind('click', 'b20', function (event) { expandNodeConnections(_graphSelected); });
    bind('click', 'b21', function (event) {
        const c = document.getElementById('graph-selection');
        const type = c.dataset.nodeType;
        const id = c.dataset.nodeName || c.dataset.nodeId;
        if (type !== 'software' && type !== 'user') {
            showStatus('Blast Radius supports software and user seeds', true);
            return;
        }
        // Carry the pick into the Blast Radius sidebar so the entity is
        // pre-selected there, not just in the diagram. Only when the seed
        // is not already picked — re-clicking the button must not clobber
        // the operator's current selection with a fresh auto-pick.
        const current = document.getElementById('blast-type-selector');
        const alreadyPicked = selectedEntityId && id === selectedEntityId;
        if (!alreadyPicked && current) {
            current.value = type;
            _blastPendingSeed = { type: type, id: id };
        }
        calculateBlastRadius(type, id);
        switchView('blast-radius');
    });
    bind('change', 'b22', function (event) { calculateBlastRadius(); });
    bind('change', 'b23', function (event) { loadBlastEntities(); });
    bind('keyup', 'b24', function (event) { filterBlastEntities(); });
    bind('click', 'b25', function (event) { openExclusionSettings(); });
    bind('change', 'b26', function (event) { calculateBlastRadius(); });
    bind('click', 'b27', function (event) { loadShadowITDetections(); });
    bind('keyup', 'b28', function (event) { filterShadowTable(); });
    bind('keyup', 'b29', function (event) { filterShadowTable(); });
    bind('keyup', 'b30', function (event) { filterShadowTable(); });
    bind('keyup', 'b31', function (event) { filterShadowTable(); });
    bind('keyup', 'b32', function (event) { filterShadowTable(); });
    bind('keyup', 'b33', function (event) { filterShadowTable(); });
    bind('click', 'b34', function (event) { closeDetectionDetails(event); });
    bind('click', 'b35', function (event) { event.stopPropagation(); });
    bind('click', 'b36', function (event) { closeDetectionDetails(); });
    bind('click', 'b37', function (event) { closeExclusionSettings(); });
    bind('click', 'b38', function (event) { event.stopPropagation(); });
    bind('click', 'b39', function (event) { closeExclusionSettings(); });
    bind('click', 'b40', function (event) { closeExclusionSettings(); });
    bind('click', 'b41', function (event) { saveExclusionSettings(); });
    bind('click', 'b42', function (event) { closeExtensionDetails(event); });
    bind('click', 'b43', function (event) { event.stopPropagation(); });
    bind('click', 'b44', function (event) { closeExtensionDetails(); });
    bind('click', 'b45', function (event) { openPostureReport(); });
    bind('click', 'b46', function (event) { closePostureReport(); });
    bind('click', 'b47', function (event) { event.stopPropagation(); });
    bind('click', 'b48', function (event) { window.print(); });
    bind('click', 'b49', function (event) { closePostureReport(); });
})();


// ========================================
// COMMAND PALETTE (Cmd/Ctrl+K)
// ========================================
// A keyboard-first launcher over the things you navigate to most: the seven
// views, the shared saved views, and a graph search for whatever you typed.
// List rows are role=option divs (not buttons) so the text input stays the
// only focusable element and focus is naturally trapped; arrows move, Enter
// runs, Escape closes.
(function () {
    const CMDK_VIEWS = [
        ['overview', 'Overview'],
        ['graph', 'Graph'],
        ['software', 'Software'],
        ['blast-radius', 'Blast Radius'],
        ['shadow-it', 'Shadow IT'],
        ['extensions', 'Extensions'],
        ['ide-extensions', 'IDE Extensions'],
        ['changes', 'Changes'],
    ];

    let root = null, input = null, list = null;
    let commands = [];
    let active = 0;
    let lastFocus = null;

    function build(q) {
        const qLow = (q || '').trim().toLowerCase();
        const out = [];
        for (const [view, label] of CMDK_VIEWS) {
            if (!qLow || label.toLowerCase().indexOf(qLow) >= 0 || view.indexOf(qLow) >= 0) {
                out.push({ kind: 'view', label: label, hint: 'Go to view', run: () => switchView(view) });
            }
        }
        const saved = _serverViews !== null ? _serverViews : _getSavedViews();
        for (const v of saved) {
            if (v && v.name && (!qLow || v.name.toLowerCase().indexOf(qLow) >= 0)) {
                out.push({ kind: 'saved', label: v.name, hint: 'Load saved view',
                    run: () => { _loadSavedView(v); switchView('graph'); } });
            }
        }
        if (qLow) {
            out.push({ kind: 'search', label: 'Search the graph for “' + q.trim() + '”', hint: 'Search',
                run: () => {
                    document.getElementById('search-input').value = q.trim();
                    switchView('graph');
                    searchNodes();
                } });
        }
        return out;
    }

    function render() {
        list.textContent = '';
        if (!commands.length) {
            const empty = document.createElement('div');
            empty.className = 'cmdk-empty';
            empty.textContent = 'No matches.';
            list.appendChild(empty);
            return;
        }
        commands.forEach((c, i) => {
            const row = document.createElement('div');
            row.className = 'cmdk-item' + (i === active ? ' active' : '');
            row.setAttribute('role', 'option');
            row.setAttribute('aria-selected', i === active ? 'true' : 'false');
            const kind = document.createElement('span');
            kind.className = 'cmdk-kind';
            kind.textContent = c.hint;
            const label = document.createElement('span');
            label.textContent = c.label;
            row.append(kind, label);
            row.addEventListener('click', () => { active = i; run(); });
            row.addEventListener('mousemove', () => { if (active !== i) { active = i; paintActive(); } });
            list.appendChild(row);
        });
    }

    function paintActive() {
        const rows = list.querySelectorAll('.cmdk-item');
        rows.forEach((r, i) => {
            r.classList.toggle('active', i === active);
            r.setAttribute('aria-selected', i === active ? 'true' : 'false');
        });
        const cur = rows[active];
        if (cur && cur.scrollIntoView) cur.scrollIntoView({ block: 'nearest' });
    }

    function refresh() {
        commands = build(input.value);
        active = 0;
        render();
    }

    function run() {
        const c = commands[active];
        close();
        if (c && c.run) c.run();
    }

    function open() {
        if (!root) return;
        lastFocus = document.activeElement;
        root.hidden = false;
        input.value = '';
        refresh();
        input.focus();
    }

    function close() {
        if (!root || root.hidden) return;
        root.hidden = true;
        if (lastFocus && lastFocus.focus) lastFocus.focus();
    }

    document.addEventListener('keydown', (e) => {
        if ((e.metaKey || e.ctrlKey) && !e.altKey && (e.key === 'k' || e.key === 'K')) {
            e.preventDefault();
            if (root && !root.hidden) close(); else open();
        }
    });

    document.addEventListener('DOMContentLoaded', () => {
        root = document.getElementById('cmdk');
        input = document.getElementById('cmdk-input');
        list = document.getElementById('cmdk-list');
        if (!root || !input || !list) return;
        input.addEventListener('input', refresh);
        input.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowDown') { e.preventDefault(); active = Math.min(commands.length - 1, active + 1); paintActive(); }
            else if (e.key === 'ArrowUp') { e.preventDefault(); active = Math.max(0, active - 1); paintActive(); }
            else if (e.key === 'Enter') { e.preventDefault(); run(); }
            else if (e.key === 'Escape') { e.preventDefault(); close(); }
        });
        root.querySelector('[data-cmdk-close]').addEventListener('click', close);
        const trigger = document.getElementById('cmdk-open');
        if (trigger) trigger.addEventListener('click', open);
        // Show the platform's modifier, not just Mac's.
        const kbd = document.getElementById('cmdk-kbd');
        if (kbd && !/Mac|iPhone|iPad|iPod/.test(navigator.userAgent || '')) kbd.textContent = 'Ctrl K';
    });
})();
