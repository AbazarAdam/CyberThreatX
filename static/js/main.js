/* CyberThreatX v1.2 - shared UI behaviour */
(function () {
    'use strict';

    const CSRF = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';
    const $ = (s, r = document) => r.querySelector(s);
    const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
    const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

    /* ---------- API helper (adds CSRF, parses JSON) ---------- */
    async function api(url, opts = {}) {
        const o = { method: 'POST', credentials: 'same-origin', ...opts };
        o.headers = { 'X-CSRF-Token': CSRF, 'X-Requested-With': 'fetch', ...(opts.headers || {}) };
        const res = await fetch(url, o);
        let data = {};
        try { data = await res.json(); } catch (e) { /* non-JSON */ }
        if (!res.ok && data.status !== 'error') data = { status: 'error', message: data.message || ('Request failed (' + res.status + ')') };
        return data;
    }

    /* ---------- toasts ---------- */
    const stack = (() => {
        let el = $('.toast-stack');
        if (!el) { el = document.createElement('div'); el.className = 'toast-stack'; document.body.appendChild(el); }
        return el;
    })();

    function toast(message, type = 'success', ms = 4200) {
        const icons = { success: 'check-circle-fill', error: 'x-octagon-fill', warning: 'exclamation-triangle-fill', info: 'info-circle-fill' };
        const t = document.createElement('div');
        t.className = 'ct-toast ' + type;
        t.innerHTML = '<i class="bi bi-' + (icons[type] || icons.info) + '"></i><div class="flex-grow-1">' + esc(message) + '</div>';
        stack.appendChild(t);
        const close = () => { t.classList.add('out'); setTimeout(() => t.remove(), 260); };
        if (ms) setTimeout(close, ms);
        t.addEventListener('click', close);
        return { el: t, close, set(msg) { t.lastChild.textContent = msg; } };
    }

    /* ---------- confirm dialog ---------- */
    function confirmDialog(message, okLabel = 'Confirm', danger = false) {
        return new Promise(resolve => {
            const el = $('#confirmModal');
            if (!el) return resolve(window.confirm(message));
            $('#confirmMessage', el).textContent = message;
            const ok = $('#confirmOk', el);
            ok.textContent = okLabel;
            ok.className = 'btn ' + (danger ? 'btn-outline-danger' : 'btn-primary');
            const modal = bootstrap.Modal.getOrCreateInstance(el);
            let answered = false;
            const done = (v) => { if (answered) return; answered = true; ok.removeEventListener('click', yes); el.removeEventListener('hidden.bs.modal', no); resolve(v); };
            const yes = () => { done(true); modal.hide(); };
            const no = () => done(false);
            ok.addEventListener('click', yes);
            el.addEventListener('hidden.bs.modal', no);
            modal.show();
        });
    }

    window.CT = { api, toast, confirmDialog, esc, $, $$ };

    document.addEventListener('DOMContentLoaded', () => {
        const sidebar = $('#sidebar'), content = $('#content'), topbar = $('.topbar');

        /* ---------- sidebar ---------- */
        const isMobile = () => window.matchMedia('(max-width: 991.98px)').matches;
        const toggle = $('#sidebarToggle');
        if (toggle) toggle.addEventListener('click', () => {
            if (isMobile()) { sidebar.classList.toggle('mobile-open'); return; }
            const c = sidebar.classList.toggle('collapsed');
            content.classList.toggle('expanded', c);
            topbar.classList.toggle('expanded', c);
            try { localStorage.setItem('ctx.sidebarCollapsed', c); } catch (e) { /* storage unavailable */ }
        });
        document.addEventListener('click', (e) => {
            if (toggle && isMobile() && sidebar.classList.contains('mobile-open') && !sidebar.contains(e.target) && !toggle.contains(e.target)) sidebar.classList.remove('mobile-open');
        });
        try {
            if (sidebar && !isMobile() && localStorage.getItem('ctx.sidebarCollapsed') === 'true') {
                sidebar.classList.add('collapsed'); content.classList.add('expanded'); topbar.classList.add('expanded');
            }
        } catch (e) { /* storage unavailable */ }

        /* ---------- Chart.js defaults ---------- */
        if (window.Chart) {
            Chart.defaults.color = '#a3b1c2';
            Chart.defaults.borderColor = 'rgba(163,177,194,.12)';
            Chart.defaults.font.family = "'Inter', system-ui, sans-serif";
            Chart.defaults.font.size = 12;
            Chart.defaults.plugins.tooltip.backgroundColor = '#172030';
            Chart.defaults.plugins.tooltip.borderColor = '#243246';
            Chart.defaults.plugins.tooltip.borderWidth = 1;
            Chart.defaults.plugins.tooltip.padding = 10;
            Chart.defaults.plugins.tooltip.titleColor = '#fff';
            Chart.defaults.plugins.tooltip.bodyColor = '#cbd6e4';
            Chart.defaults.plugins.tooltip.cornerRadius = 9;
        }

        /* ---------- tooltips, flash toasts ---------- */
        $$('[data-bs-toggle="tooltip"]').forEach(el => new bootstrap.Tooltip(el));
        $$('#flashData [data-msg]').forEach(el => toast(el.dataset.msg, el.dataset.type || 'info', 5200));

        /* ---------- global search shortcut ---------- */
        const search = $('#globalSearch');
        document.addEventListener('keydown', (e) => {
            if (e.key === '/' && search && !/input|textarea|select/i.test(document.activeElement.tagName)) { e.preventDefault(); search.focus(); search.select(); }
            if (e.key === 'Escape' && document.activeElement === search) search.blur();
        });

        /* ---------- confirm hooks ---------- */
        document.addEventListener('submit', async (e) => {
            const f = e.target;
            if (!f.matches || !f.matches('[data-confirm]') || f.dataset.confirmed) return;
            e.preventDefault();
            if (await confirmDialog(f.dataset.confirm, f.dataset.confirmOk || 'Confirm', f.dataset.confirmDanger === '1')) {
                f.dataset.confirmed = '1'; f.requestSubmit ? f.requestSubmit(e.submitter) : f.submit();
            }
        });

        /* ---------- clickable rows & copy buttons ---------- */
        document.addEventListener('click', (e) => {
            const row = e.target.closest('tr[data-href]');
            if (row && !e.target.closest('a, button, input, select, label, form')) {
                if (e.ctrlKey || e.metaKey) window.open(row.dataset.href, '_blank'); else window.location = row.dataset.href;
            }
            const cp = e.target.closest('[data-copy]');
            if (cp) {
                const src = $(cp.dataset.copy);
                const text = src ? (src.value ?? src.innerText) : cp.dataset.copyText;
                (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(
                    () => toast('Copied to clipboard', 'success', 1800),
                    () => toast('Copy failed - select the text manually', 'warning'));
            }
        });

        /* ---------- notifications ---------- */
        const notifList = $('#notifList'), notifDot = $('#notifBadge');
        async function loadNotifications() {
            if (!notifList) return;
            try {
                const res = await fetch('/api/notifications', { credentials: 'same-origin' });
                if (!res.ok) throw new Error(res.status);
                const data = await res.json();
                const unread = data.filter(n => !n.is_read).length;
                notifDot.classList.toggle('d-none', unread === 0);
                if (!data.length) { notifList.innerHTML = '<div class="empty py-4"><i class="bi bi-bell-slash"></i>You\'re all caught up</div>'; return; }
                const icon = { success: 'check-circle-fill text-accent', danger: 'x-octagon-fill text-danger', warning: 'exclamation-triangle-fill text-warning', info: 'info-circle-fill' };
                notifList.innerHTML = data.map(n => (
                    '<div class="px-3 py-2 d-flex gap-2 border-bottom border-secondary-subtle' + (n.is_read ? ' opacity-50' : '') + '">' +
                    '<i class="bi bi-' + (icon[n.type] || icon.info) + ' mt-1" style="color:var(--accent-2)"></i>' +
                    '<div><div class="small">' + esc(n.message) + '</div><div class="x-small text-faint">' + esc(String(n.created_at).replace('T', ' ').substring(0, 16)) + '</div></div></div>'
                )).join('');
            } catch (err) {
                notifList.innerHTML = '<div class="empty py-4"><i class="bi bi-wifi-off"></i>Could not load notifications</div>';
            }
        }
        if (notifList) {
            loadNotifications();
            setInterval(loadNotifications, 30000);
            const mr = $('#markRead'); if (mr) mr.addEventListener('click', async (e) => { e.preventDefault(); e.stopPropagation(); await api('/api/notifications/read'); loadNotifications(); });
            const cl = $('#clearNotifs'); if (cl) cl.addEventListener('click', async (e) => { e.preventDefault(); e.stopPropagation(); await api('/api/notifications/clear'); loadNotifications(); });
        }

        /* ---------- scanning ---------- */
        let polling = null;
        function trackJob(job, opts = {}) {
            if (polling) clearInterval(polling);
            const t = toast('Starting scan…', 'info', 0);
            const bars = $$('[data-scan-progress]');
            const render = (j) => {
                const pct = j.total ? Math.round(j.done / j.total * 100) : (j.status === 'completed' ? 100 : 0);
                t.set(j.status === 'running' || j.status === 'queued'
                    ? ('Scanning ' + (j.current || '…') + ' (' + j.done + '/' + j.total + ' files, ' + j.alerts + ' alerts)') : j.message);
                bars.forEach(b => {
                    b.style.display = '';
                    const bar = $('.progress-bar', b); if (bar) bar.style.width = pct + '%';
                    const lbl = $('[data-scan-label]', b);
                    if (lbl) lbl.textContent = j.status === 'completed' ? j.message : ('Scanning ' + (j.current || '') + ' · ' + j.done + '/' + j.total);
                });
            };
            render(job);
            const tick = async () => {
                const r = await fetch('/api/scan/' + job.id, { credentials: 'same-origin' }).then(x => x.json()).catch(() => null);
                if (!r || r.status !== 'success') return;
                render(r.job);
                if (r.job.status === 'completed' || r.job.status === 'failed') {
                    clearInterval(polling); polling = null; t.close();
                    toast(r.job.message || 'Scan finished', r.job.status === 'completed' ? 'success' : 'error', 6000);
                    $$('[data-action="scan"]').forEach(b => { b.disabled = false; b.innerHTML = b.dataset.label; });
                    loadNotifications();
                    if (opts.reload !== false) setTimeout(() => location.reload(), 1400);
                }
            };
            polling = setInterval(tick, 900); tick();
        }
        window.CT.trackJob = trackJob;

        $$('[data-action="scan"]').forEach(btn => {
            btn.dataset.label = btn.innerHTML;
            btn.addEventListener('click', async () => {
                btn.disabled = true;
                btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Scanning…';
                const body = new FormData(); if (btn.dataset.force) body.append('force', '1');
                const r = await api('/api/scan', { body });
                if (r.status !== 'success') { toast(r.message || 'Could not start scan', 'error'); btn.disabled = false; btn.innerHTML = btn.dataset.label; return; }
                if (!r.job.total) { toast('No log files found in the monitored folder yet. Upload one on the Ingest page.', 'warning', 6500); btn.disabled = false; btn.innerHTML = btn.dataset.label; return; }
                trackJob(r.job, { reload: btn.dataset.reload !== '0' });
            });
        });

        /* ---------- bulk selection on tables ---------- */
        const selAll = $('#selectAll'), bulkbar = $('#bulkbar');
        if (bulkbar) {
            const boxes = () => $$('.row-check');
            const refresh = () => {
                const n = boxes().filter(b => b.checked).length;
                bulkbar.classList.toggle('show', n > 0);
                $('#bulkCount').textContent = n + ' selected';
                if (selAll) { selAll.checked = n > 0 && n === boxes().length; selAll.indeterminate = n > 0 && n < boxes().length; }
            };
            if (selAll) selAll.addEventListener('change', () => { boxes().forEach(b => b.checked = selAll.checked); refresh(); });
            document.addEventListener('change', (e) => { if (e.target.classList.contains('row-check')) refresh(); });
        }

        /* ---------- user management ---------- */
        const userModalEl = $('#userModal');
        if (userModalEl) {
            const userModal = bootstrap.Modal.getOrCreateInstance(userModalEl);
            const form = $('#userForm');
            const setMode = (edit) => {
                $('#userModalLabel').textContent = edit ? 'Edit user' : 'Add user';
                $('#passwordLabel').textContent = edit ? 'New password' : 'Password';
                $('#passwordHint').textContent = edit ? 'Leave blank to keep the current password' : 'At least 8 characters';
                $('#password').required = !edit;
            };
            const add = $('#btnAddUser');
            if (add) add.addEventListener('click', () => { form.reset(); $('#userId').value = ''; setMode(false); userModal.show(); });
            window.editUser = (id, username, role) => { form.reset(); $('#userId').value = id; $('#username').value = username; $('#role').value = role; setMode(true); userModal.show(); };
            window.deleteUser = async (id, username) => {
                if (!await confirmDialog('Delete user "' + username + '"? Their assigned alerts become unassigned.', 'Delete', true)) return;
                const r = await api('/api/users/delete/' + id);
                toast(r.message, r.status === 'success' ? 'success' : 'error'); if (r.status === 'success') setTimeout(() => location.reload(), 700);
            };
            $('#saveUserBtn').addEventListener('click', async () => {
                if (!form.reportValidity()) return;
                const id = $('#userId').value;
                const r = await api(id ? '/api/users/update/' + id : '/api/users/add', { body: new FormData(form) });
                toast(r.message, r.status === 'success' ? 'success' : 'error');
                if (r.status === 'success') { userModal.hide(); setTimeout(() => location.reload(), 700); }
            });
        }
    });
})();
