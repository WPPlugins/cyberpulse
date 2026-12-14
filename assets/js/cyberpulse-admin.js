/**
 * CyberPulse — admin panel script.
 *
 * Handles the entire CyberPulse settings UI: theme toggle, tab
 * navigation, AJAX actions (block/unblock UA, clear logs, temp-block
 * IPs), log filtering, pagination, security-test runner, CSV export,
 * clipboard helpers, and the number-input spinner component.
 *
 * All event handlers are attached via addEventListener / delegation —
 * no inline handlers in the markup.
 *
 * @package CyberPulse
 */
(function() {
    'use strict';
    
    // Synchronization of the switch when loading the page
    document.addEventListener('DOMContentLoaded', function() {
        var themeCheckbox = document.getElementById('sw-theme-checkbox');
        if (themeCheckbox) {
            themeCheckbox.checked = document.body.classList.contains('sw-light-mode');
        }

        // Decorative icons: without this a screen reader announces "graphic"
        // for every shield/tick/arrow in the panel.
        document.querySelectorAll('svg').forEach(function(svg) {
            svg.setAttribute('aria-hidden', 'true');
            svg.setAttribute('focusable', 'false');
        });

        var activeTab = document.querySelector('.nav-tab-active');
        if (activeTab) {
            activeTab.setAttribute('aria-current', 'page');
        }
    });

    // ==================== STUBS FOR BACKWARD COMPATIBILITY ====================
    window.swToggleTheme = window.swToggleTheme || function() {};
    window.sw_tab = window.sw_tab || function() {};
    window.runSecurityTest = window.runSecurityTest || function() {};
    window.setPreset = window.setPreset || function() {};
    window.filterAuditEvents = window.filterAuditEvents || function() {};
    window.exportAuditCSV = window.exportAuditCSV || function() {};

    // ==================== LOG EMPTY STATE ====================
    // Same markup the PHP templates render, so clearing a log shows the
    // icon immediately instead of only after a reload.
    var CP_BUBBLE_ICON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="40" height="40" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" opacity="0.3"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>';

    function cpLogEmpty(icon, text) {
        return '<div class="sw-log-empty"><div style="font-size:40px;margin-bottom:8px;">' + icon + '</div><div style="font-weight:600;">' + text + '</div></div>';
    }

    /**
     * Returns a localized admin string, falling back to English.
     *
     * @param {string} key
     * @param {string} fallback
     * @returns {string}
     */
    function cpI18n(key, fallback) {
        var data = (typeof cybersecAdmin !== 'undefined' && cybersecAdmin.i18n) ? cybersecAdmin.i18n : {};
        return data[key] || fallback;
    }
    window.cpI18n = cpI18n;

    /**
     * Escapes text for insertion into HTML built by string concatenation.
     *
     * @param {string} value
     * @returns {string}
     */
    function cpEscapeHtml(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }
    window.cpEscapeHtml = cpEscapeHtml;

    /**
     * Re-reads the current screen and refreshes only the counters/badges
     * that can change after an in-place row action.
     */
    function refreshSecurityCounters() {
        var ids = [
            'cp-kpi-blocked-value',
            'cp-kpi-threats',
            'cp-kpi-threats-value',
            'cp-kpi-permaban',
            'cp-kpi-permaban-value',
            'cp-kpi-brute-count',
            'cp-badge-permaban',
            'sw-permaban-badge',
            'cp-badge-offenders',
            'sw-offenders-badge',
            'cp-badge-temp',
            'sw-temp-badge',
            'cp-brute-active-badge',
            'sw-brute-badge',
            'cp-badge-ua',
            'sw-ua-badge'
        ];

        var refreshUrl = new URL(window.location.href);
        refreshUrl.searchParams.set('_cp_refresh', String(Date.now()));

        fetch(refreshUrl.toString(), { credentials: 'same-origin', cache: 'no-store' })
            .then(function(r) { return r.text(); })
            .then(function(html) {
                var doc = new DOMParser().parseFromString(html, 'text/html');
                ids.forEach(function(id) {
                    var oldEl = document.getElementById(id);
                    var newEl = doc.getElementById(id);
                    if (oldEl && newEl) {
                        oldEl.innerHTML = newEl.innerHTML;
                    }
                });
            })
            .catch(function() {});
    }
    window.refreshSecurityCounters = refreshSecurityCounters;

    // ==================== THEME TOGGLE ====================
    
           window.swToggleTheme = function() {
        document.body.classList.add('sw-switching-theme');
        
        var isLight = !document.body.classList.contains('sw-light-mode');

        if (isLight) {
            document.body.classList.add('sw-light-mode');
            document.cookie = "cybersec_theme=light; path=/; max-age=31536000; SameSite=Lax";
            localStorage.setItem('cybersec_theme', 'light');
        } else {
            document.body.classList.remove('sw-light-mode');
            document.cookie = "cybersec_theme=dark; path=/; max-age=31536000; SameSite=Lax";
            localStorage.setItem('cybersec_theme', 'dark');
        }

        void document.body.offsetWidth;

        setTimeout(function() {
            document.body.classList.remove('sw-switching-theme');
        }, 50);
    };

    // ==================== TAB NAVIGATION ====================

    /**
     * Activates a settings tab: shows its panel, marks its nav link
     * active, and lazily paginates the tables inside that tab.
     *
     * Pagination is delayed by 300 ms to allow the panel to become
     * visible — swPaginate skips rows while they're hidden.
     *
     * @param {string} t Tab slug (e.g. 'protection', 'settings').
     */
    window.sw_tab = function(t) {
        document.querySelectorAll('.sw-tab').forEach(function(e) { e.style.display = 'none'; });
        var tabEl = document.getElementById('tab-' + t);
        if (tabEl) tabEl.style.display = 'block';
        document.querySelectorAll('.nav-tab').forEach(function(l) {
            l.classList.remove('nav-tab-active', 'cybersec-nav-tab-active');
        });
        var activeLink = document.querySelector('.nav-tab[data-tab="' + t + '"]');
        if (activeLink) activeLink.classList.add('nav-tab-active', 'cybersec-nav-tab-active');

        // Keep the ARIA state of the tab list in sync with what is visible.
        document.querySelectorAll('.nav-tab[role="tab"]').forEach(function(tab) {
            var isActive = tab === activeLink;
            tab.setAttribute('aria-selected', isActive ? 'true' : 'false');
            tab.setAttribute('tabindex', isActive ? '0' : '-1');
        });

        if (t === 'protection') {
            setTimeout(function() {
                var permWrap = document.getElementById('sw-permanent-wrap');
                if (permWrap) swPaginate('sw-permanent-wrap', 30);
                var offendersWrap = document.getElementById('sw-offenders-wrap');
                if (offendersWrap) swPaginate('sw-offenders-wrap', 30);
                var tempWrap = document.getElementById('sw-temp-blocks-wrap');
                if (tempWrap) swPaginate('sw-temp-blocks-wrap', 30);
            }, 300);
        }
        if (t === 'protection' || t === 'settings') {
            setTimeout(function() {
                var uaTable = document.getElementById('sw-ua-block-table');
                if (uaTable) swPaginate('sw-ua-block-table', 30);
            }, 300);
        }
    };

    /**
     * Opens the tab named by the URL fragment, then removes the fragment.
     *
     * The fragment is used rather than a stored value because it survives
     * exactly one reload — the forms set it before they submit and reload, so
     * the visitor lands back on the tab they were using. A value kept in
     * localStorage instead reopened the last tab on every later visit, so a
     * fresh visit from the sidebar landed in Settings rather than the
     * Dashboard.
     *
     * The fragment is removed once it has been applied. Leaving it in the URL
     * is what kept the plugin stuck on that tab: clicking the sidebar entry
     * while the address already ends in `#tab-settings` is a same-document
     * navigation, so the browser changes only the fragment, reloads nothing,
     * and the tab never returns to the Dashboard.
     */
    (function() {
        // A scroll target is a separate concern and still uses storage: it is
        // consumed immediately and highlighted once.
        var savedScroll = localStorage.getItem('cybersec_scroll');
        if (savedScroll) {
            localStorage.removeItem('cybersec_scroll');
            setTimeout(function() {
                var el = document.getElementById(savedScroll);
                if (el) {
                    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
                    el.style.boxShadow = '0 0 30px rgba(0,224,72,0.5)';
                    setTimeout(function() { el.style.boxShadow = ''; }, 2000);
                }
            }, 300);
            return;
        }

        var hash = window.location.hash;
        if (hash && hash.indexOf('#tab-') === 0) {
            var t = hash.substring(5);

            // Drop the fragment without adding a history entry and without a
            // reload, so a repeat visit is a real navigation again.
            if (window.history && window.history.replaceState) {
                window.history.replaceState(
                    null,
                    '',
                    window.location.pathname + window.location.search
                );
            }

            // A known tab only: a stale or hand-typed fragment must not blank
            // the page.
            if (document.getElementById('tab-' + t)) sw_tab(t);
        }
    })();

    /**
     * Delegated click handler for top-level nav tabs.
     */
    document.addEventListener('click', function(e) {
        var tabLink = e.target.closest('.nav-tab');
        if (tabLink) {
            e.preventDefault();
            var t = tabLink.getAttribute('data-tab');
            if (t) sw_tab(t);
        }
    });

    /**
     * Delegated change handler for the theme toggle switch.
     */
    document.addEventListener('change', function(e) {
        if (e.target.id === 'sw-theme-checkbox') {
            swToggleTheme();
        }
    });

    // ==================== AJAX HELPER ====================
    /**
     * Locks a button's current width and shows a spinner without blanking the
     * label. Blanking innerHTML collapsed the button to its padding and moved
     * every neighbour (PRO behaves this way; FREE did not).
     */
    function beginButton(btn) {
        var state = {
            html: btn.innerHTML,
            minWidth: btn.style.minWidth,
            disabled: btn.disabled
        };
        btn.style.minWidth = btn.offsetWidth + 'px';
        btn.classList.add('sw-btn-loading');
        btn.disabled = true;
        return state;
    }

    /**
     * Restores a button after beginButton(); on success shows a short check.
     */
    function endButton(btn, state, success, delay) {
        if (!state) { return; }

        if (!success) {
            btn.innerHTML = state.html;
            btn.style.minWidth = state.minWidth;
            btn.classList.remove('sw-btn-loading', 'sw-btn-success');
            btn.disabled = state.disabled;
            return;
        }

        btn.innerHTML = '<span class="sw-btn-check" aria-hidden="true">&#10003;</span>';
        btn.classList.remove('sw-btn-loading');
        btn.classList.add('sw-btn-success');

        setTimeout(function() {
            btn.innerHTML = state.html;
            btn.style.minWidth = state.minWidth;
            btn.classList.remove('sw-btn-loading', 'sw-btn-success');
            btn.disabled = state.disabled;
        }, delay || 1400);
    }

    window.cybersecAjax = {
        nonce: cybersecAdmin.nonce,
        url: cybersecAdmin.ajaxurl,

        /**
         * Generic POST helper for plugin AJAX actions.
         *
         * @param {string}   action   WordPress action name.
         * @param {Object}   data     Additional fields to append.
         * @param {Function} callback Receives the parsed JSON response.
         */
        post: function(action, data, callback) {
            var fd = new FormData();
            fd.append('action', action);
            fd.append('cybersec_ajax_nonce', this.nonce);
            for (var k in data) {
                if (data.hasOwnProperty(k)) fd.append(k, data[k]);
            }
            fetch(this.url, { method: 'POST', body: fd })
                .then(function(r) { return r.json(); })
                .then(function(d) { if (callback) callback(d); })
                .catch(function(e) { console.error('CyberPulse AJAX error:', e); });
        },

        /**
         * POST helper specialised for the cybersec_ajax_clear action.
         * Same as post(), but sends sub_action instead of action name.
         *
         * @param {string}   subAction Dispatch key for the PHP handler.
         * @param {Object}   data      Additional fields to append.
         * @param {Function} callback  Receives the parsed JSON response.
         */
        clear: function(subAction, data, callback) {
            var fd = new FormData();
            fd.append('action', 'cybersec_ajax_clear');
            fd.append('cybersec_ajax_nonce', this.nonce);
            fd.append('sub_action', subAction);
            for (var k in data) {
                if (data.hasOwnProperty(k)) fd.append(k, data[k]);
            }
            fetch(this.url, { method: 'POST', body: fd })
                .then(function(r) { return r.json(); })
                .then(function(d) { if (callback) callback(d); })
                .catch(function(e) { console.error('CyberPulse AJAX error:', e); });
        },

        /**
         * Adds a User-Agent to the blacklist. On success, flips the
         * button to "Unblock" mode and recolors the status badge in
         * the same row.
         *
         * @param {string}      ua  User-Agent string.
         * @param {HTMLElement} btn Trigger button.
         */
        blockUA: function(ua, btn) {
            var self = this;
            var msg = cpI18n('confirmBlockUA', 'Block all IPs with User-Agent:') + '\n\n' + ua.substring(0, 120) + '\n\n' + cpI18n('confirmBlockUA2', 'All new requests with this UA will be automatically blocked?');
            cpConfirmModal(msg, function() {
                var orig = btn.innerHTML;
                btn.innerHTML = '<span class="cybersec-spinner"></span>';
                btn.disabled = true;
                var row = btn.closest('tr');
                self.post('cybersec_block_ua', { user_agent: ua }, function(d) {
                    if (d.success) {
                        btn.innerHTML = cybersecAdmin.i18n.unblock;
                        btn.disabled = false;
                        btn.onclick = function() { self.unblockUA(ua, btn); };
                        if (row) {
                            var badge = row.querySelector('td:first-child span');
                            if (badge) {
                                badge.style.background = 'rgba(255,64,64,0.15)';
                                badge.style.color = '#ff4040';
                                badge.textContent = cybersecAdmin.i18n.blocked;
                            }
                        }
                    } else {
                        if (window.cybersecToast) { window.cybersecToast(d.data.message, 'error'); } else { alert(d.data.message); }
                        btn.innerHTML = orig;
                        btn.disabled = false;
                    }
                });
            });
        },

        /**
         * Removes a User-Agent from the blacklist. On success, flips
         * the button back to "Block" mode with the green style.
         *
         * @param {string}      ua  User-Agent string.
         * @param {HTMLElement} btn Trigger button.
         */
        unblockUA: function(ua, btn) {
            var self = this;
            cpConfirmModal(cpI18n('confirmUnblockUA', 'Remove User-Agent from blacklist?'), function() {
                var orig = btn.innerHTML;
                btn.innerHTML = '<span class="cybersec-spinner"></span>';
                btn.disabled = true;
                var row = btn.closest('tr');
                self.post('cybersec_unblock_ua', { user_agent: ua }, function(d) {
                    if (d.success) {
                        btn.innerHTML = cybersecAdmin.i18n.block;
                        btn.disabled = false;
                        btn.style.background = '#00e048';
                        btn.style.color = '#1a1e18';
                        btn.style.borderColor = '#00e048';
                        btn.onclick = function() { self.blockUA(ua, btn); };
                    } else {
                        if (window.cybersecToast) { window.cybersecToast(d.data.message, 'error'); } else { alert(d.data.message); }
                        btn.innerHTML = orig;
                        btn.disabled = false;
                    }
                });
            });
        },

        /**
         * Clears a single tracked page log and resets its visible
         * content and counter on the page.
         *
         * @param {string}      slug      Tracked page slug.
         * @param {string}      cid       DOM id of the log container.
         * @param {string|null} counterId DOM id of the counter element.
         * @param {HTMLElement} btn       Trigger button.
         */
        clearLogAndUpdate: function(slug, cid, counterId, btn) {
            if (!confirm(cybersecAdmin.i18n.confirmClearLog)) return;
            var state = beginButton(btn);
            this.clear('clear_log', { slug: slug }, function() {
                var el = document.getElementById(cid);
                if (el) el.innerHTML = cpLogEmpty(CP_BUBBLE_ICON, cybersecAdmin.i18n.logEmpty);
                if (counterId) {
                    var c = document.getElementById(counterId);
                    if (c) c.textContent = '0';
                }
                endButton(btn, state, true, 1500);
            });
        },

        /**
         * Clears today's blocked-bots log and empties its visible
         * container.
         *
         * @param {string}      cid DOM id of the log container.
         * @param {HTMLElement} btn Trigger button.
         */
        clearBlockedLogAndUpdate: function(cid, btn) {
            if (!confirm(cybersecAdmin.i18n.confirmClearBlockedLog)) return;
            var state = beginButton(btn);
            this.clear('clear_blocked_log', {}, function() {
                var el = document.getElementById(cid);
                if (el) el.innerHTML = cpLogEmpty(CP_BUBBLE_ICON, cybersecAdmin.i18n.logEmpty);
                endButton(btn, state, true, 1500);
            });
        },

        /**
         * Clears today's allowed-bots log and empties its visible
         * container.
         *
         * @param {string}      cid DOM id of the log container.
         * @param {HTMLElement} btn Trigger button.
         */
        clearAllowedLogAndUpdate: function(cid, btn) {
            if (!confirm(cybersecAdmin.i18n.confirmClearAllowedLog)) return;
            var state = beginButton(btn);
            this.clear('clear_allowed_log', {}, function() {
                var el = document.getElementById(cid);
                if (el) el.innerHTML = cpLogEmpty(CP_BUBBLE_ICON, cybersecAdmin.i18n.logEmpty);
                endButton(btn, state, true, 1500);
            });
        },

        /**
         * Clears the repeat-offenders list and replaces the table body
         * with the "list is empty" row.
         *
         * @param {string}      cid DOM id of the offenders table.
         * @param {HTMLElement} btn Trigger button.
         */
        clearOffendersAndUpdate: function(cid, btn) {
            var self = this;
            cpConfirmModal(cpI18n('confirmClearOffenders', 'Clear TOP offenders?'), function() {
                var state = beginButton(btn);
                self.clear('clear_offenders', {}, function() {
                    var el = document.getElementById(cid);
                    if (el) el.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:30px;color:var(--sw-text-secondary);">' + cybersecAdmin.i18n.listEmpty + '</td></tr>';
                    var nav = document.querySelector('#sw-offenders-wrap .sw-pagination');
                    if (nav) nav.style.display = 'none';
                    refreshSecurityCounters();
                    endButton(btn, state, true, 1500);
                });
            });
        },

        /**
         * Clears the aggregated UA statistics and updates the table
         * and counters in place.
         *
         * @param {HTMLElement} btn Trigger button.
         */
        clearUAStatsAndUpdate: function(btn) {
            var self = this;
            cpConfirmModal(cpI18n('confirmClearUA', 'Clear UA stats?'), function() {
                var state = beginButton(btn);
                self.clear('clear_ua_stats', {}, function() {
                    var tbody = document.querySelector('#sw-ua-block-table tbody');
                    if (tbody) {
                        tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:20px;">' + cybersecAdmin.i18n.listEmpty + '</td></tr>';
                    }
                    refreshSecurityCounters();
                    endButton(btn, state, true, 800);
                });
            });
        },

        /**
         * Clears the brute-force attempt counters and empties the
         * active-brute panel.
         *
         * @param {string}      cid DOM id of the brute panel.
         * @param {HTMLElement} btn Trigger button.
         */
        clearBruteAndUpdate: function(cid, btn) {
            var self = this;
            cpConfirmModal(cpI18n('confirmClearBrute', 'Clear brute force stats?'), function() {
                var state = beginButton(btn);
                self.clear('clear_brute', {}, function() {
                    var el = document.getElementById(cid);
                    if (el) {
                        // Only the body is refreshed: wiping the whole <details> removed its
                        // <summary> and the browser replaced it with its own "Details" label.
                        // Only the two counters are reset; the third stat is the configured limit.
                        var statValues = el.querySelectorAll('.cp-prot-stat__value');
                        if (statValues.length > 1) { statValues[0].textContent = '0'; statValues[1].textContent = '0'; }

                        var badge = el.querySelector('.cp-prot-summary__badge');
                        if (badge) {
                            badge.innerHTML = '<span class="cp-prot-badge cp-prot-badge--success">' + cybersecAdmin.i18n.clean + '</span>';
                        }

                        var wrap = el.querySelector('.cp-prot-body .cp-prot-table-wrap');
                        if (wrap) {
                            var empty = document.createElement('div');
                            empty.className = 'cp-prot-empty';
                            empty.style.padding = '20px';
                            empty.innerHTML = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="44" height="44" fill="none" stroke="#00e048" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M24,3 L7,9 L7,22 C7,31 24,45 24,45 C24,45 41,31 41,22 L41,9 Z"/><polyline points="18 24 23 29 33 19"/></svg><div class="cp-prot-empty__title">' + cybersecAdmin.i18n.bruteOk + '</div><div class="cp-prot-empty__hint">' + cybersecAdmin.i18n.bruteHint + '</div>';
                            wrap.parentNode.replaceChild(empty, wrap);
                        }
                    }
                    refreshSecurityCounters();
                    endButton(btn, state, true, 1500);
                });
            });
        },

        /**
         * Clears both today's blocked and allowed bot logs and reloads
         * the page.
         *
         * @param {HTMLElement} btn Trigger button.
         */
        clearAllBotLogsAndUpdate: function(btn) {
            if (!confirm(cybersecAdmin.i18n.confirmClearAllBots)) return;
            var state = beginButton(btn);
            this.clear('clear_all_bot_logs', {}, function() {
                endButton(btn, state, true, 800);
                setTimeout(function() { location.reload(); }, 800);
            });
        },

        /**
         * Clears all tracked page logs at once and resets every page
         * counter and log container on the current screen.
         *
         * @param {string}      cid DOM id of the log container.
         * @param {HTMLElement} btn Trigger button.
         */
        clearAllPageLogsAndUpdate: function(cid, btn) {
            if (!confirm(cybersecAdmin.i18n.confirmClearAllPages)) return;
            var state = beginButton(btn);
            this.clear('clear_all_page_logs', {}, function() {
                var el = document.getElementById(cid);
                if (el) el.innerHTML = cpLogEmpty(CP_BUBBLE_ICON, cybersecAdmin.i18n.logEmpty);
                document.querySelectorAll('.sw-page-counter').forEach(function(c) { c.textContent = '0'; });
                endButton(btn, state, true, 1500);
            });
        },

        /**
         * Adds a subnet (or the /24 of an IP) to the temporary block
         * list. Reads input values from elements whose ids are prefixed
         * with `prefix` (`-subnet` and `-minutes`).
         *
         * @param {HTMLElement} btn    Trigger button.
         * @param {string}      prefix DOM id prefix.
         */
        tempBlock: function(btn, prefix) {
            var subnet = document.getElementById(prefix + '-subnet').value.trim();
            var minutes = document.getElementById(prefix + '-minutes').value;
            if (!subnet) {
                if (window.cybersecToast) { window.cybersecToast(cybersecAdmin.i18n.enterIP, 'error'); } else { alert(cybersecAdmin.i18n.enterIP); }
                return;
            }
            var orig = btn.innerHTML;
            btn.innerHTML = '<span class="cybersec-spinner"></span>';
            this.post('cybersec_ajax_temp_block', { subnet: subnet, minutes: minutes }, function(d) {
                btn.innerHTML = d.success ? ' (' + d.data.blocked + ')' : '';
                setTimeout(function() { btn.innerHTML = orig; }, 2000);
            });
        },

        /**
         * Clears the audit log and replaces the container with the
         * "no events" placeholder.
         *
         * @param {string}      cid DOM id of the audit log container.
         * @param {HTMLElement} btn Trigger button.
         */
        clearAuditLogAndUpdate: function(cid, btn) {
            if (!confirm(cybersecAdmin.i18n.confirmClearAudit)) return;
            var orig = btn.innerHTML;
            btn.innerHTML = '<span class="cybersec-spinner"></span> ' + cybersecAdmin.i18n.clearing;
            this.clear('clear_audit_log', {}, function() {
                var el = document.getElementById(cid);
                if (el) el.innerHTML = cpLogEmpty('\uD83D\uDCED', cybersecAdmin.i18n.noEvents);
                btn.innerHTML = cybersecAdmin.i18n.done;
                setTimeout(function() { btn.innerHTML = orig; }, 1500);
            });
        }
    };

    // ==================== EVENT DELEGATION ====================

    /**
     * Primary delegated click handler. Dispatches on the clicked
     * element's class or data-* attribute:
     *
     *   .js-clear-log             → cybersecAjax.clearLogAndUpdate
     *   .js-clear-blocked-log     → cybersecAjax.clearBlockedLogAndUpdate
     *   .js-clear-allowed-log     → cybersecAjax.clearAllowedLogAndUpdate
     *   .js-clear-offenders       → cybersecAjax.clearOffendersAndUpdate
     *   .js-clear-ua-stats        → cybersecAjax.clearUAStatsAndUpdate
     *   .js-clear-brute           → cybersecAjax.clearBruteAndUpdate
     *   .js-clear-all-page-logs   → cybersecAjax.clearAllPageLogsAndUpdate
     *   .js-clear-audit-log       → cybersecAjax.clearAuditLogAndUpdate
     *   .js-temp-block            → cybersecAjax.tempBlock
     *   .js-copy-log              → swCopyAllLog
     *   .js-download-log          → swDownloadLog
     *   .js-export-csv            → exportAuditCSV
     *   .sw-block-tab             → swSwitchBlockTab
     *   #sw-test-btn              → runSecurityTest
     *   .preset-btn               → setPreset
     *   [data-copy-ip]            → swCopyToClipboard
     *   .js-block-ua              → cybersecAjax.blockUA
     *   .js-unblock-ua            → cybersecAjax.unblockUA
     *   .js-copy-ip               → swCopyToClipboard
     *   .js-copy-text             → swCopyToClipboard
     */
    document.addEventListener('click', function(e) {
        var target = e.target;

        var clearLogBtn = target.closest('.js-clear-log');
        if (clearLogBtn) {
            var slug = clearLogBtn.dataset.slug;
            var cid = clearLogBtn.dataset.target;
            var counterId = clearLogBtn.dataset.counter || null;
            cybersecAjax.clearLogAndUpdate(slug, cid, counterId, clearLogBtn);
            e.preventDefault();
            return;
        }

        var clearBlockedBtn = target.closest('.js-clear-blocked-log');
        if (clearBlockedBtn) {
            var cid = clearBlockedBtn.dataset.target;
            cybersecAjax.clearBlockedLogAndUpdate(cid, clearBlockedBtn);
            e.preventDefault();
            return;
        }

        var clearAllowedBtn = target.closest('.js-clear-allowed-log');
        if (clearAllowedBtn) {
            var cid = clearAllowedBtn.dataset.target;
            cybersecAjax.clearAllowedLogAndUpdate(cid, clearAllowedBtn);
            e.preventDefault();
            return;
        }

        var clearOffendersBtn = target.closest('.js-clear-offenders');
        if (clearOffendersBtn) {
            var cid = clearOffendersBtn.dataset.target;
            cybersecAjax.clearOffendersAndUpdate(cid, clearOffendersBtn);
            e.preventDefault();
            return;
        }

        var clearUABtn = target.closest('.js-clear-ua-stats');
        if (clearUABtn) {
            cybersecAjax.clearUAStatsAndUpdate(clearUABtn);
            e.preventDefault();
            return;
        }

        var clearBruteBtn = target.closest('.js-clear-brute');
        if (clearBruteBtn) {
            var cid = clearBruteBtn.dataset.target;
            cybersecAjax.clearBruteAndUpdate(cid, clearBruteBtn);
            e.preventDefault();
            return;
        }

        var clearAllPagesBtn = target.closest('.js-clear-all-page-logs');
        if (clearAllPagesBtn) {
            var cid = clearAllPagesBtn.dataset.target;
            cybersecAjax.clearAllPageLogsAndUpdate(cid, clearAllPagesBtn);
            e.preventDefault();
            return;
        }

        var clearAuditBtn = target.closest('.js-clear-audit-log');
        if (clearAuditBtn) {
            var cid = clearAuditBtn.dataset.target;
            cybersecAjax.clearAuditLogAndUpdate(cid, clearAuditBtn);
            e.preventDefault();
            return;
        }

        var tempBlockBtn = target.closest('.js-temp-block');
        if (tempBlockBtn) {
            var prefix = tempBlockBtn.dataset.prefix || 'sw-blocked-temp';
            cybersecAjax.tempBlock(tempBlockBtn, prefix);
            e.preventDefault();
            return;
        }

        var copyBtn = target.closest('.js-copy-log');
        if (copyBtn) {
            var containerId = copyBtn.dataset.target;
            swCopyAllLog(containerId);
            e.preventDefault();
            return;
        }

        var downloadBtn = target.closest('.js-download-log');
        if (downloadBtn) {
            var containerId = downloadBtn.dataset.target;
            var filename = downloadBtn.dataset.filename || 'log.txt';
            swDownloadLog(containerId, filename);
            e.preventDefault();
            return;
        }

        var exportCsvBtn = target.closest('.js-export-csv');
        if (exportCsvBtn) {
            window.exportAuditCSV();
            e.preventDefault();
            return;
        }

        var blockTab = target.closest('.sw-block-tab');
        if (blockTab) {
            var panelId = blockTab.dataset.panel;
            if (panelId) {
                swSwitchBlockTab(panelId, blockTab);
                e.preventDefault();
            }
        }

        var testBtn = target.closest('#sw-test-btn');
        if (testBtn) {
            runSecurityTest();
            e.preventDefault();
            return;
        }

        var presetBtn = target.closest('.preset-btn');
        if (presetBtn) {
            var mode = presetBtn.dataset.mode;
            if (mode) {
                setPreset(mode, presetBtn);
                e.preventDefault();
            }
        }

        var ipElement = target.closest('[data-copy-ip]');
        if (ipElement) {
            var ip = ipElement.dataset.copyIp;
            if (ip) {
                swCopyToClipboard(ip, ipElement);
                e.preventDefault();
            }
        }

        // Block/Unblock UA buttons (delegated)
        var blockUABtn = target.closest('.js-block-ua');
        if (blockUABtn) {
            var ua = blockUABtn.dataset.ua;
            if (ua !== undefined) {
                cybersecAjax.blockUA(ua, blockUABtn);
                e.preventDefault();
            }
            return;
        }

        var unblockUABtn = target.closest('.js-unblock-ua');
        if (unblockUABtn) {
            var ua = unblockUABtn.dataset.ua;
            if (ua !== undefined) {
                cybersecAjax.unblockUA(ua, unblockUABtn);
                e.preventDefault();
            }
            return;
        }

        // Copy IP click
        var copyIpEl = target.closest('.js-copy-ip');
        if (copyIpEl) {
            var ip = copyIpEl.dataset.ip;
            if (ip) {
                swCopyToClipboard(ip, copyIpEl);
                e.preventDefault();
            }
            return;
        }

        // Copy text
        var copyTextEl = target.closest('.js-copy-text');
        if (copyTextEl) {
            var text = copyTextEl.dataset.text;
            if (text) {
                swCopyToClipboard(text, copyTextEl);
                e.preventDefault();
            }
            return;
        }
    });

    /**
     * Delegated input handler for log filter fields. Triggers filtering
     * on every keystroke.
     */
    document.addEventListener('input', function(e) {
        var target = e.target;

        if (target.id === 'js-filter-blocked-log' || target.closest('.js-filter-blocked-log')) {
            var input = target.id === 'js-filter-blocked-log' ? target : target.closest('.js-filter-blocked-log');
            swFilterBlockedLog(input.value);
        }

        if (target.id === 'js-filter-page-log' || target.closest('.js-filter-page-log')) {
            var input = target.id === 'js-filter-page-log' ? target : target.closest('.js-filter-page-log');
            swPageFilterLog(input.value);
        }

        if (target.classList && target.classList.contains('js-table-search')) {
            var wrapId = target.getAttribute('data-target');
            if (wrapId) {
                swFilterTableWrap(wrapId, target.value, target);
            }
        }
    });

    /**
     * Delegated change handler for the audit-event type filter.
     */
    document.addEventListener('change', function(e) {
        if (e.target.id === 'audit-filter') {
            filterAuditEvents();
        }
    });

    // ==================== PAGINATION ====================

    /**
     * Paginates the rows of a table inside a container element.
     * Creates prev/next controls on first run and re-uses them after.
     * If the table already fits in one page, existing controls are
     * hidden and no new ones are created.
     *
     * @param {string} containerId  DOM id of the container.
     * @param {number} rowsPerPage  Rows per page (default 20).
     */
    window.swPaginate = function(containerId, rowsPerPage) {
        rowsPerPage = rowsPerPage || 20;
        var container = document.getElementById(containerId);
        if (!container) return;
        var table = container.querySelector('table');
        if (!table) return;
        var tbody = table.querySelector('tbody');
        if (!tbody) return;
        // Pagination is idempotent: the first run builds the controls and
        // hides the out-of-range rows. Running it again on every tab click
        // re-wrote display:none for up to 1000 rows and made FREE feel laggy.
        if (container.getAttribute('data-sw-paginated') === '1') return;
        container.setAttribute('data-sw-paginated', '1');
        var rows = Array.from(tbody.querySelectorAll('tr'));
        if (rows.length <= rowsPerPage) {
            var en = container.querySelector('.sw-pagination');
            if (en) en.style.display = 'none';
            return;
        }
        var cp = 1, tp = Math.ceil(rows.length / rowsPerPage);

        /**
         * Shows page `p` and updates the pagination info text and
         * button state.
         *
         * @param {number} p 1-based page index.
         */
        function show(p) {
            cp = Math.max(1, Math.min(p, tp));
            rows.forEach(function(r, i) {
                r.style.display = (i >= (cp - 1) * rowsPerPage && i < cp * rowsPerPage) ? '' : 'none';
            });
            var info = container.querySelector('.sw-pagination-info');
            if (info) info.textContent = (cp - 1) * rowsPerPage + 1 + '-' + Math.min(cp * rowsPerPage, rows.length) + ' ' + cybersecAdmin.i18n.of + ' ' + rows.length;
            var prev = container.querySelector('.sw-pagination-prev'),
                next = container.querySelector('.sw-pagination-next');
            if (prev) { prev.disabled = cp === 1; prev.style.opacity = cp === 1 ? '0.4' : '1'; }
            if (next) { next.disabled = cp === tp; next.style.opacity = cp === tp ? '0.4' : '1'; }
        }

        var nav = container.querySelector('.sw-pagination');
        if (!nav) {
            nav = document.createElement('div');
            nav.className = 'sw-pagination';
            nav.innerHTML = '<button type="button" class="button button-small sw-pagination-prev"><span aria-hidden="true">&#9664;</span> ' + cybersecAdmin.i18n.back + '</button><span class="sw-pagination-info"></span><button type="button" class="button button-small sw-pagination-next">' + cybersecAdmin.i18n.forward + ' <span aria-hidden="true">&#9654;</span></button>';
            container.appendChild(nav);
            nav.querySelector('.sw-pagination-prev').addEventListener('click', function() { show(cp - 1); });
            nav.querySelector('.sw-pagination-next').addEventListener('click', function() { show(cp + 1); });
        }
        show(1);
    };

    // ==================== BLOCK TAB SWITCH ====================

    /**
     * Switches between the inner tabs of the "permanent blocks" panel
     * (Permanent, Temp, Offenders, etc.).
     *
     * @param {string}           panelId Target panel DOM id.
     * @param {HTMLElement|null} tabEl   Tab that triggered the switch.
     */
    window.swSwitchBlockTab = function(panelId, tabEl) {
        document.querySelectorAll('.sw-block-panel').forEach(function(p) { p.classList.remove('active'); });
        document.querySelectorAll('.sw-block-tab').forEach(function(t) { t.classList.remove('active'); });
        var panel = document.getElementById(panelId);
        if (panel) panel.classList.add('active');
        if (tabEl) tabEl.classList.add('active');
    };

    // ==================== COPY TO CLIPBOARD ====================

    /**
     * Copies a string to the clipboard. Uses the modern async
     * Clipboard API when available, falls back to a hidden textarea +
     * execCommand('copy'). Shows the #sw-copy-toast notification in
     * both paths.
     *
     * @param {string}           text Text to copy.
     * @param {HTMLElement|null} el   Element that triggered the copy —
     *                                briefly highlighted on success.
     */
    window.swCopyToClipboard = function(text, el) {
        navigator.clipboard.writeText(text).then(function() {
            var toast = document.getElementById('sw-copy-toast');
            if (!toast) return;
            toast.textContent = cybersecAdmin.i18n.copied;
            toast.classList.add('show');
            if (el) { el.style.background = 'rgba(0,224,72,0.2)'; setTimeout(function() { el.style.background = ''; }, 300); }
            setTimeout(function() { toast.classList.remove('show'); }, 2000);
        }).catch(function() {
            var ta = document.createElement('textarea');
            ta.value = text;
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            document.body.removeChild(ta);
            var toast = document.getElementById('sw-copy-toast');
            if (!toast) return;
            toast.textContent = cybersecAdmin.i18n.copied;
            toast.classList.add('show');
            setTimeout(function() { toast.classList.remove('show'); }, 2000);
        });
    };

    /**
     * Extracts all text from a log container (either .sw-log-entry
     * elements or the raw textContent) and copies it to the clipboard
     * via swCopyToClipboard. Shows the "log is empty" toast when there
     * is nothing to copy.
     *
     * @param {string} containerId DOM id of the log container.
     */
    window.swCopyAllLog = function(containerId) {
        var container = document.getElementById(containerId);
        if (!container) return;
        var text = '';
        var entries = container.querySelectorAll('.sw-log-entry, .sw-page-log-entry');
        if (entries.length > 0) {
            var lines = [];
            entries.forEach(function(entry) {
                var line = entry.textContent || entry.innerText || '';
                line = line.trim();
                if (line) lines.push(line);
            });
            text = lines.join('\n');
        } else {
            text = container.textContent || container.innerText || '';
        }
        text = text.replace(/\n{3,}/g, '\n\n').trim();
        if (!text) {
            var toast = document.getElementById('sw-copy-toast');
            if (toast) {
                toast.textContent = ' ' + (cybersecAdmin.i18n.logEmpty || 'Log is empty');
                toast.classList.add('show');
                setTimeout(function() { toast.classList.remove('show'); }, 2000);
            }
            return;
        }
        navigator.clipboard.writeText(text).then(function() {
            var toast = document.getElementById('sw-copy-toast');
            if (!toast) return;
            toast.textContent = ' ' + (cybersecAdmin.i18n.copied || 'Copied!');
            toast.classList.add('show');
            setTimeout(function() { toast.classList.remove('show'); }, 2000);
        }).catch(function() {
            var ta = document.createElement('textarea');
            ta.value = text;
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            document.body.removeChild(ta);
            var toast = document.getElementById('sw-copy-toast');
            if (!toast) return;
            toast.textContent = ' ' + (cybersecAdmin.i18n.copied || 'Copied!');
            toast.classList.add('show');
            setTimeout(function() { toast.classList.remove('show'); }, 2000);
        });
    };

    // ==================== LOG FILTERS ====================

    /**
     * Filters tracked page log entries by a text query.
     * Caches the original HTML on first call so clearing the query
     * restores the unfiltered view.
     *
     * @param {string} query Substring to match (case-insensitive).
     */
    window.swPageFilterLog = function(query) {
        var ta = document.getElementById('sw-page-log-ta') || document.getElementById('sw-page-log-ta-view');
        if (!ta) return;
        var orig = ta.getAttribute('data-original');
        if (!orig) { orig = ta.innerHTML; ta.setAttribute('data-original', orig); }
        if (!query) { ta.innerHTML = orig; return; }
        var temp = document.createElement('div');
        temp.innerHTML = orig;
        var entries = temp.getElementsByClassName('sw-page-log-entry');
        var found = false;
        for (var i = 0; i < entries.length; i++) {
            if (entries[i].textContent.toLowerCase().indexOf(query.toLowerCase()) !== -1) {
                entries[i].style.display = '';
                found = true;
            } else {
                entries[i].style.display = 'none';
            }
        }
        var noMatchMsg = cpI18n('nothing_found', cpI18n('nothingFound', 'Nothing found'));
        ta.innerHTML = found ? temp.innerHTML : '<div style="text-align:center;padding:40px;opacity:0.6;">' + cpEscapeHtml(noMatchMsg) + ': <strong>' + cpEscapeHtml(query) + '</strong></div>';
    };

    /**
     * Filters blocked-bot log entries by a text query.
     * Caches the original HTML on first call so clearing the query
     * restores the unfiltered view.
     *
     * @param {string} query Substring to match (case-insensitive).
     */
    window.swFilterBlockedLog = function(query) {
        var ta = document.getElementById('sw-blocked-log-ta');
        if (!ta) return;
        var orig = ta.getAttribute('data-original');
        if (!orig) { orig = ta.innerHTML; ta.setAttribute('data-original', orig); }
        if (!query) { ta.innerHTML = orig; return; }
        var temp = document.createElement('div');
        temp.innerHTML = orig;
        var entries = temp.getElementsByClassName('sw-log-entry');
        var found = false;
        for (var i = 0; i < entries.length; i++) {
            if (entries[i].textContent.toLowerCase().indexOf(query.toLowerCase()) !== -1) {
                entries[i].style.display = '';
                found = true;
            } else {
                entries[i].style.display = 'none';
            }
        }
        var noMatchText = cpI18n('nothing_found', cpI18n('nothingFound', 'Nothing found'));
        ta.innerHTML = found ? temp.innerHTML : '<div style="text-align:center;padding:40px;opacity:0.6;">' + cpEscapeHtml(noMatchText) + '</div>';
    };

    /**
     * Quick-filter chip handler for the Blocked Bots log.
     *
     * Filters by semantic category class (.sw-reason-brute, .sw-reason-ua,
     * .sw-reason-referer) or substring so it works across all 13 locales!
     *
     * @param {string}      category Filter category ('', 'brute', 'ua', 'referer', '404').
     * @param {HTMLElement} chipEl   Clicked chip button.
     */
    window.cpQuickFilterBlockedLog = function(category, chipEl) {
        var chips = document.querySelectorAll('.cp-log-filters .cp-log-chip');
        chips.forEach(function(c) { c.classList.remove('is-active'); });
        if (chipEl) chipEl.classList.add('is-active');

        var input = document.getElementById('sw-blocked-search-input');
        if (input) input.value = '';

        var ta = document.getElementById('sw-blocked-log-ta');
        if (!ta) return;
        var orig = ta.getAttribute('data-original');
        if (!orig) { orig = ta.innerHTML; ta.setAttribute('data-original', orig); }
        if (!category) { ta.innerHTML = orig; return; }

        var temp = document.createElement('div');
        temp.innerHTML = orig;
        var entries = temp.getElementsByClassName('sw-log-entry');
        var found = false;

        for (var i = 0; i < entries.length; i++) {
            var entry = entries[i];
            var txt = (entry.textContent || '').toLowerCase();
            var match = false;
            if (category === 'brute') {
                match = !!entry.querySelector('.sw-reason-brute') || txt.indexOf('brute') !== -1 || txt.indexOf('брут') !== -1 || txt.indexOf('парол') !== -1 || txt.indexOf('login') !== -1;
            } else if (category === 'ua') {
                match = !!entry.querySelector('.sw-reason-ua') || txt.indexOf('user-agent') !== -1 || txt.indexOf('бoт') !== -1 || txt.indexOf('бот') !== -1 || txt.indexOf('bot') !== -1 || txt.indexOf('ии') !== -1 || txt.indexOf('ai ') !== -1;
            } else if (category === 'referer') {
                match = !!entry.querySelector('.sw-reason-referer') || txt.indexOf('referer') !== -1 || txt.indexOf('реферер') !== -1;
            } else if (category === '404') {
                match = txt.indexOf('404') !== -1 || txt.indexOf('сканер') !== -1 || txt.indexOf('scanner') !== -1;
            }
            if (match) {
                entry.style.display = '';
                found = true;
            } else {
                entry.style.display = 'none';
            }
        }
        var noMatchText = cpI18n('nothing_found', cpI18n('nothingFound', 'Nothing found'));
        ta.innerHTML = found ? temp.innerHTML : '<div style="text-align:center;padding:40px;opacity:0.6;">' + cpEscapeHtml(noMatchText) + '</div>';
    };

    // Delegate click on IP pills inside logs to copy IP to clipboard.
    document.addEventListener('click', function(e) {
        var ipSpan = e.target.closest('.sw-log-ip, .cp-log-ip');
        if (!ipSpan) return;
        var ipText = (ipSpan.textContent || '').trim();
        if (ipText && typeof swCopyToClipboard === 'function') {
            swCopyToClipboard(ipText, ipSpan);
        }
    });

    /**
     * Filters the Event Log by a search query (plain text match, no
     * highlighting).
     *
     * @param {string} query Search string.
     */
    window.swFilterAuditLog = function(query) {
        var ta = document.getElementById('sw-audit-log-ta');
        if (!ta) return;
        var orig = ta.getAttribute('data-original');
        if (!orig) { orig = ta.innerHTML; ta.setAttribute('data-original', orig); }
        if (!query) { ta.innerHTML = orig; return; }
        var temp = document.createElement('div');
        temp.innerHTML = orig;
        var entries = temp.getElementsByClassName('sw-log-entry');
        var found = false;
        for (var i = 0; i < entries.length; i++) {
            if (entries[i].textContent.toLowerCase().indexOf(query.toLowerCase()) !== -1) {
                entries[i].style.display = '';
                found = true;
            } else {
                entries[i].style.display = 'none';
            }
        }
        var noMatchText = cpI18n('nothing_found', cpI18n('nothingFound', 'Nothing found'));
        ta.innerHTML = found ? temp.innerHTML : '<div style="text-align:center;padding:40px;opacity:0.6;">' + cpEscapeHtml(noMatchText) + '</div>';
    };

    // ==================== SET PRESET ====================

    /**
     * Applies one of three predefined referer-protection profiles
     * (strict / medium / soft) to the corresponding form fields and
     * visually marks the clicked preset button as active.
     *
     * @param {string}      mode Preset key ('strict' | 'medium' | 'soft').
     * @param {HTMLElement} btn  Preset button clicked.
     */
    window.setPreset = function(mode, btn) {
        var presets = {
            strict: { history: 1, rate1: 8, rate5: 15, same: 5, noproxy: 5 },
            medium: { history: 1, rate1: 15, rate5: 30, same: 10, noproxy: 10 },
            soft: { history: 3, rate1: 25, rate5: 60, same: 20, noproxy: 20 }
        };
        var p = presets[mode];
        if (!p) return;
        var fields = {
            history: 'cybersec_referer_history_threshold',
            rate1: 'cybersec_referer_rate_1min',
            rate5: 'cybersec_referer_rate_5min',
            same: 'cybersec_referer_same_page',
            noproxy: 'cybersec_referer_no_proxy_rate'
        };
        for (var key in fields) {
            var el = document.getElementsByName(fields[key])[0];
            if (el) {
                el.value = p[key];
                // Trigger input event so the custom spinner updates its state
                el.dispatchEvent(new Event('input', { bubbles: true }));
                el.dispatchEvent(new Event('change', { bubbles: true }));
            }
        }
        document.querySelectorAll('.preset-btn').forEach(function(b) { b.style.opacity = '0.6'; b.style.fontWeight = 'normal'; });
        btn.style.opacity = '1';
        btn.style.fontWeight = 'bold';
    };

    // ==================== DOWNLOAD LOG ====================

    /**
     * Downloads the contents of a log container as a plain-text file.
     * Extracts entries the same way as swCopyAllLog, so both actions
     * produce identical output for the same container.
     *
     * @param {string} containerId DOM id of the log container.
     * @param {string} filename    Suggested filename for the download.
     */
    window.swDownloadLog = function(containerId, filename) {
        var container = document.getElementById(containerId);
        if (!container) return;
        var entries = container.querySelectorAll('.sw-log-entry, .sw-page-log-entry');
        var text = '';
        if (entries.length > 0) {
            var lines = [];
            entries.forEach(function(entry) {
                var line = entry.textContent || entry.innerText || '';
                line = line.trim();
                if (line) lines.push(line);
            });
            text = lines.join('\n');
        } else {
            text = container.textContent || container.innerText || '';
        }
        text = text.replace(/\n{3,}/g, '\n\n').trim();
        if (!text) {
            var toast = document.getElementById('sw-copy-toast');
            if (toast) {
                toast.textContent = ' ' + (cybersecAdmin.i18n.logEmpty || 'Log is empty');
                toast.classList.add('show');
                setTimeout(function() { toast.classList.remove('show'); }, 2000);
            }
            return;
        }
        var blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = filename || 'log.txt';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    };

    // ==================== AUDIT FILTER ====================

    /**
     * Filters audit-log entries by event type. Called by the
     * `#audit-filter` <select> change handler.
     */
    window.filterAuditEvents = function() {
        var filter = document.getElementById('audit-filter');
        if (!filter) return;
        var val = filter.value;
        var entries = document.querySelectorAll('#sw-audit-log-ta .sw-log-entry');
        entries.forEach(function(entry) {
            if (val === 'all') {
                entry.style.display = '';
                return;
            }
            var ev = entry.getAttribute('data-event') || '';
            if (ev) {
                var match = (val === 'LOGIN')
                    ? (ev === 'LOGIN')
                    : (ev === val || ev.indexOf(val) === 0);
                entry.style.display = match ? '' : 'none';
            } else {
                entry.style.display = (entry.textContent.indexOf(val) !== -1) ? '' : 'none';
            }
        });
    };

    // ==================== EXPORT AUDIT CSV ====================

    /**
     * Exports the audit log as a UTF-8 CSV file with a BOM (so Excel
     * opens it correctly). Parses each log line into the columns
     * Date / Event / User / IP / Description using regex, then
     * triggers a download.
     */
    window.exportAuditCSV = function() {
        var container = document.getElementById('sw-audit-log-ta');
        if (!container) {
            if (window.cybersecToast) { window.cybersecToast(cybersecAdmin.i18n.noDataExport, 'info'); } else { alert(cybersecAdmin.i18n.noDataExport); }
            return;
        }
        var entries = container.querySelectorAll('.sw-log-entry');
        var text = '';
        if (entries.length > 0) {
            var lines = [];
            entries.forEach(function(entry) {
                var line = entry.textContent || entry.innerText || '';
                line = line.trim();
                if (line) lines.push(line);
            });
            text = lines.join('\n');
        } else {
            text = container.textContent || container.innerText || '';
            text = text.trim();
        }
        if (!text) {
            if (window.cybersecToast) { window.cybersecToast(cybersecAdmin.i18n.noDataExport, 'info'); } else { alert(cybersecAdmin.i18n.noDataExport); }
            return;
        }
        var csvRows = [];
        var lines = text.split('\n');
        lines.forEach(function(line) {
            if (!line.trim()) return;
            var dateMatch = line.match(/\[([^\]]+)\]/);
            var date = dateMatch ? dateMatch[1] : '';
            line = line.replace(/\[[^\]]+\]\s*/, '');
            var eventMatch = line.match(/^([A-Z_ ]+)/);
            var event = eventMatch ? eventMatch[1].trim() : '';
            line = line.replace(/^[A-Z_ ]+\s*/, '');
            var userMatch = line.match(/User:\s*(\S+)/);
            var user = userMatch ? userMatch[1] : '';
            line = line.replace(/User:\s*\S+\s*/, '');
            var ipMatch = line.match(/IP:\s*([0-9.]+)/);
            var ip = ipMatch ? ipMatch[1] : '';
            line = line.replace(/IP:\s*[0-9.]+\s*/, '');
            var description = line.trim();
            var csvRow = [
                '"' + (date || '') + '"',
                '"' + (event || '') + '"',
                '"' + (user || '') + '"',
                '"' + (ip || '') + '"',
                '"' + (description || '') + '"'
            ];
            csvRows.push(csvRow.join(','));
        });
        if (csvRows.length === 0) {
            if (window.cybersecToast) { window.cybersecToast(cybersecAdmin.i18n.noDataExport, 'info'); } else { alert(cybersecAdmin.i18n.noDataExport); }
            return;
        }
        var csvContent = '\uFEFF' + 'Date,Event,User,IP,Description\n' + csvRows.join('\n');
        var blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'audit-log-' + new Date().toISOString().slice(0, 10) + '.csv';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    };

    // ==================== SECURITY TEST ====================

    /**
     * Runs the automatic security self-test: sends the AJAX request,
     * then renders the per-test pass/fail list with SVG icons and
     * updates the summary (grade + passed count). Handles three
     * outcome states: success, server error, network error.
     *
     * Test mode is enabled server-side for the duration of the run,
     * so the plugin does not block its own test requests.
     */
    window.runSecurityTest = function() {
        var btn = document.getElementById('sw-test-btn');
        var empty = document.getElementById('sw-test-empty');
        var resultsDiv = document.getElementById('sw-test-results');
        var summary = document.getElementById('sw-test-summary');
        var list = document.getElementById('sw-test-list');
        var progWrap = document.getElementById('sw-test-progress-wrap');
        var progBar  = document.getElementById('sw-test-progress-bar');
        if (!btn || !empty || !resultsDiv || !summary || !list) return;
        
        var btnLabel = btn.querySelector('.cp-kpi__label');
        var btnHint = btn.querySelector('.cp-kpi__hint');
        var i18n = (typeof cybersecAdmin !== 'undefined' && cybersecAdmin.i18n) ? cybersecAdmin.i18n : {};
        
        if (btnLabel) btnLabel.textContent = i18n.testing || 'Testing...';
        if (btnHint) {
            btnHint.textContent = '';
            btnHint.style.color = '';
            btnHint.style.fontWeight = '';
            btnHint.style.opacity = '';
        }
        btn.disabled = true;
        btn.classList.add('sw-btn-loading');

        resultsDiv.style.display = 'block';
        summary.textContent = i18n.testing || 'Testing...';
        list.innerHTML = '';
        if (progWrap && progBar) {
            progWrap.style.display = 'block';
            progBar.style.width = '38%';
        }
        
        var fd = new FormData();
        fd.append('action', 'cybersec_run_security_test');
        fd.append('cybersec_ajax_nonce', cybersecAdmin.nonce);
        fetch(cybersecAdmin.ajaxurl, { method: 'POST', body: fd })
            .then(function(r) { return r.json(); })
            .then(function(d) {
                if (progBar) progBar.style.width = '100%';
                setTimeout(function() {
                    if (progWrap) progWrap.style.display = 'none';
                    if (progBar) progBar.style.width = '0%';
                }, 450);

                if (d.success) {
                    var gradeColor = d.data.grade === 'A' ? 'var(--sw-success)' : (d.data.grade === 'B' ? 'var(--sw-warning)' : 'var(--sw-danger)');
                    var resultLbl = i18n.result || 'Result';
                    var passedLbl = i18n.passed || 'passed';
                    var testsLbl  = i18n.tests  || 'tests';
                    
                    summary.innerHTML = resultLbl + ': <span style="color:' + gradeColor + ';font-size:1.2rem;font-weight:800;">' + d.data.grade + '</span> &mdash; ' + passedLbl + ' <strong>' + d.data.passed + '/' + d.data.total + '</strong> ' + testsLbl;
                    
                    var svgPass = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="#00e048" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;position:relative;top:-1px;margin-right:4px;flex-shrink:0;"><polyline points="3,8 6,11 13,4"/></svg>';
                    var svgFail = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="#ff4040" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;position:relative;top:-1px;margin-right:4px;flex-shrink:0;"><circle cx="8" cy="8" r="6"/><line x1="5.5" y1="5.5" x2="10.5" y2="10.5"/><line x1="10.5" y1="5.5" x2="5.5" y2="10.5"/></svg>';
                    
                    var html = '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:6px;">';
                    d.data.results.forEach(function(r) {
                        var icon = r.passed ? svgPass : svgFail;
                        var color = r.passed ? 'var(--sw-success)' : 'var(--sw-danger)';
                        html += '<div style="padding:8px 12px;background:var(--sw-card-bg-alt);border:1px solid var(--sw-border-light);border-left:3px solid ' + color + ';border-radius:var(--sw-radius);">';
                        html += '<strong style="font-size:0.72rem;display:block;margin-bottom:2px;">' + icon + r.test + '</strong>';
                        html += '<span style="font-size:0.65rem;color:var(--sw-text-secondary);">' + r.detail + ' <code style="font-size:10px;">HTTP ' + r.code + '</code></span>';
                        html += '</div>';
                    });
                    html += '</div>';
                    list.innerHTML = html;
                    
                    if (btnLabel) btnLabel.textContent = i18n.repeatTest || 'Repeat Test';
                    if (btnHint) {
                        btnHint.textContent = d.data.passed + '/' + d.data.total + ' \u00B7 ' + d.data.grade;
                        btnHint.style.color = gradeColor;
                        btnHint.style.fontWeight = '700';
                        btnHint.style.opacity = '1';
                    }
                    
                    empty.style.display = 'none';
                    resultsDiv.style.display = 'block';
                } else {
                    if (summary) summary.innerHTML = '<span style="color:var(--sw-danger);">' + (i18n.testError || 'Test error. Try again later.') + '</span>';
                    if (resultsDiv) resultsDiv.style.display = 'block';
                    if (empty) empty.style.display = 'none';
                    
                    if (btnLabel) btnLabel.textContent = i18n.repeat || 'Repeat';
                    if (btnHint) { btnHint.textContent = ''; btnHint.style.color = ''; btnHint.style.fontWeight = ''; btnHint.style.opacity = ''; }
                }
                btn.disabled = false;
                btn.classList.remove('sw-btn-loading');
            })
            .catch(function() {
                if (progWrap) progWrap.style.display = 'none';
                if (summary) summary.innerHTML = '<span style="color:var(--sw-danger);">' + (i18n.connectionError || 'Connection error.') + '</span>';
                if (resultsDiv) resultsDiv.style.display = 'block';
                if (empty) empty.style.display = 'none';
                
                if (btnLabel) btnLabel.textContent = i18n.repeat || 'Repeat';
                if (btnHint) { btnHint.textContent = ''; btnHint.style.color = ''; btnHint.style.fontWeight = ''; btnHint.style.opacity = ''; }
                
                btn.disabled = false;
                btn.classList.remove('sw-btn-loading');
            });
    };

    // ==================== CLOSE TEST RESULTS ====================

    /**
     * Delegated click handler for the "close results" button on the
     * security-test panel. Hides the results, restores the initial
     * empty state, and resets the run button label.
     */
    document.addEventListener('click', function(e) {
        var closeBtn = e.target.closest('.js-close-test-results');
        if (!closeBtn) return;
        e.preventDefault();
        var resultsDiv = document.getElementById('sw-test-results');
        var emptyDiv = document.getElementById('sw-test-empty');
        var btn = document.getElementById('sw-test-btn');
        if (resultsDiv) resultsDiv.style.display = 'none';
        if (emptyDiv) emptyDiv.style.display = 'none';
        if (btn) {
            var btnLabel = btn.querySelector('.cp-kpi__label');
            var btnHint = btn.querySelector('.cp-kpi__hint');
            var i18n = (typeof cybersecAdmin !== 'undefined' && cybersecAdmin.i18n) ? cybersecAdmin.i18n : {};
            if (btnLabel) btnLabel.textContent = i18n.runTest || 'Run Test';
            if (btnHint) {
                btnHint.textContent = i18n.readyToCheck || 'Ready to check';
                btnHint.style.color = '';
                btnHint.style.fontWeight = '';
                btnHint.style.opacity = '';
            }
        }
    });

    // ==================== PERMANENT SUBNETS FILTER ====================

    /**
     * Filters the rows of the permanent-block table by a text query.
     * Creates a "found N / M" info line on first run if it doesn't
     * exist yet.
     *
     * @param {string} query Substring to match (case-insensitive).
     */
    window.swFilterPermanent = function(query) {
        var input = document.getElementById('sw-permanent-search');
        swFilterTableWrap('sw-permanent-wrap', query, input);
    };

    /**
     * Generic table filter for any `.cp-prot-table-wrap` container.
     * Hides pagination while a filter query is active and restores it when cleared.
     *
     * @param {string}           wrapId      DOM id of the table wrapper.
     * @param {string}           query       Substring to match.
     * @param {HTMLElement|null} searchInput Input element that triggered the filter.
     */
    window.swFilterTableWrap = function(wrapId, query, searchInput) {
        var wrap = document.getElementById(wrapId);
        if (!wrap) return;
        var tbody = wrap.querySelector('table tbody');
        if (!tbody) return;
        var rows = tbody.querySelectorAll('tr');
        var q = (query || '').toLowerCase().trim();
        var found = 0;

        var nav = wrap.querySelector('.sw-pagination');
        if (!q) {
            if (wrap.getAttribute('data-sw-paginated') === '1') {
                wrap.removeAttribute('data-sw-paginated');
                if (nav) nav.style.display = '';
                swPaginate(wrapId, 30);
            } else {
                rows.forEach(function(row) { row.style.display = ''; });
            }
        } else {
            if (nav) nav.style.display = 'none';
            rows.forEach(function(row) {
                var text = row.textContent.toLowerCase();
                if (text.indexOf(q) !== -1) {
                    row.style.display = '';
                    found++;
                } else {
                    row.style.display = 'none';
                }
            });
        }

        if (searchInput) {
            var infoId = wrapId + '-search-info';
            var info = document.getElementById(infoId);
            if (!info) {
                info = document.createElement('div');
                info.id = infoId;
                info.style.cssText = 'font-size:11px;color:var(--sw-text-secondary);margin-top:5px;';
                searchInput.parentNode.insertBefore(info, searchInput.nextSibling);
            }
            var i18n = (typeof cybersecAdmin !== 'undefined' && cybersecAdmin.i18n) ? cybersecAdmin.i18n : {};
            var foundText = i18n.found || 'found';
            info.textContent = q ? (' ' + found + ' / ' + rows.length + ' ' + foundText) : '';
        }
    };

    // ==================== DASHBOARD WIDGET ====================

    /**
     * Moves the CyberPulse dashboard widget to the top of the
     * dashboard, regardless of registration order.
     */
    (function() {
        var w = document.getElementById('cybersec_dashboard_widget');
        if (!w) return;
        var n = document.getElementById('normal-sortables');
        if (!n) return;
        if (n.firstChild !== w) n.insertBefore(w, n.firstChild);
    })();

    /**
     * Auto-dismisses admin notices (success / error) after 3 seconds.
     */
    (function() {
        var notices = document.querySelectorAll('.notice-success, .notice-error');
        if (!notices.length) return;
        setTimeout(function() {
            notices.forEach(function(notice) {
                notice.style.transition = 'opacity 0.5s';
                notice.style.opacity = '0';
                setTimeout(function() { if (notice.parentNode) notice.remove(); }, 500);
            });
        }, 3000);
    })();

    /**
     * Pre-paginates every paginated table, including the ones in hidden
     * tabs. Pagination is marked as done, so the first click on a tab does
     * not have to lay out and then hide ~1000 rows — that was the one-time
     * lag on the first switch.
     */
    (function() {
        var containers = [
            'sw-permanent-wrap',
            'sw-offenders-wrap',
            'sw-temp-blocks-wrap',
            'sw-ua-block-table'
        ];

        function paginateAll() {
            containers.forEach(function(id) {
                if (document.getElementById(id)) {
                    swPaginate(id, 30);
                }
            });
        }

        setTimeout(paginateAll, 30);
    })();

    /**
     * Number-input spinner component.
     *
     * Wraps every <input type="number"> inside `.cybersec-wrap` and
     * `.sw-card` with a custom up/down spinner. Preserves `min`, `max`,
     * and `step` attributes. Disabled inputs disable the spinner
     * automatically via a MutationObserver. Size classes are derived
     * from the inline width or from `data-cp-size`.
     *
     * Also observes the DOM for dynamically-added number inputs and
     * wraps them too.
     */
    (function() {
        var disabledObserver = new MutationObserver(function(mutations) {
            mutations.forEach(function(m) {
                if (m.type === 'attributes' && m.attributeName === 'disabled') {
                    var input = m.target;
                    var wrapper = input.closest('.cp-number-input');
                    if (!wrapper) return;
                    input.dispatchEvent(new Event('change', { bubbles: true }));
                }
            });
        });
        
        /**
         * Starts observing an input's `disabled` attribute so the
         * spinner's buttons get disabled in sync.
         *
         * @param {HTMLInputElement} input
         */
        function observeDisabledChanges(input) {
            disabledObserver.observe(input, { attributes: true, attributeFilter: ['disabled'] });
        }
        
        /**
         * Wraps a single number input with the spinner UI. Idempotent
         * (skips inputs that are already wrapped or explicitly marked
         * with data-cp-skip-wrap).
         *
         * @param {HTMLInputElement} input
         */
        function wrapNumberInput(input) {
        if (input.dataset.cpWrapped === '1') return;
        if (input.closest('.cp-number-input')) return;
        if (input.dataset.cpSkipWrap === '1') return;
        
        input.dataset.cpWrapped = '1';
        
        var originalWidth = (input.style.width || '').trim();
        var sizeClass = '';
        
        var widthMatch = originalWidth.match(/^(\d{2,3})px$/);
        if (widthMatch) {
            var px = parseInt(widthMatch[1], 10);
            if (px >= 40 && px <= 55) {
                sizeClass = ' cp-number-xs';
            } else if (px >= 56 && px <= 110) {
                sizeClass = ' cp-number-sm';
            } else if (px >= 111 && px <= 180) {
                sizeClass = ' cp-number-md';
            }
        }
        
        if (input.dataset.cpSize === 'xs') sizeClass = ' cp-number-xs';
        if (input.dataset.cpSize === 'sm') sizeClass = ' cp-number-sm';
        if (input.dataset.cpSize === 'md') sizeClass = ' cp-number-md';
        
        if (originalWidth && widthMatch) {
            input.dataset.cpWidth = widthMatch[1];
        }
        
        var wrapper = document.createElement('div');
        wrapper.className = 'cp-number-input' + sizeClass;
        
        var spinner = document.createElement('div');
        spinner.className = 'cp-number-spinner';
        
        var upBtn = document.createElement('button');
        upBtn.type = 'button';
        upBtn.className = 'cp-number-up';
        upBtn.setAttribute('aria-label', 'Increase');
        upBtn.tabIndex = -1;
        upBtn.innerHTML = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 6" width="10" height="6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" style="display:block;pointer-events:none;"><polyline points="1,5 5,1 9,5"/></svg>';
        
        var downBtn = document.createElement('button');
        downBtn.type = 'button';
        downBtn.className = 'cp-number-down';
        downBtn.setAttribute('aria-label', 'Decrease');
        downBtn.tabIndex = -1;
        downBtn.innerHTML = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 6" width="10" height="6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" style="display:block;pointer-events:none;"><polyline points="1,1 5,5 9,1"/></svg>';
        
        spinner.appendChild(upBtn);
        spinner.appendChild(downBtn);
        
        input.parentNode.insertBefore(wrapper, input);
        wrapper.appendChild(input);
        wrapper.appendChild(spinner);
        
        input.style.width = '';

        var min = input.hasAttribute('min') ? parseFloat(input.getAttribute('min')) : null;
            var max = input.hasAttribute('max') ? parseFloat(input.getAttribute('max')) : null;
            var step = input.hasAttribute('step') ? parseFloat(input.getAttribute('step')) : 1;
            if (isNaN(step) || step <= 0) step = 1;
            
            /**
             * Dispatches both `input` and `change` events so any
             * listeners (including the plugin's own settings-save
             * logic) see the new value.
             */
            function triggerChange() {
                input.dispatchEvent(new Event('input', { bubbles: true }));
                input.dispatchEvent(new Event('change', { bubbles: true }));
            }
            
            /**
             * Enables/disables the up/down buttons based on the
             * current value relative to `min` and `max`.
             */
            function updateState() {
                var val = parseFloat(input.value);
                if (isNaN(val)) val = 0;
                
                if (input.disabled) {
                    wrapper.classList.add('cp-number-disabled');
                    upBtn.disabled = true;
                    downBtn.disabled = true;
                    return;
                } else {
                    wrapper.classList.remove('cp-number-disabled');
                }
                
                if (min !== null && val <= min) downBtn.disabled = true;
                else downBtn.disabled = false;
                
                if (max !== null && val >= max) upBtn.disabled = true;
                else upBtn.disabled = false;
            }
            
            upBtn.addEventListener('click', function(e) {
                e.preventDefault();
                if (input.disabled) return;
                var val = parseFloat(input.value);
                if (isNaN(val)) val = 0;
                val += step;
                if (max !== null && val > max) val = max;
                input.value = Math.round(val * 1000) / 1000;
                updateState();
                triggerChange();
                input.focus();
            });
            
            downBtn.addEventListener('click', function(e) {
                e.preventDefault();
                if (input.disabled) return;
                var val = parseFloat(input.value);
                if (isNaN(val)) val = 0;
                val -= step;
                if (min !== null && val < min) val = min;
                input.value = Math.round(val * 1000) / 1000;
                updateState();
                triggerChange();
                input.focus();
            });
            
            input.addEventListener('input', updateState);
            input.addEventListener('change', updateState);
            
            observeDisabledChanges(input);
            updateState();
        }
        
       /**
        * Wraps every number input inside the plugin's admin scope.
        */
       function initAll() {
    document.querySelectorAll('.cybersec-wrap input[type="number"], .sw-card input[type="number"]').forEach(wrapNumberInput);
}
        
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', initAll);
        } else {
            initAll();
        }
        
        if (window.MutationObserver) {
            var observer = new MutationObserver(function(mutations) {
                var shouldRun = false;
                mutations.forEach(function(m) {
                    if (m.addedNodes.length) {
                        m.addedNodes.forEach(function(node) {
                            if (node.nodeType === 1) {
                                if (node.matches && node.matches('input[type="number"]')) shouldRun = true;
                                if (node.querySelectorAll && node.querySelectorAll('input[type="number"]').length) shouldRun = true;
                            }
                        });
                    }
                });
                if (shouldRun) setTimeout(initAll, 50);
            });
            
            /*
             * Observe the settings panel, NOT the whole body.
             *
             * Watching document.body with subtree:true made the browser walk
             * every descendant of every inserted node. On the dashboard the log
             * tables insert hundreds of rows at once, and that walk is where the
             * sluggishness came from. Number inputs only ever appear on the
             * settings tab, so the scope is narrowed to the form that holds them.
             */
            var spinnerScope = document.getElementById('cybersec-main-settings-form')
                || document.querySelector('.cybersec-wrap')
                || document.body;

            if (document.body) {
                observer.observe(spinnerScope, { childList: true, subtree: true });
            } else {
                document.addEventListener('DOMContentLoaded', function() {
                    observer.observe(spinnerScope, { childList: true, subtree: true });
                });
            }
        }
    })();

})();

    // ==================== SMART NAVIGATION ====================

    /**
     * Programmatic navigation helper: switches to a tab, optionally
     * switches an inner block-tab, opens the target accordion if
     * needed, and scrolls it into view.
     *
     * Defined at global scope (outside the main IIFE) so that other
     * inline scripts can call it before DOMContentLoaded.
     *
     * @param {string}      tabName        Top-level tab slug.
     * @param {string}      targetId       DOM id to scroll to.
     * @param {string|null} switchTabInner Optional inner block-panel id.
     */
    window.cybersecNavigateTo = function(tabName, targetId, switchTabInner) {
    if (document.activeElement) {
        document.activeElement.blur();
    }

    sw_tab(tabName);

        setTimeout(function() {
            if (switchTabInner) {
                var innerTab = document.querySelector('.sw-block-tab[data-panel="' + switchTabInner + '"]');
                if (innerTab) swSwitchBlockTab(switchTabInner, innerTab);
            }

            var el = document.getElementById(targetId);
            if (el) {
                if (el.tagName.toLowerCase() === 'details') {
                    el.setAttribute('open', 'open');
                } else {
                    var parentDetails = el.closest('details');
                    if (parentDetails) parentDetails.setAttribute('open', 'open');
                }

                var yOffset = el.getBoundingClientRect().top + window.pageYOffset - 50;
                window.scrollTo({ top: yOffset, behavior: 'smooth' });
            }
        }, 300);
    };
// ==================== ROW ACTIONS (no page reload) ====================
//
// Every table renders its unban/delete control as a normal nonce link, so the
// page still works with JavaScript disabled. This module upgrades those links:
// the request goes out in the background, the row disappears, the counters that
// pointed at it go down by one, and the result is announced politely.

(function () {
    'use strict';

    function t(key, fallback) {
        if (window.cybersecAdmin && cybersecAdmin.i18n && cybersecAdmin.i18n[key]) {
            return cybersecAdmin.i18n[key];
        }
        return fallback;
    }

    var toastHost = null;

    function toast(message, type) {
        if (!message) { return; }

        if (!toastHost) {
            toastHost = document.createElement('div');
            toastHost.className = 'cp-toast-host';
            toastHost.setAttribute('aria-live', 'polite');
            toastHost.setAttribute('aria-atomic', 'true');
            toastHost.style.cssText = 'position:fixed;right:24px;bottom:24px;z-index:100000;'
                + 'display:flex;flex-direction:column;gap:8px;pointer-events:none;';
            document.body.appendChild(toastHost);
        }

        var el = document.createElement('div');
        el.className = 'cp-toast cp-toast--' + (type || 'info');
        el.setAttribute('role', type === 'error' ? 'alert' : 'status');
        el.style.cssText = 'pointer-events:auto;padding:10px 16px;border-radius:6px;font-size:13px;'
            + 'line-height:1.4;max-width:360px;box-shadow:0 6px 18px rgba(0,0,0,.35);'
            + 'border:1px solid ' + (type === 'error' ? 'rgba(255,64,64,.4)' : 'rgba(0,224,72,.4)') + ';'
            + 'background:' + (type === 'error' ? '#2a1c1c' : '#1f241c') + ';'
            + 'color:' + (type === 'error' ? '#ff8a8a' : '#c8d4c0') + ';';
        el.textContent = message;

        toastHost.appendChild(el);

        // The stylesheet keeps `.cp-toast` at opacity 0 until this class is
        // added; without it the toast existed in the DOM but was invisible.
        requestAnimationFrame(function () {
            el.classList.add('is-visible');
        });

        setTimeout(function () {
            el.classList.remove('is-visible');
            setTimeout(function () {
                if (el.parentNode) { el.parentNode.removeChild(el); }
            }, 250);
        }, 4000);
    }

    window.cybersecToast = toast;
    // Arrow keys move between tabs, Home/End jump to the first and last one —
    // the behaviour the WAI-ARIA tabs pattern expects from a tab list.
    (function() {
        var list = document.querySelector('.nav-tab-wrapper[role="tablist"]');
        if (!list) { return; }

        list.addEventListener('keydown', function(event) {
            var key = event.key;
            if (key !== 'ArrowLeft' && key !== 'ArrowRight' && key !== 'Home' && key !== 'End') {
                return;
            }

            var tabs = Array.prototype.slice.call(list.querySelectorAll('[role="tab"]'));
            if (!tabs.length) { return; }

            var current = tabs.indexOf(document.activeElement);
            if (current === -1) { return; }

            var next = current;

            if (key === 'ArrowLeft')  { next = (current === 0) ? tabs.length - 1 : current - 1; }
            if (key === 'ArrowRight') { next = (current === tabs.length - 1) ? 0 : current + 1; }
            if (key === 'Home')       { next = 0; }
            if (key === 'End')        { next = tabs.length - 1; }

            event.preventDefault();
            tabs[next].focus();

            if (typeof window.sw_tab === 'function') {
                window.sw_tab(tabs[next].getAttribute('data-tab'));
            }
        });
    })();

    /** Decrements the first number inside an element, never below zero. */
    function decrement(id) {
        var el = document.getElementById(id);
        if (!el) { return; }

        var text  = el.textContent || '';
        var match = text.match(/-?\d+/);
        if (!match) { return; }

        var next = Math.max(0, parseInt(match[0], 10) - 1);

        // A protection badge that reaches zero should read "clean", not
        // "0 IP" — the latter looks like a rendering bug to the administrator.
        if (next === 0 && el.classList.contains('cp-prot-badge')) {
            el.textContent = t('clean', 'clean');
            el.classList.remove('cp-prot-badge--warning', 'cp-prot-badge--danger');
            el.classList.add('cp-prot-badge--success');
            return;
        }

        el.textContent = text.replace(match[0], String(next));
    }

    /**
     * Rewrites the "Unblock all (N)" label from the temporary-block badge.
     *
     * The button carries its own copy of the count, so decrementing the badge
     * alone left it offering to unblock an IP that had just been removed. The
     * badge is the single source of truth: it is updated first, then the button
     * follows it.
     *
     * At zero the whole action row is hidden — an "unblock all (0)" control is
     * meaningless and was the visible symptom of the stale number.
     *
     * @return {void}
     */
    function syncTempBulkButton() {
        var badge = document.getElementById('cp-badge-temp');
        var btn   = document.querySelector('button[name="cybersec_unblock_all_temp"]');
        if (!badge || !btn) { return; }

        var text  = badge.textContent || '';
        var match = text.match(/\d+/);
        var count = match ? parseInt(match[0], 10) : 0;

        if (count <= 0) {
            var row = btn.closest('.cp-prot-actions');
            if (row) { row.style.display = 'none'; }
            return;
        }

        var label = (btn.getAttribute('data-cp-label') || btn.textContent).replace(/\s+/g, ' ').trim();
        if (!btn.getAttribute('data-cp-label')) {
            btn.setAttribute('data-cp-label', label);
        }

        btn.textContent = /\(\d+\)/.test(label)
            ? label.replace(/\(\d+\)/, '(' + count + ')')
            : label + ' (' + count + ')';
    }

    /** Actions that keep the row: blocking an offender adds a new record. */
    var KEEPS_ROW = { block_offender: true, wl_remove: false };

    document.addEventListener('click', function (event) {
        var link = event.target && event.target.closest ? event.target.closest('[data-cp-row-action]') : null;
        if (!link) { return; }

        // Middle click / modified click must keep behaving like a real link.
        if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
            return;
        }

        var sub   = link.getAttribute('data-cp-row-action');
        var value = link.getAttribute('data-cp-row-value') || '';

        event.preventDefault();

        if (link.getAttribute('data-cp-busy') === '1') { return; }

        if ((sub === 'remove_offender' || sub === 'wl_remove') && !window.confirm(t('deleteEntryConfirm', 'Delete entry?'))) {
            return;
        }
        if (sub === 'remove_page' && !window.confirm(t('removePageConfirm', 'Remove page from tracking?'))) {
            return;
        }
        if (sub === 'unblock_permanent' && !window.confirm(t('unblockSubnetConfirm', 'Unblock subnet') + ' ' + value + '?')) {
            return;
        }

        link.setAttribute('data-cp-busy', '1');
        link.style.opacity = '0.5';

        var body = new FormData();
        body.append('action', 'cybersec_ajax_row_action');
        body.append('cybersec_ajax_nonce', (window.cybersecAdmin && cybersecAdmin.nonce) || '');
        body.append('sub_action', sub);
        body.append('value', value);

        var reset = function () {
            link.removeAttribute('data-cp-busy');
            link.style.opacity = '';
        };

        fetch(cybersecAdmin.ajaxurl, {
            method: 'POST',
            body: body,
            credentials: 'same-origin'
        }).then(function (response) {
            return response.json();
        }).then(function (result) {
            if (!result || !result.success) {
                throw new Error((result && result.data && result.data.message) || t('error', 'Error'));
            }

            if (!KEEPS_ROW[sub]) {
                var row = link.closest('tr');
                if (row && row.parentNode) { row.parentNode.removeChild(row); }
            }

            decrement(link.getAttribute('data-cp-badge'));
            decrement(link.getAttribute('data-cp-kpi'));
            decrement(link.getAttribute('data-cp-extra'));

            /*
             * The "Unblock all (N)" button carries its own copy of the count and
             * was never touched, so it kept offering to unblock an IP that had
             * just been removed. Its label is rewritten from the badge value that
             * was updated a line above.
             */
            if (sub === 'unblock_temp') {
                syncTempBulkButton();
            }

            reset();
        }).catch(function (error) {
            toast(error.message || t('serverError', 'Server error'), 'error');
            reset();
        });
    });
})();


/* ====================================================================
   SAVE WITHOUT A RELOAD
   --------------------------------------------------------------------
   The settings form posts normally today: the page reloads, the browser jumps to
   the top and the reading position is lost. On a screen with 19 cards that is the
   most noticeable thing about the panel.

   The handler itself is unchanged — the endpoint re-dispatches to it — so there is
   still one copy of the saving logic.
   ==================================================================== */
(function () {
    var form = document.getElementById('cybersec-main-settings-form');
    if (!form) return;

    var cfg = window.cybersecAdmin || {};
    var saving = false;

    function t(key, fallback) {
        return (cfg.i18n && cfg.i18n[key]) ? cfg.i18n[key] : fallback;
    }

    function notify(message, kind) {
        if (typeof window.cpNotify === 'function') {
            window.cpNotify(message, kind);
        }
    }

    /**
     * The NATIVE Save buttons only — the green ones above and below the form.
     *
     * The bar's own button is NOT included: it is painted separately because it
     * needs a spinner and reserved padding. Mixing the two made the TOP button
     * light up when the BOTTOM one was pressed.
     */
    function saveButtons() {
        return document.querySelectorAll('[name="cybersec_save_settings"]');
    }

    /** The button inside the unsaved-changes bar, if the bar exists. */
    function barSaveButton() {
        return document.querySelector('.cp-unsaved-bar__save');
    }

    /**
     * Replaces the button's WORDING while keeping its icon.
     *
     * `textContent = label` destroys everything inside the button, which removed
     * the floppy-disk SVG permanently on the first save. This touches only the
     * first non-empty text node, so icons and layout survive.
     *
     * @param {HTMLElement} btn
     * @param {string}      label
     */
    function setNativeLabel(btn, label) {
        if (!btn) return;

        for (var i = 0; i < btn.childNodes.length; i++) {
            var node = btn.childNodes[i];
            if (node.nodeType === 3 && node.nodeValue.trim() !== '') {
                node.nodeValue = label;
                return;
            }
        }

        // No text node yet: append one after the existing icon.
        btn.appendChild(document.createTextNode(label));
    }

    /** The native button whose click started the current request. */
    var lastPressed = null;

    function setState(state, pressed) {
        /*
         * The pressed button is remembered for the whole request, not just the
         * click: the success and failure states arrive from the fetch callback,
         * long after the click handler returned. Without this the "Saved" label
         * would have no button to go on and the state would be painted nowhere.
         */
        if (pressed !== undefined) {
            lastPressed = pressed || null;
        }

        var target = (pressed === undefined) ? lastPressed : (pressed || null);
        /*
         * The bar's own button is painted first, because it is the control the
         * user pressed when saving from the unsaved-changes bar. Its spinner is
         * absolutely positioned, so it also needs the class that reserves the
         * left padding.
         */
        var barBtn = barSaveButton();
        if (barBtn) {
            barBtn.classList.remove('cp-save-idle', 'cp-save-busy', 'cp-save-saved', 'cp-save-failed');
            barBtn.classList.add('cp-save-' + state);

            if (state === 'busy') {
                barBtn.setAttribute('aria-disabled', 'true');
                barBtn.textContent = t('saving', 'Saving…');
            } else if (state === 'saved') {
                barBtn.removeAttribute('aria-disabled');
                barBtn.textContent = t('saved', 'Saved');
            } else if (state === 'failed') {
                barBtn.removeAttribute('aria-disabled');
                barBtn.textContent = t('retry', 'Retry');
            } else {
                barBtn.removeAttribute('aria-disabled');
                barBtn.textContent = t('save', 'Save');
            }
        }

        Array.prototype.forEach.call(saveButtons(), function (btn) {
            /*
             * The state class goes ONLY on the button that was pressed.
             *
             * When `pressed` is null (Enter key, synthetic submit) no native button
             * gets the class at all: the bar's button already carries the feedback,
             * and guessing which native button "was meant" is what made the top one
             * light up when the bottom was clicked.
             *
             * On idle every button is reset, so no stale class survives.
             */
            var isPressed = target && btn === target;

            if (state === 'idle') {
                btn.classList.remove('cp-save-idle', 'cp-save-busy', 'cp-save-saved', 'cp-save-failed');
            } else if (isPressed) {
                btn.classList.remove('cp-save-idle', 'cp-save-busy', 'cp-save-saved', 'cp-save-failed');
                btn.classList.add('cp-save-' + state);
            }

            /*
             * aria-disabled, never the disabled attribute: WordPress repaints a
             * disabled primary button grey with a nearly invisible label, so a
             * working save looked like a broken control.
             */
            if (state === 'busy') {
                btn.setAttribute('aria-disabled', 'true');
            } else {
                btn.removeAttribute('aria-disabled');
            }

            // The original wording is captured once, before any replacement, so
            // the final restore returns exactly what the markup shipped.
            if (!btn.getAttribute('data-cp-label')) {
                btn.setAttribute('data-cp-label', btn.textContent.replace(/\s+/g, ' ').trim());
            }
            var label = btn.getAttribute('data-cp-label');

            if (state === 'busy') {
                setNativeLabel(btn, t('saving', 'Saving…'));
            } else if (state === 'saved') {
                setNativeLabel(btn, t('saved', 'Saved'));
            } else if (state === 'failed') {
                setNativeLabel(btn, t('retry', 'Retry'));
            } else {
                setNativeLabel(btn, label);
            }
        });
    }

    function redrawScore(score) {
        if (!score) return;

        var value = document.getElementById('cp-score-value');
        if (value && typeof score.score === 'number') {
            value.textContent = String(score.score);
        }

        var grade = document.getElementById('cp-score-grade');
        if (grade) {
            if (score.letter) { grade.textContent = score.letter; }
            if (score.color) {
                grade.style.color = score.color;
                grade.style.textShadow = '0 0 15px ' + score.color;
            }
        }

        var ringCircle = document.getElementById('cp-score-gauge-circle');
        if (ringCircle && typeof score.score === 'number') {
            var pctScore = Math.max(0, Math.min(100, Number(score.score) || 0));
            var circum = 138.23;
            ringCircle.setAttribute('stroke-dashoffset', String(Math.round(circum * (1 - pctScore / 100) * 100) / 100));
            if (score.color) {
                ringCircle.setAttribute('stroke', score.color);
            }
        }

        var label = document.getElementById('cp-score-label');
        if (label && score.label) {
            label.textContent = score.label;
        }
    }
    window.applyServerState = function(data) {
        if (data && data.score) {
            redrawScore(data.score);
        }
    };

    /*
     * Both native Save buttons enter the busy state on the CLICK, not on the
     * submit.
     *
     * Between the press and the submit event the browser serialises the whole
     * form; on a screen with 19 cards that is long enough for the button to look
     * inert while the request is already on its way. Setting the state here means
     * the spinner is painted by the first frame after the press, which is what
     * the PRO build does.
     *
     * The icon survives because setNativeLabel rewrites only the text node.
     */
    var lastPressed = null;

    Array.prototype.forEach.call(saveButtons(), function (btn) {
        btn.addEventListener('click', function () {
            if (saving) return;
            lastPressed = btn;
            // Pass THIS button, so only the one that was pressed is painted.
            setState('busy', btn);
        });
    });

    /*
     * The form is intercepted on submit, so the Enter key, the top button and the
     * bottom button all take the same path — the top one lives outside the form and
     * reaches it through form="...", which fires the same submit event.
     */
    form.addEventListener('submit', function (e) {
        e.preventDefault();

        if (saving) return;
        saving = true;

        /*
         * The click handler has already entered the busy state for the button that
         * was pressed. Reaching here without a pressed button (Enter key, or a
         * synthetic submit) means there is no single control to attribute the
         * spinner to, so the bar's button carries it and the native buttons only
         * change their labels.
         *
         * Passing `pressed` explicitly is what keeps the top button from lighting
         * up when the bottom one was clicked.
         */
        setState('busy', e.submitter || lastPressed);

        var data = new FormData(form);
        data.append('action', 'cyberpulse_save_settings');
        data.append('cybersec_ajax_nonce', cfg.nonce || '');

        fetch(cfg.ajaxurl, {
            method: 'POST',
            body: data,
            credentials: 'same-origin'
        })
            .then(function (r) { return r.json(); })
            .then(function (resp) {
                saving = false;

                if (!resp || !resp.success) {
                    setState('failed');
                    notify((resp && resp.data && resp.data.message)
                        ? resp.data.message
                        : t('saveFailed', 'Could not save'), 'error');
                    return;
                }

                setState('saved');
                redrawScore(resp.data && resp.data.score);

                /*
                 * Tell the unsaved-changes bar that the form now matches what the
                 * server holds. Emitted as an event so the two closures stay
                 * independent — reaching into the other module's state would make
                 * either one impossible to change alone.
                 */
                document.dispatchEvent(new CustomEvent('cp:saved'));

                if (resp.data && resp.data.message) {
                    notify(resp.data.message, 'success');
                }

                // The language change needs a real reload: every string is already
                // rendered in the old language.
                if (resp.data && resp.data.reload && resp.data.reload_url) {
                    window.location.href = resp.data.reload_url;
                    return;
                }

                setTimeout(function () { setState('idle'); }, 1600);
            })
            .catch(function () {
                saving = false;
                setState('failed');
                notify(t('saveFailed', 'Could not save'), 'error');
            });
    });
})();

/* ====================================================================
   NOTIFICATIONS
   --------------------------------------------------------------------
   FREE had no way to tell the administrator that a save succeeded or failed —
   its AJAX callbacks logged to the console, which nobody reads. A failed save
   therefore looked identical to a successful one.
   ==================================================================== */
window.cpNotify = function (message, type) {
    if (!message) return;

    type = type || 'info';

    var host = document.getElementById('cp-toast-host');
    if (!host) {
        host = document.createElement('div');
        host.id = 'cp-toast-host';
        host.className = 'cp-toast-host';
        host.setAttribute('role', 'status');
        host.setAttribute('aria-live', 'polite');
        host.setAttribute('aria-atomic', 'false');
        document.body.appendChild(host);
    }

    var toast = document.createElement('div');
    toast.className = 'cp-toast cp-toast--' + type;
    toast.textContent = String(message);
    host.appendChild(toast);

    // One frame later so the transition has a starting point to animate from;
    // setting the class in the same tick makes the toast appear already visible.
    requestAnimationFrame(function () { toast.classList.add('is-visible'); });

    var delay = type === 'error' ? 6000 : 3500;
    setTimeout(function () {
        toast.classList.remove('is-visible');
        setTimeout(function () { toast.remove(); }, 250);
    }, delay);
};

/* ====================================================================
   UNSAVED-CHANGES BAR
   --------------------------------------------------------------------
   Saving is a decision, not a reflex: the administrator often changes one switch
   and wants to confirm the rest first. Without a visible marker it is easy to
   navigate away and lose the edit silently.

   The bar appears the moment a field differs from the state the page loaded with,
   and disappears again if the field is set back — which a plain "on input, show"
   flag cannot do.
   ==================================================================== */
(function () {
    var form = document.getElementById('cybersec-main-settings-form');
    if (!form) return;

    var cfg = window.cybersecAdmin || {};

    function t(key, fallback) {
        return (cfg.i18n && cfg.i18n[key]) ? cfg.i18n[key] : fallback;
    }

    /* ---------- Markup ---------- */

    var bar = document.createElement('div');
    bar.className = 'cp-unsaved-bar';
    bar.setAttribute('role', 'status');
    bar.setAttribute('aria-live', 'polite');

    /*
     * Same structure as PRO: the text, then an actions wrapper holding both
     * buttons. The wrapper is what keeps the two buttons grouped and evenly
     * spaced — appending them straight to the bar made them inherit the bar's
     * 14px gap instead of the tighter 8px the pair needs, so they read as three
     * separate items rather than a label with two actions.
     */
    var text = document.createElement('span');
    text.className = 'cp-unsaved-bar__text';
    text.textContent = t('unsaved', 'Unsaved changes');

    var actions = document.createElement('span');
    actions.className = 'cp-unsaved-bar__actions';

    var save = document.createElement('button');
    save.type = 'button';
    save.className = 'cp-unsaved-bar__save';
    save.textContent = t('save', 'Save');

    var discard = document.createElement('button');
    discard.type = 'button';
    discard.className = 'cp-unsaved-bar__discard';
    discard.textContent = t('discard', 'Discard');

    actions.appendChild(discard);
    actions.appendChild(save);

    bar.appendChild(text);
    bar.appendChild(actions);
    document.body.appendChild(bar);

    /* ---------- Dirty tracking ---------- */

    function serialize() {
        var parts = [];
        var fields = form.querySelectorAll('input, select, textarea');

        for (var i = 0; i < fields.length; i++) {
            var f = fields[i];
            if (!f.name) continue;

            if (f.type === 'checkbox' || f.type === 'radio') {
                parts.push(f.name + '=' + (f.checked ? '1' : '0'));
            } else if (f.tagName === 'SELECT' && f.multiple) {
                var picked = [];
                for (var j = 0; j < f.options.length; j++) {
                    if (f.options[j].selected) picked.push(f.options[j].value);
                }
                parts.push(f.name + '=' + picked.join('|'));
            } else {
                parts.push(f.name + '=' + f.value);
            }
        }

        return parts.join('\u0001');
    }

    var dirty = false;
    var baseline = serialize();

    function setDirty(state) {
        dirty = state;
        bar.classList.toggle('is-visible', state);
    }

    // Compared in BOTH directions, so undoing an edit clears the bar again.
    function syncDirty() {
        setDirty(serialize() !== baseline);
    }

    form.addEventListener('input', syncDirty);
    form.addEventListener('change', syncDirty);

    /* ---------- Actions ---------- */

    // Save reuses the form's own submit handler, so there is still one save path.
    save.addEventListener('click', function () {
        if (!dirty) return;
        if (typeof form.requestSubmit === 'function') {
            form.requestSubmit();
        } else {
            form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
        }
    });

    // Discard restores every field to the loaded state, then clears the bar.
    discard.addEventListener('click', function () {
        var fields = form.querySelectorAll('input, select, textarea');
        var snapshot = baseline.split('\u0001');
        var values = {};

        for (var i = 0; i < snapshot.length; i++) {
            var eq = snapshot[i].indexOf('=');
            if (eq === -1) continue;
            var name = snapshot[i].slice(0, eq);
            // First occurrence wins for radio groups.
            if (!(name in values)) {
                values[name] = snapshot[i].slice(eq + 1);
            }
        }

        for (var k = 0; k < fields.length; k++) {
            var f = fields[k];
            if (!f.name || !(f.name in values)) continue;

            if (f.type === 'checkbox' || f.type === 'radio') {
                f.checked = values[f.name] === '1';
            } else {
                f.value = values[f.name];
            }
        }

        setDirty(false);
    });

    /*
     * A successful save re-baselines the form: the fields are now what the server
     * holds, so nothing is unsaved. The AJAX handler announces this with a custom
     * event rather than reaching into this closure.
     */
    document.addEventListener('cp:saved', function () {
        baseline = serialize();
        setDirty(false);
    });

    // Leaving with unsaved changes is exactly the silent loss this bar prevents.
    window.addEventListener('beforeunload', function (e) {
        if (!dirty) return;
        e.preventDefault();
        e.returnValue = '';
        return '';
    });
})();

/* ==================== GENERIC TABLE LIVE FILTER ==================== */

/**
 * Filters rows inside a `<tbody>` by text content.
 *
 * @param {string} tbodyId ID of the target tbody element.
 * @param {string} query   Search query string.
 */
window.cpFilterTableRows = function(tbodyId, query) {
    var tbody = document.getElementById(tbodyId);
    if (!tbody) return;
    var q = String(query || '').toLowerCase().trim();
    var rows = tbody.querySelectorAll('tr');
    rows.forEach(function(row) {
        var text = (row.textContent || '').toLowerCase();
        row.style.display = (!q || text.indexOf(q) !== -1) ? '' : 'none';
    });
};

/* ==================== PREMIUM CONFIRMATION MODAL ==================== */

/**
 * Opens a non-blocking CyberPulse themed confirmation dialog.
 *
 * @param {string}   message   Question text shown in the modal body.
 * @param {Function} onConfirm Callback invoked when the user confirms.
 */
window.cpConfirmModal = function(message, onConfirm) {
    var backdrop = document.getElementById('cp-confirm-modal-backdrop');
    if (!backdrop) {
        backdrop = document.createElement('div');
        backdrop.id = 'cp-confirm-modal-backdrop';
        backdrop.className = 'cp-modal-backdrop';
        backdrop.setAttribute('role', 'dialog');
        backdrop.setAttribute('aria-modal', 'true');
        backdrop.innerHTML = '<div class="cp-modal-dialog">'
            + '<div class="cp-modal-header">'
            + '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>'
            + '<span>CyberPulse Security</span>'
            + '</div>'
            + '<div class="cp-modal-body" id="cp-confirm-modal-text"></div>'
            + '<div class="cp-modal-actions">'
            + '<button type="button" class="button button-small" id="cp-confirm-modal-cancel">' + cpEscapeHtml(cpI18n('discard', 'Cancel')) + '</button>'
            + '<button type="button" class="button button-primary button-small" id="cp-confirm-modal-ok">OK</button>'
            + '</div>'
            + '</div>';
        document.body.appendChild(backdrop);
    }

    var textEl    = document.getElementById('cp-confirm-modal-text');
    var okBtn     = document.getElementById('cp-confirm-modal-ok');
    var cancelBtn = document.getElementById('cp-confirm-modal-cancel');

    if (textEl) textEl.textContent = String(message || '');
    backdrop.classList.add('is-open');

    function close() {
        backdrop.classList.remove('is-open');
        document.removeEventListener('keydown', onKey);
    }

    function onKey(e) {
        if (e.key === 'Escape') {
            close();
        }
    }

    document.addEventListener('keydown', onKey);

    if (cancelBtn) {
        cancelBtn.onclick = function() { close(); };
    }
    backdrop.onclick = function(e) {
        if (e.target === backdrop) close();
    };
    if (okBtn) {
        okBtn.onclick = function() {
            close();
            if (typeof onConfirm === 'function') onConfirm();
        };
        setTimeout(function() { okBtn.focus(); }, 30);
    }
};

/* ==================== DIRECT SUPPORT MODAL ==================== */
(function() {
    function initSupportModal() {
        var backdrop = document.getElementById('cp-support-modal-backdrop');
        var openBtn  = document.getElementById('cp-open-support-modal');
        var closeBtn = document.getElementById('cp-support-modal-close');
        var cancelBtn = document.getElementById('cp-support-cancel');
        var form     = document.getElementById('cp-support-form');
        var statusEl = document.getElementById('cp-support-status');
        var submitBtn = document.getElementById('cp-support-submit');

        if (!backdrop || !form) return;

        function openModal() {
            if (statusEl) {
                statusEl.style.display = 'none';
                statusEl.textContent = '';
                statusEl.className = 'cp-support-status';
            }
            backdrop.classList.add('is-open');
            var msgInput = document.getElementById('cp-support-message');
            if (msgInput) {
                setTimeout(function() { msgInput.focus(); }, 50);
            }
        }

        function closeModal() {
            backdrop.classList.remove('is-open');
        }

        if (openBtn) openBtn.addEventListener('click', openModal);
        if (closeBtn) closeBtn.addEventListener('click', closeModal);
        if (cancelBtn) cancelBtn.addEventListener('click', closeModal);

        backdrop.addEventListener('click', function(e) {
            if (e.target === backdrop) closeModal();
        });

        document.addEventListener('keydown', function(e) {
            if (e.key === 'Escape' && backdrop.classList.contains('is-open')) {
                closeModal();
            }
        });

        // Auto-open when navigated from the Plugins page "Support" link (?cp_support=1).
        try {
            var params = new URLSearchParams(window.location.search);
            if (params.get('cp_support') === '1') {
                openModal();
                if (window.history && window.history.replaceState) {
                    params.delete('cp_support');
                    var qs = params.toString();
                    window.history.replaceState(null, '', window.location.pathname + (qs ? '?' + qs : '') + window.location.hash);
                }
            }
        } catch (err) {}

        form.addEventListener('submit', function(e) {
            e.preventDefault();
            if (!submitBtn || submitBtn.getAttribute('aria-disabled') === 'true') return;

            var nameVal    = (document.getElementById('cp-support-name') || {}).value || '';
            var emailVal   = ((document.getElementById('cp-support-email') || {}).value || '').trim();
            var subjectVal = (document.getElementById('cp-support-subject') || {}).value || '';
            var msgVal     = ((document.getElementById('cp-support-message') || {}).value || '').trim();
            var diagChecked = (document.getElementById('cp-support-diag') || {}).checked;

            if (!emailVal || emailVal.indexOf('@') === -1) {
                if (statusEl) {
                    statusEl.textContent = cpI18n('invalidEmail', 'Please enter a valid email address.');
                    statusEl.className = 'cp-support-status is-error';
                    statusEl.style.display = 'block';
                }
                return;
            }
            if (msgVal.length < 2) {
                if (statusEl) {
                    statusEl.textContent = cpI18n('emptyMessage', 'Please enter a message.');
                    statusEl.className = 'cp-support-status is-error';
                    statusEl.style.display = 'block';
                }
                return;
            }

            var origHtml = submitBtn.innerHTML;
            submitBtn.setAttribute('aria-disabled', 'true');
            submitBtn.classList.add('cp-save-busy');
            submitBtn.textContent = cpI18n('sending', 'Sending...');
            if (statusEl) statusEl.style.display = 'none';

            var fd = new FormData();
            fd.append('action', 'cybersec_send_feedback');
            fd.append('cybersec_ajax_nonce', (typeof cybersecAdmin !== 'undefined' && cybersecAdmin.nonce) ? cybersecAdmin.nonce : '');
            fd.append('feedback_kind', 'support');
            fd.append('name', nameVal);
            fd.append('email', emailVal);
            fd.append('subject', subjectVal);
            fd.append('message', msgVal);
            if (diagChecked) {
                fd.append('include_diag', '1');
            }

            var endpoint = (typeof cybersecAdmin !== 'undefined' && cybersecAdmin.ajaxurl) ? cybersecAdmin.ajaxurl : window.ajaxurl;

            fetch(endpoint, {
                method: 'POST',
                body: fd,
                credentials: 'same-origin'
            })
                .then(function(r) { return r.json(); })
                .then(function(res) {
                    submitBtn.removeAttribute('aria-disabled');
                    submitBtn.classList.remove('cp-save-busy');
                    submitBtn.innerHTML = origHtml;
                    if (res && res.success) {
                        if (statusEl) {
                            statusEl.textContent = (res.data && res.data.message) ? res.data.message : cpI18n('messageSent', 'Message sent! We will respond within 24 hours.');
                            statusEl.className = 'cp-support-status is-success';
                            statusEl.style.display = 'block';
                        }
                        var msgField = document.getElementById('cp-support-message');
                        var subjField = document.getElementById('cp-support-subject');
                        if (msgField) msgField.value = '';
                        if (subjField) subjField.value = '';
                    } else {
                        if (statusEl) {
                            statusEl.textContent = (res && res.data && res.data.message) ? res.data.message : cpI18n('sendFailed', 'Could not send message. Please try again later or use the forum.');
                            statusEl.className = 'cp-support-status is-error';
                            statusEl.style.display = 'block';
                        }
                    }
                })
                .catch(function() {
                    submitBtn.removeAttribute('aria-disabled');
                    submitBtn.classList.remove('cp-save-busy');
                    submitBtn.innerHTML = origHtml;
                    if (statusEl) {
                        statusEl.textContent = cpI18n('sendFailed', 'Could not send message. Please try again later or use the forum.');
                        statusEl.className = 'cp-support-status is-error';
                        statusEl.style.display = 'block';
                    }
                });
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initSupportModal);
    } else {
        initSupportModal();
    }
})();

