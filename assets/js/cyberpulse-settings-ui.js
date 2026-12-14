/**
 * CyberPulse FREE — Settings tab sticky section bar.
 *
 * Keeps the section currently being read highlighted while the page scrolls
 * (scroll-spy) and makes every menu entry jump to its card below the sticky
 * bar. Mirrors the behaviour of the PRO build's settings module without the
 * PRO-only features (allowlist AJAX, floating save bar).
 *
 * @package CyberPulse
 */
(function () {
    'use strict';

    var settingsTab = document.getElementById('tab-settings');
    if (!settingsTab) return;

    // Wire the profile buttons before the sticky-bar guard: they work even if
    // the bar itself is absent.
    initProfileAjax();

    var bar = settingsTab.querySelector('.cp-settings-bar');
    if (!bar) return;

    function i18n(key, fallback) {
        if (window.cybersecAdmin && cybersecAdmin.i18n && cybersecAdmin.i18n[key]) {
            return cybersecAdmin.i18n[key];
        }
        return fallback;
    }

    function showToast(message, type) {
        if (!message) return;
        type = type || 'info';
        if (window.cybersecToast) {
            window.cybersecToast(message, type);
            return;
        }
        if (window.cpNotify) {
            window.cpNotify(message, type);
            return;
        }

        // Last-resort self-contained toast, visible even if the admin script
        // failed to load.
        var host = document.getElementById('cyberpulse-toast-host');
        if (!host) {
            host = document.createElement('div');
            host.id = 'cyberpulse-toast-host';
            host.style.cssText = 'position:fixed;right:24px;bottom:24px;z-index:100000;display:flex;flex-direction:column;gap:8px;pointer-events:none;';
            document.body.appendChild(host);
        }
        var el = document.createElement('div');
        el.textContent = message;
        el.style.cssText = 'pointer-events:auto;padding:10px 16px;border-radius:6px;font-size:13px;line-height:1.4;max-width:360px;'
            + 'box-shadow:0 6px 18px rgba(0,0,0,.35);border:1px solid ' + (type === 'error' ? 'rgba(255,64,64,.4)' : 'rgba(0,224,72,.4)') + ';'
            + 'background:' + (type === 'error' ? '#2a1c1c' : '#1f241c') + ';'
            + 'color:' + (type === 'error' ? '#ff8a8a' : '#c8d4c0') + ';'
            + 'opacity:1;';
        host.appendChild(el);
        window.setTimeout(function () {
            if (el.parentNode) el.parentNode.removeChild(el);
        }, 4000);
    }

    function updateSummary(summary) {
        if (!summary) return;
        var box = settingsTab.querySelector('[data-cp-summary]');
        if (!box) return;

        var enabled = parseInt(summary.enabled, 10) || 0;
        var total   = parseInt(summary.total, 10) || 0;
        var percent = parseInt(summary.percent, 10) || 0;

        var count = box.querySelector('.cp-ux-summary__count');
        if (count) {
            count.innerHTML = String(enabled) + '<span class="cp-ux-summary__total">/' + String(total) + '</span>';
        }

        var fill = box.querySelector('.cp-ux-summary__fill');
        if (fill) fill.style.width = percent + '%';

        var barTrack = box.querySelector('.cp-ux-summary__bar');
        if (barTrack) {
            barTrack.setAttribute('aria-label', i18n('summaryPercentLabel', '%d%% of protections are enabled').replace('%d', String(percent)));
        }
    }

    // Form field names sometimes differ from the stored option key. Map the
    // names used by the markup and the profile definitions back to each other.
    var fieldAliases = {
        brute_max: 'brute_max_attempts',
        brute_window: 'brute_window_minutes',
        auto_unblock: 'auto_unblock_minutes',
        '404_enabled': '404_detection_enabled',
        sql_enabled: 'sql_protection_enabled',
        waf_enabled: 'waf_protection_enabled',
        upload_enabled: 'upload_protection_enabled',
        antispam_enabled: 'antispam_enabled',
        sessions_enabled: 'sessions_enabled',
        geo_enabled: 'geo_blocking_enabled',
        ddos_enabled: 'ddos_protection_enabled',
        behavioral_enabled: 'behavioral_analysis_enabled',
        ghost_ip_enabled: 'ghost_ip_protection_enabled',
        ghost_ip_duration: 'ghost_ip_block_duration',
        ddos_global: 'ddos_global_threshold',
        content_protection_enabled: 'content_protection_enabled',
        file_integrity_enabled: 'file_integrity_enabled'
    };

    function updateFields(data) {
        if (!data) return;

        var settings = data.settings || {};
        var botOptions = data.bot_options || {};
        var fields = settingsTab.querySelectorAll('input[name], select[name], textarea[name]');

        Array.prototype.forEach.call(fields, function (field) {
            var value;
            var name = field.name;

            if (name.indexOf('cybersec_bot_') === 0) {
                var botKey = name.slice('cybersec_bot_'.length);
                if (!Object.prototype.hasOwnProperty.call(botOptions, botKey)) return;
                value = botOptions[botKey];
            } else if (name.indexOf('cybersec_') === 0) {
                var raw = name.slice('cybersec_'.length);
                if (Object.prototype.hasOwnProperty.call(settings, raw)) {
                    value = settings[raw];
                } else if (Object.prototype.hasOwnProperty.call(fieldAliases, raw)
                    && Object.prototype.hasOwnProperty.call(settings, fieldAliases[raw])) {
                    value = settings[fieldAliases[raw]];
                } else {
                    return;
                }
            } else {
                return;
            }

            if (field.type === 'checkbox' || field.type === 'radio') {
                field.checked = String(value) !== '0' && String(value) !== 'false' && !!value;
            } else if (field.tagName === 'SELECT') {
                field.value = String(value);
            } else if (field.type !== 'file' && field.type !== 'button' && field.type !== 'submit') {
                field.value = String(value);
            }
        });
    }

    // Non-JS profile fallback (plain POST redirect): surface the result as a toast.
    (function () {
        if (!window.URLSearchParams) return;
        var params = new URLSearchParams(window.location.search);
        var result = params.get('cyberpulse_profile');
        if (!result) return;

        if (result === 'ok') {
            showToast(i18n('profileApplied', 'Profile applied.'), 'success');
        } else if (result === 'bad') {
            showToast(i18n('profileFailed', 'The profile could not be applied.'), 'error');
        }

        params.delete('cyberpulse_profile');
        var qs = params.toString();
        if (window.history && window.history.replaceState) {
            window.history.replaceState(null, '', window.location.pathname + (qs ? '?' + qs : '') + window.location.hash);
        }
    })();

    var navLinks = Array.prototype.slice.call(
        bar.querySelectorAll('.cp-settings-bar__link, .cp-settings-bar__kid')
    );
    var recoLinks = Array.prototype.slice.call(
        settingsTab.querySelectorAll('.cp-ux-reco__link')
    );
    var allJumpLinks = navLinks.concat(recoLinks);

    var targets = allJumpLinks.map(function (link) {
        var slug = link.getAttribute('data-cp-sec');
        return { slug: slug, link: link, el: document.getElementById('cp-sec-' + slug) };
    }).filter(function (t) { return !!t.el; });

    // Document order, so the spy works even if menu order ever changes.
    targets.sort(function (a, b) {
        if (a.el === b.el) return 0;
        return (a.el.compareDocumentPosition(b.el) & Node.DOCUMENT_POSITION_FOLLOWING) ? -1 : 1;
    });

    var barHeight = 0;
    var JUMP_OFFSET = 60;
    var PROBE_OFFSET = 70;

    function measureBar() {
        var h = bar.offsetHeight || 0;
        if (h > 0) barHeight = h;
    }

    function ensureBarMeasured() {
        if (barHeight <= 0) measureBar();
    }

    function setActive(slug) {
        var activeLink = null;

        for (var i = 0; i < navLinks.length; i++) {
            var on = (navLinks[i].getAttribute('data-cp-sec') === slug);
            navLinks[i].classList.toggle('is-active', on);
            if (on) activeLink = navLinks[i];
        }

        // A chip highlights its parent section headline as well.
        if (activeLink && activeLink.classList.contains('cp-settings-bar__kid')) {
            var group = activeLink.closest('.cp-settings-bar__group');
            if (group) {
                var parentLink = group.querySelector('.cp-settings-bar__link');
                if (parentLink) parentLink.classList.add('is-active');
            }
        }
    }

    function activeSlugAtViewport() {
        if (!targets.length) return '';

        ensureBarMeasured();
        var probe = barHeight + PROBE_OFFSET;
        var current = targets[0].slug;

        for (var i = 0; i < targets.length; i++) {
            if (targets[i].el.getBoundingClientRect().top <= probe) {
                current = targets[i].slug;
            }
        }

        return current;
    }

    var spyScheduled = false;

    function onScroll() {
        if (spyScheduled) return;
        spyScheduled = true;
        try {
            if (settingsTab.style.display !== 'none') {
                setActive(activeSlugAtViewport());
            }
        } finally {
            spyScheduled = false;
        }
    }

    window.addEventListener('scroll', onScroll, { passive: true });
    document.addEventListener('scroll', onScroll, { passive: true, capture: true });
    window.addEventListener('wheel', onScroll, { passive: true });
    window.addEventListener('touchmove', onScroll, { passive: true });
    window.addEventListener('keydown', function (e) {
        if (e.key === 'PageDown' || e.key === 'PageUp'
            || e.key === 'ArrowDown' || e.key === 'ArrowUp'
            || e.key === 'Home' || e.key === 'End' || e.key === ' ') {
            window.setTimeout(onScroll, 0);
        }
    });
    window.addEventListener('resize', function () {
        measureBar();
        onScroll();
    }, { passive: true });
    window.addEventListener('hashchange', onScroll);
    window.addEventListener('load', function () {
        measureBar();
        onScroll();
    });

    allJumpLinks.forEach(function (link) {
        link.addEventListener('click', function (e) {
            var slug = this.getAttribute('data-cp-sec');
            var target = document.getElementById('cp-sec-' + slug);
            if (!target) return;

            e.preventDefault();

            ensureBarMeasured();
            var offset = barHeight + JUMP_OFFSET;
            var y = target.getBoundingClientRect().top + window.pageYOffset - offset;
            window.scrollTo({ top: Math.max(0, y), behavior: 'smooth' });
            setActive(slug);

            window.setTimeout(function () { setActive(slug); }, 450);

            bar.classList.remove('is-open');
            var toggle = bar.querySelector('.cp-settings-bar__toggle');
            if (toggle) toggle.setAttribute('aria-expanded', 'false');
        });
    });

    var toggle = bar.querySelector('.cp-settings-bar__toggle');
    if (toggle) {
        toggle.addEventListener('click', function () {
            var open = bar.classList.toggle('is-open');
            this.setAttribute('aria-expanded', open ? 'true' : 'false');
        });
    }

    // The Settings tab is hidden on initial page load; evaluate once it is shown.
    var tabLinks = document.querySelectorAll('[data-tab], [href="#tab-settings"], .sw-tab-link');
    Array.prototype.forEach.call(tabLinks, function (el) {
        el.addEventListener('click', function () {
            window.setTimeout(function () {
                measureBar();
                onScroll();
            }, 50);
        });
    });

    measureBar();
    onScroll();

    // Apply protection profiles over AJAX so the settings stay in place and a
    // confirmation toast is shown. Bound to the button clicks as well as the
    // form submit, so it does not depend on `e.submitter` being populated.
    function initProfileAjax() {
        var profileForm = settingsTab.querySelector('.cp-ux-profiles__form');
        if (!profileForm || !window.fetch || !window.FormData) return;

        var busy = false;

        function sendProfile(button) {
            if (busy || !button || !button.value || button.value.indexOf('apply_') !== 0) return;

            busy = true;
            button.disabled = true;

            var level = button.value.slice(6);
            var cfg = window.cybersecAdmin || {};
            var ajaxUrl = cfg.ajaxurl || window.ajaxurl || '/wp-admin/admin-ajax.php';
            var nonce = cfg.nonce || '';

            var fd = new FormData();
            fd.append('action', 'cyberpulse_apply_profile');
            fd.append('cybersec_ajax_nonce', nonce);
            fd.append('level', level);

            fetch(ajaxUrl, {
                method: 'POST',
                body: fd,
                credentials: 'same-origin'
            })
                .then(function (r) { return r.json(); })
                .then(function (res) {
                    busy = false;
                    button.disabled = false;

                    if (res && res.success) {
                        var msg = (res.data && res.data.message)
                            ? res.data.message
                            : i18n('profileApplied', 'Profile applied.');
                        showToast(msg, 'success');

                        var buttons = profileForm.querySelectorAll('.cp-ux-profiles__btn');
                        Array.prototype.forEach.call(buttons, function (btn) {
                            btn.classList.toggle('is-current', btn === button);
                        });

                        if (res.data && res.data.summary) {
                            updateSummary(res.data.summary);
                        }

                        updateFields(res.data);
                    } else {
                        var err = (res && res.data && res.data.message)
                            ? res.data.message
                            : i18n('profileFailed', 'The profile could not be applied.');
                        showToast(err, 'error');
                    }
                })
                .catch(function () {
                    busy = false;
                    button.disabled = false;
                    showToast(i18n('connectionError', 'Connection error.'), 'error');
                });
        }

        Array.prototype.forEach.call(profileForm.querySelectorAll('.cp-ux-profiles__btn'), function (button) {
            button.addEventListener('click', function (e) {
                e.preventDefault();
                e.stopPropagation();
                sendProfile(button);
            });
        });

        // Keyboard / programmatic form submission fallback.
        profileForm.addEventListener('submit', function (e) {
            e.preventDefault();
            var submitter = e.submitter || document.activeElement;
            if (submitter && submitter.value && submitter.value.indexOf('apply_') === 0) {
                sendProfile(submitter);
            }
        });
    }
})();
