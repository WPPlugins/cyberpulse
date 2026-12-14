/**
 * CyberPulse — 403 block page script.
 *
 * Handles both:
 * 1. Static Apache page (localization only).
 * 2. Dynamic PHP page (proof-of-work challenge).
 *
 * The dynamic page cannot be unlocked by reading the page source: the server
 * only ships a random seed, and the client must find a nonce whose SHA-256
 * hash starts with N zero hex digits. The answer is burned after a few
 * attempts server-side, and a permanent ban record is never deleted by this
 * flow — only a 24h exemption for the requesting address is granted.
 *
 * @package CyberPulse
 */
(function() {
    'use strict';

    // ==================== STATIC PAGE LOCALIZATION ====================
    // This runs ONLY on the static cyberpulse-403.html page.
    (function initStaticLocalization() {
        var titleEl = document.getElementById("cp-403-title");
        if (!titleEl) return; // Not on the static page, exit.

        var lang = (navigator.language || navigator.userLanguage || 'en').slice(0, 2).toLowerCase();

        var translations = {
            "ru": { title: "Доступ запрещен", desc: "Ваш запрос был заблокирован системой безопасности сервера.", btn: "Обновить страницу" },
            "de": { title: "Zugriff verweigert", desc: "Ihre Anfrage wurde vom Sicherheitssystem des Servers blockiert.", btn: "Seite neu laden" },
            "fr": { title: "Accès refusé", desc: "Votre demande a été bloquée par le système de sécurité du serveur.", btn: "Actualiser la page" },
            "es": { title: "Acceso denegado", desc: "Su solicitud fue bloqueada por el sistema de seguridad del servidor.", btn: "Actualizar página" },
            "it": { title: "Accesso negato", desc: "La tua richiesta è stata bloccata dal sistema di sicurezza del server.", btn: "Aggiorna pagina" },
            "pt": { title: "Acesso negado", desc: "Sua solicitação foi bloqueada pelo sistema de segurança do servidor.", btn: "Atualizar página" },
            "tr": { title: "Erişim Reddedildi", desc: "İsteğiniz sunucu güvenlik sistemi tarafından engellendi.", btn: "Sayfayı Yenile" },
            "nl": { title: "Toegang geweigerd", desc: "Uw verzoek is geblokkeerd door het beveiligingssysteem van de server.", btn: "Pagina vernieuwen" },
            "pl": { title: "Odmowa dostępu", desc: "Twoje żądanie zostało zablokowane przez system bezpieczeństwa serwera.", btn: "Odśwież stronę" },
            "zh": { title: "拒绝访问", desc: "您的请求已被服务器安全系统拦截。", btn: "刷新页面" },
            "ja": { title: "アクセス拒否", desc: "リクエストはサーバーのセキュリティシステムによってブロックされました。", btn: "ページを更新" },
            "ko": { title: "액세스 거부됨", desc: "귀하의 요청이 서버 보안 시스템에 의해 차단되었습니다.", btn: "페이지 새로고침" }
        };

        if (translations[lang]) {
            var descEl = document.getElementById("cp-403-desc");
            var btnEl = document.getElementById("cp-403-btn");

            titleEl.innerText = "403 " + translations[lang].title;
            if (descEl) descEl.innerText = translations[lang].desc;
            if (btnEl) btnEl.innerText = translations[lang].btn;
        }
    })();

    // ==================== SHA-256 (hex) ====================
    // Small, dependency-free implementation. Only used for the challenge,
    // never for anything security-critical (the server re-hashes the answer).
    var sha256Hex = (function() {
        var K = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ];

        function toBytes(str) {
            var bytes = [], i, c;
            for (i = 0; i < str.length; i++) {
                c = str.charCodeAt(i);
                if (c < 0x80) {
                    bytes.push(c);
                } else if (c < 0x800) {
                    bytes.push(0xc0 | (c >> 6), 0x80 | (c & 63));
                } else if (c < 0xd800 || c >= 0xe000) {
                    bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
                } else {
                    i++;
                    c = 0x10000 + (((c & 0x3ff) << 10) | (str.charCodeAt(i) & 0x3ff));
                    bytes.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
                }
            }
            return bytes;
        }

        function pad2(n) {
            return n < 16 ? '0' + n.toString(16) : n.toString(16);
        }

        return function(str) {
            var bytes = toBytes(str);
            var bitLen = bytes.length * 8;
            var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
            var i, t, out = '';

            bytes.push(0x80);
            while (bytes.length % 64 !== 56) bytes.push(0);
            bytes.push(0, 0, 0, 0);
            bytes.push((bitLen >>> 24) & 255, (bitLen >>> 16) & 255, (bitLen >>> 8) & 255, bitLen & 255);

            var w = new Array(64);
            for (t = 0; t < bytes.length; t += 64) {
                for (i = 0; i < 16; i++) {
                    w[i] = (bytes[t + i * 4] << 24) | (bytes[t + i * 4 + 1] << 16) |
                           (bytes[t + i * 4 + 2] << 8) | bytes[t + i * 4 + 3];
                }
                for (i = 16; i < 64; i++) {
                    var x = w[i - 15], y = w[i - 2];
                    var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
                    var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
                    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
                }

                var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
                for (i = 0; i < 64; i++) {
                    var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
                    var ch = (e & f) ^ (~e & g);
                    var temp1 = (h + S1 + ch + K[i] + w[i]) | 0;
                    var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
                    var maj = (a & b) ^ (a & c) ^ (b & c);
                    var temp2 = (S0 + maj) | 0;
                    h = g; g = f; f = e; e = (d + temp1) | 0;
                    d = c; c = b; b = a; a = (temp1 + temp2) | 0;
                }

                H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
                H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
            }

            for (i = 0; i < 8; i++) {
                out += pad2((H[i] >>> 24) & 255) + pad2((H[i] >>> 16) & 255) +
                       pad2((H[i] >>> 8) & 255) + pad2(H[i] & 255);
            }
            return out;
        };
    })();

    // ==================== PROOF-OF-WORK ====================
    // findNonce runs in small chunks so the browser stays responsive and the
    // progress bar can move.
    function findNonce(challenge, difficulty, onProgress, onDone) {
        var target = new Array(difficulty + 1).join('0');
        var nonce = 0;
        var chunk = 4096;

        function step() {
            var stop = nonce + chunk;
            for (; nonce < stop; nonce++) {
                var hex = nonce.toString(16);
                if (sha256Hex(challenge + ':' + hex).substring(0, difficulty) === target) {
                    onDone(hex);
                    return;
                }
            }
            if (onProgress) onProgress(nonce);
            setTimeout(step, 0);
        }

        step();
    }

    // ==================== DYNAMIC PAGE UNLOCK ====================
    function initDynamicPage() {
        if (typeof cybersec403Data === 'undefined' || !cybersec403Data.pow) return;

        var statusEl = document.getElementById('sw-pow-status');
        var progressEl = document.getElementById('sw-pow-progress');
        var errorDiv = document.getElementById('sw-test-error');
        var retryBtn = document.getElementById('sw-verify-btn');
        var i18n = cybersec403Data.i18n || {};

        if (!statusEl || !errorDiv) return;

        function showError(message) {
            errorDiv.innerHTML = message + ' <a href="' + cybersec403Data.redirect_url + '">' +
                (i18n.refresh || 'Refresh') + '</a>';
            errorDiv.style.display = 'block';
            if (retryBtn) {
                retryBtn.style.display = '';
                retryBtn.disabled = false;
                retryBtn.textContent = i18n.try_again || 'Try again';
            }
            if (progressEl) progressEl.style.width = '0';
        }

        function detectAutomation() {
            try {
                if (navigator.webdriver === true) {
                    return 'webdriver';
                }
                if (window.callPhantom || window._phantom || window.__nightmare || window.domAutomation || window.domAutomationController) {
                    return 'automation_globals';
                }
                if (document.documentElement && (
                    document.documentElement.getAttribute('webdriver') !== null ||
                    document.documentElement.getAttribute('selenium') !== null ||
                    document.documentElement.getAttribute('driver') !== null
                )) {
                    return 'dom_webdriver_attr';
                }
                var ua = navigator.userAgent || '';
                if (/HeadlessChrome|PhantomJS|Electron|SlimerJS/i.test(ua)) {
                    return 'headless_ua';
                }
            } catch (e) {}
            return '';
        }

        function submit(solution) {
            statusEl.textContent = i18n.solved || 'Check complete. Unlocking...';

            var formData = new FormData();
            formData.append('action', 'cybersec_human_verify');
            formData.append('cybersec_human_token', cybersec403Data.human_token);
            formData.append('cybersec_pow_nonce', solution);
            formData.append('cybersec_redirect_url', cybersec403Data.redirect_url);
            formData.append('cybersec_ajax_nonce', cybersec403Data.nonce);
            var autoFlag = detectAutomation();
            if (autoFlag) {
                formData.append('cybersec_automation_flag', autoFlag);
            }

            fetch(cybersec403Data.ajaxurl, {
                method: 'POST',
                body: formData,
                credentials: 'same-origin'
            })
                .then(function(response) {
                    return response.json();
                })
                .then(function(data) {
                    if (data && data.success) {
                        statusEl.textContent = i18n.access_granted || 'Access granted';
                        if (progressEl) progressEl.style.width = '100%';
                        setTimeout(function() {
                            window.location.href = data.data.redirect || '/';
                        }, 800);
                    } else {
                        showError((data && data.data && data.data.message) || i18n.error || 'Error');
                    }
                })
                .catch(function() {
                    showError(i18n.connection_error || 'Connection error.');
                });
        }

        function run() {
            if (retryBtn) {
                retryBtn.disabled = true;
                retryBtn.style.display = 'none';
            }
            errorDiv.style.display = 'none';
            statusEl.textContent = i18n.checking || 'Checking...';
            if (progressEl) progressEl.style.width = '0';

            findNonce(
                cybersec403Data.pow.challenge,
                parseInt(cybersec403Data.pow.difficulty, 10) || 4,
                function(tried) {
                    // Asymptotic progress: we never know the exact total, but
                    // the bar moving is what makes the wait tolerable.
                    var pct = Math.min(95, 100 * (1 - Math.pow(0.5, tried / 20000)));
                    if (progressEl) progressEl.style.width = pct.toFixed(0) + '%';
                },
                submit
            );
        }

        run();
        if (retryBtn) {
            retryBtn.addEventListener('click', run);
        }

        // Administrator emergency email unblock handler
        var emailInput  = document.getElementById('sw-unblock-email');
        var emailButton = document.getElementById('sw-unblock-request-btn');
        var emailStatus = document.getElementById('sw-unblock-status');

        if (emailInput && emailButton && emailStatus && cybersec403Data.unblockEmailEnabled) {
            emailButton.addEventListener('click', function() {
                var email = (emailInput.value || '').trim();
                if (!email || email.indexOf('@') === -1) {
                    emailStatus.textContent = i18n.enter_email || 'Please enter a valid email address.';
                    emailStatus.style.display = 'block';
                    emailStatus.style.color = '#ff6060';
                    return;
                }
                emailButton.disabled = true;
                emailStatus.textContent = i18n.sending || 'Sending...';
                emailStatus.style.display = 'block';
                emailStatus.style.color = '#00e048';

                var fd = new FormData();
                fd.append('action', 'cyberpulse_unblock_email_request');
                fd.append('email', email);
                fd.append('nonce', cybersec403Data.unblockNonce || '');

                fetch(cybersec403Data.ajaxurl, {
                    method: 'POST',
                    body: fd,
                    credentials: 'same-origin'
                })
                .then(function(r) { return r.json(); })
                .then(function(res) {
                    if (res && res.success && res.data && res.data.message) {
                        emailStatus.textContent = res.data.message;
                        emailStatus.style.color = '#00e048';
                    } else {
                        emailStatus.textContent = (res && res.data && res.data.message) || i18n.error || 'Error';
                        emailStatus.style.color = '#ff6060';
                        emailButton.disabled = false;
                    }
                })
                .catch(function() {
                    emailStatus.textContent = i18n.connection_error || 'Connection error.';
                    emailStatus.style.color = '#ff6060';
                    emailButton.disabled = false;
                });
            });
        }
    }

    document.addEventListener('DOMContentLoaded', initDynamicPage);

})();
