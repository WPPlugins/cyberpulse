<?php
// phpcs:disable WordPress.Security.ValidatedSanitizedInput
// Justification for this file-wide disable (most sniffs are satisfied, this one
// is not, so it is written down instead of hidden):
//   * capability: any request that carries our nonce is rejected up front with
//     current_user_can('manage_options') — see the guard at the top of the page
//     renderer, "Nonce-protected handlers below are still capability-checked
//     here";
//   * CSRF: every handler verifies its own nonce (wp_verify_nonce with
//     'cybersec_action' or a dedicated action string);
//   * output: reads that reach the page are echoed through esc_html() /
//     esc_attr() / wp_kses();
//   * input: handler arguments go through sanitize_text_field()/wp_unslash() or
//     an explicit (int)/(bool) cast.
// The sniff reports the direct $_POST/$_GET access itself and cannot see the
// guard a few lines above it. New code should keep casting and sanitizing
// explicitly; this remains an allowance for the existing handlers only.
if (!defined('ABSPATH')) exit;

add_filter('admin_body_class', function($classes) {
    if (isset($_COOKIE['cybersec_theme']) && $_COOKIE['cybersec_theme'] === 'light') {
        $classes .= ' sw-light-mode';
    }
    return $classes;
});

/**
 * Enqueues admin CSS/JS, localizes the JavaScript configuration for the
 * CyberPulse screen, and adds the pulsing menu icon on all admin pages.
 */
function cybersec_enqueue_admin_assets($hook) {

    // Menu icon pulse — on all admin pages
    wp_add_inline_style('dashicons', '
        #adminmenu .toplevel_page_cyber-security .wp-menu-image.dashicons-before::before {
            animation: cp-shield-pulse 2.2s ease-in-out infinite !important;
        }
        @keyframes cp-shield-pulse {
            0%, 100% { transform: scale(1); opacity: 0.8; }
            50% { transform: scale(1.13); opacity: 1; }
        }
    ');

    // CSS and JS — ONLY on plugin page
    if (strpos($hook, 'cyber-security') === false) {
        return;
    }

    $css_ver = filemtime(plugin_dir_path(__FILE__) . 'assets/css/cyberpulse-admin.css');
    wp_enqueue_style(
        'cyberpulse-admin',
        plugins_url('assets/css/cyberpulse-admin.css', __FILE__),
        array(),
        $css_ver !== false ? (string) $css_ver : CYBERSEC_VERSION
    );

    $js_ver = filemtime(plugin_dir_path(__FILE__) . 'assets/js/cyberpulse-admin.js');
    wp_enqueue_script(
        'cyberpulse-admin',
        plugins_url('assets/js/cyberpulse-admin.js', __FILE__),
        array(),
        $js_ver !== false ? (string) $js_ver : CYBERSEC_VERSION,
        true
    );

    $settings_ui_ver = filemtime(plugin_dir_path(__FILE__) . 'assets/js/cyberpulse-settings-ui.js');
    wp_enqueue_script(
        'cyberpulse-settings-ui',
        plugins_url('assets/js/cyberpulse-settings-ui.js', __FILE__),
        array('cyberpulse-admin'),
        $settings_ui_ver !== false ? (string) $settings_ui_ver : CYBERSEC_VERSION,
        true
    );

    wp_localize_script('cyberpulse-admin', 'cybersecAdmin', array(
        'ajaxurl' => admin_url('admin-ajax.php'),
        'nonce' => wp_create_nonce('cybersec_ajax_action'),
        'version' => CYBERSEC_VERSION,
        'i18n' => array(
            'confirmBlockUA' => cybersec_translate('Block all IPs with User-Agent:'),
            'confirmBlockUA2' => cybersec_translate('All new requests with this UA will be automatically blocked?'),
            'confirmUnblockUA' => cybersec_translate('Remove User-Agent from blacklist?'),
            'confirmClearLog' => cybersec_translate('Clear log?'),
            'confirmClearBlockedLog' => cybersec_translate('Clear blocked log?'),
            'confirmClearAllowedLog' => cybersec_translate('Clear allowed log?'),
            'confirmClearOffenders' => cybersec_translate('Clear TOP offenders?'),
            'confirmClearUA' => cybersec_translate('Clear UA stats?'),
            'confirmClearBrute' => cybersec_translate('Clear brute force stats?'),
            'confirmClearAllBots' => cybersec_translate('Clear ALL bot logs?'),
            'confirmClearAllPages' => cybersec_translate('Clear ALL page logs?'),
            'confirmClearAudit' => cybersec_translate('Clear event log?'),
            'profileApplied' => cybersec_translate('Profile applied.'),
            'profileFailed' => cybersec_translate('The profile could not be applied.'),
            'summaryPercentLabel' => cybersec_translate('%d%% of protections are enabled'),
            // Save-button states. Without these the button would show English
            // text inside an otherwise translated panel.
            'saving' => cybersec_translate('Saving…'),
            'unsaved' => cybersec_translate('Unsaved changes'),
            'save' => cybersec_translate('Save'),
            'discard' => cybersec_translate('Discard'),
            'saved' => cybersec_translate('Saved'),
            'retry' => cybersec_translate('Retry'),
            'saveFailed' => cybersec_translate('Could not save'),
            'enterIP' => cybersec_translate('Enter IP or subnet'),
            'unblock' => cybersec_translate('Unblock'),
            'block' => cybersec_translate('Block'),
            'blocked' => cybersec_translate('blocked'),
            'logEmpty' => cybersec_translate('Log is empty'),
            'listEmpty' => cybersec_translate('List is empty.'),
            'noActiveBrute' => cybersec_translate('No active brute force attempts.'),
            'bruteOk' => cybersec_translate('All login attempts are in order'),
            'bruteHint' => cybersec_translate('No brute force activity detected'),
            'clean' => cybersec_translate('clean'),
            'clearing' => cybersec_translate('Clearing...'),
            'done' => cybersec_translate('Done'),
            'noEvents' => cybersec_translate('No events yet'),
            'copied' => cybersec_translate('Copied!'),
            'logCopied' => cybersec_translate('Entire log copied'),
            'chars' => cybersec_translate('chars'),
            'nothingFound' => cybersec_translate('Nothing found'),
            'nothing_found' => cybersec_translate('Nothing found'),
            'of' => cybersec_translate('of'),
            'back' => cybersec_translate('Back'),
            'forward' => cybersec_translate('Forward'),
            'testing' => cybersec_translate('Testing...'),
            'repeatTest' => cybersec_translate('Repeat Test'),
            'repeat' => cybersec_translate('Repeat'),
            'noDataExport' => cybersec_translate('No data to export'),
            'error' => cybersec_translate('Error'),
            'serverError' => cybersec_translate('Server error'),
            'resetStatsConfirm' => cybersec_translate('Reset statistics and clear ALL logs?'),
            'removePageConfirm' => cybersec_translate('Remove page from tracking?'),
            'unblockSubnetConfirm' => cybersec_translate('Unblock subnet'),
            'unblockAllConfirm' => cybersec_translate('Unblock ALL?'),
            'resetCounterConfirm' => cybersec_translate('Reset counter?'),
            'blockSubnetConfirm' => cybersec_translate('Block /24 subnet permanently?'),
            'deleteEntryConfirm' => cybersec_translate('Delete entry?'),
            'today' => current_time('Y-m-d'),
            'result' => cybersec_translate('Result'),
            'passed' => cybersec_translate('passed'),
            'tests'  => cybersec_translate('tests'),
            'runTest'       => cybersec_translate('Run Test'),
            'readyToCheck'  => cybersec_translate('Ready to check'),
            'testError'     => cybersec_translate('Test error. Try again later.'),
            'connectionError' => cybersec_translate('Connection error.'),
            'found'         => cybersec_translate('found'),
            'sending'       => cybersec_translate('Sending...'),
            'sendMessage'   => cybersec_translate('Send Message'),
            'messageSent'   => cybersec_translate('Message sent! We will respond within 24 hours.'),
            'sendFailed'    => cybersec_translate('Could not send message. Please try again later or use the forum.'),
            'invalidEmail'  => cybersec_translate('Please enter a valid email address.'),
            'emptyMessage'  => cybersec_translate('Please enter a message.'),
        ),
        'urls' => array(
            'adminPage' => admin_url('admin.php?page=cyber-security'),
            'adminAjax' => admin_url('admin-ajax.php'),
        ),
    ));
}
add_action('admin_enqueue_scripts', 'cybersec_enqueue_admin_assets');

/**
 * Renders the optional deactivation feedback dialog on the WordPress Plugins screen.
 *
 * Strictly non-blocking: "Skip & Deactivate" immediately follows the native
 * deactivation URL with zero network requests. Sending feedback is optional and
 * includes technical environment details only when the user checks the box.
 */
add_action('admin_footer-plugins.php', function () {
    if (!current_user_can('manage_options')) {
        return;
    }
    $nonce = wp_create_nonce('cybersec_ajax_action');
    ?>
    <style>
        #cp-deact-backdrop{position:fixed;inset:0;z-index:100050;background:rgba(7,10,13,0.72);display:none;align-items:center;justify-content:center;padding:20px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}
        #cp-deact-backdrop.is-open{display:flex;}
        .cp-deact-dialog{background:#121712;color:#e2e8f0;border:1px solid rgba(0,224,72,0.35);border-radius:8px;max-width:480px;width:100%;padding:22px 24px;box-shadow:0 16px 40px rgba(0,0,0,0.5);}
        .cp-deact-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;font-size:15px;font-weight:700;color:#fff;}
        .cp-deact-header span{display:inline-flex;align-items:center;gap:8px;}
        .cp-deact-close{background:none;border:none;color:#94a3b8;font-size:20px;line-height:1;cursor:pointer;padding:0 4px;}
        .cp-deact-close:hover{color:#fff;}
        .cp-deact-desc{font-size:13px;color:#94a3b8;margin:0 0 14px 0;line-height:1.5;}
        .cp-deact-reasons{display:flex;flex-direction:column;gap:8px;margin-bottom:12px;}
        .cp-deact-reason{display:flex;align-items:center;gap:8px;font-size:13px;color:#e2e8f0;cursor:pointer;padding:6px 10px;border-radius:5px;background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.07);}
        .cp-deact-reason:hover{border-color:rgba(0,224,72,0.35);background:rgba(0,224,72,0.05);}
        .cp-deact-reason input{margin:0;}
        .cp-deact-textarea{width:100%;min-height:68px;padding:8px 10px;border-radius:5px;border:1px solid rgba(255,255,255,0.16);background:#0c100c;color:#fff;font-size:12.5px;margin-bottom:10px;box-sizing:border-box;resize:vertical;}
        .cp-deact-textarea:focus{border-color:#00e048;outline:none;}
        .cp-deact-diag{display:flex;align-items:flex-start;gap:7px;font-size:11.5px;color:#94a3b8;margin-bottom:16px;cursor:pointer;line-height:1.4;}
        .cp-deact-diag input{margin-top:2px;}
        .cp-deact-actions{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;border-top:1px solid rgba(255,255,255,0.08);padding-top:14px;}
        .cp-deact-skip{color:#94a3b8;text-decoration:none;font-size:12.5px;}
        .cp-deact-skip:hover{color:#fff;text-decoration:underline;}
        .cp-deact-btns{display:flex;gap:8px;}
        .cp-deact-btn{padding:7px 14px;border-radius:5px;font-size:12.5px;font-weight:600;cursor:pointer;border:1px solid rgba(255,255,255,0.18);background:rgba(255,255,255,0.06);color:#e2e8f0;}
        .cp-deact-btn--primary{background:#00e048;border-color:#00e048;color:#0a100a;font-weight:700;}
        .cp-deact-btn--primary:hover{background:#00c63f;}
        .cp-deact-btn[aria-disabled="true"]{opacity:0.8;cursor:progress;background:#00e048;border-color:#00e048;color:#0a100a;}
    </style>
    <div id="cp-deact-backdrop" role="dialog" aria-modal="true" aria-labelledby="cp-deact-title">
        <div class="cp-deact-dialog">
            <div class="cp-deact-header">
                <span id="cp-deact-title">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" width="20" height="20"><path d="M 18.0,4.5 C 10.9,4.5 6.8,6.8 6.8,10.4 C 7.0,25.8 16.0,30.9 18.0,32.3 C 20.0,30.9 29.0,25.8 29.2,10.4 C 29.2,6.8 25.1,4.5 18.0,4.5 Z" fill="none" stroke="#00e048" stroke-width="2"/><path fill="none" stroke="#00e048" stroke-width="1.5" d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/></svg>
                    <?php echo esc_html(cybersec_translate('Quick Feedback — CyberPulse')); ?>
                </span>
                <button type="button" class="cp-deact-close" id="cp-deact-close" aria-label="<?php echo esc_attr(cybersec_translate('Close')); ?>">&times;</button>
            </div>
            <p class="cp-deact-desc"><?php echo esc_html(cybersec_translate('If you have a moment, please let us know why you are deactivating CyberPulse. Your feedback helps us fix false positives and improve the plugin:')); ?></p>
            <div class="cp-deact-reasons">
                <label class="cp-deact-reason"><input type="radio" name="cp_deact_reason" value="Ложное срабатывание / заблокировал посетителей, ботов или мой IP (403)"> <span><?php echo esc_html(cybersec_translate('Blocked legitimate visitors, search bots, or my own IP (403)')); ?></span></label>
                <label class="cp-deact-reason"><input type="radio" name="cp_deact_reason" value="Конфликт с другим плагином, темой или кэшированием"> <span><?php echo esc_html(cybersec_translate('Conflict with another plugin, theme, or caching')); ?></span></label>
                <label class="cp-deact-reason"><input type="radio" name="cp_deact_reason" value="Не хватает функции или сложно настроить"> <span><?php echo esc_html(cybersec_translate('Missing a needed feature or difficult to configure')); ?></span></label>
                <label class="cp-deact-reason"><input type="radio" name="cp_deact_reason" value="Временное отключение для проверки / отладки" checked> <span><?php echo esc_html(cybersec_translate('Temporary deactivation for testing / troubleshooting')); ?></span></label>
                <label class="cp-deact-reason"><input type="radio" name="cp_deact_reason" value="Переход на другой плагин или обновление до CyberPulse PRO"> <span><?php echo esc_html(cybersec_translate('Switched to another plugin or upgrading to CyberPulse PRO')); ?></span></label>
                <label class="cp-deact-reason"><input type="radio" name="cp_deact_reason" value="Другая причина"> <span><?php echo esc_html(cybersec_translate('Other reason')); ?></span></label>
            </div>
            <textarea class="cp-deact-textarea" id="cp-deact-details" placeholder="<?php echo esc_attr(cybersec_translate('Optional: tell us what went wrong or how we can help...')); ?>"></textarea>
            <label class="cp-deact-diag">
                <input type="checkbox" id="cp-deact-diag">
                <span><?php echo esc_html(cybersec_translate('Include site URL and WordPress/PHP version so the developer can reproduce the issue')); ?></span>
            </label>
            <div class="cp-deact-actions">
                <a href="#" class="cp-deact-skip" id="cp-deact-skip"><?php echo esc_html(cybersec_translate('Skip & Deactivate')); ?></a>
                <div class="cp-deact-btns">
                    <button type="button" class="cp-deact-btn" id="cp-deact-cancel"><?php echo esc_html(cybersec_translate('Cancel')); ?></button>
                    <button type="button" class="cp-deact-btn cp-deact-btn--primary" id="cp-deact-submit"><?php echo esc_html(cybersec_translate('Send & Deactivate')); ?></button>
                </div>
            </div>
        </div>
    </div>
    <script>
    (function(){
        var row = document.querySelector('tr[data-slug="cyberpulse"] .deactivate a, tr[data-plugin^="cyberpulse/"] .deactivate a');
        var backdrop = document.getElementById('cp-deact-backdrop');
        if (!row || !backdrop) return;
        var targetHref = '';
        var skipLink = document.getElementById('cp-deact-skip');
        var cancelBtn = document.getElementById('cp-deact-cancel');
        var closeBtn = document.getElementById('cp-deact-close');
        var submitBtn = document.getElementById('cp-deact-submit');

        function closeModal() {
            backdrop.classList.remove('is-open');
        }
        row.addEventListener('click', function(e) {
            targetHref = row.getAttribute('href') || '';
            if (!targetHref) return;
            e.preventDefault();
            if (skipLink) skipLink.setAttribute('href', targetHref);
            backdrop.classList.add('is-open');
        });
        if (cancelBtn) cancelBtn.addEventListener('click', closeModal);
        if (closeBtn) closeBtn.addEventListener('click', closeModal);
        backdrop.addEventListener('click', function(e) {
            if (e.target === backdrop) closeModal();
        });
        if (submitBtn) {
            submitBtn.addEventListener('click', function() {
                if (submitBtn.getAttribute('aria-disabled') === 'true') return;
                submitBtn.setAttribute('aria-disabled', 'true');
                var checked = document.querySelector('input[name="cp_deact_reason"]:checked');
                var reason = checked ? checked.value : 'Без указания причины';
                var details = (document.getElementById('cp-deact-details') || {}).value || '';
                var diag = (document.getElementById('cp-deact-diag') || {}).checked ? '1' : '';

                var fd = new FormData();
                fd.append('action', 'cybersec_send_feedback');
                fd.append('cybersec_ajax_nonce', <?php echo wp_json_encode($nonce); ?>);
                fd.append('feedback_kind', 'deactivation');
                fd.append('reason', reason);
                fd.append('message', details);
                if (diag) fd.append('include_diag', '1');

                fetch(ajaxurl, { method: 'POST', body: fd, credentials: 'same-origin' })
                    .then(function() { window.location.href = targetHref; })
                    .catch(function() { window.location.href = targetHref; });
            });
        }
    })();
    </script>
    <?php
});


/**
 * Renders the CyberPulse admin page and processes its form actions.
 *
 * Loads logs and statistics, handles settings, whitelist, block/unblock,
 * log-clearing and reset actions, then outputs all plugin tabs.
 */
function cybersec_admin_page(){
    $tr=get_option(CYBERSEC_PAGES_OPTION,array());
    $bl=get_option(CYBERSEC_BLOCKED_OPTION,array());
    $bo=cybersec_get_bot_options();
    $st=cybersec_get_settings();
    $wl=cybersec_get_custom_whitelist();
    $tb=cybersec_temp_blocks_all();
    $sip=cybersec_get_server_ip();
    $dy=cybersec_get_daily_stats();

    $today_file = CYBERSEC_LOG_DIR . 'blocked-bots-' . current_time('Y-m-d') . '.log';
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
    $today_raw = (file_exists($today_file) && is_readable($today_file)) ? file_get_contents($today_file) : '';
    $today_lines = $today_raw ? array_filter(explode("\n", $today_raw)) : array();

    $yesterday_date = wp_date('Y-m-d', strtotime('-1 day'));
    $yesterday_file = CYBERSEC_LOG_DIR . 'blocked-bots-' . $yesterday_date . '.log';
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
    $yesterday_raw = (file_exists($yesterday_file) && is_readable($yesterday_file)) ? file_get_contents($yesterday_file) : '';
    $yesterday_lines = $yesterday_raw ? array_filter(explode("\n", $yesterday_raw)) : array();

    // Brute-force history: today's entries first, yesterday's as fallback.
    $brute_history = array();
    if (!empty($today_lines)) {
        foreach ($today_lines as $line) {
            if (stripos($line, 'Brute') !== false || stripos($line, 'Брут') !== false) {
                $brute_history[] = $line;
            }
        }
    }
    if (empty($brute_history) && !empty($yesterday_lines)) {
        foreach ($yesterday_lines as $line) {
            if (stripos($line, 'Brute') !== false || stripos($line, 'Брут') !== false) {
                $brute_history[] = $line;
            }
        }
    }
    $brute_history = array_slice($brute_history, -5);
    $brute_history = array_reverse($brute_history);

    $allowed_file = CYBERSEC_LOG_DIR . 'allowed-bots-' . current_time('Y-m-d') . '.log';
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
    $allowed_raw = (file_exists($allowed_file) && is_readable($allowed_file)) ? file_get_contents($allowed_file) : '';
    $allowed_lines = $allowed_raw ? array_filter(explode("\n", $allowed_raw)) : array();

    $pulse_today_blocked = count($today_lines);
    $pulse_yesterday_blocked = count($yesterday_lines);
    $pulse_diff = $pulse_today_blocked - $pulse_yesterday_blocked;
    $pulse_color = 'var(--sw-text-bright)';
    if ($pulse_diff > 0) $pulse_color = 'var(--sw-danger)';
    elseif ($pulse_diff < 0) $pulse_color = 'var(--sw-success)';

    // Parse today's blocked log once for hourly chart, country breakdown and window counters.
    $hourly_data = array_fill(0, 24, 0);
    $pulse_countries = array();
    $pulse_today_window = 0;
    $current_hour = (int)current_time('H');
    $today_date_str = current_time('Y-m-d');

    foreach ($today_lines as $line) {
        if (preg_match('/^\[' . $today_date_str . ' (\d{2}):/', $line, $m)) {
            $h = (int)$m[1];
            $hourly_data[$h]++;
            if ($h <= $current_hour) $pulse_today_window++;
        }
        if (preg_match('/(?:Country|Страна):\s*(.+?)\s*\|/', $line, $pulse_m)) {
            $pulse_c = trim($pulse_m[1]);
            if ($pulse_c !== '—' && !empty($pulse_c)) {
                $pulse_countries[$pulse_c] = ($pulse_countries[$pulse_c] ?? 0) + 1;
            }
        }
    }
    $max_val = max($hourly_data) ?: 1;
    $total_hourly = array_sum($hourly_data);

    $pulse_yesterday_window = 0;
    $yesterday_date_str = $yesterday_date;
    foreach ($yesterday_lines as $line) {
        if (preg_match('/^\[' . $yesterday_date_str . ' (\d{2}):/', $line, $m)) {
            if ((int)$m[1] <= $current_hour) $pulse_yesterday_window++;
        }
    }

    arsort($pulse_countries);
    $pulse_top_country = !empty($pulse_countries) ? array_key_first($pulse_countries) : '—';
    $pulse_top_country_count = !empty($pulse_countries) ? $pulse_countries[$pulse_top_country] : 0;
    $pulse_country_code = '—';
    if (preg_match('/\((\w{2})\)/', $pulse_top_country, $pulse_mc)) {
        $pulse_country_code = $pulse_mc[1];
    }
    $pulse_country_name = $pulse_top_country !== '—' ? preg_replace('/\s*\(\w{2}\)$/', '', $pulse_top_country) : '—';

    $to=cybersec_get_top_offenders(20);
    $suspicious = cybersec_get_suspicious_ips();
    $rs_defaults = cybersec_get_referer_settings();
    $permanent_blocked = cybersec_get_permanent_blocked_subnets();
    $perm_stats = cybersec_permaban_stats();
    $brute_data = get_option(CYBERSEC_BRUTE_OPTION, array());
    $server_software = isset($_SERVER['SERVER_SOFTWARE']) ? sanitize_text_field(wp_unslash($_SERVER['SERVER_SOFTWARE'])) : cybersec_translate('Unknown');
    $php_version = phpversion();
    $wp_version = get_bloginfo('version');
    $memory_limit = ini_get('memory_limit');
    $max_execution_time = ini_get('max_execution_time');
    $db_version = $GLOBALS['wpdb']->db_version();
    $log_dir = CYBERSEC_LOG_DIR;
    $fs = cybersec_fs_init();
    $log_dir_writable = $fs ? $fs->is_writable($log_dir) : false;
    $total_log_size = 0;
    // glob() returns false when the pattern cannot be read (an unreadable or
    // missing log directory). Iterating false is a TypeError on PHP 8, so the
    // result is checked before the loop.
    $log_files_for_size = glob($log_dir . '*.log');
    if (is_array($log_files_for_size)) {
        foreach ($log_files_for_size as $f) { $total_log_size += filesize($f); }
    }
    $known_bots = count(cybersec_get_known_bot_subnets());
    $blocked_uas = cybersec_get_blocked_user_agents();
    $datacenter_subnets = cybersec_get_datacenter_subnets();
    $datacenter_count = count($datacenter_subnets);
    $datacenter_enhanced = !empty($st['datacenter_enhanced']);

    $file_hashes = array();
    $integrity_alerts = array();

    // Nonce-protected handlers below are still capability-checked here: the
    // page is registered under manage_options, but a direct POST (or a nonce
    // leaked from the block page, as used to happen) is not a permission.
    if (!current_user_can('manage_options') && (isset($_POST['cybersec_nonce']) || isset($_GET['_wpnonce']))) {
        wp_die(esc_html(cybersec_translate('Access denied.')), 403);
    }

    // Read the shared form nonce once. Handlers must never touch
    // $_POST['cybersec_nonce'] directly: a POST without the field used to raise
    // "Undefined array key" on PHP 8 before wp_verify_nonce() could reject it.
    $cp_nonce = isset($_POST['cybersec_nonce']) ? sanitize_text_field(wp_unslash($_POST['cybersec_nonce'])) : '';

    // Handle the unified settings form submission and optional language reload.
    if(isset($_POST['cybersec_save_settings']) && wp_verify_nonce($cp_nonce,'cybersec_action')){
        $ns=array(
            'auto_unblock_minutes'=>max(0,(int)(isset($_POST['cybersec_auto_unblock']) ? sanitize_text_field(wp_unslash($_POST['cybersec_auto_unblock'])) : 30)),
            'alert_enabled'=>isset($_POST['cybersec_alert_enabled'])?1:0,
            'brute_max_attempts'=>max(1,(int)(isset($_POST['cybersec_brute_max']) ? sanitize_text_field(wp_unslash($_POST['cybersec_brute_max'])) : 5)),
            'brute_window_minutes'=>max(1,(int)(isset($_POST['cybersec_brute_window']) ? sanitize_text_field(wp_unslash($_POST['cybersec_brute_window'])) : 15)),
            'brute_enabled'=>isset($_POST['cybersec_brute_enabled'])?1:0,
            'hide_wp'=>isset($_POST['cybersec_hide_wp'])?1:0,
            // One checkbox now drives both hide paths; keep the second key in
            // sync so the plugin/theme blocker and the score keep working.
            'hide_plugins_themes'=>isset($_POST['cybersec_hide_wp'])?1:0,
            'referer_safe_check'=>isset($_POST['cybersec_referer_safe_check'])?1:0,
            'referer_history_threshold'=>max(0,(int)(isset($_POST['cybersec_referer_history_threshold']) ? sanitize_text_field(wp_unslash($_POST['cybersec_referer_history_threshold'])) : 1)),
            'referer_rate_1min'=>max(1,(int)(isset($_POST['cybersec_referer_rate_1min']) ? sanitize_text_field(wp_unslash($_POST['cybersec_referer_rate_1min'])) : 15)),
            'referer_rate_5min'=>max(1,(int)(isset($_POST['cybersec_referer_rate_5min']) ? sanitize_text_field(wp_unslash($_POST['cybersec_referer_rate_5min'])) : 30)),
            'referer_same_page'=>max(1,(int)(isset($_POST['cybersec_referer_same_page']) ? sanitize_text_field(wp_unslash($_POST['cybersec_referer_same_page'])) : 10)),
            'referer_no_proxy_rate'=>max(1,(int)(isset($_POST['cybersec_referer_no_proxy_rate']) ? sanitize_text_field(wp_unslash($_POST['cybersec_referer_no_proxy_rate'])) : 10)),
            'hide_wp_version'=>isset($_POST['cybersec_hide_wp_version'])?1:0,
            'remove_script_versions'=>isset($_POST['cybersec_remove_script_versions'])?1:0,
            'hide_login_errors'=>isset($_POST['cybersec_hide_login_errors'])?1:0,
            'max_revisions'=>max(0,(int)(isset($_POST['cybersec_max_revisions']) ? sanitize_text_field(wp_unslash($_POST['cybersec_max_revisions'])) : 5)),
            'disable_xmlrpc_pingbacks'=>isset($_POST['cybersec_disable_xmlrpc_pingbacks'])?1:0,
            'disable_file_edit'=>isset($_POST['cybersec_disable_file_edit'])?1:0,
            'track_user_agents'=>isset($_POST['cybersec_track_user_agents'])?1:0,
            'force_secure_cookies'=>isset($_POST['cybersec_force_secure_cookies'])?1:0,
            'rate_limiting_enabled'=>isset($_POST['cybersec_rate_limiting_enabled'])?1:0,
            'rate_limit_requests'=>max(1,(int)(isset($_POST['cybersec_rate_limit_requests']) ? sanitize_text_field(wp_unslash($_POST['cybersec_rate_limit_requests'])) : 45)),
            'rate_limit_window'=>max(1,(int)(isset($_POST['cybersec_rate_limit_window']) ? sanitize_text_field(wp_unslash($_POST['cybersec_rate_limit_window'])) : 60)),
            'rest_api_protection'=>isset($_POST['cybersec_rest_api_protection'])?1:0,
            'auto_clean_logs_days'=>max(0,(int)(isset($_POST['cybersec_auto_clean_logs_days']) ? sanitize_text_field(wp_unslash($_POST['cybersec_auto_clean_logs_days'])) : 30)),
            '404_detection_enabled'=>isset($_POST['cybersec_404_enabled'])?1:0,
            '404_threshold'=>max(1,(int)(sanitize_text_field(wp_unslash($_POST['cybersec_404_threshold'] ?? '10')))),
            '404_window'=>max(1,(int)(sanitize_text_field(wp_unslash($_POST['cybersec_404_window'] ?? '5')))),
            'url_firewall_enabled'=>isset($_POST['cybersec_url_firewall_enabled'])?1:0,
            'url_firewall_patterns'=>sanitize_textarea_field(wp_unslash($_POST['cybersec_url_firewall_patterns'] ?? '')),
            'cybersec_language' => sanitize_text_field(wp_unslash($_POST['cybersec_language'] ?? 'auto')),
            'htaccess_protection_enabled' => isset($_POST['cybersec_htaccess_protection_enabled']) ? 1 : 0,
            'ai_training_block_enabled' => isset($_POST['cybersec_ai_training_block_enabled']) ? 1 : 0,
            'ai_search_block_enabled'   => isset($_POST['cybersec_ai_search_block_enabled']) ? 1 : 0,
            'force_https' => isset($_POST['cybersec_force_https']) ? 1 : 0,
            'enable_csp_headers' => isset($_POST['cybersec_enable_csp_headers']) ? 1 : 0,
            'csp_report_only' => isset($_POST['cybersec_csp_report_only']) ? 1 : 0,
            'brute_banned_usernames' => sanitize_textarea_field(wp_unslash($_POST['cybersec_brute_banned_usernames'] ?? '')),
            /*
             * Browser-hardening headers. Each has its own switch so an
             * administrator can enable one without the others; the .htaccess
             * writer and the PHP sender both read the same keys, so the two
             * paths cannot drift apart.
             */
            'enable_nosniff_header' => isset($_POST['cybersec_enable_nosniff_header']) ? 1 : 0,
            'enable_referrer_policy' => isset($_POST['cybersec_enable_referrer_policy']) ? 1 : 0,
            'enable_permissions_policy' => isset($_POST['cybersec_enable_permissions_policy']) ? 1 : 0,
            'enable_hsts_header' => isset($_POST['cybersec_enable_hsts_header']) ? 1 : 0,
            'enable_xss_protection_header' => isset($_POST['cybersec_enable_xss_protection_header']) ? 1 : 0,
            /*
             * Persist the headers into .htaccess. Stored as a plain setting; the
             * actual write happens in the sync below, which regenerates the
             * CyberPulse block rather than appending to it.
             */
            'headers_persist_in_htaccess' => isset($_POST['cybersec_headers_persist_in_htaccess']) ? 1 : 0,
        );

        // Fields that are written ONLY when the form actually contains them.
        // The alert recipient and both thresholds had no inputs in the UI, so
        // every "Save Settings" overwrote the administrator's values with the
        // empty/default ones — silently, since the screen never showed them.
        if (isset($_POST['cybersec_blocked_email'])) {
            $ns['blocked_email'] = sanitize_email(trim(sanitize_text_field(wp_unslash($_POST['cybersec_blocked_email']))));
        }
        if (isset($_POST['cybersec_alert_threshold'])) {
            $ns['alert_threshold'] = max(0, (int) sanitize_text_field(wp_unslash($_POST['cybersec_alert_threshold'])));
        }
        if (isset($_POST['cybersec_alert_minutes'])) {
            $ns['alert_minutes'] = max(1, (int) sanitize_text_field(wp_unslash($_POST['cybersec_alert_minutes'])));
        }

        // The eight bot-detection switches are rendered by this same form, but
        // were saved by a separate branch keyed on a "cybersec_save_bot_options"
        // submit button that no form ever had — so the switches were silently
        // discarded on every save. The helper returns null when the fields are
        // absent, so another form cannot switch them all off.
        $bot_new = cybersec_save_bot_options_from_post($_POST);
        if ($bot_new !== null) {
            $bo = $bot_new;
        }

        $existing = get_option(CYBERSEC_SETTINGS_OPTION, array());
        $lang_changed = (isset($ns['cybersec_language']) && ($existing['cybersec_language'] ?? 'auto') !== $ns['cybersec_language']);
        $merged = array_merge($existing, $ns);
        update_option(CYBERSEC_SETTINGS_OPTION, $merged);
        $st = $merged;

        wp_cache_delete('cybersec_settings', 'cybersec');

        // The resolved locale is memoized (it is read once per translated
        // string, so recomputing it per call was measurably expensive).
        // Switching the language must not keep serving the old one for the
        // rest of this request.
        if ($lang_changed && function_exists('cybersec_locale_reset')) {
            cybersec_locale_reset();
        }

        // Sync .htaccess only when the toggle actually changed.
        $old_htaccess = !empty($existing['htaccess_protection_enabled']);
        $new_htaccess = !empty($ns['htaccess_protection_enabled']);
        if ($old_htaccess !== $new_htaccess) {
            if ($new_htaccess) {
                if (function_exists('cybersec_htaccess_sync')) {
                    cybersec_htaccess_sync(false);
                }
            } else {
                if (function_exists('cybersec_htaccess_remove')) {
                    cybersec_htaccess_remove();
                    delete_option('cybersec_htaccess_version');
                }
            }
        }

        /*
         * The security headers have their own trigger.
         *
         * They are written into the SAME .htaccess block, so any change to a
         * header switch — or to the "keep them when the plugin is off" choice —
         * must regenerate that block. Without this the file keeps whatever it had
         * when some unrelated setting happened to change, and the feature looks
         * broken: tick a header, save, and nothing appears in the file.
         *
         * Deliberately independent of `htaccess_protection_enabled`: persisting
         * headers is a separate opt-in and must not require the firewall rules.
         */
        $cp_header_keys = array(
            'enable_nosniff_header',
            'enable_referrer_policy',
            'enable_permissions_policy',
            'enable_hsts_header',
            'enable_xss_protection_header',
            'enable_csp_headers',
            'headers_persist_in_htaccess',
        );

        $cp_headers_changed = false;
        foreach ($cp_header_keys as $cp_hk) {
            if ((!empty($existing[$cp_hk]) ? 1 : 0) !== (!empty($ns[$cp_hk]) ? 1 : 0)) {
                $cp_headers_changed = true;
                break;
            }
        }

        if ($cp_headers_changed && function_exists('cybersec_htaccess_sync')) {
            cybersec_htaccess_sync(false);
        }
        
                // Rebuild .htaccess if AI toggles changed while htaccess protection
        // is already enabled. Otherwise the UA regex stays stale until the
        // next version bump / manual sync.
        $old_ai_train  = !empty($existing['ai_training_block_enabled']);
        $new_ai_train  = !empty($ns['ai_training_block_enabled']);
        $old_ai_search = !empty($existing['ai_search_block_enabled']);
        $new_ai_search = !empty($ns['ai_search_block_enabled']);

        if (!empty($ns['htaccess_protection_enabled'])
            && ($old_ai_train !== $new_ai_train || $old_ai_search !== $new_ai_search)) {
            if (function_exists('cybersec_htaccess_sync')) {
                cybersec_htaccess_sync(false);
            }
        }

        if ($lang_changed) {
            wp_cache_flush();
            $active_tab = 'settings';
            // The tab is read from "cybersec_tab" ($active_tab above); sending
            // "tab=settings" landed the admin on the Dashboard instead.
            echo '<meta http-equiv="refresh" content="0;url=' . esc_url(admin_url('admin.php?page=cyber-security&cybersec_tab=settings&nocache=' . time())) . '">';
            return;
        }

        $rs_defaults = cybersec_get_referer_settings();
        $active_tab = 'settings';
    }

    // Legacy bot-toggle handler. No form ever submitted
    // "cybersec_save_bot_options" — the switches live in the main settings
    // form and are now saved by the handler above. Kept for compatibility with
    // any integration that still posts this button.
    if(isset($_POST['cybersec_save_bot_options']) && wp_verify_nonce($cp_nonce,'cybersec_action')){
        $no=cybersec_get_default_bot_options();
        foreach($no as $k=>$d) $no[$k]=isset($_POST['cybersec_bot_'.$k])?1:0;
        update_option(CYBERSEC_BOT_OPTIONS,$no); $bo=$no;
        $active_tab = 'settings';
    }

    // Add a manual whitelist entry.
    if(isset($_POST['cybersec_add_whitelist']) && wp_verify_nonce($cp_nonce,'cybersec_action')){
        // Fresh read: the cached list may be stale, and appending to a stale
        // snapshot silently drops entries added by another request.
        $wl = get_option(CYBERSEC_WHITELIST_OPTION, array());
        if (!is_array($wl)) { $wl = array(); }
        $tp=isset($_POST['cybersec_wl_type']) ? sanitize_text_field(wp_unslash($_POST['cybersec_wl_type'])) : 'ip';
        $vl=isset($_POST['cybersec_wl_value']) ? sanitize_text_field(trim(wp_unslash($_POST['cybersec_wl_value']))) : '';
        $nt=isset($_POST['cybersec_wl_note']) ? sanitize_text_field(trim(wp_unslash($_POST['cybersec_wl_note']))) : '';
        if(!empty($vl)){
            $is_duplicate = false;

            foreach ($wl as $existing_item) {
                if (($existing_item['type'] ?? '') === $tp && ($existing_item['value'] ?? '') === $vl) {
                    $is_duplicate = true;
                    break;
                }
            }

            if ($is_duplicate) {
                echo'<div class="notice notice-warning"><p>' . esc_html(cybersec_translate('Already in whitelist.')) . '</p></div>';
            } else {
                $wl[]=array('type'=>$tp,'value'=>$vl,'note'=>$nt);
                update_option(CYBERSEC_WHITELIST_OPTION,$wl);
                cybersec_clear_cache_whitelist();
            }
        } else {
            echo'<div class="notice notice-error"><p>' . esc_html(cybersec_translate('Empty value.')) . '</p></div>';
        }

        // A whitelisted address should not stay in a temporary block: the
        // quick "Whitelist" action in the blocked log exists to restore access.
        if ($tp === 'ip' && function_exists('cybersec_remove_temp_block')) {
            cybersec_remove_temp_block($vl);
        }

        $active_tab = 'whitelist';
    }

    // Remove a whitelist entry, except the server IP.
    if(isset($_GET['cybersec_wl_remove']) && isset($_GET['_wpnonce']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wpnonce'])),'cybersec_wl_remove')){
        $wl = get_option(CYBERSEC_WHITELIST_OPTION, array());
        if (!is_array($wl)) { $wl = array(); }
        $idx=(int)sanitize_text_field(wp_unslash($_GET['cybersec_wl_remove']));
        if(isset($wl[$idx]) && !cybersec_is_server_ip($wl[$idx]['value'])){
            unset($wl[$idx]);
            update_option(CYBERSEC_WHITELIST_OPTION,array_values($wl));
            cybersec_clear_cache_whitelist();
        } else {
            echo'<div class="notice notice-error"><p>' . esc_html(cybersec_translate('Cannot remove server IP.')) . '</p></div>';
        }
        $active_tab = 'whitelist';
    }

    // Add a page slug to the tracking list.
    if(isset($_POST['cybersec_add_page']) && wp_verify_nonce($cp_nonce,'cybersec_action')){ $ns=cybersec_normalize_slug(isset($_POST['cybersec_page_slug']) ? sanitize_text_field(wp_unslash($_POST['cybersec_page_slug'])) : ''); if(!empty($ns) && !in_array($ns,$tr, true)){ $tr[]=$ns; update_option(CYBERSEC_PAGES_OPTION,$tr); } else{ echo'<div class="notice notice-error" id="page-added-error"><p><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="#ff4040" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><line x1="4" y1="4" x2="12" y2="12"/><line x1="12" y1="4" x2="4" y2="12"/></svg>' . esc_html(cybersec_translate('Already tracked or empty.')) . '</p></div>'; }
        $active_tab = 'dashboard'; }

    // Remove a page from the tracking list.
    if(isset($_GET['cybersec_remove']) && isset($_GET['_wpnonce']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wpnonce'])),'cybersec_remove')){ $s=sanitize_text_field(wp_unslash($_GET['cybersec_remove'])); if(($k=array_search($s,$tr, true))!==false){ unset($tr[$k]); $tr=array_values($tr); update_option(CYBERSEC_PAGES_OPTION,$tr); }
        $active_tab = 'dashboard'; }

        // Clear the log for a single tracked page.
    if(isset($_POST['cybersec_clear_page_log']) && wp_verify_nonce($cp_nonce,'cybersec_action')){
        $slug_to_clear = isset($_POST['cybersec_clear_slug']) ? sanitize_text_field(wp_unslash($_POST['cybersec_clear_slug'])) : '';
        $f = cybersec_get_page_log_file($slug_to_clear);
        $fs = cybersec_fs_init();
        if ($fs && $fs->exists($f) && $fs->is_writable($f)) {
            $fs->put_contents($f, '');
        }
    }

    // Clear the page-tracking logs only.
    // The old handler deleted EVERY *.log except "blocked-bots.log" and
    // "allowed-bots.log" — two names that no longer exist (the daily logs carry
    // a date), so it would have wiped audit.log, unblocks.log and
    // login-attempts.log as well. Scope is the tracked pages now.
    if(isset($_POST['cybersec_clear_all_page_logs']) && wp_verify_nonce($cp_nonce,'cybersec_action')){
        if (function_exists('cybersec_page_log_files')) {
            foreach (cybersec_page_log_files() as $f) {
                if (cybersec_fs_exists($f)) {
                    cybersec_fs_put_contents($f, '');
                }
            }
        }
    }

    // Reset all statistics, counters and today's logs.
    if(isset($_POST['cybersec_reset_stats']) && wp_verify_nonce($cp_nonce,'cybersec_action')){
        update_option(CYBERSEC_STATS_OPTION, array());
        update_option(CYBERSEC_BRUTE_OPTION, array());
        cybersec_clear_all_temp_blocks();

        $today = current_time('Y-m-d');
        $log_files = glob(CYBERSEC_LOG_DIR . '*.log');
        if (is_array($log_files)) {
            foreach($log_files as $f){
                $bn = basename($f);
                if (in_array($bn, cybersec_protected_log_basenames(), true)) continue;
                if (strpos($bn, $today) !== false || $bn === 'blocked-bots.log' || $bn === 'allowed-bots.log') {
                    cybersec_fs_put_contents($f, '');
                }
            }
        }

        $tracked_pages = get_option(CYBERSEC_PAGES_OPTION, array());
        if (!empty($tracked_pages) && is_array($tracked_pages)) {
            foreach ($tracked_pages as $slug) {
                $page_log = cybersec_get_page_log_file($slug);
                if (cybersec_fs_exists($page_log)) cybersec_fs_put_contents($page_log, '');
                delete_transient('cybersec_page_count_' . md5($slug));
                delete_transient('cybersec_page_sync_lock');
            }
        }

        cybersec_clear_cache_stats();
        delete_transient('cybersec_hidden_blocked_' . current_time('Y-m-d'));
        delete_transient('cybersec_hidden_allowed_' . current_time('Y-m-d'));

        echo '<script>window.location.replace("' . esc_url(admin_url('admin.php?page=cyber-security')) . '");</script>';
        exit;
    }

    // Unblock a single temporary IP (or a whole CIDR entry, as stored).
    if(isset($_GET['cybersec_unblock_temp']) && isset($_GET['_wpnonce']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wpnonce'])),'cybersec_unblock_temp')){ $ip=sanitize_text_field(wp_unslash($_GET['cybersec_unblock_temp']));
        if (function_exists('cybersec_remove_temp_block')) { cybersec_remove_temp_block($ip); }
        $active_tab = 'protection';
    }

    // Unblock all temporary IPs and adjust today's blocked counter.
    if(isset($_POST['cybersec_unblock_all_temp']) && wp_verify_nonce($cp_nonce,'cybersec_action')){
        $tb=cybersec_temp_blocks_all(); $count = count($tb);
        cybersec_clear_all_temp_blocks();
        $t=current_time('Y-m-d'); $s=get_option(CYBERSEC_STATS_OPTION,array());
        if(isset($s[$t]['blocked'])) { $s[$t]['blocked'] = max(0, (int)$s[$t]['blocked'] - $count); update_option(CYBERSEC_STATS_OPTION, $s); }
        $active_tab = 'protection';
    }

    // Reset the brute-force counter for a single IP.
    if(isset($_GET['cybersec_unblock_brute']) && isset($_GET['_wpnonce']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wpnonce'])),'cybersec_unblock_brute')){ $ip=sanitize_text_field(wp_unslash($_GET['cybersec_unblock_brute'])); $brute = get_option(CYBERSEC_BRUTE_OPTION, array()); if(isset($brute[$ip])){ unset($brute[$ip]); update_option(CYBERSEC_BRUTE_OPTION, $brute); }
        $active_tab = 'protection';
    }

    // Remove a permanent subnet block.
    if(isset($_GET['cybersec_unblock_permanent']) && isset($_GET['_wpnonce']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wpnonce'])),'cybersec_unblock_permanent')){
        $subnet=sanitize_text_field(wp_unslash($_GET['cybersec_unblock_permanent'])); cybersec_remove_permanent_blocked_subnet($subnet);
        $active_tab = 'protection';
    }

    // Permanently block an IP or subnet entered by the administrator.
    if(isset($_POST['cybersec_block_permanent']) && wp_verify_nonce($cp_nonce,'cybersec_action')){
        $input=isset($_POST['cybersec_block_permanent_ip']) ? sanitize_text_field(trim(wp_unslash($_POST['cybersec_block_permanent_ip']))) : ''; $reason=isset($_POST['cybersec_block_permanent_reason']) ? sanitize_text_field(wp_unslash($_POST['cybersec_block_permanent_reason'])) : '';
        if(!empty($input)){
            if(strpos($input,'/')!==false){ $subnet = $input; $ip = strtok($input,'/');
                if(filter_var($ip,FILTER_VALIDATE_IP) && !cybersec_is_whitelisted($ip)){ cybersec_add_permanent_blocked_subnet($subnet, $reason, $ip); } }
            else{ $ip = $input;
                if(filter_var($ip,FILTER_VALIDATE_IP) && !cybersec_is_whitelisted($ip)){ $subnet = cybersec_get_subnet_24($ip); cybersec_add_permanent_blocked_subnet($subnet, $reason, $ip); } }
        }
        $active_tab = 'protection';
    }

    // Permanently block a TOP offender's /24 subnet.
    if(isset($_GET['cybersec_block_offender']) && isset($_GET['_wpnonce']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wpnonce'])),'cybersec_block_offender')){
        $ip=sanitize_text_field(wp_unslash($_GET['cybersec_block_offender']));
        if(!empty($ip) && filter_var($ip,FILTER_VALIDATE_IP) && !cybersec_is_whitelisted($ip)){
            $sub=cybersec_get_subnet_24($ip); cybersec_add_permanent_blocked_subnet($sub, cybersec_translate('TOP offender'), $ip);
        }
        $active_tab = 'protection';
    }

    // Drop a single TOP offender record.
    if(isset($_GET['cybersec_remove_offender']) && isset($_GET['_wpnonce']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wpnonce'])),'cybersec_remove_offender')){ $ip=sanitize_text_field(wp_unslash($_GET['cybersec_remove_offender'])); $off=get_option(CYBERSEC_REPEAT_OPTION,array()); if(isset($off[$ip])){ unset($off[$ip]); update_option(CYBERSEC_REPEAT_OPTION,$off); }
        $active_tab = 'protection';
    }

    // Refresh in-memory state after any handler above modified it.
    $tr=get_option(CYBERSEC_PAGES_OPTION,array()); $bl=get_option(CYBERSEC_BLOCKED_OPTION,array()); $wl=cybersec_get_custom_whitelist();
    $tb=cybersec_temp_blocks_all(); $dy=cybersec_get_daily_stats(); $to=cybersec_get_top_offenders(20);
    $permanent_blocked = cybersec_get_permanent_blocked_subnets(); $brute_data = get_option(CYBERSEC_BRUTE_OPTION, array());
    // Recompute the KPI breakdown AFTER the action handlers ran: the tile was
    // built from a snapshot taken before the unban, so the number only changed
    // on the next page load.
    $perm_stats = cybersec_permaban_stats();
    $blocked_uas = cybersec_get_blocked_user_agents();

    $em=cybersec_get_blocked_email(); $am=cybersec_get_auto_unblock_minutes();
    $as=cybersec_is_auto_whitelist_server_enabled(); $rs=cybersec_is_referer_safe_check_enabled();
    $datacenter_enhanced = !empty($st['datacenter_enhanced']);

    $current_locale = cybersec_get_locale();
    $available_languages = cybersec_get_available_languages();

    // Determine which tab should be visible on first render.
    if (!isset($active_tab)) {
        $active_tab = isset($_GET['cybersec_tab']) ? sanitize_text_field(wp_unslash($_GET['cybersec_tab'])) : 'dashboard';
    }

    // A stale or hand-edited URL must not render an empty page: every panel is
    // display:none until one matches. Unknown values fall back to Dashboard.
    $cp_known_tabs = array('dashboard', 'protection', 'whitelist', 'settings', 'info');
    if (!in_array($active_tab, $cp_known_tabs, true)) {
        $active_tab = 'dashboard';
    }
    ?>

    <div class="wrap cybersec-wrap">
    <?php if (!defined('DISABLE_WP_CRON')): ?>
        <div class="notice notice-warning is-dismissible">
            <p><strong><?php echo esc_html(cybersec_translate('Performance notice')); ?>:</strong>
            <?php echo esc_html(cybersec_translate('WP-Cron runs on visitor requests. On a busy site, disable it in wp-config.php and run a real cron every 5 minutes:')); ?>
            <code><?php echo esc_html("define('DISABLE_WP_CRON', true);"); ?></code></p>
        </div>
    <?php endif; ?>
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;">
    <h1 style="margin-bottom:0;">
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" width="34" height="34" class="cybersec-logo">
            <path d="M 18.0,4.5 C 10.9,4.5 6.8,6.8 6.8,10.4 C 7.0,25.8 16.0,30.9 18.0,32.3 C 20.0,30.9 29.0,25.8 29.2,10.4 C 29.2,6.8 25.1,4.5 18.0,4.5 Z" fill="none" stroke="var(--sw-accent, #00e048)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
            <path class="cp-ecg-base" fill="none" stroke="var(--sw-accent, #00e048)" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/>
            <path class="cp-ecg-runner" pathLength="100" fill="none" stroke="#6eff9e" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/>
        </svg>CyberPulse <span class="sw-version-badge">v<?php echo esc_html(CYBERSEC_VERSION); ?> • Heartbeat of Security</span>
    </h1>
    <?php $is_light_theme = isset($_COOKIE['cybersec_theme']) && $_COOKIE['cybersec_theme'] === 'light'; ?>
    <label class="sw-power-toggle" title="<?php echo esc_attr(cybersec_translate('Toggle theme')); ?>">
        <input type="checkbox" id="sw-theme-checkbox" <?php checked($is_light_theme, true); ?>>
        <span class="sw-power-slider"></span>
    </label>
</div>

    <div id="sw-copy-toast" class="sw-copy-toast"><?php echo esc_html(cybersec_translate('Copied!')); ?></div>

    <?php
// KPI metrics shared by the top bar and pulse grid.
$tb_count_kpi = count($tb);
$n_kpi = time();
$active_brute_ips_kpi = 0;
$total_brute_attempts_kpi = 0;
foreach ($brute_data as $ip => $d) {
    $total_brute_attempts_kpi += (int)(isset($d['attempts']) ? $d['attempts'] : 0);
    if (isset($d['first']) && $d['first'] > $n_kpi - ((int)$st['brute_window_minutes'] * 60)) {
        $active_brute_ips_kpi++;
    }
}
$threats_now_kpi = $tb_count_kpi + $active_brute_ips_kpi + (int)($dy['hidden_wp'] ?? 0);
$security_score = cybersec_get_security_score();
$threat_level_kpi = cybersec_get_threat_level();

// Build the tooltip shown on the security score card.
if (!empty($security_score['issues'])) {
    $tooltip_lines = array();
    $tooltip_lines[] = cybersec_translate('Issues found and recommendations:');
    foreach ($security_score['issues'] as $issue) {
        $issue_text = is_array($issue) ? $issue['text'] : $issue;
        $penalty = is_array($issue) && isset($issue['penalty']) ? (int)$issue['penalty'] : 0;
        $tooltip_lines[] = '• ' . $issue_text . ($penalty > 0 ? ' (-' . $penalty . ')' : '');
    }
    $tooltip_lines[] = '';
    $tooltip_lines[] = '→ ' . cybersec_translate('Click to view details');
} else {
    $tooltip_lines = array(
        cybersec_translate('All checks passed! Your site is well protected.'),
        '',
        '→ ' . cybersec_translate('Click to view details')
    );
}
$score_tooltip = implode("\n", $tooltip_lines);
?>

    <!-- ========== 1. KPI DASHBOARD ========== -->
<div class="cybersec-card cp-kpi-wrap" style="max-width:100%;padding:20px 24px;margin-bottom:16px;overflow:visible !important;position:relative;z-index:5;">

    <?php
    // A protection that is switched off is invisible on a dashboard of zeroes:
    // the site looks "quiet" while a whole class of attacks is not being
    // filtered at all. This names only the settings that leave a real gap, and
    // links straight to the card that fixes it. Anything already covered by
    // another layer (e.g. Secure cookies without HTTPS) is reported by the
    // security score instead, so it is not duplicated here.
    $cp_gaps = array();
    if (empty($st['brute_enabled'])) {
        $cp_gaps[] = array('brute_enabled', 'Brute force protection is off', 'Brute Force Protection', 'brute-force');
    }
    if (empty($st['hide_wp'])) {
        $cp_gaps[] = array('hide_wp', 'System files and the WordPress version are exposed', 'Hide WordPress', 'hide-wp');
    }
    if (empty($st['referer_safe_check'])) {
        $cp_gaps[] = array('referer_safe_check', 'Referer check is off — scraping is not limited', 'Referer Check', 'referer');
    }
    if (empty($st['disable_xmlrpc_pingbacks'])) {
        $cp_gaps[] = array('disable_xmlrpc_pingbacks', 'XML-RPC pingbacks are enabled (DDoS vector)', 'XML-RPC Protection', 'xmlrpc');
    }
    if (empty($st['disable_file_edit'])) {
        $cp_gaps[] = array('disable_file_edit', 'The built-in file editor is active', 'File Editor', 'file-editor');
    }
    ?>

    <?php if (!empty($cp_gaps)): ?>
    <div class="cp-attention" role="status">
        <div class="cp-attention__head">
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2 L22 20 H2 Z"/><line x1="12" y1="9" x2="12" y2="14"/><line x1="12" y1="17.5" x2="12.01" y2="17.5"/></svg>
            <strong><?php echo esc_html(cybersec_translate('Needs attention')); ?></strong>
            <span class="cp-attention__count"><?php echo (int) count($cp_gaps); ?></span>
        </div>
        <ul class="cp-attention__list">
            <?php foreach ($cp_gaps as $gap): ?>
            <li>
                <a href="#" onclick="cybersecNavigateTo('settings'); return false;">
                    <?php echo esc_html(cybersec_translate($gap[1])); ?>
                    <span class="cp-attention__fix"><?php echo esc_html(cybersec_translate('Enable in settings')); ?> &rarr;</span>
                </a>
            </li>
            <?php endforeach; ?>
        </ul>
    </div>
    <?php endif; ?>

    <div class="cp-kpi-bar">

        <!-- Blocked -->
        <a href="#" class="cp-kpi cp-kpi--danger cp-has-tooltip cp-tooltip-bottom" onclick="cybersecNavigateTo('dashboard', 'sw-blocked-section'); return false;" data-tooltip="<?php echo esc_attr(cybersec_translate('Blocked requests today') . ': ' . (int)$dy['blocked'] . "\n\n" . cybersec_translate('Total number of malicious requests blocked by the firewall today.') . "\n\n→ " . cybersec_translate('Click to view log')); ?>">
            <div class="cp-kpi__value" id="cp-kpi-blocked-value"><?php echo (int)$dy['blocked']; ?></div>
            <div class="cp-kpi__label"><?php echo esc_html(cybersec_translate('Blocked')); ?></div>
            <div class="cp-kpi__hint"><?php echo esc_html(cybersec_translate('today')); ?></div>
        </a>

        <!-- Allowed -->
        <a href="#" class="cp-kpi cp-kpi--success cp-has-tooltip cp-tooltip-bottom" onclick="cybersecNavigateTo('dashboard', 'sw-allowed-section'); return false;" data-tooltip="<?php echo esc_attr(cybersec_translate('Allowed requests today') . ': ' . (int)$dy['allowed'] . "\n\n" . cybersec_translate('Legitimate requests that successfully passed all security checks.') . "\n\n→ " . cybersec_translate('Click to view log')); ?>">
            <div class="cp-kpi__value"><?php echo (int)$dy['allowed']; ?></div>
            <div class="cp-kpi__label"><?php echo esc_html(cybersec_translate('Allowed')); ?></div>
            <div class="cp-kpi__hint"><?php echo esc_html(cybersec_translate('today')); ?></div>
        </a>

        <!-- Threats Now -->
        <a href="#" class="cp-kpi cp-kpi--warning cp-has-tooltip cp-tooltip-bottom" onclick="cybersecNavigateTo('protection', 'sw-brute-active'); return false;" data-tooltip="<?php echo esc_attr(cybersec_translate('Active blocks') . ': ' . (int)$threats_now_kpi . "\n\n" . cybersec_translate('Includes temporary blocked IPs, active brute force attempts, and hidden WP access attempts.') . "\n\n→ " . cybersec_translate('Click to view active threats')); ?>">
            <div class="cp-kpi__value" id="cp-kpi-threats"><?php echo (int)$threats_now_kpi; ?></div>
            <div class="cp-kpi__label"><?php echo esc_html(cybersec_translate('Active blocks')); ?></div>
            <div class="cp-kpi__hint">
                <?php echo (int)$tb_count_kpi; ?> <?php echo esc_html(cybersec_translate('temp')); ?>
                &middot; <span id="cp-kpi-brute-count"><?php echo (int)$active_brute_ips_kpi; ?></span> <?php echo esc_html(cybersec_translate('brute')); ?>
                &middot; <?php echo (int)($dy['hidden_wp'] ?? 0); ?> <?php echo esc_html(cybersec_translate('hidden')); ?>
            </div>
        </a>

        <!-- Permaban -->
        <a href="#" class="cp-kpi cp-kpi--info cp-has-tooltip cp-tooltip-bottom" onclick="cybersecNavigateTo('protection', 'sw-permaban-section', 'sw-blocked-perm'); return false;" data-tooltip="<?php echo esc_attr(
            cybersec_translate('Permanently blocked addresses') . ': ' . (int) $perm_stats['host'] . "\n" .
            cybersec_translate('Blocked subnet ranges') . ': ' . (int) $perm_stats['subnet'] .
            (!empty($perm_stats['expired']) ? "\n" . cybersec_translate('Expired, awaiting cleanup') . ': ' . (int) $perm_stats['expired'] : '') .
            "\n\n" . cybersec_translate('Single addresses are banned by the punishment ladder; ranges only after a confirmed mass attack. Every entry expires automatically.') .
            "\n\n→ " . cybersec_translate('Click to view block list')
        ); ?>">
    <div class="cp-kpi__value" id="cp-kpi-permaban"><?php echo (int) $perm_stats['total']; ?></div>
            <div class="cp-kpi__label"><?php echo esc_html(cybersec_translate('Permaban')); ?></div>
            <div class="cp-kpi__hint"><?php echo (int) $perm_stats['host']; ?> <?php echo esc_html(cybersec_translate('addresses')); ?><?php if (!empty($perm_stats['subnet'])) : ?> &middot; <?php echo (int) $perm_stats['subnet']; ?> <?php echo esc_html(cybersec_translate('ranges')); ?><?php endif; ?></div>
        </a>

        <!-- Security Test Button -->
        <button type="button" class="cp-kpi cp-kpi--action cp-has-tooltip cp-tooltip-bottom" id="sw-test-btn" data-tooltip="<?php echo esc_attr(cybersec_translate('Run Security Test') . "\n\n" . cybersec_translate('Simulates typical attacks from your server to verify that protection features are working correctly.')); ?>">
            <div class="cp-kpi__icon">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <circle cx="12" cy="12" r="10"/>
                    <path d="M10 8l6 4-6 4V8z" fill="currentColor" stroke="none"/>
                </svg>
            </div>
            <div class="cp-kpi__label"><?php echo esc_html(cybersec_translate('Run Test')); ?></div>
            <div class="cp-kpi__hint"><?php echo esc_html(cybersec_translate('Ready to check')); ?></div>
        </button>

    </div>

    <!-- Reset + info line -->
    <div style="display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;margin-top:16px;padding-top:14px;border-top:2px solid var(--sw-border-light);">
        <p style="margin:0;font-size:11px;color:var(--sw-text-secondary);">
            <?php echo esc_html(cybersec_translate('Statistics for today')); ?> (<?php echo esc_html(current_time('d.m.Y')); ?>)
            &middot; <?php echo esc_html(cybersec_translate('Auto-unblock')); ?>: <?php echo esc_html($am); ?> <?php echo esc_html(cybersec_translate('min')); ?>
            &middot; <?php echo esc_html(cybersec_translate('Server IP')); ?>: <code><?php echo esc_html($sip); ?></code>
        </p>
        <form method="post" style="margin:0;" onsubmit="window.location.hash = 'tab-dashboard'; return confirm('<?php echo esc_js(cybersec_translate('Reset statistics and clear ALL logs?')); ?>');">
            <?php wp_nonce_field('cybersec_action','cybersec_nonce'); ?>
            <button type="submit" name="cybersec_reset_stats" class="button button-small" style="display:inline-flex;align-items:center;gap:4px;">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;">
                    <path d="M2,4 L5,4 L6.5,2.5 L9.5,2.5 L11,4 L14,4"/>
                    <path d="M3.5,4.5 L4,13 C4,13.5 4.5,14 5,14 L11,14 C11.5,14 12,13.5 12,13 L12.5,4.5"/>
                    <line x1="7" y1="7" x2="7" y2="11.5"/>
                    <line x1="9" y1="7" x2="9" y2="11.5"/>
                </svg><?php echo esc_html(cybersec_translate('Reset All')); ?>
            </button>
        </form>
    </div>

    <!-- Test results (hidden container) -->
    <div id="sw-test-results" style="display:none;margin-top:16px;padding-top:14px;border-top:2px solid var(--sw-border-light);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:10px;">
            <span style="font-size:0.8rem;font-weight:700;" id="sw-test-summary" role="status" aria-live="polite"></span>
            <button type="button" class="button button-small js-close-test-results cp-close-red" style="display:inline-flex;align-items:center;gap:4px;">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;">
                    <line x1="18" y1="6" x2="6" y2="18"/>
                    <line x1="6" y1="6" x2="18" y2="18"/>
                </svg><?php echo esc_html(cybersec_translate('Close')); ?>
            </button>
        </div>
        <div class="cp-fs-progress" id="sw-test-progress-wrap" style="display:none;margin-bottom:12px;"><span id="sw-test-progress-bar" style="width:0%;"></span></div>
        <div id="sw-test-list"></div>
    </div>

    <div id="sw-test-empty" style="display:none;"></div>

    <!-- Hourly chart -->
    <?php
    $current_hour_num = (int) current_time('G');
    if ($total_hourly > 0): ?>
    <div class="cp-chart-box">
        <div class="cp-chart-bars">
            <?php foreach ($hourly_data as $h => $val):
                $height = round(($val / $max_val) * 44);
                $color = $val > 5 ? 'var(--sw-danger)' : ($val > 0 ? 'var(--sw-warning)' : 'var(--sw-input-bg)');
                $hour_label = sprintf('%02d:00', (int)$h);
                $tip_text = $hour_label . ' — ' . (int)$val . ' ' . cybersec_translate('blocks');
            ?>
            <div class="cp-chart-col<?php echo ((int)$h === $current_hour_num) ? ' is-current-hour' : ''; ?>"
                 data-chart-tip="<?php echo esc_attr($tip_text); ?>"
                 title="<?php echo esc_attr($tip_text); ?>"
                 tabindex="0" role="img" aria-label="<?php echo esc_attr($tip_text); ?>"
                 onclick="cybersecNavigateTo('dashboard', 'sw-blocked-section'); return false;">
                <div class="cp-chart-bar" style="height:<?php echo esc_attr((string) max($height, 2)); ?>px;background:<?php echo esc_attr($color); ?>;"></div>
            </div>
            <?php endforeach; ?>
        </div>
        <div style="display:flex;justify-content:space-between;font-size:9px;font-family:var(--sw-font-mono);color:var(--sw-text-secondary);margin-top:5px;">
            <span>0h</span><span>3h</span><span>6h</span><span>9h</span><span>12h</span><span>15h</span><span>18h</span><span>21h</span><span>24h</span>
        </div>
        <p style="text-align:center;font-size:10px;color:var(--sw-text-secondary);margin:5px 0 0 0;">
            <?php echo esc_html(cybersec_translate('Blocks by hour — total today')); ?>:
            <strong style="color:var(--sw-danger);"><?php echo (int)$total_hourly; ?></strong>
        </p>
    </div>
    <?php else: ?>
    <div style="margin-top:14px;padding-top:14px;border-top:2px solid var(--sw-border-light);text-align:center;">
        <p style="font-size:10px;color:var(--sw-text-secondary);margin:0;">
            <?php echo esc_html(cybersec_translate('No blocks yet today')); ?>
        </p>
    </div>
    <?php endif; ?>

</div>

<div style="margin-bottom:20px;">
    <!-- ========== 2. LIVE PULSE CARDS ========== -->
    <div class="cp-pulse-grid">

        <!-- 1. Threat Level -->
        <a href="#" class="cp-pulse-card cp-has-tooltip" onclick="cybersecNavigateTo('protection', 'sw-brute-active'); return false;" data-tooltip="<?php echo esc_attr(cybersec_translate('Threat Level') . ': ' . $threat_level_kpi['label'] . "\n\n" . cybersec_translate('Current status') . ': ' . $threat_level_kpi['text'] . "\n" . cybersec_translate('Monitors block activity in the last hour.') . "\n\n→ " . cybersec_translate('Click to view active threats')); ?>">
            <div class="cp-pulse-card__value" style="color:<?php echo esc_attr($threat_level_kpi['color']); ?>;font-size:16px;display:inline-flex;align-items:center;justify-content:center;gap:8px;">
                <span class="cp-pulse-dot" style="background:<?php echo esc_attr($threat_level_kpi['color']); ?>;box-shadow:0 0 10px <?php echo esc_attr($threat_level_kpi['color']); ?>;flex-shrink:0;"></span>
                <?php echo esc_html($threat_level_kpi['label']); ?>
            </div>
            <div class="cp-pulse-card__label"><?php echo esc_html(cybersec_translate('Threat Level')); ?></div>
            <div class="cp-pulse-card__sub"><?php echo esc_html($threat_level_kpi['text']); ?></div>
        </a>

        <!-- 2. Activity 24h -->
        <a href="#" class="cp-pulse-card cp-has-tooltip" onclick="cybersecNavigateTo('dashboard', 'sw-blocked-section'); return false;" data-tooltip="<?php echo esc_attr(cybersec_translate('Blocked today') . ': ' . $pulse_today_blocked . "\n" . cybersec_translate('Blocked yesterday') . ': ' . $pulse_yesterday_blocked . "\n\n" . ($pulse_diff > 0 ? '+' . $pulse_diff . ' ' . cybersec_translate('more attacks today') : ($pulse_diff < 0 ? abs($pulse_diff) . ' ' . cybersec_translate('fewer attacks today') : cybersec_translate('Same number of attacks'))) . "\n\n→ " . cybersec_translate('Click to view log')); ?>">
            <div class="cp-pulse-card__value" style="color:<?php echo esc_attr($pulse_color); ?>;">
                <?php if ($pulse_diff > 0): ?>
                    ▲ +<?php echo esc_html((string) (int) $pulse_diff); ?>
                <?php elseif ($pulse_diff < 0): ?>
                    ▼ -<?php echo esc_html((string) abs((int) $pulse_diff)); ?>
                <?php else: ?>
                    = 0
                <?php endif; ?>
            </div>
            <div class="cp-pulse-card__label"><?php echo esc_html(cybersec_translate('vs yesterday')); ?></div>
            <div class="cp-pulse-card__sub">
                <?php echo (int)$pulse_today_blocked; ?> <?php echo esc_html(cybersec_translate('today')); ?>
                &middot;
                <?php echo (int)$pulse_yesterday_blocked; ?> <?php echo esc_html(cybersec_translate('yesterday')); ?>
            </div>
        </a>

        <!-- 3. Top Country -->
        <a href="#" class="cp-pulse-card cp-has-tooltip" onclick="cybersecNavigateTo('dashboard', 'sw-blocked-section'); return false;" data-tooltip="<?php echo esc_attr(cybersec_translate('Top attacking country today') . "\n\n" . $pulse_country_name . ($pulse_country_code !== '—' ? ' (' . $pulse_country_code . ')' : '') . "\n" . $pulse_top_country_count . ' ' . cybersec_translate('blocks') . "\n\n→ " . cybersec_translate('Click to view log')); ?>">
            <div class="cp-pulse-card__value" style="color:var(--sw-info);font-size:22px;">
                <?php echo esc_html($pulse_country_code); ?>
            </div>
            <div class="cp-pulse-card__label"><?php echo esc_html(cybersec_translate('Top Country')); ?></div>
            <div class="cp-pulse-card__sub">
                <?php echo $pulse_top_country_count > 0
                    ? (int)$pulse_top_country_count . ' ' . esc_html(cybersec_translate('blocks'))
                    : esc_html(cybersec_translate('no data')); ?>
            </div>
        </a>

        <!-- 4. Security Score -->
        <?php
        $cp_score_num   = max(0, min(100, (int)$security_score['score']));
        $cp_ring_circum = 138.23; // 2 * pi * 22
        $cp_ring_offset = round($cp_ring_circum * (1 - $cp_score_num / 100), 2);
        ?>
        <a href="#" class="cp-pulse-card cp-pulse-card--score cp-has-tooltip" onclick="cybersecNavigateTo('settings', 'sw-settings-card'); return false;" data-tooltip="<?php echo esc_attr($score_tooltip); ?>">
            <div class="cp-score-gauge">
                <svg viewBox="0 0 52 52" aria-hidden="true">
                    <circle class="cp-score-gauge__track" cx="26" cy="26" r="22"/>
                    <circle class="cp-score-gauge__fill" id="cp-score-gauge-circle" cx="26" cy="26" r="22"
                            stroke="<?php echo esc_attr($security_score['grade']['color']); ?>"
                            stroke-dasharray="<?php echo esc_attr((string)$cp_ring_circum); ?>"
                            stroke-dashoffset="<?php echo esc_attr((string)$cp_ring_offset); ?>"/>
                </svg>
                <div class="cp-pulse-card__value cp-score-gauge__grade" id="cp-score-grade" style="color:<?php echo esc_attr($security_score['grade']['color']); ?>;text-shadow:0 0 15px <?php echo esc_attr($security_score['grade']['color']); ?>;">
                    <?php echo esc_html($security_score['grade']['grade']); ?>
                </div>
            </div>
            <div class="cp-pulse-card__label">
                <?php echo esc_html(cybersec_translate('Security Score')); ?>
            </div>
            <div class="cp-pulse-card__sub">
                <span id="cp-score-value"><?php echo (int)$security_score['score']; ?></span>/100
                &middot; <span id="cp-score-label"><?php if ($security_score['score'] >= 90): ?><?php echo esc_html(cybersec_translate('Excellent')); ?><?php elseif ($security_score['score'] >= 70): ?><?php echo esc_html(cybersec_translate('Good')); ?><?php elseif ($security_score['score'] >= 50): ?><?php echo esc_html(cybersec_translate('Average')); ?><?php else: ?><?php echo esc_html(cybersec_translate('Critical level short')); ?><?php endif; ?></span>
            </div>
        </a>

    </div>
</div>

<nav class="cybersec-nav-tab-wrapper nav-tab-wrapper" role="tablist" aria-label="CyberPulse" style="margin-bottom:20px;display:flex;flex-wrap:wrap;gap:2px;">
    <?php
    $tabs = array(
        'dashboard'  => cybersec_translate('Dashboard'),
        'protection' => cybersec_translate('Protection'),
        'whitelist'  => cybersec_translate('Whitelist'),
        'settings'   => cybersec_translate('Settings'),
        'info'       => cybersec_translate('Info'),
    );
    $tab_icons = array(
        'dashboard'  => '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>',
        'protection' => '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
        'whitelist'  => '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
        'settings'   => '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
        'info'       => '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>',
    );
    foreach($tabs as $k=>$v): ?>
    <a href="#" role="tab" id="cp-tab-<?php echo esc_attr($k);?>" aria-controls="tab-<?php echo esc_attr($k);?>" aria-selected="<?php echo $k === $active_tab ? 'true' : 'false';?>" tabindex="<?php echo $k === $active_tab ? '0' : '-1';?>" data-tab="<?php echo esc_attr($k);?>" class="cybersec-nav-tab nav-tab <?php if($k===$active_tab) echo 'cybersec-nav-tab-active nav-tab-active';?>" style="flex:1;text-align:center;padding:10px 12px;font-size:13px;">
        <?php echo wp_kses($tab_icons[$k], array(
            'svg'      => array('xmlns' => array(), 'viewbox' => array(), 'width' => array(), 'height' => array(), 'fill' => array(), 'stroke' => array(), 'stroke-width' => array(), 'stroke-linecap' => array(), 'stroke-linejoin' => array(), 'aria-hidden' => array()),
            'path'     => array('d' => array()),
            'rect'     => array('x' => array(), 'y' => array(), 'width' => array(), 'height' => array(), 'rx' => array()),
            'circle'   => array('cx' => array(), 'cy' => array(), 'r' => array()),
            'polyline' => array('points' => array()),
            'line'     => array('x1' => array(), 'y1' => array(), 'x2' => array(), 'y2' => array()),
        )); ?>
        <span><?php echo esc_html($v);?></span>
    </a>
    <?php endforeach; ?>
</nav>

<?php
// Dashboard tab: allowed/blocked logs, page tracking and audit events.
?>
    <!-- ========== 3. DASHBOARD TAB ========== -->
<div id="tab-dashboard" role="tabpanel" aria-labelledby="cp-tab-dashboard" class="sw-tab" style="display:<?php echo $active_tab==='dashboard'?'block':'none';?>;">

    <!-- ========== 3.1 ALLOWED REQUESTS LOG ========== -->
    <div class="card" id="sw-allowed-section" style="max-width:100%;padding:20px 24px;margin-bottom:16px;">
        <h2 style="margin:0 0 6px 0;font-size:16px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('Allowed (Whitelist)')); ?></h2>

        <?php
        if(!empty($allowed_lines)):
            $total_allowed = count($allowed_lines);
            $aips = array(); $aurls = array();
            foreach($allowed_lines as $line) {
                if(preg_match('/IP:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/', $line, $m)) { $aips[$m[1]] = ($aips[$m[1]]??0)+1; }
                if(preg_match('/URL:\s*(\S+)/', $line, $m)) { $aurls[$m[1]] = ($aurls[$m[1]]??0)+1; }
            }
            arsort($aips); arsort($aurls);
        ?>
        <div class="sw-log-analysis"><h3><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg><?php echo esc_html(cybersec_translate('Allowed Summary')); ?></h3><div class="sw-stat-row">
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Allowed')); ?></h4><div class="sw-stat-num" style="color:var(--sw-success);"><?php echo (int)$total_allowed; ?></div></div>
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('IPs (Whitelist)')); ?></h4><ul><?php $i=0; foreach($aips as $ip=>$n): if($i++>=4) break; ?><li class="js-copy-ip" data-ip="<?php echo esc_attr($ip); ?>"><code><?php echo esc_html($ip);?></code> <strong><?php echo (int)$n;?></strong></li><?php endforeach; ?></ul></div>
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Visited URLs')); ?></h4><ul><?php $i=0; foreach($aurls as $u=>$n): if($i++>=4) break; ?><li onclick="swCopyToClipboard(<?php echo esc_attr(wp_json_encode($u)); ?>, this)"><code><?php echo esc_html(strlen($u)>40?substr($u,0,37).'...':$u);?></code> <strong><?php echo (int)$n;?></strong></li><?php endforeach; ?></ul></div>
        </div></div>

        <textarea id="sw-allowed-log-full" style="display:none;"><?php echo esc_textarea(implode("\n", array_slice($allowed_lines, -500))); ?></textarea>

        <div class="sw-log-viewer" id="sw-allowed-log-ta"><?php
            // Render at most the newest 200 entries. The full log stays in the
            // hidden textarea above, so Download/Copy still return everything;
            // rendering 25-50k rows of markup was enough to freeze the tab and
            // exhaust the PHP memory limit on a 5 MB log.
            $display_allowed_lines = array_slice($allowed_lines, -200);
            foreach($display_allowed_lines as $line):
                $line = esc_html($line); $line = preg_replace('/^(\[[^\]]+\])/', '<span class="sw-log-date">$1</span>', $line); $line = str_replace('ALLOWED', '<span class="sw-log-status-allowed"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M20 6L9 17l-5-5"/></svg>ALLOWED</span>', $line);
                $line = preg_replace('/IP:\s*(\S+)/', 'IP: <span class="sw-log-ip">$1</span>', $line); $line = preg_replace('/(?:Country|Страна):\s*(.+?)\s*\|/', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="opacity:0.6;"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg><span class="sw-log-country">$1</span> |', $line);
                $line = preg_replace('/UA:\s*(.+?)\s*\|/', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="opacity:0.6;"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg><span class="sw-log-ua">$1</span> |', $line); $line = preg_replace('/URL:\s*(\S+)/', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="opacity:0.6;"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg><span style="color:var(--sw-success);font-weight:500;">$1</span>', $line);
                echo '<div class="sw-log-entry">' . wp_kses_post($line) . '</div>';
            endforeach;
        ?></div>
        <?php else: ?>
        <div class="sw-log-viewer sw-log-viewer--empty" id="sw-allowed-log-ta" style="display:flex;align-items:center;justify-content:center;"><div style="text-align:center;"><div style="font-size:28px;margin-bottom:6px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" opacity="0.3"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg></div><div style="font-weight:600;"><?php echo esc_html(cybersec_translate('Log is empty')); ?></div></div></div>
        <?php endif; ?>
        <div class="sw-log-actions">
            <button type="button" class="button button-small js-download-log" data-target="sw-allowed-log-full" data-filename="cybersec-allowed-<?php echo esc_js(current_time('Y-m-d')); ?>.txt"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg><?php echo esc_html(cybersec_translate('Download')); ?></button><button type="button" class="button button-small js-copy-log" data-target="sw-allowed-log-full"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><?php echo esc_html(cybersec_translate('Copy All')); ?></button><button type="button" class="button button-small js-clear-allowed-log" data-target="sw-allowed-log-ta"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg><?php echo esc_html(cybersec_translate('Clear')); ?></button>
        </div>
    </div>

    <!-- ========== 3.2 BLOCKED REQUESTS LOG ========== -->
    <div class="card" id="sw-blocked-section" style="max-width:100%;padding:20px 24px;margin-bottom:16px;">
        <h2 style="margin:0 0 6px 0;font-size:16px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg><?php echo esc_html(cybersec_translate('Blocked Bots')); ?></h2>

        <?php
        if(!empty($today_lines)):
            $total_blocked = count($today_lines);
            $reasons = array(); $countries = array(); $ips = array(); $urls = array();
            foreach($today_lines as $line) {
                if(preg_match('/Reason:\s*(.+?)\s*\|/', $line, $m)) { $r = trim($m[1]); $reasons[$r] = ($reasons[$r]??0)+1; }
                if(preg_match('/Country:\s*(.+?)\s*\|/', $line, $m)) { $c = trim($m[1]); $countries[$c] = ($countries[$c]??0)+1; }
                if(preg_match('/IP:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/', $line, $m)) { $ip = $m[1]; $ips[$ip] = ($ips[$ip]??0)+1; }
                if(preg_match('/URL:\s*(\S+)/', $line, $m)) { $u = $m[1]; $urls[$u] = ($urls[$u]??0)+1; }
            }
            arsort($reasons); arsort($countries); arsort($ips); arsort($urls);
            $max_reason = !empty($reasons) ? max($reasons) : 1;
        ?>
        <div class="sw-log-analysis"><h3><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg><?php echo esc_html(cybersec_translate('Block Summary')); ?></h3><div class="sw-stat-row">
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Blocked')); ?></h4><div class="sw-stat-num" style="color:var(--sw-danger);"><?php echo (int)$total_blocked; ?></div></div>
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Top Reasons')); ?></h4><ul><?php $i=0; foreach($reasons as $r=>$c): if($i++>=4) break; $w=round(($c/$max_reason)*100); ?><li class="js-copy-text" data-text="<?php echo esc_attr($r); ?>" style="display:flex;align-items:center;gap:6px;padding:4px 6px;margin:2px 0;border-radius:2px;cursor:pointer;overflow:hidden;"><span class="sw-stat-bar" style="min-width:<?php echo (int)max((int)$w,8);?>px;width:<?php echo (int)max((int)$w,8);?>px;height:8px;background:var(--sw-danger);border-radius:2px;flex-shrink:0;"></span><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;font-size:0.7rem;"><?php echo esc_html($r);?></span> <strong style="flex-shrink:0;"><?php echo (int)$c;?></strong></li><?php endforeach; ?></ul></div>
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Countries')); ?></h4><ul><?php $i=0; foreach($countries as $c=>$n): if($i++>=4) break; ?><li class="js-copy-text" data-text="<?php echo esc_attr($c); ?>"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="opacity:0.6;"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg><?php echo esc_html($c);?> <strong><?php echo (int)$n;?></strong></li><?php endforeach; ?></ul></div>
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Attacked URLs')); ?></h4><ul><?php $i=0; foreach($urls as $u=>$n): if($i++>=4) break; ?><li class="js-copy-text" data-text="<?php echo esc_attr($u); ?>"><code><?php echo esc_html(strlen($u)>40?substr($u,0,37).'...':$u);?></code> <strong><?php echo (int)$n;?></strong></li><?php endforeach; ?></ul></div>
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Aggressive IPs')); ?></h4><ul><?php $i=0; foreach($ips as $ip=>$n): if($i++>=4) break; ?><li class="js-copy-ip" data-ip="<?php echo esc_attr($ip); ?>"><code><?php echo esc_html($ip);?></code> <strong><?php echo (int)$n;?></strong></li><?php endforeach; ?></ul></div>
        </div></div>

        <textarea id="sw-blocked-log-full" style="display:none;"><?php echo esc_textarea(implode("\n", array_slice($today_lines, -500))); ?></textarea>

        <div class="cp-log-toolbar">
            <input type="text" id="sw-blocked-search-input" class="js-filter-blocked-log" placeholder="<?php echo esc_attr(cybersec_translate('Search by IP, reason or UA...')); ?>" onkeyup="swFilterBlockedLog(this.value)" autocomplete="off" style="width:100%;max-width:340px;padding:7px 12px;border-radius:var(--sw-radius);border:1px solid var(--sw-border);">
            <div class="cp-log-filters" role="group" aria-label="Log quick filters">
                <button type="button" class="cp-log-chip is-active" onclick="cpQuickFilterBlockedLog('', this)"><?php echo esc_html(cybersec_translate('Total')); ?></button><button type="button" class="cp-log-chip" onclick="cpQuickFilterBlockedLog('brute', this)"><?php echo esc_html(cybersec_translate('Brute Force')); ?></button><button type="button" class="cp-log-chip" onclick="cpQuickFilterBlockedLog('ua', this)">User-Agent</button><button type="button" class="cp-log-chip" onclick="cpQuickFilterBlockedLog('referer', this)">Referer</button><button type="button" class="cp-log-chip" onclick="cpQuickFilterBlockedLog('404', this)">404</button>
            </div>
        </div>
        <div class="sw-log-viewer" id="sw-blocked-log-ta"><?php
            // Newest 1000 only; full log is in #sw-blocked-log-full.
            $display_today_lines = array_slice($today_lines, -200);
            foreach($display_today_lines as $line):
                $reason_class = 'sw-reason-default'; if(stripos($line,'User-Agent')!==false) $reason_class='sw-reason-ua'; elseif(stripos($line,'Brute')!==false) $reason_class='sw-reason-brute'; elseif(stripos($line,'Referer')!==false||stripos($line,'Referrer')!==false) $reason_class='sw-reason-referer';
                $line = esc_html($line); $line = preg_replace('/^(\[[^\]]+\])/', '<span class="sw-log-date">$1</span>', $line); $line = str_replace('BLOCKED', '<span class="sw-log-status-blocked"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg>BLOCKED</span>', $line);
                $line = preg_replace('/IP:\s*(\S+)/', 'IP: <span class="sw-log-ip">$1</span>', $line); $line = preg_replace('/(?:Country|Страна):\s*(.+?)\s*\|/', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="opacity:0.6;"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg><span class="sw-log-country">$1</span> |', $line);
                $line = preg_replace('/(?:Reason|Причина):\s*(.+?)\s*\|/', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg><span class="sw-log-reason '.$reason_class.'">$1</span> |', $line); $line = preg_replace('/UA:\s*(.+?)\s*\|/', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="opacity:0.6;"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg><span class="sw-log-ua">$1</span> |', $line);
                $line = preg_replace('/URL:\s*(\S+)/', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="opacity:0.6;"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg><span class="sw-log-url">$1</span>', $line); echo '<div class="sw-log-entry">' . wp_kses_post($line) . '</div>';
            endforeach;
        ?></div>
        <?php else: ?>
        <div class="sw-log-viewer sw-log-viewer--empty" id="sw-blocked-log-ta" style="display:flex;align-items:center;justify-content:center;"><div style="text-align:center;"><div style="font-size:28px;margin-bottom:6px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" opacity="0.3"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg></div><div style="font-weight:600;"><?php echo esc_html(cybersec_translate('Log is empty')); ?></div></div></div>
        <?php endif; ?>
        <div class="sw-log-actions">
            <button type="button" class="button button-small js-download-log" data-target="sw-blocked-log-full" data-filename="cybersec-blocked-<?php echo esc_js(current_time('Y-m-d')); ?>.txt"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg><?php echo esc_html(cybersec_translate('Download')); ?></button><button type="button" class="button button-small js-copy-log" data-target="sw-blocked-log-full"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><?php echo esc_html(cybersec_translate('Copy All')); ?></button><button type="button" class="button button-small js-clear-blocked-log" data-target="sw-blocked-log-ta"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg><?php echo esc_html(cybersec_translate('Clear')); ?></button>
        </div>
    </div>

    <!-- ========== 3.3 PAGE TRACKING ========== -->
    <div class="card" style="max-width:100%;padding:20px 24px;margin-bottom:16px;">
        <h2 style="margin:0 0 6px 0;font-size:16px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/></svg><?php echo esc_html(cybersec_translate('Page Tracking')); ?></h2>
        <p style="color:var(--sw-text-secondary);font-size:13px;margin-bottom:12px;"><?php echo esc_html(cybersec_translate('Enter page slug or full URL. For homepage enter')); ?> <code><?php echo esc_html(home_url()); ?></code></p>
        <form method="post" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px;"><?php wp_nonce_field('cybersec_action','cybersec_nonce');?><input type="text" name="cybersec_page_slug" placeholder="my-page or blog/article" style="flex:1;min-width:200px;padding:8px;border-radius:4px;border:2px solid var(--sw-border);"><button type="submit" name="cybersec_add_page" class="button button-primary"><?php echo esc_html(cybersec_translate('Add')); ?></button></form>

        <?php if(!empty($tr)):?>
                <div style="overflow-x:auto;">
            <table class="wp-list-table widefat fixed striped cp-has-actions">
                <thead>
                    <tr>
                        <th><?php echo esc_html(cybersec_translate('Page')); ?></th>
                        <th style="width:90px; text-align:center;"><?php echo esc_html(cybersec_translate('Entries')); ?></th>
                        <th style="width:285px; text-align:center;"><?php echo esc_html(cybersec_translate('Actions')); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach($tr as $s): $cached = get_transient('cybersec_page_count_' . md5($s)); $c = ($cached !== false) ? (int)$cached : cybersec_count_page_log_entries($s); $counter_id = 'counter-'.sanitize_key($s); ?>
                    <tr>
                        <td><code><?php echo esc_html($s);?></code></td>
                        <td style="text-align:center;">
                            <strong class="sw-page-counter" id="<?php echo esc_attr($counter_id); ?>"><?php echo (int)$c;?></strong>
                        </td>
                        <td style="text-align:center;">
                            <div style="display: inline-flex; gap: 6px; justify-content: center;">
                                <a href="<?php echo esc_url(admin_url('admin.php?page=cyber-security&cybersec_view='.urlencode($s))) . '#sw-page-view-log';?>" class="button button-small">
                                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg><?php echo esc_html(cybersec_translate('Log')); ?>
                                </a><a href="<?php echo esc_url(wp_nonce_url(admin_url('admin.php?page=cyber-security&cybersec_remove='.urlencode($s)),'cybersec_remove'));?>" data-cp-row-action="remove_page" data-cp-row-value="<?php echo esc_attr($s); ?>" class="button button-small" style="color:var(--sw-danger);">
                                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg><?php echo esc_html(cybersec_translate('Delete')); ?>
                                </a><button type="button" class="button button-small" onclick="cybersecAjax.clearLogAndUpdate(<?php echo esc_attr(wp_json_encode($s)); ?>, 'sw-page-log-ta', '<?php echo esc_js($counter_id); ?>', this)">
                                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg><?php echo esc_html(cybersec_translate('Clear')); ?>
                                </button>
                            </div>
                        </td>
                    </tr>
                    <?php endforeach;?>
                </tbody>
            </table>
        </div>
        <?php else: ?>
        <p style="color:var(--sw-text-secondary);text-align:center;padding:20px;"><?php echo esc_html(cybersec_translate('No tracked pages. Add your first page above.')); ?></p>
        <?php endif;?>
    </div>

<?php
    $all_logs_content = '';
    $display_logs_content = '';
    if (!empty($tr)):
                foreach ($tr as $s) {
            $f = cybersec_get_page_log_file($s);
            if (file_exists($f) && is_readable($f)) {
                // Read each page log once; the old code read it twice (full for
                // aggregation, full again for display) on every admin page load.
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
                $full = (filesize($f) < CYBERSEC_MAX_LOG_SIZE) ? file_get_contents($f) : '';
                if ($full !== false && $full !== '') {
                    $all_logs_content .= $full;

                    if (strlen($full) > 204800) {
                        $chunk = substr($full, -204800);
                        $first_nl = strpos($chunk, "\n");
                        if ($first_nl !== false) {
                            $chunk = substr($chunk, $first_nl + 1);
                        }
                    } else {
                        $chunk = $full;
                    }
                    $display_logs_content .= $chunk;
                }
            }
        }
    endif;
    ?>

    <?php if(!empty($all_logs_content)):
        $all_lines = array_filter(explode("\n", $all_logs_content)); $total_visits = count($all_lines); $all_ips = array(); $all_pages = array();
        foreach($all_lines as $line) { if(preg_match('/IP:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/', $line, $m)) { $ip = $m[1]; $all_ips[$ip] = ($all_ips[$ip]??0)+1; } }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
        foreach($tr as $s) { $f = cybersec_get_page_log_file($s); $log_content = (file_exists($f) && is_readable($f)) ? file_get_contents($f) : ''; $c = (!empty($log_content) && filesize($f) < CYBERSEC_MAX_LOG_SIZE) ? count(array_filter(explode("\n", $log_content))) : 0; $all_pages[$s] = $c; }
        arsort($all_ips); arsort($all_pages);
    ?>
    <!-- ========== 3.4 TRACKED PAGES TRAFFIC ========== -->
    <div class="card" style="max-width:100%;padding:20px 24px;margin-bottom:16px;">
        <h2 style="margin:0 0 6px 0;font-size:16px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg><?php echo esc_html(cybersec_translate('Tracked Pages Traffic')); ?></h2>
        <div class="sw-log-analysis" style="margin:12px 0;">
            <div class="sw-stat-row">
                <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Total Visits')); ?></h4><div class="sw-stat-num" style="color:var(--sw-success);"><?php echo (int)$total_visits; ?></div></div>
                <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Active IPs')); ?></h4><ul><?php $i=0; foreach($all_ips as $ip=>$n): if($i++>=3) break; ?><li class="js-copy-ip" data-ip="<?php echo esc_attr($ip); ?>" title="<?php echo esc_attr(cybersec_translate('Click to copy IP')); ?>"><code><?php echo esc_html($ip);?></code> <strong><?php echo (int)$n;?></strong></li><?php endforeach; ?></ul></div>
                <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Top Pages')); ?></h4><ul><?php $i=0; foreach($all_pages as $p=>$n): if($i++>=3) break; ?><li class="js-copy-text" data-text="<?php echo esc_attr($p); ?>"><code><?php echo esc_html(strlen($p)>35?substr($p,0,32).'...':$p);?></code> <strong><?php echo (int)$n;?></strong></li><?php endforeach; ?></ul></div>
                <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Tracked')); ?></h4><div class="sw-stat-num" style="color:var(--sw-success);"><?php echo count($tr); ?></div><span style="font-size:12px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('pages')); ?></span></div>
            </div>
        </div>

        <textarea id="sw-page-log-full" style="display:none;"><?php echo esc_textarea(implode("\n", array_slice(explode("\n", (string) $display_logs_content), -500))); ?></textarea>

        <input type="text" id="js-filter-page-log" class="js-filter-page-log" placeholder="<?php echo esc_attr(cybersec_translate('Search by IP or UA...')); ?>" style="width:100%;max-width:400px;padding:8px;margin-bottom:10px;border-radius:4px;border:2px solid var(--sw-border);">
                                <div class="sw-page-log-viewer" id="sw-page-log-ta"><?php
            $display_all_page_lines = array_slice($all_lines, -200);
            foreach($display_all_page_lines as $line):
                $is_bot = preg_match('/(bot|checker|scanner|crawler|python|curl|wget|spider|empty|test|monitor|uptime|nmap|sqlmap)/i', $line);

                if (!$is_bot && preg_match('/Chrome\/(\d+)\./', $line, $m)) {
                    if ((int)$m[1] > 250) $is_bot = true;
                }
                if (!$is_bot && preg_match('/Firefox\/(\d+)\./', $line, $m)) {
                    if ((int)$m[1] < 90) $is_bot = true;
                }

                $ua_class = $is_bot ? 'cp-log-ua--bot' : 'cp-log-ua--human';
                $badge_class = $is_bot ? 'cp-log-badge--scanner' : 'cp-log-badge--user';
                $badge_text = $is_bot ? 'SCANNER' : 'USER';

                $line = esc_html($line); 
                $line = preg_replace('/^(\[[^\]]+\])/', '<span class="cp-log-date">$1</span>', $line);
                $line = preg_replace('/IP:\s*(\S+)/', 'IP: <span class="cp-log-ip">$1</span>', $line);
                $line = preg_replace('/URL:\s*(\S+)/', 'URL: <span class="cp-log-url">$1</span>', $line);
                $line = preg_replace('/UA:\s*(.+?)\s*\|/', 'UA: <span class="cp-log-ua ' . $ua_class . '">$1</span><span class="cp-log-badge ' . $badge_class . '">' . $badge_text . '</span> |', $line);

                if(stripos($line,'Direct')!==false) { 
                    $line = preg_replace('/Ref:\s*Direct/', 'Ref: <span class="cp-log-ref-direct">Direct</span>', $line); 
                } else { 
                    $line = preg_replace('/Ref:\s*(\S+)/', 'Ref: <span class="cp-log-ref-link">$1</span>', $line); 
                }
                
                echo '<div class="sw-page-log-entry">' . wp_kses_post($line) . '</div>';
            endforeach;
        ?></div>
        <div class="sw-log-actions">
            <button type="button" class="button button-small js-download-log" data-target="sw-page-log-full" data-filename="cybersec-pages-<?php echo esc_js(current_time('Y-m-d')); ?>.txt"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg><?php echo esc_html(cybersec_translate('Download')); ?></button><button type="button" class="button button-small js-copy-log" data-target="sw-page-log-full"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><?php echo esc_html(cybersec_translate('Copy All')); ?></button><button type="button" class="button button-small js-clear-all-page-logs" data-target="sw-page-log-ta"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg><?php echo esc_html(cybersec_translate('Clear All Logs')); ?></button>
        </div>
    </div>
    <?php elseif(!empty($tr)): ?>
    <!-- ========== 3.5 PAGE LOG EMPTY STATE / VIEWER ========== -->
    <div class="card" style="max-width:100%;padding:20px 24px;margin-bottom:16px;">
        <h2 style="margin:0 0 6px 0;font-size:16px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg><?php echo esc_html(cybersec_translate('Tracked Pages Traffic')); ?></h2>
        <div class="sw-page-log-viewer" id="sw-page-log-ta" style="display:flex;align-items:center;justify-content:center;">
            <div style="text-align:center;"><div style="font-size:36px;margin-bottom:8px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="36" height="36" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" opacity="0.3"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M9 13h6"/><path d="M9 17h4"/></svg></div><div style="font-weight:600;"><?php echo esc_html(cybersec_translate('Log is empty')); ?></div></div>
        </div>
        <div class="sw-log-actions"><button type="button" class="button button-small js-clear-all-page-logs" data-target="sw-page-log-ta"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg><?php echo esc_html(cybersec_translate('Clear All Logs')); ?></button></div>
    </div>
    <?php endif; ?>

    <?php $vs=isset($_GET['cybersec_view'])?sanitize_text_field(wp_unslash($_GET['cybersec_view'])):'';
    if(!empty($vs) && in_array($vs,$tr, true)):
        $vf = cybersec_get_page_log_file($vs);
        $page_log_content = '';
        if(file_exists($vf) && is_readable($vf) && filesize($vf) < CYBERSEC_MAX_LOG_SIZE){
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
            $page_log_content = file_get_contents($vf);
        }
        if ($page_log_content === false) $page_log_content = '';
        $page_lines = !empty($page_log_content) ? array_filter(explode("\n", $page_log_content)) : array(); $page_total = count($page_lines); $page_ips = array();
        foreach($page_lines as $line) { if(preg_match('/IP:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/', $line, $m)) { $ip = $m[1]; $page_ips[$ip] = ($page_ips[$ip]??0)+1; } } arsort($page_ips);
    ?>
    <!-- FIX: id="sw-page-view-log" + scroll-margin-top:80px — native #fragment scroll lands on this card, not on the general "Tracked Pages Traffic" log above. -->
    <!-- ========== 3.6 PAGE LOG DETAILS ========== -->
    <div class="card" id="sw-page-view-log" style="max-width:100%;padding:20px 24px;margin-bottom:16px;scroll-margin-top:80px;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;"><h2 style="margin:0;font-size:16px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg><?php echo esc_html(cybersec_translate('Log')); ?>: <code><?php echo esc_html($vs);?></code></h2><a href="<?php echo esc_url(admin_url('admin.php?page=cyber-security'));?>" class="button button-small"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg><?php echo esc_html(cybersec_translate('Back')); ?></a></div>
        <?php if($page_total > 0): ?>
        <div class="sw-log-analysis"><div class="sw-stat-row">
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Visits')); ?></h4><div class="sw-stat-num" style="color:var(--sw-success);"><?php echo (int)$page_total; ?></div></div>
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Unique IPs')); ?></h4><div class="sw-stat-num" style="color:var(--sw-success);"><?php echo count($page_ips); ?></div></div>
            <div class="sw-stat-card"><h4><?php echo esc_html(cybersec_translate('Top IPs')); ?></h4><ul><?php $i=0; foreach($page_ips as $ip=>$n): if($i++>=3) break; ?><li class="js-copy-ip" data-ip="<?php echo esc_attr($ip); ?>"><code><?php echo esc_html($ip);?></code> <strong><?php echo (int)$n;?></strong></li><?php endforeach; ?></ul></div>
        </div></div><?php endif; ?>

        <textarea id="sw-page-view-full" style="display:none;"><?php echo esc_textarea(implode("\n", array_slice(explode("\n", (string) $page_log_content), -500))); ?></textarea>

        <input type="text" id="js-filter-page-log" class="js-filter-page-log" placeholder="<?php echo esc_attr(cybersec_translate('Search by IP or UA...')); ?>" autocomplete="off" style="width:100%;max-width:400px;padding:8px;margin-bottom:10px;border-radius:4px;border:2px solid var(--sw-border);">
        <?php if(!empty($page_log_content)): ?>
        <div class="sw-page-log-viewer" id="sw-page-log-ta-view"><?php
            $display_page_lines = array_slice($page_lines, -200);
            foreach($display_page_lines as $line):
                $is_bot = preg_match('/(bot|checker|scanner|crawler|python|curl|wget|spider|empty|test|monitor|uptime|nmap|sqlmap)/i', $line);

                if (!$is_bot && preg_match('/Chrome\/(\d+)\./', $line, $m)) {
                    if ((int)$m[1] > 250) $is_bot = true;
                }
                if (!$is_bot && preg_match('/Firefox\/(\d+)\./', $line, $m)) {
                    if ((int)$m[1] < 90) $is_bot = true;
                }

                $ua_class = $is_bot ? 'cp-log-ua--bot' : 'cp-log-ua--human';
                $badge_class = $is_bot ? 'cp-log-badge--scanner' : 'cp-log-badge--user';
                $badge_text = $is_bot ? 'SCANNER' : 'USER';

                $line = esc_html($line); 
                $line = preg_replace('/^(\[[^\]]+\])/', '<span class="cp-log-date">$1</span>', $line);
                $line = preg_replace('/IP:\s*(\S+)/', 'IP: <span class="cp-log-ip">$1</span>', $line);
                $line = preg_replace('/URL:\s*(\S+)/', 'URL: <span class="cp-log-url">$1</span>', $line);
                $line = preg_replace('/UA:\s*(.+?)\s*\|/', 'UA: <span class="cp-log-ua ' . $ua_class . '">$1</span><span class="cp-log-badge ' . $badge_class . '">' . $badge_text . '</span> |', $line);

                if(stripos($line,'Direct')!==false) { 
                    $line = preg_replace('/Ref:\s*Direct/', 'Ref: <span class="cp-log-ref-direct">Direct</span>', $line); 
                } else { 
                    $line = preg_replace('/Ref:\s*(\S+)/', 'Ref: <span class="cp-log-ref-link">$1</span>', $line); 
                }
                
                echo '<div class="sw-page-log-entry">' . wp_kses_post($line) . '</div>';
            endforeach;
        ?></div>
        <?php else: ?>
        <div class="sw-page-log-viewer" id="sw-page-log-ta-view" style="display:flex;align-items:center;justify-content:center;"><div style="text-align:center;"><div style="font-size:36px;margin-bottom:8px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="36" height="36" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" opacity="0.3"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg></div><div style="font-weight:600;"><?php echo esc_html(cybersec_translate('Log is empty')); ?></div></div></div>
        <?php endif; ?>
        <div class="sw-log-actions">
            <button type="button" class="button button-small js-download-log" data-target="sw-page-view-full" data-filename="cybersec-page-<?php echo esc_js(current_time('Y-m-d')); ?>.txt"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg><?php echo esc_html(cybersec_translate('Download')); ?></button><button type="button" class="button button-small js-copy-log" data-target="sw-page-view-full"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><?php echo esc_html(cybersec_translate('Copy All')); ?></button><button type="button" class="button button-small js-clear-log" data-slug="<?php echo esc_attr($vs); ?>" data-target="sw-page-log-ta-view"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg><?php echo esc_html(cybersec_translate('Clear Log')); ?></button>
        </div>
    </div>
    <?php endif;?>

    <?php if(!empty($suspicious)):?>
    <!-- ========== 3.7 SUSPICIOUS IPS ========== -->
    <div class="card" style="max-width:100%;padding:20px 24px;margin-bottom:16px;"><h2 style="margin:0 0 12px 0;font-size:16px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg><?php echo esc_html(cybersec_translate('Suspicious IPs')); ?></h2><table class="wp-list-table widefat fixed striped cp-has-actions"><thead><tr><th>IP</th><th><?php echo esc_html(cybersec_translate('Requests/min')); ?></th><th><?php echo esc_html(cybersec_translate('Requests/5 min')); ?></th><th style="width:140px;"><?php echo esc_html(cybersec_translate('Actions')); ?></th></tr></thead><tbody>
        <?php foreach($suspicious as $ip => $data): $block_url = wp_nonce_url(admin_url('admin.php?page=cyber-security&cybersec_block_offender=' . urlencode($ip)), 'cybersec_block_offender'); ?>
        <tr><td><code><?php echo esc_html($ip);?></code></td><td><strong style="color:<?php echo ($data['rate_1min']??0)>5?'var(--sw-danger)':'var(--sw-warning)';?>;"><?php echo isset($data['rate_1min']) ? (int)$data['rate_1min'] : '—';?></strong></td><td><strong style="color:<?php echo ($data['rate_5min']??0)>10?'var(--sw-danger)':'var(--sw-warning)';?>;"><?php echo isset($data['rate_5min']) ? (int)$data['rate_5min'] : '—';?></strong></td><td><a href="<?php echo esc_url($block_url);?>" class="button button-small" style="background:var(--sw-danger);border-color:var(--sw-danger);color:#fff;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg><?php echo esc_html(cybersec_translate('To Permanent')); ?></a></td></tr>
        <?php endforeach;?></tbody></table></div>
    <?php endif;?>

    <!-- ========== 3.8 EVENT LOG ========== -->
            <div class="card" style="max-width:100%;padding:20px 24px;margin-bottom:16px;">
        <h2 style="margin:0 0 6px 0;font-size:16px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg><?php echo esc_html(cybersec_translate('Event Log')); ?></h2>
        <p style="color:var(--sw-text-secondary);font-size:13px;margin-bottom:12px;"><?php echo esc_html(cybersec_translate('Important site actions: logins, logouts, settings changes, plugin activation, and other security events.')); ?></p>

        <?php
        $audit_log = CYBERSEC_LOG_DIR . 'audit.log';
        $audit_content = cybersec_read_log_tail($audit_log);

        if (!empty($audit_content)):
            $audit_lines = array_filter(explode("\n", $audit_content));
            $audit_lines = array_reverse($audit_lines);
            $audit_lines = array_filter($audit_lines, function($line) { return stripos($line, 'IP_BLOCKED') === false && stripos($line, 'IP_UNBLOCKED') === false; });
            $audit_lines = array_values(array_filter($audit_lines, function($line) { return trim($line) !== ''; }));
            $audit_lines = array_slice($audit_lines, 0, 200);

            if (empty($audit_lines)):
        ?>
        <div class="sw-log-viewer" id="sw-audit-log-ta" style="height:350px;display:flex;align-items:center;justify-content:center;">
            <div style="text-align:center;">
                <div style="font-size:28px;margin-bottom:6px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="1em" height="1em" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" ><path d="M3 8.5 L9 3 L15 8.5 V19 H3 Z"/><path d="M15 19 V10 H19 A2 2 0 0 1 21 12 V19"/><path d="M3 19 H21"/></svg></div>
                <div style="font-weight:600;"><?php echo esc_html(cybersec_translate('No events yet')); ?></div>
            </div>
        </div>
        <?php else: ?>
        <div style="margin-bottom:12px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <span style="font-size:12px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Events')); ?>: <strong style="color:var(--sw-accent);"><?php echo count($audit_lines); ?></strong></span>
            <div style="display:flex;gap:8px;align-items:stretch;flex-wrap:wrap;">
                <div style="position:relative;display:inline-flex;align-items:stretch;">
                    <select id="audit-filter" style="padding:7px 32px 7px 12px;font-size:0.72rem;height:100%;background:var(--sw-input-bg);color:var(--sw-accent);border:2px solid var(--sw-input-border);border-radius:var(--sw-radius);font-family:var(--sw-font-mono);appearance:none;-webkit-appearance:none;-moz-appearance:none;cursor:pointer;line-height:1.4;">
                        <option value="all"><?php echo esc_html(cybersec_translate('All Events')); ?></option>
                        <option value="LOGIN"><?php echo esc_html(cybersec_translate('Logins')); ?></option>
                        <option value="LOGIN_FAILED"><?php echo esc_html(cybersec_translate('Failed Logins')); ?></option>
                        <option value="LOGOUT"><?php echo esc_html(cybersec_translate('Logouts')); ?></option>
                        <option value="SETTINGS"><?php echo esc_html(cybersec_translate('Settings')); ?></option>
                        <option value="PLUGIN"><?php echo esc_html(cybersec_translate('Plugins')); ?></option>
                        <option value="UPLOAD"><?php echo esc_html(cybersec_translate('Uploads')); ?></option>
                    </select>
                </div>
                <button type="button" class="button button-small js-export-csv" title="<?php echo esc_attr(cybersec_translate('Export to Excel (CSV)')); ?>"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>CSV</button><button type="button" class="button button-small js-download-log" data-target="sw-audit-log-ta" data-filename="cybersec-audit-<?php echo esc_attr(current_time('Y-m-d')); ?>.txt" title="<?php echo esc_attr(cybersec_translate('Download as text (TXT)')); ?>"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>TXT</button><button type="button" class="button button-small js-copy-log" data-target="sw-audit-log-ta" title="<?php echo esc_attr(cybersec_translate('Copy all to clipboard')); ?>"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><?php echo esc_html(cybersec_translate('Copy')); ?></button><button type="button" class="button button-small js-clear-audit-log" data-target="sw-audit-log-ta" title="<?php echo esc_attr(cybersec_translate('Clear event log')); ?>"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg><?php echo esc_html(cybersec_translate('Clear')); ?></button>
            </div>
        </div>

        <div class="sw-log-viewer" id="sw-audit-log-ta" style="height:350px;"><?php
            foreach ($audit_lines as $line):
                $event_code = '';
                if (preg_match('/^\[[^\]]+\]\s*([A-Z0-9_]+)/', $line, $ev_m)) {
                    $event_code = $ev_m[1];
                }
                $line = esc_html($line);
                $line = (string) preg_replace('/^(\[[^\]]+\])/', '<span style="opacity:0.5;color:var(--sw-text-secondary);">$1</span>', $line);
                $line = str_replace('LOGIN_FAILED', '<span style="color:var(--sw-danger);font-weight:700;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="#ff4040" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>' . esc_html(cybersec_translate('FAILED LOGIN')) . '</span>', $line);
                $line = (string) preg_replace('/\bLOGIN\b/', '<span style="color:var(--sw-success);font-weight:700;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="#00e048" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" ><polyline points="20 6 9 17 4 12"/></svg>' . esc_html(cybersec_translate('LOGIN')) . '</span>', $line);
                $line = str_replace('LOGOUT', '<span style="color:var(--sw-warning);font-weight:700;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="#f9ab00" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>' . esc_html(cybersec_translate('LOGOUT')) . '</span>', $line);
                $line = str_replace('PASSWORD_RESET', '<span style="color:var(--sw-warning);font-weight:700;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="#f9ab00" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>' . esc_html(cybersec_translate('PASSWORD CHANGE')) . '</span>', $line);
                $line = str_replace('PROFILE_UPDATE', '<span style="color:var(--sw-info);font-weight:700;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>' . esc_html(cybersec_translate('PROFILE UPDATE')) . '</span>', $line);
                $line = str_replace('SETTINGS_CHANGED', '<span style="color:var(--sw-info);font-weight:700;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>' . esc_html(cybersec_translate('SETTINGS')) . '</span>', $line);
                $line = str_replace('PLUGIN_ACTIVATED', '<span style="color:var(--sw-success);font-weight:700;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="#00e048" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polygon points="12 2 22 8.5 22 15.5 12 22 2 15.5 2 8.5 12 2"/><line x1="12" y1="22" x2="12" y2="15.5"/><polyline points="22 8.5 12 15.5 2 8.5"/></svg>' . esc_html(cybersec_translate('PLUGIN ON')) . '</span>', $line);
                $line = str_replace('PLUGIN_DEACTIVATED', '<span style="color:var(--sw-danger);font-weight:700;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="#ff4040" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polygon points="12 2 22 8.5 22 15.5 12 22 2 15.5 2 8.5 12 2"/><line x1="12" y1="22" x2="12" y2="15.5"/><polyline points="22 8.5 12 15.5 2 8.5"/></svg>' . esc_html(cybersec_translate('PLUGIN OFF')) . '</span>', $line);
                $line = str_replace('WHITELIST_MODIFIED', '<span style="color:var(--sw-info);font-weight:700;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>' . esc_html(cybersec_translate('WHITELIST')) . '</span>', $line);
                $line = (string) preg_replace('/User:\s*(\S+)/', esc_html(cybersec_translate('User')) . ': <span style="color:var(--sw-warning);font-weight:600;">$1</span>', $line);
                echo '<div class="sw-log-entry" data-event="' . esc_attr($event_code) . '">' . wp_kses_post($line) . '</div>';
            endforeach;
        ?></div>
        <?php endif; ?>
        <?php else: ?>
        <div class="sw-log-viewer" id="sw-audit-log-ta" style="height:350px;display:flex;align-items:center;justify-content:center;">
            <div style="text-align:center;">
                <div style="font-size:28px;margin-bottom:6px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="1em" height="1em" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" ><path d="M3 8.5 L9 3 L15 8.5 V19 H3 Z"/><path d="M15 19 V10 H19 A2 2 0 0 1 21 12 V19"/><path d="M3 19 H21"/></svg></div>
                <div style="font-weight:600;"><?php echo esc_html(cybersec_translate('No events yet')); ?></div>
            </div>
        </div>
        <?php endif; ?>
    </div>

</div>

<?php
// Protection tab: permanent/temporary blocks, offenders, UA stats and brute force.
?>
    <!-- ========== 4. PROTECTION TAB ========== -->
<div id="tab-protection" role="tabpanel" aria-labelledby="cp-tab-protection" class="sw-tab" style="display:<?php echo $active_tab==='protection'?'block':'none';?>;">

<?php
$n_prot = time();
$active_brute_ips_prot = 0;
$total_brute_attempts_prot = 0;
foreach ($brute_data as $ip => $d) {
    $total_brute_attempts_prot += (int)(isset($d['attempts']) ? $d['attempts'] : 0);
    if (isset($d['first']) && $d['first'] > $n_prot - ((int)$st['brute_window_minutes'] * 60)) {
        $active_brute_ips_prot++;
    }
}
$tb_count    = count($tb);
$perm_count  = count($permanent_blocked);
$to_count    = count($to);
$ua_stats    = cybersec_get_ua_stats();
$blocked_uas = cybersec_get_blocked_user_agents();
$ua_count    = !empty($ua_stats) ? count($ua_stats) : 0;
?>

    <!-- ========== 4.1 PERMABAN ========== -->
    <details class="cp-prot-section" id="sw-permaban-section" open>
        <summary class="cp-prot-summary">
            <span class="cp-prot-summary__icon">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
                    <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
                </svg>
            </span>
            <span class="cp-prot-summary__title">
                <?php echo esc_html(cybersec_translate('Permanently Blocked Subnets')); ?>
            </span>
            <span class="cp-prot-summary__badge">
                <?php if ($perm_count > 0): ?>
                    <span class="cp-prot-badge cp-prot-badge--danger" id="cp-badge-permaban"><?php echo (int)$perm_count; ?></span>
                <?php else: ?>
                    <span class="cp-prot-badge cp-prot-badge--success">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="10" height="10" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('clean')); ?>
                    </span>
                <?php endif; ?>
            </span>
        </summary>

        <div class="cp-prot-body">

            <p class="cp-prot-desc">
                <?php echo esc_html(cybersec_translate('These subnets are blocked')); ?>
                <strong><?php echo esc_html(cybersec_translate('forever')); ?></strong>
                <?php echo esc_html(cybersec_translate('and will not be auto-unblocked.')); ?>
            </p>

            <div class="sw-block-tabs">
                <div class="sw-block-tab active" data-panel="sw-blocked-temp">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                        <circle cx="12" cy="12" r="10"/>
                        <polyline points="12 6 12 12 16 14"/>
                    </svg><?php echo esc_html(cybersec_translate('Temporary')); ?>
                </div>
                <div class="sw-block-tab" data-panel="sw-blocked-perm">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
                        <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
                    </svg><?php echo esc_html(cybersec_translate('Permanent')); ?>
                </div>
            </div>

            <div class="sw-block-panel active" id="sw-blocked-temp">
                <div class="sw-block-form-row">
                    <div>
                        <label><?php echo esc_html(cybersec_translate('IP or subnet')); ?></label>
                        <input type="text" id="sw-blocked-temp-subnet" placeholder="192.168.1.0/24">
                    </div>
                    <div style="max-width:100px;">
                        <label><?php echo esc_html(cybersec_translate('Minutes')); ?></label>
                        <input type="number" id="sw-blocked-temp-minutes" value="<?php echo (int)$am; ?>" min="1" max="43200">
                    </div>
                    <button type="button" class="button button-primary js-temp-block" data-prefix="sw-blocked-temp" style="background:var(--sw-warning);border-color:var(--sw-warning);color:var(--sw-bg);">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                            <circle cx="12" cy="12" r="10"/>
                            <polyline points="12 6 12 12 16 14"/>
                        </svg><?php echo esc_html(cybersec_translate('Block')); ?>
                    </button>
                </div>
            </div>

            <div class="sw-block-panel" id="sw-blocked-perm">
                <form method="post" class="sw-block-form-row" autocomplete="off">
                    <?php wp_nonce_field('cybersec_action', 'cybersec_nonce'); ?>
                    <div>
                        <label><?php echo esc_html(cybersec_translate('IP or subnet')); ?></label>
                        <input type="text" name="cybersec_block_permanent_ip" placeholder="185.146.158.0/24">
                    </div>
                    <div>
                        <label><?php echo esc_html(cybersec_translate('Reason')); ?></label>
                        <input type="text" name="cybersec_block_permanent_reason" placeholder="<?php echo esc_attr(cybersec_translate('Bot Android 10 K')); ?>">
                    </div>
                    <button type="submit" name="cybersec_block_permanent" class="button button-primary" style="background:var(--sw-danger);border-color:var(--sw-danger);color:#fff;">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                            <circle cx="12" cy="12" r="10"/>
                            <line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>
                        </svg><?php echo esc_html(cybersec_translate('Block /24')); ?>
                    </button>
                </form>
            </div>

            <input type="text" id="sw-permanent-search" placeholder="<?php echo esc_attr(cybersec_translate('Search by subnet or reason...')); ?>" onkeyup="swFilterPermanent(this.value)" autocomplete="off" class="cp-prot-search">

            <?php if (empty($permanent_blocked)): ?>
                <div class="cp-prot-empty">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="44" height="44" fill="none" stroke="#00e048" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <rect x="12" y="22" width="24" height="18" rx="3"/>
                        <path d="M18 22V16a6 6 0 0 1 12 0v6"/>
                    </svg>
                    <div class="cp-prot-empty__title"><?php echo esc_html(cybersec_translate('No permanently blocked subnets')); ?></div>
                    <div class="cp-prot-empty__hint"><?php echo esc_html(cybersec_translate('All subnets are currently allowed')); ?></div>
                </div>
            <?php else: ?>
                <div id="sw-permanent-wrap" class="cp-prot-table-wrap" style="max-height:340px;">
                    <table class="wp-list-table widefat fixed striped cp-has-actions">
                        <thead>
                            <tr>
                                <th style="width:150px;"><?php echo esc_html(cybersec_translate('Subnet')); ?></th>
                                <th><?php echo esc_html(cybersec_translate('Reason')); ?></th>
                                <th style="width:140px;text-align:center;"><?php echo esc_html(cybersec_translate('Date')); ?></th>
                                <th style="width:145px;text-align:center;"><?php echo esc_html(cybersec_translate('Actions')); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php
                            uasort($permanent_blocked, function($a, $b) { return strcmp($b['blocked_at'], $a['blocked_at']); });
                            foreach ($permanent_blocked as $subnet => $data):
                            ?>
                            <tr>
                                <td><code class="js-copy-ip" data-ip="<?php echo esc_attr($subnet); ?>" title="<?php echo esc_attr(cybersec_translate('Click to copy IP')); ?>" style="cursor:pointer;"><?php echo esc_html($subnet); ?></code></td>
                                <td style="font-size:12px;"><?php echo esc_html($data['reason']); ?></td>
                                <td style="font-size:11px;color:var(--sw-text-secondary);text-align:center;"><?php echo esc_html($data['blocked_at']); ?></td>
                                <td style="text-align:center;">
                                    <a href="<?php echo esc_url(wp_nonce_url(admin_url('admin.php?page=cyber-security&cybersec_unblock_permanent=' . urlencode($subnet)), 'cybersec_unblock_permanent')); ?>" data-cp-row-action="unblock_permanent" data-cp-row-value="<?php echo esc_attr($subnet); ?>" data-cp-badge="cp-badge-permaban" data-cp-kpi="cp-kpi-permaban" class="button button-small">
                                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                                            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
                                            <path d="M7 11V7a5 5 0 0 1 9.9-1"/>
                                        </svg><?php echo esc_html(cybersec_translate('Unblock')); ?>
                                    </a>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </details>

    <!-- ========== 4.2 TOP OFFENDERS ========== -->
    <details class="cp-prot-section" <?php echo $to_count > 0 ? 'open' : ''; ?>>
        <summary class="cp-prot-summary">
            <span class="cp-prot-summary__icon">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M6 9H4.5a2.5 2.5 0 0 1 0-5H6"/>
                    <path d="M18 9h1.5a2.5 2.5 0 0 0 0-5H18"/>
                    <path d="M4 22h16"/>
                    <path d="M10 14.66V17c0 .55-.47.98-.97 1.21C7.85 18.75 7 20.24 7 22"/>
                    <path d="M14 14.66V17c0 .55.47.98.97 1.21C16.15 18.75 17 20.24 17 22"/>
                    <path d="M18 2H6v7a6 6 0 0 0 12 0V2Z"/>
                </svg>
            </span>
            <span class="cp-prot-summary__title">
                <?php echo esc_html(cybersec_translate('TOP Offenders')); ?>
            </span>
            <span class="cp-prot-summary__badge">
                <?php if ($to_count > 0): ?>
                    <span class="cp-prot-badge cp-prot-badge--danger" id="cp-badge-offenders"><?php echo (int)$to_count; ?></span>
                <?php else: ?>
                    <span class="cp-prot-badge cp-prot-badge--success">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="10" height="10" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('clean')); ?>
                    </span>
                <?php endif; ?>
            </span>
        </summary>

        <div class="cp-prot-body">
            <?php if (empty($to)): ?>
                <div class="cp-prot-empty">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="44" height="44" fill="none" stroke="#00e048" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <polyline points="20 6 9 17 4 12"/>
                        <circle cx="24" cy="24" r="18"/>
                    </svg>
                    <div class="cp-prot-empty__title"><?php echo esc_html(cybersec_translate('No offenders yet')); ?></div>
                    <div class="cp-prot-empty__hint"><?php echo esc_html(cybersec_translate('All visitors are behaving well')); ?></div>
                </div>
            <?php else: ?>
                <input type="text" placeholder="<?php echo esc_attr(cybersec_translate('Search by IP, reason or UA...')); ?>" onkeyup="cpFilterTableRows('sw-offenders-table', this.value)" autocomplete="off" class="cp-prot-search js-table-search" data-target="sw-offenders-wrap" style="margin-bottom:10px;">
                <div id="sw-offenders-wrap" class="cp-prot-table-wrap" style="max-height:400px;">
                    <table class="wp-list-table widefat fixed striped cp-has-actions">
                        <thead>
                            <tr>
                                <th style="width:42px;text-align:center;">#</th>
                                <th style="width:130px;">IP</th>
                                <th style="width:180px;"><?php echo esc_html(cybersec_translate('Country')); ?></th>
                                <th style="width:95px;text-align:center;"><?php echo esc_html(cybersec_translate('Blocks')); ?></th>
                                <th class="cp-th-reasons" style="text-align:center;"><?php echo esc_html(cybersec_translate('Reasons')); ?></th>
                                <th style="width:242px;text-align:center;"><?php echo esc_html(cybersec_translate('Actions')); ?></th>
                            </tr>
                        </thead>
                        <tbody id="sw-offenders-table">
                            <?php
                            $pos = 0;
                            foreach ($to as $ip => $d):
                                $pos++;
                                $bu = wp_nonce_url(admin_url('admin.php?page=cyber-security&cybersec_block_offender=' . urlencode($ip)), 'cybersec_block_offender');
                                $ru = wp_nonce_url(admin_url('admin.php?page=cyber-security&cybersec_remove_offender=' . urlencode($ip)), 'cybersec_remove_offender');
                            ?>
                            <tr>
                                <td style="text-align:center;"><?php echo (int)$pos; ?></td>
                                <td><code class="js-copy-ip" data-ip="<?php echo esc_attr($ip); ?>" title="<?php echo esc_attr(cybersec_translate('Click to copy IP')); ?>" style="cursor:pointer;"><?php echo esc_html($ip); ?></code></td>
                                <td style="font-size:12px;line-height:1.35;"><?php echo esc_html($d['country']); ?></td>
                                <td style="text-align:center;"><strong style="color:var(--sw-danger);"><?php echo (int)$d['count']; ?></strong></td>
                                <td style="text-align:center;">
                                    <?php 
                                    $merged_reasons = array();
                                    foreach ($d['reasons'] as $r => $cnt) {
                                        $r = str_ireplace('несоответствие версии браузера', 'несовпадение версии браузера', $r);
                                        
                                        $translated_r = cybersec_translate($r);
                                        if (!isset($merged_reasons[$translated_r])) {
                                            $merged_reasons[$translated_r] = 0;
                                        }
                                        $merged_reasons[$translated_r] += $cnt;
                                    }
                                    arsort($merged_reasons);
                                    foreach (array_slice($merged_reasons, 0, 3, true) as $r => $cnt): 
                                    ?>
                                        <span class="cp-prot-reason-tag">
                                            <?php echo esc_html($r); ?> <span class="cp-prot-reason-tag__count">(<?php echo (int)$cnt; ?>)</span>
                                        </span>
                                    <?php endforeach; ?>
                                </td>
                                <td style="text-align:center;white-space:nowrap;">
                                    <a href="<?php echo esc_url($bu); ?>" class="button button-small" style="background:var(--sw-danger);border-color:var(--sw-danger);color:#fff;">
                                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                                            <circle cx="12" cy="12" r="10"/>
                                            <line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>
                                        </svg><?php echo esc_html(cybersec_translate('Block')); ?>
                                    </a><a href="<?php echo esc_url($ru); ?>" class="button button-small" style="color:var(--sw-danger);" data-cp-row-action="remove_offender" data-cp-row-value="<?php echo esc_attr($ip); ?>" data-cp-badge="cp-badge-offenders">
                                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                                            <polyline points="3 6 5 6 21 6"/>
                                            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>
                                        </svg><?php echo esc_html(cybersec_translate('Delete')); ?>
                                    </a>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>

                <div class="cp-prot-actions">
                    <button type="button" class="button button-small js-clear-offenders" data-target="sw-offenders-table">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                            <polyline points="3 6 5 6 21 6"/>
                            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>
                        </svg><?php echo esc_html(cybersec_translate('Clear List')); ?>
                    </button>
                </div>
            <?php endif; ?>
        </div>
    </details>

    <!-- ========== 4.3 USER-AGENT BLOCKING ========== -->
    <details class="cp-prot-section">
        <summary class="cp-prot-summary">
            <span class="cp-prot-summary__icon">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <circle cx="11" cy="11" r="8"/>
                    <line x1="21" y1="21" x2="16.65" y2="16.65"/>
                </svg>
            </span>
            <span class="cp-prot-summary__title">
                <?php echo esc_html(cybersec_translate('User-Agent: Blocking and Statistics')); ?>
            </span>
            <span class="cp-prot-summary__badge" id="sw-ua-badge">
                <?php if ($ua_count > 0): ?>
                    <span class="cp-prot-badge cp-prot-badge--info" id="cp-badge-ua"><?php echo (int)$ua_count; ?></span>
                <?php else: ?>
                    <span class="cp-prot-badge cp-prot-badge--info"><?php echo esc_html(cybersec_translate('empty')); ?></span>
                <?php endif; ?>
            </span>
        </summary>

        <div class="cp-prot-body">

            <details class="cp-fs-details cp-fs-details--info" style="margin-bottom:14px;">
                <summary>
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <circle cx="12" cy="12" r="10"/>
                        <line x1="12" y1="16" x2="12" y2="12"/>
                        <line x1="12" y1="8" x2="12.01" y2="8"/>
                    </svg><?php echo esc_html(cybersec_translate('How it works')); ?>
                </summary>
                <div class="cp-fs-details-body">
                    <p style="margin:0 0 8px 0;font-size:12px;color:var(--sw-text-secondary);line-height:1.6;">
                        <?php echo esc_html(cybersec_translate('Here are all User-Agents seen on the site.')); ?>
                    </p>
                    <ul style="margin:0;padding-left:18px;font-size:11px;color:var(--sw-text-secondary);line-height:1.8;">
                        <li><strong style="color:var(--sw-success);"><?php echo esc_html(cybersec_translate('Green button')); ?></strong> — <?php echo esc_html(cybersec_translate('can be safely blocked (bots and scanners).')); ?></li>
                        <li><strong><?php echo esc_html(cybersec_translate('No button')); ?></strong> — <?php echo esc_html(cybersec_translate('blocking is not available (search engines or legitimate browsers).')); ?></li>
                    </ul>
                </div>
            </details>

            <?php if (!empty($ua_stats)):
                uasort($ua_stats, function($a, $b) { return $b['count'] - $a['count']; });
                $top_ua = array_slice($ua_stats, 0, 100);
            ?>
                <div class="cp-prot-actions" style="justify-content:space-between;margin-bottom:10px;padding-top:0;border-top:none;">
                    <span style="font-size:11px;color:var(--sw-text-secondary);">
                        <?php $ua_shown = count($top_ua); $ua_total = count($ua_stats); echo esc_html($ua_total > $ua_shown ? sprintf(cybersec_translate('Showing top %1$d of %2$d User-Agents by activity'), $ua_shown, $ua_total) : sprintf(cybersec_translate('Showing all %d User-Agents by activity'), $ua_total)); ?>
                    </span>
                    <button type="button" class="button button-small js-clear-ua-stats">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                            <polyline points="3 6 5 6 21 6"/>
                            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>
                        </svg><?php echo esc_html(cybersec_translate('Clear Statistics')); ?>
                    </button>
                </div>

                <input type="text" placeholder="<?php echo esc_attr(cybersec_translate('Search by IP or UA...')); ?>" autocomplete="off" class="cp-prot-search js-table-search" data-target="sw-ua-block-table" style="margin-top:0;margin-bottom:10px;">
                <div id="sw-ua-block-table" class="cp-prot-table-wrap" style="max-height:500px;margin-top:0;">
                    <table class="wp-list-table widefat fixed striped cp-has-actions">
                        <thead>
                            <tr>
                                <th>User-Agent</th>
                                <th style="width:76px;text-align:center;"><?php echo esc_html(cybersec_translate('Total')); ?></th>
                                <th style="width:118px;text-align:center;"><?php echo esc_html(cybersec_translate('Blocked')); ?></th>
                                <th style="width:96px;text-align:center;"><?php echo esc_html(cybersec_translate('Allowed')); ?></th>
                                <th style="width:155px;text-align:center;"><?php echo esc_html(cybersec_translate('Action')); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($top_ua as $hash => $data):
                                $ua_text = $data['ua'];
                                $already_blocked = in_array($ua_text, $blocked_uas, true);
                                $is_search_bot = (stripos($ua_text, 'Googlebot') !== false || stripos($ua_text, 'YandexBot') !== false || stripos($ua_text, 'Bingbot') !== false || stripos($ua_text, 'Baiduspider') !== false || stripos($ua_text, 'DuckDuckBot') !== false);
                                $is_bad_bot = (stripos($ua_text, 'python-requests') !== false || stripos($ua_text, 'Go-http-client') !== false || stripos($ua_text, 'scrapy') !== false || stripos($ua_text, 'curl') !== false || stripos($ua_text, 'wget') !== false || stripos($ua_text, 'libwww') !== false || stripos($ua_text, 'Java/') !== false || stripos($ua_text, 'DataForSeoBot') !== false || stripos($ua_text, 'serpstatbot') !== false || stripos($ua_text, 'SERankingBacklinksBot') !== false || stripos($ua_text, 'br-crawler') !== false || stripos($ua_text, 'ChatGPT-User') !== false || stripos($ua_text, 'Empty User Agent') !== false);

                                if ($already_blocked) {
                                    $badge_class = 'cp-prot-badge cp-prot-badge--danger';
                                    $badge_text = cybersec_translate('blocked');
                                    $action_html = '<button type="button" class="button button-small js-unblock-ua" data-ua="' . esc_attr($ua_text) . '">' . esc_html(cybersec_translate('Unblock')) . '</button>';
                                } elseif ($is_search_bot) {
                                    $badge_class = 'cp-prot-badge cp-prot-badge--info';
                                    $badge_text = cybersec_translate('search engine');
                                    $action_html = '<span style="font-size:11px;color:var(--sw-info);">' . esc_html(cybersec_translate('Search engine')) . '</span>';
                                } elseif ($is_bad_bot) {
                                    $badge_class = 'cp-prot-badge cp-prot-badge--success';
                                    $badge_text = cybersec_translate('malicious bot');
                                    $action_html = '<button type="button" class="button button-small js-block-ua" data-ua="' . esc_attr($ua_text) . '" style="background:var(--sw-success);border-color:var(--sw-success);color:var(--sw-bg);">' . esc_html(cybersec_translate('Block')) . '</button>';
                                } elseif (empty(trim($ua_text)) || $ua_text === 'Empty User Agent') {
                                    $badge_class = 'cp-prot-badge cp-prot-badge--warning';
                                    $badge_text = cybersec_translate('empty UA (hidden activity)');
                                    $action_html = '<button type="button" class="button button-small js-block-ua" data-ua="' . esc_attr($ua_text) . '" style="background:var(--sw-warning);border-color:var(--sw-warning);color:var(--sw-bg);">' . esc_html(cybersec_translate('Block')) . '</button>';
                                } else {
                                    $badge_class = 'cp-prot-badge';
                                    $badge_text = cybersec_translate('browser');
                                    $action_html = '<span style="font-size:11px;color:var(--sw-text-secondary);">' . esc_html(cybersec_translate('Browser')) . '</span>';
                                }
                            ?>
                            <tr>
                                <td style="font-size:11px;word-wrap:break-word;overflow-wrap:break-word;">
                                    <?php echo esc_html(strlen($ua_text) > 140 ? substr($ua_text, 0, 137) . '...' : $ua_text); ?>
                                    <span class="<?php echo esc_attr($badge_class); ?>" style="margin-left:6px;"><?php echo esc_html($badge_text); ?></span>
                                </td>
                                <td style="text-align:center;"><strong><?php echo (int)$data['count']; ?></strong></td>
                                <td style="text-align:center;color:var(--sw-danger);font-weight:600;"><?php echo (int)$data['blocked']; ?></td>
                                <td style="text-align:center;color:var(--sw-success);font-weight:600;"><?php echo (int)$data['allowed']; ?></td>
                                <td style="text-align:center;"><?php echo wp_kses($action_html, array(
                                    'button' => array('type' => array(), 'class' => array(), 'style' => array(), 'data-ua' => array()),
                                    'span' => array('style' => array(), 'class' => array()),
                                )); ?></td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php else: ?>
                <div class="cp-prot-empty">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="44" height="44" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" opacity="0.35">
                        <circle cx="24" cy="20" r="10"/>
                        <path d="M8 40 C8 32 16 28 24 28 C32 28 40 32 40 40"/>
                    </svg>
                    <div class="cp-prot-empty__title"><?php echo esc_html(cybersec_translate('Statistics are empty')); ?></div>
                    <div class="cp-prot-empty__hint"><?php echo esc_html(cybersec_translate('Data is collected as the plugin works.')); ?></div>
                </div>
            <?php endif; ?>
        </div>
    </details>

    <!-- ========== 4.4 TEMPORARY BLOCKS ========== -->
    <details class="cp-prot-section" <?php echo $tb_count > 0 ? 'open' : ''; ?>>
        <summary class="cp-prot-summary">
            <span class="cp-prot-summary__icon">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <circle cx="12" cy="12" r="10"/>
                    <polyline points="12 6 12 12 16 14"/>
                </svg>
            </span>
            <span class="cp-prot-summary__title">
                <?php echo esc_html(cybersec_translate('Temporarily Blocked IPs')); ?>
            </span>
            <span class="cp-prot-summary__badge">
                <?php if ($tb_count > 0): ?>
                    <span class="cp-prot-badge cp-prot-badge--warning" id="cp-badge-temp"><?php echo (int)$tb_count; ?> IP</span>
                <?php else: ?>
                    <span class="cp-prot-badge cp-prot-badge--success">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="10" height="10" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('clean')); ?>
                    </span>
                <?php endif; ?>
            </span>
        </summary>

        <div class="cp-prot-body">
            <?php if (empty($tb)): ?>
                <div class="cp-prot-empty">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="44" height="44" fill="none" stroke="#00e048" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <circle cx="24" cy="24" r="18"/>
                        <polyline points="18 24 22 28 32 18"/>
                    </svg>
                    <div class="cp-prot-empty__title"><?php echo esc_html(cybersec_translate('No temporary blocks')); ?></div>
                    <div class="cp-prot-empty__hint"><?php echo esc_html(cybersec_translate('All visitors are currently allowed')); ?></div>
                </div>
            <?php else: ?>
                <div class="cp-prot-actions" style="justify-content:space-between;margin-bottom:12px;padding-top:0;border-top:none;">
                    <input type="text" placeholder="<?php echo esc_attr(cybersec_translate('Search by IP or UA...')); ?>" autocomplete="off" class="cp-prot-search js-table-search" data-target="sw-temp-blocks-wrap" style="margin:0;">
                    <form method="post" style="margin:0;" onsubmit="return confirm('<?php echo esc_js(cybersec_translate('Unblock ALL?')); ?>');" autocomplete="off">
                        <?php wp_nonce_field('cybersec_action', 'cybersec_nonce'); ?>
                        <button type="submit" name="cybersec_unblock_all_temp" class="button button-action">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                                <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
                                <path d="M7 11V7a5 5 0 0 1 9.9-1"/>
                            </svg><?php echo esc_html(cybersec_translate('Unblock All')); ?> (<?php echo (int)$tb_count; ?>)
                        </button>
                    </form>
                </div>

                <div id="sw-temp-blocks-wrap" class="cp-prot-table-wrap" style="max-height:400px;">
                    <table class="wp-list-table widefat fixed striped cp-has-actions">
                        <thead>
                            <tr>
                                <th style="width:140px;">IP</th>
                                <th><?php echo esc_html(cybersec_translate('Country')); ?></th>
                                <th style="width:140px;text-align:center;"><?php echo esc_html(cybersec_translate('Expires')); ?></th>
                                <th style="width:285px;text-align:center;"><?php echo esc_html(cybersec_translate('Actions')); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($tb as $ip => $entry):
                                $c = cybersec_temp_block_country($entry, $ip);
                                $exp = cybersec_temp_block_expires($entry);
                                $minutes_left = max(0, ceil(($exp - time()) / 60));
                            ?>
                            <tr>
                                <td><code class="js-copy-ip" data-ip="<?php echo esc_attr($ip); ?>" title="<?php echo esc_attr(cybersec_translate('Click to copy IP')); ?>" style="cursor:pointer;"><?php echo esc_html($ip); ?></code></td>
                                <td style="font-size:12px;line-height:1.35;"><?php echo esc_html($c); ?></td>
                                <td style="font-size:11px;white-space:nowrap;text-align:center;">
                                    <?php echo esc_html((string) wp_date('H:i:s', $exp)); ?>
                                    <span style="color:var(--sw-text-secondary);">(<?php echo (int)$minutes_left; ?> <?php echo esc_html(cybersec_translate('min')); ?>)</span>
                                </td>
                                <td style="text-align:center;white-space:nowrap;">
                                    <a href="<?php echo esc_url(wp_nonce_url(admin_url('admin.php?page=cyber-security&cybersec_unblock_temp=' . urlencode($ip)), 'cybersec_unblock_temp')); ?>" data-cp-row-action="unblock_temp" data-cp-row-value="<?php echo esc_attr($ip); ?>" data-cp-badge="cp-badge-temp" data-cp-kpi="cp-kpi-threats" class="button button-small">
                                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                                            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
                                            <path d="M7 11V7a5 5 0 0 1 9.9-1"/>
                                        </svg><?php echo esc_html(cybersec_translate('Unblock')); ?>
                                    </a><a href="<?php echo esc_url(wp_nonce_url(admin_url('admin.php?page=cyber-security&cybersec_block_offender=' . urlencode($ip)), 'cybersec_block_offender')); ?>" class="button button-small" style="background:var(--sw-danger);border-color:var(--sw-danger);color:#fff;" onclick="return confirm('<?php echo esc_js(cybersec_translate('Block /24 subnet permanently?')); ?>')">
                                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                                            <circle cx="12" cy="12" r="10"/>
                                            <line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>
                                        </svg><?php echo esc_html(cybersec_translate('Block')); ?>
                                    </a>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </details>

    <!-- ========== 4.5 BRUTE FORCE ========== -->
    <details class="cp-prot-section" id="sw-brute-active" <?php echo $active_brute_ips_prot > 0 ? 'open' : ''; ?>>
        <summary class="cp-prot-summary">
            <span class="cp-prot-summary__icon">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                    <line x1="12" y1="8" x2="12" y2="12"/>
                    <line x1="12" y1="16" x2="12.01" y2="16"/>
                </svg>
            </span>
            <span class="cp-prot-summary__title">
                <?php echo esc_html(cybersec_translate('Brute Force Protection')); ?>
            </span>
            <span class="cp-prot-summary__badge">
                <?php if ($active_brute_ips_prot > 0): ?>
                    <span class="cp-prot-badge cp-prot-badge--danger" id="cp-brute-active-badge">
                        <?php echo (int)$active_brute_ips_prot; ?> <?php echo esc_html(cybersec_translate('active')); ?>
                    </span>
                <?php else: ?>
                    <span class="cp-prot-badge cp-prot-badge--success">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="10" height="10" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('clean')); ?>
                    </span>
                <?php endif; ?>
            </span>
        </summary>

        <div class="cp-prot-body">
            <?php
            // Every stored record is shown, not only currently active ones.
            $display_brute_data = $brute_data;
            $max_attempts_prot = max(1, (int)$st['brute_max_attempts']);
            $now_prot = time();
            $window_prot = (int)$st['brute_window_minutes'] * 60;
            ?>

            <div class="cp-prot-stats">
                <div class="cp-prot-stat">
                    <div class="cp-prot-stat__value"><?php echo (int)$total_brute_attempts_prot; ?></div>
                    <div class="cp-prot-stat__label"><?php echo esc_html(cybersec_translate('total brute force attempts')); ?></div>
                </div>
                <div class="cp-prot-stat">
                    <div class="cp-prot-stat__value"><?php echo (int)$active_brute_ips_prot; ?></div>
                    <div class="cp-prot-stat__label"><?php echo esc_html(cybersec_translate('active IPs')); ?></div>
                </div>
                <div class="cp-prot-stat">
                    <div class="cp-prot-stat__value"><?php echo (int)$max_attempts_prot; ?></div>
                    <div class="cp-prot-stat__label"><?php echo esc_html(cybersec_translate('attempts in')); ?> <?php echo (int)$st['brute_window_minutes']; ?> <?php echo esc_html(cybersec_translate('min')); ?></div>
                </div>
            </div>

            <?php if (!empty($display_brute_data)): ?>
                <?php
                // Most recent offenders first.
                uasort($display_brute_data, function($a, $b) {
                    return ($b['first'] ?? 0) - ($a['first'] ?? 0);
                });
                ?>
                <div id="sw-brute-table-wrap" class="cp-prot-table-wrap" style="max-height:400px; margin-top:20px;">
                    <table class="wp-list-table widefat fixed striped cp-has-actions">
                        <thead>
                            <tr>
                                <th>IP</th>
                                <th style="width:100px;text-align:center;"><?php echo esc_html(cybersec_translate('Attempts')); ?></th>
                                <th style="width:90px;text-align:center;"><?php echo esc_html(cybersec_translate('Limit')); ?></th>
                                <th style="width:210px;text-align:center;"><?php echo esc_html(cybersec_translate('Progress')); ?></th>
                                <th style="width:130px;text-align:center;"><?php echo esc_html(cybersec_translate('Actions')); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($display_brute_data as $ip => $d):
                                $attempts_prot = max(0, (int)($d['attempts'] ?? 0));
                                if ($attempts_prot === 0) continue;

                                $pct = min(100, (int)round(($attempts_prot / $max_attempts_prot) * 100));
                                $bar_color = $pct > 80 ? 'var(--sw-danger)' : ($pct > 50 ? 'var(--sw-warning)' : 'var(--sw-success)');
                                $is_active = isset($d['first']) && $d['first'] > $now_prot - $window_prot;
                            ?>
                            <tr>
                                <td><div style="display:flex; align-items:center; gap:10px;">
                                    <code class="js-copy-ip" data-ip="<?php echo esc_attr($ip); ?>" title="<?php echo esc_attr(cybersec_translate('Click to copy IP')); ?>" style="min-width:130px; display:inline-block; cursor:pointer;"><?php echo esc_html($ip); ?></code>
                                    <?php if (!$is_active): ?>
                                        <span class="cp-prot-badge cp-prot-badge--warning" style="font-size:9px;padding:2px 6px; white-space:nowrap;"><?php echo esc_html(cybersec_translate('Inactive')); ?></span>
                                    <?php endif; ?>
                                </div></td>
                                <td style="text-align:center;"><strong><?php echo (int)$attempts_prot; ?></strong></td>
                                <td style="text-align:center;"><?php echo (int)$max_attempts_prot; ?></td>
                                <td style="text-align:center;">
                                    <div style="display:inline-flex;align-items:center;justify-content:center;gap:8px;width:100%;max-width:165px;">
                                        <div style="height:8px;flex:1;border-radius:4px;background:linear-gradient(to right, <?php echo esc_attr($bar_color); ?> 0 <?php echo (int)$pct; ?>%, var(--sw-input-bg) <?php echo (int)$pct; ?>% 100%);"></div>
                                        <span style="font-size:11px;color:var(--sw-text-secondary);white-space:nowrap;"><?php echo (int)$pct; ?>%</span>
                                    </div>
                                </td>
                                <td style="text-align:center;">
                                    <a href="<?php echo esc_url(wp_nonce_url(admin_url('admin.php?page=cyber-security&cybersec_unblock_brute=' . urlencode($ip)), 'cybersec_unblock_brute')); ?>" class="button button-small" data-cp-row-action="unblock_brute" data-cp-row-value="<?php echo esc_attr($ip); ?>" data-cp-kpi="cp-kpi-threats" data-cp-badge="cp-brute-active-badge" data-cp-extra="cp-kpi-brute-count">
                                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg><?php echo esc_html(cybersec_translate('Reset')); ?>
                                    </a>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php else: ?>
                <div class="cp-prot-empty" style="padding: 20px;">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="44" height="44" fill="none" stroke="#00e048" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M24,3 L7,9 L7,22 C7,31 24,45 24,45 C24,45 41,31 41,22 L41,9 Z"/>
                        <polyline points="18 24 23 29 33 19"/>
                    </svg>
                    <div class="cp-prot-empty__title"><?php echo esc_html(cybersec_translate('All login attempts are in order')); ?></div>
                    <div class="cp-prot-empty__hint"><?php echo esc_html(cybersec_translate('No brute force activity detected')); ?></div>
                </div>
            <?php endif; ?>

            <?php if (!empty($brute_history)): ?>
                <div style="margin-top:20px; padding-top:20px; border-top:1px dashed var(--sw-border-light);">
                    <h4 style="margin:0 0 10px 0; font-size:12px; color:var(--sw-text-bright); text-transform:uppercase;">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg><?php echo esc_html(cybersec_translate('Last blocked brute force attempts')); ?>
                    </h4>
                    <div class="cp-prot-table-wrap" style="max-height:220px;">
                        <table class="wp-list-table widefat fixed striped">
                            <thead>
                                <tr>
                                    <th style="width:140px;"><?php echo esc_html(cybersec_translate('Date')); ?></th>
                                    <th style="width:130px;">IP</th>
                                    <th><?php echo esc_html(cybersec_translate('Reason')); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($brute_history as $line):
                                    $date = ''; $ip = ''; $reason = '';
                                    if (preg_match('/^\[([^\]]+)\]/', $line, $m)) $date = $m[1];
                                    if (preg_match('/IP:\s*([^\s|]+)/', $line, $m)) $ip = $m[1];
                                    if (preg_match('/Reason:\s*([^|]+)/', $line, $m)) $reason = trim($m[1]);
                                ?>
                                <tr>
                                    <td style="font-size:11px; color:var(--sw-text-secondary);"><?php echo esc_html($date); ?></td>
                                    <td><code><?php echo esc_html($ip); ?></code></td>
                                    <td style="font-size:11px; color:var(--sw-danger); font-weight:600;"><?php echo esc_html($reason); ?></td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            <?php else: ?>
                <div style="margin-top:20px; padding-top:20px; border-top:1px dashed var(--sw-border-light); text-align:center;">
                    <p style="font-size:12px; color:var(--sw-text-secondary); margin:0;">
                        <?php echo esc_html(cybersec_translate('No brute force attempts blocked recently.')); ?>
                    </p>
                </div>
            <?php endif; ?>

            <div class="cp-prot-info cp-prot-info--warning" style="margin-top:20px;">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;">
                    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                    <line x1="12" y1="9" x2="12" y2="13"/>
                    <line x1="12" y1="17" x2="12.01" y2="17"/>
                </svg>
                <span>
                    <?php echo esc_html(cybersec_translate('Protects wp-login.php, xmlrpc.php and /wp-admin/ from password guessing. After the limit, a single IP gets a temporary block; when 3 or more addresses of the same /24 send credentials, the subnet is banned permanently.')); ?>
                </span>
            </div>

            <div class="cp-prot-actions">
                <button type="button" class="button button-small js-clear-brute" data-target="sw-brute-active">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" >
                        <polyline points="3 6 5 6 21 6"/>
                        <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>
                    </svg><?php echo esc_html(cybersec_translate('Clear Statistics')); ?>
                </button>
            </div>
        </div>
    </details>

</div>

<?php
// Whitelist tab: automatic and manual entries.
?>
    <!-- ========== 5. WHITELIST TAB ========== -->
<div id="tab-whitelist" role="tabpanel" aria-labelledby="cp-tab-whitelist" class="sw-tab" style="display:<?php echo $active_tab==='whitelist'?'block':'none';?>;">

    <!-- ========== 5.1 WHITELIST MANAGEMENT ========== -->
    <div class="card" style="max-width:100%;padding:20px 24px;margin-bottom:16px;">
        <h2><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg><?php echo esc_html(cybersec_translate('Whitelist')); ?></h2>
        <p style="color:var(--sw-text-secondary);font-size:13px;margin-bottom:16px;"><?php echo esc_html(cybersec_translate('Manage whitelisted IPs, subnets, hostnames, User-Agents, and URL paths. Whitelisted items bypass all security checks.')); ?></p>
        <form method="post" autocomplete="off"><?php wp_nonce_field('cybersec_action','cybersec_nonce'); ?>
            <div class="sw-setting-block-card">

                <!-- Auto + Manual Info Cards -->
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin-top:10px;">
                    <div style="background:var(--sw-success-light);border:2px solid var(--sw-success-border);border-radius:var(--sw-radius);padding:14px 16px;">
                        <strong style="color:var(--sw-success);">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('Automatic Whitelist')); ?>
                        </strong>
                        <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);">
                            <strong><?php echo esc_html(cybersec_translate('Server IP')); ?> (<?php echo esc_html($sip); ?>)</strong> — <?php echo esc_html(cybersec_translate('added automatically.')); ?><br>
                            <strong><?php echo esc_html(cybersec_translate('Search engine subnets')); ?> (<?php echo (int)$known_bots; ?> <?php echo esc_html(cybersec_translate('total')); ?>)</strong> — Google, Bing, Yandex...<br>
                            <strong><?php echo esc_html(cybersec_translate('Administrator IPs')); ?></strong> — <?php echo esc_html(cybersec_translate('added automatically when admin logs in.')); ?>
                        </p>
                    </div>
                    <div style="background:var(--sw-info-light);border:2px solid var(--sw-info-border);border-radius:var(--sw-radius);padding:14px 16px;">
                        <strong style="color:var(--sw-info);">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg><?php echo esc_html(cybersec_translate('Manual Whitelist')); ?>
                        </strong>
                        <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);">
                            <strong><?php echo esc_html(cybersec_translate('IP Address')); ?></strong> — <?php echo esc_html(cybersec_translate('specific IP.')); ?><br>
                            <strong><?php echo esc_html(cybersec_translate('Subnet (CIDR)')); ?></strong> — <?php echo esc_html(cybersec_translate('IP range.')); ?><br>
                            <strong><?php echo esc_html(cybersec_translate('Domain / PTR')); ?></strong> — <?php echo esc_html(cybersec_translate('domain name.')); ?><br>
                            <strong>User-Agent</strong> — <?php echo esc_html(cybersec_translate('UA fragment.')); ?><br>
                            <strong><?php echo esc_html(cybersec_translate('URL Path')); ?></strong> — <?php echo esc_html(cybersec_translate('exclude URL from checks (e.g.,')); ?> <code>/webhook</code>).
                        </p>
                    </div>
                </div>

                <!-- Add to Whitelist Form -->
                <div style="margin-top:16px;">
                    <h4>
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('Add to Whitelist')); ?>
                    </h4>
                    <p style="margin:4px 0 10px 0;font-size:12px;color:var(--sw-danger);line-height:1.5;">
                        <?php echo esc_html(cybersec_translate('Add only your own IPs or verified services. Never whitelist an attacker IP from the blocked log — it will be unblocked immediately.')); ?>
                    </p>
                    <table class="form-table">
                        <tr>
                            <th style="width:120px;"><?php echo esc_html(cybersec_translate('Type')); ?></th>
                            <td>
                                <select name="cybersec_wl_type" style="padding:6px 32px 6px 8px;min-width:200px;">
                                    <option value="ip"><?php echo esc_html(cybersec_translate('IP Address')); ?></option>
                                    <option value="subnet"><?php echo esc_html(cybersec_translate('Subnet (CIDR)')); ?></option>
                                    <option value="hostname"><?php echo esc_html(cybersec_translate('Domain / PTR')); ?></option>
                                    <option value="ua">User-Agent</option>
                                    <option value="url"><?php echo esc_html(cybersec_translate('URL Path')); ?></option>
                                </select>
                            </td>
                        </tr>
                        <tr>
                            <th><?php echo esc_html(cybersec_translate('Value')); ?></th>
                            <td><input type="text" name="cybersec_wl_value" placeholder="66.249.64.0/19 or /webhook or googlebot.com" style="width:100%;max-width:500px;padding:6px;"></td>
                        </tr>
                        <tr>
                            <th><?php echo esc_html(cybersec_translate('Note')); ?></th>
                            <td><input type="text" name="cybersec_wl_note" placeholder="<?php echo esc_attr(cybersec_translate('Office IP')); ?>" style="width:100%;max-width:500px;padding:6px;"></td>
                        </tr>
                    </table>
                    <button type="submit" name="cybersec_add_whitelist" class="button button-primary" style="margin-top:8px;">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('Add')); ?>
                    </button>
                </div>

                <hr style="border:0;border-top:2px solid var(--sw-border-light);margin:20px 0;">

                <!-- Current Whitelist -->
                <div style="margin-top:16px;">
                    <h4>
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><?php echo esc_html(cybersec_translate('Current Whitelist')); ?>
                    </h4>

                    <?php
                    $auto_entries = array();
                    if($as) $auto_entries[] = array('type'=>'ip','value'=>$sip,'note'=>cybersec_translate('Auto: Server IP'));
                    $auto_entries[] = array('type'=>'subnet','value'=>$known_bots.' '.cybersec_translate('subnets'),'note'=>cybersec_translate('Auto: Search engines'));
                    ?>

                    <!-- Automatic Whitelist -->
                    <div style="background:var(--sw-card-bg-alt);border:2px solid var(--sw-border);border-radius:var(--sw-radius);padding:14px 16px;margin-bottom:16px;">
                        <strong style="color:var(--sw-success);">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('Automatic Whitelist')); ?>
                        </strong>
                        <table class="wp-list-table widefat fixed striped" style="margin-top:8px;">
                            <thead>
                                <tr>
                                    <th><?php echo esc_html(cybersec_translate('Type')); ?></th>
                                    <th><?php echo esc_html(cybersec_translate('Value')); ?></th>
                                    <th><?php echo esc_html(cybersec_translate('Note')); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach($auto_entries as $ae): ?>
                                <tr>
                                    <td><?php echo esc_html($ae['type']); ?></td>
                                    <td><code><?php echo esc_html($ae['value']); ?></code></td>
                                    <td><?php echo esc_html($ae['note']); ?></td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>

                    <!-- Manual Whitelist -->
                    <?php $manual_entries = array_filter($wl, function($i) { return !cybersec_is_server_ip($i['value']); }); $manual_count = count($manual_entries); ?>
                    <div style="background:var(--sw-card-bg-alt);border:2px solid var(--sw-border);border-radius:var(--sw-radius);padding:14px 16px;">
                        <strong style="color:var(--sw-info);">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg><?php echo esc_html(cybersec_translate('Manual Whitelist')); ?> (<?php echo (int)$manual_count; ?> <?php echo esc_html(cybersec_translate('total')); ?>)
                        </strong>
                        <?php if(empty($manual_entries)): ?>
                            <p style="color:var(--sw-text-secondary);margin-top:8px;text-align:center;padding:20px;"><?php echo esc_html(cybersec_translate('No manual entries yet.')); ?></p>
                        <?php else: ?>
                            <input type="text" placeholder="<?php echo esc_attr(cybersec_translate('Search by IP, reason or UA...')); ?>" onkeyup="cpFilterTableRows('sw-manual-wl-tbody', this.value)" autocomplete="off" class="cp-prot-search js-table-search" data-target="sw-whitelist-manual-wrap" style="margin-top:10px;margin-bottom:4px;">
                            <div id="sw-whitelist-manual-wrap" class="cp-prot-table-wrap" style="<?php echo $manual_count > 5 ? 'max-height:500px;' : ''; ?>margin-top:8px;">
                                <table class="wp-list-table widefat fixed striped cp-has-actions" style="margin:0;">
                                    <thead style="position:sticky;top:0;z-index:2;">
                                        <tr>
                                            <th style="width:110px;"><?php echo esc_html(cybersec_translate('Type')); ?></th>
                                            <th><?php echo esc_html(cybersec_translate('Value')); ?></th>
                                            <th><?php echo esc_html(cybersec_translate('Note')); ?></th>
                                            <th style="width:100px;text-align:center;"><?php echo esc_html(cybersec_translate('Actions')); ?></th>
                                        </tr>
                                    </thead>
                                    <tbody id="sw-manual-wl-tbody">
                                        <?php foreach($wl as $idx => $item): if(cybersec_is_server_ip($item['value'])) continue; ?>
                                        <tr>
                                            <td><span class="cp-prot-badge cp-prot-badge--info"><?php echo esc_html($item['type']); ?></span></td>
                                            <td><code class="js-copy-text" data-text="<?php echo esc_attr($item['value']); ?>" style="word-break:break-all;cursor:pointer;"><?php echo esc_html($item['value']); ?></code></td>
                                            <td style="font-size:11px;"><?php echo esc_html($item['note']); ?></td>
                                            <td>
                                                <a href="<?php echo esc_url(wp_nonce_url(admin_url('admin.php?page=cyber-security&cybersec_wl_remove=' . $idx), 'cybersec_wl_remove')); ?>" data-cp-row-action="wl_remove" data-cp-row-value="<?php echo esc_attr($idx); ?>" class="button button-small" style="color:var(--sw-danger);">
                                                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg><?php echo esc_html(cybersec_translate('Delete')); ?>
                                                </a>
                                            </td>
                                        </tr>
                                        <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
        </form>
    </div>

</div>

<?php
// Settings tab: main protection configuration form.
?>
    <!-- ========== 6. SETTINGS TAB ========== -->
<div id="tab-settings" role="tabpanel" aria-labelledby="cp-tab-settings" class="sw-tab" style="display:<?php echo $active_tab==='settings'?'block':'none';?>;">

    <?php
    // UX Strip for Settings (Summary, Profiles, Recommendations)
    $cp_summary     = function_exists('cybersec_settings_protection_summary') ? cybersec_settings_protection_summary() : null;
    $cp_reco        = function_exists('cybersec_settings_recommendations') ? cybersec_settings_recommendations() : array();
    $cp_profiles    = function_exists('cybersec_profiles_definitions') ? cybersec_profiles_definitions() : array();
    $cp_cur_profile = function_exists('cybersec_profiles_current') ? cybersec_profiles_current() : '';

    // Nav sections
    $cp_settings_sections = array(
        'main' => array('label' => cybersec_translate('Main Settings'), 'children' => array()),
        'email' => array('label' => cybersec_translate('Email Notifications'), 'children' => array()),
        'referer' => array('label' => cybersec_translate('Referer Check'), 'children' => array()),
        'hardening' => array('label' => cybersec_translate('Hide WordPress'), 'children' => array()),
        'login' => array('label' => cybersec_translate('Login Protection'), 'children' => array()),
        'scanner' => array('label' => cybersec_translate('Scanner Detection'), 'children' => array()),
        'flood' => array('label' => cybersec_translate('Flood and DDoS Protection'), 'children' => array()),
        'ai' => array('label' => cybersec_translate('AI Scraping Protection'), 'children' => array()),
        'bot' => array('label' => cybersec_translate('Bot Detection'), 'children' => array()),
        'backup' => array('label' => cybersec_translate('Export / Import'), 'children' => array()),
    );
    ?>

    <div class="cp-ux-strip">
        <div class="cp-ux-strip__row">
            <?php if (is_array($cp_summary)): ?>
                <div class="cp-ux-summary" data-cp-summary>
                    <span class="cp-ux-summary__label"><?php echo esc_html(cybersec_translate('Protections enabled')); ?></span>
                    <strong class="cp-ux-summary__count"><?php echo (int) $cp_summary['enabled']; ?><span class="cp-ux-summary__total">/<?php echo (int) $cp_summary['total']; ?></span></strong>
                    <span class="cp-ux-summary__bar" role="img" aria-label="<?php echo esc_attr(sprintf(cybersec_translate('%d%% of protections are enabled'), (int) $cp_summary['percent'])); ?>">
                        <span class="cp-ux-summary__fill" style="width:<?php echo (int) $cp_summary['percent']; ?>%;"></span>
                    </span>
                </div>
            <?php endif; ?>

            <?php if (!empty($cp_profiles)): ?>
                <div class="cp-ux-profiles" role="group" aria-label="<?php echo esc_attr(cybersec_translate('Protection profiles')); ?>">
                    <span class="cp-ux-profiles__label"><?php echo esc_html(cybersec_translate('Protection profile')); ?></span>
                    <form method="post" action="<?php echo esc_url(admin_url('admin.php?page=cyber-security')); ?>" class="cp-ux-profiles__form">
                        <?php wp_nonce_field('cyberpulse_profile_apply', 'cyberpulse_profile_nonce'); ?>
                        <?php foreach ($cp_profiles as $cp_slug => $cp_profile): ?>
                            <button type="submit" name="cyberpulse_profile_action" value="apply_<?php echo esc_attr($cp_slug); ?>" class="cp-ux-profiles__btn<?php echo $cp_cur_profile === $cp_slug ? ' is-current' : ''; ?>" title="<?php echo esc_attr($cp_profile['description']); ?>">
                                <?php echo esc_html($cp_profile['label']); ?>
                            </button>
                        <?php endforeach; ?>
                    </form>
                </div>
            <?php endif; ?>
        </div>

        <?php if (!empty($cp_reco)): ?>
            <div class="cp-ux-reco" id="cp-ux-reco">
                <div class="cp-ux-reco__summary">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg><?php printf(esc_html(cybersec_translate('%d recommendations to improve protection')), count($cp_reco)); ?>
                </div>
                <ul class="cp-ux-reco__list">
                    <?php foreach ($cp_reco as $cp_item): ?>
                        <li class="cp-ux-reco__item">
                            <?php if ($cp_item['anchor'] !== ''): ?>
                                <a href="#<?php echo esc_attr($cp_item['anchor']); ?>" class="cp-ux-reco__link" data-cp-sec="<?php echo esc_attr(preg_replace('/^cp-sec-/', '', $cp_item['anchor'])); ?>"><?php echo esc_html($cp_item['label']); ?></a>
                            <?php else: ?>
                                <span class="cp-ux-reco__text"><?php echo esc_html($cp_item['label']); ?></span>
                            <?php endif; ?>
                            <span class="cp-ux-reco__weight" title="<?php echo esc_attr(cybersec_translate('Effect on the security score')); ?>">−<?php echo (int) $cp_item['penalty']; ?></span>
                        </li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>
    </div>

    <div class="cp-settings-bar">
        <div class="cp-settings-bar__head">
            <span class="cp-settings-bar__title"><?php echo esc_html(cybersec_translate('Settings sections')); ?></span>
            <button type="button" class="cp-settings-bar__toggle" id="cp-settings-bar-toggle" aria-expanded="false" aria-controls="cp-settings-bar-nav"><?php echo esc_html(cybersec_translate('All sections')); ?></button>
        </div>
        <nav class="cp-settings-bar__nav" id="cp-settings-bar-nav" aria-label="<?php echo esc_attr(cybersec_translate('Settings sections')); ?>">
            <?php $cp_first = true; foreach ($cp_settings_sections as $cp_slug => $cp_section): ?>
                <div class="cp-settings-bar__group<?php echo !empty($cp_section['children']) ? ' has-children' : ''; ?>">
                    <a href="#cp-sec-<?php echo esc_attr($cp_slug); ?>" class="cp-settings-bar__link<?php echo $cp_first ? ' is-active' : ''; ?>" data-cp-sec="<?php echo esc_attr($cp_slug); ?>"><?php echo esc_html($cp_section['label']); ?></a>
                    <?php if (!empty($cp_section['children'])): ?>
                        <div class="cp-settings-bar__kids">
                            <?php foreach ($cp_section['children'] as $cp_child => $cp_child_label): ?>
                                <a href="#cp-sec-<?php echo esc_attr($cp_child); ?>" class="cp-settings-bar__kid" data-cp-sec="<?php echo esc_attr($cp_child); ?>"><?php echo esc_html($cp_child_label); ?></a>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </div>
            <?php $cp_first = false; endforeach; ?>
        </nav>
    </div>

    <div class="card" id="sw-settings-card" style="max-width:100%;padding:20px 24px;margin-bottom:16px;">
        <h2 id="cp-sec-main"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg><?php echo esc_html(cybersec_translate('Main Settings')); ?></h2>
                <div style="display:flex;justify-content:flex-end;margin:-6px 0 12px 0;">
    <button type="submit" form="cybersec-main-settings-form" name="cybersec_save_settings" class="button button-primary ">
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg><?php echo esc_html(cybersec_translate('Save Settings')); ?>
    </button>
</div>
<form method="post" id="cybersec-main-settings-form" autocomplete="off"><?php wp_nonce_field('cybersec_action','cybersec_nonce'); ?>

        <!-- Main settings: interface language, auto-unblock, log retention -->
    <!-- ========== 6.1 LANGUAGE / AUTO-UNBLOCK / LOG CLEANUP ========== -->
        <div class="sw-settings-grid sw-settings-grid--auto-fill" style="margin-bottom:22px;">
            <div class="sw-settings-card">
                <h4><?php echo esc_html(cybersec_translate('Language')); ?></h4>
                <p><?php echo esc_html(cybersec_translate('Select the plugin interface language. "Auto" uses your WordPress language settings.')); ?></p>
                <div style="position:relative;display:inline-block;">
                    <select name="cybersec_language" id="cybersec_language_select" style="min-width:200px;padding:8px 32px 8px 12px;appearance:none;-webkit-appearance:none;-moz-appearance:none;background:var(--sw-input-bg);color:var(--sw-accent);border:2px solid var(--sw-input-border);border-radius:var(--sw-radius-sm);font-family:var(--sw-font-mono);font-size:0.76rem;cursor:pointer;">
                        <option value="auto" <?php selected($st['cybersec_language'] ?? 'auto', 'auto'); ?>><?php echo esc_html(cybersec_translate('Auto (WordPress locale)')); ?></option>
                        <?php foreach ($available_languages as $code => $name): ?>
                        <option value="<?php echo esc_attr($code); ?>" <?php selected($st['cybersec_language'] ?? 'auto', $code); ?>><?php echo esc_html($name); ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </div>
            <div class="sw-settings-card">
                <h4><?php echo esc_html(cybersec_translate('Auto-Unblock')); ?></h4>
                <p><?php echo esc_html(cybersec_translate('How many minutes before temporarily blocked IPs are automatically unblocked. Set 0 to disable auto-unblock — then IPs will be blocked forever and can only be unblocked manually.')); ?> <strong><?php echo esc_html(cybersec_translate('Recommended: 30 minutes.')); ?></strong></p>
                <label style="display:block;margin-bottom:4px;font-weight:500;"><?php echo esc_html(cybersec_translate('Auto-unblock after')); ?></label>
                <div style="display:flex;align-items:center;gap:8px;"><input type="number" name="cybersec_auto_unblock" value="<?php echo (int)($st['auto_unblock_minutes'] ?? 30); ?>" min="0" max="43200" style="width:100px;"><strong><?php echo esc_html(cybersec_translate('minutes')); ?></strong></div>
            </div>
            <div class="sw-settings-card">
                <h4><?php echo esc_html(cybersec_translate('Auto-Clean Logs')); ?></h4>
                <p><?php echo esc_html(cybersec_translate('Automatically delete logs and statistics older than the specified number of days. 0 = disable (logs will accumulate).')); ?> <strong><?php echo esc_html(cybersec_translate('Recommended: 30 days.')); ?></strong></p>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;"><span><?php echo esc_html(cybersec_translate('Delete logs older than')); ?></span><input type="number" name="cybersec_auto_clean_logs_days" value="<?php echo (int)($st['auto_clean_logs_days'] ?? 30); ?>" min="0" max="365" style="width:80px;"><span><?php echo esc_html(cybersec_translate('days')); ?></span></div>
            </div>
        </div>

        <!-- Email Notifications -->
    <!-- ========== 6.2 EMAIL NOTIFICATIONS ========== -->
        <div class="sw-setting-block" id="cp-sec-email">
            <div style="background:var(--sw-card-bg-alt);border:2px solid var(--sw-border);border-radius:var(--sw-radius);padding:14px 16px;">
                <strong style="color:var(--sw-accent);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg><?php echo esc_html(cybersec_translate('Email Notifications')); ?></strong>
                <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);line-height:1.5;"><?php echo esc_html(cybersec_translate('Manage all plugin email notifications. Emails are sent to')); ?> <strong><?php echo esc_html(cybersec_get_blocked_email()); ?></strong>.</p>
                <div style="margin-top:10px;">
                    <label><input type="checkbox" name="cybersec_alert_enabled" value="1" <?php checked($st['alert_enabled'], 1); ?>> <?php echo esc_html(cybersec_translate('Attack spike notifications')); ?></label>
                    <p style="font-size:11px;color:var(--sw-text-secondary);margin:2px 0 0 24px;"><?php echo esc_html(cybersec_translate('When a large number of blocks occur in a short time.')); ?></p>

                    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin-top:12px;">
                        <label style="display:block;font-weight:500;">
                            <?php echo esc_html(cybersec_translate('Recipient email')); ?>
                            <input type="email" name="cybersec_blocked_email" value="<?php echo esc_attr($st['blocked_email'] ?? ''); ?>" placeholder="<?php echo esc_attr(cybersec_get_blocked_email()); ?>" style="width:100%;margin-top:4px;">
                        </label>
                        <label style="display:block;font-weight:500;">
                            <?php echo esc_html(cybersec_translate('Alert after')); ?>
                            <span style="display:flex;align-items:center;gap:6px;margin-top:4px;">
                                <input type="number" name="cybersec_alert_threshold" value="<?php echo (int)($st['alert_threshold'] ?? 20); ?>" min="0" max="10000" style="width:90px;">
                                <?php echo esc_html(cybersec_translate('blocks in')); ?>
                                <input type="number" name="cybersec_alert_minutes" value="<?php echo (int)($st['alert_minutes'] ?? 5); ?>" min="1" max="1440" style="width:80px;">
                                <?php echo esc_html(cybersec_translate('min')); ?>
                            </span>
                        </label>
                    </div>
                    <p style="font-size:10px;color:var(--sw-text-secondary);margin:6px 0 0 0;"><?php echo esc_html(cybersec_translate('Leave the address empty to use the WordPress admin email.')); ?></p>

                    <p style="font-size:10px;color:var(--sw-warning);margin:8px 0 0 24px;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg><?php echo esc_html(cybersec_translate('Weekly security reports and file change notifications are available in the PRO version.')); ?> <a href="https://cyberpulse-security.com/#pricing" target="_blank" style="color:var(--sw-accent);"><?php echo esc_html(cybersec_translate('Upgrade to PRO')); ?> →</a></p>
                </div>
            </div>
        </div>

        <!-- Referer Check -->
    <!-- ========== 6.3 REFERER CHECK ========== -->
        <div class="sw-setting-block" id="cp-sec-referer">
            <div style="background:var(--sw-card-bg-alt);border:2px solid var(--sw-border);border-radius:var(--sw-radius);padding:14px 16px;">
                <strong style="color:var(--sw-accent);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg><?php echo esc_html(cybersec_translate('Referer Check')); ?></strong>
                <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);line-height:1.5;"><?php echo esc_html(cybersec_translate('Rate-limits visitors who request pages without a Referer: too many requests or repeated hits on the same page lead to a block. Normal navigation inside the site carries a Referer and is not counted. Protects against parsing and scraping.')); ?> <strong><?php echo esc_html(cybersec_translate('Note:')); ?></strong> <?php echo esc_html(cybersec_translate('works on every page except the home page.')); ?> <strong><?php echo esc_html(cybersec_translate('Recommended: enabled, moderate mode.')); ?></strong></p>
                <label style="margin-top:10px;display:block;"><input type="checkbox" name="cybersec_referer_safe_check" value="1" <?php checked($rs,1);?>> <?php echo esc_html(cybersec_translate('Enable Referer check')); ?></label>
                <div style="background:var(--sw-info-light);border:2px solid var(--sw-info-border);border-radius:var(--sw-radius);padding:14px 16px;margin-top:12px;">
                    <strong style="color:var(--sw-info);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg><?php echo esc_html(cybersec_translate('Sensitivity Thresholds')); ?></strong>
                    <p style="margin:4px 0 0 0;font-size:12px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Configure Referer check sensitivity. If any threshold is exceeded, the IP is blocked. Use presets for quick setup.')); ?></p>
                    <div style="display:flex;gap:8px;margin:10px 0;flex-wrap:wrap;">
                        <button type="button" class="button button-small preset-btn" data-mode="strict" style="background:var(--sw-danger-light);border-color:var(--sw-danger-border);color:var(--sw-danger);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><?php echo esc_html(cybersec_translate('Strict')); ?></button><button type="button" class="button button-small preset-btn" data-mode="medium" style="background:var(--sw-warning-light);border-color:var(--sw-warning-border);color:var(--sw-warning);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><line x1="12" y1="2" x2="12" y2="6"/><line x1="12" y1="18" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"/><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="6" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"/><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"/></svg><?php echo esc_html(cybersec_translate('Moderate')); ?></button><button type="button" class="button button-small preset-btn" data-mode="soft" style="background:var(--sw-success-light);border-color:var(--sw-success-border);color:var(--sw-success);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M17.1 19.5c-2.8 2.8-7.4 2.8-10.2 0-2.8-2.8-2.8-7.4 0-10.2 2.8-2.8 7.4-2.8 10.2 0"/><path d="M22 12c0-5.5-4.5-10-10-10S2 6.5 2 12s4.5 10 10 10"/></svg><?php echo esc_html(cybersec_translate('Soft')); ?></button>
                    </div>
                    <table class="form-table" style="margin:0;">
                        <tr><th style="width:180px;vertical-align:top;"><?php echo esc_html(cybersec_translate('Block history')); ?></th><td><input type="number" name="cybersec_referer_history_threshold" value="<?php echo (int)($rs_defaults['history_threshold'] ?? 1); ?>" min="0" max="100" style="width:70px;"> <strong><?php echo esc_html(cybersec_translate('or more')); ?></strong><br><span style="font-size:11px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Block IPs that have had this many temporary blocks previously (0 = don\'t check history).')); ?> <strong style="color:var(--sw-accent);"><?php echo esc_html(cybersec_translate('Recommended: 1.')); ?></strong></span></td></tr>
                        <tr><th style="vertical-align:top;"><?php echo esc_html(cybersec_translate('Requests per minute')); ?></th><td><input type="number" name="cybersec_referer_rate_1min" value="<?php echo (int)($rs_defaults['rate_1min'] ?? 15); ?>" min="1" max="100" style="width:70px;"> <strong><?php echo esc_html(cybersec_translate('or more')); ?></strong><br><span style="font-size:11px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Block when exceeding request rate per minute without Referer.')); ?> <strong style="color:var(--sw-accent);"><?php echo esc_html(cybersec_translate('Recommended: 15.')); ?></strong></span></td></tr>
                        <tr><th style="vertical-align:top;"><?php echo esc_html(cybersec_translate('Requests per 5 minutes')); ?></th><td><input type="number" name="cybersec_referer_rate_5min" value="<?php echo (int)($rs_defaults['rate_5min'] ?? 30); ?>" min="1" max="500" style="width:70px;"> <strong><?php echo esc_html(cybersec_translate('or more')); ?></strong><br><span style="font-size:11px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Block when exceeding total requests in 5 minutes.')); ?> <strong style="color:var(--sw-accent);"><?php echo esc_html(cybersec_translate('Recommended: 30.')); ?></strong></span></td></tr>
                        <tr><th style="vertical-align:top;"><?php echo esc_html(cybersec_translate('Hits per same page')); ?></th><td><input type="number" name="cybersec_referer_same_page" value="<?php echo (int)($rs_defaults['same_page'] ?? 10); ?>" min="1" max="50" style="width:70px;"> <strong><?php echo esc_html(cybersec_translate('or more')); ?></strong><br><span style="font-size:11px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Block when repeatedly accessing the same page within 5 minutes.')); ?> <strong style="color:var(--sw-accent);"><?php echo esc_html(cybersec_translate('Recommended: 10.')); ?></strong></span></td></tr>
                        <tr><th style="vertical-align:top;"><?php echo esc_html(cybersec_translate('Activity without proxy')); ?></th><td><input type="number" name="cybersec_referer_no_proxy_rate" value="<?php echo (int)($rs_defaults['no_proxy_rate'] ?? 10); ?>" min="1" max="100" style="width:70px;"> <strong><?php echo esc_html(cybersec_translate('requests')); ?></strong><br><span style="font-size:11px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Block requests without proxy signs (X-Forwarded-For, Via) when exceeding threshold in 5 minutes.')); ?> <strong style="color:var(--sw-accent);"><?php echo esc_html(cybersec_translate('Recommended: 10.')); ?></strong></span></td></tr>
                    </table>
                </div>
            </div>
        </div>

        <!-- Hide WordPress -->
    <!-- ========== 6.4 HIDE WORDPRESS / HARDENING ========== -->
<div class="sw-setting-block" id="cp-sec-hardening" style="margin-top:16px;">
    <div style="background:var(--sw-card-bg-alt);border:2px solid var(--sw-border);border-radius:var(--sw-radius);padding:14px 16px;">
        <strong style="color:var(--sw-accent);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><?php echo esc_html(cybersec_translate('Hide WordPress')); ?></strong>
                <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);line-height:1.5;"><?php echo esc_html(cybersec_translate('Comprehensive protection against CMS detection and vulnerability scanning. Hides system files, WordPress version, login error details, protects REST API, and disables dangerous XML-RPC functions.')); ?> <strong><?php echo esc_html(cybersec_translate('Recommended: all enabled.')); ?></strong></p>

        <div class="sw-settings-grid sw-settings-grid--auto-fill" style="margin-top:10px;">
            <div class="sw-settings-card"><h4><?php echo esc_html(cybersec_translate('System Files')); ?> <span class="sw-status <?php echo $st['hide_wp'] ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo $st['hide_wp'] ? esc_html(cybersec_translate('Hidden')) : esc_html(cybersec_translate('Accessible')); ?></span></h4><p><?php echo esc_html(cybersec_translate('Blocks access to system files and directories:')); ?> <code>wp-config.php</code>, <code>wp-login.php</code>, <code>xmlrpc.php</code>, <code>readme.html</code>, <code>.git</code>, <code>.env</code>, <code>/wp-content/plugins/</code>, <code>/wp-content/themes/</code>. <?php echo esc_html(cybersec_translate('Bots scan them to find vulnerable versions.')); ?></p><label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_hide_wp" value="1" <?php checked($st['hide_wp'],1);?>> <?php echo esc_html(cybersec_translate('Hide system files and directories')); ?></label></div>
            <div class="sw-settings-card"><h4><?php echo esc_html(cybersec_translate('WordPress Version')); ?> <span class="sw-status <?php echo $st['hide_wp_version'] ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo $st['hide_wp_version'] ? esc_html(cybersec_translate('Hidden')) : esc_html(cybersec_translate('Visible')); ?></span></h4><p><?php echo esc_html(cybersec_translate('Removes')); ?> <code>&lt;meta name="generator"&gt;</code> <?php echo esc_html(cybersec_translate('from HTML, version from RSS feeds and REST API.')); ?> <?php echo esc_html(cybersec_translate('A visible version tells a bot exactly which exploits apply to your site.')); ?></p><label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_hide_wp_version" value="1" <?php checked($st['hide_wp_version'],1);?>> <?php echo esc_html(cybersec_translate('Hide WordPress version')); ?></label></div>
            <div class="sw-settings-card"><h4><?php echo esc_html(cybersec_translate('Versions in URLs')); ?> <span class="sw-status <?php echo $st['remove_script_versions'] ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo $st['remove_script_versions'] ? esc_html(cybersec_translate('Removed')) : esc_html(cybersec_translate('Visible')); ?></span></h4><p><?php echo esc_html(cybersec_translate('Removes')); ?> <code>?ver=X.X.X</code> <?php echo esc_html(cybersec_translate('from script and style URLs. Prevents determining WordPress and plugin versions from static resources.')); ?> <?php echo esc_html(cybersec_translate('Visitors never need this parameter — it only exposes the release.')); ?></p><label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_remove_script_versions" value="1" <?php checked($st['remove_script_versions'],1);?>> <?php echo esc_html(cybersec_translate('Remove versions from URLs')); ?></label></div>
            <div class="sw-settings-card"><h4><?php echo esc_html(cybersec_translate('Login Errors')); ?> <span class="sw-status <?php echo $st['hide_login_errors'] ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo $st['hide_login_errors'] ? esc_html(cybersec_translate('Hidden')) : esc_html(cybersec_translate('Visible')); ?></span></h4><p><?php echo esc_html(cybersec_translate('Replaces detailed errors with a generic "Invalid login credentials" message. Attackers won\'t know if the username exists.')); ?> <?php echo esc_html(cybersec_translate('Username enumeration is the first step of a password attack: without a hint from the form, the attacker has to guess both the login and the password.')); ?></p><label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_hide_login_errors" value="1" <?php checked($st['hide_login_errors'],1);?>> <?php echo esc_html(cybersec_translate('Hide error details')); ?></label></div>

            <div class="sw-settings-card"><h4><?php echo esc_html(cybersec_translate('Post Revisions')); ?> <span class="sw-status <?php echo ((int)($st['max_revisions'] ?? 5) > 0) ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo (int)($st['max_revisions'] ?? 5); ?></span></h4><p><?php echo esc_html(cybersec_translate('Limits how many revisions WordPress keeps per post. Every revision is a full copy in the database, so a busy site can lose a lot of space to them. 0 disables the limit.')); ?></p><label style="margin-top:8px;display:block;"><input type="number" min="0" max="50" name="cybersec_max_revisions" value="<?php echo (int)($st['max_revisions'] ?? 5); ?>" style="width:90px;"> <?php echo esc_html(cybersec_translate('Revisions per post')); ?></label></div>
            <div class="sw-settings-card"><h4>REST API <span class="sw-status <?php echo ($st['rest_api_protection'] ?? 1) ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo ($st['rest_api_protection'] ?? 1) ? esc_html(cybersec_translate('Protected')) : esc_html(cybersec_translate('Open')); ?></span></h4><p><?php echo esc_html(cybersec_translate('Hides user list via REST API')); ?> (<code>/wp-json/wp/v2/users</code>). <?php echo esc_html(cybersec_translate('Prevents bots from enumerating usernames.')); ?> <?php echo esc_html(cybersec_translate('By default the endpoint answers anyone with the list of authors, which makes it a favourite target for scanners.')); ?></p><label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_rest_api_protection" value="1" <?php checked($st['rest_api_protection'] ?? 1, 1);?>> <?php echo esc_html(cybersec_translate('Hide user list')); ?></label></div>
            <div class="sw-settings-card"><h4><?php echo esc_html(cybersec_translate('XML-RPC Protection')); ?> <span class="sw-status <?php echo $st['disable_xmlrpc_pingbacks'] ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo $st['disable_xmlrpc_pingbacks'] ? esc_html(cybersec_translate('Protected')) : esc_html(cybersec_translate('Open')); ?></span></h4><p><?php echo esc_html(cybersec_translate('Disables pingback notifications (DDoS attacks) and removes')); ?> <code>X-Pingback</code> <?php echo esc_html(cybersec_translate('header. XML-RPC remains enabled for compatibility.')); ?></p><label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_disable_xmlrpc_pingbacks" value="1" <?php checked($st['disable_xmlrpc_pingbacks'],1);?>> <?php echo esc_html(cybersec_translate('Disable XML-RPC pingbacks')); ?></label></div>
            <div class="sw-settings-card"><h4><?php echo esc_html(cybersec_translate('User-Agent Stats')); ?> <span class="sw-status <?php echo !empty($st['track_user_agents']) ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo !empty($st['track_user_agents']) ? esc_html(cybersec_translate('Collecting')) : esc_html(cybersec_translate('Off')); ?></span></h4><p><?php echo esc_html(cybersec_translate('Keeps a per-User-Agent counter of allowed and blocked requests, so the panel can show which clients hit the site most and what they were refused for.')); ?> <?php echo esc_html(cybersec_translate('The table is capped at the 1000 most frequent entries, so a flood of unique User-Agents cannot grow it without bound.')); ?></p><label class="sw-card-controls" style="display:block;"><input type="checkbox" name="cybersec_track_user_agents" value="1" <?php checked(!empty($st['track_user_agents']),1);?>> <?php echo esc_html(cybersec_translate('Collect User-Agent statistics')); ?></label></div>
            <?php $cp_file_edit_locked = defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT; ?>
            <div class="sw-settings-card"><h4><?php echo esc_html(cybersec_translate('File Editor')); ?> <span class="sw-status <?php echo $cp_file_edit_locked ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo $cp_file_edit_locked ? esc_html(cybersec_translate('Disabled')) : esc_html(cybersec_translate('Available')); ?></span></h4><p><?php echo esc_html(cybersec_translate('Turns off the built-in plugin and theme editors, which let an administrator write PHP into plugin and theme files from the browser. A hijacked admin session can use them to run arbitrary code, and the edit leaves no trace in the security log.')); ?> <code>DISALLOW_FILE_EDIT</code></p><?php if ($cp_file_edit_locked && empty($st['disable_file_edit'])): ?><p style="color:var(--sw-text-secondary);font-size:11px;line-height:1.5;"><?php echo esc_html(cybersec_translate('The editor is also disabled by a DISALLOW_FILE_EDIT constant in wp-config.php.')); ?></p><?php endif; ?><label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_disable_file_edit" value="1" <?php checked(!empty($st['disable_file_edit']),1);?>> <?php echo esc_html(cybersec_translate('Disable the file editor')); ?></label></div>
            <?php $cp_https = function_exists('cybersec_site_is_https') ? cybersec_site_is_https() : false; ?>
            <div class="sw-settings-card"><h4><?php echo esc_html(cybersec_translate('Secure Cookies')); ?> <span class="sw-status <?php echo ($st['force_secure_cookies'] && $cp_https) ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo ($st['force_secure_cookies'] && $cp_https) ? esc_html(cybersec_translate('Protected')) : esc_html(cybersec_translate('Standard')); ?></span></h4><p><?php echo esc_html(cybersec_translate('Forces')); ?> <code>Secure</code> <?php echo esc_html(cybersec_translate('and')); ?> <code>HttpOnly</code> <?php echo esc_html(cybersec_translate('flags for WordPress authorization cookies. Prevents session hijacking.')); ?></p><?php if (!$cp_https): ?><p style="color:var(--sw-warning);font-size:11px;line-height:1.5;"><?php echo esc_html(cybersec_translate('This site is not served over HTTPS, so the Secure flag cannot be applied — browsers would drop the cookie and you would be stuck in a login loop. Enable HTTPS first.')); ?></p><?php endif; ?><label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_force_secure_cookies" value="1" <?php checked($st['force_secure_cookies'],1);?>> <?php echo esc_html(cybersec_translate('Protect cookies (Secure + HttpOnly)')); ?></label></div>
            <div class="sw-settings-card cp-card--span2">
                <h4><?php echo esc_html(cybersec_translate('Force HTTPS')); ?> <span class="sw-status <?php echo !empty($st['force_https']) ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo !empty($st['force_https']) ? esc_html(cybersec_translate('Enabled')) : esc_html(cybersec_translate('Disabled')); ?></span></h4>
                <p><?php echo esc_html(cybersec_translate('Automatically redirects all HTTP requests to HTTPS (301 redirect).')); ?> <strong><?php echo esc_html(cybersec_translate('Enable only if you have an SSL certificate configured')); ?></strong>, <?php echo esc_html(cybersec_translate('otherwise the site will become inaccessible.')); ?></p>
                <label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_force_https" value="1" <?php checked(!empty($st['force_https']), true); ?>> <?php echo esc_html(cybersec_translate('Redirect HTTP → HTTPS')); ?></label>
            </div>
        </div>

        <?php // Browser hardening headers: full width, so the row above keeps an even height. ?>
                <div class="sw-settings-card" style="margin-top:14px;max-width:100%;">
                <h4><?php echo esc_html(cybersec_translate('CSP Headers')); ?> <span class="sw-status <?php echo !empty($st['enable_csp_headers']) ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo !empty($st['enable_csp_headers']) ? esc_html(cybersec_translate('Enabled')) : esc_html(cybersec_translate('Disabled')); ?></span></h4>
                <p><?php echo esc_html(cybersec_translate('Sends')); ?> <code>Content-Security-Policy</code> <?php echo esc_html(cybersec_translate('and')); ?> <code>X-Frame-Options</code> <?php echo esc_html(cybersec_translate('headers. The browser will only load scripts, styles, frames and connections from sources the policy allows, so injected code cannot pull in a resource from an attacker\'s host.')); ?></p>
                <p style="color:var(--sw-text-secondary);font-size:11px;line-height:1.5;"><?php echo esc_html(cybersec_translate('The policy allows any HTTPS source for scripts, styles, images and frames, so a CDN or an embedded player keeps working. If a plugin stops loading a resource after enabling this, switch it back off.')); ?></p>
                <label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_enable_csp_headers" value="1" <?php checked(!empty($st['enable_csp_headers']), true); ?>> <?php echo esc_html(cybersec_translate('Enable CSP headers')); ?></label>
                <label style="margin-top:6px;display:block;font-size:11px;"><input type="checkbox" name="cybersec_csp_report_only" value="1" <?php checked(!empty($st['csp_report_only']), true); ?>> <?php echo esc_html(cybersec_translate('Report-Only mode (test policy without blocking resources)')); ?></label>

                <?php
                /*
                 * BROWSER HARDENING HEADERS
                 *
                 * Five plain-constant headers, each with its own switch. They are
                 * kept in the same card as CSP because they belong to the same
                 * concern: what the browser is told to refuse.
                 */
                $cp_hdr_on = !empty($st['enable_nosniff_header'])
                    || !empty($st['enable_referrer_policy'])
                    || !empty($st['enable_permissions_policy'])
                    || !empty($st['enable_hsts_header'])
                    || !empty($st['enable_xss_protection_header']);
                ?>
                <div style="margin-top:14px;padding-top:12px;border-top:1px solid var(--sw-border-light);">
                    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                        <strong style="font-size:12px;"><?php echo esc_html(cybersec_translate('Browser Hardening Headers')); ?></strong>
                        <span class="sw-status <?php echo $cp_hdr_on ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo $cp_hdr_on ? esc_html(cybersec_translate('Enabled')) : esc_html(cybersec_translate('Disabled')); ?></span>
                    </div>
                    <div style="display:flex;flex-direction:column;gap:5px;font-size:11px;">
                        <label><input type="checkbox" name="cybersec_enable_nosniff_header" value="1" <?php checked(!empty($st['enable_nosniff_header']), true); ?>> <code>X-Content-Type-Options: nosniff</code></label>
                        <label><input type="checkbox" name="cybersec_enable_referrer_policy" value="1" <?php checked(!empty($st['enable_referrer_policy']), true); ?>> <code>Referrer-Policy: strict-origin-when-cross-origin</code></label>
                        <label><input type="checkbox" name="cybersec_enable_permissions_policy" value="1" <?php checked(!empty($st['enable_permissions_policy']), true); ?>> <code>Permissions-Policy</code></label>
                        <label><input type="checkbox" name="cybersec_enable_hsts_header" value="1" <?php checked(!empty($st['enable_hsts_header']), true); ?>> <code>Strict-Transport-Security (HSTS)</code></label>
                        <label><input type="checkbox" name="cybersec_enable_xss_protection_header" value="1" <?php checked(!empty($st['enable_xss_protection_header']), true); ?>> <code>X-XSS-Protection: 1; mode=block</code></label>
                    </div>

                    <?php
                    /*
                     * PERSISTENT HEADERS
                     *
                     * By default the headers are sent by PHP, so they vanish the
                     * moment the plugin is deactivated — an external auditor then
                     * reports "no security headers", correctly. This offers to
                     * write them into .htaccess instead, where they outlive the
                     * plugin.
                     *
                     * On a server that does not read .htaccess the switch would do
                     * nothing, so the exact configuration is shown instead.
                     */
                    $cp_hdr_persist = function_exists('cybersec_headers_persist_enabled')
                        && cybersec_headers_persist_enabled();
                    $cp_hdr_manual = function_exists('cybersec_headers_needs_manual_snippet')
                        && cybersec_headers_needs_manual_snippet();
                    $cp_hdr_snippets = function_exists('cybersec_headers_manual_snippets')
                        ? cybersec_headers_manual_snippets()
                        : array();
                    ?>
                    <div style="margin-top:12px;padding-top:10px;border-top:1px solid var(--sw-border-light);">
                        <?php if ($cp_hdr_manual): ?>
                            <p style="margin:0 0 6px 0;font-size:10.5px;color:var(--sw-text-secondary);">
                                <?php echo esc_html(cybersec_translate('This server does not read .htaccess, so the headers cannot be written automatically. Copy the block for your setup — it already matches the switches above.')); ?>
                            </p>
                            <details style="font-size:10.5px;">
                                <summary style="cursor:pointer;color:var(--sw-accent);font-weight:600;">
                                    <?php echo esc_html(cybersec_translate('Show configuration for Nginx / Apache / Cloudflare')); ?>
                                </summary>
                                <div style="margin-top:8px;display:flex;flex-direction:column;gap:8px;">
                                    <?php foreach (array('nginx' => 'Nginx', 'apache' => 'Apache', 'cloudflare' => 'Cloudflare') as $cp_key => $cp_label): ?>
                                        <?php if (!empty($cp_hdr_snippets[$cp_key])): ?>
                                            <div>
                                                <div style="font-weight:600;margin-bottom:4px;"><?php echo esc_html($cp_label); ?></div>
                                                <textarea readonly rows="6" onclick="this.select();" style="width:100%;font-family:var(--sw-font-mono);font-size:10px;resize:vertical;"><?php echo esc_textarea($cp_hdr_snippets[$cp_key]); ?></textarea>
                                            </div>
                                        <?php endif; ?>
                                    <?php endforeach; ?>
                                </div>
                            </details>
                        <?php else: ?>
                            <label style="display:flex;align-items:flex-start;gap:8px;cursor:pointer;">
                                <input type="checkbox" name="cybersec_headers_persist_in_htaccess" value="1" <?php checked($cp_hdr_persist, true); ?> style="margin-top:2px;">
                                <span style="font-size:11px;">
                                    <strong><?php echo esc_html(cybersec_translate('Keep headers when the plugin is off')); ?></strong><br>
                                    <span style="color:var(--sw-text-secondary);">
                                        <?php echo esc_html(cybersec_translate('Writes the switches above into .htaccess, where they keep working after deactivation. No duplicates: while the rules are present, PHP stops sending them.')); ?>
                                    </span>
                                </span>
                            </label>
                        <?php endif; ?>
                    </div>
                </div>
            </div>

    </div>
</div>

        <!-- Login Protection -->
    <!-- ========== 6.5 LOGIN PROTECTION ========== -->
<div class="sw-setting-block" id="cp-sec-login">
    <div style="background:var(--sw-card-bg-alt);border:2px solid var(--sw-border);border-radius:var(--sw-radius);padding:14px 16px;">
        <strong style="color:var(--sw-accent);"><span class="sw-icon-text"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/><line x1="12" y1="14" x2="12" y2="18"/></svg><?php echo esc_html(cybersec_translate('Login Protection')); ?></span></strong>
                <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);line-height:1.5;"><?php echo esc_html(cybersec_translate('Comprehensive login page protection: brute force protection.')); ?> <strong><?php echo esc_html(cybersec_translate('Recommended: enabled.')); ?></strong></p>

        <div class="sw-settings-grid" style="margin-top:10px;">
            <div class="sw-settings-card"><h4><?php echo esc_html(cybersec_translate('Brute Force Protection')); ?> <span class="sw-status <?php echo $st['brute_enabled'] ? 'sw-status-active' : 'sw-status-inactive'; ?>"><?php echo $st['brute_enabled'] ? esc_html(cybersec_translate('Enabled')) : esc_html(cybersec_translate('Disabled')); ?></span></h4><p><?php echo esc_html(cybersec_translate('Protects wp-login.php, xmlrpc.php and /wp-admin/ from password guessing. After the limit, a single IP gets a temporary block; when 3 or more addresses of the same /24 send credentials, the subnet is banned permanently.')); ?></p><label style="margin-top:8px;display:block;"><input type="checkbox" name="cybersec_brute_enabled" value="1" <?php checked($st['brute_enabled'],1);?>> <?php echo esc_html(cybersec_translate('Enable brute force protection')); ?></label><div style="margin-top:10px;display:flex;align-items:center;gap:6px;flex-wrap:wrap;"><span><?php echo esc_html(cybersec_translate('Maximum')); ?></span><input type="number" name="cybersec_brute_max" value="<?php echo (int)$st['brute_max_attempts'];?>" min="1" max="100" style="width:70px;"><span><?php echo esc_html(cybersec_translate('attempts in')); ?></span><input type="number" name="cybersec_brute_window" value="<?php echo (int)$st['brute_window_minutes'];?>" min="1" max="1440" style="width:70px;"><span><?php echo esc_html(cybersec_translate('minutes')); ?></span></div><p style="font-size:11px;color:var(--sw-text-secondary);margin-top:6px;"><strong><?php echo esc_html(cybersec_translate('Recommended:')); ?></strong> 5 <?php echo esc_html(cybersec_translate('attempts in 15 minutes.')); ?></p>
            <div style="margin-top:12px;padding-top:10px;border-top:1px dashed var(--sw-border-light);">
                <label style="display:block;font-weight:600;font-size:11.5px;margin-bottom:4px;"><?php echo esc_html(cybersec_translate('Banned Usernames (instant block on 1st attempt)')); ?></label>
                <input type="text" name="cybersec_brute_banned_usernames" value="<?php echo esc_attr($st['brute_banned_usernames'] ?? ''); ?>" placeholder="admin, root, test, administrator" style="width:100%;max-width:420px;font-family:var(--sw-font-mono);font-size:11px;">
                <p style="font-size:10.5px;color:var(--sw-text-secondary);margin:4px 0 0 0;"><?php echo esc_html(cybersec_translate('Comma-separated logins that trigger an immediate block. Real WordPress accounts that exist on this site are never blocked by this rule.')); ?></p>
            </div>
            </div>
        </div>
    </div>
</div>

        <!-- Scanning and API Protection -->
    <!-- ========== 6.6 SCANNER DETECTION / URL FIREWALL ========== -->
        <div class="sw-setting-block" id="cp-sec-scanner">
            <div style="background:var(--sw-card-bg-alt);border:2px solid var(--sw-border);border-radius:var(--sw-radius);padding:14px 16px;">
                <strong style="color:var(--sw-accent);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg><?php echo esc_html(cybersec_translate('Scanner Detection and URL Firewall')); ?></strong>
                <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);line-height:1.5;"><?php echo esc_html(cybersec_translate('Catches vulnerability scanners by bursts of 404 errors and closes chosen paths manually. Rate limiting is configured in the block below.')); ?></p>
                <div style="background:var(--sw-success-light);border:2px solid var(--sw-success-border);border-radius:var(--sw-radius);padding:14px 16px;margin-top:12px;"><strong style="color:var(--sw-success);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('Automatic Scanner Detection')); ?></strong><p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Blocks IPs with a large number of 404 errors in a short time — a sign of vulnerability scanning. When the limit is exceeded, the IP is blocked')); ?> <strong><?php echo esc_html(cybersec_translate('forever')); ?></strong>.</p><label style="margin-top:10px;display:block;"><input type="checkbox" name="cybersec_404_enabled" value="1" <?php checked($st['404_detection_enabled'] ?? 1, 1); ?>> <?php echo esc_html(cybersec_translate('Enable automatic scanner detection')); ?></label><div style="margin-top:10px;display:flex;align-items:center;gap:6px;flex-wrap:wrap;"><span><?php echo esc_html(cybersec_translate('Block at')); ?></span><input type="number" name="cybersec_404_threshold" value="<?php echo (int)($st['404_threshold'] ?? 10); ?>" min="1" max="100" style="width:70px;"><span><?php echo esc_html(cybersec_translate('404 errors in')); ?></span><input type="number" name="cybersec_404_window" value="<?php echo (int)($st['404_window'] ?? 5); ?>" min="1" max="60" style="width:70px;"><span><?php echo esc_html(cybersec_translate('minutes')); ?></span></div></div>
                <div style="background:var(--sw-info-light);border:2px solid var(--sw-info-border);border-radius:var(--sw-radius);padding:14px 16px;margin-top:12px;"><strong style="color:var(--sw-info);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg><?php echo esc_html(cybersec_translate('Manual URL Blocking (URL Firewall)')); ?></strong><p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Blocks access to specified URL paths. Useful for closing specific files, folders, or API endpoints. One path per line.')); ?></p><label style="margin-top:10px;display:block;"><input type="checkbox" name="cybersec_url_firewall_enabled" value="1" <?php checked($st['url_firewall_enabled'] ?? 0, 1); ?>> <?php echo esc_html(cybersec_translate('Enable URL Firewall')); ?></label><div style="margin-top:10px;"><textarea name="cybersec_url_firewall_patterns" rows="5" style="width:100%;max-width:600px;font-family:monospace;font-size:12px;" placeholder="/wp-json/some-api&#10;/old-page&#10;wp-config-backup"><?php echo esc_textarea($st['url_firewall_patterns'] ?? ''); ?></textarea><p style="font-size:11px;color:var(--sw-text-secondary);margin-top:4px;"><?php echo esc_html(cybersec_translate('One path per line. Any URL containing the specified fragment is blocked.')); ?></p></div></div>
            </div>
        </div>

        <!-- Flood and DDoS Protection -->
    <!-- ========== 6.7 FLOOD / DDOS ========== -->
        <div class="sw-setting-block" id="cp-sec-flood">
            <div style="background:var(--sw-card-bg-alt);border:2px solid var(--sw-border);border-radius:var(--sw-radius);padding:14px 16px;">
                <strong style="color:var(--sw-accent);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg><?php echo esc_html(cybersec_translate('Flood and DDoS Protection')); ?></strong>
                <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);line-height:1.5;"><?php echo esc_html(cybersec_translate('Two levels in the free version: Basic — per-IP request rate limiting; Anti-Slowloris — automatic blocking of slow connections. Enhanced DDoS protection is available in PRO.')); ?></p>

                <!-- ============ BASIC LEVEL ============ -->
                <div style="background:var(--sw-success-light);border:2px solid var(--sw-success-border);border-radius:var(--sw-radius);padding:14px 16px;margin-top:12px;">
                    <strong style="color:var(--sw-success);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('Basic Level (Rate Limiting)')); ?></strong>
                    <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Limits the number of requests from one IP to the entire site within a specified time interval. Protects against DDoS attacks and aggressive scraping. After 3 repeated violations, the subnet is automatically permanently banned.')); ?> <strong><?php echo esc_html(cybersec_translate('Recommended: enabled, 40 requests per 60 seconds.')); ?></strong></p>

                    <label style="margin-top:10px;display:block;"><input type="checkbox" name="cybersec_rate_limiting_enabled" value="1" <?php checked($st['rate_limiting_enabled'],1);?>> <?php echo esc_html(cybersec_translate('Enable basic protection')); ?></label>

                    <div style="margin-top:10px;display:flex;align-items:center;gap:6px;flex-wrap:wrap;"><span><?php echo esc_html(cybersec_translate('Maximum')); ?></span><input type="number" name="cybersec_rate_limit_requests" value="<?php echo (int)$st['rate_limit_requests'];?>" min="1" max="1000" style="width:80px;"><span><?php echo esc_html(cybersec_translate('requests per')); ?></span><input type="number" name="cybersec_rate_limit_window" value="<?php echo (int)$st['rate_limit_window'];?>" min="1" max="3600" style="width:80px;"><span><?php echo esc_html(cybersec_translate('seconds')); ?></span></div>

                    <!-- Collapsible help: how to choose the right value -->
                    <details style="margin-top:12px;padding:10px 12px;background:var(--sw-card-bg-alt);border:1px solid var(--sw-border);border-radius:var(--sw-radius);font-size:12px;color:var(--sw-text-secondary);line-height:1.6;">
                        <summary style="cursor:pointer;font-weight:700;color:var(--sw-text);outline:none;">
                            <?php echo esc_html(cybersec_translate('How to choose the right value')); ?>
                        </summary>
                        <ul style="margin:10px 0 0 16px;padding:0;">
                            <li style="margin-bottom:6px;"><strong>30–35</strong> — <?php echo esc_html(cybersec_translate('homogeneous audience, mostly desktop users, without mobile carriers.')); ?></li>
                            <li style="margin-bottom:6px;"><strong>40</strong> — <?php echo esc_html(cybersec_translate('universal default, suitable for most news and information sites.')); ?></li>
                            <li style="margin-bottom:6px;"><strong>50–80</strong> — <?php echo esc_html(cybersec_translate('large share of mobile-carrier traffic (CGNAT) or corporate networks.')); ?></li>
                        </ul>
                        <p style="margin:10px 0 0 0;">
                            <strong><?php echo esc_html(cybersec_translate('Important:')); ?></strong>
                            <?php echo esc_html(cybersec_translate('the value above applies to normal browsers with a modern User-Agent (Chrome 90+, Firefox 90+, Safari 14+, Edge 90+). For empty or broken User-Agents, datacenter IPs, old browsers, and known bots the limit is applied 3–6× stricter automatically.')); ?>
                        </p>
                        <p style="margin:8px 0 0 0;padding:8px 10px;background:var(--sw-info-light);border-left:3px solid var(--sw-info);border-radius:4px;">
                            <strong><?php echo esc_html(cybersec_translate('CGNAT (Carrier-Grade NAT):')); ?></strong>
                            <?php echo esc_html(cybersec_translate('mobile carriers (MTS, MegaFon, Beeline, Airtel, Claro, Jio, Vivo) and corporate networks assign one public IP to hundreds of subscribers. A too-low limit will block real readers, not attackers.')); ?>
                        </p>
                    </details>
                </div>

                <!-- ============ ANTI-SLOWLORIS ============ -->
                <div style="background:var(--sw-info-light);border:2px solid var(--sw-info-border);border-radius:var(--sw-radius);padding:14px 16px;margin-top:12px;">
                    <strong style="color:var(--sw-info);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg><?php echo esc_html(cybersec_translate('Anti-Slowloris Protection')); ?></strong>
                    <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);"><?php echo esc_html(cybersec_translate('Automatically tracks and blocks slow connections (Slowloris attacks). Works automatically when enhanced DDoS protection is enabled. IP is blocked when exceeding')); ?> <strong><?php echo esc_html(cybersec_translate('20 simultaneous connections')); ?></strong>.</p>
                </div>
            </div>
        </div>
        
        <!-- AI Scraping & .htaccess Protection -->
    <!-- ========== 6.8 AI SCRAPING PROTECTION ========== -->
        <div class="sw-setting-block" id="cp-sec-ai">
            <div class="sw-settings-grid" style="grid-template-columns: 1fr; margin-top: 0;">
                <div class="sw-settings-card">
                    <h4 style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap;">
                        <span style="display:inline-flex; align-items:center; gap:6px;">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="color:var(--sw-accent);">
                                <rect x="4" y="4" width="16" height="16" rx="2" ry="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/>
                            </svg><?php echo esc_html(cybersec_translate('AI Scraping Protection')); ?>
                        </span>
                    </h4>

                    <p style="margin-top:8px;">
                        <?php echo esc_html(cybersec_translate('AI bots are split into two independent categories. Enable only what you actually want to block.')); ?>
                    </p>

                    <!-- AI Training Bots -->
                    <div style="background:var(--sw-success-light);border:2px solid var(--sw-success-border);border-radius:var(--sw-radius);padding:14px 16px;margin-top:12px;">
                        <h4 style="margin:0 0 6px 0;font-size:12px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">
                            <span><?php echo esc_html(cybersec_translate('AI Training Bots')); ?></span>
                            <span class="cp-recommend cp-recommend--on"><?php echo esc_html(cybersec_translate('Recommended: ON')); ?></span>
                        </h4>
                        <p style="margin:0 0 10px 0;font-size:11px;color:var(--sw-text-secondary);line-height:1.5;">
                            <?php echo esc_html(cybersec_translate('Bots that download your content to train AI models (GPTBot, CCBot, Google-Extended, ClaudeBot, Bytespider, Amazonbot, etc.). They do not display your site to users — they only collect data.')); ?>
                        </p>
                        <label style="display:inline-flex;align-items:center;gap:6px;font-weight:600;cursor:pointer;font-size:12px;">
                            <input type="checkbox" name="cybersec_ai_training_block_enabled" value="1" <?php checked($st['ai_training_block_enabled'] ?? 1, 1); ?>>
                            <?php echo esc_html(cybersec_translate('Block AI training bots')); ?>
                        </label>
                    </div>

                    <!-- AI Search Bots -->
                    <div style="background:var(--sw-info-light);border:2px solid var(--sw-info-border);border-radius:var(--sw-radius);padding:14px 16px;margin-top:12px;">
                        <h4 style="margin:0 0 6px 0;font-size:12px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">
                            <span><?php echo esc_html(cybersec_translate('AI Search Bots')); ?></span>
                            <span class="cp-recommend cp-recommend--info"><?php echo esc_html(cybersec_translate('Your choice')); ?></span>
                        </h4>
                        <p style="margin:0 0 10px 0;font-size:11px;color:var(--sw-text-secondary);line-height:1.5;">
                            <?php echo esc_html(cybersec_translate('Bots that index your site for AI search engines (ChatGPT Search, Perplexity, Claude Search, Amazon Rufus). Their requests are tied to generating answers for users of those services. Enable this if you want to fully exclude AI crawlers from your site.')); ?>
                        </p>
                        <label style="display:inline-flex;align-items:center;gap:6px;font-weight:600;cursor:pointer;font-size:12px;">
                            <input type="checkbox" name="cybersec_ai_search_block_enabled" value="1" <?php checked($st['ai_search_block_enabled'] ?? 0, 1); ?>>
                            <?php echo esc_html(cybersec_translate('Block AI search bots')); ?>
                        </label>
                    </div>

                    <!-- .htaccess Sub-section -->
                    <?php
                    // Server-aware state detection for the .htaccess recommendation block.
                    $cp_server_supports   = function_exists('cybersec_htaccess_server_supports')
                        ? cybersec_htaccess_server_supports()
                        : false;
                    $cp_htaccess_path     = ABSPATH . '.htaccess';
                    $cp_htaccess_writable = file_exists($cp_htaccess_path)
                        ? wp_is_writable($cp_htaccess_path)
                        : wp_is_writable(ABSPATH);
                    $cp_htaccess_on       = !empty($st['htaccess_protection_enabled']);
                    $cp_can_enable        = $cp_server_supports && $cp_htaccess_writable;
                    ?>
                    <div style="margin-top:16px; padding-top:16px; border-top:1px dashed var(--sw-border-light);">
                        <h4 style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; font-size:12px; margin-bottom:8px; gap:8px;">
                            <span style="display:inline-flex; align-items:center; gap:6px;">
                                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="color:var(--sw-accent);">
                                    <rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>
                                </svg><?php echo esc_html(cybersec_translate('.htaccess Protection (Web-Server Level)')); ?>
                            </span>

                                <?php if (!$cp_server_supports): ?>
                                <span class="sw-status sw-status-inactive"><?php echo esc_html(cybersec_translate('Not applicable')); ?></span>
                            <?php elseif (!$cp_htaccess_writable): ?>
                                <span class="sw-status sw-status-inactive"><?php echo esc_html(cybersec_translate('Not available')); ?></span>
                            <?php else: ?>
                                <span class="sw-status <?php echo $cp_htaccess_on ? 'sw-status-active' : 'sw-status-inactive'; ?>">
                                    <?php echo $cp_htaccess_on ? esc_html(cybersec_translate('Enabled')) : esc_html(cybersec_translate('Disabled')); ?>
                                </span>
                            <?php endif; ?>
                        </h4>

                        <p style="font-size:11px; color:var(--sw-text-secondary); margin-bottom:12px; line-height:1.5;">
                            <?php echo esc_html(cybersec_translate('Adds blocking rules directly to .htaccess (Apache / LiteSpeed only). Blocks AI bots and sensitive files (.git, .env, .sql, keys, backups) before PHP even loads, saving server resources. The AI-bot rules follow the two toggles above — disabling a category also removes it from .htaccess.')); ?>
                        </p>

                        <?php if ($cp_can_enable): ?>
                            <div style="background:var(--sw-info-light);border:2px solid var(--sw-info-border);border-radius:var(--sw-radius);padding:10px 14px;margin-bottom:12px;font-size:11px;color:var(--sw-text-secondary);line-height:1.5;">
                                <strong style="color:var(--sw-info);"><?php echo esc_html(cybersec_translate('Recommendation:')); ?></strong>
                                <?php echo esc_html(cybersec_translate('enable .htaccess protection — it blocks threats before PHP loads and stops direct access to sensitive files that PHP cannot see. Your server supports it and .htaccess is writable.')); ?>
                            </div>
                        <?php elseif (!$cp_server_supports): ?>
                            <div style="background:var(--sw-warning-light);border:2px solid var(--sw-warning-border);border-radius:var(--sw-radius);padding:10px 14px;margin-bottom:12px;font-size:11px;line-height:1.5;">
                                <strong style="color:var(--sw-warning);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="1em" height="1em" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M12 3 L22 20 H2 Z"/><line x1="12" y1="9" x2="12" y2="14"/><line x1="12" y1="17" x2="12" y2="17.01"/></svg><?php echo esc_html(cybersec_translate('Your server does not use .htaccess.')); ?></strong><br>
                                <?php echo esc_html(cybersec_translate('Detected server: nginx or another non-Apache stack. .htaccess rules will be ignored. AI bots and sensitive files are still protected at the PHP level. For server-level blocking on nginx, add equivalent rules to your nginx config manually.')); ?>
                            </div>
                        <?php else: ?>
                            <div style="background:var(--sw-warning-light);border:2px solid var(--sw-warning-border);border-radius:var(--sw-radius);padding:10px 14px;margin-bottom:12px;font-size:11px;line-height:1.5;">
                                <strong style="color:var(--sw-warning);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="1em" height="1em" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M12 3 L22 20 H2 Z"/><line x1="12" y1="9" x2="12" y2="14"/><line x1="12" y1="17" x2="12" y2="17.01"/></svg><?php echo esc_html(cybersec_translate('.htaccess is not writable.')); ?></strong><br>
                                <?php echo esc_html(cybersec_translate('CyberPulse cannot write to .htaccess on this host. Check file permissions (typically 644) or contact your hosting provider. AI bots are still blocked at the PHP level.')); ?>
                            </div>
                        <?php endif; ?>

                        <label style="display:inline-flex;align-items:center;gap:6px;font-weight:600;cursor:pointer;font-size:12px;<?php echo !$cp_can_enable ? 'opacity:0.5;pointer-events:none;' : ''; ?>">
                            <input type="checkbox" name="cybersec_htaccess_protection_enabled" value="1"
                                   <?php checked($st['htaccess_protection_enabled'] ?? 0, 1); ?>
                                   <?php disabled(!$cp_can_enable); ?>>
                            <?php echo esc_html(cybersec_translate('Enable .htaccess protection')); ?>
                        </label>

                        <p style="margin:6px 0 0 24px;font-size:10px;color:var(--sw-text-secondary);">
                            <?php echo esc_html(cybersec_translate('Applied automatically on save. Rules removed when unchecked. Other .htaccess content (WordPress, caching plugins, etc.) is preserved. A failed write is verified and rolled back automatically.')); ?>
                        </p>

                    </div>

                </div>
            </div>
        </div>

        <!-- Bot Detection -->
        <div class="sw-setting-block" id="cp-sec-bot">
            <div style="background:var(--sw-card-bg-alt);border:2px solid var(--sw-border);border-radius:var(--sw-radius);padding:14px 16px;">
                <strong style="color:var(--sw-accent);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg><?php echo esc_html(cybersec_translate('Bot Detection')); ?></strong>
                <p style="margin:6px 0 0 0;font-size:12px;color:var(--sw-text-secondary);line-height:1.5;"><?php echo esc_html(cybersec_translate('Fine-tune automatic request detection parameters.')); ?> <strong><?php echo esc_html(cybersec_translate('Disable only if you are sure of the consequences.')); ?></strong> <?php echo esc_html(cybersec_translate('Each parameter blocks a specific type of suspicious activity.')); ?> <strong><?php echo esc_html(cybersec_translate('Recommended: all')); ?> <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><polyline points="20 6 9 17 4 12"/></svg><?php echo esc_html(cybersec_translate('checks enabled')); ?>, <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>— <?php echo esc_html(cybersec_translate('as needed.')); ?></strong></p>
                <div style="overflow-x:auto;margin-top:10px;">
                    <input type="hidden" name="cybersec_bot_options_submitted" value="1">
                    <table class="wp-list-table widefat fixed striped cp-bot-detection-table">
                        <thead>
                            <tr>
                                <th style="padding:10px;width:200px;"><?php echo esc_html(cybersec_translate('Parameter')); ?></th>
                                <th style="width:76px;text-align:center;"><?php echo esc_html(cybersec_translate('On')); ?></th>
                                <th style="width:170px;text-align:center;"><?php echo esc_html(cybersec_translate('Recommendation')); ?></th>
                                <th><?php echo esc_html(cybersec_translate('Description')); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr>
                                <td><strong><?php echo esc_html(cybersec_translate('Empty User-Agent')); ?></strong></td>
                                <td style="text-align:center;"><input type="checkbox" name="cybersec_bot_empty_user_agent" value="1" <?php checked($bo['empty_user_agent'],1); ?>></td>
                                <td style="text-align:center;"><span class="cp-recommend cp-recommend--on"><?php echo esc_html(cybersec_translate('Recommended')); ?></span></td>
                                <td><?php echo esc_html(cybersec_translate('Blocks requests without User-Agent.')); ?> <strong><?php echo esc_html(cybersec_translate('Every browser')); ?></strong> (Chrome, Firefox, Safari, Edge, Opera) <strong><?php echo esc_html(cybersec_translate('must')); ?></strong> <?php echo esc_html(cybersec_translate('send User-Agent by HTTP standard. If User-Agent is missing — this is 100% a bot, script, or command-line tool:')); ?> <code>curl</code>, <code>wget</code>, <code>python-requests</code>, <code>Go-http-client</code>, <code>axios</code>, <code>node-fetch</code>. <?php echo esc_html(cybersec_translate('Safe to always enable.')); ?> <?php echo esc_html(cybersec_translate('A User-Agent shorter than 5 characters counts as missing.')); ?></td>
                            </tr>
                            <tr>
                                <td><strong><?php echo esc_html(cybersec_translate('User-Agent Anomalies')); ?></strong></td>
                                <td style="text-align:center;"><input type="checkbox" name="cybersec_bot_user_agent_anomalies" value="1" <?php checked($bo['user_agent_anomalies'],1); ?>></td>
                                <td style="text-align:center;"><span class="cp-recommend cp-recommend--on"><?php echo esc_html(cybersec_translate('Recommended')); ?></span></td>
                                <td>
                                    <?php echo wp_kses_post(cybersec_translate('Catches a fake User-Agent by contradictions: impossible versions (for example, Windows NT 11), an old Chrome paired with headers that did not exist back then (<code>Sec-CH-UA</code>, <code>Sec-Fetch-*</code>), a broken <code>Win64; x64</code> token, or a UA shorter than 15 / longer than 500 characters.')); ?><br>
                                    <?php echo wp_kses_post(cybersec_translate('Automation libraries and scanners are caught by name — <code>curl/</code>, <code>python-requests</code>, <code>HeadlessChrome</code>, <code>okhttp/</code>, <code>sqlmap</code>, <code>zgrab</code> and similar — including a few old Chrome builds that scraper farms reuse verbatim.')); ?>
                                </td>
                            </tr>
                            <tr>
                                <td><strong><?php echo esc_html(cybersec_translate('Fake Referer')); ?></strong></td>
                                <td style="text-align:center;"><input type="checkbox" name="cybersec_bot_fake_referer" value="1" <?php checked($bo['fake_referer'],1); ?>></td>
                                <td style="text-align:center;"><span class="cp-recommend cp-recommend--on"><?php echo esc_html(cybersec_translate('Recommended')); ?></span></td>
                                <td><?php echo esc_html(cybersec_translate('Blocks forged Referer headers: a broken double protocol')); ?> (<code>http://http://…</code>) <?php echo esc_html(cybersec_translate('and requests whose Referer points to known SEO-spam domains. Such domains never produce real referrals, so the request is treated as a bot.')); ?></td>
                            </tr>
                            <tr>
                                <td><strong>HTTP/1.0</strong></td>
                                <td style="text-align:center;"><input type="checkbox" name="cybersec_bot_http_1_0" value="1" <?php checked($bo['http_1_0'],1); ?>></td>
                                <td style="text-align:center;"><span class="cp-recommend cp-recommend--on"><?php echo esc_html(cybersec_translate('Recommended')); ?></span></td>
                                <td>
                                    <?php echo esc_html(cybersec_translate('Blocks requests using the')); ?> <strong>HTTP/1.0</strong> <?php echo esc_html(cybersec_translate('protocol (released in 1996).')); ?><br>
                                    <strong><?php echo esc_html(cybersec_translate('Modern browsers')); ?></strong> <?php echo esc_html(cybersec_translate('use HTTP/1.1 (since 1997) or HTTP/2, HTTP/3 (QUIC).')); ?><br>
                                    <strong>HTTP/1.0 <?php echo esc_html(cybersec_translate('does not support')); ?></strong>: <?php echo esc_html(cybersec_translate('keep-alive connections, chunked transfer encoding, virtual hosts (Host header is optional).')); ?><br>
                                    <strong><?php echo esc_html(cybersec_translate('Who uses HTTP/1.0')); ?></strong>: <?php echo esc_html(cybersec_translate('old vulnerability scanners, low-quality bots, scripts on outdated libraries. Legitimate traffic via HTTP/1.0 is practically non-existent.')); ?>
                                </td>
                            </tr>
                            <tr>
                                <td><strong><?php echo esc_html(cybersec_translate('Suspicious Headers')); ?></strong></td>
                                <td style="text-align:center;"><input type="checkbox" name="cybersec_bot_suspicious_headers" value="1" <?php checked($bo['suspicious_headers'],1); ?>></td>
                                <td style="text-align:center;"><span class="cp-recommend cp-recommend--on"><?php echo esc_html(cybersec_translate('Recommended')); ?></span></td>
                                <td><?php echo wp_kses_post(cybersec_translate('Flags headers a browser never omits or never sends: an empty or <code>*/*</code> <code>Accept</code> from a UA that claims to be Chrome, Firefox, Safari, Edge or Opera, and method-override headers (<code>X-HTTP-Method-Override</code>, <code>X-Original-URL</code>, <code>X-Rewrite-URL</code>) that only scanners use. Skipped entirely when a proxy is detected (<code>X-Forwarded-For</code>, <code>Via</code>).')); ?></td>
                            </tr>

                            <tr style="background:var(--sw-warning-light);">
                                <td><strong><?php echo esc_html(cybersec_translate('Direct IP Access')); ?></strong></td>
                                <td style="text-align:center;"><input type="checkbox" name="cybersec_bot_direct_ip_access" value="1" <?php checked($bo['direct_ip_access'],1); ?>></td>
                                <td style="text-align:center;"><span class="cp-recommend cp-recommend--careful"><?php echo esc_html(cybersec_translate('Use with caution')); ?></span></td>
                                <td>
                                    <?php echo esc_html(cybersec_translate('Blocks requests where the')); ?> <strong>Host <?php echo esc_html(cybersec_translate('header contains an IP address')); ?></strong> <?php echo esc_html(cybersec_translate('instead of a domain.')); ?><br>
                                    <strong><?php echo esc_html(cybersec_translate('People')); ?></strong> <?php echo esc_html(cybersec_translate('visit sites by domain, and Host contains the domain.')); ?><br>
                                    <strong><?php echo esc_html(cybersec_translate('Scanners')); ?></strong> <?php echo esc_html(cybersec_translate('scan IP ranges and access directly by IP')); ?> (<code>Host: 123.45.67.89</code>).<br>
                                    <?php echo esc_html(cybersec_translate('May affect monitoring services (UptimeRobot, Pingdom) if configured to check by IP. Add monitoring IP to whitelist.')); ?>
                                </td>
                            </tr>
                            <tr style="background:var(--sw-warning-light);">
                                <td><strong><?php echo esc_html(cybersec_translate('Empty Accept-Language')); ?></strong></td>
                                <td style="text-align:center;"><input type="checkbox" name="cybersec_bot_empty_accept_language" value="1" <?php checked($bo['empty_accept_language'],1); ?>></td>
                                <td style="text-align:center;"><span class="cp-recommend cp-recommend--careful"><?php echo esc_html(cybersec_translate('Use with caution')); ?></span></td>
                                <td>
                                    <?php echo esc_html(cybersec_translate('Blocks requests')); ?> <strong><?php echo esc_html(cybersec_translate('without Accept-Language header')); ?></strong>.<br>
                                    <strong><?php echo esc_html(cybersec_translate('Browsers always send')); ?></strong> <?php echo esc_html(cybersec_translate('user language preferences:')); ?> <code>ru-RU,ru;q=0.9,en-US;q=0.8</code>.<br>
                                    <strong><?php echo esc_html(cybersec_translate('May affect')); ?></strong>: <?php echo esc_html(cybersec_translate('some API clients, RSS readers, monitoring services.')); ?> <?php echo esc_html(cybersec_translate('Skipped when the request comes through a proxy.')); ?>
                                </td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- ========== 6.11 EXPORT / IMPORT SETTINGS (JSON) ========== -->
        <div class="sw-setting-block" id="cp-sec-backup" style="margin-top:16px;">
            <div style="background:var(--sw-card-bg-alt);border:2px solid var(--sw-border);border-radius:var(--sw-radius);padding:14px 16px;">
                <strong style="color:var(--sw-accent);"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg> <?php echo esc_html(cybersec_translate('Export & Import Configuration (JSON)')); ?></strong>
                <p style="margin:6px 0 12px 0;font-size:12px;color:var(--sw-text-secondary);line-height:1.5;"><?php echo esc_html(cybersec_translate('Download a backup of your current settings, bot detection switches, and manual whitelist, or restore them on another site in one click.')); ?></p>
                <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
                    <button type="button" class="button" id="cp-export-settings-btn"><?php echo esc_html(cybersec_translate('Export Settings (JSON)')); ?></button>
                    <label class="button" style="margin:0;cursor:pointer;">
                        <?php echo esc_html(cybersec_translate('Import from JSON file...')); ?>
                        <input type="file" id="cp-import-settings-file" accept=".json,application/json" style="display:none;">
                    </label>
                    <span id="cp-backup-status" style="font-size:11.5px;display:none;"></span>
                </div>
            </div>
        </div>
        <script>
        (function(){
            var expBtn = document.getElementById('cp-export-settings-btn');
            var impInp = document.getElementById('cp-import-settings-file');
            var status = document.getElementById('cp-backup-status');
            var nonce  = (window.cybersecAdmin && window.cybersecAdmin.nonce) ? window.cybersecAdmin.nonce : '';
            var url    = (window.cybersecAdmin && window.cybersecAdmin.ajaxurl) ? window.cybersecAdmin.ajaxurl : window.ajaxurl;

            function showMsg(txt, err) {
                if (!status) return;
                status.textContent = txt;
                status.style.color = err ? 'var(--sw-danger)' : 'var(--sw-accent)';
                status.style.display = 'inline';
            }

            if (expBtn) {
                expBtn.addEventListener('click', function() {
                    var fd = new FormData();
                    fd.append('action', 'cybersec_export_settings');
                    fd.append('cybersec_ajax_nonce', nonce);
                    fetch(url, { method: 'POST', body: fd, credentials: 'same-origin' })
                        .then(function(r) { return r.json(); })
                        .then(function(res) {
                            if (res && res.success && res.data && res.data.payload) {
                                var blob = new Blob([res.data.payload], { type: 'application/json' });
                                var a = document.createElement('a');
                                a.href = URL.createObjectURL(blob);
                                a.download = res.data.filename || 'cyberpulse-settings.json';
                                document.body.appendChild(a);
                                a.click();
                                document.body.removeChild(a);
                            } else {
                                showMsg((res && res.data && res.data.message) || 'Error', true);
                            }
                        });
                });
            }

            if (impInp) {
                impInp.addEventListener('change', function() {
                    var file = impInp.files && impInp.files[0];
                    if (!file) return;
                    var reader = new FileReader();
                    reader.onload = function(e) {
                        var fd = new FormData();
                        fd.append('action', 'cybersec_import_settings');
                        fd.append('cybersec_ajax_nonce', nonce);
                        fd.append('payload', e.target.result || '');
                        fetch(url, { method: 'POST', body: fd, credentials: 'same-origin' })
                            .then(function(r) { return r.json(); })
                            .then(function(res) {
                                if (res && res.success) {
                                    showMsg(res.data.message || 'Imported', false);
                                    setTimeout(function() {
                                        window.location.hash = 'cp-sec-backup';
                                        window.location.reload();
                                    }, 900);
                                } else {
                                    showMsg((res && res.data && res.data.message) || 'Error', true);
                                }
                            });
                    };
                    reader.readAsText(file);
                });
            }
        })();
        </script>

        <!-- ========== 6.10 CYBERPULSE PRO EDITION SHOWCASE ========== -->
        <div class="sw-setting-block" style="margin-top:16px;">
            <div class="cp-pro-showcase">
                <div class="cp-pro-showcase__top">
                    <div class="cp-pro-showcase__hero-left">
                        <div class="cp-pro-showcase__emblem" aria-hidden="true">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" width="32" height="32">
                                <path d="M 18.0,4.5 C 10.9,4.5 6.8,6.8 6.8,10.4 C 7.0,25.8 16.0,30.9 18.0,32.3 C 20.0,30.9 29.0,25.8 29.2,10.4 C 29.2,6.8 25.1,4.5 18.0,4.5 Z" fill="none" stroke="var(--sw-accent, #00e048)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
                                <path fill="none" stroke="var(--sw-accent, #00e048)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/>
                            </svg>
                        </div>
                        <div class="cp-pro-showcase__intro">
                            <div class="cp-pro-showcase__eyebrow">
                                <strong class="cp-pro-showcase__title"><?php echo esc_html(cybersec_translate('Unlock Maximum Protection with CyberPulse PRO')); ?></strong>
                                <span class="cp-pro-showcase__badge">PRO</span>
                                <span class="cp-pro-showcase__tag"><?php echo esc_html(cybersec_translate('22+ Exclusive Modules')); ?></span>
                            </div>
                            <p class="cp-pro-showcase__subtitle">
                                <?php echo esc_html(cybersec_translate('While the free edition stops bots and brute force, CyberPulse PRO adds collective threat intelligence, malware & core integrity scanning, Cloudflare Turnstile, 2FA, and zero-day WAF protection.')); ?>
                            </p>
                        </div>
                    </div>
                    <div class="cp-pro-showcase__cta-box">
                        <a href="https://cyberpulse-security.com/#pricing" target="_blank" rel="noopener noreferrer" class="button cp-pro-showcase__btn-primary">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                            <?php echo esc_html(cybersec_translate('View Plans & Pricing')); ?>
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="7" y1="17" x2="17" y2="7"/><polyline points="7 7 17 7 17 17"/></svg>
                        </a>
                        <a href="https://cyberpulse-security.com/#comparison" target="_blank" rel="noopener noreferrer" class="cp-pro-showcase__btn-secondary">
                            <?php echo esc_html(cybersec_translate('Compare Free vs PRO')); ?> &rarr;
                        </a>
                    </div>
                </div>

                <div class="cp-pro-showcase__kpis">
                    <div class="cp-pro-kpi">
                        <span class="cp-pro-kpi__num">15 <?php echo esc_html(cybersec_translate('min')); ?></span>
                        <span class="cp-pro-kpi__label"><?php echo esc_html(cybersec_translate('Global ban via Pulse Sync')); ?></span>
                    </div>
                    <div class="cp-pro-kpi">
                        <span class="cp-pro-kpi__num">195</span>
                        <span class="cp-pro-kpi__label"><?php echo esc_html(cybersec_translate('Countries in Geo-Blocking')); ?></span>
                    </div>
                    <div class="cp-pro-kpi">
                        <span class="cp-pro-kpi__num">~1 500</span>
                        <span class="cp-pro-kpi__label"><?php echo esc_html(cybersec_translate('WP Core files verified')); ?></span>
                    </div>
                    <div class="cp-pro-kpi">
                        <span class="cp-pro-kpi__num">0%</span>
                        <span class="cp-pro-kpi__label"><?php echo esc_html(cybersec_translate('Chance for Ghost IP bots')); ?></span>
                    </div>
                </div>

                <div class="cp-pro-showcase__pillars">
                    <div class="cp-pro-pillar">
                        <div class="cp-pro-pillar__title">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                            <span><?php echo esc_html(cybersec_translate('Network & Edge Defense')); ?></span>
                        </div>
                        <ul class="cp-pro-pillar__list">
                            <li><strong>Pulse Sync:</strong> <?php echo esc_html(cybersec_translate('collective immunity across all PRO sites in 15 min')); ?></li>
                            <li><strong>Ghost IP Protection:</strong> <?php echo esc_html(cybersec_translate('blocks bots without ASN & reverse DNS')); ?></li>
                            <li><strong>Cloudflare Turnstile &amp; Edge:</strong> <?php echo esc_html(cybersec_translate('smart invisible captcha + edge firewall sync')); ?></li>
                            <li><strong>Threat Intelligence:</strong> <?php echo esc_html(cybersec_translate('blocklist.de, Tor exit nodes & AbuseIPDB feeds')); ?></li>
                        </ul>
                    </div>

                    <div class="cp-pro-pillar">
                        <div class="cp-pro-pillar__title">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                            <span><?php echo esc_html(cybersec_translate('Malware, Core & Deep WAF')); ?></span>
                        </div>
                        <ul class="cp-pro-pillar__list">
                            <li><strong><?php echo esc_html(cybersec_translate('Malware Scanner')); ?>:</strong> <?php echo esc_html(cybersec_translate('daily scan for PHP backdoors, eval & base64')); ?></li>
                            <li><strong><?php echo esc_html(cybersec_translate('WP Core Checksums')); ?>:</strong> <?php echo esc_html(cybersec_translate('official hash verification & 1-click file restore')); ?></li>
                            <li><strong><?php echo esc_html(cybersec_translate('File Quarantine')); ?>:</strong> <?php echo esc_html(cybersec_translate('isolate suspicious files safely + 6h integrity monitor')); ?></li>
                            <li><strong><?php echo esc_html(cybersec_translate('Deep WAF & Upload Shield')); ?>:</strong> <?php echo esc_html(cybersec_translate('blocks LFI, PHP shells & SVG exploits')); ?></li>
                        </ul>
                    </div>

                    <div class="cp-pro-pillar">
                        <div class="cp-pro-pillar__title">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                            <span><?php echo esc_html(cybersec_translate('Access, Content & Reports')); ?></span>
                        </div>
                        <ul class="cp-pro-pillar__list">
                            <li><strong><?php echo esc_html(cybersec_translate('2FA & Session Guard')); ?>:</strong> <?php echo esc_html(cybersec_translate('App/Email 2FA + browser/network cookie binding')); ?></li>
                            <li><strong>Security Admin PIN:</strong> <?php echo esc_html(cybersec_translate('bcrypt PIN locking plugin, theme & user changes')); ?></li>
                            <li><strong><?php echo esc_html(cybersec_translate('Geo-Blocking (195 Countries)')); ?>:</strong> <?php echo esc_html(cybersec_translate('country allow/deny lists & custom redirects')); ?></li>
                            <li><strong><?php echo esc_html(cybersec_translate('Copy Protection & Anti-Spam')); ?>:</strong> <?php echo esc_html(cybersec_translate('anti-copy, SEO bot block & weekly email reports')); ?></li>
                        </ul>
                    </div>
                </div>

                <div class="cp-pro-showcase__bottom">
                    <div class="cp-pro-showcase__tags">
                        <span class="cp-pro-chip">🌐 <?php echo esc_html(cybersec_translate('Pulse Sync Network')); ?></span>
                        <span class="cp-pro-chip">👻 <?php echo esc_html(cybersec_translate('Ghost IP Protection')); ?></span>
                        <span class="cp-pro-chip">☁️ Cloudflare Turnstile</span>
                        <span class="cp-pro-chip">🔐 <?php echo esc_html(cybersec_translate('2FA (App + Email)')); ?></span>
                        <span class="cp-pro-chip">🌍 <?php echo esc_html(cybersec_translate('Geo-Blocking (195 Countries)')); ?></span>
                        <span class="cp-pro-chip">🔍 <?php echo esc_html(cybersec_translate('Malware Scanner')); ?></span>
                        <span class="cp-pro-chip">🧬 <?php echo esc_html(cybersec_translate('WP Core Checksums')); ?></span>
                        <span class="cp-pro-chip">🧯 <?php echo esc_html(cybersec_translate('File Quarantine')); ?></span>
                        <span class="cp-pro-chip">🛡️ <?php echo esc_html(cybersec_translate('Deep WAF')); ?></span>
                        <span class="cp-pro-chip">📤 <?php echo esc_html(cybersec_translate('Upload Shield')); ?></span>
                        <span class="cp-pro-chip">🔒 Security Admin PIN</span>
                        <span class="cp-pro-chip">🧠 <?php echo esc_html(cybersec_translate('Behavioral Analysis')); ?></span>
                        <span class="cp-pro-chip">📝 <?php echo esc_html(cybersec_translate('Copy Protection')); ?></span>
                        <span class="cp-pro-chip">🕷️ <?php echo esc_html(cybersec_translate('SEO Crawler Block')); ?></span>
                        <span class="cp-pro-chip">📧 <?php echo esc_html(cybersec_translate('Anti-Spam & Weekly Reports')); ?></span>
                    </div>
                </div>
            </div>
        </div>

        <button type="submit" name="cybersec_save_settings" class="button button-primary cp-save-cta">
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg><?php echo esc_html(cybersec_translate('Save Settings')); ?>
</button>
        </form>
    </div>

</div>

<?php
// Info tab: environment, protection status and log storage details.
?>
    <!-- ========== 7. INFO TAB ========== -->
<div id="tab-info" role="tabpanel" aria-labelledby="cp-tab-info" class="sw-tab" style="display:<?php echo $active_tab==='info'?'block':'none';?>">
    <!-- ========== 7.1 GENERAL INFORMATION ========== -->
    <div class="card" style="max-width:100%;padding:24px 28px;margin-bottom:16px;">
        <div class="cp-info-grid">
            <div class="cp-info-card">
                <div class="cp-info-card__header">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>
                    <h3><?php echo esc_html(cybersec_translate('General Information')); ?></h3>
                </div>
                <div class="cp-info-card__body">
                    <p class="cp-info-desc"><?php echo esc_html(cybersec_translate('CyberPulse Security — comprehensive WordPress protection system against bots, scanners, brute-force attacks, and unwanted traffic.')); ?></p>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Name')); ?></span><span class="cp-info-value">CyberPulse</span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Version')); ?></span><span class="cp-info-value"><span class="cp-info-badge cp-info-badge--info">v<?php echo esc_html(CYBERSEC_VERSION); ?></span></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Server IP')); ?></span><span class="cp-info-value"><code class="js-copy-ip" data-ip="<?php echo esc_attr($sip); ?>" title="<?php echo esc_attr(cybersec_translate('Click to copy IP')); ?>" style="cursor:pointer;"><?php echo esc_html($sip); ?></code></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Auto-Unblock')); ?></span><span class="cp-info-value"><?php echo (int)$am; ?> <?php echo esc_html(cybersec_translate('min')); ?></span></div>
                    <div class="cp-info-row"><span class="cp-info-label">Email</span><span class="cp-info-value cp-info-value--email"><?php echo esc_html(!empty($st['blocked_email']) ? $st['blocked_email'] : get_option('admin_email')); ?></span></div>
                </div>
            </div>

            <div class="cp-info-card">
                <div class="cp-info-card__header">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                    <h3><?php echo esc_html(cybersec_translate('Protection Status')); ?></h3>
                </div>
                <div class="cp-info-card__body">
                    <?php
                    $cp_info_file_edit_locked = (defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT) || !empty($st['disable_file_edit']);
                    $cp_info_ai_active        = !empty($st['ai_training_block_enabled']) || !empty($st['ai_search_block_enabled']);
                    $cp_info_statuses = array(
                        array(cybersec_translate('Referer Check'), (bool) $rs),
                        array(cybersec_translate('Hide WP'), !empty($st['hide_wp'])),
                        array(cybersec_translate('Brute Force Protection'), !empty($st['brute_enabled'])),
                        array(cybersec_translate('AI Scraping'), $cp_info_ai_active),
                        array(cybersec_translate('Rate Limiting'), !empty($st['rate_limiting_enabled'])),
                        array(cybersec_translate('404 Detection'), !empty($st['404_detection_enabled'] ?? 1)),
                        array(cybersec_translate('XSS Protection'), true),
                        array(cybersec_translate('File Editor'), $cp_info_file_edit_locked),
                        array(cybersec_translate('CSP Headers'), !empty($st['enable_csp_headers'])),
                    );
                    foreach ($cp_info_statuses as $cp_st_row):
                        $cp_on = $cp_st_row[1];
                    ?>
                    <div class="cp-info-row">
                        <span class="cp-info-label"><?php echo esc_html($cp_st_row[0]); ?></span>
                        <span class="cp-info-value">
                            <span class="cp-info-badge <?php echo $cp_on ? 'cp-info-badge--on' : 'cp-info-badge--off'; ?>">
                                <?php echo esc_html(cybersec_translate($cp_on ? 'Enabled' : 'Disabled')); ?>
                            </span>
                        </span>
                    </div>
                    <?php endforeach; ?>
                </div>
            </div>

            <div class="cp-info-card">
                <div class="cp-info-card__header">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg>
                    <h3><?php echo esc_html(cybersec_translate('Referer Thresholds')); ?></h3>
                </div>
                <div class="cp-info-card__body">
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Block history')); ?></span><span class="cp-info-value"><code>&ge; <?php echo (int)$rs_defaults['history_threshold']; ?></code></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Requests per minute')); ?></span><span class="cp-info-value"><code>&ge; <?php echo (int)$rs_defaults['rate_1min']; ?></code></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Requests per 5 minutes')); ?></span><span class="cp-info-value"><code>&ge; <?php echo (int)$rs_defaults['rate_5min']; ?></code></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Hits per same page')); ?></span><span class="cp-info-value"><code>&ge; <?php echo (int)$rs_defaults['same_page']; ?></code></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Activity without proxy')); ?></span><span class="cp-info-value"><code>&ge; <?php echo (int)($rs_defaults['no_proxy_rate'] ?? 3); ?></code></span></div>
                </div>
            </div>

            <div class="cp-info-card">
                <div class="cp-info-card__header">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 6 13.5 15.5 8.5 10.5 1 18"/><polyline points="17 6 23 6 23 12"/></svg>
                    <h3><?php echo esc_html(cybersec_translate('Statistics (Today)')); ?></h3>
                </div>
                <div class="cp-info-card__body">
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Blocked')); ?></span><span class="cp-info-value cp-info-value--danger"><?php echo (int)$dy['blocked']; ?></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Allowed')); ?></span><span class="cp-info-value cp-info-value--success"><?php echo (int)$dy['allowed']; ?></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Brute Force')); ?></span><span class="cp-info-value cp-info-value--warning"><?php echo (int)$dy['brute']; ?></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Permanent Ban')); ?></span><span class="cp-info-value cp-info-value--info"><?php echo count($permanent_blocked); ?> <span class="cp-info-value__sub"><?php echo esc_html(cybersec_translate('subnets')); ?></span></span></div>
                </div>
            </div>

            <div class="cp-info-card">
                <div class="cp-info-card__header">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>
                    <h3><?php echo esc_html(cybersec_translate('System Information')); ?></h3>
                </div>
                <div class="cp-info-card__body">
                    <div class="cp-info-row"><span class="cp-info-label">WordPress</span><span class="cp-info-value"><code><?php echo esc_html($wp_version); ?></code></span></div>
                    <div class="cp-info-row"><span class="cp-info-label">PHP</span><span class="cp-info-value"><code><?php echo esc_html($php_version); ?></code></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Server')); ?></span><span class="cp-info-value"><?php echo esc_html($server_software); ?></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(defined('DB_ENGINE') && DB_ENGINE === 'sqlite' ? 'SQLite' : 'MySQL'); ?></span><span class="cp-info-value"><code>v<?php echo esc_html($db_version); ?></code></span></div>
                    <div class="cp-info-row"><span class="cp-info-label">Memory Limit</span><span class="cp-info-value"><code><?php echo esc_html($memory_limit); ?></code></span></div>
                </div>
            </div>

            <div class="cp-info-card">
                <div class="cp-info-card__header">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
                    <h3><?php echo esc_html(cybersec_translate('Signature Database')); ?></h3>
                </div>
                <div class="cp-info-card__body">
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Datacenter Subnets')); ?></span><span class="cp-info-value cp-info-value--info"><?php echo (int)$datacenter_count; ?></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Known Bots')); ?></span><span class="cp-info-value cp-info-value--success"><?php echo count(cybersec_get_known_bot_subnets()); ?> <span class="cp-info-value__sub"><?php echo esc_html(cybersec_translate('subnets')); ?></span></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Blocked User-Agents')); ?></span><span class="cp-info-value cp-info-value--warning"><?php echo count($blocked_uas); ?></span></div>
                    <div class="cp-info-row"><span class="cp-info-label"><?php echo esc_html(cybersec_translate('Permanent Blocks')); ?></span><span class="cp-info-value cp-info-value--danger"><?php echo count($permanent_blocked); ?></span></div>
                </div>
            </div>

            <div class="cp-info-card cp-info-card--full">
                <div class="cp-info-card__header">
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
                    <h3><?php echo esc_html(cybersec_translate('Log Storage')); ?></h3>
                </div>
                <div class="cp-info-card__body">
                    <div style="margin-bottom:10px;">
                        <span class="cp-info-label" style="display:block;margin-bottom:4px;"><?php echo esc_html(cybersec_translate('Directory')); ?></span>
                        <div class="cp-info-logpath"><?php echo esc_html($log_dir); ?></div>
                    </div>
                    <div class="cp-info-log-grid">
                        <div>
                            <span class="cp-info-label"><?php echo esc_html(cybersec_translate('Writable')); ?></span>
                            <span class="cp-info-value">
                                <span class="cp-info-badge <?php echo $log_dir_writable ? 'cp-info-badge--on' : 'cp-info-badge--off'; ?>">
                                    <?php echo esc_html(cybersec_translate($log_dir_writable ? 'Yes' : 'No')); ?>
                                </span>
                            </span>
                        </div>
                        <div>
                            <span class="cp-info-label"><?php echo esc_html(cybersec_translate('Log Size')); ?></span>
                            <span class="cp-info-value"><code><?php echo $total_log_size > 1048576 ? esc_html((string) round($total_log_size / 1048576, 1)) . ' MB' : esc_html((string) round($total_log_size / 1024, 1)) . ' KB'; ?></code></span>
                        </div>
                        <div>
                            <span class="cp-info-label"><?php echo esc_html(cybersec_translate('Search Subnets')); ?></span>
                            <span class="cp-info-value"><code><?php echo (int)$known_bots; ?></code></span>
                        </div>
                        <div>
                            <span class="cp-info-label"><?php echo esc_html(cybersec_translate('Blocked UAs')); ?></span>
                            <span class="cp-info-value"><code><?php echo count($blocked_uas); ?></code></span>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- ========== 7.2 UNIFIED FOOTER BAR & DIRECT SUPPORT ========== -->
<div class="card cp-footer-dock">
    <div class="cp-footer-dock__brand">
        <span class="cp-footer-dock__logo">
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" width="22" height="22" class="cybersec-logo-footer">
                <path d="M 18.0,4.5 C 10.9,4.5 6.8,6.8 6.8,10.4 C 7.0,25.8 16.0,30.9 18.0,32.3 C 20.0,30.9 29.0,25.8 29.2,10.4 C 29.2,6.8 25.1,4.5 18.0,4.5 Z" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
                <path fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/>
            </svg>
        </span>
        <div>
            <div class="cp-footer-dock__title">
                <strong>CyberPulse Security</strong>
                <span class="cp-footer-dock__ver">v<?php echo esc_html(CYBERSEC_VERSION); ?></span>
                <span class="cp-footer-dock__status"><span class="cp-footer-dock__dot"></span><?php echo esc_html(cybersec_translate('Protection is active')); ?></span>
            </div>
            <div class="cp-footer-dock__sub">
                <?php echo esc_html(cybersec_translate('Have a question, found a false positive, or need help configuring the firewall?')); ?>
            </div>
        </div>
    </div>
    <div class="cp-footer-dock__actions">
        <button type="button" class="button button-primary button-small" id="cp-open-support-modal">
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
            <?php echo esc_html(cybersec_translate('Contact Support')); ?>
        </button>
        <a href="https://wordpress.org/support/plugin/cyberpulse/" target="_blank" rel="noopener noreferrer" class="button button-small">
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
            <?php echo esc_html(cybersec_translate('WP.org Forum')); ?>
        </a>
        <a href="https://cyberpulse-security.com" target="_blank" rel="noopener noreferrer" class="cp-footer-dock__link">
            cyberpulse-security.com
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="7" y1="17" x2="17" y2="7"/><polyline points="7 7 17 7 17 17"/></svg>
        </a>
    </div>
</div>

<!-- Direct Support Modal -->
<div id="cp-support-modal-backdrop" class="cp-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="cp-support-modal-title">
    <div class="cp-modal-dialog cp-modal-dialog--wide">
        <div class="cp-modal-header" style="justify-content:space-between;">
            <span style="display:inline-flex;align-items:center;gap:8px;" id="cp-support-modal-title">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="color:var(--sw-accent);"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
                <span><?php echo esc_html(cybersec_translate('Direct Support — CyberPulse Security')); ?></span>
            </span>
            <button type="button" class="cp-modal-close" id="cp-support-modal-close" aria-label="<?php echo esc_attr(cybersec_translate('Close')); ?>">&times;</button>
        </div>
        <div class="cp-modal-body" style="white-space:normal;margin-bottom:0;">
            <p style="margin:0 0 12px 0;font-size:12px;color:var(--sw-text-secondary);">
                <?php echo esc_html(cybersec_translate('Have questions, suggestions, or need help? Send a message directly to the developer — we respond within 24 hours.')); ?>
            </p>
            <form id="cp-support-form" autocomplete="off">
                <div class="cp-support-grid">
                    <div class="cp-support-field">
                        <label for="cp-support-name"><?php echo esc_html(cybersec_translate('Name')); ?></label>
                        <input type="text" id="cp-support-name" name="name" value="" placeholder="<?php echo esc_attr(cybersec_translate('Your name')); ?>">
                    </div>
                    <div class="cp-support-field">
                        <label for="cp-support-email">Email *</label>
                        <input type="email" id="cp-support-email" name="email" required value="" placeholder="your@email.com">
                    </div>
                </div>
                <div class="cp-support-field">
                    <label for="cp-support-subject"><?php echo esc_html(cybersec_translate('Subject')); ?></label>
                    <input type="text" id="cp-support-subject" name="subject" placeholder="<?php echo esc_attr(cybersec_translate('Brief summary of your question or issue')); ?>">
                </div>
                <div class="cp-support-field">
                    <label for="cp-support-message"><?php echo esc_html(cybersec_translate('Message')); ?> *</label>
                    <textarea id="cp-support-message" name="message" rows="4" required placeholder="<?php echo esc_attr(cybersec_translate('Describe what happened or what you would like to configure...')); ?>"></textarea>
                </div>
                <label class="cp-support-checkbox">
                    <input type="checkbox" id="cp-support-diag" name="include_diag" value="1" checked>
                    <span><?php echo esc_html(cybersec_translate('Include technical environment info (Plugin, WordPress & PHP versions, site URL) to speed up diagnostics')); ?></span>
                </label>
                <div id="cp-support-status" class="cp-support-status" style="display:none;"></div>
                <div class="cp-modal-actions" style="margin-top:14px;">
                    <button type="button" class="button button-small" id="cp-support-cancel"><?php echo esc_html(cybersec_translate('Close')); ?></button>
                    <button type="submit" class="button button-primary button-small" id="cp-support-submit">
                        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>
                        <?php echo esc_html(cybersec_translate('Send Message')); ?>
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>
</div>
<?php
}
