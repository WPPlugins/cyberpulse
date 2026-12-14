<?php
/**
 * Admin-only UI: menu, dashboard widget, security score.
 * Loaded only in wp-admin / admin-ajax / WP-CLI.
 */
if (!defined('ABSPATH')) exit;

function cybersec_add_admin_menu(){ 
    $icon_svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" width="32" height="32">
        <path d="M 18.0,4.5 C 10.9,4.5 6.8,6.8 6.8,10.4 C 7.0,25.8 16.0,30.9 18.0,32.3 C 20.0,30.9 29.0,25.8 29.2,10.4 C 29.2,6.8 25.1,4.5 18.0,4.5 Z" fill="#ffffff" stroke="none" />
        <path fill="none" stroke="#1a1e18" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/>
    </svg>';
    
    add_menu_page(
        'CyberPulse',
        'CyberPulse',
        'manage_options',
        'cyber-security',
        'cybersec_admin_page',
        'data:image/svg+xml;base64,' . base64_encode($icon_svg),
        30
    ); 
}

function cybersec_add_dashboard_widget() { 
    $shield_svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" width="28" height="28" style="vertical-align:middle;position:relative;top:1px;flex-shrink:0;"><path fill="none" stroke="var(--sw-accent, #00e048)" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/></svg>';
    
    wp_add_dashboard_widget(
        'cybersec_dashboard_widget', 
        '<span style="display:inline-flex;align-items:center;gap:3px;">' . $shield_svg . ' ' . esc_html('CyberPulse Security') . '</span>', 
        'cybersec_dashboard_widget_content'
    ); 
    
    add_action('admin_enqueue_scripts', function($hook) {
        if ($hook === 'index.php') {
            wp_enqueue_style(
                'cyberpulse-widget',
                plugin_dir_url(dirname(__DIR__) . '/cyberpulse.php') . 'assets/css/cyberpulse-widget.css',
                array(),
                CYBERSEC_VERSION
            );
            $dash_css = '#cybersec_dashboard_widget h2{justify-content:flex-start!important}#cybersec_dashboard_widget h2 span{display:inline-flex!important;align-items:center!important}';
            wp_add_inline_style('cyberpulse-widget', $dash_css);
        }
    });
}

function cybersec_dashboard_widget_content() {
    $dy = cybersec_get_daily_stats(); $to = cybersec_get_top_offenders(3); $tb = cybersec_temp_blocks_all(); $permanent = cybersec_get_permanent_blocked_subnets(); $brute = get_option(CYBERSEC_BRUTE_OPTION, array()); $settings = cybersec_get_settings(); $score = cybersec_get_security_score();
    $active_brute = 0; $n = time(); foreach ($brute as $d) { if (isset($d['first']) && $d['first'] > $n - ((int)$settings['brute_window_minutes'] * 60)) $active_brute++; }
    $total_blocked = (int)$dy['blocked']; $total_brute = (int)$dy['brute']; $total_allowed = (int)$dy['allowed']; $active_threats = $active_brute + count($tb);
    ?>
    <div class="cs-dash-wrap"><div class="cs-dash-stats"><div class="cs-dash-stat"><div class="cs-dash-stat-num" style="color:#c02020;"><?php echo (int)$total_blocked; ?></div><div class="cs-dash-stat-label"><?php echo esc_html(cybersec_translate('Blocked')); ?></div></div><div class="cs-dash-stat"><div class="cs-dash-stat-num" style="color:#00a040;"><?php echo (int)$total_allowed; ?></div><div class="cs-dash-stat-label"><?php echo esc_html(cybersec_translate('Allowed')); ?></div></div><div class="cs-dash-stat"><div class="cs-dash-stat-num" style="color:<?php echo $active_threats>0?'#b08000':'#6a7a68'; ?>;"><?php echo (int)$active_threats; ?></div><div class="cs-dash-stat-label"><?php echo esc_html(cybersec_translate('Threats Now')); ?></div></div><div class="cs-dash-stat"><div class="cs-dash-stat-num" style="color:#0080b0;"><?php echo count($permanent); ?></div><div class="cs-dash-stat-label"><?php echo esc_html(cybersec_translate('Permaban')); ?></div></div></div>
    <div class="cs-dash-section"><?php $threat = cybersec_get_threat_level(); ?><div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;"><div class="cs-dash-score-row" style="margin-bottom:0;"><span class="cs-dash-score-letter"><?php echo esc_html($score['grade']['grade']); ?></span><span class="cs-dash-score-info"><strong><?php echo (int)$score['score']; ?>/100</strong><br><?php echo $score['score']>=90?esc_html(cybersec_translate('Excellent protection')):($score['score']>=70?esc_html(cybersec_translate('Good protection')):($score['score']>=50?esc_html(cybersec_translate('Needs attention')):esc_html(cybersec_translate('Critical level')))); ?></span></div><div style="text-align:right;"><div style="display:flex;align-items:center;gap:6px;"><div style="width:10px;height:10px;border-radius:50%;background:<?php echo esc_attr($threat['color']); ?>;box-shadow:0 0 8px <?php echo esc_attr($threat['color']); ?>;animation:pulse 2s infinite;"></div><span style="font-size:0.62rem;font-weight:700;"><?php echo esc_html($threat['label']); ?></span></div><span style="font-size:0.5rem;color:#6a7a68;"><?php echo esc_html($threat['text']); ?></span></div></div><?php if(!empty($score['issues'])): foreach(array_slice($score['issues'],0,3) as $issue): ?><div class="cs-dash-issue"> <?php echo esc_html($issue['text']); ?></div><?php endforeach; if(count($score['issues'])>3): ?><div class="cs-dash-issue" style="color:#6a7a68;"><?php echo esc_html(cybersec_translate('...and more')); ?> <?php echo count($score['issues'])-3; ?></div><?php endif; else: ?><div class="cs-dash-ok"> <?php echo esc_html(cybersec_translate('All checks passed')); ?></div><?php endif; ?></div>
    <?php if(!empty($to)): ?><div class="cs-dash-section"><h4> <?php echo esc_html(cybersec_translate('Top Attackers Now')); ?></h4><ul class="cs-dash-list"><?php $i=0; foreach($to as $ip=>$data): if($i++>=3) break; ?><li><code><?php echo esc_html($ip); ?></code><span style="font-size:0.58rem;color:#6a7a68;"><?php echo esc_html($data['country']); ?></span><span class="cs-dash-badge"><?php echo (int)$data['count']; ?></span></li><?php endforeach; ?></ul></div><?php endif; ?>
    <div class="cs-dash-footer"><a href="<?php echo esc_url(admin_url('admin.php?page=cyber-security')); ?>"> <?php echo esc_html(cybersec_translate('Open Control Panel')); ?> </a></div></div>
    <?php
    wp_register_script('cyberpulse-admin-widget', false, array(), CYBERSEC_VERSION, true);
    wp_enqueue_script('cyberpulse-admin-widget');
    wp_add_inline_script('cyberpulse-admin-widget', "(function(){var w=document.getElementById('cybersec_dashboard_widget');if(!w)return;var n=document.getElementById('normal-sortables');if(!n)return;if(n.firstChild!==w)n.insertBefore(w,n.firstChild)})();");
}

function cybersec_get_security_score() {
    // The reference build also scores 2FA, CSP, SQL guard, spam, upload,
    // file-system, behavioural and Turnstile settings. Those features do
    // not exist in the free build, so scoring them would cap every free
    // installation at a permanently low grade.
    $s = cybersec_get_settings();

    // Score depends on settings + WP core version; cache it for five minutes
    // so get_plugins() and the update-check transient are not paid on every
    // admin page view.
    $cache_key = 'cybersec_security_score_' . md5(serialize($s) . '|' . get_bloginfo('version'));
    $cached = get_transient($cache_key);
    if (is_array($cached) && isset($cached['score'])) {
        return $cached;
    }

    $score = 100;
    $issues = array();
    
    // Only a *confirmed* outdated core costs points. An unverifiable check
    // (blocked outbound request, empty update transient, ...) must not.
    if ('outdated' === cybersec_get_wordpress_update_state()) { $score -= 10; $issues[] = array('text' => cybersec_translate('Outdated WordPress version'), 'penalty' => 10); }
    
    $outdated = cybersec_get_outdated_plugins();
    if (count($outdated) > 0) { $penalty = min(count($outdated) * 3, 15); $score -= $penalty; $issues[] = array('text' => count($outdated) . ' ' . cybersec_translate('outdated plugins'), 'penalty' => $penalty); }
    
    if (empty($s['brute_enabled'])) { $score -= 10; $issues[] = array('text' => cybersec_translate('Brute force protection is disabled'), 'penalty' => 10); }
    if (empty($s['hide_wp'])) { $score -= 5; $issues[] = array('text' => cybersec_translate('WordPress system files are not hidden'), 'penalty' => 5); }
    if (empty($s['rate_limiting_enabled'])) { $score -= 5; $issues[] = array('text' => cybersec_translate('Rate Limiting is disabled'), 'penalty' => 5); }
    if (empty($s['hide_wp_version'])) { $score -= 3; $issues[] = array('text' => cybersec_translate('WordPress version is not hidden'), 'penalty' => 3); }
    if (empty($s['remove_script_versions'])) { $score -= 3; $issues[] = array('text' => cybersec_translate('Script/style versions are visible in URLs'), 'penalty' => 3); }
    if (empty($s['hide_login_errors'])) { $score -= 3; $issues[] = array('text' => cybersec_translate('Detailed login errors are not hidden'), 'penalty' => 3); }
    if (empty($s['disable_xmlrpc_pingbacks'])) { $score -= 3; $issues[] = array('text' => cybersec_translate('XML-RPC pingbacks are not disabled'), 'penalty' => 3); }
    // Only a site that is actually on HTTPS can switch this on — penalising an
    // HTTP install here would push admins to enable a setting that locks them
    // out of their own login page.
    if (cybersec_site_is_https() && empty($s['force_secure_cookies'])) { $score -= 3; $issues[] = array('text' => cybersec_translate('Secure Cookies are not enabled'), 'penalty' => 3); }
    if (empty($s['rest_api_protection'])) { $score -= 3; $issues[] = array('text' => cybersec_translate('REST API (user list) is not protected'), 'penalty' => 3); }
    if (empty($s['hide_plugins_themes'])) { $score -= 3; $issues[] = array('text' => cybersec_translate('Direct access to plugins/themes is not blocked'), 'penalty' => 3); }
    if (empty($s['referer_safe_check'])) { $score -= 5; $issues[] = array('text' => cybersec_translate('Referer check is disabled'), 'penalty' => 5); }
    if (empty($s['enable_csp_headers'])) { $score -= 5; $issues[] = array('text' => cybersec_translate('CSP headers are disabled'), 'penalty' => 5); }
    
    $score = max(0, min(100, $score));

    $result = array(
        'score' => $score,
        'grade' => cybersec_get_score_grade($score),
        'issues' => $issues,
        'nothing_found' => cybersec_translate('Nothing found'),
    );

    set_transient($cache_key, $result, 5 * MINUTE_IN_SECONDS);

    return $result;
}

function cybersec_get_score_grade($score) {
    if ($score >= 90) return array('grade' => 'A', 'letter' => 'A', 'label' => cybersec_translate('Excellent'), 'color' => '#00e048');
    if ($score >= 80) return array('grade' => 'B', 'letter' => 'B', 'label' => cybersec_translate('Good'), 'color' => '#ffb800');
    if ($score >= 70) return array('grade' => 'C', 'letter' => 'C', 'label' => cybersec_translate('Good'), 'color' => '#ffb800');
    if ($score >= 60) return array('grade' => 'D', 'letter' => 'D', 'label' => cybersec_translate('Average'), 'color' => '#ff4040');
    return array('grade' => 'F', 'letter' => 'F', 'label' => cybersec_translate('Critical level short'), 'color' => '#ff4040');
}

/**
 * Core update state of this install: 'updated', 'outdated' or 'unknown'.
 *
 * 'unknown' means "we could not verify it" (no update data yet, outbound
 * HTTP blocked, malformed answer). It is deliberately a separate state so
 * that a failed lookup is never reported to the user as an outdated core.
 *
 * @return string
 */
function cybersec_get_wordpress_update_state() {
    $current = (string) get_bloginfo('version');
    if ('' === $current) {
        return 'unknown';
    }

    // The cached verdict is stamped with the version it was made for, so
    // updating WordPress invalidates it immediately instead of leaving a
    // stale "outdated" notice behind for a day.
    $cached = get_transient('cybersec_wp_version_check');
    if (is_array($cached) && isset($cached['state'], $cached['version']) && $cached['version'] === $current) {
        return $cached['state'];
    }

    $state = cybersec_detect_wordpress_update_state($current);

    if ('outdated' === $state) {
        $ttl = DAY_IN_SECONDS;
    } elseif ('updated' === $state) {
        $ttl = 12 * HOUR_IN_SECONDS;
    } else {
        // Retry a blocked/failed lookup soon, not an hour later.
        $ttl = 15 * MINUTE_IN_SECONDS;
    }

    set_transient('cybersec_wp_version_check', array('state' => $state, 'version' => $current), $ttl);

    return $state;
}

/**
 * Resolves the update state without caching.
 *
 * @param string $current Version of the running core.
 * @return string 'updated' | 'outdated' | 'unknown'
 */
function cybersec_detect_wordpress_update_state($current) {
    // 1. Prefer WordPress' own core update data: wp_version_check() already
    //    runs twice a day and stores the result in the update_core transient,
    //    so in the common case no extra HTTP request is needed at all.
    $core = get_site_transient('update_core');
    if (is_object($core) && !empty($core->updates) && is_array($core->updates)) {
        foreach ($core->updates as $offer) {
            if (!is_object($offer) || empty($offer->version) || empty($offer->response)) {
                continue;
            }
            if ('latest' === $offer->response) {
                return 'updated';
            }
            // 'upgrade' / 'autoupdate' = a newer release is actually offered.
            // Anything else ('development', ...) is not a required update.
            if (in_array($offer->response, array('upgrade', 'autoupdate'), true)) {
                return version_compare($current, $offer->version, '<') ? 'outdated' : 'updated';
            }
        }
    }

    // 2. Fall back to the public version-check API. Sending the running
    //    version makes the answer unambiguous ("latest" vs "upgrade") and the
    //    timeout is realistic: one second is not enough for a TLS handshake
    //    on a shared host, and a timeout used to be scored as "outdated".
    $response = wp_remote_get(
        add_query_arg('version', $current, 'https://api.wordpress.org/core/version-check/1.7/'),
        array(
            'timeout'     => 5,
            'redirection' => 2,
        )
    );

    if (is_wp_error($response) || 200 !== (int) wp_remote_retrieve_response_code($response)) {
        return 'unknown';
    }

    $body = json_decode(wp_remote_retrieve_body($response));
    if (!is_object($body) || empty($body->offers) || !is_array($body->offers)) {
        return 'unknown';
    }

    $latest = null;
    foreach ($body->offers as $offer) {
        if (!is_object($offer) || empty($offer->version) || empty($offer->response)) {
            continue;
        }
        if (!in_array($offer->response, array('upgrade', 'autoupdate'), true)) {
            continue;
        }
        if (null === $latest || version_compare($offer->version, $latest, '>')) {
            $latest = $offer->version;
        }
    }

    if (null === $latest) {
        // No upgrade offered for this version: core considers it current.
        return 'updated';
    }

    return version_compare($current, $latest, '<') ? 'outdated' : 'updated';
}

/**
 * Backwards-compatible boolean wrapper.
 *
 * @return bool True unless the install is *confirmed* to be outdated.
 */
function cybersec_is_wordpress_updated() {
    return 'outdated' !== cybersec_get_wordpress_update_state();
}

function cybersec_get_outdated_plugins() {
    $cached = get_transient('cybersec_outdated_plugins');
    if (is_array($cached)) {
        return $cached;
    }

    $outdated = array();

    if (!function_exists('get_plugins')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }

    $plugins = get_plugins();
    $updates = get_site_transient('update_plugins');
    foreach ($plugins as $file => $plugin) {
        if (isset($updates->response[$file])) $outdated[] = $plugin['Name'];
    }

    set_transient('cybersec_outdated_plugins', $outdated, 5 * MINUTE_IN_SECONDS);

    return $outdated;
}

function cybersec_record_version_change() {
    if (!is_admin() || wp_doing_ajax() || wp_doing_cron()) {
        return;
    }

    $seen = (string) get_option('cybersec_seen_version', '');

    if ($seen === CYBERSEC_VERSION) {
        return;
    }

    update_option('cybersec_seen_version', CYBERSEC_VERSION, false);

    $permanent = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());

    cybersec_audit_log(
        'VERSION_CHANGED',
        sprintf(
            '%s -> %s; permanent ban list holds %d record(s)',
            $seen === '' ? '(new)' : $seen,
            CYBERSEC_VERSION,
            is_array($permanent) ? count($permanent) : 0
        )
    );
}

add_action('admin_menu', 'cybersec_add_admin_menu');
add_action('wp_dashboard_setup', 'cybersec_add_dashboard_widget');
add_action('admin_init', 'cybersec_record_version_change', 1);

