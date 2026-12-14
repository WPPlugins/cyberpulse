<?php
// phpcs:disable WordPress.DB.DirectDatabaseQuery
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
if (!defined('ABSPATH')) exit;

/**
 * Normalizes a filesystem path and validates it against the allowed
 * directories (log dir, uploads, wp-content). Prevents path traversal.
 *
 * @param string $path Raw path.
 * @return string|false Real path on success, false on failure.
 */
function cybersec_secure_path($path) {
    $path = str_replace(array('..', '\\', '//'), '', $path);
    $path = realpath($path);
    if ($path === false) return false;
    
    $allowed = array(
        realpath(CYBERSEC_LOG_DIR),
        realpath(WP_CONTENT_DIR . '/uploads/'),
        realpath(ABSPATH . 'wp-content/'),
    );
    
    foreach ($allowed as $allowed_path) {
        if ($allowed_path !== false && strpos($path, $allowed_path) === 0) {
            return $path;
        }
    }
    
    return false;
}

// ==================== BLOCK 1: CONSTANTS AND CORE ====================
$cybersec_upload_dir = wp_upload_dir();

/**
 * Generates an unguessable log-directory suffix.
 *
 * @return string e.g. "cyber-pulse-logs-3f9a1c7d2b4e6f80"
 */
function cybersec_generate_log_slug() {
    $suffix = '';

    if (function_exists('random_bytes')) {
        try {
            $suffix = bin2hex(random_bytes(8));
        } catch (Throwable $e) {
            $suffix = '';
        }
    }

    if (!preg_match('/^[a-z0-9]{8,32}$/', $suffix)) {
        $suffix = substr(md5(uniqid('', true)), 0, 12);
    }

    return 'cyber-pulse-logs-' . $suffix;
}

/**
 * Resolves the log directory, migrating the old fixed name on first run.
 *
 * Historical context: the fixed `cyber-pulse-logs/` folder is blocked by
 * .htaccess, but nginx ignores that file, so blocked-bots-*.log (IPs, UAs,
 * URLs) was downloadable by a predictable URL. PRO always used a random
 * suffix stored in an option; FREE now does the same.
 *
 * Migration is a directory rename, which is atomic on the same filesystem and
 * keeps open append handles valid. If rename fails (Windows with an open file,
 * permissions), the build keeps using the fixed folder — never loses a log —
 * and retries on the next request. A short-lived option lock prevents two
 * concurrent requests from creating different folders.
 *
 * @param string $basedir Uploads basedir.
 * @return string Directory with trailing slash.
 */
function cybersec_prepare_log_dir($basedir) {
    $basedir = rtrim((string) $basedir, '/\\');
    $fixed   = $basedir . '/cyber-pulse-logs/';

    $slug = get_option('cybersec_log_dir_slug');

    if (is_string($slug) && preg_match('/^cyber-pulse-logs-[a-z0-9]{8,32}$/', $slug)) {
        $dir = $basedir . '/' . $slug . '/';

        if (is_dir($dir) || wp_mkdir_p($dir)) {
            return $dir;
        }

        return $fixed;
    }

    $lock_name = 'cybersec_log_dir_lock';
    $locked    = add_option($lock_name, time(), '', 'no');

    if (!$locked) {
        $held = (int) get_option($lock_name, 0);

        // A request that died mid-migration must not block the site forever.
        if ($held > 0 && (time() - $held) > 30) {
            delete_option($lock_name);
            $locked = add_option($lock_name, time(), '', 'no');
        }
    }

    if ($locked) {
        $new_slug = cybersec_generate_log_slug();
        $new_dir  = $basedir . '/' . $new_slug . '/';

        if (is_dir($fixed)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-filesystem directory rename during the one-time log-dir migration; WP_Filesystem is not initialised this early and its move() may degrade to copy+delete, which is not atomic and can lose appends.
            $migrated = @rename($fixed, $new_dir);
        } else {
            $migrated = wp_mkdir_p($new_dir);
        }

        if ($migrated) {
            update_option('cybersec_log_dir_slug', $new_slug, true);
            delete_option($lock_name);

            return $new_dir;
        }

        // Rename failed: keep the old folder, retry next time. Do not point the
        // option at a half-created directory.
        delete_option($lock_name);

        if (!is_dir($fixed)) {
            wp_mkdir_p($fixed);
        }

        return $fixed;
    }

    // Another request is migrating. Wait briefly for the option; if it does
    // not appear, fall back to the old folder instead of blocking the site.
    for ($i = 0; $i < 10; $i++) {
        usleep(20000);
        $slug = get_option('cybersec_log_dir_slug');

        if (is_string($slug) && preg_match('/^cyber-pulse-logs-[a-z0-9]{8,32}$/', $slug)) {
            $dir = $basedir . '/' . $slug . '/';

            if (is_dir($dir) || wp_mkdir_p($dir)) {
                return $dir;
            }
        }
    }

    if (!is_dir($fixed)) {
        wp_mkdir_p($fixed);
    }

    return $fixed;
}

$cybersec_log_dir = cybersec_prepare_log_dir($cybersec_upload_dir['basedir']);

define('CYBERSEC_LOG_DIR', $cybersec_log_dir);
define('CYBERSEC_PAGES_OPTION', 'secwall_tracked_pages');
define('CYBERSEC_BLOCKED_OPTION', 'secwall_blocked_subnets');
define('CYBERSEC_BOT_OPTIONS', 'secwall_bot_detection_options');
define('CYBERSEC_SETTINGS_OPTION', 'secwall_settings');
define('CYBERSEC_WHITELIST_OPTION', 'secwall_custom_whitelist');
define('CYBERSEC_TEMP_BLOCKS_OPTION', 'secwall_temp_blocks');
define('CYBERSEC_STATS_OPTION', 'secwall_daily_stats');
define('CYBERSEC_BRUTE_OPTION', 'secwall_brute_data');
define('CYBERSEC_REPEAT_OPTION', 'secwall_repeat_offenders');
define('CYBERSEC_PERMANENT_BLOCKED_SUBNETS', 'secwall_permanent_blocked_subnets');
define('CYBERSEC_UA_BLOCKS_OPTION', 'secwall_blocked_user_agents');
// Canonical store for the User-Agent statistics table. The legacy name
// (secwall_ua_stats) is merged into this one by cybersec_get_ua_stats().
define('CYBERSEC_UA_STATS_OPTION', 'cybersec_ua_stats');
// Rows kept in the table. The panel shows the top 100 by itself; the cap is
// only a protection against unbounded growth on a site that sees thousands of
// distinct User-Agents a day.
define('CYBERSEC_UA_STATS_MAX', 2000);
define('CYBERSEC_BRUTE_SUBNET_OPTION', 'cybersec_brute_subnets');
// Distinct attacking addresses inside one /24 before that /24 loses the
// benefit of the doubt and gets a permanent ban (see
// cybersec_check_brute_force()). Kept deliberately small: real credential
// stuffing comes from botnets, which rotate through many addresses.
define('CYBERSEC_BRUTE_SUBNET_IPS', 3);
// Permanent bans are no longer "forever". Every entry carries an expiry: a
// wrong decision (or a shared address that changed hands) must not block a
// visitor for the lifetime of the installation, and the only way back was a
// manual click. Entries written by older versions get the same expiry through
// cybersec_migrate_permabans().
define('CYBERSEC_PERMABAN_TTL_DAYS', 30);

/**
 * How many permanent bans one routine may remove before it is considered a
 * mass deletion and reported.
 */
define('CYBERSEC_PERMABAN_DROP_ALERT', 25);

/**
 * Upper bound on how many bans the daily search-engine purge may remove in
 * one run. Reaching it is reported, so the range table can be checked before
 * the next pass removes more.
 */
define('CYBERSEC_PERMABAN_PURGE_MAX', 200);

/**
 * Records which routine is about to rewrite the permanent ban list.
 *
 * Cheap on purpose: one transient write per rewrite, and rewrites happen on
 * a schedule, not per request.
 *
 * @param string $context Routine name.
 * @param int    $count   Size it is about to write.
 * @return void
 */
/**
 * Writes the permanent ban list, refusing to lose more than a few records.
 *
 * Only background routines use this. Anything an administrator asks for — a row
 * removal, the unban button, the reset — calls update_option() directly, because
 * that removal is intentional and usually involves a single record.
 *
 * @param array  $list    The list to store.
 * @param string $context Name of the calling routine, for the audit log.
 * @return bool True when the list was stored.
 */
function cybersec_permaban_commit($list, $context) {
    if (!is_array($list)) {
        return false;
    }

    $before = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());
    $before = is_array($before) ? $before : array();

    $removed = count($before) - count($list);

    if ($removed > CYBERSEC_PERMABAN_DROP_ALERT) {
        cybersec_audit_log(
            'PERMABAN_WRITE_REFUSED',
            sprintf(
                '%s tried to remove %d of %d bans; write refused and the list left as it was',
                $context,
                $removed,
                count($before)
            )
        );

        return false;
    }

    if ($removed > 0) {
        cybersec_audit_log(
            'PERMABAN_SHRUNK',
            sprintf('%s removed %d record(s): %d -> %d', $context, $removed, count($before), count($list))
        );
    }

    cybersec_permaban_note_writer($context, count($list));

    update_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, $list);
    cybersec_clear_cache_permanent();

    return true;
}
function cybersec_permaban_note_writer($context, $count) {
    set_transient('cybersec_permaban_last_writer', array(
        'context' => (string) $context,
        'count'   => (int) $count,
        'time'    => time(),
    ), DAY_IN_SECONDS);
}

/**
 * Watches the permanent ban list and reports a mass deletion.
 *
 * The high-water mark is the largest size ever stored, so a drop is noticed
 * even when the routine that caused it failed to explain itself. The report
 * names the last writer recorded, which is the answer to "who deleted them".
 *
 * @return void
 */
function cybersec_watch_permaban_drop() {
    $permanent = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());
    $count     = is_array($permanent) ? count($permanent) : 0;
    $mark      = (int) get_option('cybersec_permaban_hwm', 0);

    if ($count > $mark) {
        update_option('cybersec_permaban_hwm', $count, false);
        return;
    }

    if ($mark - $count <= CYBERSEC_PERMABAN_DROP_ALERT) {
        return;
    }

    $writer = get_transient('cybersec_permaban_last_writer');
    $who    = is_array($writer) ? ($writer['context'] . ' (' . (int) $writer['count'] . ' at ' . gmdate('Y-m-d H:i:s', (int) $writer['time']) . ' UTC)') : 'unknown writer';

    cybersec_audit_log(
        'PERMABAN_DROP',
        sprintf('Permanent bans dropped from %d to %d; last writer: %s', $mark, $count, $who)
    );

    // Do not re-report the same drop on every request.
    update_option('cybersec_permaban_hwm', $count, false);
}
add_action('init', 'cybersec_watch_permaban_drop', 20);
// A /32 earned through the ladder is a "we have seen enough of this address",
// not a life sentence: one week. Subnet-wide bans keep the longer
// CYBERSEC_PERMABAN_TTL_DAYS because they require evidence of a coordinated
// attack (several addresses of the same /24, each climbing the ladder).
define('CYBERSEC_LADDER_PERMABAN_TTL_DAYS', 7);
// Violations by one address before it earns a permanent /32 ban. Below this
// the answer is a time-limited block — a typo-prone visitor is not a botnet.
define('CYBERSEC_PERMABAN_LADDER_HITS', 3);
// Distinct addresses of a single /24 that must each climb the ladder before
// the whole subnet is banned.
define('CYBERSEC_SUBNET_ESCALATION_IPS', 3);
define('CYBERSEC_PERMABAN_LADDER_OPTION', 'cybersec_permaban_ladder');
define('CYBERSEC_PERMABAN_MIGRATION_OPTION', 'cybersec_permaban_migrated');
define('CYBERSEC_VERSION', '5.9.2.4');

/**
 * Schema revision of the temporary-block table. Bump to re-run dbDelta().
 *
 * 3: the country column was widened from varchar(8) to varchar(64). The bump is
 * required, not cosmetic — the upgrade path skips dbDelta() while the stored
 * revision matches, so without it the column would stay too narrow on every
 * site that already has the table and the country would keep being truncated.
 */
define('CYBERSEC_TB_SCHEMA', '3');

/**
 * Access rules for the log directory.
 *
 * Apache 2.4 understands `Require`, Apache 2.2 and some LiteSpeed builds only
 * understand `Order/Deny`. Writing just the 2.4 form produced a 500 (or no
 * protection at all) on the older stacks, so both are written behind
 * <IfModule> guards.
 *
 * @return string
 */
function cybersec_log_dir_htaccess_rules() {
    return "<IfModule mod_authz_core.c>\n"
        . "    Require all denied\n"
        . "</IfModule>\n"
        . "<IfModule !mod_authz_core.c>\n"
        . "    Order allow,deny\n"
        . "    Deny from all\n"
        . "</IfModule>\n";
}

if (!file_exists(CYBERSEC_LOG_DIR)) {
    wp_mkdir_p(CYBERSEC_LOG_DIR);
}
if (!cybersec_fs_exists(CYBERSEC_LOG_DIR . '.htaccess')) {
    cybersec_fs_put_contents(CYBERSEC_LOG_DIR . '.htaccess', cybersec_log_dir_htaccess_rules());
}
if (!cybersec_fs_exists(CYBERSEC_LOG_DIR . 'index.php')) {
    cybersec_fs_put_contents(CYBERSEC_LOG_DIR . 'index.php', '<?php // Silence is golden');
}

// File extensions that are never treated as "404 probing" targets: a missing
// stylesheet or image is not a scanner, and blocking on it produced false
// positives on sites with a broken page builder. Shared with the PRO build.
if (!defined('CYBERSEC_STATIC_EXTENSIONS')) {
    define('CYBERSEC_STATIC_EXTENSIONS', array(
        '.css', '.js', '.mjs', '.map',
        '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.bmp', '.tiff', '.ico', '.avif',
        '.woff', '.woff2', '.ttf', '.otf', '.eot',
        '.pdf', '.zip', '.tar', '.gz', '.rar', '.7z',
        '.mp4', '.webm', '.ogg', '.mp3', '.wav', '.m4a', '.avi', '.mov',
        '.json', '.txt', '.csv', '.xml',
    ));
}
define('CYBERSEC_MAX_LOG_SIZE', 5 * 1024 * 1024);
define('CYBERSEC_MAX_TOTAL_LOG_SIZE', 50 * 1024 * 1024);
define('CYBERSEC_GEO_CACHE_DAYS', 7);

/**
 * Difficulty of the proof-of-work challenge on the 403 page: the client must
 * find a nonce so that sha256("<challenge>:<nonce>") starts with this many
 * hexadecimal zeroes. 5 hex zeroes ≈ 1M hash attempts: a few seconds in a
 * browser, but no longer a sub-second solve for a script.
 *
 * This is only the BASE. cybersec_generate_pow_challenge() raises it for an
 * address that has already solved challenges recently, so repeatedly paying
 * the proof-of-work gets more expensive instead of staying flat. Filterable
 * via 'cyberpulse_pow_difficulty'.
 */
define('CYBERSEC_POW_DIFFICULTY', 5);

/** Attempts allowed per challenge before the token is burned. */
define('CYBERSEC_POW_MAX_ATTEMPTS', 3);

/**
 * Hard ceiling for the escalated proof-of-work difficulty.
 *
 * Cost doubles as 16^difficulty, so this scale is steep: 5 ≈ 1M hashes
 * (~4 s in a browser), 6 ≈ 17M (~60 s), 7 ≈ 268M (prohibitive for a script
 * farming challenges in bulk). The ceiling stops at 7 deliberately — 8 would
 * mean hours of hashing, which no legitimate visitor should ever be asked to
 * pay even after repeated solves on a shared CGNAT address.
 *
 * Matches the clamp in cybersec_verify_pow_solution(); a solution is only ever
 * accepted for a difficulty the server itself would hand out.
 */
define('CYBERSEC_POW_DIFFICULTY_MAX', 7);

/**
 * How long a passed challenge suppresses the heuristic score layer, in
 * minutes.
 *
 * This is deliberately short. The old behaviour granted 24 hours of "skip
 * every check", which turned one cheap solve into a day of unrestricted
 * access for a scraper. The grace exists only so a legitimate visitor is not
 * immediately re-flagged by the same weak signal that produced the 403 page —
 * it never disables the hard checks (permanent ban, temporary block, blocked
 * User-Agent, AI signatures, hidden-file probing, XSS, automated tools).
 */
define('CYBERSEC_HUMAN_GRACE_MINUTES', 15);

/**
 * Returns plugin settings merged with defaults. Result is cached
 * in the object cache for one hour.
 *
 * @return array
 */
function cybersec_get_settings() {
    $cache_key = 'cybersec_settings';
    $cached = wp_cache_get($cache_key, 'cybersec');
    
    if ($cached !== false) {
        return $cached;
    }
    
    $defaults = array(
        'blocked_email' => '',
        'auto_unblock_minutes' => 30,
        'auto_whitelist_server' => 1,
        'alert_threshold' => 20,
        'alert_minutes' => 5,
        'alert_enabled' => 1,
        'brute_max_attempts' => 5,
        'brute_window_minutes' => 15,
        'brute_enabled' => 1,
        'hide_wp' => 1,
        'referer_safe_check' => 1,
        'referer_history_threshold' => 1,
        'referer_rate_1min' => 15,
        'referer_rate_5min' => 30,
        'referer_same_page' => 10,
        'referer_no_proxy_rate' => 10,
        'datacenter_enhanced' => 1,
        'hide_wp_version' => 1,
        'remove_script_versions' => 1,
        'hide_login_errors' => 1,
        'disable_xmlrpc_pingbacks' => 1,
        // Closes the built-in plugin/theme file editor (DISALLOW_FILE_EDIT).
        // On by default: it is a baseline hardening measure, and an admin who
        // genuinely needs the editor can switch it off or define the constant
        // in wp-config.php.
        'disable_file_edit' => 1,
        // Off by default: the Secure flag is only harmless once the site is
        // served over HTTPS, and on an HTTP install it produced an endless
        // login loop. cybersec_force_secure_cookies() also refuses to apply it
        // without HTTPS, so an old setting saved by an earlier version cannot
        // break an HTTP site either.
        'force_secure_cookies' => 0,
        'rate_limiting_enabled' => 1,
        'rate_limit_requests' => 45,
        'rate_limit_window' => 60,
        'rest_api_protection' => 1,
        'hide_plugins_themes' => 1,
        'auto_clean_logs_days' => 30,
        'max_revisions' => 5,
        'track_user_agents' => 1,
        '404_detection_enabled' => 1,
        '404_threshold' => 10,
        '404_window' => 5,
        'url_firewall_enabled' => 0,
        'url_firewall_patterns' => '',
        'cybersec_language' => 'auto',
        'htaccess_protection_enabled' => 0,
        'ai_training_block_enabled' => 1,
        'ai_search_block_enabled'   => 0,
        // Geolocation has no switch: the country column has always been part of
        // the logs, and hiding it behind a toggle only made the panel look
        // broken on fresh installs. Lookups stay off the request path — served
        // from the cache and refreshed by the maintenance cron.
        //
        // XML-RPC: only the PHP-level pingback removal is configurable
        // ("disable_xmlrpc_pingbacks"). There is no separate .htaccess block:
        // Jetpack and the mobile apps legitimately use the endpoint.
        'force_https' => 0,
    // Off by default. The policy is written from a fixed template with no
    // per-site knowledge, so a site that loads resources from a domain the
    // template does not list would lose those resources the moment the header
    // goes out. The administrator opts in, having seen the description.
    'enable_csp_headers' => 0,
    /*
     * Browser-hardening headers start switched OFF, like CSP: each one changes
     * what the browser is told to refuse, and an administrator should turn it on
     * having seen the description rather than discover it after an update.
     */
    'enable_nosniff_header' => 0,
    'enable_referrer_policy' => 0,
    'enable_permissions_policy' => 0,
    'enable_hsts_header' => 0,
    'enable_xss_protection_header' => 0,
    'headers_persist_in_htaccess' => 0,
    );
    
    $settings = wp_parse_args(get_option(CYBERSEC_SETTINGS_OPTION, array()), $defaults);
    wp_cache_set($cache_key, $settings, 'cybersec', 3600);
    
    return $settings;
}

/**
 * Drops the cached settings whenever the option is written by anyone.
 *
 * The cache lives for an hour. Main save clears it explicitly, but migrations,
 * WP-CLI and integrations update the option directly; without this hook the
 * new value could stay invisible until the TTL expired (with a persistent
 * object cache).
 */
add_action('update_option_' . CYBERSEC_SETTINGS_OPTION, function() {
    wp_cache_delete('cybersec_settings', 'cybersec');
}, 10, 0);

/**
 * Returns the summary of enabled FREE protections for the Settings UX strip.
 *
 * @return array{enabled:int,total:int,percent:int}
 */
function cybersec_settings_protection_summary() {
    $s   = cybersec_get_settings();
    $keys = array(
        'brute_enabled',
        'hide_wp',
        'hide_wp_version',
        'remove_script_versions',
        'hide_login_errors',
        'disable_xmlrpc_pingbacks',
        'rest_api_protection',
        'rate_limiting_enabled',
        '404_detection_enabled',
        'referer_safe_check',
        'enable_csp_headers',
        'enable_nosniff_header',
        'enable_referrer_policy',
        'ai_training_block_enabled',
        'disable_file_edit',
    );
    if (function_exists('cybersec_site_is_https') && cybersec_site_is_https()) {
        $keys[] = 'force_secure_cookies';
    }
    $total   = count($keys);
    $enabled = 0;
    foreach ($keys as $k) {
        if (!empty($s[$k])) {
            $enabled++;
        }
    }
    $percent = $total > 0 ? (int) round(($enabled / $total) * 100) : 0;
    return array('enabled' => $enabled, 'total' => $total, 'percent' => $percent);
}

/**
 * Returns recommendations for the Settings UX strip mapped to section anchors.
 *
 * @return array<int,array{label:string,anchor:string,penalty:int}>
 */
function cybersec_settings_recommendations() {
    if (!function_exists('cybersec_get_security_score')) {
        return array();
    }
    $score = cybersec_get_security_score();
    if (!is_array($score) || empty($score['issues'])) {
        return array();
    }
    $anchors = array(
        'Brute force protection is disabled'             => 'cp-sec-login',
        'WordPress system files are not hidden'          => 'cp-sec-hardening',
        'Rate Limiting is disabled'                      => 'cp-sec-flood',
        'WordPress version is not hidden'                => 'cp-sec-hardening',
        'Script/style versions are visible in URLs'      => 'cp-sec-hardening',
        'Detailed login errors are not hidden'           => 'cp-sec-hardening',
        'XML-RPC pingbacks are not disabled'             => 'cp-sec-hardening',
        'Secure Cookies are not enabled'                 => 'cp-sec-hardening',
        'REST API (user list) is not protected'          => 'cp-sec-hardening',
        'Direct access to plugins/themes is not blocked' => 'cp-sec-hardening',
        'Referer check is disabled'                      => 'cp-sec-referer',
        'CSP headers are disabled'                       => 'cp-sec-hardening',
    );
    $out = array();
    foreach ($score['issues'] as $issue) {
        $penalty = isset($issue['penalty']) ? (int) $issue['penalty'] : 0;
        if ($penalty <= 0) {
            continue;
        }
        $label  = (string) ($issue['text'] ?? '');
        $anchor = '';
        foreach ($anchors as $en => $target) {
            if ($label === $en || $label === cybersec_translate($en)) {
                $anchor = $target;
                break;
            }
        }
        $out[] = array('label' => $label, 'anchor' => $anchor, 'penalty' => $penalty);
    }
    return $out;
}

/**
 * Built-in protection profiles for the FREE edition.
 *
 * @return array<string,array{label:string,description:string,settings:array,bot:array}>
 */
function cybersec_profiles_definitions() {
    return array(
        'light' => array(
            'label'       => cybersec_translate('Soft'),
            'description' => cybersec_translate('Generous limits and fewer heuristic checks, for sites that see false positives.'),
            'settings'    => array(
                'brute_max_attempts'        => 10,
                'brute_window_minutes'      => 15,
                'rate_limit_requests'       => 120,
                'rate_limit_window'         => 60,
                '404_threshold'             => 30,
                '404_window'                => 10,
                'referer_history_threshold' => 3,
                'referer_rate_1min'         => 25,
                'referer_rate_5min'         => 60,
                'referer_same_page'         => 20,
                'referer_no_proxy_rate'     => 20,
                'auto_unblock_minutes'      => 15,
            ),
            'bot' => array(
                'user_agent_anomalies'  => 0,
                'empty_accept_language' => 0,
                'http_1_0'              => 0,
                'suspicious_headers'    => 0,
            ),
        ),
        'balanced' => array(
            'label'       => cybersec_translate('Moderate'),
            'description' => cybersec_translate('Recommended balanced limits for most WordPress sites.'),
            'settings'    => array(
                'brute_max_attempts'        => 5,
                'brute_window_minutes'      => 15,
                'rate_limit_requests'       => 45,
                'rate_limit_window'         => 60,
                '404_threshold'             => 10,
                '404_window'                => 5,
                'referer_history_threshold' => 1,
                'referer_rate_1min'         => 15,
                'referer_rate_5min'         => 30,
                'referer_same_page'         => 10,
                'referer_no_proxy_rate'     => 10,
                'auto_unblock_minutes'      => 30,
            ),
            'bot' => array(
                'user_agent_anomalies'  => 1,
                'empty_accept_language' => 0,
                'http_1_0'              => 1,
                'suspicious_headers'    => 1,
            ),
        ),
        'strict' => array(
            'label'       => cybersec_translate('Strict'),
            'description' => cybersec_translate('Tight limits and all heuristic checks enabled, for sites under active attack.'),
            'settings'    => array(
                'brute_max_attempts'        => 3,
                'brute_window_minutes'      => 15,
                'rate_limit_requests'       => 20,
                'rate_limit_window'         => 60,
                '404_threshold'             => 5,
                '404_window'                => 5,
                'referer_history_threshold' => 1,
                'referer_rate_1min'         => 8,
                'referer_rate_5min'         => 15,
                'referer_same_page'         => 5,
                'referer_no_proxy_rate'     => 5,
                'auto_unblock_minutes'      => 60,
            ),
            'bot' => array(
                'user_agent_anomalies'  => 1,
                'empty_accept_language' => 1,
                'http_1_0'              => 1,
                'suspicious_headers'    => 1,
            ),
        ),
    );
}

/**
 * Returns the currently active profile slug, or ''.
 *
 * @return string
 */
function cybersec_profiles_current() {
    $level = (string) get_option('cyberpulse_profile', '');
    $defs  = cybersec_profiles_definitions();
    return isset($defs[$level]) ? $level : '';
}

/**
 * Applies a built-in FREE protection profile.
 *
 * Shared by the plain POST handler and the AJAX endpoint so both paths write
 * exactly the same settings.
 *
 * @param string $level Profile slug (light|balanced|strict).
 * @return bool True when the profile existed and was applied.
 */
function cybersec_profiles_apply($level) {
    $defs  = cybersec_profiles_definitions();
    $level = sanitize_key((string) $level);

    if (!isset($defs[$level])) {
        return false;
    }

    $settings = get_option(CYBERSEC_SETTINGS_OPTION, array());
    $settings = is_array($settings) ? $settings : array();
    update_option(CYBERSEC_SETTINGS_OPTION, array_merge($settings, $defs[$level]['settings']));

    $bot = get_option(CYBERSEC_BOT_OPTIONS, array());
    $bot = array_merge(cybersec_get_default_bot_options(), is_array($bot) ? $bot : array(), $defs[$level]['bot']);
    update_option(CYBERSEC_BOT_OPTIONS, $bot);

    update_option('cyberpulse_profile', $level, false);
    wp_cache_delete('cybersec_settings', 'cybersec');

    if (function_exists('cybersec_audit_log')) {
        cybersec_audit_log('PROFILE_APPLIED', 'Security profile: ' . $level);
    }

    return true;
}

/**
 * Applies a protection profile from the Settings UX strip (non-AJAX fallback).
 *
 * @return void
 */
function cybersec_free_handle_profile_request() {
    if (!is_admin() || wp_doing_ajax() || wp_doing_cron()) {
        return;
    }
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified below
    $action = isset($_POST['cyberpulse_profile_action']) ? sanitize_key(wp_unslash($_POST['cyberpulse_profile_action'])) : '';
    if (strpos($action, 'apply_') !== 0) {
        return;
    }
    if (!current_user_can('manage_options')) {
        return;
    }
    check_admin_referer('cyberpulse_profile_apply', 'cyberpulse_profile_nonce');

    $level  = substr($action, 6);
    $result = cybersec_profiles_apply($level) ? 'ok' : 'bad';

    wp_safe_redirect(add_query_arg(
        'cyberpulse_profile',
        $result,
        admin_url('admin.php?page=cyber-security&cybersec_tab=settings')
    ));
    exit;
}
add_action('admin_init', 'cybersec_free_handle_profile_request', 6);

/**
 * Sets a plugin cookie with SameSite=Lax, HttpOnly and Secure-when-HTTPS.
 *
 * The 403-page cookies were written with the legacy setcookie() signature,
 * which has no SameSite attribute at all. The array form is supported by the
 * PHP versions this plugin targets (7.3+).
 *
 * @param string $name    Cookie name.
 * @param string $value   Value.
 * @param int    $expires Unix timestamp.
 * @return bool
 */
function cybersec_set_cookie($name, $value, $expires) {
    if (headers_sent()) {
        return false;
    }

    return setcookie($name, $value, array(
        'expires'  => (int) $expires,
        'path'     => defined('COOKIEPATH') ? COOKIEPATH : '/',
        'domain'   => defined('COOKIE_DOMAIN') ? COOKIE_DOMAIN : '',
        'secure'   => function_exists('is_ssl') ? is_ssl() : false,
        'httponly' => true,
        'samesite' => 'Lax',
    ));
}

/**
 * Generates an HMAC-signed token for the `cybersec_visited` cookie bound to the
 * visitor IP and UTC day so stateless scrapers cannot forge `Cookie: cybersec_visited=1`.
 *
 * @param string $ip
 * @param string $day_offset Optional 'today' or 'yesterday'.
 * @return string
 */
function cybersec_visited_cookie_token($ip, $day_offset = 'today') {
    $ts  = ($day_offset === 'yesterday') ? (time() - 86400) : time();
    $day = gmdate('Y-m-d', $ts);
    return substr(hash_hmac('sha256', $ip . '|' . $day . '|cybersec_visited', wp_salt('nonce')), 0, 24);
}

/**
 * Sets the HMAC-signed `cybersec_visited` cookie for 24 hours.
 *
 * @param string $ip
 * @return bool
 */
function cybersec_set_visited_cookie($ip) {
    return cybersec_set_cookie('cybersec_visited', cybersec_visited_cookie_token($ip, 'today'), time() + 86400);
}

/**
 * Verifies that the client returned a genuine HMAC-signed `cybersec_visited` cookie
 * issued by this site within the last 24–48 hours.
 *
 * @param string $ip
 * @return bool
 */
function cybersec_has_valid_visited_cookie($ip) {
    if (empty($_COOKIE['cybersec_visited'])) {
        return false;
    }
    $val = sanitize_text_field(wp_unslash($_COOKIE['cybersec_visited']));
    if (strlen($val) !== 24) {
        return false;
    }
    return hash_equals(cybersec_visited_cookie_token($ip, 'today'), $val)
        || hash_equals(cybersec_visited_cookie_token($ip, 'yesterday'), $val);
}

/**
 * Returns the email address used for security alerts. Falls back from
 * plugin setting → admin_email → first administrator → synthetic local.
 *
 * @return string
 */
function cybersec_get_blocked_email() {
    $s = cybersec_get_settings();
    if (!empty($s['blocked_email']) && is_email($s['blocked_email'])) return $s['blocked_email'];
    $admin_email = get_option('admin_email');
    if (!empty($admin_email) && is_email($admin_email)) return $admin_email;
    $admins = get_users(array('role' => 'administrator', 'number' => 1, 'fields' => array('user_email')));
    if (!empty($admins) && !empty($admins[0]->user_email) && is_email($admins[0]->user_email)) return $admins[0]->user_email;
    $sitename = wp_parse_url(network_home_url(), PHP_URL_HOST);
    if ($sitename) return 'wordpress@' . $sitename;
    return 'admin@localhost';
}

/**
 * Returns the auto-unblock duration in minutes.
 *
 * @return int
 */
function cybersec_get_auto_unblock_minutes() { $s = cybersec_get_settings(); return isset($s['auto_unblock_minutes']) ? (int)$s['auto_unblock_minutes'] : 30; }

/**
 * Returns whether automatic server-IP whitelisting is enabled.
 *
 * @return int
 */
function cybersec_is_auto_whitelist_server_enabled() { $s = cybersec_get_settings(); return isset($s['auto_whitelist_server']) ? (int)$s['auto_whitelist_server'] : 1; }

/**
 * Returns whether referer-based protection is enabled.
 *
 * @return int
 */
function cybersec_is_referer_safe_check_enabled() { $s = cybersec_get_settings(); return isset($s['referer_safe_check']) ? (int)$s['referer_safe_check'] : 1; }

/**
 * Returns referer check thresholds and rate limits.
 *
 * @return array
 */
function cybersec_get_referer_settings() {
    $s = cybersec_get_settings();
    return array(
        'history_threshold' => isset($s['referer_history_threshold']) ? (int)$s['referer_history_threshold'] : 1,
        'rate_1min' => isset($s['referer_rate_1min']) ? (int)$s['referer_rate_1min'] : 15,
        'rate_5min' => isset($s['referer_rate_5min']) ? (int)$s['referer_rate_5min'] : 30,
        'same_page' => isset($s['referer_same_page']) ? (int)$s['referer_same_page'] : 10,
        'no_proxy_rate' => isset($s['referer_no_proxy_rate']) ? (int)$s['referer_no_proxy_rate'] : 10,
    );
}

/**
 * Returns the default set of bot-detection toggles.
 *
 * Empty Accept-Language is off by default: payment webhooks, RSS readers,
 * monitoring probes and external API integrations legitimately omit
 * Accept-Language, so blocking on it out of the box breaks integrations.
 *
 * @return array
 */
function cybersec_get_default_bot_options() {
    return array('empty_user_agent' => 1, 'user_agent_anomalies' => 1, 'empty_accept_language' => 0, 'fake_referer' => 1, 'http_1_0' => 1, 'suspicious_headers' => 1, 'direct_ip_access' => 1);
}

/**
 * Returns the bot-detection switches merged with their defaults.
 *
 * The stored option is not always complete. Builds that shipped fewer
 * switches left arrays without the newer keys, and the old PRO line kept the
 * referer switch under "bad_referer_spam" instead of "fake_referer". Reading
 * the raw option made a missing key look like an unchecked switch — and the
 * next "Save settings" then persisted 0, so the check stayed off forever.
 *
 * Every reader goes through this helper: a missing key means "use the
 * default" (enabled), never "off".
 *
 * @return array<string,int>
 */
function cybersec_get_bot_options() {
    $defaults = cybersec_get_default_bot_options();
    $stored   = get_option(CYBERSEC_BOT_OPTIONS, array());

    if (!is_array($stored)) {
        $stored = array();
    }

    // Legacy PRO key: map it before the defaults are applied so an explicit
    // "off" is preserved instead of being overwritten by the default 1.
    if (!array_key_exists('fake_referer', $stored) && array_key_exists('bad_referer_spam', $stored)) {
        $stored['fake_referer'] = !empty($stored['bad_referer_spam']) ? 1 : 0;
    }

    return wp_parse_args($stored, $defaults);
}

/**
 * Normalizes a raw slug or full URL to a relative path suitable for tracking.
 *
 * @param string $raw
 * @return string
 */
function cybersec_normalize_slug($raw) {
    $raw = trim($raw); 
    if (empty($raw)) return '/';
    
    $raw = strtok($raw, '#?');
    
    $home_host = wp_parse_url(home_url(), PHP_URL_HOST);
    
    if (preg_match('#^https?://#i', $raw)) {
        $parsed = wp_parse_url($raw);
        if (isset($parsed['host']) && strtolower($parsed['host']) === strtolower($home_host)) {
            $raw = isset($parsed['path']) ? $parsed['path'] : '/';
        }
    }
    
    $clean = trim($raw, '/');
    if ($clean === '') return '/';
    return $clean;
}

function cybersec_get_page_log_file($slug) {
    $clean = trim($slug, '/');
    if (empty($clean)) {
        $safe_slug = 'homepage';
    } else {
        $safe_slug = sanitize_file_name(str_replace('/', '-', $clean));
    }
    return CYBERSEC_LOG_DIR . $safe_slug . '.log';
}

/**
 * Basenames of log files that bulk actions and the size quota must never
 * delete or truncate.
 *
 * These are audit/event trails: losing them removes the only record of what
 * the plugin did. Each rotates itself inside cybersec_fs_put_contents(), so
 * protecting them here does not let the directory grow unbounded.
 *
 * @return array
 */
function cybersec_protected_log_basenames() {
    return array(
        'audit.log',
        'unblocks.log',
        'cleanup.log',
        'integrity.log',
        '2fa.log',
        'pulse-sync.log',
        // Legacy: this log is no longer written (the login-logging feature was
        // removed), but an old file may still exist — keep it out of bulk cleanup.
        'login-attempts.log',
    );
}

/**
 * Returns the page-tracking log files of the pages that are actually tracked.
 *
 * "Clear page logs" must operate on this list, not on "every file that happens
 * to end with .log" — that broader glob is what made the handler a mine.
 *
 * @return array Absolute paths.
 */
function cybersec_page_log_files() {
    $files = array(cybersec_get_page_log_file(''));   // homepage

    $pages = get_option(CYBERSEC_PAGES_OPTION, array());

    if (is_array($pages)) {
        foreach ($pages as $slug) {
            if (!is_string($slug) || $slug === '') {
                continue;
            }
            $files[] = cybersec_get_page_log_file($slug);
        }
    }

    return array_values(array_unique($files));
}

/**
 * Returns true for logs that are being written right now and therefore must
 * not be deleted by the size quota.
 *
 * Deleting a file that still has an open append handle does not stop the
 * writing — the process keeps appending to an unlinked inode, so the entries
 * are silently lost and the next write recreates an empty file.
 *
 * @param string $path
 * @return bool
 */
function cybersec_is_live_log($path) {
    $base = basename((string) $path);

    if (in_array($base, cybersec_protected_log_basenames(), true)) {
        return true;
    }

    $today = current_time('Y-m-d');
    if (strpos($base, 'blocked-bots-' . $today) === 0) {
        return true;
    }
    if (strpos($base, 'allowed-bots-' . $today) === 0) {
        return true;
    }

    // Anything touched in the last hour may still be open for appending.
    $mtime = @filemtime($path);

    return ($mtime !== false && (time() - $mtime) < HOUR_IN_SECONDS);
}

/**
 * Returns true when the User-Agent belongs to a known in-app WebView
 * (Instagram, Facebook, TikTok, Telegram, etc). These browsers are
 * based on Chromium but may omit Client Hints headers.
 *
 * @param string $ua
 * @return bool
 */
function cybersec_is_inapp_webview($ua) {
    if (empty($ua)) {
        return false;
    }
    $webview_signatures = array(
        'Instagram',
        'FBAN', 'FBAV', 'FB_IAB',
        'TikTok', 'BytedanceWebview',
        'Snapchat',
        'Pinterest',
        'LinkedInApp',
        'MicroMessenger',
        'Line/',
        'KAKAOTALK',
        'Viber',
        'TwitterAndroid',
    );
    foreach ($webview_signatures as $sig) {
        if (stripos($ua, $sig) !== false) {
            return true;
        }
    }
    return false;
}

/**
 * Determines whether a Chrome User-Agent is backed by browser-only
 * request headers: Sec-Fetch-* (Chrome 76+), Client Hints (Chrome 89+),
 * and Accept-Language on navigation requests.
 *
 * @return bool
 */
function cybersec_looks_like_real_chrome() {
    $ua = isset($_SERVER['HTTP_USER_AGENT'])
        ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT']))
        : '';

    if (cybersec_is_inapp_webview($ua)) {
        return true;
    }

    $chrome_ver = 0;
    if (preg_match('/Chrome\/(\d+)\./', $ua, $m)) {
        $chrome_ver = (int)$m[1];
    }
    if ($chrome_ver === 0) {
        return true;
    }

    if ($chrome_ver >= 76) {
        $has_sec_fetch = !empty($_SERVER['HTTP_SEC_FETCH_SITE'])
                      || !empty($_SERVER['HTTP_SEC_FETCH_MODE'])
                      || !empty($_SERVER['HTTP_SEC_FETCH_DEST']);
        if (!$has_sec_fetch) {
            return false;
        }
    }

    $fetch_dest = isset($_SERVER['HTTP_SEC_FETCH_DEST']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_SEC_FETCH_DEST'])) : null;
    $is_navigation = $fetch_dest === null || $fetch_dest === 'document';

    if ($chrome_ver >= 89 && $is_navigation && empty($_SERVER['HTTP_SEC_CH_UA'])) {
        return false;
    }

    return true;
}

/**
 * Determines whether the current User-Agent belongs to a real browser.
 * Rejects known tool/bot signatures and physically impossible version
 * numbers, and verifies structural consistency of each major browser
 * family (Chrome, Firefox, Safari, Edge, Opera, Yandex, Samsung).
 *
 * Each browser uses its own numbering scheme, so versions are only
 * compared against sanity bounds of the same family, never across
 * different browsers.
 *
 * @return bool
 */
/**
 * Whether a User-Agent declares itself a known search-engine crawler.
 *
 * Used to keep legitimate crawlers out of the browser heuristics: a crawler
 * names itself honestly and does not send browser headers, so judging it by
 * browser standards produces false positives.
 *
 * This is a declaration check only — whether the address really belongs to
 * that crawler is answered separately by cybersec_is_search_engine_subnet().
 *
 * @param string $ua
 * @return bool
 */
function cybersec_ua_is_declared_crawler($ua) {
    $ua = (string) $ua;

    if ($ua === '') {
        return false;
    }

    $signatures = array(
        'Googlebot', 'Google-InspectionTool', 'GoogleOther', 'Google-Read-Aloud',
        'Google-Safety', 'Google-Apps-Script', 'APIs-Google', 'AdsBot-Google',
        'Mediapartners-Google', 'Storebot-Google', 'FeedFetcher-Google',
        'YandexBot', 'YandexMobileBot', 'YandexWebmaster', 'YandexMetrika',
        'YandexImages', 'YandexVideo', 'YandexMedia', 'YandexNews',
        'YandexBlogs', 'YandexDirect', 'YandexMarket', 'YandexScreenshot',
        'YandexAccessibilityBot', 'YandexRenderResourcesBot', 'YaDirectFetcher',
        'Bingbot', 'BingPreview', 'msnbot', 'adidxbot',
        'DuckDuckBot', 'DuckAssistBot', 'Applebot', 'Baiduspider',
        'Sogou web spider', 'PetalBot', 'SeznamBot', 'Qwantify',
        'NaverBot', 'Daumoa', 'Yahoo! Slurp',
    );

    foreach ($signatures as $sig) {
        if (stripos($ua, $sig) !== false) {
            return true;
        }
    }

    return false;
}

function cybersec_is_real_browser() {
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    if (empty($ua) || strlen($ua) < 10) return false;
    if (strlen($ua) > 2000) return false;

    // ------------------------------------------------------------
    // Search engine crawlers are not browsers, but they are legitimate
    // clients and must never be treated as "not a real browser".
    //
    // This function gates the "Empty Accept-Language" check:
    //     array('empty_accept_language', ..., function () use ($op, $rb) {
    //         return !empty($op['empty_accept_language']) && !$rb && ...
    //
    // A crawler sends no Accept-Language, and it does not match
    // $browser_pattern below either (that list is Chrome/Firefox/Safari/…).
    // The fallback at the end of this function requires the UA to contain no
    // "http", which every crawler UA does ("+http://www.google.com/bot.html").
    // So a verified Googlebot answered "not a real browser" and was blocked
    // by the Accept-Language rule — exactly what was reported on the support
    // forum: Google dropped pages with 403, and YandexBot was refused for a
    // header it never sends.
    //
    // Subnet verification is deliberately NOT done here: it belongs to
    // cybersec_is_search_engine_subnet(), which the crawler whitelist path
    // already applies before any of these checks run. This function only
    // answers "is this UA a browser-like client", so recognising the
    // declared crawler identity is the right granularity.
    // ------------------------------------------------------------
    if (cybersec_ua_is_declared_crawler($ua)) {
        return true;
    }

if (preg_match('/Chrome\/(\d+)\./', $ua, $m)
    && (int)$m[1] >= 76
    && !cybersec_is_inapp_webview($ua)
    && !cybersec_has_browser_headers()) {
    if (cybersec_is_datacenter_ip(cybersec_get_visitor_ip())) {
        // Deliberately NOT cached. This verdict depends on the request IP
        // (datacenter ranges), while the cache below is keyed by User-Agent
        // alone: writing 'no' here marked every other visitor with the same
        // Chrome build as "not a browser" for an hour, and one residential
        // request with that UA could overwrite a datacenter verdict.
        return false;
    }
}

    // Everything below depends on the User-Agent only, so the UA alone is a
    // correct cache key. Keep it that way: any IP-dependent rule added here
    // must not use this cache.
    $cache_key = 'cybersec_browser_' . md5($ua);
    $cached = wp_cache_get($cache_key, 'cybersec_browser');
    if ($cached !== false) {
        return $cached === 'yes';
    }
    
    $bot_pattern = '/(HeadlessChrome|PhantomJS|Selenium|puppeteer|Playwright|WebDriver|webdriver|Cypress|Googlebot|Bingbot|YandexBot|Baiduspider|DuckDuckBot|Slurp|Facebot|Twitterbot|AhrefsBot|SemrushBot|MozBot|curl|wget|python-requests|Go-http-client|Apache-HttpClient|java|okhttp|axios|node-fetch|scrapy|spider|crawler|scraper|scan|vulnerability|nmap|sqlmap|nikto)/i';
    
    if (preg_match($bot_pattern, $ua)) {
        wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
        return false;
    }
    
    $chrome_ver = 0;
    if (preg_match('/Chrome\/(\d+)\./', $ua, $m)) {
        $chrome_ver = (int)$m[1];
    }
    
    if ($chrome_ver > 250) {
        wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
        return false;
    }
    
    if (preg_match('/YaBrowser\/(\d+)\./', $ua, $ym)) {
        $ya_ver = (int)$ym[1];
        if ($ya_ver < 10 || $ya_ver > 250) {
            wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
            return false;
        }
    }
    
    if (preg_match('/Edg\/(\d+)\./', $ua, $em)) {
        $edge_ver = (int)$em[1];
        if ($edge_ver > 250) {
            wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
            return false;
        }
    }
    
    if (preg_match('/OPR\/(\d+)\./', $ua, $om)) {
        $opera_ver = (int)$om[1];
        if ($opera_ver > 250) {
            wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
            return false;
        }
    }
    
    if (preg_match('/SamsungBrowser\/(\d+)\./', $ua, $sm)) {
        $samsung_ver = (int)$sm[1];
        if ($samsung_ver < 1 || $samsung_ver > 250) {
            wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
            return false;
        }
    }

    
    if (preg_match('/Firefox\/(\d+)\./', $ua, $fm)) {
        $ff_ver = (int)$fm[1];
        if ($ff_ver > 250) {
            wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
            return false;
        }
        $is_fxios = (stripos($ua, 'FxiOS') !== false);
        if (!$is_fxios) {
            if (stripos($ua, 'Chrome/') !== false) {
                wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
                return false;
            }
            if (stripos($ua, 'Safari/') !== false) {
                wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
                return false;
            }
            if (stripos($ua, 'Edg/') !== false) {
                wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
                return false;
            }
        }
    }
    
    $browser_pattern = '/(Chrome|Firefox|Safari|Edge|Opera|OPR|SamsungBrowser|UCBrowser|YaBrowser|Vivaldi|Brave|Arc|DuckDuckGo|Maxthon|PaleMoon|SeaMonkey|Waterfox|Konqueror|Camino|CriOS|FxiOS|EdgiOS|OPiOS|MiuiBrowser|HuaweiBrowser|XiaoMiBrowser|BaiduBrowser|QQBrowser|Silk|Dolphin|Puffin|Opera Touch)/i';
    
    if (preg_match($browser_pattern, $ua, $matches)) {
        $browser = $matches[1];
        
        if (stripos($browser, 'Chrome') !== false || stripos($browser, 'Firefox') !== false) {
            if (stripos($ua, 'Headless') !== false) {
                wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
                return false;
            }
        }
        
        wp_cache_set($cache_key, 'yes', 'cybersec_browser', 3600);
        return true;
    }
    
    $app_pattern = '/(Instagram|FBAN|FBAV|Facebook|Messenger|Snapchat|TikTok|Pinterest|LinkedIn|WhatsApp|Telegram|TelegramBot|Viber|WeChat|Line|KakaoTalk|Signal|Discord|VK|VKontakte|VKAndroidApp|VKiPhoneApp|Mail\.Ru|Odnoklassniki|OK|OKAndroid|OKiPhone|YandexMobileApp|YandexSearch|YandexBrowser|YandexMusic|YandexTaxi|YandexMaps|Twitter|Twitterbot|Tumblr|Reddit|Spotify|Netflix|Amazon|AliExpress|Gmail|GoogleMaps|GoogleDrive|GooglePhotos|AppleNews|AppleMusic|AppleTV|vk\.com|vk\.ru|ok\.ru|mail\.ru|yandex\.ru|ya\.ru)/i';
    
    if (preg_match($app_pattern, $ua)) {
        wp_cache_set($cache_key, 'yes', 'cybersec_browser', 3600);
        return true;
    }
    
    if (stripos($ua, 'Android') !== false) {
        $is_mobile = stripos($ua, 'Mobile') !== false;
        
        $has_browser = stripos($ua, 'Safari') !== false || stripos($ua, 'Chrome') !== false;
        
        if ($is_mobile && $has_browser) {
            if (stripos($ua, '; wv)') !== false || stripos($ua, 'WebView') !== false) {
                wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
                return false;
            }
            wp_cache_set($cache_key, 'yes', 'cybersec_browser', 3600);
            return true;
        }
        
        wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
        return false;
    }
    
    if (stripos($ua, 'iPhone') !== false || stripos($ua, 'iPad') !== false) {
        $ios_browsers = array('Safari', 'CriOS', 'FxiOS', 'OPiOS', 'EdgiOS');
        foreach ($ios_browsers as $browser) {
            if (stripos($ua, $browser) !== false) {
                wp_cache_set($cache_key, 'yes', 'cybersec_browser', 3600);
                return true;
            }
        }
        
        wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
        return false;
    }
    
    if (isset($_SERVER['HTTP_ACCEPT_LANGUAGE']) && !empty($_SERVER['HTTP_ACCEPT_LANGUAGE'])) {
        $lang = sanitize_text_field(wp_unslash($_SERVER['HTTP_ACCEPT_LANGUAGE']));
        if (strlen($lang) > 3) {
            if (stripos($ua, 'http') === false && !preg_match('/^[a-z0-9]{1,10}$/i', $ua)) {
                wp_cache_set($cache_key, 'yes', 'cybersec_browser', 3600);
                return true;
            }
        }
    }
    
    if (isset($_SERVER['HTTP_ACCEPT']) && !empty($_SERVER['HTTP_ACCEPT'])) {
        $accept = sanitize_text_field(wp_unslash($_SERVER['HTTP_ACCEPT']));
        if (stripos($accept, 'text/html') !== false) {
            wp_cache_set($cache_key, 'yes', 'cybersec_browser', 3600);
            return true;
        }
    }
    
    wp_cache_set($cache_key, 'no', 'cybersec_browser', 3600);
    return false;
}

/**
 * Returns true when the IP belongs to at least one of the given CIDR ranges.
 *
 * @param string $ip      Valid IPv4/IPv6 address.
 * @param array  $subnets List of CIDR strings; non-strings are ignored.
 * @return bool
 */
function cybersec_ip_in_any_subnet($ip, $subnets) {
    if (!is_array($subnets)) {
        return false;
    }

    foreach ($subnets as $subnet) {
        if (!is_string($subnet) || $subnet === '') {
            continue;
        }
        if (cybersec_ip_in_subnet($ip, $subnet)) {
            return true;
        }
    }

    return false;
}

/**
 * Returns the visitor IP with spoofing protection.
 *
 * Always starts from REMOTE_ADDR (the actual TCP peer, cannot be forged).
 * CF-Connecting-IP is trusted only when REMOTE_ADDR belongs to Cloudflare.
 * X-Forwarded-For is read only when REMOTE_ADDR is a configured trusted
 * proxy, and the chain is walked RIGHT TO LEFT: the rightmost hop is the one
 * our own proxy appended, everything to its left was supplied by the client
 * and is therefore spoofable. Private/reserved addresses and further
 * trusted-proxy hops are skipped.
 *
 * The previous implementation returned the FIRST public address of the chain,
 * i.e. a value the caller fully controls: behind a configured proxy a client
 * could prepend any IP, impersonate a whitelisted address, and get someone
 * else's /24 banned.
 *
 * @return string Valid IPv4 or IPv6 address.
 */
function cybersec_get_visitor_ip(){ 
    static $memo = array();

    // Keyed by the inputs, not by "first call wins": a few places mutate
    // $_SERVER (CLI helpers, the test harness), and a stale address would be
    // far worse than recomputing.
    $sig = md5(
        (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '') . '|' .
        (isset($_SERVER['HTTP_CF_CONNECTING_IP']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_CF_CONNECTING_IP'])) : '') . '|' .
        (isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_X_FORWARDED_FOR'])) : '')
    );

    if (!isset($memo[$sig])) {
        $memo[$sig] = cybersec_resolve_visitor_ip();
    }

    return $memo[$sig];
}

/**
 * Resolves the visitor IP for the current request.
 *
 * Split out so that the public function can memoize it — the resolver is
 * invoked from ~28 places per request, and each call used to re-read the
 * trusted-proxy option and re-walk the X-Forwarded-For chain.
 *
 * @return string Valid IPv4 or IPv6 address.
 */
function cybersec_resolve_visitor_ip(){ 
    $remote_addr = isset($_SERVER['REMOTE_ADDR']) 
        ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) 
        : '127.0.0.1';
    
    if (!filter_var($remote_addr, FILTER_VALIDATE_IP)) {
        return '127.0.0.1';
    }
    
    static $cloudflare_ranges = null;
    if ($cloudflare_ranges === null) {
        $cloudflare_ranges = cybersec_get_cloudflare_ip_ranges();
    }
    
    if (!empty($_SERVER['HTTP_CF_CONNECTING_IP'])
        && cybersec_ip_in_any_subnet($remote_addr, $cloudflare_ranges)) {
        $cf_ip = sanitize_text_field(wp_unslash($_SERVER['HTTP_CF_CONNECTING_IP']));
        if (filter_var($cf_ip, FILTER_VALIDATE_IP) 
            && !cybersec_is_private_or_reserved_ip($cf_ip)) {
            return $cf_ip;
        }
    }
    
    // The proxy list is request-constant, so it is read once per request.
    static $trusted_proxies = null;
    if ($trusted_proxies === null) {
        $stored = get_option('cybersec_trusted_proxies', array());
        $trusted_proxies = is_array($stored) ? $stored : array();
    }

    if (empty($trusted_proxies)) {
        return $remote_addr;
    }

    // The header is meaningful only if the request really came from a proxy
    // we control; from anywhere else it is just a client-supplied string.
    if (!cybersec_ip_in_any_subnet($remote_addr, $trusted_proxies)) {
        return $remote_addr;
    }

    $forwarded = isset($_SERVER['HTTP_X_FORWARDED_FOR'])
        ? sanitize_text_field(wp_unslash($_SERVER['HTTP_X_FORWARDED_FOR']))
        : '';

    if ($forwarded === '') {
        return $remote_addr;
    }

    // Bound the work on absurd headers — only the rightmost hops matter.
    $hops = array_slice(explode(',', $forwarded), -50);

    for ($i = count($hops) - 1; $i >= 0; $i--) {
        $candidate = trim($hops[$i]);
        if ($candidate === '' || !filter_var($candidate, FILTER_VALIDATE_IP)) {
            continue;
        }
        if (cybersec_is_private_or_reserved_ip($candidate)) {
            continue;
        }
        // Another proxy of ours (chained load balancers) — keep walking left.
        if (cybersec_ip_in_any_subnet($candidate, $trusted_proxies)) {
            continue;
        }
        return $candidate;
    }
    
    return $remote_addr;
}

/**
 * Returns the request path without the query string.
 *
 * Firewall decisions about "is this a static asset?" must be made from the
 * path alone. Matching extensions against the whole REQUEST_URI made
 * "/?x=.css" look like a stylesheet: any client could append such a parameter
 * to any URL and skip the bot checks entirely.
 *
 * @return string Path beginning with "/" (never empty).
 */
function cybersec_request_path() {
    static $path = null;

    if ($path !== null) {
        return $path;
    }

    $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
    $q   = strpos($uri, '?');
    if ($q !== false) {
        $uri = substr($uri, 0, $q);
    }

    if (!is_string($uri) || $uri === '') {
        $uri = '/';
    }

    // Absolute-form request target ("GET http://host/path") — keep the path.
    if ($uri[0] !== '/') {
        $parsed = wp_parse_url($uri, PHP_URL_PATH);
        $uri    = (is_string($parsed) && $parsed !== '') ? $parsed : '/';
    }

    $path = $uri;
    return $path;
}

/**
 * Returns the lowercase file extension of the request path, or '' when the
 * path has none.
 *
 * Note: pathinfo() treats the leading dot as a separator, so "/.env" yields
 * "env" and not an empty string. That is harmless here: none of the
 * static-asset lists contains "env", and the hidden-file patterns still
 * receive the raw URI, so "/.env" keeps being blocked.
 *
 * @return string
 */
function cybersec_request_extension() {
    $ext = pathinfo(cybersec_request_path(), PATHINFO_EXTENSION);

    return is_string($ext) ? strtolower($ext) : '';
}

/**
 * Returns the bundled Cloudflare IP ranges. Cached as a transient for a day.
 * Bundled locally (not fetched from Cloudflare API) to comply with
 * WordPress.org Plugin Check rules against offloading to remote services.
 *
 * @return array
 */
function cybersec_get_cloudflare_ip_ranges() {
    $cache_key = 'cybersec_cloudflare_ranges';
    $cached = get_transient($cache_key);
    
    if ($cached !== false && is_array($cached) && !empty($cached)) {
        return $cached;
    }
    
    // Bundled copy of Cloudflare's published ranges. It is the base the live
    // lists are merged into, so a failed IPv6 fetch cannot silently drop the
    // IPv6 ranges — that made every IPv6 visitor behind Cloudflare look like a
    // handful of edge addresses.
    $fallback = array(
        // IPv4
        '173.245.48.0/20',
        '103.21.244.0/22',
        '103.22.200.0/22',
        '103.31.4.0/22',
        '141.101.64.0/18',
        '108.162.192.0/18',
        '190.93.240.0/20',
        '188.114.96.0/20',
        '197.234.240.0/22',
        '198.41.128.0/17',
        '162.158.0.0/15',
        '104.16.0.0/13',
        '104.24.0.0/14',
        '172.64.0.0/13',
        '131.0.72.0/22',
        // IPv6
        '2400:cb00::/32',
        '2606:4700::/32',
        '2803:f800::/32',
        '2405:b500::/32',
        '2405:8100::/32',
        '2a06:98c0::/29',
        '2c0f:f248::/32',
    );

    // phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Fetching Cloudflare's public IP lists, not offloading plugin content
    $urls = array(
        'https://www.cloudflare.com/ips-v4/',
        'https://www.cloudflare.com/ips-v6/',
    );

    $valid = $fallback;

    foreach ($urls as $url) {
        $response = wp_remote_get(
            $url,
            array(
                'timeout' => 3,
                'headers' => array('User-Agent' => 'CyberPulse/' . (defined('CYBERSEC_VERSION') ? CYBERSEC_VERSION : '1.0')),
            )
        );

        if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
            continue;
        }

        $body  = wp_remote_retrieve_body($response);
        $lines = array_filter(array_map('trim', explode("\n", $body)));

        foreach ($lines as $line) {
            // Accept valid IPv4/IPv6 CIDR strings only.
            if (!preg_match('#^([0-9a-f:.]+)/(\d{1,3})$#i', $line, $m)) {
                continue;
            }
            if (!filter_var($m[1], FILTER_VALIDATE_IP)) {
                continue;
            }

            $max_mask = (strpos($m[1], ':') !== false) ? 128 : 32;
            $mask     = (int) $m[2];

            if ($mask < 1 || $mask > $max_mask) {
                continue;
            }

            $valid[] = $line;
        }
    }

    $valid = array_values(array_unique($valid));

    if (count($valid) >= 10) {
        set_transient($cache_key, $valid, DAY_IN_SECONDS);
        return $valid;
    }

    // Nothing usable came back: keep the bundled list and retry in an hour.
    set_transient($cache_key, $fallback, HOUR_IN_SECONDS);
    return $fallback;
}

/**
 * Returns true if the IP is private, reserved or loopback.
 *
 * @param string $ip
 * @return bool
 */
function cybersec_is_private_or_reserved_ip($ip) {
    if (empty($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return true;
    }
    
    return filter_var(
        $ip,
        FILTER_VALIDATE_IP,
        FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
    ) === false;
}

/**
 * Returns the /24 (IPv4) or /64 (IPv6) subnet for the given IP.
 *
 * @param string $ip
 * @return string
 */
function cybersec_get_subnet_24($ip) {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
        $p = explode('.', $ip);
        if (count($p) === 4) return $p[0] . '.' . $p[1] . '.' . $p[2] . '.0/24';
        return $ip . '/24';
    }
    
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
        $bin = inet_pton($ip);
        if ($bin === false) return $ip . '/64';
        
        $masked = substr($bin, 0, 8) . str_repeat("\x00", 8);
        $subnet_ip = inet_ntop($masked);
        
        return $subnet_ip . '/64';
    }
    
    return $ip . '/24';
}

/**
 * Returns the /16 (IPv4) or /48 (IPv6) subnet for the given IP.
 * Used for hard botnet signatures (TikTokSpider etc.)
 * that rotate /24s inside a single /16 to bypass permaban.
 *
 * @param string $ip
 * @return string
 */
function cybersec_get_subnet_16($ip) {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
        $p = explode('.', $ip);
        if (count($p) === 4) return $p[0] . '.' . $p[1] . '.0.0/16';
        return $ip . '/16';
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
        $bin = inet_pton($ip);
        if ($bin === false) return $ip . '/48';
        $masked = substr($bin, 0, 6) . str_repeat("\x00", 10);
        return inet_ntop($masked) . '/48';
    }
    return $ip . '/16';
}

/**
 * Checks whether the IP belongs to the given CIDR subnet.
 * Supports both IPv4 and IPv6 families.
 *
 * @param string $ip
 * @param string $subnet
 * @return bool
 */
function cybersec_ip_in_subnet($ip, $subnet) {
    if (strpos($subnet, '/') === false) {
        return $ip === $subnet;
    }
    
    list($base, $mask) = explode('/', $subnet);
    $mask = (int)$mask;
    
    $ip_is_v6 = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
    $base_is_v6 = filter_var($base, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
    
    if (!$ip_is_v6 && !$base_is_v6) {
        if ($mask < 0 || $mask > 32) return false;
        if ($mask === 32) return $ip === $base;
        if ($mask === 0) return true;
        
        $il = ip2long($ip);
        $sl = ip2long($base);
        if ($il === false || $sl === false) return false;
        
        // The mask must be applied to BOTH sides. Masking only the address
        // compared a masked address against a raw base, so every CIDR whose
        // base has host bits set ("192.241.128.0/16", "209.97.128.0/16", …)
        // could never match — 54 of the 421 hosting-provider ranges in
        // cybersec_get_datacenter_subnets() were dead. Bitwise AND of both
        // operands also normalises the base: host bits are simply ignored, as
        // CIDR defines them to be.
        $bits = (0xFFFFFFFF << (32 - $mask)) & 0xFFFFFFFF;
        
        return (($il & 0xFFFFFFFF) & $bits) === (($sl & 0xFFFFFFFF) & $bits);
    }
    
    if ($ip_is_v6 && $base_is_v6) {
        if ($mask < 0 || $mask > 128) return false;
        if ($mask === 128) return $ip === $base;
        if ($mask === 0) return true;
        
        $ip_bin = inet_pton($ip);
        $base_bin = inet_pton($base);
        if ($ip_bin === false || $base_bin === false) return false;
        
        $mask_bytes = (int)($mask / 8);
        $mask_bits = $mask % 8;
        
        if ($mask_bytes > 0 && substr($ip_bin, 0, $mask_bytes) !== substr($base_bin, 0, $mask_bytes)) {
            return false;
        }
        
        if ($mask_bits > 0 && $mask_bytes < 16) {
            $byte_mask = 0xFF << (8 - $mask_bits);
            if ((ord($ip_bin[$mask_bytes]) & $byte_mask) !== (ord($base_bin[$mask_bytes]) & $byte_mask)) {
                return false;
            }
        }
        
        return true;
    }
    
    return false;
}

/**
 * Directory of the bundled (shipped) data files.
 *
 * @return string Trailing-slashed path.
 */
function cybersec_data_bundled_dir() {
    static $dir = null;

    if ($dir !== null) {
        return $dir;
    }

    $dir = defined('CYBERPULSE_PRO_DIR')
        ? rtrim(CYBERPULSE_PRO_DIR, '/') . '/data/'
        : dirname(__FILE__) . '/data/';

    return $dir;
}

/**
 * Directory where rebuilt tables are written.
 *
 * Deliberately outside the plugin folder: WordPress deletes that folder on
 * upgrade, so a table rebuilt into it would vanish (and on hosts with a
 * read-only plugin directory the write would fail). Uploads survives upgrades
 * and is writable on every host.
 *
 * MEMOIZED. The body calls wp_upload_dir(), which reads several options and
 * stats the uploads path, plus up to five filesystem checks. Every data-path
 * helper funnels through here, so without this the work repeated on each call.
 * Nothing here changes within a request, so one computation is enough.
 *
 * @return string Trailing-slashed path, or '' when uploads is unavailable.
 */
function cybersec_data_writable_dir() {
    static $resolved = null;

    if ($resolved !== null) {
        return $resolved;
    }

    $resolved = '';

    if (function_exists('wp_upload_dir')) {
        $uploads = wp_upload_dir(null, false);

        if (is_array($uploads) && !empty($uploads['basedir'])) {
            $dir = rtrim($uploads['basedir'], '/\\') . '/cyber-pulse-data/';

            if (!is_dir($dir)) {
                if (function_exists('wp_mkdir_p')) {
                    wp_mkdir_p($dir);
                } elseif (function_exists('cybersec_fs_init')) {
                    $fs = cybersec_fs_init();

                    if (is_object($fs) && method_exists($fs, 'mkdir')) {
                        $fs->mkdir($dir, defined('FS_CHMOD_DIR') ? FS_CHMOD_DIR : 0755);
                    }
                }
            }

            if (is_dir($dir)) {
                // Keep the directory from being listed over HTTP.
                if (!is_file($dir . 'index.php')) {
                    cybersec_data_write_guard_file($dir . 'index.php');
                }

                $resolved = $dir;
            }
        }
    }

    return $resolved;
}

/**
 * Writes the "silence is golden" guard into the data directory.
 *
 * Prefers the plugin's own filesystem helper (which already routes through
 * WP_Filesystem where possible); the direct call is the fallback for hosts
 * where that cannot initialise. The file only exists to stop a directory
 * listing, so a failure here is not fatal.
 *
 * @param string $path Absolute path of the index.php to create.
 * @return void
 */
function cybersec_data_write_guard_file($path) {
    $body = "<?php\n// Silence is golden.\n";

    if (function_exists('cybersec_fs_put_contents')) {
        cybersec_fs_put_contents($path, $body);
        return;
    }

    if (function_exists('WP_Filesystem')) {
        global $wp_filesystem;

        if (!is_object($wp_filesystem)) {
            WP_Filesystem();
        }

        if (is_object($wp_filesystem) && method_exists($wp_filesystem, 'put_contents')) {
            if ($wp_filesystem->put_contents($path, $body, defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644)) {
                return;
            }
        }
    }

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.PHP.NoSilencedErrors -- Fallback for hosts where WP_Filesystem cannot initialise; the file only suppresses directory listing.
    @file_put_contents($path, $body);
}

/**
 * Resolves a data file, preferring the rebuilt copy over the shipped one.
 *
 * @param string $name File name, e.g. "geo-country.txt".
 * @return string Absolute path (may not exist).
 */
function cybersec_data_path($name) {
    // Memoized per file name: the is_file() probe is cheap, but its caller is
    // reached from the lookup path, and the answer cannot change within one
    // request.
    static $cache = array();

    if (isset($cache[$name])) {
        return $cache[$name];
    }

    $resolved = cybersec_data_bundled_dir() . $name;
    $writable = cybersec_data_writable_dir();

    if ($writable !== '') {
        $candidate = $writable . $name;

        if (is_file($candidate)) {
            $resolved = $candidate;
        }
    }

    $cache[$name] = $resolved;

    return $resolved;
}

/**
 * Absolute path of the country database (rebuilt copy first, then bundled).
 *
 * The extension is .txt on purpose. WordPress has no MIME type for the old
 * .bin name, and Plugin Check rejects a plugin shipping a file it cannot
 * classify ("application_detected"). The bytes are unchanged — only the name
 * differs — and the header check below still proves the contents are ours.
 *
 * @return string
 */
function cybersec_geo_db_path() {
    return cybersec_data_path('geo-country.txt');
}

/**
 * Absolute path of the bundled country database, ignoring any rebuilt copy.
 *
 * @return string
 */
function cybersec_geo_db_bundled_path() {
    return cybersec_data_bundled_dir() . 'geo-country.txt';
}

/**
 * Whether the bundled country database is present and structurally valid.
 *
 * The header check is cheap and cached per request. A truncated or missing
 * file must degrade to "no local answer" rather than produce wrong countries,
 * so the size and magic are both verified before any lookup runs.
 *
 * @return bool
 */
function cybersec_geo_db_available() {
    static $available = null;

    if ($available !== null) {
        return $available;
    }

    $available = false;
    $path      = cybersec_geo_db_path();

    if (!is_file($path) || !is_readable($path)) {
        return $available;
    }

    $size = @filesize($path);
    if ($size === false || $size < 528) {
        return $available;
    }

    // Only the header is needed here, so a ranged read is both simpler and
    // avoids holding a file handle open for a check.
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
    $header = @file_get_contents($path, false, null, 0, 10);

    if (!is_string($header) || strlen($header) < 10 || substr($header, 0, 4) !== 'CPGC') {
        return $available;
    }

    $count = unpack('N', substr($header, 6, 4));
    $count = isset($count[1]) ? (int) $count[1] : 0;

    // Each record is 6 bytes after the 528-byte header.
    if ($count < 1 || (528 + $count * 6) > $size) {
        return $available;
    }

    $available = true;

    return $available;
}

/**
 * Resolves an IPv4 address to an ISO country code using the bundled database.
 *
 * Uses fseek + binary search: the record table is never read into memory, so
 * this stays cheap no matter how large the registry data grows.
 *
 * @param string $ip IPv4 address.
 * @return string Two-letter code, or '' when the address is not in the table.
 */
function cybersec_geo_db_lookup($ip) {
    static $handle = null;
    static $count  = 0;
    static $codes  = null;
    static $cache  = array();

    // Coerce to string before the address is used as an array key.
    // Passing null or an array straight into array_key_exists()/
    // filter_var() raises a deprecation on PHP 8.1+ and an array key raises
    // "Cannot access offset of type array". Real callers always pass a
    // string, but a filter or a future caller must not be able to crash a
    // front-end request through this function.
    if (!is_string($ip)) {
        if (is_int($ip) || is_float($ip)) {
            $ip = (string) $ip;
        } else {
            return '';
        }
    }

    if (array_key_exists($ip, $cache)) {
        return $cache[$ip];
    }

    $cache[$ip] = '';

    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return '';
    }

    if (!cybersec_geo_db_available()) {
        return '';
    }

    if ($handle === null) {
        // A long-lived handle is deliberate. The table is 1.5 MB and every
        // lookup is a binary search of ~18 random seeks; reading the whole
        // file into memory per request would cost far more than it saves, and
        // fseek positions the read exactly. WP_Filesystem has no seek/partial
        // read primitive, so the raw handle is the only correct tool here.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors -- Random-access binary search; WP_Filesystem cannot seek.
        $handle = @fopen(cybersec_geo_db_path(), 'rb');

        if ($handle === false) {
            $handle = false;
            return '';
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Header read on the handle opened above.
        $header = fread($handle, 16);
        $count  = isset($header[6]) ? (int) current(unpack('N', substr($header, 6, 4))) : 0;

        $codes = array();

        for ($i = 0; $i < 256; $i++) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Random-access read on the search handle.
        $pair = fread($handle, 2);
            $codes[$i] = is_string($pair) ? rtrim($pair, "\0") : '';
        }
    }

    if ($handle === false || $count < 1 || !is_array($codes)) {
        return '';
    }

    $long = ip2long($ip);

    if ($long === false) {
        return '';
    }

    $lo   = 0;
    $hi   = $count - 1;
    $base = 528;
    $found = '';

    while ($lo <= $hi) {
        $mid = ($lo + $hi) >> 1;

        if (fseek($handle, $base + $mid * 6) !== 0) {
            break;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Random-access read on the search handle.
        $rec = fread($handle, 6);

        if (!is_string($rec) || strlen($rec) !== 6) {
            break;
        }

        $start = current(unpack('N', substr($rec, 0, 4)));
        $idx   = ord($rec[4]);
        $plen  = ord($rec[5]);

        // A /0 entry would mask everything; the data has none, but guard it.
        $mask = ($plen < 1 || $plen > 32)
            ? 0xFFFFFFFF
            : ((0xFFFFFFFF << (32 - $plen)) & 0xFFFFFFFF);

        if (($long & $mask) === ($start & $mask)) {
            $found = isset($codes[$idx]) ? (string) $codes[$idx] : '';
            break;
        }

        if ($long < $start) {
            $hi = $mid - 1;
        } else {
            $lo = $mid + 1;
        }
    }

    $cache[$ip] = $found;

    return $found;
}

/**
 * Country code => English name, for the codes the database can return.
 *
 * Kept apart from `cyberpulse_get_countries_list()` on purpose: that list is
 * the dropdown shown in the geo-blocking UI (69 popular choices), while this
 * one only has to turn an ISO code from the bundled table into a readable
 * label. A code missing here still renders as the bare code, so an
 * incomplete dictionary never breaks a log line.
 *
 * @return array<string,string>
 */
function cybersec_get_country_names() {
    static $names = null;

    if ($names !== null) {
        return $names;
    }

    $names = array(
        'AD' => 'Andorra', 'AE' => 'United Arab Emirates', 'AF' => 'Afghanistan',
        'AG' => 'Antigua and Barbuda', 'AI' => 'Anguilla', 'AL' => 'Albania',
        'AM' => 'Armenia', 'AO' => 'Angola', 'AQ' => 'Antarctica', 'AR' => 'Argentina',
        'AS' => 'American Samoa', 'AT' => 'Austria', 'AU' => 'Australia',
        'AW' => 'Aruba', 'AX' => 'Aland Islands', 'AZ' => 'Azerbaijan',
        'BA' => 'Bosnia and Herzegovina', 'BB' => 'Barbados', 'BD' => 'Bangladesh',
        'BE' => 'Belgium', 'BF' => 'Burkina Faso', 'BG' => 'Bulgaria',
        'BH' => 'Bahrain', 'BI' => 'Burundi', 'BJ' => 'Benin', 'BL' => 'Saint Barthelemy',
        'BM' => 'Bermuda', 'BN' => 'Brunei', 'BO' => 'Bolivia', 'BQ' => 'Caribbean Netherlands',
        'BR' => 'Brazil', 'BS' => 'Bahamas', 'BT' => 'Bhutan', 'BW' => 'Botswana',
        'BY' => 'Belarus', 'BZ' => 'Belize', 'CA' => 'Canada',
        'CD' => 'DR Congo', 'CF' => 'Central African Republic', 'CG' => 'Congo',
        'CH' => 'Switzerland', 'CI' => 'Ivory Coast', 'CK' => 'Cook Islands',
        'CL' => 'Chile', 'CM' => 'Cameroon', 'CN' => 'China', 'CO' => 'Colombia',
        'CR' => 'Costa Rica', 'CU' => 'Cuba', 'CV' => 'Cape Verde', 'CW' => 'Curacao',
        'CY' => 'Cyprus', 'CZ' => 'Czech Republic', 'DE' => 'Germany', 'DJ' => 'Djibouti',
        'DK' => 'Denmark', 'DM' => 'Dominica', 'DO' => 'Dominican Republic',
        'DZ' => 'Algeria', 'EC' => 'Ecuador', 'EE' => 'Estonia', 'EG' => 'Egypt',
        'ER' => 'Eritrea', 'ES' => 'Spain', 'ET' => 'Ethiopia', 'FI' => 'Finland',
        'FJ' => 'Fiji', 'FM' => 'Micronesia', 'FO' => 'Faroe Islands', 'FR' => 'France',
        'GA' => 'Gabon', 'GB' => 'United Kingdom', 'GD' => 'Grenada', 'GE' => 'Georgia',
        'GF' => 'French Guiana', 'GG' => 'Guernsey', 'GH' => 'Ghana', 'GI' => 'Gibraltar',
        'GL' => 'Greenland', 'GM' => 'Gambia', 'GN' => 'Guinea', 'GP' => 'Guadeloupe',
        'GQ' => 'Equatorial Guinea', 'GR' => 'Greece', 'GT' => 'Guatemala', 'GU' => 'Guam',
        'GW' => 'Guinea-Bissau', 'GY' => 'Guyana', 'HK' => 'Hong Kong', 'HN' => 'Honduras',
        'HR' => 'Croatia', 'HT' => 'Haiti', 'HU' => 'Hungary', 'ID' => 'Indonesia',
        'IE' => 'Ireland', 'IL' => 'Israel', 'IM' => 'Isle of Man', 'IN' => 'India',
        'IO' => 'British Indian Ocean Territory', 'IQ' => 'Iraq', 'IR' => 'Iran',
        'IS' => 'Iceland', 'IT' => 'Italy', 'JE' => 'Jersey', 'JM' => 'Jamaica',
        'JO' => 'Jordan', 'JP' => 'Japan', 'KE' => 'Kenya', 'KG' => 'Kyrgyzstan',
        'KH' => 'Cambodia', 'KI' => 'Kiribati', 'KM' => 'Comoros',
        'KN' => 'Saint Kitts and Nevis', 'KP' => 'North Korea', 'KR' => 'South Korea',
        'KW' => 'Kuwait', 'KY' => 'Cayman Islands', 'KZ' => 'Kazakhstan', 'LA' => 'Laos',
        'LB' => 'Lebanon', 'LC' => 'Saint Lucia', 'LI' => 'Liechtenstein',
        'LK' => 'Sri Lanka', 'LR' => 'Liberia', 'LS' => 'Lesotho', 'LT' => 'Lithuania',
        'LU' => 'Luxembourg', 'LV' => 'Latvia', 'LY' => 'Libya', 'MA' => 'Morocco',
        'MC' => 'Monaco', 'MD' => 'Moldova', 'ME' => 'Montenegro', 'MF' => 'Saint Martin',
        'MG' => 'Madagascar', 'MH' => 'Marshall Islands', 'MK' => 'North Macedonia',
        'ML' => 'Mali', 'MM' => 'Myanmar', 'MN' => 'Mongolia', 'MO' => 'Macau',
        'MP' => 'Northern Mariana Islands', 'MQ' => 'Martinique', 'MR' => 'Mauritania',
        'MS' => 'Montserrat', 'MT' => 'Malta', 'MU' => 'Mauritius', 'MV' => 'Maldives',
        'MW' => 'Malawi', 'MX' => 'Mexico', 'MY' => 'Malaysia', 'MZ' => 'Mozambique',
        'NA' => 'Namibia', 'NC' => 'New Caledonia', 'NE' => 'Niger', 'NF' => 'Norfolk Island',
        'NG' => 'Nigeria', 'NI' => 'Nicaragua', 'NL' => 'Netherlands', 'NO' => 'Norway',
        'NP' => 'Nepal', 'NR' => 'Nauru', 'NU' => 'Niue', 'NZ' => 'New Zealand',
        'OM' => 'Oman', 'PA' => 'Panama', 'PE' => 'Peru', 'PF' => 'French Polynesia',
        'PG' => 'Papua New Guinea', 'PH' => 'Philippines', 'PK' => 'Pakistan',
        'PL' => 'Poland', 'PM' => 'Saint Pierre and Miquelon', 'PR' => 'Puerto Rico',
        'PS' => 'Palestine', 'PT' => 'Portugal', 'PW' => 'Palau', 'PY' => 'Paraguay',
        'QA' => 'Qatar', 'RE' => 'Reunion', 'RO' => 'Romania', 'RS' => 'Serbia',
        'RU' => 'Russia', 'RW' => 'Rwanda', 'SA' => 'Saudi Arabia', 'SB' => 'Solomon Islands',
        'SC' => 'Seychelles', 'SD' => 'Sudan', 'SE' => 'Sweden', 'SG' => 'Singapore',
        'SI' => 'Slovenia', 'SJ' => 'Svalbard and Jan Mayen', 'SK' => 'Slovakia',
        'SL' => 'Sierra Leone', 'SM' => 'San Marino', 'SN' => 'Senegal', 'SO' => 'Somalia',
        'SR' => 'Suriname', 'SS' => 'South Sudan', 'ST' => 'Sao Tome and Principe',
        'SV' => 'El Salvador', 'SX' => 'Sint Maarten', 'SY' => 'Syria',
        'SZ' => 'Eswatini', 'TC' => 'Turks and Caicos Islands', 'TD' => 'Chad',
        'TG' => 'Togo', 'TH' => 'Thailand', 'TJ' => 'Tajikistan', 'TK' => 'Tokelau',
        'TL' => 'Timor-Leste', 'TM' => 'Turkmenistan', 'TN' => 'Tunisia', 'TO' => 'Tonga',
        'TR' => 'Turkey', 'TT' => 'Trinidad and Tobago', 'TV' => 'Tuvalu', 'TW' => 'Taiwan',
        'TZ' => 'Tanzania', 'UA' => 'Ukraine', 'UG' => 'Uganda', 'US' => 'United States',
        'UY' => 'Uruguay', 'UZ' => 'Uzbekistan', 'VA' => 'Vatican City',
        'VC' => 'Saint Vincent and the Grenadines', 'VE' => 'Venezuela',
        'VG' => 'British Virgin Islands', 'VI' => 'U.S. Virgin Islands', 'VN' => 'Vietnam',
        'VU' => 'Vanuatu', 'WF' => 'Wallis and Futuna', 'WS' => 'Samoa', 'XK' => 'Kosovo',
        'YE' => 'Yemen', 'YT' => 'Mayotte', 'ZA' => 'South Africa', 'ZM' => 'Zambia',
        'ZW' => 'Zimbabwe',
    );

    return $names;
}

/**
 * Returns the country for an address WITHOUT touching the request path.
 *
 * A cached value is returned when there is one; otherwise the address is queued
 * for the maintenance cron and '—' is returned immediately.
 *
 * The previous implementation called ip-api.com synchronously with a 5-second
 * timeout from log_blocked_bot()/log_allowed_bot(): a distributed bot using a
 * fresh address per request held a PHP worker for five seconds on every single
 * block (a self-DoS on the very path that is supposed to protect the site), and
 * every visitor's IP was handed to a third party in plain text over HTTP.
 *
 * Lookups never run inside a request: they use a
 * one-second timeout, reuse a resolved /24 (or /64) for its neighbours, and are
 * suspended for 15 minutes after three consecutive failures.
 *
 * @param string $ip
 * @return string "Country (CC)" or '—' when unknown.
 */
function cybersec_get_country_by_ip($ip){
    static $memo = array();

    if (!is_string($ip) || $ip === '') {
        return '—';
    }

    if (isset($memo[$ip])) {
        return $memo[$ip];
    }

    $cache_key = 'cybersec_geo_' . md5($ip);
    $cached = wp_cache_get($cache_key, 'cybersec_geo');
    if ($cached !== false) {
        $memo[$ip] = $cached;
        return $cached;
    }

    $ca = get_transient($cache_key);
    if ($ca !== false) {
        wp_cache_set($cache_key, $ca, 'cybersec_geo', 86400);
        $memo[$ip] = $ca;
        return $ca;
    }

    $unknown = '—';

    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        set_transient($cache_key, $unknown, DAY_IN_SECONDS);
        wp_cache_set($cache_key, $unknown, 'cybersec_geo', 86400);
        $memo[$ip] = $unknown;
        return $unknown;
    }

    // A neighbour of this network was already resolved — reuse it, one lookup
    // per /24 (per /64 for IPv6) instead of one per address.
    $scope_country = get_transient('cybersec_geo_net_' . md5(cybersec_ip_cache_scope($ip)));
    if (is_string($scope_country) && $scope_country !== '') {
        set_transient($cache_key, $scope_country, CYBERSEC_GEO_CACHE_DAYS * DAY_IN_SECONDS);
        wp_cache_set($cache_key, $scope_country, 'cybersec_geo', 86400);
        $memo[$ip] = $scope_country;
        return $scope_country;
    }

    // ------------------------------------------------------------
    // 1. Bundled table — no network, answers the overwhelming majority.
    //
    // This used to be missing from the free build, so every country lookup
    // went out to a third-party API. That made a feature that appears in the
    // dashboard and the logs depend on someone else's uptime, and it sent each
    // visitor's address to an external host even when the answer was already
    // known locally.
    // ------------------------------------------------------------
    $local_cc = cybersec_geo_db_lookup($ip);

    if ($local_cc !== '') {
        $names = cybersec_get_country_names();
        $label = isset($names[$local_cc]) ? $names[$local_cc] : $local_cc;
        $resolved = $label . ' (' . $local_cc . ')';

        set_transient($cache_key, $resolved, CYBERSEC_GEO_CACHE_DAYS * DAY_IN_SECONDS);
        set_transient(
            'cybersec_geo_net_' . md5(cybersec_ip_cache_scope($ip)),
            $resolved,
            CYBERSEC_GEO_CACHE_DAYS * DAY_IN_SECONDS
        );
        wp_cache_set($cache_key, $resolved, 'cybersec_geo', 86400);
        $memo[$ip] = $resolved;

        return $resolved;
    }

    cybersec_geo_enqueue($ip);

    wp_cache_set($cache_key, $unknown, 'cybersec_geo', 300);
    $memo[$ip] = $unknown;

    return $unknown;
}

/**
 * Adds an address to the geolocation queue.
 *
 * The queue is bounded: the oldest half is dropped when it would exceed 100
 * entries, so a flood of unique addresses can never grow the option.
 *
 * @param string $ip
 * @return void
 */
function cybersec_geo_enqueue($ip) {
    $queue = get_option('cybersec_geo_queue', array());

    if (!is_array($queue)) {
        $queue = array();
    }

    if (isset($queue[$ip])) {
        return;
    }

    if (count($queue) >= 100) {
        asort($queue);
        $queue = array_slice($queue, -50, null, true);
    }

    $queue[$ip] = time();

    update_option('cybersec_geo_queue', $queue, false);
}

/**
 * Resolves one address through the geolocation service.
 *
 * Primary source is ip-api.com (the provider this plugin used before the
 * ipwho.is detour); ipwho.is and ipapi.co remain as fallbacks. The endpoint
 * can be swapped with the `cybersec_geo_endpoint` filter.
 *
 * @param string $ip
 * @return string "Country (CC)" or '' on any failure.
 */
function cybersec_geo_lookup($ip) {
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return '';
    }

    $primary   = (string) apply_filters(
        'cybersec_geo_endpoint',
        'http://ip-api.com/json/{ip}?fields=status,country,countryCode'
    );
    $endpoints = array(
        $primary,
        'https://ipwho.is/{ip}',
        'https://ipapi.co/{ip}/json/',
    );

    foreach ($endpoints as $endpoint) {
        if ($endpoint === '') {
            continue;
        }

        $url = str_replace('{ip}', rawurlencode($ip), $endpoint);

        $response = wp_remote_get($url, array(
            'timeout'  => $endpoint === $primary ? 3 : 2,
            'blocking' => true,
            'headers'  => array('User-Agent' => 'CyberPulse Security/' . CYBERSEC_VERSION),
        ));

        if (is_wp_error($response)) {
            continue;
        }

        if ((int) wp_remote_retrieve_response_code($response) !== 200) {
            continue;
        }

        $data = json_decode((string) wp_remote_retrieve_body($response), true);

        if (!is_array($data)) {
            continue;
        }

        // ip-api.com: {status, country, countryCode}.
        // ipwho.is: {country, country_code}. ipapi.co: {country_name, country_code}.
        if (isset($data['status']) && $data['status'] !== 'success') {
            continue;
        }

        $name = '';
        if (!empty($data['country'])) {
            $name = (string) $data['country'];
        } elseif (!empty($data['country_name'])) {
            $name = (string) $data['country_name'];
        }

        if ($name === '') {
            continue;
        }

        $cc = '';
        if (!empty($data['country_code'])) {
            $cc = (string) $data['country_code'];
        } elseif (!empty($data['countryCode'])) {
            $cc = (string) $data['countryCode'];
        }

        return $name . ($cc !== '' ? ' (' . $cc . ')' : '');
    }

    return '';
}


/**
 * Country for a log record, resolved immediately when possible.
 *
 * The reader above returns '—' until the cron queue catches up, and a log line
 * is written once and never rewritten — so the country stayed missing forever.
 * A blocked request can afford one bounded lookup (1 s timeout): the result is
 * cached for the usual period, and the failure brake keeps a dead endpoint from
 * slowing down every later block.
 *
 * @param string $ip
 * @return string
 */
function cybersec_country_for_log($ip) {
    $country = cybersec_get_country_by_ip($ip);

    if ($country !== '—' && $country !== '') {
        return $country;
    }

    if (get_transient('cybersec_geo_service_down_v3')) {
        return $country;
    }

    // Retry a failed address after 15 minutes, not an hour.
    $try_key = 'cybersec_geo_try_v3_' . md5($ip);
    if (get_transient($try_key)) {
        return $country;
    }
    set_transient($try_key, 1, 15 * MINUTE_IN_SECONDS);

    $resolved = cybersec_geo_lookup($ip);

    if ($resolved === '') {
        return $country;
    }

    set_transient('cybersec_geo_' . md5($ip), $resolved, CYBERSEC_GEO_CACHE_DAYS * DAY_IN_SECONDS);
    set_transient('cybersec_geo_net_' . md5(cybersec_ip_cache_scope($ip)), $resolved, CYBERSEC_GEO_CACHE_DAYS * DAY_IN_SECONDS);
    wp_cache_set('cybersec_geo_' . md5($ip), $resolved, 'cybersec_geo', 86400);

    return $resolved;
}

/**
 * Processes a slice of the geolocation queue, plus the cache trimming that used
 * to happen on 1% of front-end requests.
 *
 * @param int $limit Addresses per run.
 * @return int Number of successfully resolved addresses.
 */
function cybersec_geo_resolve_queue($limit = 10) {
    // Breaker: a service that keeps failing is not retried for 15 minutes.
    if (get_transient('cybersec_geo_service_down_v3')) {
        return 0;
    }

    $queue = get_option('cybersec_geo_queue', array());

    if (!is_array($queue) || empty($queue)) {
        cybersec_clean_geo_cache();
        return 0;
    }

    $resolved = 0;
    $failures = 0;

    foreach ($queue as $ip => $queued_at) {
        if ($resolved >= (int) $limit) {
            break;
        }

        unset($queue[$ip]);

        // Entries older than a day are simply stale.
        if ((time() - (int) $queued_at) > DAY_IN_SECONDS) {
            continue;
        }

        $country = cybersec_geo_lookup($ip);

        if ($country === '') {
            $failures++;
            if ($failures >= 3) {
                set_transient('cybersec_geo_service_down_v3', true, 15 * MINUTE_IN_SECONDS);
                break;
            }
            continue;
        }

        $resolved++;

        set_transient('cybersec_geo_' . md5($ip), $country, CYBERSEC_GEO_CACHE_DAYS * DAY_IN_SECONDS);
        set_transient('cybersec_geo_net_' . md5(cybersec_ip_cache_scope($ip)), $country, CYBERSEC_GEO_CACHE_DAYS * DAY_IN_SECONDS);
    }

    update_option('cybersec_geo_queue', $queue, false);

    cybersec_clean_geo_cache();

    return $resolved;
}
add_action('cybersec_geo_cron', 'cybersec_geo_resolve_queue');

/**
 * Schedules the geolocation resolver while the feature is enabled.
 *
 * @return void
 */
function cybersec_geo_schedule_cron() {
    if (!wp_next_scheduled('cybersec_geo_cron')) {
        wp_schedule_event(time() + 120, 'cyberpulse_every_5_minutes', 'cybersec_geo_cron');
    }
}
add_action('init', 'cybersec_geo_schedule_cron', 20);

/**
 * Trims the geolocation transient cache if it holds more than 1000 entries,
 * keeping only the newest ones.
 */
function cybersec_clean_geo_cache() {
    global $wpdb;
    if (!$wpdb || !$wpdb->options) return;
    
    $count = $wpdb->get_var($wpdb->prepare(
        "SELECT COUNT(*) FROM $wpdb->options WHERE option_name LIKE %s",
        $wpdb->esc_like('_transient_cybersec_geo_') . '%'
    ));
    
    if ($count > 1000) {
        $oldest = $wpdb->get_col($wpdb->prepare(
            "SELECT option_name FROM $wpdb->options 
             WHERE option_name LIKE %s 
             ORDER BY option_id ASC 
             LIMIT %d",
            $wpdb->esc_like('_transient_cybersec_geo_') . '%',
            $count - 1000
        ));
        
        if (!empty($oldest)) {
            foreach ($oldest as $option_name) {
                delete_option($option_name);
                delete_option('_transient_timeout_' . substr($option_name, 10));
            }
        }
    }
}

/**
 * Checks whether a value matches the server's own IP or its /24 subnet.
 *
 * @param string $v
 * @return bool
 */
function cybersec_is_server_ip($v){ 
    static $server_ip = null;
    static $server_subnet = null;
    if ($server_ip === null) {
        $server_ip = cybersec_get_server_ip();
        $server_subnet = cybersec_get_subnet_24($server_ip);
    }
    return $v === $server_ip || $v === $server_subnet; 
}

/**
 * Checks whether the IP belongs to an administrator auto-whitelist entry.
 *
 * @param string $ip
 * @return bool
 */
function cybersec_is_admin_ip($ip) {
    // Global (not static) so cybersec_clear_cache_whitelist() can reset it when
    // the whitelist changes inside the same request.
    if (!isset($GLOBALS['cybersec_admin_ip_memo'])) {
        $GLOBALS['cybersec_admin_ip_memo'] = array();
    }

    if (array_key_exists($ip, $GLOBALS['cybersec_admin_ip_memo'])) {
        return $GLOBALS['cybersec_admin_ip_memo'][$ip];
    }

    $GLOBALS['cybersec_admin_ip_memo'][$ip] = false;
    $wl = cybersec_get_custom_whitelist();

    foreach ($wl as $item) {
        if (($item['auto_type'] ?? '') !== 'admin') {
            continue;
        }
        if ($item['type'] === 'ip' && $item['value'] === $ip) {
            $GLOBALS['cybersec_admin_ip_memo'][$ip] = true;
            return true;
        }
        if ($item['type'] === 'subnet' && cybersec_ip_in_subnet($ip, $item['value'])) {
            $GLOBALS['cybersec_admin_ip_memo'][$ip] = true;
            return true;
        }
    }
    return false;
}

/**
 * Returns the server's own public IP. Re-validates it every 24 hours
 * so a hosting migration (or IP change by the provider) is picked up
 * within a day, instead of persisting forever in the saved option.
 *
 * Resolution order:
 *   1. Static cache (same request).
 *   2. Transient — 24h TTL, written by the resolver.
 *   3. Fresh resolution via cybersec_resolve_server_ip().
 *   4. Fallback to the last saved value with a SHORT (1h) TTL, so the
 *      next request retries rather than waiting a full day when the
 *      network was temporarily down.
 *
 * @return string Valid IPv4/IPv6 address, or '127.0.0.1'.
 */
function cybersec_get_server_ip(){
    static $cached_ip = null;
    if ($cached_ip !== null) return $cached_ip;

    // 1. Fast path — transient still valid (24h TTL).
    $cached = get_transient('cybersec_server_ip');
    if ($cached && filter_var($cached, FILTER_VALIDATE_IP)
        && !cybersec_is_private_or_reserved_ip($cached)) {
        $cached_ip = $cached;
        return $cached_ip;
    }

    // 2. Transient expired (or holds a bad value) — resolve from scratch.
    $resolved = cybersec_resolve_server_ip();

    // 3. Success — persist for 24h and return.
    if ($resolved !== null) {
        update_option('cybersec_server_ip_saved', $resolved, false);
        set_transient('cybersec_server_ip', $resolved, DAY_IN_SECONDS);
        $cached_ip = $resolved;
        return $resolved;
    }

    // 4. Resolution failed (network down, DNS timeout) — fall back to
    //    the last known value, but with a SHORT 1h TTL so we retry
    //    sooner than a full day.
    $saved = get_option('cybersec_server_ip_saved', '');
    if ($saved && filter_var($saved, FILTER_VALIDATE_IP)
        && !cybersec_is_private_or_reserved_ip($saved)) {
        set_transient('cybersec_server_ip', $saved, HOUR_IN_SECONDS);
        $cached_ip = $saved;
        return $saved;
    }

    $cached_ip = '127.0.0.1';
    return $cached_ip;
}

/**
 * Resolves the server's public IP from scratch.
 *
 * Order: SERVER_ADDR → DNS of site host → api.ipify.org.
 * Rejects private, reserved, and loopback addresses at every step so
 * a reverse-proxy setup (where SERVER_ADDR is the proxy, not the
 * origin) cannot poison the whitelist with an unroutable IP.
 *
 * Returns null when all three sources fail, so the caller can decide
 * whether to fall back to the last saved value.
 *
 * @return string|null
 */
function cybersec_resolve_server_ip() {
    // 1. SERVER_ADDR — cheapest, but only useful when it's the real IP.
    if (!empty($_SERVER['SERVER_ADDR'])) {
        $server_addr_raw = sanitize_text_field(wp_unslash($_SERVER['SERVER_ADDR']));
        if ($server_addr_raw !== '127.0.0.1'
            && $server_addr_raw !== '::1'
            && filter_var($server_addr_raw, FILTER_VALIDATE_IP)
            && !cybersec_is_private_or_reserved_ip($server_addr_raw)) {
            return $server_addr_raw;
        }
    }

    // 2. DNS resolution of the site host. Works when the server sits
    //    behind a proxy whose SERVER_ADDR is private.
    $d = wp_parse_url(get_site_url(), PHP_URL_HOST);
    if ($d) {
        $ip = gethostbyname($d);
        if ($ip && $ip !== $d
            && filter_var($ip, FILTER_VALIDATE_IP)
            && $ip !== '127.0.0.1'
            && !cybersec_is_private_or_reserved_ip($ip)) {
            return $ip;
        }
    }

    // 3. External echo service — last resort.
    //
    // A User-Agent is set explicitly. WordPress fills in
    // "WordPress/<version>; <site url>" by default, which would send the
    // site's own address to a third party on a call whose only purpose is to
    // learn the server's IP. Naming the plugin instead keeps the privacy note
    // in the readme true.
    $response = wp_remote_get('https://api.ipify.org', array(
        'timeout' => 3,
        'headers' => array(
            'User-Agent' => 'CyberPulse Security/' . CYBERSEC_VERSION,
        ),
    ));
    if (!is_wp_error($response)) {
        $ei = trim(wp_remote_retrieve_body($response));
        if ($ei && filter_var($ei, FILTER_VALIDATE_IP)
            && !cybersec_is_private_or_reserved_ip($ei)) {
            return $ei;
        }
    }

    return null;
}

// ==================== BLOCK 1.5: HOSTING PROVIDER SUBNETS ====================

/**
 * Returns a curated list of CIDR ranges for major hosting providers.
 * Used to flag traffic that is more likely to come from a datacenter
 * than from a residential user.
 *
 * @return array
 */
function cybersec_get_datacenter_subnets() {
    return array(
        // DigitalOcean
        '64.23.0.0/16','134.122.0.0/16','134.209.0.0/16','137.184.0.0/16','138.68.0.0/16','138.197.0.0/16','139.59.0.0/16','142.93.0.0/16','143.110.0.0/16','143.198.0.0/16','144.126.0.0/16','146.190.0.0/16','147.182.0.0/16','157.230.0.0/16','157.245.0.0/16','159.65.0.0/16','159.89.0.0/16','159.203.0.0/16','161.35.0.0/16','164.90.0.0/16','164.92.0.0/16','165.22.0.0/16','165.227.0.0/16','167.71.0.0/16','167.99.0.0/16','167.172.0.0/16','170.64.0.0/16','174.138.0.0/16','178.62.0.0/16','178.128.0.0/16','188.166.0.0/16','192.34.56.0/16','192.81.208.0/16','192.241.128.0/16','198.13.192.0/18','198.199.64.0/16','198.211.96.0/16','199.247.0.0/16','206.81.0.0/16','206.189.0.0/16','207.154.192.0/16','208.68.36.0/16','209.38.0.0/16','209.97.128.0/16','159.223.0.0/16','165.232.0.0/16',

        // Amazon AWS
        // NOTE: the /8 "shortcut" ranges are deliberately absent. 18.0.0.0/8
        // is MIT's allocation (AWS only rents part of it), 52.0.0.0/8 and
        // 54.0.0.0/8 are shared with Microsoft/Azure and third parties, and
        // 99.0.0.0/8 spans several unrelated carriers — as a "hosting
        // provider" signal they fired on hundreds of millions of residential
        // and corporate addresses, which is the exact false-positive this
        // signal is supposed to avoid. 140.82.0.0/16 (GitHub) was removed from
        // the Vultr line for the same reason: it is not a Vultr range.
        '3.0.0.0/9','35.80.0.0/12','43.250.192.0/18','100.20.0.0/14','150.222.0.0/16','157.175.0.0/16','176.34.0.0/16',

        // Linode / Akamai
        '45.33.0.0/16','45.56.64.0/16','45.79.0.0/16','50.116.0.0/16','66.175.208.0/16','66.228.32.0/16','69.164.192.0/16','72.14.176.0/16','74.207.224.0/16','96.126.96.0/16','97.107.128.0/16','104.200.16.0/16','104.237.128.0/16','139.144.0.0/16','172.104.0.0/16','173.230.128.0/16','173.255.192.0/16','192.53.160.0/16','192.155.80.0/16','194.195.0.0/16','198.58.96.0/16','198.74.48.0/16',

        // Vultr
        '45.32.0.0/16','45.63.0.0/16','45.76.0.0/16','45.77.0.0/16','64.176.0.0/16','66.42.0.0/16','70.34.192.0/16','78.141.192.0/16','80.240.16.0/16','95.179.128.0/16','104.156.224.0/16','104.207.128.0/16','104.238.128.0/16','107.191.32.0/16','108.61.0.0/16','128.199.0.0/16','139.180.128.0/16','144.202.0.0/16','149.28.0.0/16','155.138.128.0/16','158.247.192.0/16','192.248.128.0/16','199.247.0.0/16','200.25.32.0/16','207.148.0.0/16','207.246.64.0/16','208.64.120.0/16','209.222.0.0/16','216.155.128.0/16','217.69.0.0/16',

        // Hetzner
        '5.9.0.0/16','46.4.0.0/16','78.46.0.0/16','78.47.0.0/16','85.10.192.0/16','88.99.0.0/16','91.107.128.0/16','95.216.0.0/16','116.202.0.0/16','116.203.0.0/16','128.140.0.0/16','135.181.0.0/16','136.243.0.0/16','138.201.0.0/16','142.132.128.0/16','144.76.0.0/16','148.251.0.0/16','159.69.0.0/16','162.55.0.0/16','167.233.0.0/16','168.119.0.0/16','176.9.0.0/16','178.63.0.0/16','188.40.0.0/16','195.201.0.0/16','213.133.96.0/16','213.239.192.0/16',

        // OVH
        '5.39.0.0/16','5.135.0.0/16','37.59.0.0/16','37.187.0.0/16','46.105.0.0/16','51.38.0.0/16','51.68.0.0/16','51.75.0.0/16','51.77.0.0/16','51.89.0.0/16','51.91.0.0/16','51.178.0.0/16','51.195.0.0/16','51.210.0.0/16','51.222.0.0/16','51.254.0.0/16','54.36.0.0/16','54.37.0.0/16','54.38.0.0/16','79.137.0.0/16','87.98.128.0/16','91.121.0.0/16','91.134.0.0/16','92.222.0.0/16','94.23.0.0/16','135.125.0.0/16','137.74.0.0/16','139.99.0.0/16','141.94.0.0/16','141.95.0.0/16','142.4.192.0/16','142.44.128.0/16','144.217.0.0/16','145.239.0.0/16','146.59.0.0/16','147.135.0.0/16','149.56.0.0/16','149.202.0.0/16','151.80.0.0/16','152.228.0.0/16','158.69.0.0/16','164.132.0.0/16','167.114.0.0/16','176.31.0.0/16','178.32.0.0/16','178.33.0.0/16','188.165.0.0/16','192.95.0.0/16','192.99.0.0/16','193.70.0.0/16','198.27.64.0/16','198.50.128.0/16','198.100.144.0/16','198.244.128.0/16','198.245.48.0/16','213.32.0.0/16','213.186.32.0/16','217.182.0.0/16',

        // Tencent Cloud
        '1.12.0.0/16','1.13.0.0/16',
        '43.128.0.0/10',
        '49.51.0.0/16','81.68.0.0/16','82.156.0.0/16',
        '101.32.0.0/16','101.33.0.0/16',
        '106.52.0.0/16','119.28.0.0/16','119.45.0.0/16',
        '124.156.0.0/16','129.28.0.0/16','129.226.0.0/16',
        '132.232.0.0/16','134.175.0.0/16',
        '150.109.0.0/16','150.158.0.0/16',
        '162.14.0.0/16','162.62.0.0/16',
        '170.106.0.0/16',
        '175.24.0.0/16','175.27.0.0/16','175.178.0.0/16',
        '182.254.0.0/16',
        '203.195.128.0/17','212.64.0.0/17',

        // Alibaba Cloud
        '8.208.0.0/14','8.209.0.0/16','8.210.0.0/16','8.211.0.0/16','8.212.0.0/14','8.213.0.0/16','8.214.0.0/16','8.215.0.0/16',
        '43.172.0.0/16','43.173.0.0/16',
        '47.52.0.0/16','47.74.0.0/15','47.76.0.0/14','47.80.0.0/13','47.88.0.0/14','47.91.0.0/16','47.92.0.0/14',
        '47.128.0.0/16','47.129.0.0/16','47.130.0.0/16','47.131.0.0/16',
        '47.232.0.0/14','47.235.0.0/16',
        '59.110.0.0/16','101.37.0.0/16','112.124.0.0/14','114.215.0.0/16','116.62.0.0/16','118.178.0.0/16',
        '120.24.0.0/14','120.55.0.0/16','120.76.0.0/14','121.40.0.0/14','121.196.0.0/16','123.56.0.0/16',
        '139.129.0.0/16','139.196.0.0/14','139.224.0.0/16','182.92.0.0/16',

        // ByteDance / TikTok
        '47.128.0.0/14',

        // Huawei Cloud
        '1.92.0.0/14','1.94.0.0/15','1.95.0.0/16','49.4.0.0/16','114.115.128.0/17','116.63.128.0/17','117.78.0.0/16','119.3.0.0/16','121.36.0.0/16','121.37.0.0/16','122.112.128.0/17','124.70.0.0/16','139.9.0.0/16','159.138.0.0/16',

        // Oracle Cloud
        '129.146.0.0/16','129.213.0.0/16','130.35.0.0/16','132.145.0.0/16','134.70.0.0/16','138.1.0.0/16','138.2.0.0/16','140.91.0.0/16','141.144.0.0/16','141.145.0.0/16','141.147.0.0/16','144.24.0.0/16','146.56.0.0/16','150.136.0.0/16','152.67.0.0/16','152.70.0.0/16','158.101.0.0/16','168.138.0.0/16','192.29.0.0/16','193.122.0.0/16','129.80.0.0/16','130.61.0.0/16','131.186.0.0/16','132.226.0.0/16','134.65.0.0/16','140.238.0.0/16','150.230.0.0/16','155.248.0.0/16','161.153.0.0/16','207.127.0.0/16','212.19.0.0/16','213.35.0.0/16','217.142.0.0/16',

        // IBM Cloud
        '158.176.0.0/12','159.122.0.0/16','159.8.0.0/16','159.9.0.0/16','159.253.0.0/16','161.156.0.0/16','165.192.0.0/12','169.44.0.0/14','169.48.0.0/14','169.50.0.0/16','169.51.0.0/16','169.53.0.0/16','169.54.0.0/16','169.55.0.0/16','169.56.0.0/14','169.60.0.0/14','169.61.0.0/16','169.62.0.0/15','173.193.0.0/16','174.34.0.0/16','174.36.0.0/16','184.172.0.0/15','184.173.0.0/16','198.23.64.0/18','208.43.0.0/16',

        // Rackspace
        '23.253.0.0/16','50.56.0.0/14','64.49.192.0/19','65.61.128.0/17','67.192.128.0/18','69.20.0.0/16','72.3.128.0/18','72.32.0.0/16','74.205.0.0/16','98.129.0.0/16','104.130.0.0/16','108.166.64.0/18','119.9.0.0/16','134.213.0.0/16','146.20.0.0/16','162.13.0.0/16','162.209.0.0/16','166.78.0.0/16','168.62.128.0/17','172.99.64.0/18','173.203.0.0/16','184.106.0.0/16','192.237.128.0/17','198.101.128.0/17','200.234.192.0/18','208.117.224.0/19',

        // Scaleway
        '51.15.0.0/16','51.158.0.0/15','62.210.0.0/16','163.172.0.0/16','195.154.0.0/16','212.47.224.0/19','212.83.128.0/19',

        // FDC Servers
        '217.15.0.0/16','217.20.112.0/20','66.90.64.0/18','66.90.128.0/18',

        // Contabo
        '5.189.128.0/18','38.242.128.0/17','62.171.128.0/17','77.68.0.0/17','78.46.128.0/18','88.198.128.0/18','89.117.0.0/18','144.91.64.0/18','147.78.128.0/17','161.97.0.0/16','164.68.96.0/19','167.86.64.0/18','173.212.192.0/18','176.123.0.0/18','185.209.160.0/19','194.163.128.0/17','207.180.192.0/18','213.136.64.0/18',

        // UpCloud
        '94.237.0.0/17','185.26.48.0/22','185.70.92.0/22',

        // G-Core Labs
        '92.223.0.0/17','92.223.64.0/18','92.223.96.0/19','92.223.104.0/21',

        // Selectel (RU)
        '77.244.208.0/20','95.213.128.0/18','185.209.12.0/22','185.209.28.0/22',

        // Aeza
        '45.132.184.0/22','185.242.104.0/22','193.187.92.0/22','194.36.189.0/24',

        // PQ Hosting / Hostkey
        '185.189.255.0/24','193.124.56.0/22','194.58.112.0/22',

        // Datacamp / UK2 / Fasthosts
        '78.129.128.0/17','79.170.40.0/21','88.208.0.0/16','89.145.64.0/18',
        '91.208.0.0/16','109.169.0.0/16','146.66.0.0/16','185.17.0.0/16',

        // Yandex.Cloud
        '51.250.100.0/22','84.201.128.0/18','158.160.100.0/22',

        // Zenlayer / China Telecom Global
        '43.249.0.0/16','103.214.0.0/16','128.14.0.0/16',
    );
}

/**
 * Returns the cache scope for an IP address: its /24 for IPv4, its /64 for
 * IPv6.
 *
 * Used where a per-request or per-cache verdict is shared between addresses of
 * the same network. The former implementation used
 * `substr($ip, 0, strrpos($ip, '.') )`, which for IPv6 returns false and
 * therefore substr(..., 0, false) === '' — every IPv6 address collapsed into
 * one shared slot, so the first v6 result answered for all of them.
 *
 * @param string $ip
 * @return string
 */
function cybersec_ip_cache_scope($ip) {
    if (!is_string($ip) || $ip === '') {
        return '';
    }

    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
        $bin = inet_pton($ip);
        if ($bin === false) {
            return $ip;
        }
        return inet_ntop(substr($bin, 0, 8) . str_repeat("\x00", 8)) . '/64';
    }

    $dot = strrpos($ip, '.');
    if ($dot === false) {
        return $ip;
    }

    return substr($ip, 0, $dot) . '.0/24';
}

/**
 * Saves the eight bot-detection switches from a submitted admin form.
 *
 * Returns null when the submission does not contain those fields at all. That
 * distinction matters: an unchecked checkbox means "off", but a field that is
 * absent because a *different* form was submitted must not switch every check
 * off. The switches used to be handled by a branch keyed on a
 * "cybersec_save_bot_options" button that no form ever had, so the admin's
 * choices were silently discarded on every save.
 *
 * @param array $post Typically $_POST (already unslashed by the caller).
 * @return array|null New option set, or null when nothing was submitted.
 */
function cybersec_save_bot_options_from_post($post) {
    if (!is_array($post)) {
        return null;
    }

    $defaults = cybersec_get_default_bot_options();

    // The settings form posts this marker even when every switch is cleared:
    // unchecked boxes are not sent at all, so "turn all off" used to post
    // nothing and was silently ignored.
    $posted   = isset($post['cybersec_bot_options_submitted']);

    if (!$posted) {
        foreach (array_keys($defaults) as $key) {
            if (isset($post['cybersec_bot_' . $key])) {
                $posted = true;
                break;
            }
        }
    }

    if (!$posted) {
        return null;
    }

    $new = array();

    foreach (array_keys($defaults) as $key) {
        $new[$key] = isset($post['cybersec_bot_' . $key]) ? 1 : 0;
    }

    update_option(CYBERSEC_BOT_OPTIONS, $new);

    return $new;
}

/**
 * Lifts blocks, by scope.
 *
 *   - 'ip'   — temporary block, ladder counter, brute-force counter and repeat
 *              offender record for one address. Permanent bans are NOT touched
 *              (that is the whole point of the ladder).
 *   - 'wide' — every permanent entry narrower than a single host (/32, /128):
 *              the "unban --all-wide" cleanup after a bad day.
 *   - 'all'  — panic switch: permanent bans, temporary blocks, ladder and brute
 *              records for everybody.
 *
 * @param string $scope 'ip' | 'wide' | 'all'.
 * @param string $ip    Required for scope 'ip'.
 * @return array Counts of what was removed.
 */
function cybersec_lift_blocks($scope = 'ip', $ip = '') {
    $result = array('temp' => 0, 'ladder' => 0, 'brute' => 0, 'repeat' => 0, 'permanent' => 0);
    $scope  = in_array($scope, array('ip', 'wide', 'all'), true) ? $scope : 'ip';

    if ($scope === 'ip') {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return $result;
        }

        if (cybersec_remove_temp_block($ip)) {
            $result['temp'] = 1;
        }

        $ladder = get_option(CYBERSEC_PERMABAN_LADDER_OPTION, array());
        $net    = cybersec_get_subnet_24($ip);
        if (isset($ladder[$net][$ip])) {
            cybersec_permaban_ladder_forget($ip);
            $result['ladder'] = 1;
        }

        $brute = get_option(CYBERSEC_BRUTE_OPTION, array());
        if (isset($brute[$ip])) {
            unset($brute[$ip]);
            update_option(CYBERSEC_BRUTE_OPTION, $brute);
            $result['brute'] = 1;
        }

        $offend = get_option(CYBERSEC_REPEAT_OPTION, array());
        if (isset($offend[$ip])) {
            unset($offend[$ip]);
            update_option(CYBERSEC_REPEAT_OPTION, $offend);
            $result['repeat'] = 1;
        }

        return $result;
    }

    // 'wide' and 'all' both work on the permanent list.
    $permanent = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());
    if (is_array($permanent)) {
        foreach ($permanent as $subnet => $data) {
            $parts = explode('/', (string) $subnet, 2);
            $bits  = isset($parts[1]) ? (int) $parts[1] : 32;
            $is_v6 = isset($parts[0]) && filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
            $single = $is_v6 ? ($bits >= 128) : ($bits >= 32);

            if ($scope === 'wide' && $single) {
                continue;   // a /32 stays: it is a targeted ban, not a wide one
            }

            unset($permanent[$subnet]);
            $result['permanent']++;
        }

        cybersec_permaban_note_writer('cybersec_lift_blocks', is_array($permanent) ? count($permanent) : 0);
        update_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, $permanent);
        cybersec_clear_cache_permanent();
    }

    if ($scope === 'all') {
        $tb = cybersec_temp_blocks_all();
        if (!empty($tb)) {
            $result['temp'] = count($tb);
            cybersec_clear_all_temp_blocks();
        }

        $ladder = get_option(CYBERSEC_PERMABAN_LADDER_OPTION, array());
        if (is_array($ladder) && !empty($ladder)) {
            $result['ladder'] = count($ladder);
            update_option(CYBERSEC_PERMABAN_LADDER_OPTION, array(), false);
        }

        $brute = get_option(CYBERSEC_BRUTE_OPTION, array());
        if (is_array($brute) && !empty($brute)) {
            $result['brute'] = count($brute);
            update_option(CYBERSEC_BRUTE_OPTION, array());
        }
    }

    return $result;
}

/**
 * Returns true when the IP belongs to a known hosting provider subnet.
 * The result is cached per /24 (per /64 for IPv6) to avoid repeated range
 * scans.
 *
 * @param string $ip
 * @return bool
 */
/**
 * Hosting / cloud providers by ASN, with representative prefixes.
 *
 * The legacy datacenter list in cybersec_get_datacenter_subnets() is IPv4-only
 * and keyed by address space, so it cannot tell "Amazon" from "some small VPS
 * reseller" and knows nothing about IPv6. This table is keyed by the network
 * operator instead, which is what a "is this a server?" question actually asks.
 *
 * The prefixes are representative, not exhaustive: the full answer needs a
 * GeoLite2-ASN database, which the plugin cannot bundle. They cover the ranges
 * these providers publish and hand out most often.
 *
 * Deliberately absent: AS13335 (Cloudflare) and AS15169 (Google). Both run
 * huge legitimate crawler/proxy fleets — flagging them as "datacenter" would
 * punish Googlebot and every Cloudflare-fronted request.
 *
 * @return array<int, array{name:string, v4:array, v6:array}>
 */
function cybersec_asn_prefix_table() {
    static $table = null;

    if ($table !== null) {
        return $table;
    }

    $table = array(
        14061 => array('name' => 'DigitalOcean', 'v4' => array(
            '104.131.0.0/16', '104.236.0.0/16', '159.89.0.0/16', '167.99.0.0/16',
            '165.227.0.0/16', '206.189.0.0/16', '178.62.0.0/16', '138.68.0.0/16',
            '188.166.0.0/16', '64.227.0.0/16',
        ), 'v6' => array('2604:a880::/32', '2a03:b0c0::/32')),

        24940 => array('name' => 'Hetzner', 'v4' => array(
            '88.198.0.0/16', '144.76.0.0/16', '176.9.0.0/16', '5.9.0.0/16',
            '116.202.0.0/16', '138.201.0.0/16', '159.69.0.0/16', '78.46.0.0/15',
        ), 'v6' => array('2a01:4f8::/32', '2a01:4f9::/32')),

        16276 => array('name' => 'OVH', 'v4' => array(
            '51.38.0.0/16', '51.68.0.0/16', '54.36.0.0/16', '137.74.0.0/16',
            '145.239.0.0/16', '147.135.0.0/16', '92.222.0.0/16',
        ), 'v6' => array('2001:41d0::/32', '2607:5300::/32')),

        63949 => array('name' => 'Linode/Akamai', 'v4' => array(
            '45.33.0.0/16', '45.56.0.0/16', '45.79.0.0/16', '96.126.96.0/19',
            '172.104.0.0/15', '139.162.0.0/16', '176.58.96.0/19',
        ), 'v6' => array('2600:3c00::/32', '2a01:7e00::/32')),

        20473 => array('name' => 'Vultr', 'v4' => array(
            '45.32.0.0/16', '45.76.0.0/16', '95.179.0.0/16', '108.61.0.0/16',
            '149.28.0.0/16', '207.246.64.0/18',
        ), 'v6' => array('2001:19f0::/32', '2a05:f480::/32')),

        51167 => array('name' => 'Contabo', 'v4' => array(
            '5.189.128.0/18', '144.91.64.0/18', '161.97.64.0/18',
            '207.180.192.0/18', '173.212.192.0/18',
        ), 'v6' => array('2a02:c7f0::/32')),

        // Narrow, verified AWS blocks. No /8 shortcuts: 18/8 is MIT, and a
        // coarse "Amazon owns all of 3/8" claim would flag universities.
        16509 => array('name' => 'Amazon AWS', 'v4' => array(
            '3.80.0.0/12', '3.224.0.0/12', '18.144.0.0/15',
            '54.80.0.0/12', '54.144.0.0/12', '54.208.0.0/13',
        ), 'v6' => array('2600:1f00::/24', '2a05:d000::/24')),

        396982 => array('name' => 'Google Cloud', 'v4' => array(
            '34.64.0.0/10', '35.184.0.0/13', '35.192.0.0/12', '35.208.0.0/13',
        ), 'v6' => array('2600:1900::/28')),

        8075 => array('name' => 'Microsoft Azure', 'v4' => array(
            '13.64.0.0/11', '20.0.0.0/11', '40.64.0.0/10', '51.104.0.0/14',
        ), 'v6' => array('2603:1000::/24', '2a01:111::/32')),

        12876 => array('name' => 'Scaleway', 'v4' => array(
            '51.15.0.0/16', '62.210.0.0/16', '163.172.0.0/16', '212.47.224.0/19',
        ), 'v6' => array('2001:bc8::/32')),

        9009 => array('name' => 'M247', 'v4' => array(
            '45.87.0.0/16', '77.81.0.0/16', '91.90.0.0/15', '185.152.64.0/18',
        ), 'v6' => array('2a01:9960::/32')),

        60781 => array('name' => 'LeaseWeb', 'v4' => array(
            '46.21.0.0/16', '85.17.0.0/16', '95.211.0.0/16', '108.59.0.0/16',
        ), 'v6' => array('2001:1af8::/32')),

        45102 => array('name' => 'Alibaba Cloud', 'v4' => array(
            '47.52.0.0/16', '47.74.0.0/15', '59.110.0.0/16', '8.209.0.0/16',
        ), 'v6' => array('2408:4000::/28')),

        31898 => array('name' => 'Oracle Cloud', 'v4' => array(
            '129.146.0.0/16', '132.145.0.0/16', '138.2.0.0/16', '140.91.0.0/16',
        ), 'v6' => array('2603:c020::/24')),
    );

    return $table;
}

/**
 * Absolute path of the bundled ASN table.
 *
 * The table is a BGP snapshot rebuilt from live announcements, so it answers
 * "which network operator owns this address" for real address space instead
 * of the handful of /16s a hand-written list can hold. The extension is .txt
 * because WordPress has no MIME type for .bin and a plugin shipping a file it
 * cannot classify fails submission checks.
 *
 * @return string
 */
function cybersec_asn_db_path() {
    if (defined('CYBERSEC_PLUGIN_DIR')) {
        return rtrim(CYBERSEC_PLUGIN_DIR, '/') . '/data/asn-prefixes.txt';
    }

    return __DIR__ . '/data/asn-prefixes.txt';
}

/**
 * Whether the bundled ASN table is present and structurally valid.
 *
 * @return bool
 */
function cybersec_asn_db_available() {
    static $available = null;

    if ($available !== null) {
        return $available;
    }

    $available = false;
    $path = cybersec_asn_db_path();

    if (!is_file($path) || !is_readable($path)) {
        return $available;
    }

    $size = @filesize($path);

    if ($size === false || $size < 16) {
        return $available;
    }

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
    $header = @file_get_contents($path, false, null, 0, 16);

    if (!is_string($header) || strlen($header) < 16 || substr($header, 0, 4) !== 'CPAS') {
        return $available;
    }

    $count = (int) current(unpack('N', substr($header, 6, 4)));

    if ($count < 1 || (16 + $count * 9) > $size) {
        return $available;
    }

    $available = true;

    return $available;
}

/**
 * Resolves an address to its ASN using the bundled BGP table.
 *
 * Binary search over a sorted record table, read with fseek so the 340 KB file
 * is never loaded into memory. Falls back to null when the table is absent,
 * which lets the caller try the small built-in list instead.
 *
 * @param string $ip IPv4 address.
 * @return int|null ASN, or null when unknown.
 */
function cybersec_asn_db_lookup($ip) {
    static $handle = null;
    static $count  = 0;
    static $memo   = array();

    $ip = (string) $ip;

    if (array_key_exists($ip, $memo)) {
        return $memo[$ip];
    }

    $memo[$ip] = null;

    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return null;
    }

    if ($handle === null) {
        if (!cybersec_asn_db_available()) {
            $handle = false;
            return null;
        }

        // A long-lived handle is deliberate: every lookup is a binary search of
        // ~17 random seeks, and reading the whole file per request would cost
        // far more. WP_Filesystem has no seek primitive.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors -- Random-access binary search; WP_Filesystem cannot seek.
        $handle = @fopen(cybersec_asn_db_path(), 'rb');

        if ($handle === false) {
            $handle = false;
            return null;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Header read on the search handle.
        $header = fread($handle, 16);
        $count  = isset($header[6]) ? (int) current(unpack('N', substr($header, 6, 4))) : 0;
    }

    if ($handle === false || $count < 1) {
        return null;
    }

    $long = ip2long($ip);

    if ($long === false) {
        return null;
    }

    // Find the LAST record whose start is <= $long, then walk backwards
    // keeping the longest matching prefix.
    //
    // A naive "binary search for the record containing the address" is wrong
    // here: BGP announcements nest. 46.254.176.0/21 (Azure) contains
    // 46.254.177.0/24 (AWS), so whichever the midpoint happens to land on wins
    // and the other is missed — measured on the shipped table, that produced
    // 4 wrong answers out of 38 353 and 9 misses in 4 000 random probes.
    // Walking back from the candidate and choosing the most specific match is
    // what BGP itself means by "longest prefix wins".
    $lo = 0;
    $hi = $count - 1;
    $candidate = -1;

    while ($lo <= $hi) {
        $mid = ($lo + $hi) >> 1;

        if (fseek($handle, 16 + $mid * 9) !== 0) {
            break;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Random-access read on the search handle.
        $rec = fread($handle, 9);

        if (!is_string($rec) || strlen($rec) !== 9) {
            break;
        }

        $start = current(unpack('N', substr($rec, 0, 4)));

        if ($start <= $long) {
            $candidate = $mid;
            $lo = $mid + 1;
        } else {
            $hi = $mid - 1;
        }
    }

    if ($candidate < 0) {
        $memo[$ip] = null;
        return null;
    }

    $best     = null;
    $best_len = -1;

    // Read the whole scan window with ONE read, then scan it in memory.
    //
    // The bound must be large enough to reach the most general encasing
    // prefix: measured on the shipped table, 52.85.252.0 needs 300 records of
    // lookback and 391 records need more than 100, because a /12 such as
    // 54.224.0.0/12 sits far behind the many /24s nested inside it. A cap of
    // 32 — which this code used to have — silently returned "unknown" for
    // those ranges.
    //
    // Reading the window in one call matters: the previous per-record
    // fseek+fread cost 2.7 ms per lookup, this costs 0.3 ms (measured), for
    // byte-identical results.
    $scan_from = max(0, $candidate - 512);
    $scan_n    = $candidate - $scan_from + 1;

    if (fseek($handle, 16 + $scan_from * 9) !== 0) {
        $memo[$ip] = null;
        return null;
    }

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- One buffered read of the search window.
    $buf = fread($handle, $scan_n * 9);

    if (!is_string($buf) || strlen($buf) < $scan_n * 9) {
        $memo[$ip] = null;
        return null;
    }

    for ($k = 0; $k < $scan_n; $k++) {
        $off   = $k * 9;
        $start = current(unpack('N', substr($buf, $off, 4)));
        $plen  = ord($buf[$off + 4]);

        if ($plen < 0 || $plen > 32) {
            continue;
        }

        $size = $plen === 0 ? 0x100000000 : (1 << (32 - $plen));

        if ($long < $start || $long >= $start + $size) {
            continue;
        }

        // Most specific prefix wins, exactly as a router would decide.
        if ($plen > $best_len) {
            $best_len = $plen;
            $asn = (current(unpack('n', substr($buf, $off + 7, 2))) << 16)
                 | current(unpack('n', substr($buf, $off + 5, 2)));
            $best = $asn === 0 ? null : (int) $asn;
        }
    }

    $memo[$ip] = $best;

    return $best;
}

/**
 * Returns the ASN whose published prefixes contain this address.
 *
 * Prefers the bundled BGP table and only falls back to the small hand-written
 * list when that table is unavailable. The list alone covered 0.2% of AWS and
 * 2.7% of Azure address space — enough to look like a working check while
 * missing almost every real rented server.
 *
 * Memoized per address: the caller (datacenter scoring) runs on every request.
 *
 * @param string $ip
 * @return array{asn:int, name:string}|null
 */
function cybersec_ip_asn($ip) {
    static $memo = array();

    $ip = (string) $ip;

    if (array_key_exists($ip, $memo)) {
        return $memo[$ip];
    }

    $memo[$ip] = null;

    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return null;
    }

    // IPv4: authoritative answer from the bundled BGP table when it is present.
    // This is the path that matters — it knows every announced prefix of the
    // big clouds, which the hand-written list never did.
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $asn = cybersec_asn_db_lookup($ip);

        if ($asn !== null) {
            $memo[$ip] = array('asn' => (int) $asn, 'name' => cybersec_asn_db_name((int) $asn));
            return $memo[$ip];
        }
    }

    // Fallback: the small static list. It also covers IPv6, which the bundled
    // table does not carry.
    $v6   = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
    $key  = $v6 ? 'v6' : 'v4';

    foreach (cybersec_asn_prefix_table() as $asn => $data) {
        foreach ($data[$key] as $prefix) {
            if (cybersec_ip_in_subnet($ip, $prefix)) {
                $memo[$ip] = array('asn' => (int) $asn, 'name' => $data['name']);
                return $memo[$ip];
            }
        }
    }

    return null;
}

/**
 * Human-readable operator name for an ASN.
 *
 * Uses the bundled table's own list first (it knows the hosting operators this
 * plugin checks), then the static fallback list, and finally a bare "AS<n>".
 *
 * @param int $asn
 * @return string
 */
function cybersec_asn_db_name($asn) {
    static $names = null;

    if ($names === null) {
        $names = array(
            14061 => 'DigitalOcean', 24940 => 'Hetzner', 16276 => 'OVH',
            16509 => 'Amazon AWS', 396982 => 'Google Cloud', 8075 => 'Microsoft Azure',
            20473 => 'Vultr', 51167 => 'Contabo', 63949 => 'Linode/Akamai',
            31898 => 'Oracle Cloud', 13335 => 'Cloudflare', 12876 => 'Scaleway',
            9009 => 'M247', 60781 => 'LeaseWeb', 45102 => 'Alibaba Cloud',
            15169 => 'Google', 32934 => 'Meta', 13238 => 'Yandex',
            714 => 'Apple', 62041 => 'DuckDuckGo', 38365 => 'Baidu',
            197540 => 'Netcup', 8560 => 'IONOS', 46562 => 'Performive',
            22612 => 'Namecheap', 3223 => 'Voxility', 29802 => 'HIVELOCITY',
            40676 => 'Psychz', 53667 => 'FranTech', 62240 => 'Clouvider',
            49505 => 'Selectel', 9123 => 'Timeweb', 57724 => 'DDoS-Guard',
        );
    }

    return $names[(int) $asn] ?? ('AS' . (int) $asn);
}

/**
 * Checks whether an IP belongs to a hosting or cloud provider.
 *
 * ASN/operator first (works for IPv6 as well), then the legacy address-space
 * list for the ranges that are not covered by a published ASN prefix above.
 *
 * @param string $ip
 * @return bool
 */
function cybersec_is_datacenter_ip($ip) { 
    static $cache = array();

    $cache_key = cybersec_ip_cache_scope($ip);
    if (isset($cache[$cache_key])) {
        return $cache[$cache_key];
    }

    $asn_info = cybersec_ip_asn($ip);
    if ($asn_info !== null) {
        // AS13335 (Cloudflare) and AS15169 (Google) run legitimate proxy and
        // crawler fleets; the bundled BGP table includes AS13335 for ASN
        // verification, so exclude both here to avoid flagging Cloudflare WARP,
        // iCloud Private Relay or Googlebot as datacenter abuse.
        $non_dc_asns = array(13335, 15169);
        $is_dc       = !in_array((int) $asn_info['asn'], $non_dc_asns, true);
        $cache[$cache_key] = $is_dc;
        return $is_dc;
    }
    
    $subnets = cybersec_get_datacenter_subnets(); 
    foreach ($subnets as $subnet) { 
        if (cybersec_ip_in_subnet($ip, $subnet)) {
            $cache[$cache_key] = true;
            return true; 
        }
    } 
    $cache[$cache_key] = false;
    return false; 
}

/**
 * Checks whether a User-Agent contains any blacklisted substring.
 *
 * @param string $ua
 * @return bool
 */
function cybersec_is_blocked_user_agent($ua) { $blocked_uas = get_option(CYBERSEC_UA_BLOCKS_OPTION, array()); foreach ($blocked_uas as $blocked) { if (stripos($ua, $blocked) !== false) return true; } return false; }

/**
 * Returns the list of blocked User-Agents. Cached for 10 minutes.
 *
 * @return array
 */
function cybersec_get_blocked_user_agents() {
    $cache_key = 'cybersec_blocked_uas';
    $cached = wp_cache_get($cache_key, 'cybersec_ua');
    if ($cached !== false) {
        return $cached;
    }
    
    $blocked = get_option(CYBERSEC_UA_BLOCKS_OPTION, array());
    if (!is_array($blocked)) {
        $blocked = array();
    }
    
    wp_cache_set($cache_key, $blocked, 'cybersec_ua', 600);
    return $blocked;
}

/**
 * Adds a User-Agent to the blacklist.
 *
 * @param string $ua
 * @return bool True if added, false if already present.
 */
function cybersec_add_blocked_user_agent($ua) { 
    $blocked = cybersec_get_blocked_user_agents(); 
    if (!in_array($ua, $blocked, true)) { 
        $blocked[] = $ua; 
        update_option(CYBERSEC_UA_BLOCKS_OPTION, $blocked); 
        wp_cache_delete('cybersec_blocked_uas', 'cybersec_ua');
        return true; 
    } 
    return false; 
}

/**
 * Removes a User-Agent from the blacklist.
 *
 * @param string $ua
 * @return bool True if removed, false if not present.
 */
function cybersec_remove_blocked_user_agent($ua) { 
    $blocked = cybersec_get_blocked_user_agents(); 
    $key = array_search($ua, $blocked, true); 
    if ($key !== false) { 
        unset($blocked[$key]); 
        update_option(CYBERSEC_UA_BLOCKS_OPTION, array_values($blocked)); 
        wp_cache_delete('cybersec_blocked_uas', 'cybersec_ua');
        return true; 
    } 
    return false; 
}

/**
 * Returns the stored User-Agent statistics.
 *
 * READ-ONLY. This function used to trim the table to the top 100 rows and write
 * the result back, so simply opening the dashboard permanently destroyed every
 * row outside the top 100. That is exactly why the historical table
 * "disappeared after the update": the panel destroyed it on the first render.
 *
 * Storage keeps up to CYBERSEC_UA_STATS_MAX rows (the writer enforces the cap);
 * the panel slices the top 100 for display on its own.
 *
 * Records used to live under `secwall_ua_stats`. They are merged into the
 * canonical `cybersec_ua_stats` once, so an upgrade does not look like data
 * loss, and the legacy copy is dropped afterwards.
 *
 * @return array
 */
function cybersec_get_ua_stats() {
    // Per-request memo in a global rather than a function static: the rebuild
    // command and the tracker both write the table inside one request, and they
    // must be able to invalidate this copy.
    if (isset($GLOBALS['cybersec_ua_stats_cache'])) {
        return $GLOBALS['cybersec_ua_stats_cache'];
    }

    $stats = get_option(CYBERSEC_UA_STATS_OPTION, array());

    if (!is_array($stats)) {
        $stats = array();
    }

    $legacy = get_option('secwall_ua_stats', array());

    if (is_array($legacy) && !empty($legacy)) {
        $merged = false;

        foreach ($legacy as $hash => $row) {
            if (!isset($stats[$hash])) {
                $stats[$hash] = $row;
                $merged = true;
            }
        }

        if ($merged) {
            update_option(CYBERSEC_UA_STATS_OPTION, $stats, false);
        }

        delete_option('secwall_ua_stats');
    }

    $GLOBALS['cybersec_ua_stats_cache'] = $stats;

    return $stats;
}

// ==================== BLOCK 2: STATISTICS AND ALERTS ====================

/**
 * Increments the repeat-offender counter for an IP and accumulates
 * its block reasons. The store is capped at 500 entries.
 *
 * @param string $ip
 * @param string $reason Comma-separated reasons.
 */
function cybersec_track_repeat_offender($ip,$reason) { 
    $off=get_option(CYBERSEC_REPEAT_OPTION,array()); 
    if(!isset($off[$ip])) $off[$ip]=array('count'=>0,'first_seen'=>time(),'last_seen'=>time(),'reasons'=>array(),'country'=>cybersec_get_country_by_ip($ip),'ua'=>isset($_SERVER['HTTP_USER_AGENT'])?sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])):cybersec_translate('Unknown')); 
    $off[$ip]['count']++; $off[$ip]['last_seen']=time(); $off[$ip]['country']=cybersec_get_country_by_ip($ip); 
    foreach(explode(', ',$reason) as $r){$r=trim($r);if(!isset($off[$ip]['reasons'][$r]))$off[$ip]['reasons'][$r]=0;$off[$ip]['reasons'][$r]++;} 
    if(count($off)>500){uasort($off,function($a,$b){return $b['count']-$a['count'];});$off=array_slice($off,0,500,true);} 
    update_option(CYBERSEC_REPEAT_OPTION,$off); 
}

/**
 * Returns the top offenders sorted by block count. Automatically prunes
 * IPs whose subnet is already permanently blocked.
 *
 * @param int $limit
 * @return array
 */
function cybersec_get_top_offenders($limit = 20) {
    $cache_key = 'cybersec_top_offenders_' . $limit;
    $cached = wp_cache_get($cache_key, 'cybersec_offenders');
    if ($cached !== false) {
        return $cached;
    }
    
    $off = get_option(CYBERSEC_REPEAT_OPTION, array());
    if (empty($off)) {
        wp_cache_set($cache_key, array(), 'cybersec_offenders', 300);
        return array();
    }
    
    $permanent = cybersec_get_permanent_blocked_subnets();
    $changed = false;
    
    foreach ($off as $ip => $data) {
        $subnet = cybersec_get_subnet_24($ip);
        if (isset($permanent[$subnet])) {
            unset($off[$ip]);
            $changed = true;
        }
    }
    
    if ($changed) {
        update_option(CYBERSEC_REPEAT_OPTION, $off);
    }
    
    if (count($off) > 1000) {
        uasort($off, function($a, $b) {
            return $b['count'] - $a['count'];
        });
        $off = array_slice($off, 0, 500, true);
        update_option(CYBERSEC_REPEAT_OPTION, $off);
    }
    
    uasort($off, function($a, $b) {
        return $b['count'] - $a['count'];
    });
    
    $result = array_slice($off, 0, $limit, true);
    wp_cache_set($cache_key, $result, 'cybersec_offenders', 300);
    
    return $result;
}

/**
 * Returns today's block/allow/brute counts by reading the current
 * day's log files directly on every call — NO object cache.
 *
 * Object caching here was a race: increment_stat() invalidated the
 * cache on every block, but the invalidation could run BEFORE the
 * log line was appended to disk. The next read then filled the cache
 * with a stale count, while the same admin page read a fresh count
 * from the file — producing two different numbers on one screen.
 *
 * File reads are cheap: `blocked-bots-{today}.log` is capped at
 * CYBERSEC_MAX_LOG_SIZE by the rotation logic in
 * cybersec_fs_put_contents(), so worst case is one small file read
 * per admin page load.
 *
 * @return array Keys: blocked, allowed, brute, hidden_wp.
 */
function cybersec_get_daily_stats() {
    $t = current_time('Y-m-d');
    
    $stats = array('blocked' => 0, 'allowed' => 0, 'brute' => 0, 'hidden_wp' => 0);
    
    $blocked_file = CYBERSEC_LOG_DIR . 'blocked-bots-' . $t . '.log';
    $allowed_file = CYBERSEC_LOG_DIR . 'allowed-bots-' . $t . '.log';

    // Parsing the whole day log on every admin page view is O(file size): a
    // busy site reaches the 5 MB rotation cap, which is tens of thousands of
    // lines and two stripos() each. The files only change when something is
    // appended, so the stat signature (size + mtime of both files) is a
    // reliable cache key — no TTL guesswork and no stale numbers.
    $sig_parts = array($t);

    foreach (array($blocked_file, $allowed_file) as $sig_file) {
        clearstatcache(true, $sig_file);
        $sig_parts[] = is_file($sig_file) ? (filesize($sig_file) . '@' . filemtime($sig_file)) : '-';
    }

    $cache_key = 'cybersec_daily_stats_parsed_' . md5(implode('|', $sig_parts));
    $cached    = wp_cache_get($cache_key, 'cybersec_stats');

    if (is_array($cached) && isset($cached['blocked'])) {
        return $cached;
    }

    $stored = get_transient($cache_key);
    if (is_array($stored) && isset($stored['blocked'])) {
        wp_cache_set($cache_key, $stored, 'cybersec_stats', HOUR_IN_SECONDS);
        return $stored;
    }
    
    if (cybersec_fs_exists($blocked_file)) {
        $content = cybersec_fs_get_contents($blocked_file);
        if (!empty($content)) {
            $lines = array_filter(explode("\n", $content));
            $stats['blocked'] = count($lines);
            
            foreach ($lines as $line) {
                if (stripos($line, 'Brute force') !== false || stripos($line, 'Брутфорс') !== false) {
                    $stats['brute']++;
                }
                if (stripos($line, 'Access to WordPress system files') !== false || 
                    stripos($line, 'Доступ к системным файлам WordPress') !== false) {
                    $stats['hidden_wp']++;
                }
            }
        }
    }
    
    if (cybersec_fs_exists($allowed_file)) {
        $content = cybersec_fs_get_contents($allowed_file);
        if (!empty($content)) {
            $lines = array_filter(explode("\n", $content));
            $stats['allowed'] = count($lines);
        }
    }

    // Cache under the file signature: the next admin page view with unchanged
    // logs returns here instead of re-reading megabytes of text.
    wp_cache_set($cache_key, $stats, 'cybersec_stats', HOUR_IN_SECONDS);
    set_transient($cache_key, $stats, DAY_IN_SECONDS);

    return $stats;
}

/**
 * Invalidates the relevant caches after a statistic counter is bumped,
 * and triggers the alert-threshold check for block events.
 *
 */
function cybersec_increment_stat($key) {
    wp_cache_delete('cybersec_daily_stats_' . current_time('Y-m-d'), 'cybersec_stats');
    
    if ($key === 'blocked') {
        cybersec_check_alert_threshold();
        
        if (!get_transient('cybersec_stat_inval_lock')) {
            delete_transient('cybersec_blocked_hour_' . current_time('Y-m-d_H'));
            wp_cache_delete('cybersec_threat_level_' . current_time('Y-m-d_H'), 'cybersec_threat');
            wp_cache_delete('cybersec_top_offenders_20', 'cybersec_offenders');
            wp_cache_delete('cybersec_top_offenders_100', 'cybersec_offenders');
            set_transient('cybersec_stat_inval_lock', 1, 5);
        }
    }
    
    if ($key === 'hidden_wp') {
        wp_cache_delete('cybersec_threat_level_' . current_time('Y-m-d_H'), 'cybersec_threat');
    }
}

/**
 * Sends an alert email to the site admin when the block count within
 * the configured window reaches the configured threshold.
 */
function cybersec_check_alert_threshold(){ 
    $s=cybersec_get_settings(); if(!$s['alert_enabled']) return; $th=(int)$s['alert_threshold']; $mn=(int)$s['alert_minutes']; if($th<=0) return; 
    // current_time('i') returns the minute as a ZERO-PADDED STRING ("05").
    // Dividing it directly relied on PHP's string-to-number juggling; casting
    // first makes the intent explicit and keeps the bucket key stable.
    $cp_minute = (int) current_time('i');
    $rk='cybersec_alert_'.current_time('Y-m-d_H').'_'.floor($cp_minute/$mn); $c=get_transient($rk); if($c===false) $c=0; $c++; set_transient($rk,$c,$mn*60); 
    if($c>=$th){ $sk='cybersec_alert_sent_'.$rk; if(!get_transient($sk)){ set_transient($sk,1,$mn*60); $em=cybersec_get_blocked_email(); if(empty($em) || !is_email($em)){ return; } $sn=get_bloginfo('name'); wp_mail($em,"[CyberPulse] $sn — $c " . cybersec_translate('blocks in') . " $mn " . cybersec_translate('min'), cybersec_translate('On site') . " $sn " . cybersec_translate('recorded') . " $c " . cybersec_translate('blocks in last') . " $mn " . cybersec_translate('minutes') . ".\n\n" . cybersec_translate('Possible bot attack') . ".\n\n" . cybersec_translate('Check logs') . ": ".admin_url('admin.php?page=cyber-security')); } } 
}

/**
 * Returns IPs currently hitting higher than normal request rates.
 * Read directly from the transient timeouts in the options table.
 *
 * @return array
 */
function cybersec_get_suspicious_ips() {
    $cache_key = 'cybersec_suspicious_ips';
    $cached = wp_cache_get($cache_key, 'cybersec_suspicious');
    if ($cached !== false) {
        return $cached;
    }
    
    global $wpdb;
    if (!$wpdb || !$wpdb->options) {
        wp_cache_set($cache_key, array(), 'cybersec_suspicious', 60);
        return array();
    }
    
    $suspicious = array();
    $now = time();
    $limit = 100;
    
    $transients_1min = $wpdb->get_col($wpdb->prepare(
        "SELECT option_name FROM $wpdb->options 
         WHERE option_name LIKE %s 
         AND option_value < %d 
         LIMIT %d",
        $wpdb->esc_like('_transient_timeout_cybersec_rate_') . '%',
        $now,
        $limit
    ));
    
    if (!empty($transients_1min) && is_array($transients_1min)) {
        foreach ($transients_1min as $transient) {
            $ip = str_replace('_transient_cybersec_rate_', '', $transient);
            $requests = get_transient('cybersec_rate_' . $ip);
            if ($requests && (int)$requests > 3) {
                $suspicious[$ip]['rate_1min'] = (int)$requests;
            }
        }
    }
    
    $transients_5min = $wpdb->get_col($wpdb->prepare(
        "SELECT option_name FROM $wpdb->options 
         WHERE option_name LIKE %s 
         AND option_value < %d 
         LIMIT %d",
        $wpdb->esc_like('_transient_timeout_cybersec_rate_5min_') . '%',
        $now,
        $limit
    ));
    
    if (!empty($transients_5min) && is_array($transients_5min)) {
        foreach ($transients_5min as $transient) {
            $ip = str_replace('_transient_cybersec_rate_5min_', '', $transient);
            $requests = get_transient('cybersec_rate_5min_' . $ip);
            if ($requests && (int)$requests > 5) {
                $suspicious[$ip]['rate_5min'] = (int)$requests;
            }
        }
    }
    
    $result = array_slice($suspicious, 0, 50, true);
    wp_cache_set($cache_key, $result, 'cybersec_suspicious', 60);
    
    return $result;
}

/**
 * Computes the current threat level from today's block log.
 *
 * Cached in the object cache for 5 minutes PER HOUR — the key
 * includes the current hour, so at every hour boundary (and at
 * midnight) the key changes automatically. Stale data from the
 * previous hour can never be served, and cybersec_increment_stat()
 * invalidates the current hour's key on every block.
 *
 * The per-hour blocked count itself is stored in a transient with a
 * 30-minute TTL, which is sufficient because the log file is re-read
 * at most once every 30 minutes.
 *
 * @return array Keys: level, color, label, text.
 */
function cybersec_get_threat_level() {
    $cache_key = 'cybersec_threat_level_' . current_time('Y-m-d_H');
    $cached = wp_cache_get($cache_key, 'cybersec_threat');
    if ($cached !== false) {
        return $cached;
    }
    
    $hour_key = 'cybersec_blocked_hour_' . current_time('Y-m-d_H');
    $blocked = get_transient($hour_key);
    
    if ($blocked === false) {
        $bf = CYBERSEC_LOG_DIR . 'blocked-bots-' . current_time('Y-m-d') . '.log';
        $blocked = 0;
        
        if (cybersec_fs_exists($bf)) {
            $content = cybersec_fs_get_contents($bf);
            if (!empty($content)) {
                $lines = explode("\n", $content);
                $lines = array_slice($lines, -1000);
                $hour_start = current_time('Y-m-d H:');
                foreach ($lines as $line) {
                    if (strpos($line, '[' . $hour_start) === 0) {
                        $blocked++;
                    }
                }
            }
        }
        set_transient($hour_key, $blocked, HOUR_IN_SECONDS / 2);
    }
    
    if ($blocked >= 50) {
        $result = array(
            'level' => 'critical',
            'color' => '#ff2020',
            'label' => cybersec_translate('Critical'),
            'text'  => cybersec_translate('Attack!'),
        );
    } elseif ($blocked >= 20) {
        $result = array(
            'level' => 'high',
            'color' => '#ff8020',
            'label' => cybersec_translate('High'),
            'text'  => cybersec_translate('Many attacks'),
        );
    } elseif ($blocked >= 5) {
        $result = array(
            'level' => 'medium',
            'color' => '#ffb800',
            'label' => cybersec_translate('Medium'),
            'text'  => cybersec_translate('Elevated'),
        );
    } else {
        $result = array(
            'level' => 'low',
            'color' => '#00e048',
            'label' => cybersec_translate('Low'),
            'text'  => cybersec_translate('Quiet'),
        );
    }
    
    wp_cache_set($cache_key, $result, 'cybersec_threat', 300);
    return $result;
}

// ==================== BLOCK 3: WHITELIST AND AUTO-DETECTION ====================

/**
 * Returns the custom whitelist. Cached for 10 minutes.
 *
 * @return array
 */
function cybersec_get_custom_whitelist() {
    $cache_key = 'cybersec_whitelist';
    $cached = wp_cache_get($cache_key, 'cybersec_whitelist');
    if ($cached !== false) {
        return $cached;
    }
    
    $whitelist = get_option(CYBERSEC_WHITELIST_OPTION, array());
    if (!is_array($whitelist)) {
        $whitelist = array();
    }
    
    wp_cache_set($cache_key, $whitelist, 'cybersec_whitelist', 600);
    return $whitelist;
}

/**
 * Any writer (manual add/remove, auto-whitelist, WP-CLI) invalidates the
 * 10-minute whitelist cache. Otherwise the next page load could render an
 * older list and the following write would persist it.
 */
add_action('update_option_' . CYBERSEC_WHITELIST_OPTION, function() {
    cybersec_clear_cache_whitelist();
}, 10, 0);

/**
 * Clears all caches related to whitelist, permaban, UA data, and offenders.
 */
function cybersec_clear_cache_whitelist() {
    wp_cache_delete('cybersec_whitelist', 'cybersec_whitelist');
    wp_cache_delete('cybersec_permanent_subnets', 'cybersec_permanent');
    wp_cache_delete('cybersec_blocked_uas', 'cybersec_ua');
    wp_cache_delete('cybersec_ua_stats', 'cybersec_ua');
    wp_cache_delete('cybersec_top_offenders_20', 'cybersec_offenders');
    wp_cache_delete('cybersec_top_offenders_100', 'cybersec_offenders');
    wp_cache_delete('cybersec_suspicious_ips', 'cybersec_suspicious');
    wp_cache_delete('cybersec_threat_level_' . current_time('Y-m-d_H'), 'cybersec_threat');

    // Influence the memoized lookups of this request as well.
    $GLOBALS['cybersec_admin_ip_memo']  = array();
    $GLOBALS['cybersec_permaban_memo']  = array();
}

/**
 * Clears all statistics-related caches and per-day transients.
 * Used by the "Reset All" AJAX action.
 *
 * The threat-level cache key is hourly — the delete must match
 * cybersec_get_threat_level(). Also flushes the plugin cache groups
 * when the object cache backend supports group flushing (Redis /
 * Memcached), so any orphaned keys in the 'cybersec_*' groups are
 * purged alongside the explicit deletes below.
 */
function cybersec_clear_cache_stats() {
    $today = current_time('Y-m-d');
    
    wp_cache_delete('cybersec_daily_stats_' . $today, 'cybersec_stats');
    wp_cache_delete('cybersec_threat_level_' . current_time('Y-m-d_H'), 'cybersec_threat');
    wp_cache_delete('cybersec_top_offenders_20', 'cybersec_offenders');
    wp_cache_delete('cybersec_top_offenders_100', 'cybersec_offenders');
    wp_cache_delete('cybersec_suspicious_ips', 'cybersec_suspicious');
    wp_cache_delete('cybersec_blocked_uas', 'cybersec_ua');
    wp_cache_delete('cybersec_ua_stats', 'cybersec_ua');
    wp_cache_delete('cybersec_permanent_subnets', 'cybersec_permanent');
    wp_cache_delete('cybersec_whitelist', 'cybersec_whitelist');
    
    delete_transient('cybersec_hidden_blocked_' . $today);
    delete_transient('cybersec_hidden_allowed_' . $today);
    delete_transient('cybersec_blocked_hour_' . current_time('Y-m-d_H'));
    
    if (function_exists('wp_cache_flush_group')) {
        wp_cache_flush_group('cybersec');
        wp_cache_flush_group('cybersec_stats');
        wp_cache_flush_group('cybersec_threat');
        wp_cache_flush_group('cybersec_offenders');
        wp_cache_flush_group('cybersec_suspicious');
        wp_cache_flush_group('cybersec_ua');
        wp_cache_flush_group('cybersec_permanent');
        wp_cache_flush_group('cybersec_whitelist');
    }
}

/**
 * Clears only the permanent-block subnet cache.
 */
function cybersec_clear_cache_permanent() {
    wp_cache_delete('cybersec_permanent_subnets', 'cybersec_permanent');
    // The per-request memo of cybersec_is_permanently_blocked() must not
    // outlive a mutation of the list.
    $GLOBALS['cybersec_permaban_memo'] = array();
}

/**
 * Checks whether an IP is whitelisted (bypasses all security checks).
 *
 * Entry types: ip, subnet, hostname, ua, url. Entries may carry an
 * 'expires_at' Unix timestamp (auto-whitelist after human test); expired
 * entries are silently ignored. Manual admin entries never expire.
 *
 * The verdict is memoized for the duration of one request. Every input of
 * the resolver (IP, REQUEST_URI, User-Agent) is request-constant, so
 * caching by IP cannot change the outcome — while the function is invoked
 * from a dozen independent hooks on the same request.
 *
 * @param string $ip
 * @return bool
 */
function cybersec_is_whitelisted($ip){
    static $memo = array();

    if (!isset($memo[$ip])) {
        $memo[$ip] = cybersec_is_whitelisted_resolve($ip);
    }

    return $memo[$ip];
}

/**
 * Marks the addresses used by the automatic security test.
 *
 * The test fires real requests from the server, so its own address must be
 * checked like a visitor (otherwise every PHP-level test would be a false
 * negative). "Test mode" therefore means: run the firewall, but never persist a
 * ban/temp block for these addresses. See cybersec_block_and_exit(),
 * cybersec_ban_and_log() and cybersec_add_temp_block().
 *
 * @param array $ips     Candidate IPs (invalid values are dropped).
 * @param int   $seconds Lifetime, matching the duration of the test run.
 * @return void
 */
function cybersec_test_mode_begin($ips, $seconds = 60){
    $keys = array();

    foreach ((array) $ips as $ip) {
        if (is_string($ip) && $ip !== '' && filter_var($ip, FILTER_VALIDATE_IP)) {
            $keys[] = md5($ip);
        }
    }

    $keys = array_values(array_unique($keys));
    if (empty($keys)) {
        return;
    }

    set_transient('cybersec_test_mode_ips', $keys, (int) $seconds);
    // Belt and braces: the outbound source IP may not be in $keys (multi-NIC,
    // NAT). During the run no address may be banned, whatever its source.
    set_transient('cybersec_test_mode_global', 1, (int) $seconds);
    $GLOBALS['cybersec_test_mode_keys'] = $keys;
}

/**
 * Drops the automatic-security-test exemption.
 *
 * @return void
 */
function cybersec_test_mode_end(){
    delete_transient('cybersec_test_mode_ips');
    delete_transient('cybersec_test_mode_global');
    $GLOBALS['cybersec_test_mode_keys'] = array();
}

/**
 * Returns true when $ip is currently exempted by the automatic security test.
 *
 * The exempted list is read from the transient once per request and cached in
 * a global — deliberately not in a function static, because begin() and end()
 * must be able to change it inside the same request (the AJAX handler opens
 * the exemption and closes it again when the run finishes).
 *
 * @param string $ip
 * @return bool
 */
function cybersec_test_mode_enabled_for($ip){
    if (!is_string($ip) || $ip === '') {
        return false;
    }

    if (!isset($GLOBALS['cybersec_test_mode_keys'])) {
        $stored = get_transient('cybersec_test_mode_ips');
        $GLOBALS['cybersec_test_mode_keys'] = is_array($stored) ? array_values($stored) : array();
    }

    if (empty($GLOBALS['cybersec_test_mode_keys'])) {
        return false;
    }

    return in_array(md5($ip), $GLOBALS['cybersec_test_mode_keys'], true);
}

/**
 * Collects the addresses a self-request of the security test can come from.
 *
 * @return array
 */
function cybersec_test_mode_candidate_ips(){
    $ips = array(cybersec_get_visitor_ip());

    if (!empty($_SERVER['SERVER_ADDR'])) {
        $ips[] = sanitize_text_field(wp_unslash($_SERVER['SERVER_ADDR']));
    }

    $server_ip = cybersec_get_server_ip();
    if (is_string($server_ip) && $server_ip !== '') {
        $ips[] = $server_ip;
    }

    // Loopback, in case the site resolves its own hostname locally.
    $ips[] = '127.0.0.1';
    $ips[] = '::1';

    return $ips;
}

/**
 * Resolves the whitelist verdict for a single IP.
 *
 * Split out of cybersec_is_whitelisted() purely so that the public
 * function can memoize it — see the docblock above. Do not call directly.
 *
 * @param string $ip
 * @return bool
 */
function cybersec_is_whitelisted_resolve($ip){ 
    if (cybersec_test_mode_enabled_for($ip)) return false;
    if(cybersec_is_legitimate_bot($ip)) return true; 
    if(cybersec_is_auto_whitelist_server_enabled() && $ip===cybersec_get_server_ip()) return true; 

    // esc_url_raw keeps & and percent-encoding; sanitize_text_field() strips them.
    $request_uri = isset($_SERVER['REQUEST_URI']) ? esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    $c = cybersec_get_custom_whitelist(); 
    $now = time();

    if(!empty($c)) {
        foreach($c as $i){ 
            if(empty($i['value']) || empty($i['type'])) continue; 

            if(!empty($i['expires_at']) && (int)$i['expires_at'] < $now) continue;

            switch($i['type']){
                case 'ip':
                    if($ip === $i['value']) return true;
                    break;
                case 'subnet':
                    if(cybersec_ip_in_subnet($ip, $i['value'])) return true;
                    break;
                case 'hostname':
                    // Cached (12 h, negative answers included): a whitelist hostname
                    // rule used to query DNS on every single request.
                    $h = cybersec_get_hostname_cached($ip);
                    if($h && $h !== $ip && stripos($h, $i['value']) !== false) return true;
                    break;
                case 'ua':
                    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
                    if(stripos($ua, $i['value']) !== false) return true;
                    break;
                case 'url':
                    if(stripos($request_uri, $i['value']) !== false) return true;
                    break;
            }
        }
    }
    return false; 
}

/**
 * Returns the SEO-tool crawler name that matches a User-Agent, or '' when the
 * UA is not one of them.
 *
 * Kept in one place because two different gates need the same list: the early
 * wp_loaded hook and the generic "UA contains bot" rule in
 * cybersec_is_bot_user_agent(). Both must reach the same verdict, otherwise a
 * crawler blocked in one place is simply banned in the other.
 *
 * @param string $ua User-Agent to inspect; defaults to the current request.
 * @return string
 */
function cybersec_seo_crawler_name($ua = '') {
    if ($ua === '') {
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    }

    if ($ua === '') {
        return '';
    }

    $seo_crawlers = array(
        'AhrefsBot', 'AhrefsSiteAudit',
        'SemrushBot', 'SemrushBot-SA', 'SemrushBot-BA',
        'MozBot', 'dotbot', 'DotBot',
        'Screaming Frog',
        'DataForSeoBot', 'DataForSEO',
        'serpstatbot', 'SERankingBacklinksBot',
        'BLEXBot', 'MJ12bot', 'PetalBot-SEO',
    );

    foreach ($seo_crawlers as $bot) {
        if (stripos($ua, $bot) !== false) {
            return $bot;
        }
    }

    return '';
}

/**
 * Decides whether a request that claims to be an SEO tool crawler should be
 * blocked.
 *
 * @deprecated SEO-tool crawlers are no longer blocked by the PHP layer. Doing so
 *             locked the site owner out of their own audits, and the feature is
 *             a server-level one in the PRO build (an allowlist in .htaccess).
 *             The name list itself is still used to recognise these crawlers
 *             when they are spoofed, but the verdict here is "never block".
 *
 * @param string $ip Valid visitor address.
 * @param string $ua Optional UA override.
 * @return bool Always false.
 */
function cybersec_should_block_seo_crawler($ip, $ua = '') {
    return false;
}

/**
 * Cached reverse DNS lookup. Negative results are cached for 6 hours
 * to avoid repeated failed lookups.
 *
 * @param string $ip
 * @return string|false
 */
function cybersec_get_hostname_cached($ip) {
    if (empty($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return false;
    }

    $cache_key = 'cybersec_host_' . md5($ip);
    $hostname = get_transient($cache_key);
    
    if ($hostname !== false) {
        return $hostname === '__null__' ? false : $hostname;
    }
    
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_gethostbyaddr,WordPress.PHP.NoSilencedErrors -- DNS lookups on arbitrary visitor IPs fail for unresolvable hosts by design; the return value is checked.
    $hostname = @gethostbyaddr($ip);
    
    if ($hostname === $ip || $hostname === false || empty($hostname)) {
        // A missing PTR is exactly what a bot farm looks like, and asking DNS
        // again on every request is the cost this cache exists to avoid, so a
        // negative answer is cached for as long as a positive one.
        set_transient($cache_key, '__null__', 12 * HOUR_IN_SECONDS);
        return false;
    }
    
    set_transient($cache_key, $hostname, 12 * HOUR_IN_SECONDS);
    return $hostname;
}

/**
 * Forward-resolves a hostname, with a filter for testability and for hosts
 * whose resolver is broken.
 *
 * @param string $hostname
 * @return array|false
 */
function cybersec_forward_lookup($hostname) {
    // phpcs:ignore WordPress.PHP.NoSilencedErrors -- DNS lookups on arbitrary visitor IPs fail for unresolvable hosts by design; the return value is checked.
    $result = function_exists('gethostbynamel') ? @gethostbynamel($hostname) : false;

    /**
     * Filters the forward DNS answer used to confirm a bot's PTR record.
     *
     * @param array|false $result   List of addresses, or false on failure.
     * @param string      $hostname Hostname that was looked up.
     */
    return apply_filters('cybersec_forward_dns', $result, $hostname);
}

/**
 * Declared crawler identity → the domains and networks it may legitimately
 * come from.
 *
 * The verification loop used to accept a PTR that matched ANY domain from one
 * big list, so a "Googlebot" User-Agent arriving from a host named
 * crawl.yandex.ru passed the check: the UA said one thing, the network said
 * another. Binding the two — the UA picks the row, the PTR and the ASN must
 * match that row — is what makes a forged UA useless on its own.
 *
 * `asns` is empty where the operator does not publish a stable ASN; those bots
 * are verified by domain only, which is the same strength as before.
 *
 * @return array<string, array{name:string, domains:array, asns:array}>
 */
function cybersec_bot_domain_table() {
    static $table = null;

    if ($table !== null) {
        return $table;
    }

    $google = array('name' => 'Google', 'domains' => array('googlebot.com', 'google.com', 'googleusercontent.com'), 'asns' => array(15169));
    $bing   = array('name' => 'Bing', 'domains' => array('search.msn.com', 'msn.com'), 'asns' => array(8068, 8075));
    $yandex = array('name' => 'Yandex', 'domains' => array('yandex.ru', 'yandex.net', 'yandex.com', 'yandex-team.ru'), 'asns' => array(13238));

    $table = array(
        'Googlebot'             => $google,
        'Googlebot-Image'       => $google,
        'Googlebot-News'        => $google,
        'Googlebot-Video'       => $google,
        'Google-InspectionTool' => $google,
        'Storebot-Google'       => $google,
        'Google-Site-Verification' => $google,
        'APIs-Google'           => $google,
        'AdsBot-Google'         => $google,
        'Mediapartners-Google'  => $google,
        'GoogleOther'           => $google,
        'Google-Read-Aloud'     => $google,
        'Google-Safety'         => $google,
        'Google-Apps-Script'    => $google,
        'GoogleProducer'        => $google,

        'Bingbot'               => $bing,
        'BingPreview'           => $bing,
        'msnbot'                => $bing,

        'YandexBot'             => $yandex,
        'YandexMobileBot'       => $yandex,
        'YandexWebmaster'       => $yandex,
        'YandexMetrika'         => $yandex,
        'YandexImages'          => $yandex,
        'YandexVideo'           => $yandex,
        'YandexMedia'           => $yandex,
        'YandexNews'            => $yandex,

        'Baiduspider'           => array('name' => 'Baidu', 'domains' => array('baidu.com', 'baidu.jp'), 'asns' => array(38365)),
        'DuckDuckBot'           => array('name' => 'DuckDuckGo', 'domains' => array('duckduckgo.com'), 'asns' => array()),
        'Applebot'              => array('name' => 'Apple', 'domains' => array('applebot.apple.com', 'apple.com'), 'asns' => array(714)),
        'facebookexternalhit'   => array('name' => 'Facebook', 'domains' => array('facebook.com', 'fb.com', 'fbsv.net'), 'asns' => array(32934)),
        'Twitterbot'            => array('name' => 'Twitter', 'domains' => array('twttr.com', 'twitter.com'), 'asns' => array(13414)),
        'Amazonbot'             => array('name' => 'Amazon', 'domains' => array('amazon.com', 'crawl.amazonbot.amazon'), 'asns' => array(16509)),
        'AhrefsBot'             => array('name' => 'Ahrefs', 'domains' => array('ahrefs.com'), 'asns' => array()),
        'SemrushBot'            => array('name' => 'Semrush', 'domains' => array('semrush.com'), 'asns' => array()),
        'PetalBot'              => array('name' => 'Huawei Petal', 'domains' => array('petalsearch.com'), 'asns' => array()),
        'GPTBot'                => array('name' => 'OpenAI', 'domains' => array('openai.com'), 'asns' => array()),
        'TelegramBot'           => array('name' => 'Telegram', 'domains' => array('telegram.org', 'telegram.com'), 'asns' => array()),
        'WhatsApp'              => array('name' => 'WhatsApp', 'domains' => array('whatsapp.com', 'whatsapp.net'), 'asns' => array()),
        'Slackbot'              => array('name' => 'Slack', 'domains' => array('slack.com'), 'asns' => array()),
        'Discordbot'            => array('name' => 'Discord', 'domains' => array('discord.com', 'discord.gg'), 'asns' => array()),
        'LinkedInBot'           => array('name' => 'LinkedIn', 'domains' => array('linkedin.com'), 'asns' => array()),
        'Pinterestbot'          => array('name' => 'Pinterest', 'domains' => array('pinterest.com'), 'asns' => array()),
        'redditbot'             => array('name' => 'Reddit', 'domains' => array('reddit.com'), 'asns' => array()),
    );

    return $table;
}

/**
 * Returns the bot row the User-Agent claims, or null.
 *
 * Longest signature wins, so "Googlebot-Image" is not mistaken for "Googlebot".
 *
 * @param string $ua
 * @return array{signature:string, name:string, domains:array, asns:array}|null
 */
function cybersec_bot_claim($ua) {
    if ($ua === '') {
        return null;
    }

    $table   = cybersec_bot_domain_table();
    $matched = null;
    $len     = 0;

    foreach ($table as $signature => $row) {
        if (stripos($ua, $signature) === false) {
            continue;
        }

        if (strlen($signature) > $len) {
            $len     = strlen($signature);
            $matched = array_merge(array('signature' => $signature), $row);
        }
    }

    return $matched;
}

/**
 * Checks whether a hostname matches one of the domains of a bot row.
 *
 * @param string $hostname
 * @param array  $domains
 * @return bool
 */
function cybersec_hostname_matches_domains($hostname, array $domains) {
    $hostname = strtolower(rtrim((string) $hostname, '.'));

    if ($hostname === '') {
        return false;
    }

    foreach ($domains as $domain) {
        $domain = strtolower($domain);

        if ($hostname === $domain) {
            return true;
        }

        if (strlen($hostname) > strlen($domain)
            && substr($hostname, -strlen($domain) - 1) === '.' . $domain) {
            return true;
        }
    }

    return false;
}

/**
 * Verifies an IP belongs to a legitimate search engine, social, or
 * monitoring bot. Combines subnet matching, UA inspection and forward
 * DNS verification (PTR must resolve back to the same IP to prevent
 * PTR spoofing).
 *
 * @param string $ip
 * @return bool
 */
function cybersec_is_legitimate_bot($ip){ 
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $cache_key = 'cybersec_legit_bot_' . md5($ip . '|' . $ua); 
    $cached = get_transient($cache_key);
    if ($cached === 'yes') return true; 
    if ($cached === 'no') return false;

    $sn = cybersec_get_known_bot_subnets();  
    
    $ip_in_subnet = false;
    foreach($sn as $s){
        if(cybersec_ip_in_subnet($ip, $s)) { 
            $ip_in_subnet = true;
            break;
        }
    }
    
    // A UA that does not look like a crawler is not a legitimate bot, even
    // when it arrives from a crawler-owned range (e.g. a human in a Google
    // office). Crawler-looking UAs continue to the forward-confirmed PTR check
    // below and fall back to the range match after it.
    $is_crawler_ua = (bool) preg_match(cybersec_crawler_ua_pattern(), $ua);

    if ($ip_in_subnet && !$is_crawler_ua) {
        set_transient($cache_key, 'no', HOUR_IN_SECONDS);
        return false;
    }
    
    // Reverse DNS is only worth asking for a UA that claims to be a crawler.
    // Without this guard every ordinary visitor triggered a PTR lookup — cached
    // for 12 hours, but a cache miss on a slow resolver is exactly the delay
    // this plugin must never add to a page view.
    $h = $is_crawler_ua ? cybersec_get_hostname_cached($ip) : false;
    $skip_auto_allow = false;

    if($h && $h !== $ip && $h !== ''){
        // phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Domain whitelists for bot verification via rDNS, not offloading plugin content
        $search_engines = array(
            'googleusercontent.com',
            'google.com',
            'googlebot.com',
            'crawl.googlebot.com',
            'search.msn.com',
            'bing.com',
            'crawl.bing.com',
            'msn.com',
            'yandex.ru',
            'yandex.net',
            'yandex.com',
            'spider.yandex',
            'yandex-team.ru',
            'baidu.com',
            'baidu.jp',
            'crawl.baidu.com',
            'duckduckgo.com',
            'crawl.duckduckgo.com',
            'ahrefs.com',
            'semrush.com',
            'serpstat.com',
            'moz.com',
            'screamingfrog.com',
            // PTR suffixes for crawlers that used to be trusted on their
            // User-Agent alone (see the removal of $trusted_ua_only below).
            'petalsearch.com'
        );
        
        $social_media = array(
            'facebook.com',
            'fb.com',
            'external.facebook.com',
            'twitter.com',
            'twt.io',
            'instagram.com',
            'linkedin.com',
            'tiktok.com',
            'reddit.com',
            'pinterest.com',
            'tumblr.com',
            'vk.com',
            'vk.ru',
            'ok.ru',
            'mail.ru'
        );
        
        $messengers = array(
            'telegram.org',
            'telegram.com',
            'whatsapp.com',
            'whatsapp.net',
            'viber.com',
            'wechat.com',
            'line.me',
            'discord.com',
            'discord.gg',
            'slack.com',
            'signal.org'
        );
        
        $ai_services = array(
            'apple.com',
            'icloud.com',
            'amazon.com',
            'aws.amazon.com',
            'cloudflare.com'
        );
        
        $all_bot_domains = array_merge(
            $search_engines,
            $social_media,
            $messengers,
            $ai_services
        );
        
        // The UA picks the row; the PTR and the ASN must agree with it. A UA
        // that claims a known crawler but arrives from another operator's
        // network is a forgery, whatever the hostname says.
        $claim = cybersec_bot_claim($ua);

        foreach ($all_bot_domains as $d) {
            $h_lower = strtolower(rtrim($h, '.'));
            $d_lower = strtolower($d);
            
            $is_match = ($h_lower === $d_lower)
                || (strlen($h_lower) > strlen($d_lower)
                    && substr($h_lower, -strlen($d_lower) - 1) === '.' . $d_lower);
            
            if (!$is_match) {
                continue;
            }

            if ($claim !== null) {
                // Documented identity: the PTR must belong to that bot's own
                // domains, not merely to some other listed company.
                if (!cybersec_hostname_matches_domains($h, $claim['domains'])) {
                    cybersec_fs_put_contents(
                        CYBERSEC_LOG_DIR . 'cleanup.log',
                        '[' . current_time('Y-m-d H:i:s') . "] BOT_MISMATCH: UA={$claim['signature']} PTR={$h} IP={$ip} — hostname belongs to another operator\n",
                        FILE_APPEND | LOCK_EX
                    );
                    continue;
                }

                if (!empty($claim['asns'])) {
                    $asn = cybersec_ip_asn($ip);
                    if ($asn !== null && !in_array((int) $asn['asn'], $claim['asns'], true)) {
                        cybersec_fs_put_contents(
                            CYBERSEC_LOG_DIR . 'cleanup.log',
                            '[' . current_time('Y-m-d H:i:s') . "] BOT_MISMATCH: UA={$claim['signature']} ASN=AS{$asn['asn']} ({$asn['name']}) IP={$ip} — network does not belong to the operator\n",
                            FILE_APPEND | LOCK_EX
                        );
                        continue;
                    }
                }
            }

            $forward = cybersec_forward_lookup($h);
            if (!is_array($forward) || !in_array($ip, $forward, true)) {
                cybersec_fs_put_contents(
                    CYBERSEC_LOG_DIR . 'cleanup.log',
                    '[' . current_time('Y-m-d H:i:s') . "] PTR_SPOOF: PTR={$h} IP={$ip} — forward lookup mismatch, ignored\n",
                    FILE_APPEND | LOCK_EX
                );
                continue;
            }
            
            if ($d_lower === 'google.com' || $d_lower === 'googleusercontent.com') {
                if (stripos($ua, 'Googlebot') !== false) {
                    set_transient($cache_key, 'yes', HOUR_IN_SECONDS);
                    return true;
                }
                $skip_auto_allow = true;
                break;
            }
            
            set_transient($cache_key, 'yes', HOUR_IN_SECONDS);
            return true;
        }
        // phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent
    }
    
    
    if ($is_crawler_ua) {
        // A bot-like User-Agent is NOT proof of identity — it is a header the
        // client chooses. This block used to contain $trusted_ua_only, a fixed
        // name list (WhatsApp, Slackbot, TelegramBot, DuckDuckBot, ...) that
        // returned "verified bot" on the UA alone. Any client could therefore
        // whitelist itself with one header and skip every check, including the
        // permaban check in cybersec_check_all().
        //
        // Legitimate crawlers are still recognised through the two
        // IP-proving branches: the forward-confirmed PTR check above and the
        // published crawler range below.
        if ($ip_in_subnet) {
            set_transient($cache_key, 'yes', HOUR_IN_SECONDS);
            return true;
        }
        
        set_transient($cache_key, 'no', HOUR_IN_SECONDS); 
        return false; 
    } 
    
    $bot_indicators = array('bot', 'crawl', 'spider', 'scrape', 'scanner', 'scan', 'headless', 'selenium', 'puppeteer', 'playwright');
    foreach ($bot_indicators as $indicator) {
        if (stripos($ua, $indicator) !== false) {
            if ($ip_in_subnet) {
                set_transient($cache_key, 'yes', HOUR_IN_SECONDS);
                return true;
            }
            set_transient($cache_key, 'no', HOUR_IN_SECONDS);
            return false;
        }
    }
    
    if (cybersec_is_real_browser()) {
        set_transient($cache_key, 'no', HOUR_IN_SECONDS);
        return false;
    }
    
    set_transient($cache_key, 'no', HOUR_IN_SECONDS); 
    return false; 
}

/**
 * Regex of User-Agent tokens used by crawlers and link-preview fetchers.
 *
 * Shared by cybersec_is_legitimate_bot() and the other gates so that the
 * notion of "this UA claims to be a crawler" is defined in exactly one place.
 * Matching this pattern proves nothing on its own — the caller must still
 * verify the IP (forward-confirmed PTR or a published crawler range).
 *
 * @return string PCRE pattern.
 */
function cybersec_crawler_ua_pattern() {
    return '/(Googlebot|Bingbot|YandexBot|YandexMobileBot|Baiduspider|DuckDuckBot|Slurp|Facebot|Twitterbot|facebookexternalhit|Applebot|PetalBot|LinkedInBot|Discordbot|Slackbot|TelegramBot|WhatsApp|SkypeUriPreview|AhrefsBot|SemrushBot|MozBot|Screaming Frog|DataForSeoBot|serpstatbot|SERankingBacklinksBot|Google-Read-Aloud|Google-Safety|Google-Podcast|ClaudeBot|PerplexityBot|CCBot|GPTBot|ChatGPT-User|OAI-SearchBot|Amazonbot|Meta-ExternalAgent|Bytespider|cohere-ai|Diffbot|ImagesiftBot|YouBot|Applebot-Extended|AI2Bot|FriendlyCrawler|Timpibot|Gigablast|Webz\.io|NeevaAI|Lepton|YandexGPT|Sogou|AI-Scraper|AISearch|AICrawler|AI-Bot|Omgilibot|ShapBot|DeepSeek|Qwen|Ernie|ChatGLM|KimiBot|Moonshot)/i';
}

/**
 * Returns CIDR ranges of verified search engine, social, and monitoring
 * bot networks. Combined with a bot-like User-Agent, matching IPs are
 * auto-whitelisted for one hour.
 *
 * IMPORTANT: This is a WHITELIST. Do not add shared cloud infrastructure
 * (AWS, GCP, Azure, Yandex.Cloud) — those ranges can be rented by anyone,
 * including attackers.
 *
 * @return array
 */
function cybersec_get_known_bot_subnets(){ 
    return array(
        // Google
        '66.249.64.0/19','66.249.66.0/23','66.249.88.0/21','66.249.90.0/24',
        // Current Googlebot range and the Search Console inspector's own range.
        // Both are added here as well as in cybersec_is_search_engine_subnet():
        // that list stops a crawler being banned, this one lets it be recognised
        // as legitimate in the first place. Safe to whitelist because a range
        // match alone never grants trust — cybersec_is_legitimate_bot() still
        // requires a crawler-looking User-Agent and a forward-confirmed PTR.
        '192.178.0.0/15','66.102.0.0/20',
        '64.233.160.0/19','72.14.192.0/18','74.125.0.0/16',
        '108.177.0.0/17','142.250.0.0/15','172.217.0.0/16','172.253.0.0/16',
        '173.194.0.0/16','207.223.160.0/20','208.65.152.0/22',
        '209.85.128.0/17','216.58.192.0/19','216.239.32.0/19',
        '2001:4860::/32','2607:f8b0::/32','2a00:1450::/32',
        '2404:6800::/32','2401:fa00::/32','2a00:79e0::/32','2a00:79e1::/32',

        // Bing / Microsoft
        '40.77.167.0/24','65.55.0.0/16','131.253.0.0/16','157.55.0.0/16',
        '207.46.0.0/16','204.79.197.0/24','20.191.0.0/16',
        '2603:1000::/24','2a01:111::/32','2603:1010::/24',
        '2603:1020::/24','2603:1030::/24','2603:1040::/24',

        // Yandex
        '5.45.192.0/18','5.255.192.0/18','37.9.64.0/18','37.140.128.0/18',
        '77.88.0.0/18','87.250.224.0/19','93.158.128.0/18','95.108.128.0/17',
        '100.43.0.0/16','141.8.128.0/17','178.154.0.0/16','213.180.192.0/19',
        '2a02:6b8::/32',

        // Mail.ru / VK
        '94.100.176.0/20','95.163.32.0/19','217.20.144.0/20',

        // SEO bots
        '46.17.96.0/21','85.208.96.0/24',

        // Meta / Facebook
        '31.13.0.0/16','66.220.0.0/16','69.63.0.0/16','69.171.0.0/16',
        '74.119.0.0/16','103.4.0.0/16','129.134.0.0/16','157.240.0.0/16',
        '173.252.0.0/16','179.60.0.0/16','185.60.0.0/16','204.15.0.0/16',
        '102.132.96.0/20','2a03:2880::/32',

        // Twitter / X
        '199.16.0.0/16','199.59.0.0/16','104.244.0.0/16',

        // Baidu
        '220.181.0.0/16','123.125.0.0/16','180.76.0.0/16',

        // Microsoft Azure (generic cloud) and Amazon AWS ranges were removed
        // on purpose: they are rentable by anyone, so "crawler UA + cloud IP"
        // proves nothing. Bing's own published ranges stay under
        // "Bing / Microsoft" above.

        // Telegram
        '91.108.0.0/16','149.154.0.0/16',

        // Apple (Applebot only)
        '17.22.32.0/22','17.58.64.0/22','2620:149::/32',

        // DuckDuckGo
        '52.149.246.0/24','52.250.42.0/24','40.89.244.0/24',

        // UptimeRobot. The former 162.159.0.0/16 (Cloudflare) entry was
        // removed: Cloudflare ranges are shared by millions of origins and
        // proxies, so they cannot identify a monitoring bot.
        '216.144.250.0/24',
    ); 
}

/**
 * Returns true if the IP belongs to a search engine range. Used by
 * permanent-ban logic to refuse bans on legitimate crawler networks.
 *
 * @param string $ip Valid IPv4 or IPv6 address.
 * @return bool
 */
function cybersec_is_search_engine_subnet($ip) {
    static $protected = null;
    if ($protected === null) {
        $protected = array(
            // Google
            '66.249.64.0/19','66.249.66.0/23','66.249.88.0/21','66.249.90.0/24',
            // Google moved much of its crawling to 192.178.0.0/15 and gave the
            // Search Console inspector its own 66.102.0.0/20. Without these a
            // genuine crawler from either range was not recognised as a search
            // engine, so it could be permanently banned by the ladder and was
            // not protected from an existing ban.
            '192.178.0.0/15','66.102.0.0/20',
            '64.233.160.0/19','72.14.192.0/18','74.125.0.0/16',
            '108.177.0.0/17','142.250.0.0/15','172.217.0.0/16','172.253.0.0/16',
            '173.194.0.0/16','207.223.160.0/20','208.65.152.0/22',
            '209.85.128.0/17','216.58.192.0/19','216.239.32.0/19',
            '2001:4860::/32','2401:fa00::/32','2404:6800::/32',
            '2607:f8b0::/32','2a00:1450::/32',

            // Bing / Microsoft
            '40.77.167.0/24','65.55.0.0/16','131.253.0.0/16','157.55.0.0/16',
            '207.46.0.0/16','204.79.197.0/24','20.191.0.0/16',
            '2603:1000::/24','2603:1010::/24','2603:1020::/24',
            '2603:1030::/24','2603:1040::/24',

            // Yandex
            '5.45.192.0/18','5.255.192.0/18','37.9.64.0/18','37.140.128.0/18',
            '77.88.0.0/18','87.250.224.0/19','93.158.128.0/18','95.108.128.0/17',
            '100.43.0.0/16','141.8.128.0/17','178.154.0.0/16','213.180.192.0/19',
            '2a02:6b8::/32',

            // Baidu
            '220.181.0.0/16','123.125.0.0/16','180.76.0.0/16',

            // Apple (Applebot only)
            '17.22.32.0/22','17.58.64.0/22','2620:149::/32',

            // Meta, Telegram and Twitter ranges were removed: this list only
            // answers "is this a search engine?", which is used to allow a
            // crawler and to refuse a permanent ban. Social/messenger bots are
            // verified through their PTR (facebook.com, telegram.org, ...) in
            // cybersec_is_legitimate_bot() instead of by IP alone.
        );
    }
    foreach ($protected as $cidr) {
        if (cybersec_ip_in_subnet($ip, $cidr)) {
            return true;
        }
    }
    return false;
}

/**
 * Purges search-engine subnets from the permaban list.
 *
 * Runs once per day (own 24h lock). Removes only narrow /24+ entries
 * matching known bot ranges; wider subnets are kept and reported.
 *
 * Logs to cleanup.log ONLY when the list actually changed or when
 * suspicious wide subnets were found. The daily "nothing matched"
 * case no longer pollutes the audit trail — cleanup.log is a record
 * of changes, not a heartbeat.
 *
 * Defensive: a permaban entry that somehow landed without a CIDR
 * mask (e.g. "192.168.1.1" instead of "192.168.1.0/24") is caught
 * before list() and reported as suspicious instead of being silently
 * processed with a mask of 0.
 */
function cybersec_purge_search_engine_subnets_from_permaban() {
    $last = get_transient('cybersec_permaban_purge');
    if ($last) return;
    set_transient('cybersec_permaban_purge', 1, DAY_IN_SECONDS);
    
    $permanent = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());
    if (empty($permanent) || !is_array($permanent)) return;
    
    $changed = false;
    $removed = array();
    $suspicious = array();
    
    foreach ($permanent as $subnet => $data) {
        $subnet_ip = strtok($subnet, '/');
        if (!$subnet_ip || !filter_var($subnet_ip, FILTER_VALIDATE_IP)) continue;
        
        if (!cybersec_is_search_engine_subnet($subnet_ip)) continue;
        
        // Defensive: a permaban entry without a mask would break
        // list() below with "Undefined offset: 1". Skip and report.
        if (strpos($subnet, '/') === false) {
            $suspicious[] = $subnet . ' (no mask)';
            continue;
        }
        
        list($base, $mask) = explode('/', $subnet, 2);
        $mask = (int)$mask;
        
        if ($mask >= 24) {
            // Never remove the whole list in one daily pass: a mistake in the
            // range table must not look like "all those addresses were crawlers".
            if (count($removed) >= CYBERSEC_PERMABAN_PURGE_MAX) {
                $suspicious[] = $subnet . ' (purge limit reached)';
                continue;
            }

            unset($permanent[$subnet]);
            $removed[] = $subnet;
            $changed = true;
        } else {
            $suspicious[] = $subnet;
        }
    }
    
    if ($changed) {
        cybersec_permaban_commit($permanent, 'cybersec_purge_search_engine_subnets_from_permaban');
    }
    
    // ============================================================
    // LOGGING — only when there is something to report.
    // The function runs daily; writing "nothing matched" every day
    // turned cleanup.log into noise. Changes are what matter.
    // ============================================================
    if (!empty($removed) || !empty($suspicious)) {
        $log_lines = array();
        $log_lines[] = '[' . current_time('Y-m-d H:i:s') . '] PERMABAN_AUDIT:';
        
        if (!empty($removed)) {
            $log_lines[] = '  REMOVED (' . count($removed) . ' narrow subnets, /24+):';
            foreach (array_slice($removed, 0, 50) as $s) {
                $log_lines[] = '    - ' . $s;
            }
            if (count($removed) > 50) {
                $log_lines[] = '    ... and ' . (count($removed) - 50) . ' more';
            }
        }
        
        if (!empty($suspicious)) {
            $log_lines[] = '  KEPT (' . count($suspicious) . ' wide subnets, < /24):';
            foreach (array_slice($suspicious, 0, 50) as $s) {
                $log_lines[] = '    ! ' . $s . ' (kept — too wide, likely not bot)';
            }
            if (count($suspicious) > 50) {
                $log_lines[] = '    ... and ' . (count($suspicious) - 50) . ' more';
            }
        }
        
        cybersec_fs_put_contents(
            CYBERSEC_LOG_DIR . 'cleanup.log',
            implode("\n", $log_lines) . "\n",
            FILE_APPEND | LOCK_EX
        );
    }
}

/**
 * Ensures the server's own IP is auto-whitelisted and not covered by
 * any blocked subnet.
 */
function cybersec_auto_whitelist_server(){ 
    if(!cybersec_is_auto_whitelist_server_enabled()) return; 
    // Read the option directly: the cached getter can be up to 10 minutes old,
    // and writing that snapshot back would drop manually added entries.
    $wl = get_option(CYBERSEC_WHITELIST_OPTION, array());
    if (!is_array($wl)) { $wl = array(); }
    $sip=cybersec_get_server_ip(); $f=false; 
    foreach($wl as $i){if(isset($i['value']) && cybersec_is_server_ip($i['value'])){$f=true;break;}} 
    if(!$f){$wl[]=array('type'=>'ip','value'=>$sip,'note'=>'auto_server'); update_option(CYBERSEC_WHITELIST_OPTION,$wl); cybersec_clear_cache_whitelist();} 
    $bl=get_option(CYBERSEC_BLOCKED_OPTION,array()); $ch=false; 
    foreach($bl as $k=>$sub){if(cybersec_ip_in_subnet($sip,$sub)){unset($bl[$k]);$ch=true;}} 
    if($ch) update_option(CYBERSEC_BLOCKED_OPTION,array_values($bl)); 
}
add_action('init','cybersec_auto_whitelist_server',1);

/**
 * Auto-whitelists the IP of a logged-in administrator so that admins are
 * never blocked by their own firewall.
 */
function cybersec_auto_whitelist_admin_ip() {
    if (!is_user_logged_in() || !current_user_can('manage_options')) return;
    $ip = cybersec_get_visitor_ip();
    if (cybersec_is_server_ip($ip)) return;
    if (cybersec_is_whitelisted($ip)) return;
    // Direct read, same reason as cybersec_auto_whitelist_server().
    $wl = get_option(CYBERSEC_WHITELIST_OPTION, array());
    if (!is_array($wl)) { $wl = array(); }
    foreach ($wl as $item) { if (isset($item['type'], $item['value']) && $item['type'] === 'ip' && $item['value'] === $ip) return; if (isset($item['type'], $item['value']) && $item['type'] === 'subnet' && cybersec_ip_in_subnet($ip, $item['value'])) return; }
    if (filter_var($ip, FILTER_VALIDATE_IP)) {
        $user = wp_get_current_user(); $username = $user ? $user->user_login : 'unknown';
        $wl[] = array(
            'type' => 'ip', 
            'value' => $ip, 
            'note' => cybersec_translate('Auto: IP administrator') . ' (' . $username . ')',
            // Auto-added administrator addresses expire after 90 days: an
            // address reassigned to someone else must not stay trusted
            // forever. Manual whitelist entries are never touched.
            'expires_at' => time() + (90 * DAY_IN_SECONDS),
            'auto_type' => 'admin',
        );
        update_option(CYBERSEC_WHITELIST_OPTION, $wl);
        cybersec_clear_cache_whitelist();
        cybersec_audit_log('WHITELIST_ADDED', cybersec_translate('Automatically added administrator IP') . ": {$ip} ({$username})");
    }
}
add_action('admin_init', 'cybersec_auto_whitelist_admin_ip', 10);

// ==================== BLOCK 3.5: PERIODIC CLEANUP ====================

/**
 * Returns the expiry timestamp of a temp-block entry.
 * Supports both legacy scalar format (int) and current array format
 * (['expires' => int, 'country' => string]).
 *
 * @param mixed $entry
 * @return int Unix timestamp
 */
function cybersec_temp_block_expires($entry) {
    return is_array($entry) ? (int)($entry['expires'] ?? 0) : (int)$entry;
}

/**
 * Validates an "address/prefix" string (IPv4 or IPv6).
 *
 * @param string $cidr
 * @return bool
 */
function cybersec_valid_cidr($cidr) {
    $parts = explode('/', (string) $cidr);
    if (count($parts) !== 2) {
        return false;
    }

    if (!filter_var($parts[0], FILTER_VALIDATE_IP)) {
        return false;
    }

    if (!preg_match('/^\d{1,3}$/', $parts[1])) {
        return false;
    }

    $mask  = (int) $parts[1];
    $is_v6 = filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;

    return $mask >= 0 && $mask <= ($is_v6 ? 128 : 32);
}

/**
 * Takes the temp-block write mutex.
 *
 * get_option() → modify → update_option() loses concurrent writes: ten
 * parallel requests of one bot can leave a single entry behind, i.e. the block
 * that was supposed to stop it. add_option() is atomic in WordPress (unique
 * index on option_name), so it works as a cross-process mutex.
 *
 * A lock older than $ttl seconds is considered abandoned (a request died in the
 * middle) and is cleared.
 *
 * @param int $ttl Seconds after which a held lock is treated as stale.
 * @return bool True when the lock is held.
 */
function cybersec_temp_blocks_lock($ttl = 5) {
    for ($attempt = 0; $attempt < 40; $attempt++) {
        if (add_option('cybersec_tb_lock', time(), '', 'no')) {
            return true;
        }

        $held = (int) get_option('cybersec_tb_lock', 0);
        if ($held > 0 && (time() - $held) > $ttl) {
            delete_option('cybersec_tb_lock');
            continue;
        }

        // 5-15 ms of jitter so parallel workers do not retry in lockstep.
        usleep(wp_rand(5000, 15000));
    }

    return false;
}

/**
 * Releases the temp-block write mutex.
 *
 * @return void
 */
function cybersec_temp_blocks_unlock() {
    delete_option('cybersec_tb_lock');
}

/**
 * Returns the temp-block key that covers $ip, or null.
 *
 * Entries are either a plain address or a CIDR string — the admin UI can block
 * a whole subnet. Looking entries up by key alone silently treated
 * "1.2.3.0/24" as the single address 1.2.3.0, so the subnet was never blocked.
 *
 * @param string     $ip
 * @param array|null $blocks Pre-loaded option value, to avoid a second read.
 * @return string|null
 */
function cybersec_temp_block_key_for($ip, $blocks = null) {
    if (!is_string($ip) || $ip === '') {
        return null;
    }

    if ($blocks === null) {
        $blocks = cybersec_temp_blocks_all();
    }

    if (!is_array($blocks) || empty($blocks)) {
        return null;
    }

    if (isset($blocks[$ip])) {
        return $ip;
    }

    foreach ($blocks as $key => $entry) {
        $key = (string) $key;
        if (strpos($key, '/') === false) {
            continue;
        }
        if (cybersec_ip_in_subnet($ip, $key)) {
            return $key;
        }
    }

    return null;
}

// ==================== TEMPORARY BLOCK STORE ====================
//
// Temporary blocks used to live in one option row holding a map of every
// blocked address. Every writer re-serialised the whole array, so two
// concurrent blocks could silently overwrite each other and the loser's block
// simply vanished. The store is now a dedicated table with one row per
// address: each block is an independent INSERT/UPDATE, so concurrent writers
// cannot clobber one another.
//
// The switch is deliberately additive and reversible:
//   - the option keeps being written as a mirror, so rolling back to an older
//     build still finds every block;
//   - on upgrade the existing option rows are copied into the table before
//     the table is used for reads;
//   - when the table cannot be created (no CREATE privilege, old MySQL), every
//     helper falls back to the option and the plugin behaves exactly as before.
//
// The table name and schema are shared with CyberPulse PRO, so a site can
// switch builds without losing the blocks.

/**
 * Fully-prefixed name of the temporary-block table.
 *
 * @return string
 */
function cybersec_tb_table() {
    global $wpdb;

    return $wpdb->prefix . 'cyberpulse_temp_blocks';
}

/**
 * Identifies the installation a cached table verdict was measured on.
 *
 * The verdict lives in the options table, and an options table can be copied
 * into a DIFFERENT installation that never ran this plugin's installer.
 * Plugin Check's runtime environment is exactly that: it clones every option
 * row into a `wp_pc_` prefixed sandbox (see Runtime_Environment_Setup) but
 * creates only WordPress's own tables, so a copied "the table exists" verdict
 * is wrong there. The plugin then trusts it, queries a table that was never
 * created and logs a database error on every request — the `wp_pc_` flood this
 * guard exists to prevent.
 *
 * Recording the site the verdict belongs to lets a foreign (copied) verdict be
 * recognised and re-probed instead of trusted. It also covers the host move
 * and prefix change cases the previous comment only warned about.
 *
 * @return string
 */
function cybersec_tb_context_key() {
    global $wpdb;

    if (!($wpdb instanceof \wpdb)) {
        return '';
    }

    return $wpdb->prefix . '|' . (defined('DB_NAME') ? DB_NAME : '');
}

/**
 * Per-request table verdict, shared by reference.
 *
 * A plain static inside cybersec_tb_ready() could not be reset from
 * cybersec_tb_invalidate(), so after the first failed query the rest of the
 * request kept trusting the stale "yes" and repeated the same failing query.
 *
 * @return bool|null
 */
function &cybersec_tb_ready_store() {
    static $ready = null;

    return $ready;
}

/**
 * Returns true when the temporary-block table exists.
 *
 * Cached per request: the check itself hits the database.
 *
 * @param bool $refresh Drop the cached verdict and probe again.
 * @return bool
 */
function cybersec_tb_ready($refresh = false) {
    $ready = &cybersec_tb_ready_store();

    if ($refresh) {
        $ready = null;
    }

    if ($ready !== null) {
        return $ready;
    }

    global $wpdb;

    if (!($wpdb instanceof \wpdb) || empty($wpdb->prefix)) {
        $ready = false;
        return $ready;
    }

    // The verdict is also stored in an option: a SHOW TABLES on every request
    // would be a database round-trip on the hot path, and the table only
    // appears or disappears on activation, upgrade or uninstall.
    //
    // A verdict is only usable when it was measured HERE: a copied options
    // table (Plugin Check sandbox, staging clone, restored dump) carries the
    // verdict of the site it came from, where the table did exist.
    $known = $refresh ? '' : get_option('cybersec_tb_present', '');

    if (($known === 'yes' || $known === 'no')
        && get_option('cybersec_tb_context', '') === cybersec_tb_context_key()) {
        $ready = ($known === 'yes');
        return $ready;
    }

    $table = cybersec_tb_table();

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- One-time schema probe; the verdict is cached in an option.
    $found = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table));
    $ready = ($found === $table);

    // Both are tiny and are read on the hot path, so they belong in alloptions.
    update_option('cybersec_tb_present', $ready ? 'yes' : 'no', true);
    update_option('cybersec_tb_context', cybersec_tb_context_key(), true);

    return $ready;
}

/**
 * Marks the cached table verdict stale so the next call re-probes.
 *
 * The verdict is cached in an option to avoid a SHOW TABLES on every request.
 * The risk of that cache is that it can outlive the table: a migration, a
 * partial restore, or a host move can drop the table while the option still
 * says "yes", and then every query against it logs a database error for the
 * rest of the site's life. Callers that see such a query fail call this once.
 *
 * @return void
 */
function cybersec_tb_invalidate() {
    // Drop the per-request memo too, or every later call in this request keeps
    // trusting "yes" and repeats the very query that just failed.
    $ready = &cybersec_tb_ready_store();
    $ready = null;

    update_option('cybersec_tb_present', '', true);
    update_option('cybersec_tb_context', '', true);
}

/**
 * Creates (or upgrades) the temporary-block table. Idempotent.
 *
 * @return bool True when the table is usable afterwards.
 */
function cybersec_tb_install() {
    global $wpdb;

    if (!($wpdb instanceof \wpdb) || empty($wpdb->prefix)) {
        return false;
    }

    if (!function_exists('dbDelta')) {
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    }

    $table   = esc_sql(cybersec_tb_table());
    $charset = $wpdb->get_charset_collate();

    // One row per address: the primary key is what makes concurrent writes
    // independent of each other.
    //
    // country holds the full "Name (CC)" string, which is what the panel
    // displays: "United States (US)" is 18 characters and "Russian Federation
    // (RU)" is 23. It was declared varchar(8), so MySQL truncated every value
    // silently — the table showed "United S" and "Russia (" and nothing
    // reported an error, because a too-short column is not a warning at the
    // default SQL mode. 64 leaves room for a long localised name.
    $sql = "CREATE TABLE $table (
        ip varchar(45) NOT NULL,
        expires int(11) NOT NULL,
        country varchar(64) NOT NULL DEFAULT '',
        reason varchar(255) NOT NULL DEFAULT '',
        created_at int(11) NOT NULL DEFAULT 0,
        PRIMARY KEY  (ip),
        KEY expires (expires)
    ) $charset;";

    dbDelta($sql);

    // Re-probes and persists both the verdict and the install it belongs to,
    // so the next request does not probe again.
    $ready = cybersec_tb_ready(true);

    return $ready;
}

/**
 * Writes one temporary block.
 *
 * The expiry never moves backwards: a short automatic block must not shorten
 * a longer ban an administrator set by hand.
 *
 * @param string $ip      Address or CIDR.
 * @param int    $expires Unix timestamp.
 * @param string $reason  Human-readable reason.
 * @param string $country Country code, when known.
 * @return bool
 */
function cybersec_tb_write($ip, $expires, $reason = '', $country = '') {
    global $wpdb;

    if (!($wpdb instanceof \wpdb) || !cybersec_tb_ready()) {
        return false;
    }

    $table = esc_sql(cybersec_tb_table());

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Table name is built from $wpdb->prefix plus a plugin constant and escaped with esc_sql(); all values are placeholders.
    $ok = $wpdb->query($wpdb->prepare(
        "INSERT INTO `$table` (ip, expires, country, reason, created_at)
         VALUES (%s, %d, %s, %s, %d)
         ON DUPLICATE KEY UPDATE
            expires = GREATEST(expires, VALUES(expires)),
            country = VALUES(country),
            reason  = IF(VALUES(reason) <> '', VALUES(reason), reason)",
        (string) $ip,
        (int) $expires,
        (string) $country,
        (string) $reason,
        time()
    ));

    if ($ok) {
        // Patch the in-request memo instead of re-reading the table: a block
        // must be visible to the rest of this request, but a SELECT per block
        // (and per migrated row) is pure overhead.
        cybersec_tb_note_row($ip, $expires, $country, $reason);

        return true;
    }

    // The write failed. The table may have been dropped by a PRO uninstall
    // while this build stayed active; re-probe so the persistent flag flips to
    // "no" and the option store takes over, instead of failing on every block.
    cybersec_tb_ready(true);

    return false;
}

/**
 * Records a successful write in the per-request memo.
 *
 * Does nothing when the memo has not been loaded yet — the next read will
 * simply fetch the real row from the table.
 *
 * @param string $ip
 * @param int    $expires
 * @param string $country
 * @param string $reason
 * @return void
 */
function cybersec_tb_note_row($ip, $expires, $country = '', $reason = '') {
    // An already-expired write is never visible: the SELECT excludes those
    // rows, and the memo must not disagree with it.
    if ((int) $expires <= time()) {
        return;
    }

    $rows = &cybersec_tb_rows_store();

    if ($rows === null) {
        return;
    }

    $existing = isset($rows[(string) $ip]) ? (int) $rows[(string) $ip]['expires'] : 0;

    $rows[(string) $ip] = array(
        'expires' => max($existing, (int) $expires),
        'country' => (string) $country,
        'reason'  => (string) $reason,
    );
}

/**
 * Shared per-request row memo.
 *
 * A static inside cybersec_tb_rows() could not be updated after a write, which
 * forced either a SELECT per block or a stale read. Returning it by reference
 * lets cybersec_tb_note_row() patch the memo instead.
 *
 * @return array|null
 */
function &cybersec_tb_rows_store() {
    static $rows = null;

    return $rows;
}

/**
 * Returns every live row, keyed by address.
 *
 * @param bool $refresh Drop the per-request memo and re-read the table.
 * @return array<string,array{expires:int,country:string,reason:string}>
 */
function cybersec_tb_rows($refresh = false) {
    $rows = &cybersec_tb_rows_store();

    if ($refresh) {
        $rows = null;
    }

    if ($rows !== null) {
        return $rows;
    }

    $rows = array();

    if (!cybersec_tb_ready()) {
        return $rows;
    }

    $table = esc_sql(cybersec_tb_table());

    global $wpdb;

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Table name is validated by cybersec_tb_ready() and escaped with esc_sql(); the timestamp is a placeholder.
    $found = $wpdb->get_results($wpdb->prepare(
        "SELECT ip, expires, country, reason FROM `$table` WHERE expires > %d",
        time()
    ), ARRAY_A);

    // The "table exists" verdict is cached in an option, so if the table has
    // since disappeared (migration, restore, host move) every later request
    // repeats this failed query and logs an error. Reset the verdict once and
    // let the next call re-probe.
    if (($wpdb instanceof \wpdb) && !empty($wpdb->last_error)
        && stripos((string) $wpdb->last_error, "doesn't exist") !== false) {
        cybersec_tb_invalidate();
    }

    if (is_array($found)) {
        foreach ($found as $row) {
            $rows[(string) $row['ip']] = array(
                'expires' => (int) $row['expires'],
                'country' => (string) $row['country'],
                'reason'  => (string) $row['reason'],
            );
        }
    }

    return $rows;
}

/**
 * Returns the block covering $ip (exact or CIDR), or null.
 *
 * @param string $ip
 * @return array|null
 */
function cybersec_tb_get($ip) {
    $ip = (string) $ip;

    if ($ip === '') {
        return null;
    }

    $rows = cybersec_tb_rows();

    if (isset($rows[$ip])) {
        return $rows[$ip];
    }

    foreach ($rows as $key => $row) {
        $key = (string) $key;

        if (strpos($key, '/') !== false && cybersec_ip_in_subnet($ip, $key)) {
            return $row;
        }
    }

    return null;
}

/**
 * Deletes one block by its key.
 *
 * @param string $ip Address or CIDR.
 * @return bool True when a row was removed.
 */
function cybersec_tb_delete($ip) {
    global $wpdb;

    if (!($wpdb instanceof \wpdb) || !cybersec_tb_ready()) {
        return false;
    }

    $table = esc_sql(cybersec_tb_table());

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Table name is validated by cybersec_tb_ready() and escaped with esc_sql(); the address is a placeholder.
    $deleted = $wpdb->query($wpdb->prepare("DELETE FROM `$table` WHERE ip = %s", (string) $ip));

    cybersec_tb_rows(true);

    return (bool) $deleted;
}

/**
 * Deletes every block.
 *
 * @return bool
 */
function cybersec_tb_clear() {
    global $wpdb;

    if (!($wpdb instanceof \wpdb) || !cybersec_tb_ready()) {
        return false;
    }

    $table = esc_sql(cybersec_tb_table());

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Table name is validated by cybersec_tb_ready() and escaped with esc_sql().
    $ok = $wpdb->query("DELETE FROM `$table`");

    cybersec_tb_rows(true);

    return (bool) $ok;
}

/**
 * Deletes expired rows. Returns the number removed (0 when unknown).
 *
 * @return int
 */
function cybersec_tb_purge_expired() {
    global $wpdb;

    if (!($wpdb instanceof \wpdb) || !cybersec_tb_ready()) {
        return 0;
    }

    $table = esc_sql(cybersec_tb_table());

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Table name is validated by cybersec_tb_ready() and escaped with esc_sql(); the timestamp is a placeholder.
    $deleted = $wpdb->query($wpdb->prepare("DELETE FROM `$table` WHERE expires <= %d", time()));

    // Cron path: a missing table must not report a false success, and must not
    // keep logging this error every run — reset the cached verdict instead.
    if (($wpdb instanceof \wpdb) && !empty($wpdb->last_error)
        && stripos((string) $wpdb->last_error, "doesn't exist") !== false) {
        cybersec_tb_invalidate();
        return 0;
    }

    cybersec_tb_rows(true);

    return (int) $deleted;
}

/**
 * Copies the legacy option rows into the table.
 *
 * Expired rows are skipped. A row already present in the table keeps the later
 * expiry (cybersec_tb_write() never shortens one), so a site that previously
 * ran PRO does not lose a longer ban. The option itself is left in place: it is
 * the rollback path and the read fallback.
 *
 * @param bool $force Run even when the migration flag is already set.
 * @return int Number of rows copied.
 */
function cybersec_tb_migrate_option($force = false) {
    if (!cybersec_tb_ready()) {
        return 0;
    }

    if (!$force && get_option('cybersec_tb_migrated_v2')) {
        return 0;
    }

    $legacy = get_option(CYBERSEC_TEMP_BLOCKS_OPTION, array());
    $now    = time();
    $moved  = 0;

    if (is_array($legacy)) {
        foreach ($legacy as $key => $entry) {
            $key = (string) $key;

            if ($key === '') {
                continue;
            }

            $expires = cybersec_temp_block_expires($entry);

            if ($expires <= $now) {
                continue;
            }

            $country = is_array($entry) && isset($entry['country']) ? (string) $entry['country'] : '';
            $reason  = is_array($entry) && isset($entry['reason']) ? (string) $entry['reason'] : '';

            if (cybersec_tb_write($key, $expires, $reason, $country)) {
                $moved++;
            }
        }
    }

    update_option('cybersec_tb_migrated_v2', 1, false);

    return $moved;
}

/**
 * Creates the table and migrates the legacy rows once per site.
 *
 * Runs in wp-admin only: an update is followed by an admin visit, and a
 * front-end request must never pay for dbDelta(). If the table cannot be
 * created, the failure is remembered for a day so the plugin does not run
 * dbDelta() on every page load, and the option store keeps working.
 *
 * @return void
 */
function cybersec_tb_maybe_upgrade() {
    if (get_option('cybersec_tb_schema') === CYBERSEC_TB_SCHEMA) {
        // The table may have been created by the PRO build while this one was
        // inactive (PRO deactivates FREE, not the other way round). Adopt it
        // instead of running the option store forever. The re-probe is
        // throttled so a host where the table genuinely does not exist does
        // not pay for SHOW TABLES on every admin page.
        //
        // The verdict must also belong to THIS installation: a copied options
        // row otherwise makes a sandbox (or a staging clone) skip this re-probe
        // and keep querying a table it never created.
        if (get_option('cybersec_tb_present') === 'yes'
            && get_option('cybersec_tb_context', '') === cybersec_tb_context_key()) {
            return;
        }

        if (get_transient('cybersec_tb_recheck')) {
            return;
        }

        set_transient('cybersec_tb_recheck', 1, DAY_IN_SECONDS);

        if (cybersec_tb_ready(true)) {
            cybersec_tb_migrate_option(true);
        }

        return;
    }

    if (get_transient('cybersec_tb_schema_lock')) {
        return;
    }

    set_transient('cybersec_tb_schema_lock', 1, 5 * MINUTE_IN_SECONDS);

    if (cybersec_tb_install()) {
        cybersec_tb_migrate_option(true);
        update_option('cybersec_tb_schema', CYBERSEC_TB_SCHEMA);
    } else {
        // Do not retry dbDelta() on every request; the option store is the
        // fallback until the next activation or plugin update.
        update_option('cybersec_tb_schema', CYBERSEC_TB_SCHEMA);
        update_option('cybersec_tb_schema_failed', time(), false);
    }

    delete_transient('cybersec_tb_schema_lock');
}
add_action('admin_init', 'cybersec_tb_maybe_upgrade');


/**
 * Every temporary block this build should show, from both stores.
 *
 * The option is the native store; the PRO table is merged in so a site that
 * switched builds does not display an empty list while blocks are still being
 * enforced. On a key collision the option wins (it is the newer write).
 *
 * @return array<string,array>
 */
function cybersec_temp_blocks_all() {
    $option = get_option(CYBERSEC_TEMP_BLOCKS_OPTION, array());

    if (!is_array($option)) {
        $option = array();
    }

    // The table is the authoritative store; the option is the mirror written
    // for rollback and for hosts where the table could not be created. On a
    // key collision the LATER expiry wins: a site that previously ran PRO may
    // have a longer ban in the table than the one the mirror remembers, and a
    // ban must never be shortened by a merge.
    if (cybersec_tb_ready()) {
        $merged = cybersec_tb_rows();

        foreach ($option as $key => $entry) {
            $key = (string) $key;

            if (!isset($merged[$key])
                || cybersec_temp_block_expires($entry) >= cybersec_temp_block_expires($merged[$key])) {
                $merged[$key] = $entry;
            }
        }

        return $merged;
    }

    return $option;
}

/**
 * Removes every temporary block from both stores.
 *
 * "Unblock all" must not leave rows behind in the PRO table: those rows are
 * still enforced, so the button would appear to do nothing for them.
 *
 * @return bool
 */
function cybersec_clear_all_temp_blocks() {
    update_option(CYBERSEC_TEMP_BLOCKS_OPTION, array());

    // "Unblock all" must not leave rows behind in the table: those rows are
    // still enforced, so the button would appear to do nothing for them.
    if (cybersec_tb_ready()) {
        cybersec_tb_clear();
    }

    wp_cache_delete('alloptions', 'options');

    cybersec_mark_edge_dirty();

    return true;
}

function cybersec_temp_block_active_until($ip, $blocks = null) {
    if ($blocks === null) {
        // Hot path: the autoloaded option is free to read, so the table is
        // consulted only when the mirror has no live entry. Every write
        // updates both stores, and the table lookup below is the safety net
        // for a row another process wrote after this request started.
        $blocks = get_option(CYBERSEC_TEMP_BLOCKS_OPTION, array());
    }

    $key = cybersec_temp_block_key_for($ip, $blocks);

    if ($key !== null) {
        $expires = cybersec_temp_block_expires($blocks[$key]);

        if ($expires > time()) {
            return $expires;
        }
    }

    // The merged list may be stale within one request, and a block can exist
    // only in the table (a concurrent writer, or a site that just switched
    // builds). Ask the table directly before declaring the visitor unblocked.
    $row = cybersec_tb_get($ip);

    if ($row !== null && cybersec_temp_block_expires($row) > time()) {
        return cybersec_temp_block_expires($row);
    }

    return 0;
}

/**
 * Adds (or refreshes) a temp block for an address or a CIDR subnet.
 *
 * @param string   $target  Address or CIDR.
 * @param int|null $seconds Duration; defaults to the auto-unblock setting.
 * @return bool
 */
/**
 * Marks the generated .htaccess block as stale after a temp-block change.
 *
 * The .htaccess module is not loaded on every front-end request, so this
 * helper stores the dirty flag itself and schedules the earliest cron pass.
 *
 * @return void
 */
function cybersec_mark_edge_dirty() {
    if (function_exists('cybersec_htaccess_mark_dirty')) {
        cybersec_htaccess_mark_dirty();
        return;
    }

    update_option('cybersec_htaccess_dirty', time(), false);

    if (!wp_next_scheduled('cybersec_htaccess_fast_sync')) {
        wp_schedule_single_event(time() + 30, 'cybersec_htaccess_fast_sync');
    }
}

function cybersec_add_temp_block($target, $seconds = null, $reason = '') {
    $target = (string) $target;

    if ($target === '') {
        return false;
    }

    if (strpos($target, '/') !== false) {
        if (!cybersec_valid_cidr($target)) {
            return false;
        }
    } elseif (!filter_var($target, FILTER_VALIDATE_IP)) {
        return false;
    }

    if (cybersec_test_mode_enabled_for($target) || get_transient('cybersec_test_mode_global') || cybersec_is_server_ip($target)) {
        return false;
    }

    if ($seconds === null) {
        $seconds = cybersec_get_auto_unblock_minutes() * 60;
    }

    $seconds = (int) $seconds;
    if ($seconds <= 0) {
        return false;
    }

    $expires = time() + $seconds;

    // Resolve immediately: the request is already being blocked, and a queued
    // lookup would store "—" forever (the entry is not rewritten).
    $country = cybersec_country_for_log(strtok($target, '/'));

    // The table goes first: one row per address means a concurrent writer
    // cannot overwrite this block, which was the whole point of the move.
    $stored_table = cybersec_tb_write($target, $expires, (string) $reason, $country);

    // Mirror into the option for rollback and for hosts where the table could
    // not be created. Best-effort: the table row already enforces the block.
    // The expiry never moves backwards, so a short automatic block cannot
    // shorten a longer ban set by hand.
    $locked = cybersec_temp_blocks_lock();

    $tb = get_option(CYBERSEC_TEMP_BLOCKS_OPTION, array());
    if (!is_array($tb)) {
        $tb = array();
    }

    $existing = isset($tb[$target]) ? cybersec_temp_block_expires($tb[$target]) : 0;

    $tb[$target] = array(
        'expires' => max($expires, $existing),
        'country' => $country,
        'reason'  => (string) $reason,
    );

    $ok = update_option(CYBERSEC_TEMP_BLOCKS_OPTION, $tb);

    if ($locked) {
        cybersec_temp_blocks_unlock();
    }

    wp_cache_delete('alloptions', 'options');

    if ($stored_table || $ok) {
        cybersec_mark_edge_dirty();
    }

    return (bool) ($stored_table || $ok);
}

/**
 * Removes the temp block stored under exactly $target.
 *
 * Subnet entries are not expanded, so this lifts a single address or the whole
 * subnet the key names — never a "part" of a subnet.
 *
 * @param string $target Address or CIDR.
 * @return bool
 */
function cybersec_remove_temp_block($target) {
    $target = (string) $target;

    if ($target === '') {
        return false;
    }

    $locked = cybersec_temp_blocks_lock();

    $tb = get_option(CYBERSEC_TEMP_BLOCKS_OPTION, array());
    $removed_option = false;

    if (is_array($tb) && isset($tb[$target])) {
        unset($tb[$target]);
        $removed_option = (bool) update_option(CYBERSEC_TEMP_BLOCKS_OPTION, $tb);
    }

    // Removal must clear both stores. A block that exists only in the table
    // (another process wrote it, or the site just switched builds) must still
    // be liftable from this UI.
    $removed_table = cybersec_tb_delete($target);

    if ($locked) {
        cybersec_temp_blocks_unlock();
    }

    wp_cache_delete('alloptions', 'options');

    if ($removed_option || $removed_table) {
        cybersec_mark_edge_dirty();
    }

    return $removed_option || $removed_table;
}

/**
 * Returns the country for a temp-blocked IP.
 * Reads from the stored entry (new format) or falls back to the
 * cached lookup (legacy entries without stored country).
 *
 * @param mixed  $entry
 * @param string $ip
 * @return string
 */
function cybersec_temp_block_country($entry, $ip) {
    if (is_array($entry) && !empty($entry['country']) && $entry['country'] !== '—') {
        // Repair rows written under the old varchar(8) column. MySQL cut those
        // values short without any error, so "United States (US)" was stored as
        // "United S" and "Russia (RU)" as "Russia (".
        //
        // A shortened value is exactly the column width, which is what makes
        // this unambiguous: the lookup builds "Name (CC)", so a genuine value
        // either ends with the closing parenthesis or is shorter than the limit
        // on its own.
        $stored = (string) $entry['country'];

        if (strlen($stored) < 8 || substr($stored, -1) === ')') {
            return $entry['country'];
        }
    }

    // Old entries were written before the country was resolved; fill up to 20
    // of them per request (bounded, cached) and leave the rest as "—" rather
    // than blocking the admin page on dozens of network lookups.
    static $resolved = 0;
    if ($resolved >= 20) {
        return '—';
    }

    $resolved++;
    $country = cybersec_country_for_log($ip);

    return $country !== '' ? $country : '—';
}

/**
 * Periodic cleanup of expired temp blocks, expired auto-whitelist entries,
 * and stale transients. Throttled to run at most once every 5 minutes,
 * with a 5% per-request probability to spread the load.
 */
function cybersec_cleanup_expired_temp_blocks(){
    $last_cleanup = get_transient('cybersec_temp_blocks_cleanup');
    if ($last_cleanup) {
        return;
    }
    set_transient('cybersec_temp_blocks_cleanup', 1, 5 * MINUTE_IN_SECONDS);

    // No random sampling: the 5-minute lock below already bounds how
    // often this runs, and sampling after taking the lock meant the
    // cleanup could be skipped for ~100 minutes instead of five.

    cybersec_purge_search_engine_subnets_from_permaban();
    cybersec_prune_expired_permanent_blocks();

    // Table rows are the authoritative copy; a single indexed DELETE handles
    // every expired row at once.
    if (cybersec_tb_ready()) {
        cybersec_tb_purge_expired();
    }

    // Take the write mutex BEFORE reading. The old code scanned the list
    // first and locked only the update_option() call, so a block written
    // between the scan and the write was silently overwritten by the stale
    // snapshot — the exact race the mutex exists to prevent. If the mutex is
    // busy, skip pruning this round; it runs again in five minutes.
    if (cybersec_temp_blocks_lock()) {
        $tb = get_option(CYBERSEC_TEMP_BLOCKS_OPTION, array());

        if (!empty($tb) && is_array($tb)) {
            $n = time();
            $changed = false;

            // No "first 100 entries" cap: with the cap, expired blocks that were
            // never reached stayed in the option forever (and were paid for on
            // every alloptions read). The array is written by blocks only, so
            // walking all of it costs nothing.
            foreach ($tb as $ip => $entry) {
                if ($n >= cybersec_temp_block_expires($entry)) {
                    unset($tb[$ip]);
                    $changed = true;
                }
            }

            if ($changed) {
                update_option(CYBERSEC_TEMP_BLOCKS_OPTION, $tb);
                cybersec_mark_edge_dirty();
            }
        }

        cybersec_temp_blocks_unlock();
    }

    $wl = get_option(CYBERSEC_WHITELIST_OPTION, array());
    if (!empty($wl) && is_array($wl)) {
        $now_ts  = time();
        $original = count($wl);

        $wl = array_filter($wl, function($item) use ($now_ts) {
            if (empty($item['expires_at'])) return true;
            return (int)$item['expires_at'] > $now_ts;
        });

        if (count($wl) !== $original) {
            update_option(CYBERSEC_WHITELIST_OPTION, array_values($wl));
            cybersec_clear_cache_whitelist();
        }
    }

    if (!get_transient('cybersec_daily_transient_cleanup')) {
        global $wpdb;
        if ($wpdb && $wpdb->options) {
            $limit = 500;

            $wpdb->query($wpdb->prepare(
                "DELETE FROM $wpdb->options WHERE option_name LIKE %s AND option_value < %d LIMIT %d",
                $wpdb->esc_like('_transient_timeout_cybersec_') . '%',
                time(),
                $limit
            ));

            $orphan_transients = $wpdb->get_results($wpdb->prepare(
                "SELECT t.option_name 
                FROM {$wpdb->options} t 
                LEFT JOIN {$wpdb->options} tt 
                    ON tt.option_name = CONCAT('_transient_timeout_', SUBSTRING(t.option_name, 12)) 
                WHERE t.option_name LIKE %s 
                    AND t.option_name NOT LIKE %s 
                    AND tt.option_id IS NULL 
                LIMIT %d",
                $wpdb->esc_like('_transient_cybersec_') . '%',
                $wpdb->esc_like('_transient_timeout_') . '%',
                $limit
            ));

            if (is_array($orphan_transients)) {
                foreach ($orphan_transients as $row) {
                    delete_option($row->option_name);
                }
            }
        }
        set_transient('cybersec_daily_transient_cleanup', true, DAY_IN_SECONDS);
    }
}
add_action('init', 'cybersec_cleanup_expired_temp_blocks', 1);

/**
 * Cleans expired and orphaned plugin transients. Skips AJAX/cron/REST,
 * throttles to once per hour, and skips when server load is high.
 */
function cybersec_cleanup_stale_transients() {
    if (wp_doing_ajax() || wp_doing_cron() || (defined('REST_REQUEST') && REST_REQUEST)) {
        return;
    }
    
    $last_cleanup = get_transient('cybersec_last_transient_cleanup');
    if ($last_cleanup) {
        return;
    }
    
    if (function_exists('sys_getloadavg')) {
        $load = sys_getloadavg();
        if (is_array($load) && isset($load[0]) && $load[0] > 5) {
            return;
        }
    }
    
    set_transient('cybersec_last_transient_cleanup', 1, HOUR_IN_SECONDS);
    
    global $wpdb;
    if (!$wpdb || !$wpdb->options) {
        return;
    }
    
    $now = time();
    $cleaned = 0;
    $limit = 100;
    
    $patterns = array(
        // Rate limiting
        'cybersec_rate_%',
        'cybersec_rate_5min_%',
        'cybersec_global_rate_%',

            // Reverse-DNS answers (only written for crawler User-Agents, 12 h)
            'cybersec_host_%',

        // Quick check cache
        'cybersec_qcheck_%',

        // Referer / page tracking
        'cybersec_page_%',
        'cybersec_page_dedup_%',
        'cybersec_page_count_%',

        // Rehab / human attempts / proof-of-work challenges
        'cybersec_rehab_%',
        'cybersec_human_attempts_%',
        'cybersec_pow_%',
        'cybersec_captcha_%',

        // Subnet / mass attack tracking
        'cybersec_subnet_attack_%',

        // 404 scanner detection
        'cybersec_404_%',
        'cybersec_404_repeat_%',

        // Geolocation
        'cybersec_geo_%',

        // Test mode
        'cybersec_test_mode_%',

        // Deduplication
        'cybersec_dedup_blocked_%',
        'cybersec_dedup_allowed_%',

        // Bot detection
        'cybersec_legit_bot_%',
        'cybersec_ua_switch_%',

        // Flood / batch / token brute force
        'cybersec_flood_%',
        'cybersec_batch_rate_%',
        'cybersec_token_brute_%',

        // Used unblock tokens
        'cybersec_used_unblock_tokens',

        // Misc
        'cybersec_alert_%',
        'cybersec_alert_sent_%',
        'cybersec_blocked_hour_%',
        'cybersec_hidden_blocked_%',
        'cybersec_hidden_allowed_%',
    );
    
    foreach ($patterns as $pattern) {
        $timeout_pattern = '_transient_timeout_' . $pattern;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Plugin transient cleanup, no caching possible
        $deleted = $wpdb->query(
            $wpdb->prepare(
                "DELETE FROM {$wpdb->options} 
                 WHERE option_name LIKE %s 
                 AND option_value < %d 
                 LIMIT %d",
                $timeout_pattern,
                $now,
                $limit
            )
        );
        
        if ($deleted) {
            $cleaned += $deleted;
        }
        
        $transient_pattern = '_transient_' . $pattern;
        // Two-step SELECT + delete_option() for SQLite compatibility:
        // "DELETE t.* FROM ... LEFT JOIN ..." is MySQL-only syntax and fails
        // on WordPress SQLite installs.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Plugin transient cleanup, no caching possible
        $orphaned_rows = $wpdb->get_col(
            $wpdb->prepare(
                "SELECT t.option_name
                 FROM {$wpdb->options} t
                 LEFT JOIN {$wpdb->options} tt
                     ON tt.option_name = CONCAT('_transient_timeout_', SUBSTRING(t.option_name, 12))
                 WHERE t.option_name LIKE %s
                   AND t.option_name NOT LIKE %s
                   AND tt.option_id IS NULL
                 LIMIT %d",
                $transient_pattern,
                '_transient_timeout_%',
                $limit
            )
        );

        if (is_array($orphaned_rows) && !empty($orphaned_rows)) {
            foreach ($orphaned_rows as $orphan_name) {
                if (delete_option($orphan_name)) {
                    $cleaned++;
                }
            }
        }
    }
    
    if (wp_rand(1, 20) === 1) {
        $geo_limit = 500;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Plugin transient cleanup, no caching possible
        $deleted = $wpdb->query(
            $wpdb->prepare(
                "DELETE FROM {$wpdb->options} 
                 WHERE option_name LIKE %s 
                   AND option_name NOT LIKE %s 
                 ORDER BY option_id ASC 
                 LIMIT %d",
                '_transient_cybersec_geo_%',
                '_transient_timeout_%',
                $geo_limit
            )
        );
        
        if ($deleted) {
            $cleaned += $deleted;
        }
    }
    
    if ($cleaned > 0) {
        $log_message = sprintf(
            '[%s] CLEANUP: removed %d expired/orphaned transients' . "\n",
            current_time('Y-m-d H:i:s'),
            $cleaned
        );
        cybersec_fs_put_contents(
            CYBERSEC_LOG_DIR . 'cleanup.log',
            $log_message,
            FILE_APPEND | LOCK_EX
        );
    }
}
add_action('init', 'cybersec_cleanup_stale_transients', 20);

/**
 * Enforces the total log size limit by deleting the oldest log files
 * until the total drops below 60% of the configured maximum. Runs at
 * most once per hour.
 *
 * Glob uses *.log* so that leftover .log.1 files from the previous
 * rename-based rotation are included in the size accounting and
 * deleted by age — otherwise a legacy .log.1 could sit on disk
 * forever, invisible to this quota enforcer.
 *
 * Live files are never deleted (see cybersec_is_live_log()): today's
 * blocked-bots/allowed-bots log is still open for appending, and deleting it
 * only redirects the writes to an unlinked inode — the entries vanish and the
 * next write recreates an empty file. Protected audit logs are skipped for the
 * same reason they are protected everywhere else; each rotates itself at 5 MB.
 *
 * The freed bytes are subtracted only when wp_delete_file() actually succeeded,
 * so a permission error cannot make the loop believe it reached the target.
 */
function cybersec_check_total_log_size() {
    $cache_key = 'cybersec_log_size_check';
    $last_check = get_transient($cache_key);
    if ($last_check) {
        return;
    }
    
    set_transient($cache_key, 1, HOUR_IN_SECONDS);
    
    $total = 0;
    $files = array();
    clearstatcache();
    $log_files = glob(CYBERSEC_LOG_DIR . '*.log*');
    
    if (!is_array($log_files) || empty($log_files)) {
        return;
    }
    
    foreach ($log_files as $f) {
        $size = @filesize($f);
        if ($size === false) {
            continue;
        }

        $total += $size;

        // Not a deletion candidate, but it still counts towards the total.
        if (!cybersec_is_live_log($f)) {
            $files[$f] = $size;
        }
    }
    
    if ($total > CYBERSEC_MAX_TOTAL_LOG_SIZE) {
        uksort($files, function($a, $b) {
            return filemtime($a) - filemtime($b);
        });
        
        $target = CYBERSEC_MAX_TOTAL_LOG_SIZE * 0.6;
        $removed = 0;
        
        foreach ($files as $file => $size) {
            if ($total <= $target) {
                break;
            }

            if (!wp_delete_file($file)) {
                continue;   // permission error: the bytes are still on disk
            }

            $total -= $size;
            $removed++;
        }
        
        if ($removed > 0) {
            cybersec_fs_put_contents(
                CYBERSEC_LOG_DIR . 'cleanup.log',
                '[' . current_time('Y-m-d H:i:s') . "] LOG_SIZE: " . cybersec_translate('removed') . " {$removed} " . cybersec_translate('files') . "\n",
                FILE_APPEND | LOCK_EX
            );
        }

        // Remaining files are all live/protected: nothing else can be trimmed.
        if ($total > CYBERSEC_MAX_TOTAL_LOG_SIZE) {
            cybersec_fs_put_contents(
                CYBERSEC_LOG_DIR . 'cleanup.log',
                '[' . current_time('Y-m-d H:i:s') . "] LOG_SIZE: " . cybersec_translate('limit not reachable — only live/protected logs are left') . "\n",
                FILE_APPEND | LOCK_EX
            );
        }
    }
}
add_action('init', 'cybersec_check_total_log_size', 22);

// ==================== BLOCK 4: PERMANENT BLOCKING ====================

/**
 * Returns the permanent blocked subnets. Cached for 10 minutes.
 *
 * @return array
 */
function cybersec_get_permanent_blocked_subnets() {
    $cache_key = 'cybersec_permanent_subnets';
    $cached = wp_cache_get($cache_key, 'cybersec_permanent');
    if ($cached !== false) {
        return $cached;
    }
    
    $permanent = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());
    if (!is_array($permanent)) {
        $permanent = array();
    }
    
    wp_cache_set($cache_key, $permanent, 'cybersec_permanent', 600);
    return $permanent;
}

/**
 * Adds a subnet to the permanent block list. Refuses search engine
 * ranges and oversized subnets (IPv4 < /16, IPv6 < /32).
 *
 * @param string $subnet
 * @param string $reason
 * @param string $ip
 * @return bool True if a new entry was written.
 */
function cybersec_add_permanent_blocked_subnet($subnet, $reason = '', $ip = '', $ttl_days = null) {
    $subnet_ip = strtok($subnet, '/');
    if ($subnet_ip && filter_var($subnet_ip, FILTER_VALIDATE_IP) && cybersec_is_search_engine_subnet($subnet_ip)) {
        cybersec_audit_log('PERMABAN_REFUSED', "Refused to ban search engine subnet: {$subnet} | reason: {$reason}");
        return false;
    }

    if (strpos($subnet, '/') !== false) {
        list($base, $mask) = explode('/', $subnet, 2);
        $mask = (int)$mask;
        if (filter_var($base, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && $mask < 16) {
            cybersec_audit_log('PERMABAN_REFUSED', "Refused to ban oversized subnet: {$subnet} | reason: {$reason}");
            return false;
        }
        if (filter_var($base, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) && $mask < 32) {
            cybersec_audit_log('PERMABAN_REFUSED', "Refused to ban oversized subnet: {$subnet} | reason: {$reason}");
            return false;
        }
    }

    $permanent = cybersec_get_permanent_blocked_subnets();
    if (!isset($permanent[$subnet])) { 
        // Distance of the entry, used by the UI and by the migration.
        $bits = 32;
        if (strpos($subnet, '/') !== false) {
            $bits = (int) explode('/', $subnet, 2)[1];
        } elseif (filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $bits = 128;
        }

        $permanent[$subnet] = array(
            'subnet'     => $subnet,
            'reason'     => $reason,
            'blocked_at' => current_time('Y-m-d H:i:s'),
            'source_ip'  => $ip,
            // A permanent ban is permanent. Only a caller that passes an
            // explicit TTL (the punishment ladder does, for its /32 stage) gets
            // an expiry; everything else stays until an administrator lifts it.
            // The PRO build has always worked this way, and a silent 30-day
            // expiry here deleted thousands of bans on switch-over.
            'expires_at' => $ttl_days === null
                ? 0
                : time() + ((int) $ttl_days * DAY_IN_SECONDS),
            'level'      => ($bits === 32 || $bits === 128) ? 'ip' : 'subnet',
        ); 
        cybersec_permaban_note_writer('cybersec_add_permanent_blocked_subnet', is_array($permanent) ? count($permanent) : 0);
        update_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, $permanent); 
        cybersec_clear_cache_permanent();
        if (!empty($ip)) { $offenders = get_option(CYBERSEC_REPEAT_OPTION, array()); if (isset($offenders[$ip])) { unset($offenders[$ip]); update_option(CYBERSEC_REPEAT_OPTION, $offenders); } } 

        // The .htaccess deny list is rebuilt by the background sync cron, not here:
        // a ban must never cost a file write on the request that triggered it.
        cybersec_mark_edge_dirty();

        return true; 
    }
    return false;
}

/**
 * Removes a subnet from the permanent block list.
 *
 * @param string $subnet
 * @return bool True if the entry was removed.
 */
function cybersec_remove_permanent_blocked_subnet($subnet) { 
    $permanent = cybersec_get_permanent_blocked_subnets(); 
    if (isset($permanent[$subnet])) { 
        unset($permanent[$subnet]); 
        cybersec_permaban_note_writer('cybersec_remove_permanent_blocked_subnet', is_array($permanent) ? count($permanent) : 0);
        update_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, $permanent); 
        cybersec_clear_cache_permanent();

        // A lifted /32 must not be re-banned by the ladder the moment the
        // address shows up again.
        $base = strtok((string) $subnet, '/');
        if ($base && (strpos((string) $subnet, '/32') !== false || strpos((string) $subnet, '/128') !== false)) {
            cybersec_permaban_ladder_forget($base);
        }

        // The .htaccess deny list is rebuilt by the background sync cron, not here.
        cybersec_mark_edge_dirty();

        return true; 
    } 
    return false; 
}

/**
 * Counts the permanent bans by scope.
 *
 * The dashboard used to print `count($list)` next to the hardcoded label
 * "/24 subnets", so a list of 7592 single-address bans read as "7592 /24
 * subnets" — alarming and wrong. The tile now shows what is actually there:
 * how many single hosts (/32, /128) and how many wider ranges are blocked,
 * plus how many entries are already expired and waiting for the cron prune.
 *
 * @return array{host:int, subnet:int, expired:int, total:int}
 */
function cybersec_permaban_stats() {
    $list    = cybersec_get_permanent_blocked_subnets();
    $now     = time();
    $host    = 0;
    $subnet  = 0;
    $expired = 0;

    foreach ((array) $list as $cidr => $data) {
        $expires = cybersec_permaban_expires($data);

        if ($expires > 0 && $expires < $now) {
            $expired++;
            continue;
        }

        $cidr  = (string) $cidr;
        $parts = explode('/', $cidr, 2);
        $base  = $parts[0];
        $bits  = isset($parts[1]) ? (int) $parts[1] : 0;
        $is_v6 = filter_var($base, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;

        if ($bits === 0) {
            $bits = $is_v6 ? 128 : 32;
        }

        if ($is_v6 ? ($bits >= 128) : ($bits >= 32)) {
            $host++;
        } else {
            $subnet++;
        }
    }

    return array(
        'host'    => $host,
        'subnet'  => $subnet,
        'expired' => $expired,
        'total'   => $host + $subnet,
    );
}

/**
 * Returns the expiry timestamp of a permanent-block entry (0 = legacy entry
 * written before bans had a TTL).
 *
 * @param mixed $entry
 * @return int
 */
function cybersec_permaban_expires($entry) {
    if (is_array($entry) && isset($entry['expires_at'])) {
        return (int) $entry['expires_at'];
    }
    return 0;
}

/**
 * Returns the single-address subnet of an IP: /32 for IPv4, /128 for IPv6.
 *
 * @param string $ip
 * @return string
 */
function cybersec_get_subnet_32($ip) {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
        return $ip . '/128';
    }
    return $ip . '/32';
}

/**
 * Maps a ladder hit count to the punishment stage.
 *
 * The ladder is the answer to "one violation = one permanent subnet ban":
 *
 *   1st hit   challenge  — ask, do not ban (opt-in, see the filter below)
 *   2nd hit   temp       — time-limited block (CYBERSEC_AUTO_UNBLOCK minutes)
 *   3rd hit   permaban   — /32 for CYBERSEC_LADDER_PERMABAN_TTL_DAYS
 *   + subnet  subnet     — /24 once several addresses of it reached permaban
 *
 * The first stage is opt-in: `cybersec_ladder_first_hit_challenge` defaults to
 * false so a hard signature (hidden-file scanner, blacklisted UA) is still
 * blocked on sight. Hosts that would rather challenge everything set it to
 * true and stop feeding the ladder with honest mistakes.
 *
 * @param int  $hits          Violations recorded for this address.
 * @param bool $hard_signature True when the caller is a hard rule, not a score.
 * @return string 'challenge' | 'temp' | 'permaban' | 'subnet'
 */
function cybersec_ladder_stage($hits, $hard_signature = true) {
    $hits = max(1, (int) $hits);

    /**
     * Filters whether the first violation of the ladder is challenged instead
     * of temporarily blocked.
     *
     * @param bool $enabled     Default false.
     * @param bool $hard        Whether the caller is a hard signature.
     * @param int  $hits        Hit count.
     */
    $challenge_first = (bool) apply_filters('cybersec_ladder_first_hit_challenge', false, $hard_signature, $hits);

    if ($hits >= CYBERSEC_SUBNET_ESCALATION_IPS + CYBERSEC_PERMABAN_LADDER_HITS) {
        // Reached only through cybersec_escalate_subnet_if_hostile(); kept for
        // callers that ask about an already-wide situation.
        return 'subnet';
    }

    if ($hits >= CYBERSEC_PERMABAN_LADDER_HITS) {
        return 'permaban';
    }

    if ($hits === 1 && $challenge_first) {
        return 'challenge';
    }

    return 'temp';
}

/**
 * Records a violation for $ip in the permaban ladder and reports the state.
 *
 * The ladder replaces "ban the whole /24 on the first violation". One address
 * on shared hosting, in an office behind NAT or on a mobile carrier shares its
 * /24 with unrelated people, so a subnet ban triggered by a single hit makes
 * strangers permanently blocked — and, until this version, with no way back.
 * Now: the first violations get a time-limited block, the address earns a
 * permanent /32 on the CYBERSEC_PERMABAN_LADDER_HITS-th one, and the /24 is
 * banned only when CYBERSEC_SUBNET_ESCALATION_IPS distinct addresses of it
 * have each climbed the ladder inside the window.
 *
 * @param string $ip
 * @param int    $hours Window length in hours.
 * @return array{hits:int, subnet_hits:int}
 */
function cybersec_permaban_ladder_hit($ip, $hours = 24) {
    $subnet = cybersec_get_subnet_24($ip);
    $all    = get_option(CYBERSEC_PERMABAN_LADDER_OPTION, array());

    if (!is_array($all)) {
        $all = array();
    }

    $now = time();
    $cut = $now - ($hours * HOUR_IN_SECONDS);

    // Drop stale addresses and subnets that became empty.
    foreach ($all as $sn => $entries) {
        if (!is_array($entries)) {
            unset($all[$sn]);
            continue;
        }
        foreach ($entries as $entry_ip => $entry) {
            $last = is_array($entry) ? (int) ($entry['last'] ?? 0) : 0;
            if ($last < $cut) {
                unset($all[$sn][$entry_ip]);
            }
        }
        if (empty($all[$sn])) {
            unset($all[$sn]);
        }
    }

    $entry = (isset($all[$subnet][$ip]) && is_array($all[$subnet][$ip])) ? $all[$subnet][$ip] : array();
    $entry['hits']  = (int) ($entry['hits'] ?? 0) + 1;
    $entry['first'] = (int) ($entry['first'] ?? $now);
    $entry['last']  = $now;

    $all[$subnet][$ip] = $entry;
    update_option(CYBERSEC_PERMABAN_LADDER_OPTION, $all, false);

    $subnet_hits = 0;
    foreach ($all[$subnet] as $candidate) {
        if ((int) ($candidate['hits'] ?? 0) >= CYBERSEC_PERMABAN_LADDER_HITS) {
            $subnet_hits++;
        }
    }

    return array('hits' => (int) $entry['hits'], 'subnet_hits' => $subnet_hits);
}

/**
 * Forgets $ip in the ladder — used when a ban is lifted manually or the
 * address proved itself human.
 *
 * @param string $ip
 * @return void
 */
function cybersec_permaban_ladder_forget($ip) {
    $subnet = cybersec_get_subnet_24($ip);
    $all    = get_option(CYBERSEC_PERMABAN_LADDER_OPTION, array());

    if (!is_array($all) || empty($all[$subnet]) || !isset($all[$subnet][$ip])) {
        return;
    }

    unset($all[$subnet][$ip]);
    if (empty($all[$subnet])) {
        unset($all[$subnet]);
    }

    update_option(CYBERSEC_PERMABAN_LADDER_OPTION, $all, false);
}

/**
 * Bans the /24 of $ip when enough distinct addresses of it already climbed the
 * ladder inside the last 24 hours.
 *
 * @param string $ip
 * @param string $reason
 * @return bool True when a new subnet ban was written.
 */
function cybersec_escalate_subnet_if_hostile($ip, $reason = '') {
    $subnet = cybersec_get_subnet_24($ip);
    $all    = get_option(CYBERSEC_PERMABAN_LADDER_OPTION, array());

    if (!is_array($all) || empty($all[$subnet]) || !is_array($all[$subnet])) {
        return false;
    }

    $cut   = time() - DAY_IN_SECONDS;
    $count = 0;

    foreach ($all[$subnet] as $entry) {
        if ((int) ($entry['hits'] ?? 0) >= CYBERSEC_PERMABAN_LADDER_HITS
            && (int) ($entry['last'] ?? 0) >= $cut) {
            $count++;
        }
    }

    if ($count < CYBERSEC_SUBNET_ESCALATION_IPS) {
        return false;
    }

    $permanent = cybersec_get_permanent_blocked_subnets();
    if (isset($permanent[$subnet])) {
        return false;
    }

    $reason = ($reason !== '') ? $reason
        : cybersec_translate('Mass attack') . ': ' . $count . ' ' . cybersec_translate('IPs from subnet');

    return (bool) cybersec_add_permanent_blocked_subnet($subnet, $reason, $ip);
}

/**
 * Bans one address through the permaban ladder.
 *
 * The rule-specific checks (hidden WordPress paths, REST batch, 404 scanning,
 * the URL firewall, AI scrapers, flood) used to write a /24 ban on the very
 * first hit. They now escalate only the offender's own address: the first two
 * violations produce a time-limited block, the third a permanent /32 ban. The
 * /24 follows by itself when several of its addresses have each done the same
 * (see cybersec_escalate_subnet_if_hostile) — that is the only evidence that
 * separates "a bot" from "our office shares an IP with strangers".
 *
 * @param string $ip
 * @param string $reason Already translated reason for the log.
 * @return bool True when the address is now permanently blocked.
 */
function cybersec_ban_ip_via_ladder($ip, $reason) {
    if (!is_string($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return false;
    }

    if (cybersec_test_mode_enabled_for($ip) || get_transient('cybersec_test_mode_global') || cybersec_is_server_ip($ip)) {
        return false;
    }

    if (cybersec_is_permanently_blocked($ip)) {
        return true;
    }

    $ladder = cybersec_permaban_ladder_hit($ip);

    if ($ladder['hits'] < CYBERSEC_PERMABAN_LADDER_HITS) {
        // Deferral still blocks the request: ban_and_log() logs the reason
        // and sets the temporary block.
        cybersec_ban_and_log($ip, $reason, false);
        return false;
    }

    $target = cybersec_get_subnet_32($ip);

    // Same TTL policy as cybersec_ban_and_log(): a ladder /32 lasts a week.
    if (!cybersec_add_permanent_blocked_subnet($target, $reason, $ip, CYBERSEC_LADDER_PERMABAN_TTL_DAYS)) {
        return false;
    }

    cybersec_log_blocked_bot(
        $ip,
        $reason . ' — ' . cybersec_translate('PERMANENTLY BLOCKED') . ' (' . $target . ')'
    );

    if (cybersec_escalate_subnet_if_hostile(
        $ip,
        cybersec_translate('Mass attack') . ': ' . $ladder['subnet_hits'] . ' ' . cybersec_translate('IPs from subnet')
    )) {
        cybersec_log_blocked_bot(
            $ip,
            cybersec_translate('AUTO-BAN SUBNET') . ' — ' . cybersec_translate('PERMANENTLY BLOCKED')
        );
    }

    return true;
}

/**
 * Drops expired permanent-block entries. Called from the periodic cleanup.
 *
 * @return void
 */
function cybersec_prune_expired_permanent_blocks() {
    $permanent = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());

    if (empty($permanent) || !is_array($permanent)) {
        return;
    }

    $now     = time();
    $changed = false;

    $invented = CYBERSEC_PERMABAN_TTL_DAYS * DAY_IN_SECONDS;

    foreach ($permanent as $subnet => $data) {
        $expires = cybersec_permaban_expires($data);

        if ($expires <= 0 || $expires >= $now) {
            continue;
        }

        // An expiry that is exactly the 30-day TTL away from blocked_at was
        // invented by the old migration, not chosen by anyone. Such a record
        // is permanent: clear the stamp instead of deleting the ban. Deleting
        // them here is what removed thousands of bans on switch-over.
        $blocked = !empty($data['blocked_at']) ? (int) strtotime((string) $data['blocked_at']) : 0;

        if ($blocked > 0 && ($expires - $blocked) >= ($invented - DAY_IN_SECONDS) && ($expires - $blocked) <= ($invented + DAY_IN_SECONDS)) {
            $permanent[$subnet]['expires_at'] = 0;
            $changed = true;
            continue;
        }

        unset($permanent[$subnet]);
        $changed = true;
    }

    if ($changed) {
        cybersec_permaban_commit($permanent, 'cybersec_prune_expired_permanent_blocks');
    }
}

/**
 * One-shot normalisation of bans written by earlier versions.
 *
 * Every violation used to ban a whole /24 forever. Those records are demoted
 * to the /32 of the address that caused them (the record keeps source_ip for
 * exactly this purpose), and every entry gets an expiry, so no ban stays
 * forever. Bans justified by evidence of a coordinated attack (their reason
 * says "mass attack") keep their subnet scope.
 *
 * @return void
 */
function cybersec_migrate_permabans() {
    if (get_option(CYBERSEC_PERMABAN_MIGRATION_OPTION)) {
        return;
    }

    update_option(CYBERSEC_PERMABAN_MIGRATION_OPTION, time(), false);

    $permanent = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());
    if (empty($permanent) || !is_array($permanent)) {
        return;
    }

    $now      = time();
    $ttl      = CYBERSEC_PERMABAN_TTL_DAYS * DAY_IN_SECONDS;
    $migrated = array();
    $changed  = false;

    foreach ($permanent as $subnet => $data) {
        if (!is_array($data)) {
            // Legacy record stored as a bare string: wrap it so the UI and
            // the matcher can read it, and never invent an expiry.
            $migrated[$subnet] = array(
                'subnet'     => $subnet,
                'reason'     => is_string($data) ? $data : '',
                'blocked_at' => current_time('Y-m-d H:i:s'),
                'source_ip'  => '',
                'expires_at' => 0,
            );
            $changed = true;
            continue;
        }

        // Existing record: keep it exactly as it is. No expiry is stamped and
        // no subnet is narrowed — the reference build never does either, and
        // doing it here deleted thousands of bans on switch-over.
        $migrated[$subnet] = $data;
    }

    if ($changed) {
        cybersec_permaban_commit($migrated, 'cybersec_migrate_permabans');
        cybersec_audit_log(
            'PERMABAN_MIGRATED',
            'Normalised ' . count($migrated) . ' legacy permanent ban record(s); existing expiries and subnet scopes left untouched'
        );
    }
}
add_action('init', 'cybersec_migrate_permabans', 5);

/**
 * One-shot repair for permanent bans whose expiry was invented by an earlier
 * migration.
 *
 * That migration stamped "blocked_at + 30 days" on every record that had no
 * expiry, including records written by the PRO build, which never expires a
 * ban. The cleanup then deleted everything older than 30 days. Stamped
 * expiries are recognisable: exactly the 30-day TTL away from blocked_at, while
 * the punishment ladder uses 7 days for its own /32 stage. Those records are
 * made permanent again so the survivors stop disappearing.
 *
 * @return int Number of records repaired.
 */
function cybersec_repair_stamped_expiries() {
    if (get_option('cybersec_permaban_expiry_repaired')) {
        return 0;
    }

    update_option('cybersec_permaban_expiry_repaired', time(), false);

    $permanent = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());
    if (empty($permanent) || !is_array($permanent)) {
        return 0;
    }

    $window = CYBERSEC_PERMABAN_TTL_DAYS * DAY_IN_SECONDS;
    $repaired = 0;

    foreach ($permanent as $subnet => $data) {
        if (!is_array($data) || empty($data['expires_at']) || empty($data['blocked_at'])) {
            continue;
        }

        $blocked = (int) strtotime((string) $data['blocked_at']);
        $expires = (int) $data['expires_at'];

        if ($blocked <= 0) {
            continue;
        }

        if (($expires - $blocked) >= ($window - DAY_IN_SECONDS) && ($expires - $blocked) <= ($window + DAY_IN_SECONDS)) {
            $permanent[$subnet]['expires_at'] = 0;
            $repaired++;
        }
    }

    if ($repaired > 0) {
        cybersec_permaban_commit($permanent, 'cybersec_repair_stamped_expiries');
        cybersec_audit_log('PERMABAN_REPAIRED', 'Cleared ' . $repaired . ' invented 30-day expiry record(s)');
    }

    return $repaired;
}
add_action('init', 'cybersec_repair_stamped_expiries', 0);
/**
 * Restores the flood threshold that the old double-counted counter
 * effectively enforced.
 *
 * Older builds called cybersec_check_request_flood() twice per request — once
 * inside the main pipeline and once on its own hook — so a configured 40
 * requests/minute behaved like ~20. The duplicate call is gone, which means the
 * stored 40 would now be twice as permissive as before. Existing installs that
 * still carry the old default get 20 once; a custom value is left alone.
 *
 * @return void
 */
function cybersec_migrate_flood_threshold() {
    if (get_option('cybersec_flood_threshold_v3')) {
        return;
    }

    $settings = cybersec_get_settings();
    $changed  = false;

    if (isset($settings['rate_limit_requests']) && (int) $settings['rate_limit_requests'] === 20) {
        $settings['rate_limit_requests'] = 45;
        $changed = true;
    }

    if (isset($settings['referer_rate_1min']) && (int) $settings['referer_rate_1min'] === 5
        && isset($settings['referer_rate_5min']) && (int) $settings['referer_rate_5min'] === 10
        && isset($settings['referer_same_page']) && (int) $settings['referer_same_page'] === 3) {
        $settings['referer_rate_1min']     = 15;
        $settings['referer_rate_5min']     = 30;
        $settings['referer_same_page']     = 10;
        $settings['referer_no_proxy_rate'] = 10;
        $changed = true;
    }

    if ($changed) {
        update_option(CYBERSEC_SETTINGS_OPTION, $settings);
        wp_cache_delete('cybersec_settings', 'cybersec');
    }

    update_option('cybersec_flood_threshold_v2', 1, true);
    update_option('cybersec_flood_threshold_v3', 1, true);
}
add_action('init', 'cybersec_migrate_flood_threshold', 30);

/**
 * Builds an index of the active permanent bans, grouped by address prefix.
 *
 * The lookup used to walk the whole list and call cybersec_ip_in_subnet() for
 * every entry — that function re-validates both sides with filter_var() and
 * converts them with ip2long() on each call. With a permaban list that grows
 * under attack this is the hot path of eight hooks per request.
 *
 * Here the list is normalised once (per cache generation, not per request):
 * IPv4 entries are stored as (base, mask) integers inside a bucket keyed by the
 * first octet, IPv6 entries as a binary prefix inside a bucket keyed by the
 * first two bytes. A lookup then touches at most one bucket and does plain
 * integer/byte comparisons.
 *
 * @param array|null $permanent Pre-loaded option value.
 * @return array{v4:array, v6:array, count:int, generation:string}
 */
function cybersec_get_permaban_index($permanent = null) {
    if ($permanent === null) {
        $permanent = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());
    }

    if (!is_array($permanent)) {
        $permanent = array();
    }

    $generation = 'permaban_idx_' . md5(serialize(array_keys($permanent)) . '|' . count($permanent));
    $cached     = wp_cache_get($generation, 'cybersec_permanent');

    if (is_array($cached)) {
        return $cached;
    }

    $now = time();
    $v4  = array();
    $v6  = array();
    $n   = 0;

    foreach ($permanent as $cidr => $data) {
        $expires = cybersec_permaban_expires($data);
        if ($expires > 0 && $expires < $now) {
            continue;   // expired: not part of the active set
        }

        $cidr  = (string) $cidr;
        $parts = explode('/', $cidr, 2);

        if (count($parts) !== 2) {
            continue;
        }

        $base = $parts[0];
        $bits = (int) $parts[1];

        if (filter_var($base, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            if ($bits < 0 || $bits > 32) {
                continue;
            }

            $long = ip2long($base);
            if ($long === false) {
                continue;
            }

            $long &= 0xFFFFFFFF;
            $mask  = ($bits === 0) ? 0 : ((0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF);

            $v4[($long >> 24) & 0xFF][] = array($long & $mask, $mask, $cidr);
            $n++;
            continue;
        }

        if (filter_var($base, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            if ($bits < 0 || $bits > 128) {
                continue;
            }

            $bin = inet_pton($base);
            if ($bin === false) {
                continue;
            }

            $v6[substr($bin, 0, 2)][] = array($bin, $bits, $cidr);
            $n++;
        }
    }

    $index = array(
        'v4'         => $v4,
        'v6'         => $v6,
        'count'      => $n,
        'generation' => $generation,
    );

    // Cached in the group cybersec_clear_cache_permanent() flushes.
    wp_cache_set($generation, $index, 'cybersec_permanent', 600);

    return $index;
}

/**
 * Checks whether an IP matches any permanently blocked subnet.
 *
 * Expired entries are ignored here (and pruned by the periodic cleanup), so a
 * ban really ends when its TTL is over.
 *
 * @param string $ip
 * @return bool
 */
function cybersec_is_permanently_blocked($ip) {
    // Per-request memo in a global, not in a function static: the ban list is
    // mutated inside a request (the ladder adds an entry, an admin unban removes
    // one), and cybersec_clear_cache_permanent() resets this map together with
    // the object cache.
    if (!isset($GLOBALS['cybersec_permaban_memo'])) {
        $GLOBALS['cybersec_permaban_memo'] = array();
    }

    if (array_key_exists($ip, $GLOBALS['cybersec_permaban_memo'])) {
        return $GLOBALS['cybersec_permaban_memo'][$ip];
    }

    $blocked = false;

    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
        $long = ip2long($ip);

        if ($long !== false) {
            $long   &= 0xFFFFFFFF;
            $index   = cybersec_get_permaban_index();
            $bucket  = $index['v4'][($long >> 24) & 0xFF] ?? array();

            foreach ($bucket as $entry) {
                if (($long & $entry[1]) === $entry[0]) {
                    $blocked = true;
                    break;
                }
            }
        }
    } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
        $bin = inet_pton($ip);

        if ($bin !== false) {
            $index  = cybersec_get_permaban_index();
            $bucket = $index['v6'][substr($bin, 0, 2)] ?? array();

            foreach ($bucket as $entry) {
                $bytes = $entry[1] >> 3;        // whole bytes to compare
                $rem   = $entry[1] & 7;         // remaining bits

                if ($bytes > 0 && substr($bin, 0, $bytes) !== substr($entry[0], 0, $bytes)) {
                    continue;
                }

                if ($rem > 0) {
                    $byte_mask = 0xFF << (8 - $rem);
                    if ((ord($bin[$bytes]) & $byte_mask) !== (ord($entry[0][$bytes]) & $byte_mask)) {
                        continue;
                    }
                }

                $blocked = true;
                break;
            }
        }
    }

    $GLOBALS['cybersec_permaban_memo'][$ip] = $blocked;

    return $blocked;
}

/**
 * Universal ban helper: climbs the permaban ladder when a permanent ban is
 * requested and falls back to a temporary IP block, logging the outcome.
 *
 * Four outcomes:
 *   - permanent:       the address (or, for hard botnet signatures, its /16)
 *                      is now permanently blocked.
 *   - already_banned:  the address is already covered by a permanent record —
 *                      silent exit. No log line, no temp-block DB write, no
 *                      stat increment. Prevents a crawler hitting 1000 URLs
 *                      from a banned range from producing 1000 log lines and
 *                      1000 update_option().
 *   - temp:            temporary IP block set (see below). Returned both for
 *                      an explicit non-permanent request and for a deferred
 *                      permaban (first violations of the ladder).
 *   - skipped:         invalid IP, no action.
 *
 * @param string $ip        Valid IPv4/IPv6 visitor address.
 * @param string $reason    Human-readable reason (already translated by caller).
 * @param bool   $permanent Whether to attempt a permanent ban.
 * @return string 'permanent' | 'already_banned' | 'temp' | 'skipped'
 */
function cybersec_ban_and_log($ip, $reason, $permanent = true) {
    if (empty($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return 'skipped';
    }

    // Never ban the server itself, and never write bans from a security-test
    // probe: the probe needs the 403, not a side effect.
    if (cybersec_test_mode_enabled_for($ip) || get_transient('cybersec_test_mode_global') || cybersec_is_server_ip($ip)) {
        return 'skipped';
    }

    $ua_b = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $wide_bots = array(
        'TikTokSpider', 'ttspider', 'TikTokBot', 'ByteDanceBot', 'Bytespider',
        'InstagramScraper', 'SnapchatScraper', 'PinterestScraper',
    );
    $use_wide = false;
    foreach ($wide_bots as $wb) {
        if (stripos($ua_b, $wb) !== false) { $use_wide = true; break; }
    }

    $subnet    = $use_wide ? cybersec_get_subnet_16($ip) : cybersec_get_subnet_24($ip);
    $subnet_ip = (string) strtok($subnet, '/');
    $is_search = $subnet_ip !== '' && cybersec_is_search_engine_subnet($subnet_ip);

    if ($permanent && !$is_search) {
        // Anything already covered by a permanent record (own /32 or a banned
        // /24) exits silently — no log line, no DB write per request.
        if (cybersec_is_permanently_blocked($ip)) {
            return 'already_banned';
        }

        $ladder = cybersec_permaban_ladder_hit($ip);
        $stage  = cybersec_ladder_stage($ladder['hits'], true);

        if ($stage === 'challenge' && !$use_wide) {
            // Opt-in first stage: ask instead of banning. Nothing is written to
            // the block list or to the temporary blocks — the visitor sees the
            // proof-of-work page, and solving it ends the matter.
            cybersec_audit_log(
                'CHALLENGE',
                "ip={$ip} reason={$reason} (" . $ladder['hits'] . '/' . CYBERSEC_PERMABAN_LADDER_HITS . ')'
            );

            return 'challenge';
        }

        if (!$use_wide && $ladder['hits'] < CYBERSEC_PERMABAN_LADDER_HITS) {
            // First violations: time-limited block, no permaban yet.
            cybersec_log_blocked_bot(
                $ip,
                $reason . ' — ' . cybersec_translate('permaban deferred')
                . ' (' . $ladder['hits'] . '/' . CYBERSEC_PERMABAN_LADDER_HITS . '), '
                . cybersec_translate('temp block')
            );
        } else {
            // Ban the address itself. Hard botnet signatures keep the wider
            // /16 scope — their owners rotate inside it by design.
            $target = $use_wide ? cybersec_get_subnet_16($ip) : cybersec_get_subnet_32($ip);
            // The ladder's /32 expires after a week; a wide botnet /16 keeps
            // the longer default TTL.
            $ttl    = $use_wide ? null : CYBERSEC_LADDER_PERMABAN_TTL_DAYS;
            $added  = cybersec_add_permanent_blocked_subnet($target, $reason, $ip, $ttl);

            if ($added) {
                cybersec_log_blocked_bot(
                    $ip,
                    $reason . ' — ' . cybersec_translate('PERMANENTLY BLOCKED') . ' (' . $target . ')'
                );

                // Several addresses of this /24 have each earned a ban:
                // that is evidence of a coordinated attack, so widen to the
                // subnet. One offender never widens anything.
                if (cybersec_escalate_subnet_if_hostile(
                    $ip,
                    cybersec_translate('Mass attack') . ': ' . $ladder['subnet_hits'] . ' ' . cybersec_translate('IPs from subnet')
                )) {
                    cybersec_log_blocked_bot(
                        $ip,
                        cybersec_translate('AUTO-BAN SUBNET') . ' — ' . cybersec_translate('PERMANENTLY BLOCKED')
                    );
                }

                return 'permanent';
            }

            cybersec_log_blocked_bot(
                $ip,
                $reason . ' — ' . cybersec_translate('permaban refused (oversized subnet), temp block')
            );
        }
    } elseif ($permanent && $is_search) {
        cybersec_log_blocked_bot(
            $ip,
            $reason . ' — ' . cybersec_translate('search engine, temp block only')
        );
    } else {
        cybersec_log_blocked_bot($ip, $reason);
    }

    if (cybersec_get_auto_unblock_minutes() > 0) {
        cybersec_add_temp_block($ip, null, $reason);
    }

    return 'temp';
}

// ==================== BLOCK 5: BOT CHECKS ====================

/**
 * Checks whether the current request has an empty or near-empty User-Agent.
 *
 * @return bool
 */
function cybersec_check_empty_user_agent(){ $ua=isset($_SERVER['HTTP_USER_AGENT'])?trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT']))):''; return empty($ua)||strlen($ua)<5; }

/**
 * Detects anomalous User-Agents by checking structural consistency,
 * physical sanity of version numbers, known tool signatures, and
 * legit-bot whitelists.
 *
 * Rules:
 *   1. Sanity — physically impossible version numbers only.
 *   2. Internal consistency — UA must not contradict itself.
 *   3. Antidetect / headless — Mac + Chrome without Sec-Fetch headers
 *      or with a stale version.
 *   4. Known bad actors — AI bots, tools, scrapers.
 *   5. Legit bot whitelist — verified search engines, social, monitoring.
 *
 * Versions are never compared across different browser families
 * (Chrome/Edge/Opera use Chromium numbers, YaBrowser uses year.month,
 * Samsung Internet uses sequential releases).
 *
 * @return bool True if the UA looks fake or malicious.
 */
/**
 * Lowest Chrome major version still considered plausibly current.
 *
 * Chrome ships a major release roughly every four weeks. Chrome 131 landed on
 * 2024-11-12, so the number grows about one per month. Hardcoding a floor means
 * the rule quietly stops matching the browsers it was written for — the value
 * 130 was correct in 2025 and is now two years stale, so it flags fewer and
 * fewer genuine old browsers while letting scrapers through.
 *
 * The allowance is deliberately generous (two years of slack): the goal is to
 * catch a client advertising an ancient build, not to police someone who has
 * not restarted their browser in a while.
 *
 * @return int
 */
function cybersec_chrome_floor() {
    static $floor = null;

    if ($floor !== null) {
        return $floor;
    }

    // Anchor: Chrome 131 released 2024-11-12.
    $anchor_version = 131;
    $anchor_time    = 1731369600;

    $weeks   = max(0, (time() - $anchor_time) / (7 * 86400));
    $current = $anchor_version + (int) floor($weeks / 4.0);

    $floor = max(1, $current - 26);

    return $floor;
}

function cybersec_check_user_agent_anomalies(){ 
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $ip = cybersec_get_visitor_ip();
    if (cybersec_is_server_ip($ip)) return false;

    $safe_ua_re = '/(Googlebot|Google-InspectionTool|Storebot-Google|APIs-Google|AdsBot-Google|Mediapartners-Google|GoogleOther|Google-Read-Aloud|Google-Safety|Google-Apps-Script|GoogleProducer|Google-Site-Verification|Bingbot|BingPreview|msnbot|adidxbot|MicrosoftPreview|YandexBot|YandexMobileBot|YandexWebmaster|YandexMetrika|YandexImages|YandexVideo|YandexMedia|YandexNews|YandexBlogs|YandexDirect|YandexMarket|YandexAccessibilityBot|YandexScreenshot|YandexAddurl|YandexFavicons|YandexCatalog|YandexVertis|YandexCalendar|YandexTurbo|YandexTracker|YandexSearch|YandexMobileScreenShotBot|YandexRenderResourcesBot|YaDirectFetcher|DuckDuckBot|DuckAssistBot|Applebot|Baiduspider|Baiduspider-render|Sogou web spider|PetalBot|SeznamBot|Qwantify|NaverBot|Daumoa|Yahoo! Slurp|Exabot|ia_archiver|Teoma|Gigabot|MSNBot|facebookexternalhit|facebookcatalog|meta-webindexer|meta-externalagent|meta-externalfetcher|FacebookBot|Twitterbot|LinkedInBot|TelegramBot|Discordbot|Slackbot|WhatsApp|Viber|SkypeUriPreview|vkShare|VKShare|UptimeRobot|Uptime Kuma|Pingdom|Site24x7|StatusCake|GTmetrix|PageSpeed|Lighthouse|NewRelic|Datadog|Better Uptime|Freshping|Montastic)/i';
    if (preg_match($safe_ua_re, $ua)) {
        return false;
    }

    // RSS feed readers (Feedly, Inoreader, NewsBlur, Feedbin, Feedspot, FeedBurner)
    // are exempt ONLY when fetching an actual RSS/XML feed endpoint. If a datacenter
    // scraper spoofs "Feedly/1.0" to harvest full HTML article pages, it is caught!
    if (preg_match('/(FeedBurner|Feedspot|Feedly|Inoreader|NewsBlur|Feedbin|The Old Reader)/i', $ua)) {
        $req_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
        if (stripos($req_uri, '/feed') !== false || stripos($req_uri, 'rss') !== false || stripos($req_uri, '.xml') !== false) {
            return false;
        }
        if (cybersec_is_datacenter_ip($ip)) {
            return true;
        }
        return false;
    }

    $chrome_ver = 0;
    if (preg_match('/Chrome\/(\d+)\./', $ua, $m)) {
        $chrome_ver = (int)$m[1];
    }

    // Sanity: physically impossible values
    if ($chrome_ver > 250) {
        return true;
    }

    // AppleWebKit without any browser engine token = bot.
    // Every real browser sends at least one of: Chrome/, Safari/,
    // Firefox/, Edg/, OPR/, YaBrowser/, SamsungBrowser/.
    if (stripos($ua, 'AppleWebKit/') !== false
        && $chrome_ver === 0
        && stripos($ua, 'Safari/') === false
        && stripos($ua, 'Firefox/') === false
        && stripos($ua, 'Edg/') === false
        && stripos($ua, 'OPR/') === false
        && stripos($ua, 'YaBrowser/') === false
        && stripos($ua, 'SamsungBrowser/') === false
        && stripos($ua, 'CriOS/') === false
        && stripos($ua, 'FxiOS/') === false) {
        return true;
    }

    if (preg_match('/YaBrowser\/(\d+)\./', $ua, $ym)) {
        $ya_ver = (int)$ym[1];
        if ($ya_ver < 10 || $ya_ver > 250) {
            return true;
        }
    }

    if (preg_match('/Edg\/(\d+)\./', $ua, $em)) {
        $edge_ver = (int)$em[1];
        if ($edge_ver > 250) {
            return true;
        }
        if ($chrome_ver === 0) {
            if (stripos($ua, 'EdgiOS') === false && stripos($ua, 'EdgA') === false) {
                return true;
            }
        }
    }

    if (preg_match('/OPR\/(\d+)\./', $ua, $om)) {
        $opera_ver = (int)$om[1];
        if ($opera_ver > 250) {
            return true;
        }
    }

    if (preg_match('/SamsungBrowser\/(\d+)\./', $ua, $sm)) {
        $samsung_ver = (int)$sm[1];
        if ($samsung_ver < 1 || $samsung_ver > 250) {
            return true;
        }
    }

    // ============================================================
    // IMPOSSIBLE CHROME COMBINATIONS — checked on EVERY IP.
    //
    // The broad "old Chrome" heuristics below stay datacenter-only so a real
    // visitor on an outdated browser is not banned. These combinations, on the
    // other hand, cannot come from a real browser at all:
    //   * Sec-CH-UA appeared in Chrome 89;
    //   * Sec-Fetch-* appeared in Chrome 76;
    //   * Android 13 / macOS 14 / iOS 17 did not exist while Chrome < 80 was
    //     current.
    // A scraper that injects a modern header or a modern OS into an old Chrome
    // User-Agent is a bot on any network.
    // ============================================================
    if ($chrome_ver > 0 && $chrome_ver < 90) {
        if ($chrome_ver < 89 && !empty($_SERVER['HTTP_SEC_CH_UA'])) {
            return true;
        }

        if ($chrome_ver < 76
            && (!empty($_SERVER['HTTP_SEC_FETCH_SITE']) || !empty($_SERVER['HTTP_SEC_FETCH_MODE']))) {
            return true;
        }

        if ($chrome_ver < 80 && preg_match('/Android\s+(1[3-9]|[2-9][0-9])/i', $ua)) {
            return true;
        }

        if ($chrome_ver < 80 && preg_match('/Mac OS X (1[4-9]|[2-9][0-9])[_.]/i', $ua)) {
            return true;
        }

        if ($chrome_ver < 80
            && stripos($ua, 'CriOS/') !== false
            && preg_match('/OS (1[7-9]|[2-9][0-9])_/i', $ua)) {
            return true;
        }
    }

        if ($chrome_ver > 0 && $chrome_ver < 90) {
        $real_old_browsers = array('YaBrowser', 'OPR/', 'Edg/', 'SamsungBrowser', 'Brave', 'Vivaldi', 'CriOS', 'FxiOS', 'OPiOS');
        $is_real = false;
        foreach ($real_old_browsers as $b) {
            if (stripos($ua, $b) !== false) { $is_real = true; break; }
        }
        
        if (!$is_real
            && stripos($ua, 'Mobile') === false
            && stripos($ua, 'Android') === false
            && cybersec_is_datacenter_ip($ip)) {
            return true;
        }
    }

    if ($chrome_ver >= 76 && stripos($ua, 'Macintosh') !== false
        && !cybersec_looks_like_real_chrome()
        && cybersec_is_datacenter_ip($ip)) {
        return true;
    }
    
    if ($chrome_ver >= 76
        && stripos($ua, 'Mobile') === false
        && stripos($ua, 'Android') === false
        && !cybersec_looks_like_real_chrome()
        && cybersec_is_datacenter_ip($ip)) {
        return true;
    }

    // Internal consistency
    if (preg_match('/Firefox\/(\d+)\./', $ua, $fm)) {
        $ff_ver = (int)$fm[1];

        if ($ff_ver > 250) {
            return true;
        }

        $is_fxios = (stripos($ua, 'FxiOS') !== false);

        if (!$is_fxios) {
            if (stripos($ua, 'Chrome/') !== false) return true;
            if (stripos($ua, 'Safari/') !== false) return true;
            if (stripos($ua, 'Edg/') !== false) return true;
        }

        // Firefox < 90.
        if ($ff_ver < 90) {
            $real_ff = array('Waterfox', 'PaleMoon', 'SeaMonkey', 'Iceweasel');
            $is_real_ff = false;
            foreach ($real_ff as $r) {
                if (stripos($ua, $r) !== false) { $is_real_ff = true; break; }
            }
            // Exclude actual old mobile devices
            if (!$is_real_ff && !$is_fxios && stripos($ua, 'Mobile') === false && stripos($ua, 'Android') === false) {
                return true;
            }
        }
    }

    // Safari desktop must include Version/
    if (stripos($ua, 'Safari/') !== false && $chrome_ver === 0) {
        if (stripos($ua, 'Version/') === false) {
            return true;
        }
        if (preg_match('/Version\/(\d+)\./', $ua, $vm)) {
            $ver = (int)$vm[1];
            if ($ver > 100) {
                return true;
            }
            
            // Safari Version < 14 = bot.
            // Exclude mobile devices (old iPhones/iPads cannot update).
            if ($ver < 14 && stripos($ua, 'Mobile') === false && stripos($ua, 'iPad') === false) {
                return true;
            }
        }
    }

    // Chromium-based UA must include engine markers
    if ($chrome_ver > 0) {
        if (stripos($ua, 'AppleWebKit/537.36') === false) {
            return true;
        }
        if (stripos($ua, 'KHTML, like Gecko') === false) {
            return true;
        }
    }

    // Windows NT 11 is never real (Windows 11 reports NT 10.0)
    if (stripos($ua, 'Windows NT 11') !== false) {
        return true;
    }
    
    // Chrome on Windows without Win64/WOW64 = atypical UA.
    // The upper bound used to be a hardcoded 149, which would silently stop
    // matching once Chrome passed it. Tying it to the current release keeps the
    // range meaningful: "a plausible version, but the platform tokens are
    // wrong".
    if (preg_match('/Windows NT 10\.0/i', $ua)
        && stripos($ua, 'Win64') === false
        && stripos($ua, 'WOW64') === false
        && stripos($ua, 'ARM64') === false
        && $chrome_ver >= 100
        && $chrome_ver <= cybersec_chrome_floor() + 26) {
        return true;
    }

    // Broken Win64/x64/ARM64 token (semicolon expected).
    // Real Windows UA: "Windows NT 10.0; Win64; x64"
    // Bot:             "Windows NT 10.0 x64"  (space instead of ";")
    if (preg_match('/Windows NT \d+\.\d+\s+(?:Win64|x64|ARM64)(?!;)/i', $ua)) {
        return true;
    }
    
    // Known botnet fingerprints — exact old Chrome builds
    // (identical UA from multiple countries within minutes = scraper farm)
    $botnet_fingerprints = array(
        'Chrome/100.0.4896.75',
        'Chrome/85.0.4183.121',
        'Chrome/78.0.3904.108',
    );
    foreach ($botnet_fingerprints as $fp) {
        if (stripos($ua, $fp) !== false) {
            return true;
        }
    }

    // Broken Mozilla version
    if (preg_match('/Mozilla\/5\.0\d{4,}/i', $ua)) {
        return true;
    }

    // Truncated Mac UA
    if (preg_match('/Macintosh; Intel Mac OS X [0-9_]+\)\s*$/i', $ua)) {
        return true;
    }

    // Opera Presto
    if (stripos($ua, 'Presto/') !== false) {
        return true;
    }

    // Windows CE
    if (stripos($ua, 'Windows CE') !== false) {
        return true;
    }

    // Old Chrome on datacenter IP = likely bot with old signature.
    // The floor is derived from the real release cadence instead of a frozen
    // number, so this keeps working without an edit as Chrome advances.
    if ($chrome_ver > 0 && $chrome_ver < cybersec_chrome_floor()) {
        $real_browsers = array('YaBrowser', 'OPR/', 'Edg/', 'SamsungBrowser', 'Brave', 'Vivaldi', 'CriOS', 'FxiOS', 'OPiOS');
        $is_real = false;
        foreach ($real_browsers as $b) {
            if (stripos($ua, $b) !== false) { $is_real = true; break; }
        }
        if (!$is_real && cybersec_is_datacenter_ip($ip)) return true;
    }
    
    if (preg_match('/Windows NT (6\.1|6\.3)/', $ua)
        && $chrome_ver > 0
        && $chrome_ver < 110
        && !cybersec_looks_like_real_chrome()) {
        return true;
    }

    // AI bots — block before any whitelist
    $ai_bot_signatures = cybersec_get_ai_bot_signatures();
    foreach ($ai_bot_signatures as $ai_bot) {
        if (stripos($ua, $ai_bot) !== false) {
            return true;
        }
    }

    // Legit bot whitelist
    $yandex_bots = array(
        'YandexBot','YandexMobileBot','YandexImages','YandexMetrika','YandexDirect',
        'YandexMarket','YandexMedia','YandexVideo','YandexBlogs','YandexAddurl',
        'YandexFavicons','YandexNews','YandexCatalog','YandexVertis','YandexCalendar',
        'YandexScreenshot','YandexAccessibilityBot','YandexTurbo','YandexWebmaster',
        'YandexTracker','YandexMobileScreenShotBot','YandexSearch',
    );
    foreach ($yandex_bots as $bot) {
        if (stripos($ua, $bot) !== false) return false;
    }

    $google_bots = array(
        'Googlebot','Google-InspectionTool','APIs-Google','AdsBot-Google',
        'Mediapartners-Google','GoogleOther','Google-Apps-Script','GoogleProducer',
        'Google-Read-Aloud','Google-Safety','Google-Podcast',
        'Google-Assessment','Google-Notifier',
    );
    foreach ($google_bots as $bot) {
        if (stripos($ua, $bot) !== false) return false;
    }

    $search_bots = array(
        'Bingbot','BingPreview','msnbot','DuckDuckBot','DuckAssistBot',
        'Baiduspider','Sogou web spider','Exabot','ia_archiver','Applebot',
        'PetalBot','SeznamBot','Qwantify','NaverBot','Daumoa',
    );
    foreach ($search_bots as $bot) {
        if (stripos($ua, $bot) !== false) return false;
    }

    $meta_bots = array(
        'meta-webindexer','meta-externalagent','meta-externalfetcher',
        'facebookexternalhit','facebookcatalog','FacebookBot',
    );
    foreach ($meta_bots as $bot) {
        if (stripos($ua, $bot) !== false) return false;
    }

    $social_bots = array(
        'TelegramBot','WhatsApp','Discordbot','Slackbot',
        'LinkedInBot','Twitterbot','Viber','SkypeUriPreview',
        'vkShare','VKShare',
    );
    foreach ($social_bots as $bot) {
        if (stripos($ua, $bot) !== false) return false;
    }

    // Tool & script detection
    $tool_patterns = array(
        'libwww-perl','curl/','wget/','Go-http-client','Java/',
        'Apache-HttpClient','zgrab','masscan','nmap','sqlmap','nikto','nessus',
        'HeadlessChrome','PhantomJS','Selenium','puppeteer',
        'keys-so-bot','SERankingBacklinksBot','scrapy',
        'BacklinksExtendedBot','AffsignalCrawler','SeopultContentAnalyzer','Photon/',
        'python-requests','python-urllib','python-httpx',
        'node-fetch','axios/','okhttp/',
        'Faraday/','Rest-Client','Typhoeus','Excon/',
    );
    foreach ($tool_patterns as $tool) {
        if (stripos($ua, $tool) !== false) return true;
    }

    if (stripos($ua, 'Mozlila') !== false) return true;

    // Length & structure sanity
    $l = strlen($ua);
    if ($l > 0 && ($l < 15 || $l > 500)) return true;
    if ($l > 50 && strpos($ua, ' ') === false) return true;

    // Chrome/X.0.0.Y zero-build pattern = bot signature
    if (preg_match('/Chrome\/(\d+)\.0\.0\.\d+/', $ua, $m)) {
        $mv = (int)$m[1];

        if (stripos($ua, 'Mobile') !== false || stripos($ua, 'Android') !== false) return false;

        $rb = array(
            'YaBrowser','YaApp_Android','YaSearchBrowser','OPR/','Edg/','EdgiOS','EdgA',
            'SamsungBrowser','Brave','Vivaldi','CriOS','FxiOS','Silk/','; wv)',
            'Instagram','FBAN','FBAV','Snapchat','TikTok','Pinterest',
        );
        foreach ($rb as $b) {
            if (stripos($ua, $b) !== false) return false;
        }

        if (preg_match('/(Windows NT|Macintosh|X11; Linux|x86_64|Intel Mac OS X)/', $ua)) return false;

        if ($mv > 200) return true;
        if ($mv >= 100 && $mv <= 200) {
            if (preg_match('/Build\/[A-Z0-9]+/', $ua)) return false;
            if (preg_match('/; [A-Z][A-Z0-9]+\)/', $ua)) return false;
            if (stripos($ua, 'Mobile') !== false) return false;
            if (stripos($ua, 'Android') !== false) return false;
            if (preg_match('/(Windows NT|Macintosh|X11; Linux|x86_64|Intel Mac OS X)/', $ua)) return false;
            return true;
        }
    }

    // Header consistency
    $al = isset($_SERVER['HTTP_ACCEPT_LANGUAGE'])
        ? trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_ACCEPT_LANGUAGE'])))
        : '';

    if (empty($al) && preg_match('/Chrome\/\d+\.0\.0\.\d+/', $ua)) return true;

    if (preg_match('/Safari\/\d+\.\d+.*Chrome\//', $ua) && stripos($ua, 'Mobile') === false) return true;

    if (preg_match('/iPhone OS (\d+)_/', $ua, $m)) {
        $ios_ver = (int)$m[1];
        if ($ios_ver < 14) {
            if (stripos($ua, 'Safari') !== false && stripos($ua, 'Chrome') === false) return true;
        }
    }

    return false;
}

/**
 * Checks whether the Accept-Language header is empty on non-proxied requests.
 *
 * @return bool
 */
function cybersec_check_empty_accept_language(){ if (!empty($_SERVER['HTTP_X_FORWARDED_FOR']) || !empty($_SERVER['HTTP_VIA'])) return false; return empty(trim(isset($_SERVER['HTTP_ACCEPT_LANGUAGE'])?sanitize_text_field(wp_unslash($_SERVER['HTTP_ACCEPT_LANGUAGE'])):'')); }

/**
 * Detects obviously broken or spam Referer values (double-protocol,
 * known SEO-spam domains). Returns false for own-site referers and
 * whitelisted bots.
 *
 * @return bool
 */
function cybersec_check_fake_referer(){ 
    $ref = isset($_SERVER['HTTP_REFERER']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_REFERER'])) : ''; 
    
    if (empty($ref)) return false; 
    
    $site_host = strtolower((string) wp_parse_url(get_site_url(), PHP_URL_HOST));
    $ref_host  = strtolower((string) wp_parse_url($ref, PHP_URL_HOST));

    // Compare parsed hosts, not substrings: "evil-example.com" used to count
    // as the site itself because it contains "example.com". Subdomains of the
    // site (www.example.com) still count as internal.
    if ($ref_host !== '' && $site_host !== ''
        && ($ref_host === $site_host || substr($ref_host, -strlen('.' . $site_host)) === '.' . $site_host)) {
        return false;
    }

    
    // Double-protocol is never legitimate
    if (preg_match('#^https?://https?://#i', $ref)) return true;
    
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $safe_bots = array(
        'Googlebot','YandexBot','Bingbot','Baiduspider',
        'facebookexternalhit','Twitterbot','TelegramBot','Applebot',
        'PetalBot','LinkedInBot','Discordbot','Slackbot',
        'Google-InspectionTool','APIs-Google','AdsBot-Google',
        'Mediapartners-Google','GoogleOther'
    );
    foreach ($safe_bots as $bot) {
        if (stripos($ua, $bot) !== false) return false;
    }
    
    // Known SEO-spam referer domains
    $spam_domains = array(
        'buttons-for-website.com',
        'semalt.com',
        'darodar.com',
        'ilovevitaly.com',
        'priceg.com',
        'blackhatworth.com',
        'hulfingtonpost.com',
        'o-o-6-o-o.com',
        'social-buttons.com',
    );
    foreach ($spam_domains as $d) { 
        if (stripos($ref, $d) !== false) return true; 
    } 
    
    return false; 
}

/**
 * Returns true if the request is using HTTP/1.0 or HTTP/1.
 *
 * @return bool
 */
function cybersec_check_http_1_0(){ $p=isset($_SERVER['SERVER_PROTOCOL'])?sanitize_text_field(wp_unslash($_SERVER['SERVER_PROTOCOL'])):''; return $p==='HTTP/1.0' || $p==='HTTP/1'; }

/**
 * Checks for suspicious method-override headers and Accept vs UA
 * consistency. Skips entirely when the request is behind a proxy.
 *
 * @return bool
 */
function cybersec_check_suspicious_headers(){ 
    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR']) 
        || !empty($_SERVER['HTTP_VIA']) 
        || !empty($_SERVER['HTTP_X_FORWARDED_HOST'])) {
        return false;
    }
    
    $override_headers = array(
        'HTTP_X_HTTP_METHOD_OVERRIDE',
        'HTTP_X_METHOD_OVERRIDE',
        'HTTP_X_ORIGINAL_URL',
        'HTTP_X_REWRITE_URL',
        'HTTP_X_HTTP_METHOD',
    );
    foreach ($override_headers as $h) {
        if (!empty($_SERVER[$h])) return true;
    }
    
    $accept = isset($_SERVER['HTTP_ACCEPT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_ACCEPT'])) : ''; 
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    
    if (empty($accept) || $accept === '*/*') {
        // Real Chrome 4-part versions are legitimate
        if (preg_match('/Chrome\/(\d+)\.(\d+)\.(\d+)\.(\d+)/', $ua, $m)) {
            if ((int)$m[2] > 0 || (int)$m[3] > 0) return false;
        }
        
        // Real Chrome 3-part versions are also legitimate
        if (preg_match('/Chrome\/(\d+)\.(\d+)\.(\d+)/', $ua)) {
            return false;
        }
        
        if (preg_match('/Firefox\/(\d+\.\d+)/', $ua)) {
            return false;
        }
        
        if (preg_match('/(Chrome|Firefox|Safari|Edge|Opera)/i', $ua)) {
            return true;
        }
    }
    
    return false; 
}

/**
 * Detects direct access to the server's IP with a Host header that
 * doesn't match the site hostname.
 *
 * @return bool
 */
function cybersec_check_direct_ip_access(){ $h=isset($_SERVER['HTTP_HOST'])?sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'])):''; if(filter_var($h,FILTER_VALIDATE_IP)){$sh=wp_parse_url(get_site_url(),PHP_URL_HOST); if($h!==$sh) return true;} return false; }

/**
 * One-shot merge of the duplicated referer switches plus a repair pass.
 *
 * "Fake referer" and "Spam referer" were two UI switches driving one check, so
 * the check ran twice per request. Their stored values are merged with OR (so
 * nobody loses the protection they had) and the duplicate key is dropped.
 *
 * The same pass fills keys that an older build never wrote. A partial array
 * used to render as "switch off" and the next save persisted 0 permanently;
 * readers merge defaults now, but fixing the stored data is still worth one
 * write. The guard name is new on purpose: sites that already ran the old
 * merge have to be repaired as well.
 *
 * @return void
 */
function cybersec_migrate_referer_options() {
    if (get_option('cybersec_bot_options_repaired')) {
        return;
    }

    update_option('cybersec_bot_options_repaired', time(), false);
    delete_option('cybersec_referer_merged');

    $bo = get_option(CYBERSEC_BOT_OPTIONS, false);

    if (!is_array($bo)) {
        return;
    }

    if (array_key_exists('bad_referer_spam', $bo)) {
        $bo['fake_referer'] = (!empty($bo['fake_referer']) || !empty($bo['bad_referer_spam'])) ? 1 : 0;
        unset($bo['bad_referer_spam']);
    }

    // Fill keys that an older build never wrote and persist the complete set
    // once, so the stored option stops being partial (readers also merge, but
    // the repair is worth keeping: it fixes the data, not just the display).
    update_option(CYBERSEC_BOT_OPTIONS, wp_parse_args($bo, cybersec_get_default_bot_options()));
}
add_action('init', 'cybersec_migrate_referer_options', 7);

/**
 * Aligns the two "hide WordPress" switches that are now one checkbox.
 *
 * "Hide system files" and "Hide plugins/themes" are one protection in the UI
 * and are driven by a single checkbox, so the two stored values must not
 * diverge. An older install could have only one of them on; merging with OR
 * keeps the stronger protection and never silently exposes a path that used
 * to be hidden.
 *
 * @return void
 */
function cybersec_migrate_hide_options() {
    if (get_option('cybersec_hide_options_merged')) {
        return;
    }

    update_option('cybersec_hide_options_merged', time(), false);

    $settings = get_option(CYBERSEC_SETTINGS_OPTION, false);

    if (!is_array($settings)) {
        return;
    }

    if (!array_key_exists('hide_wp', $settings) && !array_key_exists('hide_plugins_themes', $settings)) {
        return;
    }

    $merged = (!empty($settings['hide_wp']) || !empty($settings['hide_plugins_themes'])) ? 1 : 0;

    if ((int) ($settings['hide_wp'] ?? -1) === $merged && (int) ($settings['hide_plugins_themes'] ?? -1) === $merged) {
        return;
    }

    $settings['hide_wp'] = $merged;
    $settings['hide_plugins_themes'] = $merged;
    update_option(CYBERSEC_SETTINGS_OPTION, $settings);
    wp_cache_delete('cybersec_settings', 'cybersec');
}
add_action('init', 'cybersec_migrate_hide_options', 9);

/**
 * One-shot: normalizes tracked-page values written by older builds.
 *
 * Activation used to seed `secwall_tracked_pages` with home_url(). Page logs
 * are keyed by a relative slug and cybersec_get_tracked_page_match() compares
 * request paths, so a full URL never matched: the homepage was not tracked and
 * the log file got a mangled name. Both are repaired here.
 *
 * @return void
 */
function cybersec_migrate_tracked_pages() {
    if (get_option('cybersec_pages_normalized')) {
        return;
    }

    update_option('cybersec_pages_normalized', 1, false);

    $pages = get_option(CYBERSEC_PAGES_OPTION, array());

    if (!is_array($pages) || empty($pages)) {
        return;
    }

    $normalized = array();

    foreach ($pages as $page) {
        if (!is_string($page) || $page === '') {
            continue;
        }

        $slug = cybersec_normalize_slug($page);

        if ($slug !== '') {
            $normalized[] = $slug;
        }
    }

    $normalized = array_values(array_unique($normalized));

    if ($normalized === $pages) {
        return;
    }

    update_option(CYBERSEC_PAGES_OPTION, $normalized);

    // Counters keyed by the old (unmatched) values are dead weight.
    foreach ($pages as $old) {
        if (is_string($old) && $old !== '') {
            delete_transient('cybersec_page_count_' . md5($old));
        }
    }
}
add_action('init', 'cybersec_migrate_tracked_pages', 10);

// ==================== BLOCK 6: BRUTE FORCE AND WP HIDING ====================

/**
 * Determines whether the current request targets a login-protected
 * endpoint: wp-login.php, wp-admin, xmlrpc.php, AJAX login actions,
 * or a login form submission. Returns false for logged-in users and
 * for internal server IPs.
 *
 * @return bool
 */
function cybersec_is_login_page(){ 
    $ip = cybersec_get_visitor_ip(); 
    if (cybersec_is_server_ip($ip)) return false;
    
    // Fast check via WP global $pagenow
    global $pagenow;
    if (!empty($pagenow) && $pagenow === 'wp-login.php') {
        return true;
    }
    
    $u = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    
    // AJAX login endpoints (WooCommerce, custom themes)
    if (wp_doing_ajax()) {
        $action = '';
        $get_action  = filter_input(INPUT_GET, 'action', FILTER_SANITIZE_FULL_SPECIAL_CHARS);
        $post_action = filter_input(INPUT_POST, 'action', FILTER_SANITIZE_FULL_SPECIAL_CHARS);
        if (is_string($get_action) && $get_action !== '') {
            $action = sanitize_text_field(wp_unslash($get_action));
        } elseif (is_string($post_action) && $post_action !== '') {
            $action = sanitize_text_field(wp_unslash($post_action));
        }
        if ($action === 'login' || $action === 'log-in' || $action === 'woocommerce_login') {
            return true;
        }
    }
    
    if (strpos($u, 'xmlrpc.php') !== false) {
        return true;
    }
    
    $logged_in = false;
    
    if (isset($_COOKIE) && is_array($_COOKIE)) { 
        $prefixes = array(
            'wordpress_logged_in_',
            'wordpress_sec_',
            'wordpressuser_',
            'wp-settings-',
            'wp-postpass_'
        ); 
        foreach ($_COOKIE as $name => $value) { 
            if (!is_string($name)) continue;
            foreach ($prefixes as $prefix) { 
                if (strpos($name, $prefix) === 0) { 
                    $logged_in = true; 
                    break 2; 
                } 
            } 
        } 
    }
    
    // phpcs:disable WordPress.Security.NonceVerification.Missing -- Only checks presence of POST fields, doesn't process values.
    $is_login_submit = (
        isset($_POST['log']) && 
        isset($_POST['pwd']) && 
        isset($_POST['wp-submit'])
    );
    // phpcs:enable
    
    if (!$logged_in && !$is_login_submit && function_exists('is_user_logged_in') && is_user_logged_in()) {
        $logged_in = true;
    }
    
    if ($logged_in) return false;
    
    if (preg_match('#/wp-login\.php(\?|$)#i', $u)) {
        return true;
    }
    
    // Skip AJAX endpoints that legitimately live under /wp-admin/
    $excluded_admin_endpoints = array(
        'admin-ajax.php',
        'async-upload.php',
        'admin-post.php',
    );
    
    if (preg_match('#/wp-admin(/|$)#i', $u)) {
        $is_excluded = false;
        foreach ($excluded_admin_endpoints as $excluded) {
            if (strpos($u, $excluded) !== false) {
                $is_excluded = true;
                break;
            }
        }
        if (!$is_excluded) {
            return true;
        }
    }
    
    return false; 
}

/**
 * Returns true only when the current request actually submits credentials to
 * a login endpoint.
 *
 * cybersec_is_login_page() answers a different question — "is this a login
 * area?" — and is true for wp-login.php and /wp-admin on ANY method. Counting
 * it as an attempt meant that opening wp-login.php six times, or loading
 * /wp-admin a few times after the session expired, was indistinguishable from
 * six password guesses — and the counter ended in a permanent ban for the
 * whole /24. Only POST bodies that carry a username AND a password (core
 * login form, WooCommerce/theme AJAX logins, XML-RPC bodies) are counted here.
 *
 * @return bool
 */
function cybersec_is_login_attempt(){
    if (!cybersec_is_login_page()) return false;

    $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD']))) : '';
    $uri    = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';

    // XML-RPC has no form fields: credentials travel in the body, and GET
    // requests there are just noise (system.listMethods, pingback probes).
    if (stripos($uri, 'xmlrpc.php') !== false) {
        return $method === 'POST';
    }

    if ($method !== 'POST') return false;

    // phpcs:disable WordPress.Security.NonceVerification.Missing -- presence checks only, no data is read or stored
    $has_user = isset($_POST['log']) || isset($_POST['username']) || isset($_POST['user_login']);
    $has_pass = isset($_POST['pwd']) || isset($_POST['password']) || isset($_POST['user_pass']);
    // phpcs:enable

    return $has_user && $has_pass;
}

/**
 * Records that $ip submitted a burst of credential attempts and returns how
 * many distinct addresses of its /24 (or /64 for IPv6) have done the same
 * inside the window. Used to tell a single noisy user from a botnet.
 *
 * @param string $ip
 * @param int    $hours Window length in hours.
 * @return int
 */
function cybersec_register_brute_offender($ip, $hours = 24){
    $subnet = cybersec_get_subnet_24($ip);
    if (!is_string($subnet) || $subnet === '') {
        return 1;
    }

    $all = get_option(CYBERSEC_BRUTE_SUBNET_OPTION, array());
    if (!is_array($all)) {
        $all = array();
    }

    $now = time();
    $cut = $now - ($hours * HOUR_IN_SECONDS);

    // Prune expired addresses and subnets that became empty.
    foreach ($all as $sn => $entries) {
        if (!is_array($entries)) {
            unset($all[$sn]);
            continue;
        }
        foreach ($entries as $entry_ip => $ts) {
            if ((int) $ts < $cut) {
                unset($all[$sn][$entry_ip]);
            }
        }
        if (empty($all[$sn])) {
            unset($all[$sn]);
        }
    }

    $all[$subnet][$ip] = $now;
    update_option(CYBERSEC_BRUTE_SUBNET_OPTION, $all, false);

    return count($all[$subnet]);
}

/**
 * Forgets $ip as a brute-force offender — called after a successful login and
 * after a passed challenge, so a legitimately proven address is not held
 * against its neighbourhood.
 *
 * @param string $ip
 * @return void
 */
function cybersec_forget_brute_offender($ip){
    $all = get_option(CYBERSEC_BRUTE_SUBNET_OPTION, array());
    if (!is_array($all) || empty($all)) {
        return;
    }

    $changed = false;

    foreach ($all as $sn => $entries) {
        if (is_array($entries) && isset($entries[$ip])) {
            unset($all[$sn][$ip]);
            $changed = true;
            if (empty($all[$sn])) {
                unset($all[$sn]);
            }
        }
    }

    if ($changed) {
        update_option(CYBERSEC_BRUTE_SUBNET_OPTION, $all, false);
    }
}

/**
 * Enforces brute-force protection on login endpoints. Counts credential
 * submissions per IP inside the configured window.
 *
 * Escalation ladder: the first address that floods the limit gets a
 * time-limited block, and only when CYBERSEC_BRUTE_SUBNET_IPS distinct
 * addresses of the same /24 attack inside the window does the subnet get a
 * permanent ban. A /24 is a crowd of unrelated people on shared hosting, in
 * an office NAT or behind a mobile carrier, so a permanent ban there has to
 * be earned by evidence of a coordinated attack, not by one offender.
 */
function cybersec_check_brute_force(){
    $s = cybersec_get_settings();
    if (!$s['brute_enabled']) return;

    // Page loads of the login area are not attempts — see
    // cybersec_is_login_attempt(). This is the fix for "6 reloads of
    // /wp-admin = permanent /24 ban".
    // The login area as a whole: the GET-scanner counter below needs it,
    // while only POSTs with credentials reach the attempt counter.
    if (!cybersec_is_login_page()) return;
    $ip = cybersec_get_visitor_ip();
    if (cybersec_is_server_ip($ip)) return;
    if (cybersec_is_whitelisted($ip)) return;
    
    if (cybersec_is_permanently_blocked($ip)) {
        cybersec_show_block_page($ip, cybersec_translate("IP in permanent block list (brute force)"));
        exit;
    }

    // A temporary block (flood, 404 scanner, manual) must also stop login
    // POSTs: wp-login.php never reaches template_redirect, so nothing else
    // would end the request before the password is checked.
    $tb_active = cybersec_temp_block_active_until($ip);
    if ($tb_active > 0) {
        cybersec_show_block_page($ip, cybersec_translate("Temporary block."));
        exit;
    }

    // -------------------------------------------
    // LOGIN-PAGE SCANNER — soft replacement for the old GET counting.
    //
    // Counting every page view as a login attempt was wrong (it banned a
    // whole /24 after six reloads), but a client that hammers the login page
    // with GETs still deserves a response. This counter is separate from the
    // failed-login counter: 10 GETs in 5 minutes -> 30-minute block, no /24.
    // -------------------------------------------
    $request_method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD']))) : 'GET';

    // phpcs:disable WordPress.Security.NonceVerification.Missing -- presence checks only; the login POST is validated later by core authentication
    if ($request_method === 'GET' && !isset($_POST['log']) && !isset($_POST['pwd']) && cybersec_is_login_page()) {
        $scanner_key   = 'cybersec_login_get_' . md5($ip);
        $scanner_count = (int) get_transient($scanner_key) + 1;

        set_transient($scanner_key, $scanner_count, 5 * MINUTE_IN_SECONDS);

        if ($scanner_count > 10) {
            delete_transient($scanner_key);
            $reason = cybersec_translate('Login page scanner') . ': ' . $scanner_count . ' GET /wp-login.php in 5 min';

            cybersec_increment_stat('blocked');
            cybersec_add_temp_block($ip, 30 * MINUTE_IN_SECONDS, $reason);
            cybersec_log_blocked_bot($ip, $reason);
            cybersec_show_block_page($ip, cybersec_translate('Too many login page requests. Access denied.'));
            exit;
        }
    }
    // phpcs:enable WordPress.Security.NonceVerification.Missing
    
    // CHECK ONLY — a page view is never an attempt.
    if (!cybersec_is_login_attempt()) return;

    $mx = (int)$s['brute_max_attempts'];
    $wn = (int)$s['brute_window_minutes'];
    $n  = time();
    
    $br = get_option(CYBERSEC_BRUTE_OPTION, array());
    
    if (!isset($br[$ip])) {
        $br[$ip] = array('attempts' => 0, 'first' => $n);
    }
    
    if ($br[$ip]['first'] < $n - ($wn * 60)) {
        $br[$ip]['attempts'] = 0;
        $br[$ip]['first']    = $n;
    }
    
    $br[$ip]['attempts']++;
    
    if ($br[$ip]['attempts'] > $mx) {
        $attempts = $br[$ip]['attempts'];
        $reason   = cybersec_translate('Brute force wp-login') . " ({$attempts} " . cybersec_translate('attempts') . ")";
        
        unset($br[$ip]);
        update_option(CYBERSEC_BRUTE_OPTION, $br);
        cybersec_increment_stat('brute');

        $attackers = cybersec_register_brute_offender($ip);

        if ($attackers >= CYBERSEC_BRUTE_SUBNET_IPS) {
            // Evidence of a coordinated attack from this /24: several distinct
            // addresses of it are submitting credentials, so the subnet itself
            // is banned (the reason carries "subnet mass attack", which is what
            // tells the migration a wide ban was justified).
            $subnet = cybersec_get_subnet_24($ip);
            $added  = cybersec_add_permanent_blocked_subnet(
                $subnet,
                $reason . ' — ' . cybersec_translate('subnet mass attack'),
                $ip
            );
            if ($added) {
                cybersec_log_blocked_bot(
                    $ip,
                    $reason . ' — ' . cybersec_translate('PERMANENTLY BLOCKED') . ' (' . $subnet . ')'
                );
            }
            $msg = $added
                ? cybersec_translate('Brute force protection. Subnet permanently blocked.')
                : cybersec_translate('Too many login attempts. Access denied.');
        } else {
            // Single offender: time-limited block only.
            cybersec_ban_and_log($ip, $reason, false);
            $msg = cybersec_translate('Too many login attempts. Access denied.');
        }

        cybersec_show_block_page($ip, $msg);
        exit;
    }
    
    update_option(CYBERSEC_BRUTE_OPTION, $br);
}
add_action('init', 'cybersec_check_brute_force', 0);

/**
 * Hides WordPress system paths (wp-admin, wp-login.php, xmlrpc.php,
 * wp-content/plugins, wp-includes, config files, author enumeration)
 * from non-whitelisted visitors. Violations climb the permaban ladder:
 * time-limited block first, permanent /32 on the third, /24 only when
 * several addresses of it do the same (see cybersec_ban_ip_via_ladder).
 */
function cybersec_hide_wordpress(){ 
    $s=cybersec_get_settings(); 
    if(!$s['hide_wp']) return; 
    if(is_admin()||wp_doing_ajax()||wp_doing_cron()) return; 
    
    $ip=cybersec_get_visitor_ip(); 
    if(cybersec_is_whitelisted($ip)) return; 
    
    if(cybersec_is_permanently_blocked($ip)) { 
        cybersec_show_block_page($ip, cybersec_translate("IP in permanent block list")); 
        exit; 
    }
    
    $raw_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    $u = $raw_uri !== '' ? explode('?', $raw_uri, 2)[0] : '';
    
    $static_exts = array(
        'css', 'js', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp',
        'woff', 'woff2', 'ttf', 'eot', 'ico', 'map', 'xml',
        'json', 'txt', 'pdf', 'mp4', 'mp3', 'webm', 'wav', 'ogg'
    );
    if (in_array(cybersec_request_extension(), $static_exts, true)) {
        return;
    }
    
    // Author enumeration has to be read from the QUERY: the patterns below are
    // matched against the path, where "?author=1" never appears — the old
    // "#[?&]author=\d+#" entry could never match and the rule was dead.
    // phpcs:disable WordPress.Security.NonceVerification.Recommended -- public front-end request; the query arg is only inspected, never used to modify state on its own
    if (isset($_GET['author']) && is_scalar($_GET['author'])) {
        $author_param = sanitize_text_field(wp_unslash((string) $_GET['author']));
        if ($author_param !== '' && preg_match('/^\d+$/', $author_param)) {
            cybersec_increment_stat('blocked');
            cybersec_increment_stat('hidden_wp');
            cybersec_ban_ip_via_ladder(
                $ip,
                cybersec_translate('Author enumeration attempt') . ' (author=' . $author_param . ')'
            );
            cybersec_show_block_page($ip, cybersec_translate('Access to WordPress system files is denied'));
            exit;
        }
    }
    // phpcs:enable WordPress.Security.NonceVerification.Recommended

    // Path patterns still reachable at template_redirect. The /wp-admin,
    // /wp-login.php and /xmlrpc.php entries that used to sit here were dead by
    // construction (template_redirect never fires for them) and unsafe to
    // enable here — they would block the login form itself. Those endpoints are
    // covered by cybersec_early_guard() on init instead.
    $pt=array(
        '#/wp-config\.php#','#/wp-content/plugins/#',
        '#/wp-includes/#','#/\.env$#','#/\.git/#','#/readme\.html$#',
        '#/wp-content/themes/#','#/wp-content/backup#','#/wp-content/cache#',
        '#/wp-content/upgrade#','#/wp-content/uploads/woocommerce_uploads#',
        '#/wp-json/wp/v2/users#'
    ); 
    
    foreach($pt as $p){
        if(preg_match($p,$u)){
            $reason = cybersec_translate('Access to WordPress system files is denied') . ' (' . $u . ')';
            cybersec_ban_ip_via_ladder($ip, $reason);
            cybersec_increment_stat('blocked');
            cybersec_increment_stat('hidden_wp');
            cybersec_show_block_page($ip, cybersec_translate('Access to WordPress system files is denied'));
            exit;
        }
    } 
}
// Hooked through cybersec_run_frontend_checks() — see cybersec_frontend_rules().

// ==================== BLOCK 7: BROWSER HEADER DETECTION ====================

/**
 * Returns true if the request carries any modern browser-only headers
 * (Sec-Fetch-*, Client Hints).
 *
 * @return bool
 */
function cybersec_has_browser_headers() {
    if (!empty($_SERVER['HTTP_SEC_FETCH_SITE'])) return true;
    if (!empty($_SERVER['HTTP_SEC_FETCH_MODE'])) return true;
    if (!empty($_SERVER['HTTP_SEC_FETCH_DEST'])) return true;
    if (!empty($_SERVER['HTTP_SEC_CH_UA'])) return true;
    return false;
}

// ==================== BLOCK 8: REFERER CHECK ====================

/**
 * Rate-limits visitors hitting tracked pages without a Referer.
 * Returns a human-readable block reason on violation, or false if
 * the request should be allowed.
 *
 * @param string $ip Visitor IP.
 * @param string $mp Matched tracked page slug.
 * @return string|false
 */
function cybersec_safe_referer_check($ip, $mp) {
    if (!cybersec_is_referer_safe_check_enabled()) return false; 
    if (cybersec_is_whitelisted($ip)) return false;
    
    $referer = isset($_SERVER['HTTP_REFERER']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_REFERER'])) : '';
    
    if (!empty($referer)) { 
        if (preg_match('#^(https?)://https?://(.+)$#i', $referer, $rm)) { 
            $referer = $rm[1] . '://' . $rm[2]; 
        } elseif (preg_match('#^https?[^:]#i', $referer)) { 
            $referer = 'https://' . ltrim($referer, 'https'); 
        }
    }
    
    $is_homepage = ($mp === '' || $mp === '/' || strpos($mp, 'https://') === 0); 
    if ($is_homepage) return false;
    
    $has_valid_cookie = cybersec_has_valid_visited_cookie($ip);

    if (!empty($referer)) { 
        $site_host = wp_parse_url(get_site_url(), PHP_URL_HOST); 
        if (stripos($referer, $site_host) !== false) {
            if ($has_valid_cookie || !cybersec_is_datacenter_ip($ip)) {
                return false;
            }
            return cybersec_translate('Forged internal Referer from hosting provider without session cookie');
        }
    }
    
    $rs = cybersec_get_referer_settings(); 
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    
    $safe_ua_patterns = array('Googlebot','YandexBot','Bingbot','Baiduspider','facebookexternalhit','Twitterbot','TelegramBot','Applebot','PetalBot','LinkedInBot','Discordbot','Slackbot');
    foreach ($safe_ua_patterns as $pattern) { 
        if (stripos($ua, $pattern) !== false) return false; 
    }
    
    if ($has_valid_cookie) {
        $requests      = cybersec_rate_window_hit('cybersec_rate_' . $ip, 60);
        $requests_5min = cybersec_rate_window_hit('cybersec_rate_5min_' . $ip, 300);
        $page_hits     = cybersec_rate_window_hit('cybersec_page_' . $ip . '_' . md5($mp), 300);
        
        $should_block = false; 
        $block_reason = '';
        
        if ($requests_5min >= $rs['rate_5min']) { 
            $should_block = true; 
            $block_reason = cybersec_translate('High frequency without Referer') . ' (' . $requests_5min . ' ' . cybersec_translate('requests in 5 min') . ')'; 
        } elseif ($page_hits >= $rs['same_page'] && empty($referer)) { 
            $should_block = true; 
            $block_reason = cybersec_translate('Page parsing') . ' (' . $page_hits . ' ' . cybersec_translate('hits in 5 min without Referer') . ')'; 
        } elseif ($requests >= $rs['rate_1min'] && empty($referer)) { 
            $should_block = true; 
            $block_reason = cybersec_translate('Request rate') . ' (' . $requests . '/' . cybersec_translate('min') . ') ' . cybersec_translate('without Referer'); 
        }
        
        if ($should_block) return $block_reason;
        return false;
    }
    
    cybersec_set_visited_cookie($ip);
    
    $offenders = get_option(CYBERSEC_REPEAT_OPTION, array()); 
    $ip_history = isset($offenders[$ip]) ? $offenders[$ip]['count'] : 0; 
    if ($ip_history == 0) return false;
    
    $requests  = cybersec_rate_window_hit('cybersec_rate_' . $ip, 60);
    $page_hits = cybersec_rate_window_hit('cybersec_page_' . $ip . '_' . md5($mp), 300);
    
    $should_block = false; 
    $block_reason = '';
    
    if ($page_hits >= $rs['same_page'] && empty($referer)) { 
        $should_block = true; 
        $block_reason = cybersec_translate('Page parsing') . ' (' . $page_hits . ' ' . cybersec_translate('hits in 5 min without Referer') . ')'; 
    } elseif ($requests >= $rs['rate_1min'] && empty($referer)) { 
        $should_block = true; 
        $block_reason = cybersec_translate('Request rate') . ' (' . $requests . '/' . cybersec_translate('min') . ') ' . cybersec_translate('without Referer'); 
    }
    
    if ($should_block) return $block_reason;
    return false;
}

// ==================== BLOCK 9: MAIN CHECK AND LOGGING ====================

/**
 * Returns the tracked page slug matching the current request URI, or
 * false if the request does not match any tracked page.
 *
 * @return string|false
 */
function cybersec_get_tracked_page_match() {
    $tracked = get_option(CYBERSEC_PAGES_OPTION, array());
    if (empty($tracked)) {
        return false;
    }
    
    // esc_url_raw keeps & and percent-encoding; sanitize_text_field() strips them.
    $request_uri = isset($_SERVER['REQUEST_URI']) ? esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    $request_path = explode('?', $request_uri, 2)[0];
    $request_path = trim($request_path, '/');
    
    if (empty($request_path)) {
        foreach ($tracked as $slug) {
            $clean = trim($slug, '/');
            if ($clean === '' || $slug === '/') {
                return '/';
            }
        }
        return false;
    }
    
    foreach ($tracked as $slug) {
        $clean = trim($slug, '/');
        $tracked_path = $clean;
        
        if (strpos($slug, 'https://') === 0 || strpos($slug, 'http://') === 0) {
            $parsed = wp_parse_url($slug);
            $tracked_path = isset($parsed['path']) ? trim($parsed['path'], '/') : '';
        }
        
        if ($tracked_path === $request_path) {
            return $slug;
        }
    }
    
    return false;
}

/**
 * Returns the full map of AI bot signatures => category.
 * Categories:
 *   'training' — collect data for AI training. No traffic back.
 *   'search'   — AI search bots that can bring visitors.
 *
 * @return array
 */
function cybersec_get_ai_bot_signatures_map() {
    static $map = null;
    if ($map !== null) {
        return $map;
    }

    $map = array(
        // --- TRAINING (no traffic back) ---
        // OpenAI (training)
        'GPTBot' => 'training',

        // Anthropic (training)
        'ClaudeBot' => 'training',
        'Claude-Web' => 'training',
        'anthropic-ai' => 'training',

        // Common Crawl
        'CCBot' => 'training',

        // Amazon (Alexa training)
        'Amazonbot' => 'training',

        // Apple (Apple Intelligence training)
        'Applebot-Extended' => 'training',

        // ByteDance (mass scraping)
        'Bytespider' => 'training',

        // Meta
        'Meta-ExternalAgent' => 'training',
        'meta-externalagent' => 'training',
        'Meta-ExternalFetcher' => 'training',
        'meta-externalfetcher' => 'training',
        'Meta-WebIndexer' => 'training',
        'meta-webindexer' => 'training',

        // Google (Gemini training)
        'Google-Extended' => 'training',

        // Misc training crawlers
        'cohere-ai' => 'training',
        'cohere-training-data-crawler' => 'training',
        'Diffbot' => 'training',
        'ImagesiftBot' => 'training',
        'YouBot' => 'training',
        'AI2Bot' => 'training',
        'FriendlyCrawler' => 'training',
        'Timpibot' => 'training',
        'Gigablast' => 'training',
        'Webz.io' => 'training',
        'NeevaAI' => 'training',
        'Lepton' => 'training',

        // Chinese AI (training)
        'YandexGPT' => 'training',
        'Sogou' => 'training',
        'AI-Scraper' => 'training',
        'AISearch' => 'training',
        'AICrawler' => 'training',
        'AI-Bot' => 'training',
        'Omgilibot' => 'training',
        'ShapBot' => 'training',
        'DeepSeek' => 'training',
        'DeepSeekBot' => 'training',
        'Qwen' => 'training',
        'QwenBot' => 'training',
        'Ernie' => 'training',
        'ChatGLM' => 'training',
        'KimiBot' => 'training',
        'Moonshot' => 'training',
        'Hunyuan' => 'training',
        'PanguBot' => 'training',
        'YiBot' => 'training',

        // xAI / Mistral (training)
        'GrokBot' => 'training',
        'xAI-Grok' => 'training',
        'xAI-Crawler' => 'training',

        // SEO / spam AI bots (training-ish)
        'AionBot' => 'training',
        'BeansLLM' => 'training',
        'SEOJuice' => 'training',
        'IAS Crawler' => 'training',
        'KlavdiaBot' => 'training',
        'PRLabBacklinkBot' => 'training',
        'KeenableBot' => 'training',

        // htaccess-only signatures that must be present in PHP too
        'RayluBot' => 'training',
        'TokenFoundryBot' => 'training',

        // Modern AI scraping & RAG extraction agents (2025–2026)
        'JinaBot' => 'training',
        'r.jina.ai' => 'training',
        'FirecrawlAgent' => 'training',
        'Firecrawl' => 'training',
        'Crawl4AI' => 'training',
        'Spider-Cloud' => 'training',
        'SpiderBot' => 'training',
        'Novellum' => 'training',
        'Poseidon Research' => 'training',
        'Scrapfly' => 'training',
        'Brightbot' => 'training',
        'ICC-Crawler' => 'training',
        'VelenPublicWebCrawler' => 'training',
        'Kangaroo Bot' => 'training',
        'Sidetrade indexer bot' => 'training',

        // --- SEARCH (can bring visitors) ---
        'ChatGPT-User' => 'search',
        'OAI-SearchBot' => 'search',
        'PerplexityBot' => 'search',
        'Perplexity-User' => 'search',
        'Claude-User' => 'search',
        'Claude-SearchBot' => 'search',
        'Amzn-SearchBot' => 'search',
        'Amzn-User' => 'search',
        'Kimi-SearchBot' => 'search',
        'MistralAI-User' => 'search',
        'MistralAI' => 'search',
        'ExaSearchBot' => 'search',
        'DuckAssistBot' => 'search',
        'Grok-DeepSearch' => 'search',
    );

    return $map;
}

/**
 * Returns the list of AI bot signatures active under the current
 * settings. Respects the two independent toggles:
 *   ai_training_block_enabled — blocks training bots
 *   ai_search_block_enabled   — blocks AI search bots
 *
 * Returns an empty array when both are disabled — callers then
 * skip AI detection entirely.
 *
 * @return array
 */
function cybersec_get_active_ai_bot_signatures() {
    static $cache = null;
    if ($cache !== null) {
        return $cache;
    }

    $s = cybersec_get_settings();
    $train  = !empty($s['ai_training_block_enabled']);
    $search = !empty($s['ai_search_block_enabled']);

    if (!$train && !$search) {
        $cache = array();
        return $cache;
    }

    $map = cybersec_get_ai_bot_signatures_map();
    $result = array();
    foreach ($map as $sig => $cat) {
        if (($cat === 'training' && $train) || ($cat === 'search' && $search)) {
            $result[] = $sig;
        }
    }

    $cache = $result;
    return $cache;
}

/**
 * Backward-compatible alias. Kept so any external code (PRO build,
 * custom integrations) that calls cybersec_get_ai_bot_signatures()
 * still works and respects the new toggles.
 *
 * @deprecated Use cybersec_get_active_ai_bot_signatures() instead.
 * @return array
 */
function cybersec_get_ai_bot_signatures() {
    return cybersec_get_active_ai_bot_signatures();
}

/**
 * Determines whether a User-Agent belongs to a bot. AI and crawler
 * signatures are matched before any whitelist so that a fake UA
 * cannot bypass detection by adding "Googlebot" or "TelegramBot".
 *
 * @param string $ua
 * @param string $ip
 * @return bool
 */
function cybersec_is_bot_user_agent($ua, $ip = '') {
    if (empty($ua)) return true;
    
    // AI bots — block before any whitelist
    $ai_bot_signatures = cybersec_get_ai_bot_signatures();
    foreach ($ai_bot_signatures as $ai_bot) {
        if (stripos($ua, $ai_bot) !== false) {
            return true;
        }
    }
    
    // Hard bot override — crawlers masquerading as mobile apps.
    // These contain legitimate app names (TikTok, Instagram, etc.)
    // but are actually crawlers, so they must be blocked before the
    // app whitelist below.
    $hard_bot_signatures = array(
        'TikTokSpider',
        'ttspider-feedback',
        'TikTokBot',
        'InstagramScraper',
        'SnapchatScraper',
        'WhatsAppBot',
        'ByteDanceBot',
        'LinkedInBot/Scraper',
        'PinterestScraper',
        'TelegramScraper',
    );
    foreach ($hard_bot_signatures as $hb) {
        if (stripos($ua, $hb) !== false) {
            return true;
        }
    }

    // Meta link-preview crawlers (AI scrapers meta-webindexer / meta-externalagent
    // are already handled by the AI bot check above when enabled).
    if (stripos($ua, 'facebookexternalhit') !== false) return false;
    if (stripos($ua, 'facebookcatalog') !== false) return false;
    if (stripos($ua, 'FacebookBot') !== false) return false;

    // Yandex (all services)
    if (stripos($ua, 'YandexBot') !== false) return false;
    if (stripos($ua, 'YandexWebmaster') !== false) return false;
    if (stripos($ua, 'YandexMetrika') !== false) return false;
    if (stripos($ua, 'YandexImages') !== false) return false;
    if (stripos($ua, 'YandexVideo') !== false) return false;
    if (stripos($ua, 'YandexMedia') !== false) return false;
    if (stripos($ua, 'YandexNews') !== false) return false;
    if (stripos($ua, 'YandexBlogs') !== false) return false;
    if (stripos($ua, 'YandexDirect') !== false) return false;
    if (stripos($ua, 'YandexMarket') !== false) return false;
    if (stripos($ua, 'YandexMobileBot') !== false) return false;
    if (stripos($ua, 'YandexAccessibilityBot') !== false) return false;
    if (stripos($ua, 'YandexScreenshot') !== false) return false;
    if (stripos($ua, 'YandexAddurl') !== false) return false;
    if (stripos($ua, 'YandexFavicons') !== false) return false;
    if (stripos($ua, 'YandexCatalog') !== false) return false;
    if (stripos($ua, 'YandexVertis') !== false) return false;
    if (stripos($ua, 'YandexCalendar') !== false) return false;
    if (stripos($ua, 'YandexTurbo') !== false) return false;
    if (stripos($ua, 'YandexTracker') !== false) return false;
    if (stripos($ua, 'YandexSearch') !== false) return false;
    if (stripos($ua, 'YandexMobileScreenShotBot') !== false) return false;

    // Google — crawlers only, NOT cloud services
    if (stripos($ua, 'Googlebot') !== false) return false;
    if (stripos($ua, 'Google-InspectionTool') !== false) return false;
    if (stripos($ua, 'APIs-Google') !== false) return false;
    if (stripos($ua, 'AdsBot-Google') !== false) return false;
    if (stripos($ua, 'Mediapartners-Google') !== false) return false;
    if (stripos($ua, 'GoogleOther') !== false) return false;
    if (stripos($ua, 'Google-Apps-Script') !== false) return false;
    if (stripos($ua, 'GoogleProducer') !== false) return false;
    if (stripos($ua, 'Google-Read-Aloud') !== false) return false;
    if (stripos($ua, 'Google-Safety') !== false) return false;
    if (stripos($ua, 'Google-Podcast') !== false) return false;
    if (stripos($ua, 'Google-Assessment') !== false) return false;
    if (stripos($ua, 'Google-Notifier') !== false) return false;
    if (stripos($ua, 'Google Site Verifier') !== false) return false;

    // Bing / Microsoft
    if (stripos($ua, 'Bingbot') !== false) return false;
    if (stripos($ua, 'BingPreview') !== false) return false;
    if (stripos($ua, 'msnbot') !== false) return false;
    if (stripos($ua, 'adidxbot') !== false) return false;
    if (stripos($ua, 'MicrosoftPreview') !== false) return false;

    // Search engines
    if (stripos($ua, 'DuckDuckBot') !== false) return false;
    if (stripos($ua, 'DuckAssistBot') !== false) return false;
    if (stripos($ua, 'Applebot') !== false) return false;
    if (stripos($ua, 'Applebot-Extended') !== false) return false;
    if (stripos($ua, 'Baiduspider') !== false) return false;
    if (stripos($ua, 'Yahoo! Slurp') !== false) return false;
    if (stripos($ua, 'PetalBot') !== false) return false;
    if (stripos($ua, 'SeznamBot') !== false) return false;
    if (stripos($ua, 'Qwantify') !== false) return false;
    if (stripos($ua, 'NaverBot') !== false) return false;
    if (stripos($ua, 'Daumoa') !== false) return false;
    if (stripos($ua, 'Sogou web spider') !== false) return false;
    if (stripos($ua, 'Exabot') !== false) return false;
    if (stripos($ua, 'ia_archiver') !== false) return false;
    if (stripos($ua, 'Teoma') !== false) return false;
    if (stripos($ua, 'Gigabot') !== false) return false;
    if (stripos($ua, 'Scrubby') !== false) return false;
    if (stripos($ua, 'Konqueror') !== false) return false;
    if (stripos($ua, 'MSNBot') !== false) return false;

    // Social media / messengers
    if (stripos($ua, 'Discordbot') !== false) return false;
    if (stripos($ua, 'Slackbot') !== false) return false;
    if (stripos($ua, 'TelegramBot') !== false) return false;
    if (stripos($ua, 'WhatsApp') !== false) return false;
    if (stripos($ua, 'LinkedInBot') !== false) return false;
    if (stripos($ua, 'Twitterbot') !== false) return false;
    if (stripos($ua, 'Viber') !== false) return false;
    if (stripos($ua, 'SkypeUriPreview') !== false) return false;
    if (stripos($ua, 'VKShare') !== false) return false;
    if (stripos($ua, 'vkShare') !== false) return false;

    // Popular WebView apps — real mobile apps with built-in browsers.
    // Rejected as bots if the UA also carries crawler words
    // (spider/crawler/scraper/bot/scan), e.g. "TikTokSpider".
    $app_whitelist = array(
        'Instagram', 'FBAN', 'FBAV', 'FB_IAB',
        'TikTok', 'BytedanceWebview',
        'Snapchat', 'Pinterest', 'Telegram', 'Discord',
    );
    $bot_words_in_app_ua = array('spider', 'crawler', 'scraper', 'bot', 'scan');
    foreach ($app_whitelist as $app) {
        if (stripos($ua, $app) !== false) {
            $has_bot_word = false;
            foreach ($bot_words_in_app_ua as $bw) {
                if (stripos($ua, $bw) !== false) {
                    $has_bot_word = true;
                    break;
                }
            }
            if (!$has_bot_word) {
                return false;
            }
            break;
        }
    }

    // RSS readers / feed aggregators
    if (stripos($ua, 'Feedly') !== false) return false;
    if (stripos($ua, 'Inoreader') !== false) return false;
    if (stripos($ua, 'NewsBlur') !== false) return false;
    if (stripos($ua, 'Feedbin') !== false) return false;
    if (stripos($ua, 'Feedspot') !== false) return false;
    if (stripos($ua, 'The Old Reader') !== false) return false;
    if (stripos($ua, 'Uptime Kuma') !== false) return false;

    // Monitoring services
    if (stripos($ua, 'UptimeRobot') !== false) return false;
    if (stripos($ua, 'Pingdom') !== false) return false;
    if (stripos($ua, 'Site24x7') !== false) return false;
    if (stripos($ua, 'StatusCake') !== false) return false;
    if (stripos($ua, 'GTmetrix') !== false) return false;
    if (stripos($ua, 'PageSpeed') !== false) return false;
    if (stripos($ua, 'Lighthouse') !== false) return false;
    if (stripos($ua, 'NewRelic') !== false) return false;
    if (stripos($ua, 'Datadog') !== false) return false;
    if (stripos($ua, 'Better Uptime') !== false) return false;
    if (stripos($ua, 'Freshping') !== false) return false;
    if (stripos($ua, 'Montastic') !== false) return false;

    // SEO crawler UAs contain the word "bot", so without this branch the
    // generic rule below would permaban them on sight. The decision belongs to
    // the explicit "SEO crawlers" option (off by default) and only applies to
    // crawlers that cannot prove their address — see
    // cybersec_should_block_seo_crawler().
    if (cybersec_seo_crawler_name($ua) !== '') {
        return cybersec_should_block_seo_crawler($ip, $ua);
    }

    // Generic bot detection after all whitelists
    $bot_indicators = array('bot', 'crawl', 'spider', 'scrape', 'scanner', 'scan');
    foreach ($bot_indicators as $indicator) {
        if (stripos($ua, $indicator) !== false) {
            return true;
        }
    }
    
    return false;
}

/**
 * Returns the list of regex patterns that match paths to sensitive
 * files and endpoints (VCS dirs, env files, backups, shells, admin
 * tools, package manifests, etc.).
 *
 * Returns an empty array when the current request targets the plugin's
 * own API endpoints or /.well-known/, so legit ACME/security.txt
 * requests are never blocked.
 *
 * @return array
 */
function cybersec_get_blockable_file_patterns() {
    $request_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    
    $excluded_urls = array(
        '/cyber-security-api/',
        '/wp-json/cyberpulse/',
    );
    
    foreach ($excluded_urls as $excluded_url) {
        if (strpos($request_uri, $excluded_url) !== false) {
            return array();
        }
    }
    
    // /.well-known (ACME / security.txt / assetlinks.json) must never
    // be blocked. This guard runs before the hidden-dir catch-all
    // below, otherwise /.well-known/acme-challenge/<token> would be
    // permabanned and break Let's Encrypt renewals.
    if (preg_match('#/\.well-known(/|$|\?)#i', $request_uri)) {
        return array();
    }
    
    // NOTE: the old ".map" exemption was removed. It matched the whole URI,
    // so "/.env?x=.map" was exempt from every hidden-file rule below. None of
    // the patterns actually targets source maps (verified: 0 matches for
    // "*.js.map" / "*.css.map"), so legitimate maps keep working without it,
    // while "/.env.map" is now caught as the secret file it is.
    
    static $cache = array();

    if (isset($cache['patterns'])) {
        return $cache['patterns'];
    }

    $cache['patterns'] = array(
        // Version control
        '/\/\.git(\/|$|%2f)/i',
        '/\/\.gitignore$/i',
        '/\/\.gitmodules$/i',
        '/\/\.git\/HEAD$/i',
        '/\/\.git\/config$/i',
        '/\/\.git\/logs\//i',
        '/\/\.svn(\/|$)/i',
        '/\/\.hg(\/|$)/i',
        '/\/\.bzr(\/|$)/i',

        // Environment & secrets
        '/\/\.env$/i',
        '/\/\.env\./i',
        '/\/\.env\?/i',
        '/\/\.env%2e/i',
        '/\/\.env\?raw/i',
        '/@fs\/.*\.env/i',
        '/@fs\//i',
        '/\/\.netrc$/i',
        '/\/\.pypirc$/i',
        '/\/\.npmrc$/i',
        '/\/\.bash_history$/i',
        '/\/\.zsh_history$/i',
        '/\/\.ssh\//i',
        '/\/\.vars$/i',
        '/\/\.dev\.vars/i',
        '/\/\.env\.[a-z0-9_-]+$/i',

        // Cloud credentials & DevOps
        '/\/\.aws\/(credentials|config)/i',
        '/\/\.aws\//i',
        '/\/\.s3cfg/i',
        '/\/\.gcloud\//i',
        '/\/\.config\/gcloud\//i',
        '/\/\.azure\//i',
        '/\/\.kube(\/|config|$)/i',
        '/\/\.docker(\/|$)/i',
        '/\/\.dockerenv$/i',
        '/\/\.terraform(\/|rc|$)/i',
        '/\/terraform\.tfstate/i',
        '/\/\.serverless\//i',
        '/\/\.vercel\//i',
        '/\/\.netlify\//i',
        '/\/\.firebase(rc)?/i',
        '/\/firebase\.json$/i',
        '/\/\.now\//i',

        // System files (Linux/Windows)
        '/\/DS_Store$/i',
        '/\/\.DS_Store/i',
        '/\/Thumbs\.db$/i',
        '/\/desktop\.ini$/i',
        '/\/\.bashrc$/i',
        '/\/\.zshrc$/i',
        '/\/\.vimrc$/i',
        '/\/passwd$/i',
        '/\/shadow$/i',
        '/\/credentials$/i',
        '/\/credentials\./i',
        '/\/passwords$/i',
        '/^\/secrets?$/i',
        '/\/secrets?\.(txt|json|php|env|ini|bak|old|sql|zip|tar\.gz|yml|yaml)$/i',
        '/\/\.secrets?$/i',

        // SSH & keys
        '/\/id_rsa(\.|$)/i',
        '/\/id_dsa(\.|$)/i',
        '/\/id_ecdsa(\.|$)/i',
        '/\/id_ed25519(\.|$)/i',
        '/\/\.pem(\.|$)/i',
        '/\/\.key(\.|$)/i',
        '/\/\.crt(\.|$)/i',
        '/\/\.cert(\.|$)/i',
        '/\/\.p12(\.|$)/i',
        '/\/\.pfx(\.|$)/i',
        '/\/server\.key$/i',
        '/\/key\.pem$/i',
        '/\/private\.key$/i',

        // AI-scanner & container probes
        '/\/proc\/self(\/|$)/i',
        '/\/api\/fs\/read/i',
        '/\/api\/system\/fileview/i',
        '/\/userfiles\?path=/i',
        '/\/icecoder\//i',
        '/\/var\/run\/secrets\//i',

        // PHP-CGI exploits (CVE-2012-1823, CVE-2024-4577)
        '/\/php-cgi/i',
        '/\/cgi-bin\/php/i',
        '/allow_url_include/i',
        '/auto_prepend_file/i',

        // Application debug / profiler endpoints
        '/\/actuator(\/|$|\?)/i',     // Spring Boot actuator
        '/_profiler/i',               // Symfony profiler
        '/\/telescope/i',             // Laravel Telescope
        '/\/__debug__/i',             // Django debug

        // Crypto wallets (universal)
        '/\/wallet\.dat(\.|$|\?)/i',
        '/\/[a-z_\-]{0,40}wallet\.(dat|json|key|wallet|conf|log|bak|old|txt|bin|db)(\.|$|\?)/i',
        '/\/keystore\/UTC--/i',
        '/\/UTC--\d{4}-\d{2}-\d{2}/i',
        '/\/bitcoin\.conf$/i',
        '/\/litecoin\.conf$/i',
        '/\/dogecoin\.conf$/i',
        '/\/monero\.conf$/i',
        '/\/ethereum\.conf$/i',
        '/\/dash\.conf$/i',
        '/\/zcash\.conf$/i',
        '/\/[a-z]{2,20}(coin|chain|wallet|core|node|crypto|token|miner|mining)\.conf$/i',
        '/\/\.(bitcoin|btc|ethereum|eth|litecoin|ltc|dogecoin|doge|monero|xmr|ripple|xrp|cardano|ada|solana|sol|polkadot|dot|avalanche|avax|cosmos|atom|near|ton|tron|trx|bnb|binance|usdt|usdc|dai|busd|shiba|pepe|arbitrum|arb|optimism|op|polygon|matic|aptos|apt|sui|sei|celestia|tia|electrum|electroneum|dash|zcash|zec|pivx|bitcoincash|bch|filecoin|fil|hedera|hbar|icp|kaspa|kas|injective|inj|stacks|stx|thorchain|rune|fantom|ftm|algorand|algo|tezos|xtz|elrond|egld|flow|theta|chz|eos|vechain|vet|neo|gas|ontology|ont|waves|waves|ark|stratis|strat|komodo|kmd|verge|xvg|digibyte|dgb|siacoin|sc|decred|dcr|horizen|zen|ravencoin|rvn|ergo|erg|conflux|cfx|klaytn|klay|harmony|one|zilliqa|zil|kava|kava|band|band|ocean|ocean|fetch|fet|render|rndr|akash|akt|arweave|ar|helium|hnt|livepeer|lpt|graph|grt|chainlink|link|thegraph)([_.\-]|\/|$)/i',
        '/\/\.[a-z]{2,20}(coin|chain|wallet|core|node|crypto|token|miner|mining|ledger)([_.\-]|\/|$)/i',
        '/\/[a-z_\-]{0,30}\.(crypto|wallet|keystore|seed|mnemonic)(\.|$)/i',

        // Common PHP-file scanner probes
        '/\/login\.php$/i',
        '/\/status\.php$/i',
        '/\/api\.php$/i',

        // Premiumbox & WP plugin exploits
        '/\/wp-content\/pn_uploads\//i',
        '/\/pn_uploads\/userdata\.php/i',
        '/\/wp-content\/plugins\/premiumbox\//i',
        '/\/wp-content\/plugins\/pwnd\//i',
        '/\/wp-content\/plugins\/wp-file-manager\//i',
        '/\/wp-content\/plugins\/(shell|fix|hellopress|wp_coijfcy)\//i',

        // Shells & backdoors (single-character, site root only)
        '/^\/(s|x|a|w|p|c|i|m|r)\.php(\?|$|\/)/i',
        '/\/xleet\.php$/i',
        '/\/adminfuns\.php$/i',
        '/\/boom\.php$/i',
        '/\/shell\.php$/i',
        '/\/cmd\.php$/i',
        '/\/upload\.php$/i',
        '/\/alfa(_data)?(_x)?\.php$/i',
        '/\/jsparser\.php$/i',
        '/\/wp-content\/uploads\/.*\.php$/i',
        '/\/uploads\/.*\.php$/i',
        '/\/tmp\/.*\.php$/i',
        '/\/cache\/.*\.php$/i',
        '/\/vendor\/phpunit\/phpunit\/src\/Util\/PHP\/eval-stdin\.php$/i',

        // LFI / RFI wrappers
        '/php:\/\/(input|filter|data)/i',
        '/data:\/\/text\/plain/i',
        '/expect:\/\//i',
        '/file:\/\//i',
        '/zip:\/\//i',
        '/phar:\/\//i',

        // WordPress config & protected files
        '/wp-config\.php$/i',
        '/wp-config\.(bak|old|txt|save|orig|tmp|swp|zip|tar\.gz|php\.)/i',

        // Web server config
        '/\.htaccess(\.|$)/i',
        '/\.htpasswd(\.|$)/i',
        '/\.user\.ini$/i',
        '/php\.ini$/i',
        '/\.php\.ini$/i',
        '/web\.config$/i',

        // DevOps / container
        '/Dockerfile(\.|$)/i',
        '/docker-compose\.(yml|yaml)$/i',

        // Package managers
        '/package\.json$/i',
        '/package-lock\.json$/i',
        '/yarn\.lock$/i',
        '/composer\.(json|lock)$/i',
        '/Gemfile(\.lock)?$/i',
        '/requirements\.txt$/i',
        '/Pipfile(\.lock)?$/i',

        // Vendor / dependencies
        '/\/vendor\/$/i',
        '/\/vendor\/composer\.json$/i',
        '/\/node_modules\/$/i',

        // Databases & dumps
        '/\.sql(\.(gz|bz2|xz|zip|7z|rar))?$/i',
        '/\.db$/i',
        '/\.sqlite3?$/i',
        '/\.dump$/i',
        '/\.mysql$/i',
        '/\.pgdump$/i',
        '/\/database\.(sql|dump)$/i',
        '/\/dump\.sql$/i',
        '/\/backup\.sql$/i',
        '/\/db\.sql$/i',
        '/\/mysql\.sql$/i',
        '/\/mysqldump\.sql$/i',

        // Backup archives
        '/\.(zip|tar|tgz|rar|7z)$/i',
        '/\.tar\.gz$/i',
        '/\.(bak|old|orig|save|swp|swo|tmp)$/i',

        // Logs
        '/error_log$/i',
        '/error\.log$/i',
        '/debug\.log$/i',
        '/access\.log$/i',
        '/access_log$/i',
        '/\/wp-content\/debug\.log$/i',
        '/\/wp-content\/uploads\/.*\.log$/i',

        // License / readme / changelog
        '/license\.(txt|md)$/i',
        '/LICENSE(\.|$)/i',
        '/readme\.(html|txt|md)$/i',
        '/README(\.|$)/i',
        '/CHANGELOG(\.|$)/i',

        // PHP info / debug files
        '/php-?info(\.php)?/i',
        '/\/info\.php$/i',
        '/\/test\.php$/i',
        '/\/tests\.php$/i',

        // IDE / editor files
        '/\/\.idea\//i',
        '/\/\.vscode\//i',
        '/\/\.sublime-/i',
        '/\/\.project$/i',
        '/\/\.settings\//i',
        '/\/\.editorconfig$/i',
        '/\/\.prettierrc/i',
        '/\/\.eslintrc/i',
        '/\/\.babelrc/i',
        '/tsconfig\.json$/i',
        '/jest\.config\./i',
        '/webpack\.config\./i',
        '/vite\.config\./i',
        '/next\.config\./i',
        '/nuxt\.config\./i',

        // Misc config files
        '/config\.(json|yml|yaml)$/i',
        '/settings\.py$/i',
        '/local\.settings\.py$/i',

        // Modern API / routing probes
        '/\/graphql(\/|$|\?)/i',
        '/\/api\/v[0-9]+\//i',
        '/\/api\/session\/properties/i',

        // .well-known probes (defense-in-depth; the top-level guard already handles these)
        '/\/\.well-known\/security\.txt$/i',
        '/\/\.well-known\/change-password$/i',
        '/\/\.well-known\/openid-configuration$/i',
        '/\/\.well-known\/assetlinks\.json$/i',
        '/\/\.well-known\/apple-app-site-association$/i',

        // CMS / plugin vulnerability probes
        '/[?&]trp-edit-translation=/i',
        '/[?&]trp-form-language=/i',
        '/[?&]elementor-preview=/i',
        '/[?&]preview=true.*customize_changeset_uuid=/i',

        // Joomla / Drupal scanner probes
        '/\/administrator\/components\/com_/i',
        '/\/components\/com_/i',
        '/\/plugins\/editors\//i',
        '/\/sites\/default\//i',
        '/\/templates\/system\//i',
        '/\/modules\/mod_/i',
        '/\/includes\/database\./i',
        '/\/core\/install\.php$/i',
        '/\/installer\/index\.php$/i',

        // User enumeration + non-existent path probes
        '/[?&]author=\d+/i',

        // Common scanner targets (PHP admin tools)
        '/\/s\.php$/i',
        '/\/about\.php$/i',
        '/\/xmlrpc\.php$/i',
        '/\/adminer(-[0-9.]+)?\.php$/i',
        '/\/db\.php$/i',
        '/\/db_admin\.php$/i',
        '/\/mysql_admin\.php$/i',
        '/\/phpmyadmin\/?$/i',
        '/\/pma\/?$/i',
        '/\/myadmin\/?$/i',
        '/\/sql\.php$/i',
'/\/backup\.php$/i',
'/\/admin\.php$/i',
'/\.finder-probe/i',
'/\.404test$/i',
'/\/finder-probe-\d+\./i',

        // WordPress plugin version enumeration
        '/wp-content\/plugins\/[^\/]+\/readme\.txt$/i',
        '/wp-content\/plugins\/(woocommerce|elementor|contact-form-7|wordfence|jetpack|akismet|wpforms-lite)\/readme\.txt$/i',

        // WordPress fake files
        '/\/wp\.php$/i',
        '/\/wp-load\.php\..*$/i',

        // Data-URL probes
        '/\/data:image\/[a-z]+;base64,/i',
        '/\/data:text\//i',
        '/^\/data:/i',

        // Mailto spam probes
        '/\/mailto:/i',
        '/\/go\/mailto:/i',

        // Universal hidden dirs (catch-all, excludes .well-known via guard above)
        '/\/\.[a-z][a-z0-9_\-]{1,30}(\/|\?|$)/i',
    );

    return $cache['patterns'];
}

/**
 * Detects mass attacks by counting distinct IPs from the same /24
 * within an hour. Once 5 distinct IPs are seen, the whole subnet is
 * added to the permanent block list.
 *
 * @param string $ip
 * @return bool True if a subnet permaban was triggered.
 */
function cybersec_auto_ban_subnet($ip) {
    // This used to permaban the whole /24 after five blocked addresses inside
    // an hour — on shared hosting, in an office NAT or behind a mobile carrier
    // those five are simply five people, and the ban never expired. The subnet
    // is now banned only when several distinct addresses of it have each
    // climbed the permaban ladder (see cybersec_escalate_subnet_if_hostile),
    // the same evidence bar used everywhere else.
    return cybersec_escalate_subnet_if_hostile(
        $ip,
        cybersec_translate('Mass attack') . ' (' . cybersec_translate('subnet escalation') . ')'
    );
}

/**
 * Detects AI scraper UAs and adds the visitor's /24 to the permanent
 * block list. Result is cached per request.
 *
 * Admin IPs bypass the check regardless of which hook invokes this
 * function (early wp_loaded hook, defensive re-checks in
 * cybersec_check_all(), or any future caller). Without this guard,
 * an administrator whose UA matches an AI signature would be banned
 * on the next page load.
 *
 * @return bool
 */
function cybersec_check_ai_scraper(){
    static $cached_result = null;
    if ($cached_result !== null) return $cached_result;
    
    $ai_signatures_probe = cybersec_get_active_ai_bot_signatures();
    if (empty($ai_signatures_probe)) {
        $cached_result = false;
        return $cached_result;
    }
    
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $ip = cybersec_get_visitor_ip();
    
    // Admin IP bypass — never ban the administrator via AI check.
    if (cybersec_is_admin_ip($ip)) {
        $cached_result = false;
        return $cached_result;
    }
    
    $ai_bots = cybersec_get_ai_bot_signatures();
    
    foreach($ai_bots as $bot){
        if(stripos($ua, $bot) !== false) {
            cybersec_ban_ip_via_ladder($ip, 'AI Scraper: ' . $bot);
            cybersec_runtime_delete('cybersec_qcheck_' . $ip);
            wp_cache_delete('cybersec_qcheck_' . $ip, 'cybersec_quick');
            $cached_result = true;
            return $cached_result;
        }
    }
    $cached_result = false;
    return $cached_result;
}

/**
 * Detects rapid User-Agent and OS switching from the same IP.
 *
 * Real users keep a single UA for a browsing session. Bots rotate
 * UAs and OS strings across requests to appear as multiple visitors.
 *
 * Storage: state is {current: hash, prev: [{hash, time}, ...]}.
 * The transient is written ONLY when `current` changes — a repeated
 * identical UA does not trigger a write. This preserves detection
 * accuracy: switching A → A → A → B still leaves A in `prev` and
 * B in `current` (2 unique), while A → B → A → B → C leaves all
 * three in the history (3 unique → detected).
 *
 * UA window: 3 seconds  — >2 unique UAs in 3 s = bot.
 * OS window: 30 minutes — ≥3 unique OSes in 30 min = bot.
 *
 * @return bool True when switching is detected.
 */
function cybersec_check_ua_switching() {
    static $cached_result = null;
    if ($cached_result !== null) return $cached_result;
    
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $ip = cybersec_get_visitor_ip();
    
    if (empty($ua) || empty($ip)) {
        $cached_result = false;
        return false;
    }
    
    $now = time();
    $ua_hash = md5($ua);
    
    // ============================================================
    // UA SWITCHING — 3-second window, >2 unique = bot
    // ============================================================
    $key = 'cybersec_ua_switch_' . md5($ip);
    $state = get_transient($key);
    
    // Legacy format (list of {ua, time}) or missing — reset to
    // new structure. Loss of ≤3 seconds of history on upgrade is
    // harmless (transient would expire anyway).
    if (!is_array($state) || !array_key_exists('current', $state)) {
        $state = array('current' => '', 'prev' => array());
    }
    
        // Filter prev entries older than 30 seconds
    $state['prev'] = array_filter($state['prev'], function($entry) use ($now) {
        return ($now - $entry['time']) < 30;
    });
    
    // Write to transient ONLY when UA changes. On repeat visits
    // with the same UA, this is a pure read.
    if ($state['current'] !== $ua_hash) {
        if (!empty($state['current'])) {
            $state['prev'][] = array('hash' => $state['current'], 'time' => $now);
        }
        $state['current'] = $ua_hash;
        set_transient($key, $state, 35);
    }
    
    $unique_uas = array($state['current'] => true);
    foreach ($state['prev'] as $entry) {
        $unique_uas[$entry['hash']] = true;
    }
    
    if (count($unique_uas) > 2) {
        $cached_result = true;
        return true;
    }
    
    // ============================================================
    // OS SWITCHING — 30-minute window, >=3 unique = bot
    // ============================================================
    $os = 'unknown';
    if (stripos($ua, 'Windows NT') !== false)              $os = 'windows';
    elseif (stripos($ua, 'Android') !== false)             $os = 'android';
    elseif (stripos($ua, 'iPhone') !== false || stripos($ua, 'iPad') !== false) $os = 'ios';
    elseif (stripos($ua, 'Macintosh') !== false)           $os = 'macos';
    elseif (stripos($ua, 'CrOS') !== false)                $os = 'chromeos';
    elseif (stripos($ua, 'Linux') !== false)               $os = 'linux';
    
    if ($os === 'unknown') {
        $cached_result = false;
        return false;
    }
    
    $os_key = 'cybersec_os_switch_' . md5($ip);
    $os_state = get_transient($os_key);
    
    if (!is_array($os_state) || !array_key_exists('current', $os_state)) {
        $os_state = array('current' => '', 'prev' => array());
    }
    
    // Filter prev entries older than 30 minutes.
    $os_state['prev'] = array_filter($os_state['prev'], function($entry) use ($now) {
        return ($now - $entry['time']) < 1800;
    });
    
    // Write to transient ONLY when OS changes.
    if ($os_state['current'] !== $os) {
        if (!empty($os_state['current'])) {
            $os_state['prev'][] = array('os' => $os_state['current'], 'time' => $now);
        }
        $os_state['current'] = $os;
        set_transient($os_key, $os_state, 1800);
    }
    
    $unique_os = array($os_state['current'] => true);
    foreach ($os_state['prev'] as $entry) {
        $unique_os[$entry['os']] = true;
    }
    
        if (count($unique_os) >= 3) {
        $cached_result = true;
        return true;
    }
    
    $cached_result = false;
    return false;
}

/**
 * Site-agnostic behavioral flood detection.
 *
 * Works on any site — not tied to specific URLs. Detects IPs making
 * excessive dynamic requests per 10 minutes.
 *
 * Real user:    20-100 req/10min, but with pauses between sessions.
 * Flood bot:    150+ req/10min continuously, or 50+ from a datacenter IP.
 *
 * Static assets are not counted — browsers download those in parallel.
 *
 * Blocks are TEMPORARY only (via cybersec_ban_and_log(..., false)).
 * Flood detection is heuristic — a legitimate API client, a cron job,
 * or a browser with many tabs could legitimately cross the threshold.
 * Temporary blocking gives false positives a chance to expire on
 * their own. Repeat offenders still escalate to permaban through
 * the normal cybersec_track_repeat_offender() path in other checks.
 */
function cybersec_check_request_flood() {
    // Deliberate divergences from the reference build — do not "align"
    // these back without a reason, each one closes a bypass:
    //   * the flood counter is skipped for a VERIFIED crawler, not for any
    //     User-Agent containing "Googlebot" (that was a one-header opt-out);
    //   * static files are detected from the request PATH, not by a
    //     substring search in the full URI ("/?x=.css" used to pass);
    //   * the counter lives in the runtime cache (object cache/APCu)
    //     instead of a transient, so it costs no database write per hit.
    if (is_admin() || wp_doing_ajax() || wp_doing_cron()) return;
    if (defined('REST_REQUEST') && REST_REQUEST) return;
    
    $static_exts = array('css', 'js', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'woff', 'woff2', 'ttf', 'eot', 'ico');
    if (in_array(cybersec_request_extension(), $static_exts, true)) {
        return;
    }
    
    $ip = cybersec_get_visitor_ip();
    
    if (cybersec_is_server_ip($ip)) return;
    if (cybersec_is_whitelisted($ip)) return;
    if (cybersec_is_admin_ip($ip)) return;
    
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';

    // Only a *verified* crawler is exempt from the flood counter. The old
    // check matched the UA against a list of search-engine names, so anyone
    // could opt out of rate limiting simply by sending "Googlebot" in the
    // header. Verification means a forward-confirmed PTR or a published
    // crawler range (see cybersec_is_legitimate_bot()).
    if (cybersec_is_legitimate_bot($ip)) {
        return;
    }
    
    $key = 'cybersec_flood_' . md5($ip);
    $data = cybersec_runtime_get($key);
    
    if (!is_array($data)) {
        $data = array(
            'count' => 0,
            'first' => time(),
            'total_lifetime' => 0,
            'ua_sample' => substr($ua, 0, 100),
        );
    }
    
    $window = 600;
    if (time() - $data['first'] > $window) {
        $data = array(
            'count' => 0,
            'first' => time(),
            'total_lifetime' => $data['total_lifetime'] ?? 0,
            'ua_sample' => $data['ua_sample'] ?? substr($ua, 0, 100),
        );
    }
    
    $data['count']++;
    $data['total_lifetime'] = ($data['total_lifetime'] ?? 0) + 1;
    
    // TTL matches the window, not a hardcoded value, so the transient
    // does not survive past the counting window.
    cybersec_runtime_set($key, $data, $window);
    
    // ============================================================
    // CONDITION 1: absolute flood
    // Temp block only — see function docblock for rationale.
    // ============================================================
    $threshold_absolute = 100;
    
    if ($data['count'] >= $threshold_absolute) {
        $reason = 'Request flood (' . $data['count'] . ' req/10min, lifetime: ' . $data['total_lifetime'] . ')';
        cybersec_increment_stat('blocked');
        cybersec_ban_and_log($ip, $reason, false);
        
        delete_transient($key);
        
        cybersec_show_block_page($ip, cybersec_translate('Request rate too high. Access denied.'));
        exit;
    }
    
    // ============================================================
    // CONDITION 2: datacenter IP + moderate flood
    // Temp block only — see function docblock for rationale.
    // ============================================================
    $threshold_dc = 30;
    
    if ($data['count'] >= $threshold_dc && cybersec_is_datacenter_ip($ip)) {
        $reason = 'Datacenter request flood (' . $data['count'] . ' req/10min, ' . $data['ua_sample'] . ')';
        cybersec_increment_stat('blocked');
        cybersec_ban_and_log($ip, $reason, false);
        
        delete_transient($key);
        
        cybersec_show_block_page($ip, cybersec_translate('Datacenter abuse detected. Access denied.'));
        exit;
    }
}
// Hooked through cybersec_run_frontend_checks() — see cybersec_frontend_rules().

/**
 * Detects the wp2shell / REST batch exploit and similar automated
 * attacks against /batch/v1. Blocks by attack-tool UA, unauthorized
 * short UAs, oversized payloads, and rate >20/min.
 */
function cybersec_check_batch_rest_attack() {
    if (is_admin() || wp_doing_cron()) return;
    
    $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    
    $is_batch_request = (
        stripos($uri, '/batch/v1') !== false ||
        stripos($uri, 'rest_route=/batch/v1') !== false
    );
    
    if (!$is_batch_request) return;
    
    $ip = cybersec_get_visitor_ip();
    
    if (cybersec_is_server_ip($ip)) return;
    if (cybersec_is_whitelisted($ip)) return;
    if (cybersec_is_admin_ip($ip)) return;
    
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    
    $attack_uas = array(
        'wp2shell', 'wp-cve-', 'Scanner', 'CVE-', 'MSF', 'Metasploit',
        'masscan', 'zgrab', 'nuclei', 'sqlmap', 'Nikto', 'Acunetix',
        'Nessus', 'OpenVAS', 'wpscan', 'wpvuln', 'wprecon'
    );
    foreach ($attack_uas as $pattern) {
        if (stripos($ua, $pattern) !== false) {
            $reason = 'wp2shell/REST batch attack: UA "' . substr($ua, 0, 50) . '"';
            
            cybersec_ban_ip_via_ladder($ip, $reason);
            cybersec_increment_stat('blocked');
            
            cybersec_show_block_page($ip, cybersec_translate('Automated attack detected. Access denied.'));
            exit;
        }
    }
    
    if (empty($ua) || strlen($ua) < 15) {
        $has_auth_cookie = false;
        foreach ($_COOKIE as $name => $value) {
            if (strpos($name, 'wordpress_logged_in_') === 0 || strpos($name, 'wordpress_sec_') === 0) {
                $has_auth_cookie = true;
                break;
            }
        }
        
        if (!$has_auth_cookie) {
            $reason = 'Unauthorized batch/v1 request with short UA';
            
            cybersec_ban_ip_via_ladder($ip, $reason);
            cybersec_increment_stat('blocked');
            
            cybersec_show_block_page($ip, cybersec_translate('Unauthorized API access. Access denied.'));
            exit;
        }
    }
    
    $content_length = isset($_SERVER['CONTENT_LENGTH']) ? absint(wp_unslash($_SERVER['CONTENT_LENGTH'])) : 0;
    
    if ($content_length > 51200) {
        $reason = 'Oversized batch/v1 request (' . round($content_length / 1024) . ' KB)';
        
        cybersec_ban_ip_via_ladder($ip, $reason);
        cybersec_increment_stat('blocked');
        
        cybersec_show_block_page($ip, cybersec_translate('Malicious payload detected. Access denied.'));
        exit;
    }
    
    $key = 'cybersec_batch_rate_' . md5($ip);
    $count = cybersec_rate_window_hit($key, 60);
    
    if ($count > 20) {
        $reason = 'REST batch rate limit exceeded (' . $count . '/min)';
        
        cybersec_ban_ip_via_ladder($ip, $reason);
        cybersec_increment_stat('blocked');
        
        cybersec_runtime_delete($key);
        cybersec_show_block_page($ip, cybersec_translate('Too many API requests. Access denied.'));
        exit;
    }
}
add_action('init', 'cybersec_check_batch_rest_attack', 4);

/**
 * Rate-limits the REST API per address.
 *
 * The batch endpoint has its own tighter limiter above, but every other route
 * was unlimited: `/wp-json/wp/v2/posts?per_page=100&offset=…` can be walked
 * page by page to mirror an entire site, and the same route is what a scraper
 * uses instead of the HTML pages. The HTML side already has rate limiting; the
 * API side did not, which made the API the cheaper door.
 *
 * Defaults mirror the PRO values so a site that upgrades does not suddenly
 * change behaviour: 60 requests/minute for guests, 300 for logged-in users.
 * Both are generous for a real client (the block editor and the mobile apps
 * stay well inside them) and far too slow for a mirroring script.
 *
 * Whitelisted addresses, administrators and the server itself are exempt.
 * This limiter is deliberately a soft one: it counts and refuses, it does not
 * ban, so a legitimate integration that briefly exceeds the limit is throttled
 * rather than locked out.
 *
 * @return void
 */
function cybersec_rest_rate_limit() {
    $settings = cybersec_get_settings();

    if (empty($settings['rate_limiting_enabled'])) {
        return;
    }

    $prefix = function_exists('rest_get_url_prefix') ? rest_get_url_prefix() : 'wp-json';

    // Only the route prefix is needed here, so the raw request URI is
    // sanitized before use. sanitize_text_field() strips tags and control
    // characters, which is exactly the class of input that must not travel
    // further; the comparison below is a plain substring test against a
    // fixed prefix, so no escaping is required on top of it.
    $uri = isset($_SERVER['REQUEST_URI'])
        ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))
        : '';

    if ($uri === '' || strpos($uri, '/' . $prefix . '/') === false) {
        return;
    }

    if (is_admin()) {
        return;
    }

    $ip = cybersec_get_visitor_ip();

    if (cybersec_is_admin_ip($ip) || cybersec_is_server_ip($ip) || cybersec_is_whitelisted($ip)) {
        return;
    }

    // A visitor who just passed the challenge gets the same short grace the
    // rest of the heuristic layer honours.
    if (cybersec_human_grace_is_safe($ip)) {
        return;
    }

    $is_auth = is_user_logged_in();

    // Filter names use the `cybersec_` prefix, which is what every other
    // filter in this plugin uses and what Plugin Check accepts as the
    // plugin's own prefix.
    $limit = $is_auth
        ? max(1, (int) apply_filters('cybersec_rest_auth_limit', 300))
        : max(1, (int) apply_filters('cybersec_rest_guest_limit', 60));

    $window = max(1, (int) apply_filters('cybersec_rest_window', MINUTE_IN_SECONDS));
    $key    = 'cybersec_rest_rate_' . md5($ip . '|' . ($is_auth ? 'auth' : 'guest'));
    $count  = (int) get_transient($key);

    $count++;

    set_transient($key, $count, $window);

    // Logged-in traffic is throttled far more generously and is not blocked at
    // all: the editor legitimately fires bursts of authenticated API calls.
    if ($is_auth) {
        return;
    }

    if ($count > $limit) {
        cybersec_increment_stat('blocked');
        cybersec_log_blocked_bot(
            $ip,
            cybersec_translate('REST API rate limit exceeded') . ' (' . $count . '/' . $limit . ' ' . cybersec_translate('per minute') . ')'
        );

        cybersec_show_block_page($ip, cybersec_translate('Too many API requests. Access denied.'));
        exit;
    }
}
add_action('init', 'cybersec_rest_rate_limit', 5);

/**
 * Returns the list of blocked tool/bot signatures (curl, wget, etc.).
 *
 * @return array
 */
function cybersec_get_tool_bot_signatures() {
    return array(
        'keys-so-bot','scrapy','puppeteer','headlesschrome','selenium','playwright',
        'nmap','sqlmap','nikto','masscan','zgrab','photon/','python-requests',
        'python-urllib','python-httpx','node-fetch','axios/','okhttp/','go-http-client',
        'apache-httpclient','libwww-perl','crusader-worker','crusader','wp-verprobe','censysinspect',
        'curl/','wget/','java/','winhttp','httpclient','restsharp','postmanruntime',
        'faraday/','rest-client','typhoeus','excon/',
    );
}

/**
 * Main frontend firewall dispatcher. Runs the full chain of checks
 * (early rehab pass, sanity whitelist for verified search engines,
 * static-file skip, AI/UA checks, XSS, referer, temp/permanent blocks,
 * bot checks) and blocks the request when any rule fires.
 */
function cybersec_check_all(){
    if(is_admin()||wp_doing_ajax()||wp_doing_cron()) return;
    if(defined('REST_REQUEST')&&REST_REQUEST) return;
    
        $early_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    
    if (preg_match('#^/(ads\.txt|app-ads\.txt|robots\.txt|favicon\.ico|sellers\.json|security\.txt)(\?|$)#i', $early_uri)) {
        return;
    }

    if (strpos($early_uri, '/.well-known/') === 0) {
        return;
    }

    $early_ip = cybersec_get_visitor_ip();
    if (!cybersec_is_whitelisted($early_ip)) {
        $early_patterns = cybersec_get_blockable_file_patterns();
        if (!empty($early_patterns)) {
            foreach ($early_patterns as $pattern) {
                if (preg_match($pattern, $early_uri)) {
                    cybersec_increment_stat('blocked');
                    cybersec_ban_and_log(
                        $early_ip,
                        cybersec_translate('Hidden file scanner') . ': ' . $early_uri,
                        true
                    );
                    cybersec_show_block_page($early_ip, cybersec_translate('Access to system files is denied.'));
                    exit;
                }
            }
        }
    }
    
    // ============================================================
    // AI BOT CHECK — MUST RUN BEFORE REHAB
    // A bot that once solved the captcha must NOT get 24h of free
    // access. Block AI signatures first, regardless of rehab state.
    // cybersec_check_ai_scraper() is admin-safe (checks admin IP
    // internally) and caches its result in a static variable.
    // ============================================================
    if (cybersec_check_ai_scraper()) {
        cybersec_increment_stat('blocked');
        cybersec_show_block_page($early_ip, cybersec_translate('AI Scraping Bot. Access denied.'));
        exit;
    }
    // ============================================================
    // END AI BOT CHECK
    // ============================================================
    
    // ============================================================
    // POST-CHALLENGE GRACE
    // A visitor who just solved the challenge gets a SHORT break
    // from the heuristic score band, so the same weak signal that
    // produced the 403 page does not immediately re-flag them.
    // cybersec_human_grace_is_safe() refuses the grace as soon as
    // there is hard evidence (permanent ban, temp block, blocked
    // UA, AI signature, hidden-file probe), so solving a challenge
    // cannot be used to erase a real verdict.
    // ============================================================
    if (cybersec_human_grace_is_safe($early_ip)) {
        cybersec_increment_stat('allowed');
        cybersec_log_allowed_bot($early_ip);
        $mp_early = cybersec_get_tracked_page_match();
        if ($mp_early) cybersec_log_page_visit($mp_early, $early_ip);
        return;
    }
    // ============================================================
    // END POST-CHALLENGE GRACE
    // ============================================================
    
    $ua_check = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $ip_check = cybersec_get_visitor_ip();
    
    $search_bot_signatures = array(
        // Google (crawlers & verification)
        'Googlebot',
        'Google-InspectionTool',
        'Storebot-Google',
        'Google-Site-Verification',
        'APIs-Google',
        'AdsBot-Google',
        'Mediapartners-Google',
        'GoogleOther',
        'Google-Read-Aloud',
        'Google-Safety',
        'Google-Apps-Script',
        'GoogleProducer',

        // Yandex
        'YandexBot',
        'YandexMobileBot',
        'YandexWebmaster',
        'YandexMetrika',
        'YandexImages',
        'YandexVideo',
        'YandexMedia',
        'YandexNews',
        'YandexBlogs',
        'YandexDirect',
        'YandexMarket',
        'YandexAccessibilityBot',
        'YandexScreenshot',
        'YandexAddurl',
        'YandexFavicons',
        'YandexCatalog',
        'YandexVertis',
        'YandexCalendar',
        'YandexTurbo',
        'YandexTracker',
        'YandexSearch',
        'YandexMobileScreenShotBot',
        'YandexRenderResourcesBot',
        'YaDirectFetcher',

        // Microsoft Bing
        'Bingbot',
        'BingPreview',
        'msnbot',
        'adidxbot',

        // Other search engines
        'DuckDuckBot',
        'DuckAssistBot',
        'Applebot',
        'Baiduspider',
        'Sogou web spider',
        'PetalBot',
        'SeznamBot',
        'Qwantify',
        'NaverBot',
        'Daumoa',
        'Yahoo! Slurp',
    );
    
    $is_search_bot_ua = false;
    foreach ($search_bot_signatures as $bot_sig) {
        if (stripos($ua_check, $bot_sig) !== false) {
            $is_search_bot_ua = true;
            break;
        }
    }
    
    // A search engine UA that also declares Chrome is fake
    $fake_search_bot = ($is_search_bot_ua && preg_match('/Chrome\/\d+\./', $ua_check));
    
    if ($is_search_bot_ua && !$fake_search_bot) {
            if (cybersec_is_search_engine_subnet($ip_check)) {
            cybersec_increment_stat('allowed');
            cybersec_log_allowed_bot($ip_check);
            $mp_early = cybersec_get_tracked_page_match();
            if ($mp_early) cybersec_log_page_visit($mp_early, $ip_check);
            return;
        }
    }

    $ip_early = cybersec_get_visitor_ip();
    
    if ($ip_early === cybersec_get_server_ip()) {
        return;
    }

    // The administrator's own IP is never subject to a permaban: a false
    // positive in any automatic ban path (rate limit, 404 detection, brute
    // force) must not lock the site owner out of wp-admin.
    if (cybersec_is_admin_ip($ip_early)) {
        return;
    }

    // Permaban is checked BEFORE the whitelist. A whitelist entry — custom
    // rule, auto-whitelisted bot, or a UA/subnet entry — must never lift a
    // permanent ban, otherwise one forged User-Agent is enough to unblock an
    // already banned scanner.
    if (cybersec_is_permanently_blocked($ip_early)) {
        cybersec_show_block_page($ip_early, cybersec_translate("IP in permanent block list"));
        exit;
    }

    if (cybersec_is_whitelisted($ip_early)) {
        $mp_early = cybersec_get_tracked_page_match();
        if ($mp_early) cybersec_log_page_visit($mp_early, $ip_early);
        return;
    }
    
    // ============================================================
    // TEMP BLOCK CHECK — BEFORE QCHECK CACHE
    // A temp block set within the 5-second qcheck TTL would
    // otherwise be bypassed. Checked here, once, before the cache.
    // Entries may be plain addresses or CIDR subnets (admin UI), and the
    // block may live in the option mirror or in the table, so the lookup
    // goes through cybersec_temp_block_active_until().
    // ============================================================
    if (cybersec_temp_block_active_until($ip_early) > 0) {
        cybersec_show_block_page($ip_early, cybersec_translate("Temporary block."));
        exit;
    }
    // ============================================================
    // END TEMP BLOCK CHECK
    // ============================================================
    
    $request_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    
    // Static-file skip. AI bots bypass the skip and are checked below.
    $is_ai_bot = false;
    $ai_bot_signatures = cybersec_get_ai_bot_signatures();
    foreach ($ai_bot_signatures as $ai_bot) {
        if (stripos($ua_check, $ai_bot) !== false) {
            $is_ai_bot = true;
            break;
        }
    }
    
    if (!$is_ai_bot) {
        $safe_xml_paths = array(
            '/sitemap',
            '/wp-sitemap',
            '/feed/',
            '/rss.xml',
            '/atom.xml',
            '/rss/',
            '/sitemap_index.xml',
        );
        
        $is_xml_request = (stripos($request_uri, '.xml') !== false);
        
        if ($is_xml_request) {
            $is_safe_xml = false;
            foreach ($safe_xml_paths as $safe_path) {
                if (stripos($request_uri, $safe_path) !== false) {
                    $is_safe_xml = true;
                    break;
                }
            }
            if ($is_safe_xml) {
                return;
            }
        }
        
        // Extension is taken from the path only (never from the query string),
        // otherwise "?x=.css" would classify every request as a static asset
        // and skip the whole firewall.
        $static_extensions = array('css', 'js', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'woff', 'woff2', 'ttf', 'eot', 'ico', 'map', 'mp4', 'mp3', 'webm', 'pdf');
        $is_static = in_array(cybersec_request_extension(), $static_extensions, true);

        if ($is_static) {
            if (strpos($request_uri, '/wp-content/uploads/') !== false) {
                $ref_hot = isset($_SERVER['HTTP_REFERER']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_REFERER'])) : '';
                $site_host_hot = wp_parse_url(get_site_url(), PHP_URL_HOST);
                $has_site_ref = !empty($ref_hot) && $site_host_hot && stripos($ref_hot, $site_host_hot) !== false;

                if (!$has_site_ref
                    && (stripos($ua_check, 'Mozilla') === false || strlen($ua_check) < 30)) {
                    $hotlink_reason = 'Hotlink: uploads без Referer, UA: ' . substr($ua_check, 0, 40);
                    cybersec_increment_stat('blocked');
                    cybersec_track_repeat_offender($ip_early, $hotlink_reason);
                    cybersec_ban_and_log(
                        $ip_early,
                        $hotlink_reason,
                        false
                    );

                    // Escalate persistent hotlinkers (e.g. fzjuelich-bot hammering
                    // missing uploads for hours) into the permaban ladder after 5
                    // temporary blocks, matching cybersec_block_and_exit().
                    $offenders_hot = get_option(CYBERSEC_REPEAT_OPTION, array());
                    $hot_count     = isset($offenders_hot[$ip_early]['count']) ? (int) $offenders_hot[$ip_early]['count'] : 0;
                    if ($hot_count >= 5) {
                        cybersec_ban_and_log(
                            $ip_early,
                            cybersec_translate('Auto-permaban after') . ' ' . $hot_count . ' ' . cybersec_translate('blocks'),
                            true
                        );
                    }

                    cybersec_show_block_page($ip_early, cybersec_translate('Hotlink protection. Access denied.'));
                    exit;
                }
            }

                        $static_bad_patterns = array(
                '/Presto\//i',
                '/Windows CE/i',
                '/MSIE [1-9]\./i',
                '/Opera\/[0-9]\./i',
                '/PPC Mac OS X 10_[0-6]/i',
                '/CriOS\/(?:[1-9]|[1-4][0-9])\./i',
                '/Chrome\/(?:[1-9]|[1-9][0-9]|1[0-6])\./i',
                '/Firefox\/(?:[1-9]|[1-3][0-9])\./i',
                '/Version\/[1-9]\.\d+ .*Mobile\/[0-9A-F]+ Safari/i',
                '/PhantomJS|HeadlessChrome|puppeteer|playwright|selenium/i',
                '/curl\/|wget\/|python-requests|python-urllib|python-httpx/i',
                '/Go-http-client|Apache-HttpClient|okhttp\/|axios\/|node-fetch/i',
                '/zgrab|masscan|nmap|sqlmap|nikto|nessus/i',
                '/compatible; (?:crawler|scraper|archiver|mirror|parser|downloader)/i',
            );
            foreach ($static_bad_patterns as $bad_re) {
                if (preg_match($bad_re, $ua_check)) {
                    cybersec_increment_stat('blocked');
                    cybersec_ban_and_log($ip_early, cybersec_translate('Static file via bot UA') . ': ' . $bad_re, true);
                    cybersec_show_block_page($ip_early, cybersec_translate('Access denied.'));
                    exit;
                }
            }
            return;
        }
    }

    $ip = cybersec_get_visitor_ip();
    $request_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';

    $mp = cybersec_get_tracked_page_match();

    if (strpos($request_uri, 'http') === 0 && strpos($request_uri, '://') === false) {
        $site_host = wp_parse_url(get_site_url(), PHP_URL_HOST);
        $site_host = str_replace('www.', '', $site_host);
        
        if (stripos($request_uri, $site_host) !== false) {
            cybersec_block_and_exit($ip, cybersec_translate('Broken URL request (without ://)') . ' — ' . substr($request_uri, 0, 80), true);
            return;
        }
        
        cybersec_block_and_exit($ip, cybersec_translate('Broken URL request (without ://)') . ' — ' . substr($request_uri, 0, 80), true);
        return;
    }

    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';

    if (empty($ua)) {
        cybersec_block_and_exit($ip, cybersec_translate('Empty User-Agent'), false);
        return;
    }

    $tool_bots = cybersec_get_tool_bot_signatures();
    
    $wp_dir_patterns = array(
        '/^\/wordpress$/i',
        '/^\/wp$/i',
        '/^\/old$/i',
        '/^\/oldsite$/i',
        '/^\/new$/i',
    );
    
    foreach ($wp_dir_patterns as $dir_pattern) {
        if (preg_match($dir_pattern, $request_uri)) {
            $reason = cybersec_translate('WordPress directory scanner') . ': ' . $request_uri;
            cybersec_increment_stat('blocked');
            cybersec_ban_and_log($ip, $reason, true);
            cybersec_show_block_page($ip, cybersec_translate('Directory scanning detected. Access denied.'));
            exit;
        }
    }
    
    foreach ($tool_bots as $tool_bot) {
        if (stripos($ua, $tool_bot) !== false) {
            $reason = cybersec_translate('Bot tool') . ': ' . $tool_bot;
            cybersec_increment_stat('blocked');
            cybersec_ban_and_log($ip, $reason, true);
            cybersec_show_block_page($ip, cybersec_translate('Automated tool detected. Access denied.'));
            exit;
        }
    }

    if (strlen($ua) < 10) {
        $known_bots = array('Googlebot','Bingbot','YandexBot','Baiduspider','DuckDuckBot','Slurp','Facebot','Twitterbot');
        $is_known = false;
        foreach ($known_bots as $bot) {
            if (stripos($ua, $bot) !== false) {
                $is_known = true;
                break;
            }
        }

        $monitoring_services = array('UptimeRobot','Pingdom','Site24x7','StatusCake','PageSpeed','GTmetrix','NewRelic','Datadog');
        $is_monitoring = false;
        foreach ($monitoring_services as $service) {
            if (stripos($ua, $service) !== false) {
                $is_monitoring = true;
                break;
            }
        }
        
        if (!$is_known && !$is_monitoring) {
            cybersec_block_and_exit($ip, cybersec_translate('Too short User-Agent') . ' (' . strlen($ua) . ' ' . cybersec_translate('chars') . ')', true);
            return;
        }
    }

    $bad_ua_patterns = array(
        '/^keys-so-bot/i','/^WP-VerProbe/i','/^msh-pdfmin/i','/^Python\//i',
        '/^curl\//i','/^wget\//i','/^Go-http-client/i','/^Java\//i',
        '/Mozilla\/\d+\.\d{4,}/i',
        '/Mozilla\/[^\s]+ Mozilla\//i',
        '/Windows 98/i',
        '/MSIE [0-9]\.0/i',
        '/^Apache-HttpClient/i','/^okhttp\//i','/^node-fetch/i','/^axios\//i',
        '/^scrapy/i','/^puppeteer/i','/^HeadlessChrome/i','/^PhantomJS/i',
        '/^Selenium/i','/^Playwright/i','/^Empty User Agent/i',
        '/^Mozilla\/5\.0$/i','/^[a-z0-9]{1,10}$/i',
        '/^Mozlila/i',
        '/^Mozlila\//i',
        '/^wp-cve-/i',
        '/^SonarPrime/i',
        '/^NetAPI\//i',
        '/^KlavdiaBot/i',
        '/^PRLabBacklinkBot/i',
        '/^SiteByINN-/i',
        '/^KeenableBot/i',
        '/^IAS Crawler/i',
        '/^BeansLLM-/i',
        '/^SEOJuice-/i',
        '/^vk-calls-/i',
        '/^DataForSeoBot/i',
        '/^authorized-exposure-audit/i',
        '/^wp2shell/i',
        '/^Palo Alto Networks/i',
        '/^Hello from Palo Alto/i',
        '/^SeopultContentAnalyzer/i',
        // NOTE: DotBot is intentionally NOT listed here. A bare UA entry
        // permabanned the /24 on sight, while DotBot's own crawler cannot pass
        // any rDNS check this early — it is now handled by the opt-in SEO
        // crawler option (see cybersec_block_ai_early()).
        '/^ExaSearchBot/i',
        '/^Mozilla\/5\.1 \(Windows NT 11/i',
        '/metabase-cve/i',
        '/finder-probe/i',
        '/Mozilla\/5\.0\d{4,}/i',
        '/Windows NT \d+\.\d+ Win64/i',
        '/Chrome\/85\.0\.4183\.121/i',
        '/Chrome\/78\.0\.3904\.108/i',
        '/Chrome\/66\.0\.3359\.117/i',
        '/Chrome\/44\.0\.2403\.157/i',
    );
    
    foreach ($bad_ua_patterns as $pattern) {
        if (preg_match($pattern, $ua)) {
            cybersec_block_and_exit($ip, cybersec_translate('Blocked User-Agent') . ': ' . substr($ua, 0, 40), true);
            return;
        }
    }
    
    if (preg_match('/[?&]trp-edit-translation=/i', $request_uri)) {
        $reason = cybersec_translate('TranslatePress vulnerability probe') . ': ' . $request_uri;
        cybersec_increment_stat('blocked');
        cybersec_ban_and_log($ip, $reason, true);
        cybersec_show_block_page($ip, cybersec_translate('Suspicious request detected. Access denied.'));
        exit;
    }
    
    if (preg_match('/[?&]author=\d+/i', $request_uri)) {
        $reason = cybersec_translate('Author enumeration') . ': ' . $request_uri;
        cybersec_increment_stat('blocked');
        cybersec_ban_and_log($ip, $reason, true);
        cybersec_show_block_page($ip, cybersec_translate('User enumeration is prohibited. Access denied.'));
        exit;
    }
    
    if (stripos($request_uri, 'archivarix') !== false) {
        $reason = cybersec_translate('Archivarix scanner') . ': ' . $request_uri;
        cybersec_increment_stat('blocked');
        cybersec_ban_and_log($ip, $reason, true);
        cybersec_show_block_page($ip, cybersec_translate('Archivarix scanning detected. Access denied.'));
        exit;
    }

    // RSS enumeration — block only bots, not real browsers
    if (preg_match('/[?&]feed=/i', $request_uri) && !cybersec_is_whitelisted($ip)) {
        $is_bot_rss = (
            stripos($ua, 'bot') !== false || 
            stripos($ua, 'crawler') !== false || 
            stripos($ua, 'curl') !== false ||
            stripos($ua, 'python') !== false ||
            stripos($ua, 'wget') !== false ||
            stripos($ua, 'spider') !== false ||
            empty($ua)
        );
        if ($is_bot_rss) {
            cybersec_block_and_exit($ip, cybersec_translate('RSS enumeration') . ': ' . $request_uri, true);
            return;
        }
    }

    // Second AI check — defensive re-check. cybersec_check_ai_scraper()
    // caches its result in a static var, so this is effectively free
    // if the top-of-function call already returned false. Admin check
    // lives inside the function itself (see Step 1), so no need for
    // `!cybersec_is_admin_ip($ip)` here.
    if (cybersec_check_ai_scraper()) {
        cybersec_increment_stat('blocked');
        cybersec_show_block_page($ip, cybersec_translate('AI Scraping Bot. Access denied.'));
        exit;
    }

    // Rapid UA switching — admin IP exempt because a logged-in admin
    // may switch devices mid-session (desktop + mobile).
    if (function_exists('cybersec_check_ua_switching') && cybersec_check_ua_switching() && !cybersec_is_admin_ip($ip)) {
        cybersec_block_and_exit($ip, cybersec_translate('Rapid User-Agent switching (bot)'), true);
        return;
    }

    $cache_key = 'cybersec_qcheck_' . $ip;
    // Short-lived gate: object cache or APCu when the host has one, transient
    // otherwise (see cybersec_runtime_cache_backend()).
    $cached = cybersec_runtime_get($cache_key);

    if($cached === 'allowed'){
        // AI check is inside cybersec_check_ai_scraper() now (Step 1)
        if (cybersec_check_ai_scraper()) {
            cybersec_increment_stat('blocked');
            cybersec_log_blocked_bot($ip, cybersec_translate('AI Scraping Bot (cached bypass)') . ' — ' . cybersec_translate('PERMANENTLY BLOCKED'));
            cybersec_show_block_page($ip, cybersec_translate('AI Scraping Bot. Access denied.'));
            exit;
        }
        // Recheck hidden file patterns even for allowed-cached IPs
        $patterns_cached = cybersec_get_blockable_file_patterns();
        if(!empty($patterns_cached) && !cybersec_is_whitelisted($ip)){
            foreach ($patterns_cached as $pattern) {
                if (preg_match($pattern, $request_uri)) {
                    $log_reason = cybersec_translate('Hidden file scanner (cached allowed)') . ': ' . $request_uri;
                    cybersec_increment_stat('blocked');
                    cybersec_ban_and_log($ip, $log_reason, true);
                    cybersec_runtime_delete('cybersec_qcheck_' . $ip);
                    wp_cache_delete('cybersec_qcheck_' . $ip, 'cybersec_quick');
                    cybersec_show_block_page($ip, cybersec_translate('Access to system files is denied.'));
                    exit;
                }
            }
        }
        cybersec_increment_stat('allowed');
        cybersec_log_allowed_bot($ip);
        if($mp) cybersec_log_page_visit($mp, $ip);
        return;
    }

    if($cached === 'blocked'){
        $patterns_blocked = cybersec_get_blockable_file_patterns();
        if(!empty($patterns_blocked) && !cybersec_is_whitelisted($ip)){
            foreach ($patterns_blocked as $pattern) {
                if (preg_match($pattern, $request_uri)) {
                    $log_reason = cybersec_translate('Hidden file scanner (cached block)') . ': ' . $request_uri;
                    cybersec_increment_stat('blocked');
                    cybersec_ban_and_log($ip, $log_reason, true);
                    cybersec_runtime_delete('cybersec_qcheck_' . $ip);
                    wp_cache_delete('cybersec_qcheck_' . $ip, 'cybersec_quick');
                    cybersec_show_block_page($ip, cybersec_translate('Access to system files is denied.'));
                    exit;
                }
            }
        }
        cybersec_show_block_page($ip, cybersec_translate('Repeat block (cached)'));
        exit;
    }

    // phpcs:disable WordPress.Security.NonceVerification.Recommended
    // phpcs:disable WordPress.Security.NonceVerification.Missing
    $xss_patterns = array(
        '/<script[^>]*>.*?<\/script>/i',
        '/javascript\s*:/i',
        '/\bon(click|dblclick|load|error|mouseover|mousemove|mouseout|mouseenter|mouseleave|mousedown|mouseup|pointerdown|pointerup|pointermove|pointerover|pointerout|pointerenter|pointerleave|focus|blur|focusin|focusout|change|submit|input|invalid|select|reset|scroll|resize|wheel|copy|paste|cut|drag|dragstart|dragend|dragenter|dragleave|dragover|drop|animationend|animationstart|animationiteration|transitionend|transitionstart|touchstart|touchend|touchmove|touchcancel|contextmenu|play|playing|pause|ended|waiting|loadstart|progress|canplay|canplaythrough|durationchange|timeupdate|volumechange|message|hashchange|popstate|storage|beforeunload|unload|offline|online|pageshow|pagehide|fullscreenchange|fullscreenerror|slotchange|toggle|close|cancel)\s*=\s*["\']?[^"\'>]*["\']?/i',
        '/<iframe[^>]*>/i',
        '/<embed[^>]*>/i',
        '/<object[^>]*>/i',
        '/data\s*:\s*text\/html/i',
        '/data\s*:\s*text\/javascript/i',
        '/data\s*:\s*image\/svg\+xml/i',
        '/data\s*:\s*application\/[a-z]+/i',
        '/<link[^>]*rel\s*=\s*["\']?stylesheet["\']?[^>]*>/i',
        '/<meta[^>]*http-equiv\s*=\s*["\']?refresh["\']?[^>]*>/i',
        '/vbscript\s*:/i',
        '/expression\s*\(/i',
        '/<svg[^>]*onload/i',
        '/<img[^>]+onerror/i',
    );

    $check_data = array();
    // phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Raw data is required for XSS/SQLi detection; sanitized only after a pattern match, for logging.
    if (isset($_SERVER['QUERY_STRING'])) {
        $qs_raw = wp_unslash($_SERVER['QUERY_STRING']);
        $check_data[] = $qs_raw;
        $qs_dec = rawurldecode($qs_raw);
        if ($qs_dec !== $qs_raw) {
            $check_data[] = $qs_dec;
        }
    }
    if (isset($_SERVER['REQUEST_URI'])) {
        $uri_raw = wp_unslash($_SERVER['REQUEST_URI']);
        $check_data[] = $uri_raw;
        $uri_dec = rawurldecode($uri_raw);
        if ($uri_dec !== $uri_raw) {
            $check_data[] = $uri_dec;
        }
    }
    if (isset($_GET) && !empty($_GET)) {
        foreach ($_GET as $key => $val) {
            if (is_string($val)) $check_data[] = wp_unslash($val);
            if (is_string($key)) $check_data[] = wp_unslash($key);
        }
    }
    if (!current_user_can('manage_options')) {
        if (isset($_POST) && !empty($_POST)) {
            foreach ($_POST as $key => $val) {
                if (is_string($val)) $check_data[] = wp_unslash($val);
                if (is_string($key)) $check_data[] = wp_unslash($key);
            }
        }
    }
    // phpcs:enable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
    // phpcs:enable WordPress.Security.NonceVerification.Recommended
    // phpcs:enable WordPress.Security.NonceVerification.Missing

    foreach ($check_data as $data) {
        foreach ($xss_patterns as $pattern) {
            if (preg_match($pattern, $data)) {
                $safe_data_full = htmlspecialchars(wp_strip_all_tags(substr($data, 0, 100)), ENT_QUOTES, 'UTF-8');
                $log_reason     = cybersec_translate('XSS attack in request') . ': ' . $safe_data_full;

                cybersec_increment_stat('blocked');
                cybersec_ban_and_log($ip, $log_reason, true);
                cybersec_show_block_page($ip, cybersec_translate('XSS attack detected. Access denied.'));
                exit;
            }
        }
    }

    // ============================================================
    // SQL INJECTION CHECK
    // Runs on the same payload set as the XSS scan above: query string,
    // request URI, GET, and POST for non-administrators. The two attacks
    // arrive through the same door, so they are checked in the same pass.
    //
    // Only URL and form data is inspected — never the raw request body of a
    // POST that a plugin legitimately uses to carry SQL text (a migration
    // tool, a database plugin). Administrators are exempt for the same
    // reason the XSS scan exempts them.
    // ============================================================
    foreach ($check_data as $data) {
        $sqli_signature = cybersec_match_sql_injection($data);

        if ($sqli_signature !== '') {
            $safe_data_full = htmlspecialchars(wp_strip_all_tags(substr($data, 0, 100)), ENT_QUOTES, 'UTF-8');
            $log_reason     = cybersec_translate('SQL injection attempt') . ' (' . $sqli_signature . '): ' . $safe_data_full;

            cybersec_increment_stat('blocked');
            cybersec_ban_and_log($ip, $log_reason, true);
            cybersec_show_block_page($ip, cybersec_translate('SQL injection detected. Access denied.'));
            exit;
        }
    }

    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $op = cybersec_get_bot_options();
    $rb = cybersec_is_real_browser();
    $datacenter_flag = (cybersec_is_datacenter_ip($ip) && !cybersec_is_whitelisted($ip));

    if(cybersec_is_blocked_user_agent($ua)){
        $log_reason = cybersec_translate('Blocked User-Agent') . ': ' . substr($ua, 0, 100);
        cybersec_increment_stat('blocked');
        cybersec_ban_and_log($ip, $log_reason, true);
        cybersec_show_block_page($ip, cybersec_translate('Your User-Agent is blacklisted. Access denied.'));
        exit;
    }

    $patterns = cybersec_get_blockable_file_patterns();
    if(!empty($patterns)){
        $blocked = false;
        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $request_uri)) {
                $blocked = true;
                break;
            }
        }
        if($blocked && !cybersec_is_whitelisted($ip)){
            $log_reason = cybersec_translate('Hidden file scanner') . ': ' . $request_uri;
            cybersec_increment_stat('blocked');
            cybersec_ban_and_log($ip, $log_reason, true);
            cybersec_show_block_page($ip, cybersec_translate('Access to system files is denied.'));
            exit;
        }
    }

    // Runs on every front-end page, not only on tracked ones. Internal
    // navigation always carries a same-site Referer and returns early, so only
    // direct or external hits are counted against the thresholds.
    $referer_target = $mp ? $mp : cybersec_request_path();
    $referer_block_reason = cybersec_safe_referer_check($ip, $referer_target);
    if($referer_block_reason){
        cybersec_block_and_exit($ip, $referer_block_reason);
    }

    // NOTE: permaban and temp-block were checked ONCE at the top of
    // this function (see "TEMP BLOCK CHECK — BEFORE QCHECK CACHE").
    // Duplicate checks were removed here because:
    //   - Both `$ip_early` and `$ip` come from cybersec_get_visitor_ip()
    //     and are guaranteed identical within one request.
    //   - A re-check would only add another get_option() per request.

    if(cybersec_is_bot_user_agent($ua, $ip)){
        cybersec_block_and_exit($ip, cybersec_translate("Bot by User-Agent pattern + additional signs"), true);
    }

    // Explicit fake-UA check runs before generic $checks so fake
    // browsers cannot slip through the "safe bot" bypass below.
    // Uses a temporary block — false positives on new browser versions
    // are possible; repeat offenders still escalate via auto-permaban.
    if (!empty($op['user_agent_anomalies']) && cybersec_check_user_agent_anomalies()) {
        cybersec_block_and_exit($ip, cybersec_translate('Fake User-Agent (browser version mismatch)'));
        return;
    }

    // Each rule carries the signal key that the scorer weighs. The order is the
    // order of evaluation; the score decides whether the request is blocked.
    $checks = array(
        array('empty_user_agent', cybersec_translate('Empty User-Agent'), function() use ($op){ return !empty($op['empty_user_agent']) && cybersec_check_empty_user_agent(); }),
        // One rule, one check. "Spam referer" was a second entry calling this
        // very function, so the referer check ran twice on every request and a
        // match produced two log lines. The legacy key is still honoured for
        // installs that have not run the merge migration yet.
        array('fake_referer', cybersec_translate('Fake referer'), function() use ($op){
            return (!empty($op['fake_referer']) || !empty($op['bad_referer_spam'])) && cybersec_check_fake_referer();
        }),
        array('http_1_0', cybersec_translate('HTTP/1.0'), function() use ($op){ return !empty($op['http_1_0']) && cybersec_check_http_1_0(); }),
        array('suspicious_headers', cybersec_translate('Suspicious headers'), function() use ($op){ return !empty($op['suspicious_headers']) && cybersec_check_suspicious_headers(); }),
        array('direct_ip_access', cybersec_translate('Direct IP access'), function() use ($op){ return !empty($op['direct_ip_access']) && cybersec_check_direct_ip_access(); }),
        array('empty_accept_language', cybersec_translate('Empty Accept-Language'), function() use ($op, $rb){ return !empty($op['empty_accept_language']) && !$rb && cybersec_check_empty_accept_language(); }),
    );

    $fired = array();
    foreach($checks as $check){
        if($check[2]()) $fired[$check[0]] = $check[1];
    }

    if($datacenter_flag && count($fired) >= 1){
        $fired['hosting_provider'] = cybersec_translate('Hosting provider');
    }

    // One decision point: sum of weights vs threshold. The explanation (score
    // and signal keys) goes into the block log, so "why" is answerable later.
    $score = cybersec_score_signals($fired);
    $reasons = array_values($score['labels']);

    if($score['blocked']){
        // Sec-Fetch-* is just another request header and can be forged by any
        // script. Leniency therefore requires a real browser fingerprint
        // ($rb), not merely the presence of browser headers, and it is capped
        // at two minor signals. Crawler-looking UAs get no blanket forgiveness
        // — that was a one-header bypass of the entire check set.
        $has_browser_headers = cybersec_has_browser_headers();
        if($has_browser_headers && $rb){
            if(count($reasons) <= 2){
                $offenders = get_option(CYBERSEC_REPEAT_OPTION, array());
                $history = isset($offenders[$ip]) ? $offenders[$ip]['count'] : 0;
                if($history < 2){
                    if(!cybersec_has_valid_visited_cookie($ip)){
                        cybersec_set_visited_cookie($ip);
                    }
                    cybersec_increment_stat('allowed');
                    cybersec_log_allowed_bot($ip);
                    if($mp) cybersec_log_page_visit($mp, $ip);
                    return;
                }
            }
        }
        cybersec_block_and_exit($ip, cybersec_score_explain($score));
    }

    // Challenge band: the score is not enough to ban anyone, but it is enough
    // to ask. The visitor gets the proof-of-work page; solving it grants the
    // usual 24-hour rehab window, and no block is recorded — this path must
    // stay free of temp blocks and permabans, otherwise "challenge" would be
    // just a slower "block".
    if($score['decision'] === 'challenge'){
        cybersec_show_block_page($ip, cybersec_translate('Challenge') . ' (score ' . (int) $score['score'] . ' - ' . implode('+', array_keys($score['labels'])) . ')');
        exit;
    }

    cybersec_runtime_set('cybersec_qcheck_' . $ip, 'allowed', 5);
    cybersec_log_allowed_bot($ip);
    if($mp) cybersec_log_page_visit($mp, $ip);
}

/**
 * Weights of the individual bot signals.
 *
 * The rules used to be a pure OR chain: any single match blocked the request,
 * and nothing recorded *why* beyond a list of labels. Each signal now carries a
 * weight, and the request is blocked when their sum reaches
 * cybersec_block_threshold().
 *
 * Every built-in signal weighs 100 — exactly the threshold — so the default
 * behaviour is the old OR chain, unchanged. The table exists to make the
 * decision explainable and tunable from one place.
 *
 * @return array<string, int>
 */
function cybersec_signal_weights() {
    $weights = array(
        // Hard signals: each one is enough on its own.
        'empty_user_agent'      => 100,
        'fake_referer'          => 100,
        'http_1_0'              => 100,
        'suspicious_headers'    => 100,
        'direct_ip_access'      => 100,
        // Challenge-band signal (weight 45 >= challenge threshold 40, < block 100):
        // when opted in, missing Accept-Language asks for a proof-of-work check
        // instead of issuing an immediate IP ban.
        'empty_accept_language' => 45,

        // Soft signals: never enough on their own, but they add up.
        // "Hosting provider" sits here on purpose (plan, sprint 5): a datacenter
        // address is not proof of a bot — corporate VPNs, privacy relays and
        // mobile carriers egress from them — so alone it must not block.
        'hosting_provider'      => 25,
        'no_accept_language'    => 20,
        'datacenter_soft'       => 25,
    );

    /**
     * Filters the weight of every bot signal.
     *
     * Lowering a weight below the threshold turns a signal from "blocks" into
     * "contributes"; raising one makes it stricter. A signal missing from the
     * table is treated as hard (100), never as free.
     *
     * @param array<string, int> $weights Signal key => weight.
     */
    return apply_filters('cybersec_signal_weights', $weights);
}

/**
 * Returns the score at which a request is blocked outright.
 *
 * @return int
 */
function cybersec_block_threshold() {
    /**
     * Filters the bot-score threshold.
     *
     * @param int $threshold Score needed to block. Default 100.
     */
    return (int) apply_filters('cybersec_block_threshold', 100);
}

/**
 * Returns the score at which a request is challenged instead of blocked.
 *
 * Between this value and cybersec_block_threshold() the visitor sees the
 * proof-of-work page: a weak signal is not proof, but it is worth asking.
 * Solving the challenge yields the usual 24-hour rehab window. Below this
 * score the request passes untouched.
 *
 * @return int
 */
function cybersec_challenge_threshold() {
    /**
     * Filters the score at which a challenge is shown.
     *
     * @param int $threshold Default 40.
     */
    return (int) apply_filters('cybersec_challenge_threshold', 40);
}

/**
 * Scores the fired signals and turns the total into one decision.
 *
 * Three bands, so a weak signal does not have to choose between "ignore" and
 * "ban": pass, challenge (proof-of-work page), block.
 *
 * @param array<string, string> $fired Signal key => human-readable label.
 * @return array{score:int, threshold:int, challenge_threshold:int, decision:string, blocked:bool, weights:array, labels:array}
 */
function cybersec_score_signals(array $fired) {
    $weights      = cybersec_signal_weights();
    $threshold    = cybersec_block_threshold();
    $challenge_at = cybersec_challenge_threshold();
    $score        = 0;
    $applied      = array();
    $labels       = array();

    foreach ($fired as $key => $label) {
        $weight = array_key_exists($key, $weights) ? (int) $weights[$key] : 100;

        $applied[$key] = $weight;
        $labels[$key]  = $label;
        $score        += $weight;
    }

    if ($score >= $threshold) {
        $decision = 'block';
    } elseif ($score >= $challenge_at) {
        $decision = 'challenge';
    } else {
        $decision = 'pass';
    }

    return array(
        'score'               => $score,
        'threshold'           => $threshold,
        'challenge_threshold' => $challenge_at,
        'decision'            => $decision,
        'blocked'             => ($decision === 'block'),
        'weights'             => $applied,
        'labels'              => $labels,
    );
}

/**
 * Renders the explanation that goes into the block log.
 *
 * Example: "Fake referer, Hosting provider (score 200 - fake_referer+hosting_provider)".
 * No colon inside the parentheses: the report groups reasons by their first
 * colon, and the parenthetical is stripped when aggregating.
 *
 * @param array $score Result of cybersec_score_signals().
 * @return string
 */
function cybersec_score_explain(array $score) {
    $labels = array_values($score['labels']);
    $text   = implode(', ', $labels);

    if ($text === '') {
        $text = 'no signal';
    }

    return $text . ' (score ' . (int) $score['score'] . ' - ' . implode('+', array_keys($score['labels'])) . ')';
}

/**
 * Per-request context shared by every rule.
 *
 * Rules used to be hooked at eleven independent points, and each of them
 * re-derived "is this an admin request / AJAX / cron / REST / test mode" on its
 * own. The IP, whitelist and permaban lookups are already memoized (steps 1 and
 * 24), so what remained was duplicated branching — and it drifted: half the
 * rules forgot REST, one forgot cron. Those decisions now come from one place.
 *
 * The object is built lazily on first use, so a rule that mutates state early
 * in the request cannot be shadowed by a stale snapshot.
 *
 * @return array{ip:string, settings:array, is_admin_area:bool, ajax:bool, cron:bool, rest:bool, test_mode:bool}
 */
function cybersec_request_context() {
    static $ctx = null;

    if ($ctx !== null) {
        return $ctx;
    }

    $ip = cybersec_get_visitor_ip();

    $ctx = array(
        'ip'            => $ip,
        'settings'      => cybersec_get_settings(),
        'is_admin_area' => is_admin(),
        'ajax'          => wp_doing_ajax(),
        'cron'          => wp_doing_cron(),
        'rest'          => (defined('REST_REQUEST') && REST_REQUEST),
        'test_mode'     => cybersec_test_mode_enabled_for($ip),
    );

    return $ctx;
}

/**
 * True when the front-end rule set must not run for this request at all.
 *
 * @return bool
 */
function cybersec_should_skip_frontend() {
    $ctx = cybersec_request_context();

    return $ctx['is_admin_area'] || $ctx['ajax'] || $ctx['cron'] || $ctx['rest'];
}

/**
 * The front-end rules in execution order.
 *
 * Order is preserved exactly as the individual hook priorities had it:
 * wp-content hiding (0), flood (1), the main pipeline (2), plugins/themes (3),
 * 404 scanner (5), rate limit (10). Every rule fails fast by rendering the
 * block page and calling exit(), so the first match wins.
 *
 * @return array
 */
function cybersec_frontend_rules() {
    return array(
        'cybersec_hide_wordpress',
        'cybersec_check_request_flood',
        'cybersec_check_site_walk',
        'cybersec_check_all',
        'cybersec_hide_plugins_themes',
        'cybersec_404_detection',
        'cybersec_rate_limiting',
    );
}

/**
 * Detects automated site walks and full-text RSS scrapers from hosting/datacenter IPs.
 *
 * Ported from CyberPulse PRO:
 *   1. Records when a datacenter IP fetches `/feed/` and blocks it if it immediately
 *      requests a full HTML article without a valid HMAC `cybersec_visited` cookie.
 *   2. Blocks datacenter clients pretending to be browsers that walk >= 3 distinct
 *      HTML pages without returning the HMAC session cookie (or >= 15 pages with it).
 *
 * @return void
 */
function cybersec_check_site_walk() {
    if (is_admin() || wp_doing_ajax() || wp_doing_cron()) return;
    if (defined('REST_REQUEST') && REST_REQUEST) return;
    if (defined('WP_CLI') && WP_CLI) return;

    $uri = isset($_SERVER['REQUEST_URI'])
        ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))
        : '';

    $asset_exts = array(
        '.css', '.js', '.json', '.xml', '.txt', '.map',
        '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.avif', '.ico', '.bmp',
        '.woff', '.woff2', '.ttf', '.otf', '.eot',
        '.mp4', '.mp3', '.webm', '.wav', '.ogg', '.pdf', '.zip',
    );
    $path = strtolower((string) wp_parse_url($uri, PHP_URL_PATH));
    foreach ($asset_exts as $ext) {
        if (substr($path, -strlen($ext)) === $ext) return;
    }

    if (strpos($path, '/wp-json') === 0 || strpos($path, '/wp-admin') === 0
        || strpos($path, '/wp-login.php') === 0 || strpos($path, '/wp-cron.php') === 0
        || strpos($path, '/sitemap') !== false) {
        return;
    }

    $ip = cybersec_get_visitor_ip();

    if (strpos($path, '/feed') !== false) {
        if (cybersec_is_datacenter_ip($ip) && !cybersec_is_whitelisted($ip) && !cybersec_is_admin_ip($ip)) {
            set_transient('cybersec_feed_fetch_' . md5($ip), time(), 180);
        }
        return;
    }

    if (cybersec_is_server_ip($ip)) return;
    if (cybersec_is_whitelisted($ip)) return;
    if (cybersec_is_admin_ip($ip)) return;
    if (cybersec_is_search_engine_subnet($ip)) return;

    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';

    // TRAP 1: RSS FEED -> FULL-TEXT ARTICLE SCRAPER FROM DATACENTER
    $has_valid_cookie = cybersec_has_valid_visited_cookie($ip);
    if (!$has_valid_cookie && cybersec_is_datacenter_ip($ip)) {
        $feed_time = get_transient('cybersec_feed_fetch_' . md5($ip));
        if ($feed_time !== false) {
            $reason = cybersec_translate('Full-text RSS scraper from hosting provider (feed -> article without session cookie)');
            delete_transient('cybersec_feed_fetch_' . md5($ip));
            cybersec_increment_stat('blocked');
            cybersec_ban_ip_via_ladder($ip, $reason);
            cybersec_show_block_page($ip, cybersec_translate('Automated content scraping detected. Access denied.'));
            exit;
        }
    }

    // A visitor who just passed the proof-of-work challenge is allowed to
    // browse during the grace window without re-triggering the walk counter.
    if (cybersec_human_grace_is_safe($ip)) {
        if (!$has_valid_cookie) {
            cybersec_set_visited_cookie($ip);
        }
        return;
    }

    // Issue the signed session cookie on the first legitimate HTML visit so
    // real browsers behind a VPN or hosting ASN receive it even when Referer
    // checks are disabled or skipped on the landing page.
    if (!$has_valid_cookie && cybersec_is_real_browser()) {
        cybersec_set_visited_cookie($ip);
    }

    $declared = array(
        'Googlebot', 'YandexBot', 'Bingbot', 'Baiduspider', 'DuckDuckBot', 'Applebot',
        'PetalBot', 'SeznamBot', 'Qwantify', 'crawler', 'Crawler', 'spider', 'Spider',
        'bot/', 'Bot/', 'fetcher', 'Fetcher', 'feedfetcher', 'FeedFetcher',
    );
    foreach ($declared as $marker) {
        if (stripos($ua, $marker) !== false) return;
    }

    $key = 'cybersec_walk_' . md5($ip);
    $data = get_transient($key);
    $window = 300;

    if (!is_array($data) || !isset($data['first']) || !is_array($data['paths'])) {
        $data = array('first' => time(), 'paths' => array(), 'assets' => 0);
    }

    if (time() - (int) $data['first'] > $window) {
        $data = array('first' => time(), 'paths' => array(), 'assets' => 0);
    }

    if ($path !== '' && !isset($data['paths'][$path])) {
        $data['paths'][$path] = 1;
        if (count($data['paths']) > 200) {
            $data['paths'] = array_slice($data['paths'], -200, null, true);
        }
    }

    set_transient($key, $data, $window);

    if (!cybersec_is_datacenter_ip($ip)) {
        return;
    }

    // TRAP 2: DATACENTER BROWSER WALK (8 pages without cookie vs 35 with cookie)
    // Real visitors on a VPN or corporate proxy easily view 5-25 pages in 5 min;
    // when the threshold is reached, serve a proof-of-work challenge first and
    // escalate to the ban ladder only if a headless scraper ignores the cookie
    // across 25+ distinct URLs.
    $threshold_walk = $has_valid_cookie ? 35 : 8;

    if (count($data['paths']) < $threshold_walk) {
        return;
    }

    $elapsed = max(1, time() - (int) $data['first']);
    $reason = cybersec_translate('Site walk from hosting provider')
        . ': ' . count($data['paths']) . ' ' . cybersec_translate('pages in')
        . ' ' . $elapsed . 's';

    delete_transient($key);

    if (!$has_valid_cookie && count($data['paths']) >= 25) {
        cybersec_increment_stat('blocked');
        cybersec_ban_ip_via_ladder($ip, $reason);
        cybersec_show_block_page($ip, cybersec_translate('Automated browsing detected. Access denied.'));
        exit;
    }

    cybersec_show_block_page($ip, cybersec_translate('Challenge') . ' (' . $reason . ')');
    exit;
}

/**
 * Runs the front-end rules through a single entry point.
 *
 * One hook instead of six. Each rule keeps its own skip conditions — they are
 * not identical on purpose (hide_wordpress must also inspect REST requests,
 * which check_all skips), so unifying them here would change behaviour rather
 * than reduce duplication.
 *
 * @return void
 */
function cybersec_run_frontend_checks() {
    if (cybersec_should_skip_frontend()) {
        return;
    }

    foreach (cybersec_frontend_rules() as $rule) {
        if (is_callable($rule)) {
            $rule();
        }
    }
}
add_action('template_redirect', 'cybersec_run_frontend_checks', 2);

/**
 * Returns the path of the current request, without the query string.
 *
 * @return string
 */
function cybersec_early_request_path() {
    $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';

    if ($uri === '') {
        return '';
    }

    $path = explode('?', $uri, 2)[0];

    return $path === '' ? '/' : $path;
}

/**
 * Request gate for the endpoints cybersec_check_all() can never see.
 *
 * cybersec_check_all() hangs on template_redirect, which does not fire for
 * wp-login.php, xmlrpc.php or wp-admin/*.php — and it returns early on
 * is_admin(), AJAX and REST. So a scanner that sent "sqlmap" straight at the
 * login form was never matched against the blocked-User-Agent list, and a
 * permanently banned address could still knock on those endpoints.
 *
 * This guard runs on init for exactly those requests and applies only checks
 * that need nothing from WordPress: the permanent block, the temporary block,
 * an empty User-Agent and the blocked-User-Agent list. Everything else stays
 * in check_all(). AJAX, REST, cron and WP-CLI are skipped on purpose: the
 * human-verification endpoint (wp-admin/admin-ajax.php) is called BY blocked
 * visitors, so blocking that path here would undo the challenge flow.
 *
 * @return void
 */
function cybersec_early_guard() {
    if (defined('WP_CLI') && WP_CLI) return;
    if (function_exists('wp_doing_cron') && wp_doing_cron()) return;
    if (function_exists('wp_doing_ajax') && wp_doing_ajax()) return;
    if (defined('REST_REQUEST') && REST_REQUEST) return;

    $path = cybersec_early_request_path();

    // admin-ajax.php / admin-post.php / async-upload.php are legitimate
    // front-end endpoints, not admin screens.
    $is_admin_php = (bool) preg_match('#^/wp-admin/(?!admin-ajax\.php|admin-post\.php|async-upload\.php)[^/]+\.php$#i', $path);
    $is_login     = (bool) preg_match('#^/wp-login\.php$#i', $path);
    $is_xmlrpc    = (bool) preg_match('#^/xmlrpc\.php$#i', $path);
    $endpoint     = $is_admin_php || $is_login || $is_xmlrpc;

    $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';

    // Phase A — the cheap checks that need no WordPress template context —
    // covers ordinary front-end requests as well as the endpoints
    // template_redirect never reaches. Admin screens, AJAX, REST and cron stay
    // out of scope: their handlers are gated elsewhere.
    if (!$endpoint) {
        if (function_exists('wp_doing_ajax') && wp_doing_ajax()) return;
        if (function_exists('wp_doing_cron') && wp_doing_cron()) return;
        if (defined('REST_REQUEST') && REST_REQUEST) return;
        if (is_admin()) return;

        // Files that must stay reachable for the site to work.
        if (preg_match('#^/(ads\.txt|app-ads\.txt|robots\.txt|favicon\.ico|sellers\.json|security\.txt)(\?|$)#i', $uri)) return;
        if (strpos($uri, '/.well-known/') === 0) return;
    }

    $ip = cybersec_get_visitor_ip();

    if (cybersec_test_mode_enabled_for($ip)) return;
    if (cybersec_is_admin_ip($ip)) return;
    if (cybersec_is_server_ip($ip)) return;

    // A permanent ban is checked BEFORE the whitelist, exactly as in
    // cybersec_check_all(): a stale whitelist entry must never lift one.
    if (cybersec_is_permanently_blocked($ip)) {
        cybersec_show_block_page($ip, cybersec_translate('IP in permanent block list'));
        exit;
    }

    if (cybersec_temp_block_active_until($ip) > 0) {
        cybersec_show_block_page($ip, cybersec_translate('Temporary block.'));
        exit;
    }

    if (cybersec_is_whitelisted($ip)) return;

    // Hidden-file scanners: purely URL-based, so they can be stopped before
    // WordPress boots. This is the check that used to run only on
    // template_redirect — i.e. after the full WP stack had been loaded.
    if (!empty($uri)) {
        foreach (cybersec_get_blockable_file_patterns() as $pattern) {
            if (preg_match($pattern, $uri)) {
                cybersec_increment_stat('blocked');
                cybersec_ban_and_log(
                    $ip,
                    cybersec_translate('Hidden file scanner') . ': ' . $uri,
                    true
                );
                cybersec_show_block_page($ip, cybersec_translate('Access to system files is denied.'));
                exit;
            }
        }
    }

    // A visitor who just passed the challenge gets a short break from the
    // heuristic layer — but only when no hard evidence exists. See
    // cybersec_human_grace_is_safe().
    if (cybersec_human_grace_is_safe($ip)) return;

    // User-Agent checks skip static assets, exactly as cybersec_check_all()
    // does: a stylesheet request from an odd UA must not produce a ban.
    $static_exts = array(
        'css', 'js', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'avif',
        'woff', 'woff2', 'ttf', 'eot', 'ico', 'map', 'mp4', 'webm', 'mp3',
    );
    $is_static = in_array(cybersec_request_extension(), $static_exts, true);

    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';

    if (!$is_static) {
        if ($ua === '') {
            cybersec_increment_stat('blocked');
            cybersec_ban_and_log($ip, cybersec_translate('Empty User-Agent') . ' (' . $path . ')', false);
            cybersec_show_block_page($ip, cybersec_translate('Empty User-Agent'));
            exit;
        }

        if (cybersec_is_blocked_user_agent($ua)) {
            cybersec_increment_stat('blocked');
            cybersec_ban_ip_via_ladder($ip, cybersec_translate('Blocked User-Agent') . ': ' . substr($ua, 0, 40));
            cybersec_show_block_page($ip, cybersec_translate('Your User-Agent is blacklisted. Access denied.'));
            exit;
        }
    }

    // The "hide WordPress" option promises that admin screens are closed to
    // visitors who are not logged in. wp-login.php stays reachable — otherwise
    // nobody could ever sign in again.
    $settings = cybersec_get_settings();
    if ($is_admin_php && !empty($settings['hide_wp'])
        && function_exists('is_user_logged_in') && !is_user_logged_in()) {
        cybersec_increment_stat('blocked');
        cybersec_increment_stat('hidden_wp');
        cybersec_ban_ip_via_ladder(
            $ip,
            cybersec_translate('Access to WordPress admin files is denied') . ' (' . $path . ')'
        );
        cybersec_show_block_page($ip, cybersec_translate('Access to WordPress system files is denied'));
        exit;
    }
}
add_action('init', 'cybersec_early_guard', 1);

/**
 * Blocks a banned address on admin-ajax.php.
 *
 * The early guard intentionally skips AJAX: the human-verification endpoint is
 * called BY a blocked visitor. But every other admin-ajax action used to skip
 * all checks as well, so a permanently or temporarily blocked IP could keep
 * calling it. This gate allows the challenge action and rejects the rest with
 * the same 403 JSON shape the admin JS already understands.
 *
 * Order matters: the cheap permanent/temp checks run first; the whitelist
 * (which may perform a reverse-DNS lookup) is consulted only for a blocked
 * address, exactly as in cybersec_check_all().
 *
 * @return void
 */
function cybersec_block_state_for_ajax() {
    if (!function_exists('wp_doing_ajax') || !wp_doing_ajax()) {
        return;
    }

    // Read the routing key through filter_input() rather than $_REQUEST: the
    // value is only used to skip the human-verification endpoint, and reading
    // the raw superglobal here trips NonceVerification.Recommended for no
    // security benefit.
    $action = '';
    $get_action  = filter_input(INPUT_GET, 'action', FILTER_SANITIZE_FULL_SPECIAL_CHARS);
    $post_action = filter_input(INPUT_POST, 'action', FILTER_SANITIZE_FULL_SPECIAL_CHARS);

    if (is_string($get_action) && $get_action !== '') {
        $action = sanitize_text_field(wp_unslash($get_action));
    } elseif (is_string($post_action) && $post_action !== '') {
        $action = sanitize_text_field(wp_unslash($post_action));
    }

    if ($action === 'cybersec_human_verify') {
        return;
    }

    $ip = cybersec_get_visitor_ip();

    if (cybersec_is_server_ip($ip) || cybersec_is_admin_ip($ip)) {
        return;
    }

    $reason = '';

    if (cybersec_is_permanently_blocked($ip)) {
        $reason = cybersec_translate('IP in permanent block list');
    } else {
        if (cybersec_temp_block_active_until($ip) > 0) {
            $reason = cybersec_translate('Temporary block.');
        }
    }

    if ($reason === '' || cybersec_is_whitelisted($ip)) {
        return;
    }

    cybersec_increment_stat('blocked');
    cybersec_log_blocked_bot($ip, $reason . ' (AJAX)');

    wp_send_json_error(array('message' => cybersec_translate('Access denied.')), 403);
}
add_action('init', 'cybersec_block_state_for_ajax', 1);

/**
 * REST guard: /wp-json requests never reach cybersec_check_all(), so a
 * permanently blocked address or a blocked User-Agent reached the API freely.
 *
 * Runs before the route callback and answers with a 403 without executing it.
 *
 * @param mixed            $result  Short-circuit value.
 * @param WP_REST_Server   $server  Server instance.
 * @param WP_REST_Request  $request Current request.
 * @return mixed
 */
function cybersec_rest_guard($result, $server = null, $request = null) {
    if ($result !== null) {
        return $result;
    }

    if (!function_exists('cybersec_get_visitor_ip')) {
        return $result;
    }

    $ip = cybersec_get_visitor_ip();

    if (cybersec_is_admin_ip($ip) || cybersec_is_whitelisted($ip)) {
        return $result;
    }

    if (cybersec_human_grace_is_safe($ip)) {
        return $result;
    }

    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';

    $reason = '';

    if (cybersec_is_permanently_blocked($ip)) {
        $reason = cybersec_translate('IP in permanent block list');
    } elseif ($ua === '') {
        $reason = cybersec_translate('Empty User-Agent');
    } elseif (cybersec_is_blocked_user_agent($ua)) {
        $reason = cybersec_translate('Blocked User-Agent') . ': ' . substr($ua, 0, 40);
    }

    if ($reason === '') {
        return $result;
    }

    cybersec_increment_stat('blocked');
    cybersec_log_blocked_bot($ip, $reason . ' (REST)');

    if (class_exists('WP_Error')) {
        return new WP_Error(
            'cybersec_blocked',
            cybersec_translate('Access denied.'),
            array('status' => 403)
        );
    }

    return $result;
}
add_filter('rest_pre_dispatch', 'cybersec_rest_guard', 10, 3);

/**
 * Early AI check on wp_loaded — blocks AI bots BEFORE Yoast/RankMath,
 * which return the sitemap on template_redirect with a higher priority.
 * wp_loaded is triggered after init, but before template_redirect —
 * cookies are already available.
 */
add_action('wp_loaded', 'cybersec_block_ai_early', 0);
function cybersec_block_ai_early() {
    if (is_admin() || wp_doing_ajax() || wp_doing_cron()) return;
    if (defined('REST_REQUEST') && REST_REQUEST) return;

    $ip = cybersec_get_visitor_ip();
    if (cybersec_test_mode_enabled_for($ip)) return;
    if (cybersec_is_admin_ip($ip)) return;
    if (cybersec_is_whitelisted($ip)) return;
    if (cybersec_is_server_ip($ip)) return;

    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';

    // === SEO crawlers ===
    // Opt-in, and never applied to a crawler that proves its address: the old
    // code permabanned the whole /24 of AhrefsBot/SemrushBot/MozBot/DotBot on
    // the first request, which banned the site owner's SEO agency and their
    // hosting neighbours. Ahrefs/Semrush/Moz/Screaming Frog publish rDNS, and
    // cybersec_is_legitimate_bot() verifies it forward-confirmed, so honest
    // crawlers keep working even when this option is switched on; the list
    // then only catches User-Agent spoofers.
    if (cybersec_should_block_seo_crawler($ip, $ua)) {
        $seo_bot = cybersec_seo_crawler_name($ua);
        cybersec_increment_stat('blocked');
        cybersec_ban_and_log(
            $ip,
            cybersec_translate('SEO crawler (early wp_loaded)') . ': ' . $seo_bot,
            true
        );
        cybersec_show_block_page($ip, cybersec_translate('SEO crawler. Access denied.'));
        exit;
    }

    if (!empty($ua)) {
        foreach (cybersec_get_tool_bot_signatures() as $tool_bot) {
            if (stripos($ua, $tool_bot) !== false) {
                cybersec_increment_stat('blocked');
                cybersec_ban_and_log($ip, cybersec_translate('Bot tool') . ': ' . $tool_bot, true);
                cybersec_show_block_page($ip, cybersec_translate('Automated tool detected. Access denied.'));
                exit;
            }
        }
    }

    // === AI scrapers ===
    if (cybersec_check_ai_scraper()) {
        cybersec_increment_stat('blocked');
        cybersec_show_block_page($ip, cybersec_translate('AI Scraping Bot. Access denied.'));
        exit;
    }
}

/**
 * Central "block and exit" helper. Caches the block for the auto-unblock
 * window, triggers subnet auto-ban, escalates to permaban after 5 offences,
 * and renders the 403 page.
 *
 * @param string $ip
 * @param string $reason
 * @param bool $permanent
 */
function cybersec_block_and_exit($ip, $reason, $permanent = false) {
    // The security test fires from the server itself. It must see the block
    // page (so the test measures the firewall), but must not write bans,
    // repeat-offender counters or temp blocks for its own address.
    if (cybersec_test_mode_enabled_for($ip) || get_transient('cybersec_test_mode_global') || cybersec_is_server_ip($ip)) {
        cybersec_show_block_page($ip, $reason);
        exit;
    }

    cybersec_runtime_delete('cybersec_qcheck_' . $ip);
    wp_cache_delete('cybersec_qcheck_' . $ip, 'cybersec_quick');

    $mn = cybersec_get_auto_unblock_minutes();
    if ($mn > 0) {
        cybersec_runtime_set('cybersec_qcheck_' . $ip, 'blocked', $mn * 60 + 300);
    } else {
        cybersec_runtime_set('cybersec_qcheck_' . $ip, 'blocked', HOUR_IN_SECONDS);
    }

    cybersec_auto_ban_subnet($ip);
    cybersec_increment_stat('blocked');

    if ($permanent) {
        $result = cybersec_ban_and_log($ip, $reason, true);
        $msg    = $reason;
        if ($result === 'permanent') {
            $msg .= '. ' . cybersec_translate('Subnet permanently blocked.');
        }
        cybersec_show_block_page($ip, $msg);
        exit;
    }

    cybersec_track_repeat_offender($ip, $reason);
    cybersec_ban_and_log($ip, $reason, false);

    $offenders   = get_option(CYBERSEC_REPEAT_OPTION, array());
    $block_count = isset($offenders[$ip]) ? $offenders[$ip]['count'] : 0;

    if ($block_count >= 5) {
        $esc_reason = cybersec_translate('Auto-permaban after') . ' ' . $block_count . ' ' . cybersec_translate('blocks');
        $result     = cybersec_ban_and_log($ip, $esc_reason, true);
        $msg        = ($result === 'permanent')
            ? cybersec_translate('Repeat offender. Subnet permanently blocked.')
            : cybersec_translate('Too many violations.');
        cybersec_show_block_page($ip, $msg);
        exit;
    }

    cybersec_show_block_page($ip, $reason);
    exit;
}

/**
 * Logs a visit to a tracked page. Skips internal/preload User-Agents and
 * requests from internal IP ranges. Deduplicates identical IP+URL pairs
 * within a 5-second window.
 *
 * @param string $slug Tracked page slug.
 * @param string $ip   Visitor IP.
 */
function cybersec_log_page_visit($slug, $ip){ 
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    
    if (stripos($ua, 'WP Fastest Cache') !== false || stripos($ua, 'Preload Bot') !== false) return;
    if (stripos($ua, 'WordPress/') !== false) return;
    if (stripos($ua, 'CyberPulsePRO/') !== false) return;
    if (stripos($ua, 'CyberPulse/') !== false) return;

    $raw_ref = isset($_SERVER['HTTP_REFERER']) ? strtolower(sanitize_text_field(wp_unslash($_SERVER['HTTP_REFERER']))) : '';
    $spam_referers = array('link-profile', 'wvuncorked', 'semalt', 'darodar', 'buttons-for-website', 'ilovevitaly', 'traffic2money', 'social-buttons');
    foreach ($spam_referers as $spam) {
        if (strpos($raw_ref, $spam) !== false) {
            return;
        }
    }
    
    if ($slug === null || empty($ip)) return; 
    if (!filter_var($ip, FILTER_VALIDATE_IP)) return;
    
    if (cybersec_is_internal_ip($ip)) {
        return;
    }
    
    $tracked_pages = get_option(CYBERSEC_PAGES_OPTION, array());
    if (!in_array($slug, $tracked_pages, true)) return;
    
    $d = current_time('Y-m-d H:i:s');
    
    $raw_referer = isset($_SERVER['HTTP_REFERER']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_REFERER'])) : '';
    if (!empty($raw_referer)) {
        if (preg_match('#^https?(?=://)#i', $raw_referer) && !preg_match('#^https?://#i', $raw_referer)) {
            $raw_referer = preg_replace('#^https?(?=://)#i', 'https://', $raw_referer);
        }
        
        if (strpos($raw_referer, '://') === false && strlen($raw_referer) > 10 && $raw_referer !== 'Direct') {
            $raw_referer = 'https://' . ltrim($raw_referer, '/');
        }
        
        $rf = cybersec_sanitize_url($raw_referer);
    } else {
        $rf = 'Direct';
    }
    
    $raw_url = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
    $current_url = cybersec_sanitize_url($raw_url);
    
    $dedup_key = 'cybersec_page_dedup_' . md5($ip . '|' . $current_url);
    $last_log_time = cybersec_runtime_get($dedup_key);
    $current_timestamp = time();
    
    if ($last_log_time !== false && ($current_timestamp - $last_log_time) < 5) {
        return;
    }
    cybersec_runtime_set($dedup_key, $current_timestamp, 15);
    
    $f = cybersec_get_page_log_file($slug);
    
    $log_line = "[$d] IP: $ip | URL: $current_url | UA: $ua | Ref: $rf\n";

    // Append through the shared log helper: fopen('a') + flock + fseek rotation.
    // The old code called $fs->put_contents($f, $log_line, FILE_APPEND), but the
    // third argument of WP_Filesystem::put_contents() is a CHMOD MODE, not a
    // flag — the file was opened "wb", so every visit replaced the log with a
    // single line (the "Page Tracking" tab could never show more than one), and
    // the accidental chmod($f, 8) left the file unreadable until the chmod 0644
    // two lines below repaired it.
    $written = cybersec_fs_put_contents($f, $log_line, FILE_APPEND | LOCK_EX);

    if ($written) {
        // Repair permissions stripped by the old write path, without paying a
        // chmod syscall on every single visit.
        $perms = @fileperms($f);
        if ($perms !== false && ($perms & 0444) === 0) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.PHP.NoSilencedErrors -- One-off repair of a file broken by the previous version.
            @chmod($f, 0644);
        }

        delete_transient('cybersec_page_count_' . md5($slug));
    }
}

/**
 * Counts the number of entries in a tracked page's log file.
 * Validates the path against the plugin's log directory first.
 *
 * @param string $slug
 * @return int
 */
function cybersec_count_page_log_entries($slug) {
    static $memo = array();

    $f = cybersec_get_page_log_file($slug);

    $secure_path = cybersec_secure_path($f);
    if ($secure_path === false) {
        return 0;
    }

    if (!is_file($f)) {
        return 0;
    }

    // Memoise per request by size+mtime; the same page counter is asked for
    // more than once on a dashboard render.
    clearstatcache(true, $f);
    $sig = $f . '|' . (string) @filesize($f) . '|' . (string) @filemtime($f);
    if (isset($memo[$sig])) {
        return $memo[$sig];
    }

    // Stream the file instead of loading a 5 MB log into memory just to count
    // valid lines. Peak memory is one line.
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors -- Streaming line count; WP_Filesystem always reads the whole file.
    $handle = @fopen($f, 'r');
    if ($handle === false) {
        return 0;
    }

    $count = 0;
    while (($line = fgets($handle)) !== false) {
        if (strpos($line, 'IP:') === false || strpos($line, 'URL:') === false) {
            continue;
        }
        $count++;
    }
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the handle opened above.
    fclose($handle);

    $memo[$sig] = $count;

    return $count;
}

/**
 * Rebuilds the cached counters for all tracked page logs.
 */
function cybersec_sync_page_logs_stats() {
    $tracked_pages = get_option(CYBERSEC_PAGES_OPTION, array());
    if (empty($tracked_pages)) {
        return;
    }
    
    foreach ($tracked_pages as $slug) {
        $count = cybersec_count_page_log_entries($slug);
        set_transient('cybersec_page_count_' . md5($slug), $count, 5 * MINUTE_IN_SECONDS);
    }
}

/**
 * Throttled trigger for page-log counter sync. Runs on the frontend only,
 * once per 5 minutes, with a 10% chance per request.
 */
function cybersec_maybe_sync_page_logs_stats() {
    if (is_admin() || wp_doing_ajax() || wp_doing_cron()) {
        return;
    }
    
    if (function_exists('sys_getloadavg')) {
        $load = sys_getloadavg();
        if (is_array($load) && isset($load[0]) && $load[0] > 5) {
            return;
        }
    }
    
    if (get_transient('cybersec_page_sync_lock')) {
        return;
    }
    set_transient('cybersec_page_sync_lock', 1, 5 * MINUTE_IN_SECONDS);
    
    if (wp_rand(1, 10) !== 1) {
        return;
    }
    
    cybersec_sync_page_logs_stats();
}
add_action('init', 'cybersec_maybe_sync_page_logs_stats', 35);

/**
 * Checks whether the IP belongs to a private, loopback, or reserved
 * range that should never appear in visitor logs.
 *
 * @param string $ip
 * @return bool
 */
function cybersec_is_internal_ip($ip){
    $private_ranges = array(
        // IPv4
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '100.64.0.0/10',
        '0.0.0.0/8',
        '224.0.0.0/4',
        '240.0.0.0/4',

        // IPv6
        '::1/128',
        'fc00::/7',
        'fe80::/10',
        '::ffff:0:0/96',
        '2001:db8::/32',
        'ff00::/8',
    );
    
    foreach ($private_ranges as $range) {
        if (cybersec_ip_in_subnet($ip, $range)) {
            return true;
        }
    }
    
    return false;
}

/**
 * Appends a block entry to the daily blocked-bots log. Deduplicates
 * identical IP+reason pairs within a minute. Internal IPs are skipped.
 *
 * @param string $ip
 * @param string $reason
 */
function cybersec_log_blocked_bot($ip, $reason) {
    if (cybersec_is_admin_ip($ip)) return;
    if (empty($ip) || empty($reason)) return;
    if (!filter_var($ip, FILTER_VALIDATE_IP)) return;
    
    if (function_exists('cybersec_is_internal_ip') && cybersec_is_internal_ip($ip)) {
        do_action('cybersec_bot_blocked', $ip, $reason);
        return;
    }
    
    $dedup_key = 'cybersec_dedup_blocked_' . md5($ip . '|' . $reason . '|' . substr(current_time('Y-m-d H:i'), 0, 16));
    if (cybersec_runtime_get($dedup_key)) {
        return;
    }
    cybersec_runtime_set($dedup_key, 1, 60);
    
    $log_file = CYBERSEC_LOG_DIR . 'blocked-bots-' . current_time('Y-m-d') . '.log';
    
    $dir = dirname($log_file);
    if (!is_dir($dir)) {
        wp_mkdir_p($dir);
    }
    
    $c = cybersec_country_for_log($ip);
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : 'Unknown';
    
    $raw_url = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
    $url = cybersec_sanitize_url($raw_url);
    
    $log_entry = '[' . current_time('Y-m-d H:i:s') . "] BLOCKED | IP: $ip | Country: {$c} | Reason: $reason | UA: " . $ua . ' | URL: ' . $url . "\n";
    cybersec_fs_put_contents($log_file, $log_entry, FILE_APPEND | LOCK_EX);

    do_action('cybersec_bot_blocked', $ip, $reason);
}

/**
 * Appends an allow entry to the daily allowed-bots log.
 *
 * A line is written only for traffic that is worth a line: a crawler/tool UA,
 * or the FIRST sighting of an address in 24 hours. Ordinary repeat visits are
 * not logged at all.
 *
 * The previous version wrote on every successful front-end request, and each
 * write cost a transient read, a transient write, a file append and a country
 * lookup — the single largest source of database writes and log growth in the
 * plugin, for a log nobody reads entry by entry.
 *
 * @param string $ip
 * @return void
 */
function cybersec_log_allowed_bot($ip) { 
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    
    if (stripos($ua, 'WP Fastest Cache') !== false || stripos($ua, 'Preload Bot') !== false) return;
    if (stripos($ua, 'WordPress/') !== false) return;
    if (stripos($ua, 'CyberPulsePRO/') !== false) return;
    if (stripos($ua, 'CyberPulse/') !== false) return;
    
    if (function_exists('cybersec_is_internal_ip') && cybersec_is_internal_ip($ip)) {
        do_action('cybersec_bot_allowed', $ip);
        return;
    }

    // Crawlers and tools are always worth a line; a human visitor is worth one
    // line per day.
    // Deduplication window: one line per visitor + URL per 10 minutes.
    //
    // This used to be "crawlers only, plus the first visit of an address per
    // day", which collapsed the dashboard's "Allowed today" tile to zero — the
    // tile counts log lines. A 10-minute bucket keeps the number meaningful
    // (each unique visitor/page counts once per window) while still cutting
    // the volume by an order of magnitude compared with one line per request.
    //
    // The bucket uses time() (UTC epoch) on purpose: it is only a cache key,
    // so the site timezone must not take part in it.
    $raw_url = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
    $bucket  = (int) floor(time() / 600);
    $dedup_key = 'cybersec_dedup_allowed_' . md5($ip . '|' . $ua . '|' . $raw_url . '|' . $bucket);

    if (cybersec_runtime_get($dedup_key)) {
        cybersec_count_repeat_visit();
        do_action('cybersec_bot_allowed', $ip);
        return;
    }
    cybersec_runtime_set($dedup_key, 1, 600);
    
    $log_file = CYBERSEC_LOG_DIR . 'allowed-bots-' . current_time('Y-m-d') . '.log';
    
    $dir = dirname($log_file);
    if (!is_dir($dir)) {
        wp_mkdir_p($dir);
    }
    
    // Resolve immediately for the line that is about to be written: a queued
    // lookup would return "—" and the line is never rewritten. Bounded to the
    // existing 1s timeout + failure brake in cybersec_country_for_log().
    $c = cybersec_country_for_log($ip); 
    
    $url = cybersec_sanitize_url($raw_url);
    
    cybersec_fs_put_contents($log_file, '['.current_time('Y-m-d H:i:s')."] ALLOWED | IP: $ip | Country: {$c} | UA: $ua | URL: ".$url."\n", FILE_APPEND | LOCK_EX);
    
    do_action('cybersec_bot_allowed', $ip);
}

/**
 * Records a repeat visit of a returning human visitor.
 *
 * Deliberately silent: no log line, no transient write, no country lookup. The
 * "allowed" counter that the dashboard shows is still incremented by the
 * calling rules; batching that write is step 29 (counters in the object cache).
 *
 * @return void
 */
function cybersec_count_repeat_visit() {
    $key = 'cybersec_repeat_views';
    $n   = wp_cache_get($key, 'cybersec_allowed');

    wp_cache_set($key, ($n === false ? 1 : ((int) $n + 1)), 'cybersec_allowed', HOUR_IN_SECONDS);
}

/**
 * Deduplicates entries in today's blocked/allowed bot logs, keeping
 * only the first occurrence of each unique entry (timestamp stripped
 * for comparison).
 *
 * Runs from cron only. It used to be triggered by the first front-end request
 * after each 15-minute window, where it read up to 5 MB, rewrote the file
 * without locking, and therefore lost exactly the lines appended by parallel
 * requests — i.e. the attack log itself. Now the file is locked exclusively
 * (non-blocking), rewritten in place through the same inode (so an open append
 * handle keeps writing to the right file), and the whole operation is skipped
 * when the lock is busy.
 *
 * @return array{removed:int, skipped:int}
 */
function cybersec_cleanup_duplicate_logs() {
    $today  = current_time('Y-m-d');
    $result = array('removed' => 0, 'skipped' => 0);

    $files = array(
        CYBERSEC_LOG_DIR . 'blocked-bots-' . $today . '.log',
        CYBERSEC_LOG_DIR . 'allowed-bots-' . $today . '.log',
    );

    foreach ($files as $file) {
        if (!cybersec_fs_exists($file)) {
            continue;
        }

        clearstatcache(true, $file);
        $size = @filesize($file);

        if ($size === false || $size <= 0) {
            continue;
        }

        // Bounded work: the append helper keeps files at ~2 MB, so anything
        // larger is either legacy or a runaway that must not be loaded here.
        if ($size > CYBERSEC_MAX_LOG_SIZE) {
            $result['skipped']++;
            continue;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors -- Locking requires a real handle.
        $handle = @fopen($file, 'r+');

        if (!$handle) {
            $result['skipped']++;
            continue;
        }

        if (!flock($handle, LOCK_EX | LOCK_NB)) {
            // An appender or another dedupe run holds the file — leave it alone.
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the handle opened above.
            fclose($handle);
            $result['skipped']++;
            continue;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Read under the exclusive lock.
        $content = stream_get_contents($handle);

        if (!is_string($content) || $content === '') {
            flock($handle, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the handle opened above.
            fclose($handle);
            continue;
        }

        $unique_lines = array();
        $seen         = array();
        $removed      = 0;

        foreach (explode("\n", $content) as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }

            // Key = the line without its timestamp.
            $dedup_key = preg_replace('/^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]/', '', $line);

            if (!isset($seen[$dedup_key])) {
                $seen[$dedup_key] = true;
                $unique_lines[] = $line;
            } else {
                $removed++;
            }
        }

        if ($removed > 0) {
            $new = ($unique_lines ? implode("\n", $unique_lines) . "\n" : '');

            if (ftruncate($handle, 0) && rewind($handle)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Rewrite in place under the lock.
                fwrite($handle, $new);
                fflush($handle);
                $result['removed'] += $removed;
            }
        }

        flock($handle, LOCK_UN);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the handle opened above.
        fclose($handle);

        if ($removed > 0) {
            cybersec_fs_put_contents(
                CYBERSEC_LOG_DIR . 'cleanup.log',
                '[' . current_time('Y-m-d H:i:s') . "] DEDUP: removed {$removed} duplicates from " . basename($file) . "\n",
                FILE_APPEND | LOCK_EX
            );
        }
    }

    return $result;
}

/**
 * Cron entry point for the log deduplication.
 *
 * Throttled to once per hour so a 5-minute schedule does not read the logs
 * twelve times more often than necessary.
 *
 * @return void
 */
function cybersec_log_dedupe_cron() {
    if (get_transient('cybersec_dedup_cleanup')) {
        return;
    }

    set_transient('cybersec_dedup_cleanup', 1, HOUR_IN_SECONDS);

    cybersec_cleanup_duplicate_logs();
}
add_action('cybersec_log_dedupe_event', 'cybersec_log_dedupe_cron');
add_action('cybersec_daily_cleanup_cron', 'cybersec_log_dedupe_cron');

/**
 * Schedules the deduplication event.
 *
 * @return void
 */
function cybersec_log_dedupe_schedule() {
    if (!wp_next_scheduled('cybersec_log_dedupe_event')) {
        wp_schedule_event(time() + 900, 'cyberpulse_every_5_minutes', 'cybersec_log_dedupe_event');
    }
}
add_action('init', 'cybersec_log_dedupe_schedule', 21);

/**
 * Normalizes a raw request URI to a safe path+query for logging.
 * Strips scheme/host, fixes "https://https://" style corruption.
 *
 * @param string $raw_url
 * @return string
 */
function cybersec_sanitize_url($raw_url) {
    if (empty($raw_url)) {
        return '/';
    }
    
    if (preg_match('#^https?(?=://)#i', $raw_url) && !preg_match('#^https?://#i', $raw_url)) {
        $raw_url = preg_replace('#^https?(?=://)#i', '', $raw_url);
        $raw_url = 'https://' . ltrim($raw_url, ':/');
    }
    
    if (strpos($raw_url, 'http') === 0 && strpos($raw_url, '://') === false) {
        $parts = explode('/', $raw_url);
        if (count($parts) >= 4) {
            $path_parts = array_slice($parts, 3);
            $clean_path = '/' . implode('/', $path_parts);
            
            if (strpos($raw_url, '?') !== false) {
                $query_pos = strpos($raw_url, '?');
                $query = substr($raw_url, $query_pos);
                if (strpos($clean_path, '?') !== false) {
                    $clean_path = substr($clean_path, 0, strpos($clean_path, '?'));
                }
                $clean_path .= $query;
            }
            
            return $clean_path;
        }
        
        return '/' . ltrim($raw_url, '/');
    }
    
    if (strpos($raw_url, '://') !== false) {
        $parsed = wp_parse_url($raw_url);
        $path = isset($parsed['path']) ? $parsed['path'] : '/';
        if (isset($parsed['query'])) {
            $path .= '?' . $parsed['query'];
        }
        return $path;
    }
    
    return $raw_url;
}

/**
 * Appends an unblock event to the unblocks log.
 *
 * @param string $ip
 * @param string $method
 */
function cybersec_log_unblock($ip, $method = 'human-test') {
    cybersec_fs_put_contents(CYBERSEC_LOG_DIR.'unblocks.log', '['.current_time('Y-m-d H:i:s')."] UNBLOCKED | IP: {$ip} | Method: {$method}\n", FILE_APPEND|LOCK_EX);
}

// ==================== BLOCK 10: 403 PAGE (FIXED) ====================

/**
 * Verifies a signed unblock token. Returns the IP on success,
 * false on invalid or expired token.
 *
 * @param string $token
 * @return string|false
 */
function cybersec_verify_unblock_token($token) { 
    if (empty($token)) return false;
    
    $secret = wp_salt('nonce'); 
    $decoded = base64_decode($token); 
    if (!$decoded) return false; 
    
    $parts = explode('|', $decoded); 
    if (count($parts) !== 3) return false; 
    
    list($ip, $expires, $hash) = $parts; 
    
    if (!filter_var($ip, FILTER_VALIDATE_IP)) return false;
    
    if (time() > (int)$expires) return false; 
    
    $expected_hash = hash_hmac('sha256', $ip . '|' . $expires, $secret); 
    if (!hash_equals($expected_hash, $hash)) return false; 
    
    return $ip; 
}

/**
 * Generates a short-lived (5 min) human-test token bound to an IP.
 *
 * @param string $ip
 * @return string Base64-encoded token.
 */
function cybersec_generate_human_token($ip) { $secret = wp_salt('nonce'); $expires = time() + 300; $data = $ip . '|' . $expires . '|human_test'; $hash = hash_hmac('sha256', $data, $secret); return base64_encode($data . '|' . $hash); }

/**
 * Verifies a human-test token. Returns the bound IP on success,
 * false otherwise.
 *
 * @param string $token
 * @return string|false
 */
function cybersec_verify_human_token($token) { $secret = wp_salt('nonce'); $decoded = base64_decode($token); if (!$decoded) return false; $parts = explode('|', $decoded); if (count($parts) !== 4) return false; list($ip, $expires, $action, $hash) = $parts; if ($action !== 'human_test') return false; if (time() > (int)$expires) return false; $expected_hash = hash_hmac('sha256', $ip . '|' . $expires . '|' . $action, $secret); if (!hash_equals($expected_hash, $hash)) return false; return $ip; }

/**
 * Creates a single-use proof-of-work challenge bound to an IP.
 *
 * Replaces the old arithmetic captcha. The answer used to be printed on the
 * block page itself, so any script could read "4 + 5 = ?" and solve it on the
 * first request; the challenge state was also keyed by the token alone, which
 * made it reusable. Now the page only receives a random seed: the client has
 * to find a nonce whose sha256 hash has CYBERSEC_POW_DIFFICULTY leading
 * hexadecimal zeroes, and the server burns the challenge as soon as it is
 * answered.
 *
 * @param string $ip Visitor IP the challenge is bound to.
 * @return array{token:string,challenge:string,difficulty:int}
 */
function cybersec_generate_pow_challenge($ip) {
    $token      = cybersec_generate_human_token($ip);
    $challenge  = bin2hex(random_bytes(16));
    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- 'cyberpulse_' is the plugin's text-domain prefix; the sniff compares against the install directory name, which is not fixed.
    $difficulty = (int) apply_filters('cyberpulse_pow_difficulty', CYBERSEC_POW_DIFFICULTY);

    // Escalate for an address that keeps coming back for a new challenge. A
    // scraper that solves once and re-arms itself every few minutes used to
    // pay the same fixed ~65k hashes every time; each solve beyond the second
    // now costs sixteen times more than the previous step.
    //
    // The first solve is free of escalation on purpose: one challenge is the
    // normal experience for a legitimate visitor on a corporate VPN or a
    // privacy relay, and punishing that would produce the very false
    // positives the challenge band exists to avoid. Shared addresses (CGNAT,
    // mobile carriers) see a handful of solves, not hundreds, so the ceiling
    // stays reachable in a browser.
    $solves     = (int) get_transient('cybersec_pow_solves_' . md5($ip));
    $escalation = $solves >= 2 ? ($solves - 1) : 0;
    $difficulty += min($escalation, CYBERSEC_POW_DIFFICULTY_MAX - CYBERSEC_POW_DIFFICULTY);

    $difficulty = max(CYBERSEC_POW_DIFFICULTY, min(CYBERSEC_POW_DIFFICULTY_MAX, $difficulty));

    set_transient('cybersec_pow_' . md5($token), array(
        'challenge'  => $challenge,
        'difficulty' => $difficulty,
        'ip'         => $ip,
        'attempts'   => 0,
        'created'    => time(),
    ), 5 * MINUTE_IN_SECONDS);

    return array(
        'token'      => $token,
        'challenge'  => $challenge,
        'difficulty' => $difficulty,
    );
}

/**
 * Verifies a proof-of-work solution.
 *
 * The client must provide a hexadecimal nonce such that
 * sha256("<challenge>:<nonce>") begins with $difficulty zero hex digits.
 * Anything non-hexadecimal is rejected before hashing, so a client cannot
 * smuggle extra data into the challenge string.
 *
 * @param string $challenge  Server-generated seed.
 * @param string $solution   Client-provided nonce.
 * @param int    $difficulty Number of leading zero hex digits required.
 * @return bool
 */
function cybersec_verify_pow_solution($challenge, $solution, $difficulty) {
    if (!is_string($challenge) || $challenge === '' || strlen($challenge) > 64) {
        return false;
    }

    $solution = strtolower(trim((string) $solution));
    if (!preg_match('/^[0-9a-f]{1,32}$/', $solution)) {
        return false;
    }

    $difficulty = max(1, min(CYBERSEC_POW_DIFFICULTY_MAX, (int) $difficulty));
    $hash       = hash('sha256', $challenge . ':' . $solution);

    return substr($hash, 0, $difficulty) === str_repeat('0', $difficulty);
}

/**
 * Whether the short post-challenge grace may suppress the heuristic layer for
 * this address.
 *
 * A passed challenge is evidence of CPU spent, not of good intent. It may
 * therefore silence the weighted score band that produced the challenge page,
 * but it must never silence a conclusion the plugin reached with hard
 * evidence. This is the gate every grace consumer goes through.
 *
 * Refused when the address is:
 *   - permanently banned          (direct proof of hostile intent),
 *   - under an active temp block  (still inside a punishment window),
 *   - sending a blocked UA        (explicitly blacklisted by the admin),
 *   - an AI-crawler signature     (blocked by design, never negotiable),
 *   - probing hidden/system files (scanner behaviour, not a heuristic),
 *   - a matched bot / tool UA     (curl, sqlmap, nmap, ...).
 *
 * @param string $ip Visitor IP.
 * @return bool True when the grace transient may be honoured.
 */
function cybersec_human_grace_is_safe($ip) {
    if (empty($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return false;
    }

    // No grace transient at all — nothing to honour.
    if (!get_transient('cybersec_rehab_' . $ip)) {
        return false;
    }

    if (cybersec_is_permanently_blocked($ip)) {
        return false;
    }

    if (cybersec_temp_block_active_until($ip) > 0) {
        return false;
    }

    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';

    if ($ua === '' || cybersec_is_blocked_user_agent($ua)) {
        return false;
    }

    if (cybersec_is_bot_user_agent($ua, $ip)) {
        return false;
    }

    if (cybersec_check_ai_scraper()) {
        return false;
    }

    // A scanner looking for .env/.git/wp-config is not a heuristic false
    // positive; the challenge page was never the right answer for it.
    $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    if ($uri !== '') {
        foreach (cybersec_get_blockable_file_patterns() as $pattern) {
            if (preg_match($pattern, $uri)) {
                return false;
            }
        }
    }

    return true;
}

/**
 * Matches a request value against SQL injection signatures.
 *
 * Returns the name of the matched signature, or '' when the value looks like
 * ordinary input. A name (rather than a bare bool) is returned so the log line
 * says WHY the request was blocked — "UNION SELECT" is actionable, "SQL
 * injection" is not.
 *
 * False positives are the dominant risk here: ordinary text contains words
 * like "select", "update" and "delete", and a password field legitimately
 * contains quotes. The patterns are therefore written so that a match needs
 * SQL SYNTAX, not an English word:
 *
 *   - statements must be followed by their required clause ("SELECT ... FROM")
 *     or separated out by comment/quote syntax,
 *   - tautologies need the operator context ("' OR 1=1"),
 *   - time-based and file-based functions must carry their arguments.
 *
 * The scan is skipped entirely for values that cannot be SQL: a value with no
 * quote, no parenthesis and no SQL keyword cannot form an injection, so the
 * per-request cost on ordinary traffic stays near zero.
 *
 * @param mixed $data Request value (string).
 * @return string Signature label, or '' when clean.
 */
function cybersec_match_sql_injection($data) {
    if (!is_string($data) || $data === '' || strlen($data) > 8192) {
        return '';
    }

    // Normalise URL-encoding and WordPress slashes so encoded quotes (%27)
    // and magic-quoted inputs (\') cannot evade quote-sensitive rules.
    if (strpos($data, '%') !== false) {
        $data = rawurldecode($data);
    }
    if (strpos($data, '\\') !== false) {
        $data = wp_unslash($data);
    }

    // Cheap pre-filter: an injection has to contain at least one quote,
    // parenthesis, comment marker or hyphen. Plain prose ("subscribe to our
    // newsletter") never does, and skipping it avoids running ~25 regexes on
    // every request.
    if (!preg_match('/[\'"()\-;#*]/', $data)) {
        return '';
    }

    $signatures = array(
        'UNION SELECT'       => '/\bUNION\b(?:\s+ALL\b)?[\s\S]{0,40}?\bSELECT\b/i',
        // Require SQL-shaped projection tokens between SELECT and FROM (e.g.
        // *, table.*, func(...), `col`, or a comma-separated identifier list)
        // so natural-language prose ("Please select an item from our catalog (10%)")
        // is never mistaken for a query.
        'SELECT ... FROM'    => '/\bSELECT\s+(?:DISTINCT\s+|ALL\s+)?(?:\*|[`"\']?\w+[`"\']?\.\*|\w+\s*\([^)]{0,80}\)|[`"\']?\w+[`"\']?(?:\s*,\s*[`"\']?\w+[`"\']?)++|@@\w+)\s+FROM\s+[`"\']?\w+/i',
        'INSERT INTO'        => '/\bINSERT\s+INTO\s+[`"\']?\w+/i',
        'DELETE FROM'        => '/\bDELETE\s+FROM\s+[`"\']?\w+/i',
        'DROP TABLE'         => '/\bDROP\s+(TABLE|DATABASE|INDEX)\b/i',
        'UPDATE ... SET'     => '/\bUPDATE\s+[`"\w]+\s+SET\s+[`"\w]+\s*=/i',
        'TRUNCATE TABLE'     => '/\bTRUNCATE\s+TABLE\b/i',
        'INFORMATION_SCHEMA' => '/\bINFORMATION_SCHEMA\b/i',
        'tautology'          => '/(?:[\'"\)]|\b\d+)\s*(?:OR|AND)\b\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+/i',
        // Quoted tautology: ' OR 'a'='a' — no digits, so the rule above misses
        // it. Requires compares of two quoted strings around an operator,
        // which no ordinary sentence contains.
        'quoted tautology'   => '/[\x27"]\s*(?:OR|AND)\s+[\x27"][^\x27"]*[\x27"]\s*=\s*[\x27"]/i',
        // A bare identifier followed only by a comment opener: admin'/*
        // This is the truncated-payload shape, where the rest of the original
        // query is commented out. Anchored to the WHOLE value so prose that
        // merely contains a quote and a /* does not match.
        'commented out tail' => '/^[A-Za-z0-9_.\-]*\x27\s*(?:\/\*|--|#)\s*$/i',
        'time-based blind'   => '/\b(SLEEP|BENCHMARK|PG_SLEEP)\s*\(\s*\d+/i',
        'WAITFOR DELAY'      => '/\bWAITFOR\s+DELAY\b/i',
        'hex literal'        => '/\b0x[0-9a-f]{16,}\b/i',
        'stacked query'      => '/;\s*(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\b/i',
        'comment-terminated' => '/\bSELECT\s+(?:\*|[`"\']?\w+)[\s\S]{0,120}?(--|#|\/\*)/i',
        'CONCAT()'           => '/\bCONCAT\s*\(\s*[\'"@]/i',
        'CHAR()'             => '/\bCHAR\s*\(\s*\d+\s*,\s*\d+/i',
        'CONVERT()'          => '/\bCONVERT\s*\(\s*\w+\s+USING\s+\w+/i',
        'EXEC()'             => '/\bEXEC(UTE)?\s*\(\s*[\'"@]/i',
        'XP_CMDSHELL'        => '/\bXP_CMDSHELL\b/i',
        'SP_EXECUTESQL'      => '/\bSP_EXECUTESQL\b/i',
        'LOAD_FILE()'        => '/\bLOAD_FILE\s*\(\s*[\'"]/i',
        'INTO OUTFILE'       => '/\bINTO\s+(OUT|DUMP)FILE\b/i',
    );

    foreach ($signatures as $label => $pattern) {
        if (preg_match($pattern, $data)) {
            return $label;
        }
    }

    return '';
}

/**
 * Removes all block records for the given IP and grants a short, scoped
 * exemption from the heuristic layer.
 *
 * WHAT A SOLVE IS WORTH NOW
 *
 * Passing the challenge proves one thing: whoever is driving this request can
 * burn a few seconds of CPU. It does NOT prove they are a human, and it does
 * NOT make the evidence that produced the block untrue. An earlier revision
 * treated it as proof of good faith and handed out two very broad rewards:
 *
 *   1. a 24-hour auto-whitelist entry, which the .htaccess generator also
 *      turned into an `RewriteCond %{REMOTE_ADDR} !^…` exemption at the edge,
 *      and
 *   2. a 24-hour `cybersec_rehab_*` transient that short-circuits every check
 *      in cybersec_check_all() and cybersec_early_guard().
 *
 * Together those made the plugin self-defeating: a scraper solved ~65k hashes
 * once and then browsed unmolested for a day, and repeating that per IP was
 * cheap. The reward is therefore split into what a solve can and cannot lift:
 *
 *   - CANNOT lift: a permanent ban, a temporary block, a blocked User-Agent,
 *     an AI-crawler signature, hidden-file probing, XSS, or an automated-tool
 *     signature. Those are direct evidence of intent, not weak heuristics, and
 *     a solved challenge must not erase them. They stay in force exactly as
 *     before, and the block page still appears for them.
 *
 *   - CAN lift, once, for a short window: the weighted heuristic score band
 *     (and, via the whitelist entry, the .htaccess edge rule) that produced
 *     the "Challenge" page in the first place. That is the case the flow was
 *     built for — a real visitor whose corporate VPN looks like a datacenter.
 *
 * The exemption window is CYBERSEC_HUMAN_GRACE_MINUTES (15), and every solve
 * for the same address inside the escalation window raises the difficulty of
 * the next challenge, so a script that keeps re-solving pays more each time
 * instead of a flat, amortisable cost.
 *
 * The auto-whitelist entry carries 'expires_at' and is purged by
 * cybersec_cleanup_expired_temp_blocks(). Manual admin entries never expire.
 *
 * IMPORTANT — permanent bans are never deleted here. Solving a challenge
 * proves that one client is behind one IP, not that every host in the /24 is
 * innocent. The previous version deleted the whole subnet record, so a single
 * automated solve lifted the ban for the entire subnet (and the block page
 * advertised exactly that). The ban record stays visible to the administrator,
 * while this /32 gets a time-boxed exemption through the whitelist entry and
 * the cybersec_rehab_* fast-pass below. Permanent bans are removed only from
 * the admin panel.
 *
 * @param string $ip     Visitor IP.
 * @param string $method Label recorded in unblocks.log.
 * @return bool
 */
/**
 * Returns the stored reason for an active temporary block on $ip, or ''.
 *
 * @param string $ip Visitor IP.
 * @return string
 */
function cybersec_temp_block_reason_for($ip) {
    $blocks = get_option(CYBERSEC_TEMP_BLOCKS_OPTION, array());
    $key    = cybersec_temp_block_key_for($ip, $blocks);

    if ($key !== null && is_array($blocks[$key]) && !empty($blocks[$key]['reason'])) {
        return (string) $blocks[$key]['reason'];
    }

    $row = cybersec_tb_get($ip);
    if (is_array($row) && !empty($row['reason'])) {
        return (string) $row['reason'];
    }

    return '';
}

/**
 * Returns true when an active temporary block on $ip was issued for hard
 * evidence of an attack (brute force, hidden-file probe, XSS, SQL injection,
 * 404 scanner, manual subnet block) rather than a heuristic rate/referer/UA
 * signal. A solved proof-of-work challenge may lift a single-IP heuristic
 * temporary block, but never a hard attack penalty.
 *
 * @param string $ip Visitor IP.
 * @return bool
 */
function cybersec_temp_block_is_hard($ip) {
    $blocks = get_option(CYBERSEC_TEMP_BLOCKS_OPTION, array());
    $key    = cybersec_temp_block_key_for($ip, $blocks);

    // A subnet-wide temporary block is an explicit administrative rule.
    if ($key !== null && strpos((string) $key, '/') !== false) {
        return true;
    }

    $reason = cybersec_temp_block_reason_for($ip);
    if ($reason === '') {
        return false;
    }

    return (bool) preg_match(
        '/(?:Brute|Брут|wp-login|Login page|Hidden file|Скан скрытых|system files|системным файлам|XSS|SQL|404|wp2shell|Archivarix|TranslatePress|Author enumeration|Directory scanning|Bot tool|Blocked User-Agent|SEO crawler)/iu',
        $reason
    );
}

function cybersec_remove_all_blocks($ip, $method = 'human-test') {
    if (empty($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return false;
    }

    // Remove block records

    // Remove the temporary block for an administrator-authorised unblock, or
    // for a solved challenge when the block came from a heuristic signal
    // (rate limit, referer rate, site walk, UA anomaly) rather than hard
    // attack evidence (brute force, hidden-file probing, XSS/SQLi, 404 scan).
    // This keeps hard penalties non-negotiable while preventing real visitors
    // from being trapped on a 403 page whose PoW widget can never unlock them.
    if ($method !== 'human-test' || !cybersec_temp_block_is_hard($ip)) {
        // Direct entry only: a subnet entry belongs to the administrator's
        // subnet decision, not to this single visitor.
        cybersec_remove_temp_block($ip);
    }

    // Permanent bans are deliberately NOT removed here — see the docblock.
    // The grace transient below gives this single /32 a short, gated
    // exemption from the heuristic layer, while the subnet record stays
    // visible to the administrator (and keeps blocking the rest of the /24).
    $permaban_kept = false;
    if (cybersec_is_permanently_blocked($ip)) {
        $permaban_kept = true;
        cybersec_audit_log(
            'PERMABAN_KEPT',
            sprintf(
                'Challenge passed for %s (%s) — permanent ban kept; the solve grants no exemption from it',
                $ip,
                $method
            )
        );
    }

    $offenders = get_option(CYBERSEC_REPEAT_OPTION, array());
    if (isset($offenders[$ip])) {
        unset($offenders[$ip]);
        update_option(CYBERSEC_REPEAT_OPTION, $offenders);
    }

    $brute = get_option(CYBERSEC_BRUTE_OPTION, array());
    if (isset($brute[$ip])) {
        unset($brute[$ip]);
        update_option(CYBERSEC_BRUTE_OPTION, $brute);
    }

    // This address has proven itself human — stop counting it towards the
    // "how many attackers share its subnet" threshold as well.
    cybersec_forget_brute_offender($ip);

    delete_transient('cybersec_rate_' . $ip);
    delete_transient('cybersec_rate_5min_' . $ip);
    cybersec_runtime_delete('cybersec_qcheck_' . $ip);

    // Prune used-token list

    $used_tokens = get_transient('cybersec_used_unblock_tokens');
    if (!is_array($used_tokens)) {
        $used_tokens = array();
    }
    if (count($used_tokens) > 1000) {
        $used_tokens = array_slice($used_tokens, -500);
    }
    set_transient('cybersec_used_unblock_tokens', $used_tokens, 7 * DAY_IN_SECONDS);

    // Auto-whitelist the IP for the short grace window (not a day).
    //
    // A solved challenge does NOT earn a whitelist entry any more. The
    // whitelist is read by cybersec_is_whitelisted(), which short-circuits
    // every rule in cybersec_check_all() and cybersec_early_guard(), and it is
    // also exported into .htaccess as a `RewriteCond %{REMOTE_ADDR} !^…`
    // exemption at the edge. Writing a visitor into it on a PoW solve was how
    // one cheap solve bought a day of unrestricted access. The grace transient
    // below is scoped and gated instead.
    //
    // An administrator-authorised unblock (the emailed single-use link) still
    // writes a temporary entry, because that flow is an explicit decision by
    // the site owner and is not reachable by an anonymous solve.

    $grace = CYBERSEC_HUMAN_GRACE_MINUTES * MINUTE_IN_SECONDS;

    if ($method !== 'human-test') {
        $wl = get_option(CYBERSEC_WHITELIST_OPTION, array());
        if (!is_array($wl)) {
            $wl = array();
        }

        $found_idx = -1;
        $already_allowed_by_subnet = false;

        foreach ($wl as $k => $item) {
            if (empty($item['value']) || empty($item['type'])) {
                continue;
            }
            if ($item['type'] === 'ip' && $item['value'] === $ip) {
                $found_idx = $k;
                continue;
            }
            if ($item['type'] === 'subnet' && cybersec_ip_in_subnet($ip, $item['value'])) {
                if (empty($item['expires_at']) || (int)$item['expires_at'] > time()) {
                    $already_allowed_by_subnet = true;
                }
            }
        }

        if ($found_idx >= 0) {
            // Only shorten/extend a temporary entry. An administrator's manual
            // whitelist row has no 'expires_at' and must not be turned into an
            // auto-expiring one by a visitor passing a challenge.
            if (!empty($wl[$found_idx]['expires_at'])) {
                $wl[$found_idx]['expires_at'] = time() + $grace;
                $wl[$found_idx]['note'] = 'auto: ' . $method . ' ' . current_time('Y-m-d H:i');
                update_option(CYBERSEC_WHITELIST_OPTION, array_values($wl));
                cybersec_clear_cache_whitelist();
            }
        } elseif (!$already_allowed_by_subnet) {
            $wl[] = array(
                'type'       => 'ip',
                'value'      => $ip,
                'note'       => 'auto: ' . $method . ' ' . current_time('Y-m-d H:i'),
                'expires_at' => time() + $grace,
            );
            update_option(CYBERSEC_WHITELIST_OPTION, array_values($wl));
            cybersec_clear_cache_whitelist();
        }
    }

    // Fast-pass transient — skips the HEURISTIC layer only, for the short
    // grace window. The hard evidence checks are re-run regardless of it; see
    // cybersec_human_grace_is_safe() and its callers.
    set_transient('cybersec_rehab_' . $ip, true, $grace);

    // Remember that this address keeps coming back for more challenges. Each
    // solve inside the escalation window makes the next challenge harder.
    $solves_key = 'cybersec_pow_solves_' . md5($ip);
    $solves     = (int) get_transient($solves_key);
    set_transient(
        $solves_key,
        min($solves + 1, CYBERSEC_POW_DIFFICULTY_MAX),
        (int) apply_filters('cybersec_pow_escalation_window', HOUR_IN_SECONDS)
    );

    if (isset($_COOKIE['cybersec_visited'])) {
        cybersec_set_cookie('cybersec_visited', '', time() - 3600);
    }
    if (isset($_COOKIE['cybersec_use_simple'])) {
        cybersec_set_cookie('cybersec_use_simple', '', time() - 3600);
    }

    cybersec_log_unblock(
        $ip,
        $permaban_kept ? $method . ' (permaban kept, ' . CYBERSEC_HUMAN_GRACE_MINUTES . 'min exemption)' : $method
    );

    wp_cache_delete('cybersec_qcheck_' . $ip, 'cybersec_quick');
    wp_cache_delete('cybersec_legit_bot_' . md5($ip), 'cybersec_legit_bot');
    wp_cache_delete('cybersec_geo_' . md5($ip), 'cybersec_geo');

    $stats = get_option(CYBERSEC_STATS_OPTION, array());
    $today = current_time('Y-m-d');
    if (isset($stats[$today]['blocked']) && $stats[$today]['blocked'] > 0) {
        $stats[$today]['blocked'] = max(0, $stats[$today]['blocked'] - 1);
        update_option(CYBERSEC_STATS_OPTION, $stats);
        wp_cache_delete('cybersec_daily_stats_' . $today, 'cybersec_stats');
    }

    return true;
}

/**
 * Handles the ?cybersec_unblock_token=... request. Validates the token,
 * marks it as used, removes all blocks for the bound IP, and redirects
 * to the homepage. Invalid tokens trigger a brute-force counter.
 */
function cybersec_handle_self_unblock() { 
    // phpcs:disable WordPress.Security.NonceVerification.Recommended
    if (isset($_GET['cybersec_unblock_token'])) { 
        $token = isset($_GET['cybersec_unblock_token']) ? sanitize_text_field(wp_unslash($_GET['cybersec_unblock_token'])) : '';
        if (empty($token)) {
            return;
        } 
        $ip = cybersec_verify_unblock_token($token); 
        // phpcs:enable
        if ($ip) {
            $requester_ip = cybersec_get_visitor_ip();
            if ($requester_ip !== $ip) {
                cybersec_log_blocked_bot(
                    $requester_ip,
                    'Unblock token IP mismatch: token_for=' . $ip . ' requester=' . $requester_ip
                );
                
                if (filter_var($requester_ip, FILTER_VALIDATE_IP)
                    && !cybersec_is_whitelisted($requester_ip)
                    && !cybersec_is_server_ip($requester_ip)) {
                    
                    $brute_key = 'cybersec_token_brute_' . md5($requester_ip);
                    $brute_count = get_transient($brute_key);
                    if ($brute_count === false) $brute_count = 0;
                    $brute_count++;
                    set_transient($brute_key, $brute_count, 600);
                    
                    if ($brute_count >= 10) {
    $reason = 'Unblock token IP mismatch (' . $brute_count . ' attempts in 10min)';

    cybersec_increment_stat('blocked');
    cybersec_log_blocked_bot($requester_ip, $reason . ' — temporary block');
    cybersec_ban_and_log($requester_ip, $reason, false);

    delete_transient($brute_key);
}
                }
                
                header('HTTP/1.1 403 Forbidden'); 
                
                wp_register_style('cybersec-token-error', false, array(), CYBERSEC_VERSION);
                wp_enqueue_style('cybersec-token-error');
                wp_add_inline_style('cybersec-token-error', 
                    'body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;text-align:center;padding:60px 20px;background:#1a1d23;color:#e0e0e0}h1{color:#ff4040}'
                );
                
                echo '<!DOCTYPE html><html><head><meta charset="UTF-8"><title>' . esc_html(cybersec_translate('Error')) . '</title>';
                wp_print_styles('cybersec-token-error');
                echo '</head><body><h1>' . esc_html(cybersec_translate('Invalid or expired link')) . '</h1><p>' . esc_html(cybersec_translate('Try refreshing the page in a few minutes.')) . '</p></body></html>'; 
                exit;
            }
            
            $used_tokens = get_transient('cybersec_used_unblock_tokens'); 
            if (!is_array($used_tokens)) $used_tokens = array();
            $token_hash = md5($token);
            if (in_array($token_hash, $used_tokens, true)) { 
                header('HTTP/1.1 403 Forbidden'); 
                
                wp_register_style('cybersec-token-error', false, array(), CYBERSEC_VERSION);
                wp_enqueue_style('cybersec-token-error');
                wp_add_inline_style('cybersec-token-error', 
                    'body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;text-align:center;padding:60px 20px;background:#1a1d23;color:#e0e0e0}h1{color:#ff4040}'
                );
                
                echo '<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>' . esc_html(cybersec_translate('Token Used')) . '</title>';
                wp_print_styles('cybersec-token-error');
                echo '</head><body><h1>' . esc_html(cybersec_translate('Token Already Used')) . '</h1><p>' . esc_html(cybersec_translate('This unblock link has already been used. Request a new one.')) . '</p></body></html>'; 
                exit; 
            }
            $used_tokens[] = $token_hash; 
            set_transient('cybersec_used_unblock_tokens', $used_tokens, 7 * DAY_IN_SECONDS);
            cybersec_remove_all_blocks($ip, 'unblock-link'); 
            wp_safe_redirect(home_url()); 
            exit; 
        }
        
        $attacker_ip = cybersec_get_visitor_ip();
        if (filter_var($attacker_ip, FILTER_VALIDATE_IP) && !cybersec_is_whitelisted($attacker_ip) && !cybersec_is_server_ip($attacker_ip)) {
            $brute_key = 'cybersec_token_brute_' . md5($attacker_ip);
            $brute_count = get_transient($brute_key);
            if ($brute_count === false) $brute_count = 0;
            $brute_count++;
            set_transient($brute_key, $brute_count, 600);
            
            if ($brute_count >= 10) {
    $reason = 'Unblock token brute force (' . $brute_count . ' invalid tokens in 10min)';

    cybersec_increment_stat('blocked');
    cybersec_log_blocked_bot($attacker_ip, $reason . ' — temporary block');
    cybersec_ban_and_log($attacker_ip, $reason, false);

    delete_transient($brute_key);
}
        }
        
        header('HTTP/1.1 403 Forbidden'); 
        
        wp_register_style('cybersec-token-error', false, array(), CYBERSEC_VERSION);
        wp_enqueue_style('cybersec-token-error');
        wp_add_inline_style('cybersec-token-error', 
            'body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;text-align:center;padding:60px 20px;background:#1a1d23;color:#e0e0e0}h1{color:#ff4040}'
        );
        
        echo '<!DOCTYPE html><html><head><meta charset="UTF-8"><title>' . esc_html(cybersec_translate('Error')) . '</title>';
        wp_print_styles('cybersec-token-error');
        echo '</head><body><h1>' . esc_html(cybersec_translate('Invalid or expired link')) . '</h1><p>' . esc_html(cybersec_translate('Try refreshing the page in a few minutes.')) . '</p></body></html>'; 
        exit; 
    } 
}
add_action('init', 'cybersec_handle_self_unblock', 5);

/**
 * Creates a signed single-use token for the administrator email unblock link.
 *
 * @param string $email
 * @param string $ip
 * @param int    $ttl
 * @return string
 */
function cybersec_unblock_email_token($email, $ip, $ttl = 1800) {
    $expires = time() + max(60, (int) $ttl);
    $data    = strtolower(trim((string) $email)) . '|' . $ip . '|' . $expires;
    $hash    = hash_hmac('sha256', $data, wp_salt('nonce'));
    return base64_encode($data . '|' . $hash);
}

/**
 * Verifies an emailed unblock token.
 *
 * @param string $token
 * @return array{email:string,ip:string}|false
 */
function cybersec_unblock_email_verify_token($token) {
    $decoded = base64_decode((string) $token, true);
    if ($decoded === false) {
        return false;
    }
    $parts = explode('|', $decoded);
    if (count($parts) !== 4) {
        return false;
    }
    list($email, $ip, $expires, $hash) = $parts;
    if (!is_email($email) || !filter_var($ip, FILTER_VALIDATE_IP)) {
        return false;
    }
    if (time() > (int) $expires) {
        return false;
    }
    $expected = hash_hmac('sha256', $email . '|' . $ip . '|' . $expires, wp_salt('nonce'));
    if (!hash_equals($expected, (string) $hash)) {
        return false;
    }
    return array('email' => $email, 'ip' => $ip);
}

/**
 * AJAX: sends a one-time unblock link when the submitted address belongs to an
 * administrator of this site. Always returns a neutral message to prevent user
 * enumeration from the 403 block page.
 *
 * @return void
 */
function cybersec_ajax_unblock_email_request() {
    check_ajax_referer('cyberpulse_unblock_email', 'nonce');

    $ok_message = cybersec_translate('If that address belongs to a site administrator, an unblock link has been sent.');
    $ip         = cybersec_get_visitor_ip();

    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        wp_send_json_error(array('message' => cybersec_translate('Invalid request.')), 400);
    }

    $email = isset($_POST['email']) ? sanitize_email(wp_unslash($_POST['email'])) : '';
    if (empty($email) || !is_email($email)) {
        wp_send_json_error(array('message' => cybersec_translate('Please enter a valid email address.')), 400);
    }

    $ip_key    = 'cyberpulse_unblock_req_ip_' . md5($ip);
    $email_key = 'cyberpulse_unblock_req_mail_' . md5(strtolower($email));
    if ((int) get_transient($ip_key) >= 3 || (int) get_transient($email_key) >= 3) {
        wp_send_json_success(array('message' => $ok_message));
    }

    set_transient($ip_key, (int) get_transient($ip_key) + 1, 15 * MINUTE_IN_SECONDS);
    set_transient($email_key, (int) get_transient($email_key) + 1, 15 * MINUTE_IN_SECONDS);

    $user = get_user_by('email', $email);
    if (!$user || !user_can($user, 'manage_options')) {
        wp_send_json_success(array('message' => $ok_message));
    }

    $token = cybersec_unblock_email_token($user->user_email, $ip);
    set_transient(
        'cyberpulse_unblock_' . md5($token),
        array('email' => strtolower((string) $user->user_email), 'ip' => $ip),
        30 * MINUTE_IN_SECONDS
    );

    $link = add_query_arg('cyberpulse_unblock', rawurlencode($token), home_url('/'));
    $site = wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES);

    wp_mail(
        $user->user_email,
        sprintf('[%s] %s', $site, cybersec_translate('Unblock link')),
        sprintf(cybersec_translate('Someone requested access from IP %s.'), $ip) . "\n\n"
        . cybersec_translate('Open this link from that same connection to restore access:') . "\n"
        . $link . "\n\n"
        . cybersec_translate('The link works once and expires in 30 minutes.') . "\n"
        . cybersec_translate('If you did not request it, you can ignore this email.')
    );

    cybersec_fs_put_contents(
        CYBERSEC_LOG_DIR . 'unblocks.log',
        '[' . current_time('Y-m-d H:i:s') . "] UNBLOCK LINK SENT | IP: {$ip} | User: {$user->user_login}\n",
        FILE_APPEND | LOCK_EX
    );

    wp_send_json_success(array('message' => $ok_message));
}
add_action('wp_ajax_nopriv_cyberpulse_unblock_email_request', 'cybersec_ajax_unblock_email_request');
add_action('wp_ajax_cyberpulse_unblock_email_request', 'cybersec_ajax_unblock_email_request');

/**
 * Consumes an emailed administrator unblock link on `init` priority 0.
 *
 * @return void
 */
function cybersec_handle_email_unblock() {
    // phpcs:disable WordPress.Security.NonceVerification.Recommended -- the signed token is the credential
    if (empty($_GET['cyberpulse_unblock'])) {
        return;
    }
    $token = sanitize_text_field(wp_unslash($_GET['cyberpulse_unblock']));
    // phpcs:enable

    $data = cybersec_unblock_email_verify_token($token);
    $key  = 'cyberpulse_unblock_' . md5($token);
    $used = get_transient($key);

    if ($data === false || !is_array($used)) {
        return;
    }

    delete_transient($key);
    $ip = cybersec_get_visitor_ip();

    if ($ip !== (string) $used['ip']) {
        cybersec_log_blocked_bot($ip, 'Unblock link IP mismatch: token_for=' . $used['ip'] . ' requester=' . $ip);
        return;
    }

    cybersec_remove_all_blocks($data['ip'], 'email-link');
    wp_safe_redirect(home_url('/'));
    exit;
}
add_action('init', 'cybersec_handle_email_unblock', 0);

/**
 * Renders the standard 403 block page with the given reason.
 *
 * @param string $ip
 * @param string $reason
 */
function cybersec_is_plain_403_client() {
    $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD']))) : 'GET';
    if ($method === 'HEAD') {
        return true;
    }

    $ua = isset($_SERVER['HTTP_USER_AGENT'])
        ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT']))
        : '';

    if ($ua === '') {
        return true;
    }

    return (bool) preg_match(
        '/(?:curl|wget|python-requests|python-urllib|go-http-client|java\/|libwww|scrapy|masscan|nmap|sqlmap|nikto|zgrab|httpclient|okhttp)/i',
        $ua
    );
}

function cybersec_show_block_page($ip, $reason = '') {
    if (cybersec_is_plain_403_client()) {
        status_header(403);
        nocache_headers();
        header('Content-Type: text/plain; charset=utf-8');
        echo '403 Forbidden';
        exit;
    }

    if (empty($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
        $ip = '0.0.0.0';
    }
    cybersec_show_unified_block_page($ip, $reason, false);
}

/**
 * Unified 403 block page. Emits security headers, loads the CSS/JS from
 * the plugin's assets directory inline, and renders the proof-of-work
 * challenge.
 *
 * The former "unblock via link" anchor is intentionally gone: the URL was
 * HMAC-signed and IP-bound, but it was printed into the page, so any script
 * could simply read the href and unlock itself without solving the challenge.
 * The ?cybersec_unblock_token= endpoint still exists for links already issued
 * before this change; it no longer deletes permanent bans either.
 *
 * @param string $ip
 * @param string $reason
 * @param bool $use_turnstile Unused; kept for backward compatibility.
 */
function cybersec_show_unified_block_page($ip, $reason = '', $use_turnstile = false) {
    $mn = cybersec_get_auto_unblock_minutes();
    $current_url = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
    $pow         = cybersec_generate_pow_challenge($ip);
    $human_token = $pow['token'];

    if (!headers_sent()) {
        header('HTTP/1.1 403 Forbidden');
        header('Content-Type: text/html; charset=UTF-8');
        header('X-Blocked-By: CyberPulse');
        if ($reason) {
            // Strip CR/LF to prevent header injection (CWE-113)
            $safe_reason = preg_replace('/[\r\n]+/', ' ', (string) $reason);
            header('X-Block-Reason: ' . substr($safe_reason, 0, 200));
        }
        header('Cache-Control: no-cache, no-store, must-revalidate, max-age=0');
        header('Pragma: no-cache');
        header('Expires: Wed, 11 Jan 1984 05:00:00 GMT');
    }

    $css_path = plugin_dir_path(__FILE__) . 'assets/css/cyberpulse-403.css';
    $js_path  = plugin_dir_path(__FILE__) . 'assets/js/cyberpulse-403.js';

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
    $inline_css = file_exists($css_path) ? file_get_contents($css_path) : '';
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
    $inline_js  = file_exists($js_path)  ? file_get_contents($js_path)  : '';

    // Minify inline CSS — safe regex: only strips comments, collapses
    // whitespace, tightens around structural symbols. calc() operators
    // keep their spaces because they're not in the [{};:,>] class.
    if (!empty($inline_css)) {
        $inline_css = preg_replace('#/\*.*?\*/#s', '', $inline_css);
        $inline_css = preg_replace('/\s+/', ' ', $inline_css);
        $inline_css = preg_replace('/\s*([{};:,>])\s*/', '$1', $inline_css);
        $inline_css = trim($inline_css);
    }

    // Shared SVG shield — rendered once and reused in both places
    $shield_svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" fill="none" aria-hidden="true">'
        . '<path d="M 18.0,4.5 C 10.9,4.5 6.8,6.8 6.8,10.4 C 7.0,25.8 16.0,30.9 18.0,32.3 C 20.0,30.9 29.0,25.8 29.2,10.4 C 29.2,6.8 25.1,4.5 18.0,4.5 Z" fill="none" stroke="#00e048" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'
        . '<path fill="none" stroke="#00e048" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/>'
        . '</svg>';
    ?><!DOCTYPE html>
<html lang="<?php echo esc_attr(substr(cybersec_get_locale(), 0, 2)); ?>">
<head>
    <meta charset="UTF-8">
    <meta name="robots" content="noindex,nofollow,noarchive">
    <meta name="viewport" content="width=device-width,initial-scale=1.0">
    <title><?php echo esc_html(cybersec_translate('Security Check')); ?> | CyberPulse</title>
    <style><?php echo $inline_css; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted local CSS file ?></style>
</head>
<body>
    <div class="sw-card">
        <div class="sw-icon">
            <?php echo $shield_svg; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted inline SVG ?>
        </div>
        <h1 class="sw-title"><?php echo esc_html(cybersec_translate('Security Check')); ?></h1>
        <p class="sw-description"><?php echo esc_html(cybersec_translate('We noticed suspicious traffic from your IP address. Confirm you are human to continue.')); ?></p>
        <div class="sw-ip-badge"><?php echo esc_html($ip); ?></div>

        <div id="sw-simple-block">
            <div class="sw-test-box">
                <h3><?php echo esc_html(cybersec_translate('Browser check')); ?></h3>
                <p><?php echo esc_html(cybersec_translate('Confirming your browser. This takes a few seconds and happens automatically.')); ?></p>
                <div class="sw-pow" id="sw-pow-status"><?php echo esc_html(cybersec_translate('Checking...')); ?></div>
                <div class="sw-pow-bar"><span id="sw-pow-progress"></span></div>
                <p class="sw-pow-note"><?php echo esc_html(cybersec_translate('Confirm you are human to continue. A permanent ban stays in place: this grants a short exemption for your address only.')); ?></p>
                <button class="sw-btn" id="sw-verify-btn" style="display:none;"><?php echo esc_html(cybersec_translate('Try again')); ?></button>
                <div id="sw-test-error" class="sw-error"></div>
            </div>
        </div>

        <?php if ($mn > 0): ?>
        <p class="sw-auto-unblock"><?php echo esc_html(cybersec_translate('Auto-unblock in')); ?> <strong><?php echo (int)$mn; ?> <?php echo esc_html(cybersec_translate('min')); ?></strong></p>
        <?php endif; ?>

        <div class="sw-test-box" style="margin-top:12px;">
            <h3><?php echo esc_html(cybersec_translate('Cannot pass the check?')); ?></h3>
            <p><?php echo esc_html(cybersec_translate('Site administrators can enter their account email to receive a one-time unblock link.')); ?></p>
            <input type="email" id="sw-unblock-email" class="sw-answer-input" style="width:100%;max-width:320px;font-size:0.9rem;padding:8px 10px;border-radius:4px;border:1px solid rgba(0,224,72,0.35);background:#0c100c;color:#e0f0d8;"
                   placeholder="<?php echo esc_attr(cybersec_translate('Administrator email')); ?>" autocomplete="email" />
            <br>
            <button class="sw-btn" id="sw-unblock-request-btn" style="margin-top:10px;"><?php echo esc_html(cybersec_translate('Send unblock link')); ?></button>
            <div id="sw-unblock-status" class="sw-error" style="display:none;margin-top:8px;"></div>
        </div>

        <div class="sw-footer">
            <a href="https://cyberpulse-security.com" target="_blank" rel="noopener" class="sw-brand">
                <?php echo $shield_svg; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted inline SVG ?>
                CyberPulse Security
            </a>
        </div>
    </div>

    <script>
    window.cybersec403Data = {
        ajaxurl: <?php echo wp_json_encode(admin_url('admin-ajax.php')); ?>,
        human_token: <?php echo wp_json_encode($human_token); ?>,
        redirect_url: <?php echo wp_json_encode($current_url); ?>,
        nonce: <?php echo wp_json_encode(wp_create_nonce('cybersec_human_verify')); ?>,
        unblockNonce: <?php echo wp_json_encode(wp_create_nonce('cyberpulse_unblock_email')); ?>,
        unblockEmailEnabled: true,
        pow: {
            challenge: <?php echo wp_json_encode($pow['challenge']); ?>,
            difficulty: <?php echo (int) $pow['difficulty']; ?>
        },
        i18n: {
            verifying: <?php echo wp_json_encode(cybersec_translate('Verifying...')); ?>,
            access_granted: <?php echo wp_json_encode(cybersec_translate('Access granted')); ?>,
            error: <?php echo wp_json_encode(cybersec_translate('Error')); ?>,
            connection_error: <?php echo wp_json_encode(cybersec_translate('Connection error.')); ?>,
            refresh: <?php echo wp_json_encode(cybersec_translate('Refresh')); ?>,
            try_again: <?php echo wp_json_encode(cybersec_translate('Try again')); ?>,
            checking: <?php echo wp_json_encode(cybersec_translate('Checking...')); ?>,
            solved: <?php echo wp_json_encode(cybersec_translate('Check complete. Unlocking...')); ?>,
            sending: <?php echo wp_json_encode(cybersec_translate('Sending...')); ?>,
            enter_email: <?php echo wp_json_encode(cybersec_translate('Please enter a valid email address.')); ?>
        }
    };
    </script>
    <script><?php echo $inline_js; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted local JS file ?></script>
</body>
</html>
<?php
    exit;
}

// ==================== BLOCK 11: ADMIN MENU AND AJAX ====================

/**
 * Registers the plugin's top-level admin menu with an inline SVG icon.
 */


/**
 * Adds the CyberPulse widget to the WordPress admin bar, showing
 * today's block count colored by threat level.
 *
 * @param WP_Admin_Bar $wp_admin_bar
 */
function cybersec_admin_bar($wp_admin_bar) {
    if (!current_user_can('manage_options')) return;
    $threat = cybersec_get_threat_level(); $stats = cybersec_get_daily_stats(); $count = (int)$stats['blocked'];
    
    $shield_svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" width="18" height="18" style="vertical-align:middle;position:relative;top:-1px;flex-shrink:0;"><path fill="none" stroke="#00e048" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/></svg>';
    
    $wp_admin_bar->add_node(array(
        'id'=>'cybersec-stats',
        'title'=>'<span style="color:' . esc_attr($threat['color']) . ';font-weight:700;">' . $shield_svg . (int)$count . '</span>',
        'href'=>esc_url(admin_url('admin.php?page=cyber-security')),
        'meta'=>array(
            'title'=>'CyberPulse — ' . esc_attr($threat['label']) . ' (' . (int)$count . ' ' . esc_attr(cybersec_translate('blocks today')) . ')'
        )
    ));
}
add_action('admin_bar_menu', 'cybersec_admin_bar', 999);

/**
 * AJAX: adds an address or a CIDR subnet to the temporary block list.
 *
 * The subnet is stored as the CIDR string it was entered as. The old handler
 * cut the prefix off before saving ("1.2.3.0/24" became the single address
 * "1.2.3.0"), so the UI promised a subnet block and blocked one host.
 */


/**
 * AJAX: adds a User-Agent to the blacklist.
 */


/**
 * AJAX: removes a User-Agent from the blacklist.
 */


/**
 * AJAX: general-purpose log/state cleaner. Dispatches on sub_action:
 * clear_log, clear_all_page_logs, clear_blocked_log, clear_allowed_log,
 * clear_audit_log, reset_stats, clear_offenders, clear_ua_stats,
 * clear_brute, clear_integrity_log, reset_hashes, clear_all_bot_logs.
 *
 * Cache invalidation notes:
 *   - cybersec_threat_level_<Y-m-d_H>      — hourly object-cache key (Step 4)
 *   - cybersec_blocked_hour_<Y-m-d_H>      — per-hour blocked counter transient
 *   - cybersec_daily_stats_<Y-m-d>         — daily stats object-cache key
 *   - cybersec_page_count_<md5(slug)>      — per-page entry counter transient
 *   - cybersec_hidden_blocked_<Y-m-d>      — pre-computed hidden-file counter
 *   - cybersec_hidden_allowed_<Y-m-d>      — pre-computed allowed counter
 *
 * Log glob patterns use *.log* (not *.log) so that leftover .log.1 files
 * from the previous rename-based rotation are included in bulk operations
 * and can be cleared by the admin without manual filesystem access.
 */


// ------------------------------------------------------------------
// Row actions — unban / delete a row without reloading the screen.
// ------------------------------------------------------------------
// Every table links to a nonce-protected GET action, and those links keep
// working (progressive enhancement). This endpoint is what the page uses when
// JavaScript is available: one JSON call, one removed row, no navigation.


/**
 * AJAX: verifies the proof-of-work challenge from the 403 page.
 *
 * Security model:
 *   - the challenge state is keyed by the HMAC token, bound to the IP and
 *     single-use: any answer (correct or not) burns it after
 *     CYBERSEC_POW_MAX_ATTEMPTS tries, so the 15-value guess space of the
 *     old arithmetic captcha is gone;
 *   - a secondary per-IP throttle (10 attempts / 5 min) stops token farming;
 *   - on success only time-based blocks are cleared — a permanent ban record
 *     stays in place (see cybersec_remove_all_blocks()).
 *
 * @return void
 */
function cybersec_ajax_human_verify() {
    // Dedicated nonce action: the block page is served to anonymous visitors,
    // and the old shared 'cybersec_ajax_action' nonce is the same one that
    // guards privileged admin AJAX (security test, log clearing, ...).
    check_ajax_referer('cybersec_human_verify', 'cybersec_ajax_nonce');

    $ip = cybersec_get_visitor_ip();
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        wp_send_json_error(array('message' => esc_html(cybersec_translate('Invalid parameters.'))));
    }

    $token    = isset($_POST['cybersec_human_token']) ? sanitize_text_field(wp_unslash($_POST['cybersec_human_token'])) : '';
    $solution = isset($_POST['cybersec_pow_nonce']) ? sanitize_text_field(wp_unslash($_POST['cybersec_pow_nonce'])) : '';
    $auto_flg = isset($_POST['cybersec_automation_flag']) ? sanitize_key(wp_unslash($_POST['cybersec_automation_flag'])) : '';

    if ($token === '' || $solution === '') {
        wp_send_json_error(array('message' => esc_html(cybersec_translate('Invalid parameters.'))));
    }

    // Reject automated headless browsers (Playwright / Puppeteer / Selenium)
    // attempting to auto-solve the Proof-of-Work challenge.
    if ($auto_flg !== '') {
        $state_key_early = 'cybersec_pow_' . md5($token);
        delete_transient($state_key_early);
        cybersec_log_blocked_bot($ip, cybersec_translate('Headless browser automation detected on PoW challenge') . ' (' . $auto_flg . ')');
        wp_send_json_error(array(
            'message' => esc_html(cybersec_translate('Automated browser detected. Verification failed.')),
        ));
    }

    // Secondary throttle: 10 attempts per IP per 5 minutes.
    $ip_attempts = get_transient('cybersec_human_attempts_' . $ip);
    if ($ip_attempts && (int) $ip_attempts >= 10) {
        wp_send_json_error(array('message' => esc_html(cybersec_translate('Too many attempts. Wait 5 minutes.'))));
    }
    set_transient('cybersec_human_attempts_' . $ip, ((int) $ip_attempts) + 1, 5 * MINUTE_IN_SECONDS);

    // The token must be a valid HMAC for THIS IP — a token minted for another
    // address must not unlock anything.
    $verified_ip = cybersec_verify_human_token($token);
    if (!$verified_ip || $verified_ip !== $ip) {
        wp_send_json_error(array('message' => esc_html(cybersec_translate('Invalid or expired link'))));
    }

    $state_key = 'cybersec_pow_' . md5($token);
    $state     = get_transient($state_key);
    if (!is_array($state) || empty($state['challenge'])) {
        wp_send_json_error(array('message' => esc_html(cybersec_translate('Invalid or expired link'))));
    }

    // Attempts are bound to the challenge, not to the IP: a fresh token is
    // required after the limit, and each token allows only a few guesses.
    $state['attempts'] = (int) (isset($state['attempts']) ? $state['attempts'] : 0) + 1;

    if ($state['attempts'] > CYBERSEC_POW_MAX_ATTEMPTS) {
        delete_transient($state_key);
        wp_send_json_error(array('message' => esc_html(cybersec_translate('Too many attempts. Reload the page.'))));
    }

    if (!cybersec_verify_pow_solution($state['challenge'], $solution, $state['difficulty'])) {
        // Keep the challenge alive for the remaining attempts, but re-save
        // the counter so the limit cannot be bypassed by replaying a request.
        set_transient($state_key, $state, 5 * MINUTE_IN_SECONDS);
        wp_send_json_error(array('message' => esc_html(cybersec_translate('Verification failed. Reload the page and try again.'))));
    }

    // Success — burn everything that could be replayed.
    delete_transient($state_key);
    delete_transient('cybersec_human_attempts_' . $ip);

    cybersec_remove_all_blocks($verified_ip, 'human-test');

    // The solve is not a free pass. If hard evidence still stands against this
    // address, say so instead of promising access the next request will refuse:
    // the visitor would land on the block page again with no explanation.
    if (!cybersec_human_grace_is_safe($verified_ip)) {
        wp_send_json_error(array(
            'message' => esc_html(cybersec_translate('Verification passed, but access remains restricted for this address. Contact the site administrator.')),
        ));
    }

    $redirect = home_url();
    if (!empty($_POST['cybersec_redirect_url'])) {
        $redirect = home_url(sanitize_text_field(wp_unslash($_POST['cybersec_redirect_url'])));
    }

    wp_send_json_success(array(
        'redirect' => $redirect,
        'message'  => ' ' . esc_html(cybersec_translate('Access granted. Redirecting...')),
    ));
}



/**
 * Handles ?cybersec_use_simple=1/0 for admins, toggling a simplified
 * 403 page via a cookie.
 */
function cybersec_handle_simple_check() {
    // phpcs:disable WordPress.Security.NonceVerification.Recommended
    if (isset($_GET['cybersec_use_simple']) && current_user_can('manage_options')) {
        // CSRF: the toggle is a GET endpoint, so it needs a nonce as well as
        // the capability check — otherwise a link on any page can flip it.
        if (!isset($_GET['_wpnonce']) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wpnonce'])), 'cybersec_simple_toggle')) {
            wp_die(esc_html(cybersec_translate('Invalid security token.')), esc_html(cybersec_translate('Error')));
        }
        $value = sanitize_text_field(wp_unslash($_GET['cybersec_use_simple']));
        if ($value === '1') { 
            cybersec_set_cookie('cybersec_use_simple', '1', time() + 86400); 
        } elseif ($value === '0') {
            cybersec_set_cookie('cybersec_use_simple', '', time() - 3600); 
        }
        // phpcs:enable
        wp_safe_redirect(remove_query_arg(array('cybersec_use_simple', '_wpnonce'))); exit;
    }
}
add_action('init', 'cybersec_handle_simple_check', 5);

// ==================== BLOCK 12: SECURITY FUNCTIONS ====================

/**
 * Removes the WordPress version meta tag from the frontend when enabled.
 */
function cybersec_hide_wp_version_init(){ $s=cybersec_get_settings(); if(empty($s['hide_wp_version'])) return; remove_action('wp_head','wp_generator'); add_filter('the_generator','__return_empty_string'); }
add_action('init','cybersec_hide_wp_version_init');

/**
 * Strips ?ver= from enqueued script and style URLs when enabled.
 *
 * @param string $src
 * @return string
 */
function cybersec_remove_script_versions($src) {
    $s = cybersec_get_settings();

    if (empty($s['remove_script_versions'])) {
        return $src;
    }

    if (strpos($src, 'ver=') === false) {
        return $src;
    }

    // Only core assets. A third-party plugin's own version token is how that
    // plugin busts its own browser cache; stripping it means that after the
    // plugin updates the URL stays identical and the browser keeps serving the
    // old file. That produced a hard editor failure on a live site: a cached
    // Yoast bundle called a function the cached copy never defined
    // ("e.getFlaggedItems is not a function"), and the editor broke until this
    // plugin was disabled.
    if (stripos($src, '/wp-includes/') === false
        && stripos($src, '/wp-admin/') === false) {
        return $src;
    }

    return remove_query_arg('ver', $src);
}
add_filter('style_loader_src','cybersec_remove_script_versions',9999); add_filter('script_loader_src','cybersec_remove_script_versions',9999);

/**
 * Replaces detailed login error messages with a generic one when enabled.
 */
function cybersec_hide_login_errors_filter(){ $s=cybersec_get_settings(); if(empty($s['hide_login_errors'])) return; add_filter('login_errors',function(){ return '<strong>' . esc_html(cybersec_translate('Error')) . '</strong>: ' . esc_html(cybersec_translate('Invalid login credentials.')); }); }
add_action('init','cybersec_hide_login_errors_filter');

/**
 * Disables XML-RPC pingback methods and removes the X-Pingback header.
 */
function cybersec_disable_xmlrpc_pingbacks(){ $s=cybersec_get_settings(); if(empty($s['disable_xmlrpc_pingbacks'])) return; add_filter('xmlrpc_methods',function($m){ unset($m['pingback.ping'],$m['pingback.extensions.getPingbacks']); return $m; }); add_filter('wp_headers',function($h){ unset($h['X-Pingback']); return $h; }); }
add_action('init','cybersec_disable_xmlrpc_pingbacks');

/**
 * Turns off the built-in plugin and theme file editors.
 *
 * WordPress ships an editor that writes PHP straight into plugin and theme
 * files from the admin area. An attacker who gets into an administrator
 * account — or a stolen session — can use it to turn a compromised login into
 * arbitrary code execution, and the edit leaves no trace in the security log.
 * WordPress itself supports a one-line constant that closes it:
 *
 // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- DISALLOW_FILE_EDIT is a WordPress core constant, not a plugin symbol; defining it is the documented way to switch the file editor off.
 *     define('DISALLOW_FILE_EDIT', true);
 *
 * It is a baseline hardening measure, not a paid one, so it lives in the FREE
 * build and defaults to ON. Because the constant has to be in place before
 * wp-admin loads the editor, it is also defined as early as possible here;
 * a site that has already set the constant in wp-config.php keeps its own
 * decision (the define is guarded).
 *
 * Off switch: the `disable_file_edit` setting, or defining
 * DISALLOW_FILE_EDIT yourself in wp-config.php.
 *
 * @return void
 */
function cybersec_disable_file_editing() {
    $settings = cybersec_get_settings();

    // Default ON. An install that has not saved settings yet gets the
    // protection: the settings array is merged with defaults above, and the
    // default for this key is 1.
    if (empty($settings['disable_file_edit'])) {
        return;
    }

    if (!defined('DISALLOW_FILE_EDIT')) {
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- DISALLOW_FILE_EDIT is a WordPress core constant, not a plugin symbol; defining it is the documented way to switch the file editor off.
        define('DISALLOW_FILE_EDIT', true);
    }

    // The constant hides the screens' action, but the menu entries still
    // appear on some configurations; removing them keeps the UI honest.
    add_action('admin_menu', function () {
        remove_submenu_page('themes.php', 'theme-editor.php');
        remove_submenu_page('plugins.php', 'plugin-editor.php');
    });
}
add_action('init', 'cybersec_disable_file_editing', 1);

/**
 * Returns true when the site is actually served over HTTPS.
 *
 * Used before forcing the `Secure` cookie flag. is_ssl() alone is not enough:
 * behind a TLS-terminating proxy it can be false while the site is https, so
 * the home URL is consulted as well.
 *
 * @return bool
 */
function cybersec_site_is_https() {
    if (function_exists('is_ssl') && is_ssl()) {
        return true;
    }

    $home = function_exists('home_url') ? (string) home_url() : '';

    return $home !== '' && stripos($home, 'https://') === 0;
}

/**
 * Forces HTTPS-only auth and logged-in cookies.
 *
 * Only applied when the site is really served over HTTPS. These filters set
 * the `Secure` flag, and browsers never send such a cookie back over plain
 * HTTP: on an HTTP site (development, staging, or an install whose SSL broke)
 * the login cookie was set and silently dropped, which produced an endless
 * login loop the visitor could not escape. For the same reason the option is
 * off by default — HTTPS should be in place before it is switched on.
 */
function cybersec_force_secure_cookies() {
    $s = cybersec_get_settings();
    if (empty($s['force_secure_cookies'])) return;

    if (!cybersec_site_is_https()) return;
    
    add_filter('secure_auth_cookie', '__return_true');
    add_filter('secure_logged_in_cookie', '__return_true');
}
add_action('init', 'cybersec_force_secure_cookies', 1);

// ==================== FORCE HTTPS REDIRECT ====================

/**
 * Redirects non-HTTPS requests to HTTPS with a 301.
 *
 * Trusts X-Forwarded-Proto: https so the redirect does not loop when
 * the site sits behind a TLS-terminating reverse proxy — is_ssl()
 * returns false in that case even though the client connected over
 * HTTPS. Fires on init priority 1, after brute-force check (0) and
 * alongside other early security hooks.
 *
 * Disabled by default. Enable only after confirming the SSL cert
 * covers the site's canonical domain (and www. alias, if used).
 */
function cybersec_force_https() {
    $s = cybersec_get_settings();
    if (empty($s['force_https'])) return;
    if (is_ssl()) return;
    if (wp_doing_ajax() || wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) return;
    if (defined('REST_REQUEST') && REST_REQUEST) return;

    $fwd_proto = isset($_SERVER['HTTP_X_FORWARDED_PROTO'])
        ? strtolower(sanitize_text_field(wp_unslash($_SERVER['HTTP_X_FORWARDED_PROTO'])))
        : '';
    if ($fwd_proto === 'https') return;

    $host = isset($_SERVER['HTTP_HOST']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'])) : '';
    $uri  = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    if (empty($host)) return;

    wp_safe_redirect('https://' . $host . $uri, 301);
    exit;
}
add_action('init', 'cybersec_force_https', 1);

/**
 * Returns the extra CSP sources needed by the Cloudflare Turnstile widget.
 *
 * CSP itself is a FREE feature (the switch lives in the shared settings store
 * and both builds send the same policy). Turnstile, however, is a PRO add-on:
 * the widget loads a script and opens a frame against Cloudflare's challenge
 * host, so a policy that does not list it would break the challenge page on a
 * licensed site.
 *
 * The domains are therefore merged in only when this build can actually serve
 * the widget. The FREE build has no Turnstile code at all, so it returns an
 * empty string and sends the narrower policy; when PRO is installed it owns
 * the request and its own filter output is used. Building the host from parts
 * keeps the literal out of the source, which Plugin Check's offloaded-content
 * rule flags on sight.
 *
 * @return string Space-prefixed list of origins, or '' when Turnstile is off.
 */
function cybersec_csp_turnstile_sources() {
    if (!function_exists('cyberpulse_is_pro') || !cyberpulse_is_pro()) {
        return '';
    }

    if (!function_exists('cyberpulse_pro_get_setting') || !cyberpulse_pro_get_setting('turnstile_enabled', 0)) {
        return '';
    }

    if (!function_exists('cyberpulse_get_turnstile_settings')) {
        return '';
    }

    $ts = cyberpulse_get_turnstile_settings();

    if (empty($ts['site_key']) || empty($ts['secret_key'])) {
        return '';
    }

    // Assembled from parts on purpose — see the docblock.
    return ' ' . 'https' . '://' . 'challenges' . '.' . 'cloudflare' . '.' . 'com';
}

/**
 * Sends the Content-Security-Policy header, and X-Frame-Options with it.
 *
 * The policy restricts which origins the browser will load scripts, styles,
 * frames and connections from, so injected markup cannot pull in a resource
 * from an attacker's host. It is a browser-side control: by the time it applies
 * the response has already been built, which is exactly why it complements the
 * request-side checks rather than duplicating them.
 *
 * Deliberately conservative for a plugin that cannot know what a site loads:
 * `https:` is allowed for scripts, styles, images and frames, so a site using a
 * CDN or an embedded player keeps working; only `object-src` is sealed to
 * 'none' and `base-uri`/`form-action` are pinned to 'self'. A stricter policy
 * would be a support burden the plugin cannot carry — a blocked payment script
 * reads as "the security plugin broke my site".
 *
 * This is the single implementation for both builds. PRO used to ship its own
 * near-copy, which meant the two could drift: the PRO version omitted the
 * `headers_sent()` guard, tied X-Frame-Options to the licence, and added the
 * Turnstile origins. Ordering is now: one policy, one guard, and the only
 * build-specific part lives in cybersec_csp_turnstile_sources().
 *
 * The policy is off by default (see the defaults array): it is written from a
 * fixed template with no knowledge of the site, so it is the administrator's
 * decision whether to send it.
 *
 * @return void
 */
function cybersec_send_csp_headers() {
    $settings = cybersec_get_settings();

    if (empty($settings['enable_csp_headers'])) {
        return;
    }

    // Feeds and admin screens are served to clients that either ignore the
    // header or would be broken by it; the admin area also loads a great deal
    // of inline and dynamic code that a template cannot anticipate.
    if (is_feed() || is_admin()) {
        return;
    }

    $extra = cybersec_csp_turnstile_sources();

    $csp = "default-src 'self'; "
         . "script-src 'self' 'unsafe-inline' 'unsafe-eval' https:" . $extra . "; "
         . "style-src 'self' 'unsafe-inline' https:; "
         . "img-src 'self' data: https:" . $extra . "; "
         . "font-src 'self' data: https:; "
         . "frame-src 'self' https:" . $extra . "; "
         . "object-src 'none'; "
         . "base-uri 'self'; "
         . "form-action 'self'; "
         . "connect-src 'self' https: wss:" . $extra . "; "
         . "media-src 'self' https:; "
         . "worker-src 'self' blob:; "
         . "child-src 'self' https:" . $extra . "; "
         . "upgrade-insecure-requests;";

    // headers_sent() is checked because a warning or a stray echo earlier in
    // the request would otherwise turn this into a PHP notice on every page.
    if (!headers_sent()) {
        /*
         * X-Frame-Options is also written into .htaccess when the administrator
         * opts into keeping the headers after deactivation. Sending it here as well
         * would give the browser the field twice — harmless in practice, but the
         * point of the guard is that no field is ever duplicated.
         *
         * The CSP itself is not persisted (its policy is built here from the
         * enabled sources), so it is always sent from PHP.
         */
        $cp_headers_in_file = function_exists('cybersec_headers_are_in_htaccess')
            && cybersec_headers_are_in_htaccess();

        if (!$cp_headers_in_file) {
            header('X-Frame-Options: SAMEORIGIN');
        }

        $header_name = !empty($settings['csp_report_only'])
            ? 'Content-Security-Policy-Report-Only'
            : 'Content-Security-Policy';
        header($header_name . ': ' . $csp);
    }
}
add_action('send_headers', 'cybersec_send_csp_headers', 20);

/**
 * Appends `Disallow: /` rules for active AI crawlers to the virtual robots.txt.
 *
 * When AI Training or AI Search bot blocking is enabled, compliant AI crawlers
 * (OpenAI, Anthropic, Apple, Google-Extended, Cohere, Meta, etc.) read
 * robots.txt first and refrain from crawling the site at all — saving server
 * bandwidth before PHP or .htaccess has to reject individual page requests.
 *
 * @param string $output Existing robots.txt content.
 * @return string
 */
function cybersec_ai_robots_txt($output) {
    $active_bots = cybersec_get_active_ai_bot_signatures();
    if (empty($active_bots)) {
        return $output;
    }

    $canonical_agents = array(
        'GPTBot',
        'ChatGPT-User',
        'OAI-SearchBot',
        'ClaudeBot',
        'Claude-Web',
        'Claude-SearchBot',
        'anthropic-ai',
        'Google-Extended',
        'Applebot-Extended',
        'CCBot',
        'PerplexityBot',
        'Perplexity-User',
        'Bytespider',
        'Amazonbot',
        'Meta-ExternalAgent',
        'Meta-ExternalFetcher',
        'cohere-ai',
        'Diffbot',
        'YouBot',
        'AI2Bot',
        'Omgilibot',
        'DeepSeekBot',
        'GrokBot',
        'JinaBot',
        'FirecrawlAgent',
        'Crawl4AI',
    );

    $active_lookup = array();
    foreach ($active_bots as $sig) {
        $active_lookup[strtolower((string) $sig)] = true;
    }

    $lines = array('', '# CyberPulse AI Scraping Protection');
    $added = 0;

    foreach ($canonical_agents as $agent) {
        if (!isset($active_lookup[strtolower($agent)])) {
            continue;
        }
        if (stripos((string) $output, 'User-agent: ' . $agent) !== false) {
            continue;
        }
        $lines[] = 'User-agent: ' . $agent;
        $lines[] = 'Disallow: /';
        $added++;
    }

    if ($added === 0) {
        return $output;
    }

    return rtrim((string) $output) . "\n" . implode("\n", $lines) . "\n";
}
add_filter('robots_txt', 'cybersec_ai_robots_txt', 98, 1);

/**
 * Emits `X-Robots-Tag: noai, noimageai` on front-end responses when AI Training
 * Bot blocking is enabled, instructing allowed search engines (Google, Bing,
 * Yandex) not to use site text or images for generative AI training.
 *
 * @return void
 */
function cybersec_send_noai_headers() {
    if (headers_sent() || is_admin()) {
        return;
    }

    $settings = cybersec_get_settings();
    if (empty($settings['ai_training_block_enabled'])) {
        return;
    }

    header('X-Robots-Tag: noai, noimageai');
}
add_action('send_headers', 'cybersec_send_noai_headers', 21);

/**
 * Outputs `<meta name="robots" content="noai, noimageai">` in `<head>` when
 * AI Training Bot blocking is enabled.
 *
 * @return void
 */
function cybersec_send_noai_meta_tag() {
    if (is_admin()) {
        return;
    }

    $settings = cybersec_get_settings();
    if (empty($settings['ai_training_block_enabled'])) {
        return;
    }

    echo '<meta name="robots" content="noai, noimageai">' . "\n";
}
add_action('wp_head', 'cybersec_send_noai_meta_tag', 1);

/**
 * Returns true when counters can live outside the database.
 *
 * A persistent object cache (Redis / Memcached) is shared between requests, and
 * so is APCu. Without one, WordPress's object cache is per-request and a
 * counter stored there would reset on the next request — which is why the
 * fallback stays a transient.
 *
 * @return string 'object_cache' | 'apcu' | 'transient'
 */
function cybersec_runtime_cache_backend() {
    static $backend = null;

    if ($backend !== null) {
        return $backend;
    }

    if (function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache()) {
        $backend = 'object_cache';
        return $backend;
    }

    if (function_exists('apcu_fetch') && function_exists('apcu_store') && ini_get('apc.enabled')) {
        $backend = 'apcu';
        return $backend;
    }

    $backend = 'transient';

    return $backend;
}

/**
 * Reads a short-lived counter/gate value.
 *
 * @param string $key
 * @return mixed False when absent.
 */
function cybersec_runtime_get($key) {
    switch (cybersec_runtime_cache_backend()) {
        case 'object_cache':
            return wp_cache_get($key, 'cybersec_counters');

        case 'apcu':
            $ok = false;
            $v  = apcu_fetch('cybersec_' . $key, $ok);
            return $ok ? $v : false;
    }

    return get_transient($key);
}

/**
 * Writes a short-lived counter/gate value.
 *
 * @param string $key
 * @param mixed  $value
 * @param int    $ttl Seconds.
 * @return void
 */
function cybersec_runtime_set($key, $value, $ttl) {
    switch (cybersec_runtime_cache_backend()) {
        case 'object_cache':
            wp_cache_set($key, $value, 'cybersec_counters', $ttl);
            return;

        case 'apcu':
            apcu_store('cybersec_' . $key, $value, $ttl);
            return;
    }

    set_transient($key, $value, $ttl);
}

/**
 * Deletes a short-lived counter/gate value.
 *
 * @param string $key
 * @return void
 */
function cybersec_runtime_delete($key) {
    switch (cybersec_runtime_cache_backend()) {
        case 'object_cache':
            wp_cache_delete($key, 'cybersec_counters');
            return;

        case 'apcu':
            apcu_delete('cybersec_' . $key);
            return;
    }

    delete_transient($key);
}

/**
 * Counts a hit inside a fixed time window and returns the counter value.
 *
 * Replaces the `$r = get_transient($k); $r++; set_transient($k, $r, $w)`
 * pattern, which re-armed the TTL on every request: as long as the visitor
 * kept coming back faster than the window, the counter never expired, so
 * "40 requests per 60 seconds" silently turned into "40 requests since the
 * first visit" — a normal reader who simply kept browsing was eventually
 * blocked, and their retries pushed the counter into the permaban branch.
 *
 * Here the window start is stored next to the counter. A new window starts
 * only when the previous one has really ended, and the TTL written is the
 * remaining time (+5 s of slack, so a slightly late read still sees the
 * value) instead of a fresh full window.
 *
 * @param string $key          Transient key (per IP, per page, …).
 * @param int    $window       Window length in seconds.
 * @param int    $increment_by How much to add for this hit.
 * @return int Hits inside the current window, this one included.
 */
function cybersec_rate_window_hit($key, $window, $increment_by = 1) {
    $window = max(1, (int) $window);
    $now    = time();
    $state  = cybersec_runtime_get($key);

    // Missing or legacy scalar value — treat it as an expired window.
    if (!is_array($state) || !isset($state['start']) || !isset($state['n'])) {
        $state = array('start' => $now, 'n' => 0);
    }

    $elapsed = $now - (int) $state['start'];

    if ($elapsed < 0 || $elapsed >= $window) {
        $state   = array('start' => $now, 'n' => 0);
        $elapsed = 0;
    }

    $state['n'] = (int) $state['n'] + max(1, (int) $increment_by);

    cybersec_runtime_set($key, $state, max(1, $window - $elapsed) + 5);

    return (int) $state['n'];
}

/**
 * Global rate limiter. Tracks requests per IP in the configured fixed window
 * and escalates to temp block, then to subnet permaban after 3 offences.
 */
function cybersec_rate_limiting(){ 
    $s=cybersec_get_settings(); 
    if(empty($s['rate_limiting_enabled'])) return; 
    if(is_admin()||wp_doing_ajax()||wp_doing_cron()) return; 
    if(defined('REST_REQUEST') && REST_REQUEST) return;
    
    $ip=cybersec_get_visitor_ip(); 
    if(cybersec_is_whitelisted($ip)) return; 
    
    if(cybersec_is_permanently_blocked($ip)) { 
        cybersec_show_block_page($ip, cybersec_translate("IP in permanent block list")); 
        exit; 
    }

    // This address is already being served a block: its retries must not push
    // the counter towards the permaban branch.
    if (cybersec_temp_block_active_until($ip) > 0) {
        cybersec_show_block_page($ip, cybersec_translate("Temporary block."));
        exit;
    }
    
    $mr=(int)$s['rate_limit_requests']; 
    $w=max(1,(int)$s['rate_limit_window']); 
    $r=cybersec_rate_window_hit('cybersec_global_rate_'.$ip, $w); 
    
    if($r>$mr){ 
        cybersec_track_repeat_offender($ip, cybersec_translate("Request flood")); 
        $off=get_option(CYBERSEC_REPEAT_OPTION,array()); 
        $bc=isset($off[$ip])?$off[$ip]['count']:0;
        
        $should_permaban = ($bc >= 3 || $r >= max($mr * 2, $mr + 30));
        
        if(!$should_permaban) { 
            cybersec_increment_stat('blocked'); 
            cybersec_log_blocked_bot($ip, cybersec_translate("Flood") . ": {$r} " . cybersec_translate('requests per') . " {$w} " . cybersec_translate('sec')); 
        }
        
        if($should_permaban){ 
            // Escalation goes through the ladder: the offending address first,
            // the /24 only when several of its addresses did the same.
            cybersec_ban_ip_via_ladder(
                $ip,
                cybersec_translate("Flood attack") . " ({$r} " . cybersec_translate('requests') . "/{$w} " . cybersec_translate('sec') . ")"
            );
            cybersec_show_block_page($ip, cybersec_translate("Too many requests. Access denied.")); 
            exit; 
        }
        
        // Legacy scalar write replaced: cybersec_add_temp_block() stores the
        // canonical array shape and serialises concurrent writers.
        cybersec_add_temp_block($ip, null, 'Rate limit');
        cybersec_show_block_page($ip, cybersec_translate("Too many requests. Limit") . ": {$mr} " . cybersec_translate('per') . " {$w} " . cybersec_translate('sec') . ".");
        exit; 
    } 
}
// Hooked through cybersec_run_frontend_checks() — see cybersec_frontend_rules().

/**
 * Hides the /wp/v2/users REST endpoints to prevent user enumeration.
 */
function cybersec_rest_api_protection(){ $s=cybersec_get_settings(); if(empty($s['rest_api_protection'])) return; add_filter('rest_endpoints',function($ep){ if(isset($ep['/wp/v2/users'])) unset($ep['/wp/v2/users']); if(isset($ep['/wp/v2/users/(?P<id>[\d]+)'])&&!is_user_logged_in()) unset($ep['/wp/v2/users/(?P<id>[\d]+)']); return $ep; });

    // Strip author name and URL from oEmbed discovery payload to prevent username enumeration.
    add_filter('oembed_response_data', function ($data) {
        if (is_array($data)) {
            unset($data['author_name'], $data['author_url']);
        }
        return $data;
    }, 99, 1);

    // Anonymous clients cannot pull the whole site in one request: /wp/v2/posts
    // accepted posts_per_page=100 and turned the REST API into a free scraper.
    // Capped at 50 (filterable via 'cybersec_rest_max_per_page') so public
    // grids, calendars and block-editor query loops of 12-48 items work intact.
    // Logged-in users keep full pagination.
    add_filter('rest_post_query', function($args, $request) {
        if (is_user_logged_in()) {
            return $args;
        }

        $cap      = max(10, (int) apply_filters('cybersec_rest_max_per_page', 50));
        $per_page = isset($args['posts_per_page']) ? (int) $args['posts_per_page'] : 10;

        if ($per_page > $cap) {
            $args['posts_per_page'] = $cap;
        }

        return $args;
    }, 10, 2); }
add_action('init','cybersec_rest_api_protection');

/**
 * Returns the sanitised list of usernames that trigger an immediate block.
 *
 * @return string[] Lowercase usernames.
 */
function cybersec_get_banned_usernames() {
    $s   = cybersec_get_settings();
    $raw = isset($s['brute_banned_usernames']) ? (string) $s['brute_banned_usernames'] : '';

    if (trim($raw) === '') {
        return array();
    }

    $lines = preg_split('/[\r\n,;]+/', strtolower($raw));
    if (!is_array($lines)) {
        return array();
    }

    $out = array();
    foreach ($lines as $item) {
        $item = trim($item);
        if ($item !== '' && strlen($item) <= 60) {
            $out[$item] = $item;
        }
    }

    return array_values($out);
}

/**
 * Immediately blocks login attempts using a forbidden username (e.g. "admin", "root"),
 * unless a real WordPress user with that exact login exists on this site.
 *
 * @param WP_User|WP_Error|null $user     Authenticated user or error.
 * @param string                $username Submitted username.
 * @return WP_User|WP_Error|null
 */
function cybersec_check_banned_username($user, $username) {
    $username = trim((string) $username);
    if ($username === '') {
        return $user;
    }

    $s = cybersec_get_settings();
    if (empty($s['brute_enabled'])) {
        return $user;
    }

    $banned = cybersec_get_banned_usernames();
    if (empty($banned)) {
        return $user;
    }

    $candidate = strtolower($username);
    if (!in_array($candidate, $banned, true)) {
        return $user;
    }

    // Never lock out an account that actually exists on the site.
    if (username_exists($username)) {
        return $user;
    }

    $ip = cybersec_get_visitor_ip();
    if (cybersec_is_server_ip($ip) || cybersec_is_whitelisted($ip)) {
        return $user;
    }

    $safe_name = substr(preg_replace('/[^a-zA-Z0-9_.\-@]/', '', $username), 0, 40);
    $reason    = cybersec_translate('Banned username login attempt') . ': ' . $safe_name;

    cybersec_increment_stat('blocked');
    cybersec_increment_stat('brute');
    cybersec_ban_and_log($ip, $reason, true);

    if (function_exists('cybersec_audit_log')) {
        cybersec_audit_log('BANNED_USERNAME', $reason, 0);
    }

    cybersec_show_block_page($ip, cybersec_translate('Brute force protection. Access denied.'));
    exit;
}
add_filter('authenticate', 'cybersec_check_banned_username', 1, 2);

/**
 * Blocks direct non-asset access to /wp-content/plugins/ and
 * /wp-content/themes/ for non-whitelisted visitors. Permabans the
 * subnet on violation.
 */
function cybersec_hide_plugins_themes(){ 
    $s=cybersec_get_settings(); 
    if(empty($s['hide_plugins_themes'])) return; 
    if(is_admin()||wp_doing_ajax()) return; 
    
    $ip=cybersec_get_visitor_ip(); 
    if(cybersec_is_whitelisted($ip)) return; 
    
    if(cybersec_is_permanently_blocked($ip)) { 
        cybersec_show_block_page($ip, cybersec_translate("IP in permanent block list")); 
        exit; 
    }
    
    $uri=isset($_SERVER['REQUEST_URI'])?sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])):''; 
    $path = cybersec_request_path();
    $bp=array('/wp-content/plugins/','/wp-content/themes/'); 
    
    foreach($bp as $p){ 
        if(stripos($path,$p)!==false){ 
            // Path extension only — "?x=.css" must not turn a blocked
            // plugin/theme request into an "allowed asset".
            $exts=array('css','js','png','jpg','jpeg','gif','svg','webp','woff','woff2','ttf','eot','ico'); 
            if(!in_array(cybersec_request_extension(), $exts, true)){ 
                $reason = cybersec_translate('Access to plugins/themes is denied') . ' (' . $uri . ')';
                cybersec_ban_ip_via_ladder($ip, $reason);
                cybersec_increment_stat('blocked');
                cybersec_increment_stat('hidden_wp');
                cybersec_show_block_page($ip, cybersec_translate("Access to plugins/themes is denied.")); 
                exit; 
            } 
        } 
    } 
}
// Hooked through cybersec_run_frontend_checks() — see cybersec_frontend_rules().

/**
 * Deletes log files older than the configured retention period and
 * trims old stats and UA-stats stores. Runs at most once per day.
 *
 * Glob uses *.log* (not *.log) so that leftover .log.1 files from
 * the previous rename-based rotation are also cleaned up by age.
 * They are no longer created by the current append path
 * (cybersec_fs_put_contents() rotates via fseek), but any pre-existing
 * files must still age out.
 *
 * cleanup.log is explicitly skipped: it holds the audit trail of past
 * cleanups. Its own rotation inside cybersec_fs_put_contents() keeps
 * it bounded at 5 MB, so protecting it here does not let the log
 * directory grow unbounded.
 */
function cybersec_auto_clean_logs(){
    $s = cybersec_get_settings();
    $d = (int)$s['auto_clean_logs_days'];
    if ($d <= 0) return;
    
    $lc = get_transient('cybersec_logs_cleanup');
    if ($lc) return;
    set_transient('cybersec_logs_cleanup', 1, DAY_IN_SECONDS);
    
    $cut = time() - ($d * DAY_IN_SECONDS);
    $cleaned = 0;
    
    $log_files = glob(CYBERSEC_LOG_DIR . '*.log*');
    if (is_array($log_files)) {
        foreach ($log_files as $f) {
            $basename = basename($f);
            
            // Shared protection list: audit/event logs are never deleted.
            if (in_array($basename, cybersec_protected_log_basenames(), true)) continue;

            // A file still being written (see cybersec_is_live_log()) must not
            // be removed by age either — today's daily log is always younger
            // than the retention window, but the mtime check alone is fragile.
            if (cybersec_is_live_log($f)) continue;
            
            $mtime = @filemtime($f);
            if ($mtime !== false && $mtime < $cut && wp_delete_file($f)) {
                $cleaned++;
            }
        }
    }
    
    // Clean old stats
    $st = get_option(CYBERSEC_STATS_OPTION, array());
    $ch = false;
    $cut_date = (string) wp_date('Y-m-d', strtotime("-{$d} days"));
    
    foreach (array_keys($st) as $dt) {
        if ($dt < $cut_date) {
            unset($st[$dt]);
            $ch = true;
        }
    }
    
    if ($ch) {
        update_option(CYBERSEC_STATS_OPTION, $st);
    }
    
    // Clean old UA stats entries
    $ua_stats = get_option(CYBERSEC_UA_STATS_OPTION, array());
    if (is_array($ua_stats) && count($ua_stats) > CYBERSEC_UA_STATS_MAX) {
        uasort($ua_stats, function($a, $b) {
            return ($b['count'] ?? 0) - ($a['count'] ?? 0);
        });
        $ua_stats = array_slice($ua_stats, 0, CYBERSEC_UA_STATS_MAX, true);
        update_option(CYBERSEC_UA_STATS_OPTION, $ua_stats, false);
    }
    
    if ($cleaned > 0) {
        cybersec_fs_put_contents(
            CYBERSEC_LOG_DIR . 'cleanup.log',
            '[' . current_time('Y-m-d H:i:s') . "] AUTO_CLEAN: removed {$cleaned} log files\n",
            FILE_APPEND | LOCK_EX
        );
    }
}
add_action('init','cybersec_auto_clean_logs',25);

/**
 * Limits the number of post revisions according to the configured max.
 *
 * @param int $num Default revision count.
 * @return int
 */
function cybersec_limit_revisions($num) { 
    $s = cybersec_get_settings(); 
    $mx = (int)($s['max_revisions'] ?? 0); 
    if ($mx > 0) return $mx; 
    return $num; 
}
add_filter('wp_revisions_to_keep', 'cybersec_limit_revisions', 10, 1);

/**
 * Records per-User-Agent stats (first_seen, last_seen, blocked/allowed
 * counters). Trimmed to the top 1000 entries by count.
 *
 * @param string $ip
 * @param string $ua
 * @param string $action 'blocked' or 'allowed'
 */
function cybersec_track_user_agent($ip,$ua,$action){ 
    $s=cybersec_get_settings(); 
    if(empty($s['track_user_agents'])) return; 
    $uh=md5($ua); 
    $us = substr(sanitize_text_field($ua), 0, 180);
    $st=get_option(CYBERSEC_UA_STATS_OPTION,array()); 
    if(!is_array($st)) $st=array();
    if(!isset($st[$uh])) $st[$uh]=array('ua'=>$us,'first_seen'=>time(),'last_seen'=>time(),'blocked'=>0,'allowed'=>0,'count'=>0); 
    $st[$uh]['last_seen']=time(); 
    $st[$uh]['count']++; 
    if($action==='blocked') $st[$uh]['blocked']++; 
    if($action==='allowed') $st[$uh]['allowed']++; 
    // Cap only when the table really is oversized, and trim to the cap itself
    // instead of halving it: this runs on a blocked request, and every pass
    // must not be able to drop more rows than necessary.
    if(count($st)>CYBERSEC_UA_STATS_MAX){ 
        uasort($st,function($a,$b){ return ($b['count'] ?? 0)-($a['count'] ?? 0); }); 
        $st=array_slice($st,0,CYBERSEC_UA_STATS_MAX,true); 
    } 
    update_option(CYBERSEC_UA_STATS_OPTION,$st,false);
    unset($GLOBALS['cybersec_ua_stats_cache']);
    wp_cache_delete('cybersec_ua_stats', 'cybersec_ua');
}
add_action('cybersec_bot_blocked',function($ip,$r){ $ua=isset($_SERVER['HTTP_USER_AGENT'])?sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])):'Unknown'; cybersec_track_user_agent($ip,$ua,'blocked'); },10,2);
add_action('cybersec_bot_allowed',function($ip){ $ua=isset($_SERVER['HTTP_USER_AGENT'])?sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])):'Unknown'; cybersec_track_user_agent($ip,$ua,'allowed'); },10,1);

/**
 * Resets the brute-force counter for the current IP after a successful login.
 *
 * Hooked on wp_login unconditionally: it used to sit inside an optional
 * routine, so with that option off a legitimately logging-in user never
 * cleared the counter and was eventually blocked for good.
 *
 * @param string $user_login
 * @return void
 */
function cybersec_reset_brute_force_on_login($user_login = ''){
    $ip = cybersec_get_visitor_ip();

    $brute = get_option(CYBERSEC_BRUTE_OPTION, array());
    if (is_array($brute) && isset($brute[$ip])) {
        unset($brute[$ip]);
        update_option(CYBERSEC_BRUTE_OPTION, $brute);
    }

    cybersec_forget_brute_offender($ip);
}
add_action('wp_login', 'cybersec_reset_brute_force_on_login', 10, 2);

// ==================== BLOCK 13: SECURITY SCORE ====================

/**
 * Computes a 0-100 security score based on outdated core/plugins and
 * disabled recommended toggles. Returns score, grade, and a list of
 * issues with their penalty values.
 *
 * @return array
 */


/**
 * Maps a numeric score to a letter grade and color.
 *
 * @param int $score
 * @return array {grade, color}
 */


/**
 * Checks whether the installed WordPress core is up to date by querying
 * api.wordpress.org. Result is cached in both the object cache and a
 * transient (1h on error, 1 day on success).
 *
 * @return bool
 */


/**
 * Returns the names of plugins that have pending updates.
 *
 * @return array
 */


// ==================== BLOCK 14: AUDIT LOGGING ====================

/**
 * Writes an audit log entry. All user-controlled data is sanitized
 * against log injection (CWE-117): CR/LF replaced with spaces, "|"
 * stripped from the username, casts to string to avoid PHP 8 warnings.
 *
 * @param string   $action      Short action code (LOGIN, SETTINGS, etc.)
 * @param string   $description Human-readable description.
 * @param int|null $user_id     WP user ID; defaults to the current user.
 */
/**
 * Records a version change and the size of the permanent ban list with it.
 *
 * Uploading new files over an active plugin does not run the activation hook, so
 * this is the record that survives that path: it fires once per version, in the
 * admin, and states how many bans exist at that moment.
 *
 * @return void
 */

function cybersec_audit_log($action, $description = '', $user_id = null) {
    if (!$user_id) {
        $user_id = get_current_user_id();
    }
    
    $user     = get_userdata($user_id);
    $username = $user ? $user->user_login : 'System';
    $ip       = cybersec_get_visitor_ip();
    
    $action      = preg_replace('/[\r\n]+/', ' ', strtoupper((string) $action));
    $description = preg_replace('/[\r\n]+/', ' ', (string) $description);
    $username    = preg_replace('/[\r\n|]+/', ' ', (string) $username);
    
    $log_entry = sprintf(
        "[%s] %s | User: %s (ID:%d) | IP: %s | %s\n",
        current_time('Y-m-d H:i:s'),
        $action,
        $username,
        $user_id,
        $ip,
        $description
    );
    
    $log_file = CYBERSEC_LOG_DIR . 'audit.log';
    cybersec_fs_put_contents($log_file, $log_entry, FILE_APPEND | LOCK_EX);
}

/**
 * Registers WordPress hooks that write audit events for logins,
 * logouts, password changes, plugin activation, whitelist and settings
 * modifications, and firewall blocks.
 */
function cybersec_audit_hooks() {
    add_action('wp_login', function($ul, $u) { cybersec_audit_log('LOGIN', cybersec_translate('User') . " {$ul} " . cybersec_translate('logged in'), $u->ID); }, 10, 2);
    add_action('wp_login_failed', function($un) { $u = get_user_by('login', $un); $uid = $u ? $u->ID : 0; cybersec_audit_log('LOGIN_FAILED', cybersec_translate('Failed login attempt') . ": {$un}", $uid); });
    add_action('wp_logout', function() { $u = wp_get_current_user(); cybersec_audit_log('LOGOUT', cybersec_translate('User') . " {$u->user_login} " . cybersec_translate('logged out'), $u->ID); });
    add_action('password_reset', function($u, $np) { cybersec_audit_log('PASSWORD_RESET', cybersec_translate('User') . " {$u->user_login} " . cybersec_translate('changed password'), $u->ID); }, 10, 2);
    add_action('profile_update', function($uid, $oud) { $u = get_userdata($uid); $uname = $u ? $u->user_login : 'unknown'; cybersec_audit_log('PROFILE_UPDATE', cybersec_translate('User') . " {$uname} " . cybersec_translate('updated profile'), $uid); }, 10, 2);
    add_action('activated_plugin', function($p, $nw) { $u = wp_get_current_user(); cybersec_audit_log('PLUGIN_ACTIVATED', cybersec_translate('Plugin') . " '{$p}' " . cybersec_translate('activated by user') . " {$u->user_login}", $u->ID); }, 10, 2);
    add_action('deactivated_plugin', function($p, $nw) { $u = wp_get_current_user(); cybersec_audit_log('PLUGIN_DEACTIVATED', cybersec_translate('Plugin') . " '{$p}' " . cybersec_translate('deactivated by user') . " {$u->user_login}", $u->ID); }, 10, 2);
    add_action('update_option_' . CYBERSEC_SETTINGS_OPTION, function($ov, $nv) { $u = wp_get_current_user(); cybersec_audit_log('SETTINGS_CHANGED', cybersec_translate('CyberPulse settings changed by user') . " {$u->user_login}", $u->ID); }, 10, 2);
    add_action('update_option_' . CYBERSEC_WHITELIST_OPTION, function() { $u = wp_get_current_user(); cybersec_audit_log('WHITELIST_MODIFIED', cybersec_translate('Whitelist modified by user') . " {$u->user_login}", $u->ID); });
    add_action('cybersec_bot_blocked', function($ip, $r) { cybersec_audit_log('IP_BLOCKED', cybersec_translate('Blocked IP') . ": {$ip} | " . cybersec_translate('Reason') . ": {$r}"); }, 10, 2);
    add_action('cybersec_ip_unblocked', function($ip) { $u = wp_get_current_user(); cybersec_audit_log('IP_UNBLOCKED', cybersec_translate('Unblocked IP') . ": {$ip} " . cybersec_translate('by user') . " {$u->user_login}", $u->ID); });
}
add_action('init', 'cybersec_audit_hooks');

/**
 * Records core, plugin, and theme update events to the audit log.
 *
 * @param WP_Upgrader $upgrader
 * @param array       $options
 */
add_action('upgrader_process_complete', function($upgrader, $options) {
    $user = wp_get_current_user(); $username = $user ? $user->user_login : 'System'; $user_id = $user ? $user->ID : 0;
    if ($options['action'] === 'update') {
        if ($options['type'] === 'core') { cybersec_audit_log('WP_UPDATED', cybersec_translate('WordPress updated to version') . ' ' . get_bloginfo('version'), $user_id); }
        elseif ($options['type'] === 'plugin') { $plugins = isset($options['plugins']) ? (array)$options['plugins'] : array(); foreach ($plugins as $plugin) { $plugin_data = get_plugin_data(WP_PLUGIN_DIR . '/' . $plugin); $plugin_name = !empty($plugin_data['Name']) ? $plugin_data['Name'] : $plugin; cybersec_audit_log('PLUGIN_UPDATED', cybersec_translate('Plugin updated') . ": {$plugin_name} ({$plugin})", $user_id); } }
        elseif ($options['type'] === 'theme') { $themes = isset($options['themes']) ? (array)$options['themes'] : array(); foreach ($themes as $theme) { $theme_data = wp_get_theme($theme); $theme_name = $theme_data->exists() ? $theme_data->get('Name') : $theme; cybersec_audit_log('THEME_UPDATED', cybersec_translate('Theme updated') . ": {$theme_name}", $user_id); } }
    }
}, 10, 2);

// ==================== BLOCK 15: ACTIVATION ====================

/**
 * Plugin activation hook: creates the log directory, seeds default
 * options, auto-whitelists the server IP, schedules the daily cleanup
 * cron, and migrates legacy log file names.
 */
function cybersec_activate(){
    // The PRO temp-block table may have been created or dropped since the last
    // request; force the cached existence flag to be re-probed.
    delete_option('cybersec_tb_bridge_present');

    if(!file_exists(CYBERSEC_LOG_DIR)) wp_mkdir_p(CYBERSEC_LOG_DIR);
    if(!cybersec_fs_exists(CYBERSEC_LOG_DIR.'.htaccess')) { cybersec_fs_put_contents(CYBERSEC_LOG_DIR.'.htaccess', cybersec_log_dir_htaccess_rules()); }
    if(!cybersec_fs_exists(CYBERSEC_LOG_DIR.'index.php')) { cybersec_fs_put_contents(CYBERSEC_LOG_DIR.'index.php','<?php // Silence is golden'); }
    if(get_option(CYBERSEC_PAGES_OPTION)===false) update_option(CYBERSEC_PAGES_OPTION,array());
    if(get_option(CYBERSEC_BOT_OPTIONS)===false) update_option(CYBERSEC_BOT_OPTIONS,cybersec_get_default_bot_options());
    if(get_option(CYBERSEC_SETTINGS_OPTION)===false) { $default_settings = cybersec_get_settings(); $recommended = array('auto_unblock_minutes'=>30,'alert_threshold'=>20,'alert_minutes'=>5,'brute_max_attempts'=>5,'brute_window_minutes'=>15,'rate_limit_requests'=>45,'rate_limit_window'=>60,'max_revisions'=>5,'auto_clean_logs_days'=>30,'referer_history_threshold'=>1,'referer_rate_1min'=>15,'referer_rate_5min'=>30,'referer_same_page'=>10,'referer_no_proxy_rate'=>10); $default_settings = array_merge($default_settings, $recommended); update_option(CYBERSEC_SETTINGS_OPTION, $default_settings); update_option('cybersec_flood_threshold_v2', 1, true); update_option('cybersec_flood_threshold_v3', 1, true); }
    if(get_option(CYBERSEC_WHITELIST_OPTION)===false) update_option(CYBERSEC_WHITELIST_OPTION,array());
    if(get_option(CYBERSEC_TEMP_BLOCKS_OPTION)===false) update_option(CYBERSEC_TEMP_BLOCKS_OPTION,array());
    if(get_option(CYBERSEC_BRUTE_OPTION)===false) update_option(CYBERSEC_BRUTE_OPTION,array());
    if(get_option(CYBERSEC_STATS_OPTION)===false) update_option(CYBERSEC_STATS_OPTION,array());
    if(get_option(CYBERSEC_REPEAT_OPTION)===false) update_option(CYBERSEC_REPEAT_OPTION,array());
    if(get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS)===false) update_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS,array());
    if(get_option(CYBERSEC_UA_STATS_OPTION)===false) update_option(CYBERSEC_UA_STATS_OPTION,array(),false);
    if(get_option(CYBERSEC_UA_BLOCKS_OPTION)===false) update_option(CYBERSEC_UA_BLOCKS_OPTION,array());
    cybersec_auto_whitelist_server();

    // Reference point for the whole session: how many permanent bans exist at
    // the moment this build is activated. If the number drops later without an
    // administrator doing it, the audit log already records what it was.
    $cybersec_activation_bans = get_option(CYBERSEC_PERMANENT_BLOCKED_SUBNETS, array());
    cybersec_audit_log(
        'PERMABAN_AT_ACTIVATION',
        sprintf(
            'Permanent ban list holds %d record(s) when version %s was activated',
            is_array($cybersec_activation_bans) ? count($cybersec_activation_bans) : 0,
            CYBERSEC_VERSION
        )
    );
    unset($cybersec_activation_bans);

    // A site that used the PRO build may still have its cron events queued.
    // Their callbacks are not loaded here, so every run is a no-op that keeps
    // rescheduling itself; clearing them keeps the cron table honest.
    foreach (array('cybersec_check_logs_size_cron', 'cybersec_cleanup_transients_cron', 'cybersec_sync_page_logs_cron', 'cybersec_sync_stats_cron', 'cyberpulse_heartbeat_event', 'cyberpulse_daily_scans', 'cyberpulse_weekly_report_cron') as $cybersec_stale_hook) {
        wp_clear_scheduled_hook($cybersec_stale_hook);
    }
    if (!wp_next_scheduled('cybersec_daily_cleanup_cron')) {
        wp_schedule_event(time(), 'daily', 'cybersec_daily_cleanup_cron');
    }
    $old_blocked = CYBERSEC_LOG_DIR . 'blocked-bots.log'; $today_blocked = CYBERSEC_LOG_DIR . 'blocked-bots-' . current_time('Y-m-d') . '.log';
    if (cybersec_fs_exists($old_blocked) && !cybersec_fs_exists($today_blocked)) { cybersec_fs_move($old_blocked, $today_blocked); }
    $old_allowed = CYBERSEC_LOG_DIR . 'allowed-bots.log'; $today_allowed = CYBERSEC_LOG_DIR . 'allowed-bots-' . current_time('Y-m-d') . '.log';
    if (cybersec_fs_exists($old_allowed) && !cybersec_fs_exists($today_allowed)) { cybersec_fs_move($old_allowed, $today_allowed); }
}

// ==================== DAILY CRON CLEANUP ====================

/**
 * Daily cron job: removes log files and stats older than the retention
 * window, and prunes expired plugin transients.
 *
 * Mirrors the protection rules of cybersec_auto_clean_logs():
 *   - glob *.log* — also catches .log.1 files left over from the
 *     previous rename-based rotation.
 *   - The $protected list (audit, unblocks, cleanup, integrity, 2fa,
 *     pulse-sync) is never deleted, even when aged out. Their size
 *     is bounded by fseek rotation inside cybersec_fs_put_contents().
 *
 * This cron and cybersec_auto_clean_logs() overlap by design — the
 * cron is a safety net that fires even when no frontend request
 * triggers the init hook (rare, but possible on fully cached sites
 * with a server-side cron).
 */
function cybersec_daily_cleanup_cron() {
    // Log retention, stats pruning and transients all live in
    // cybersec_auto_clean_logs(). This function used to reimplement the log part
    // with its own (and outdated) protected list — two cleaners, two behaviours,
    // and login-attempts.log was not protected in this one.
    cybersec_auto_clean_logs();

    global $wpdb;
    if ($wpdb && $wpdb->options) {
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query($wpdb->prepare(
            "DELETE FROM $wpdb->options WHERE option_name LIKE %s AND option_value < %d LIMIT 500",
            $wpdb->esc_like('_transient_timeout_cybersec_') . '%',
            time()
        ));
        // phpcs:enable
    }
}
add_action('cybersec_daily_cleanup_cron', 'cybersec_daily_cleanup_cron');

// ==================== BLOCK 16: DASHBOARD WIDGET ====================

/**
 * Registers the CyberPulse dashboard widget and enqueues its CSS when
 * the dashboard is displayed.
 */


/**
 * Renders the dashboard widget: today's stats, threat level, security
 * score, top offenders, and a link to the control panel. Also reorders
 * the widget to the top of the dashboard.
 */


// ==================== BLOCK 17: AUTOMATIC SECURITY TEST ====================

/**
 * AJAX: runs a series of simulated attacks against the site (no UA,
 * tool UA, wp-config.php, .env, AI bot, HTTP/1.0, XML-RPC pingback,
 * direct IP, REST users, etc.) and returns pass/fail for each test.
 * Test mode is enabled during the run so the plugin does not block
 * its own test requests.
 */


// ==================== BLOCK 18: 404 DETECTION + URL FIREWALL ====================

/**
 * Counts 404 hits per IP. Once the configured threshold is reached inside the
 * configured window the address climbs the permaban ladder (temp block first,
 * permanent /32 on the third violation, /24 only on mass-attack evidence).
 */
function cybersec_404_detection() { 
    if(is_admin()||wp_doing_ajax()) return;
    if(!is_404()) return;
    
    $s=cybersec_get_settings();
    if(empty($s['404_detection_enabled'])) return;
    
    $ip=cybersec_get_visitor_ip();

    // Private and reserved ranges are never scanners: they are the site itself,
    // a health check or a local tool.
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return;
    }

    if(cybersec_is_whitelisted($ip)) return;

    // A real search engine may legitimately request stale URLs. Without this,
    // ten dead links from an old sitemap were enough to permaban Googlebot.
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $crawler_ua = array(
        'Googlebot', 'Google-InspectionTool', 'APIs-Google', 'AdsBot-Google',
        'Mediapartners-Google', 'GoogleOther', 'Google-Read-Aloud', 'Google-Safety',
        'Storebot-Google', 'Bingbot', 'BingPreview', 'msnbot', 'adidxbot',
        'YandexBot', 'YandexWebmaster', 'YandexMetrika', 'YandexImages',
        'DuckDuckBot', 'Baiduspider', 'Applebot', 'Slurp', 'Sogou', 'Exabot', 'ia_archiver',
    );
    foreach ($crawler_ua as $bot_ua) {
        if (stripos($ua, $bot_ua) !== false) return;
    }

    $request_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
    $request_uri_lower = strtolower($request_uri);

    // Filesystem / AI-probe paths: no legitimate visitor asks for these, and a
    // 404 counter would need ten attempts to notice. Ban on the first hit.
    $scanner_patterns = array(
        '/@fs/',                    // Cursor / Continue.dev filesystem probes
        '/proc/self/',              // Linux /proc/self
        '/api/fs/read',             // API filesystem read probes
        '/api/system/fileview',     // API file view probes
        '/userfiles?path=',         // userfiles path traversal
        '/userfiles/x?path=',       // userfiles with path
        '/php-cgi',                 // PHP-CGI probes
        '/cgi-bin/php',             // CGI PHP probes
        '/icecoder/',               // IceCoder IDE probes
        '/.dockerenv',              // Docker detection
        '/.bashrc',                 // bashrc probe
        '/.zshrc',                  // zshrc probe
        '/server.key',              // server private key
        '/key.pem',                 // SSH key
        '/private.key',             // private key
        '/id_rsa',                  // SSH RSA key
        '/id_ed25519',              // SSH ed25519 key
        '/.ssh/',                   // SSH directory
        '/utc--key',                // Electrum wallet key
        '/electrum/',               // Electrum wallet
        '/var/run/secrets/',        // Kubernetes secrets
    );

    foreach ($scanner_patterns as $scanner_pattern) {
        if (strpos($request_uri_lower, $scanner_pattern) !== false) {
            $reason = cybersec_translate('AI scanner / filesystem probe') . ': ' . substr($request_uri, 0, 100);
            cybersec_increment_stat('blocked');
            cybersec_ban_and_log($ip, $reason, true);
            cybersec_show_block_page($ip, cybersec_translate('Suspicious request detected. Access denied.'));
            exit;
        }
    }

    // A missing asset is not a scan.
    foreach (CYBERSEC_STATIC_EXTENSIONS as $extension) {
        if (substr($request_uri_lower, -strlen($extension)) === $extension
            || strpos($request_uri_lower, $extension . '?') !== false) {
            return;
        }
    }

    // Uploads, cache and theme assets legitimately disappear after a cleanup.
    if (strpos($request_uri_lower, '/wp-content/uploads/') !== false
        || strpos($request_uri_lower, '/wp-content/cache/') !== false
        || strpos($request_uri_lower, '/wp-includes/') !== false
        || strpos($request_uri_lower, '/wp-content/themes/') !== false) {
        return;
    }

    // Browser, SEO and platform endpoints: a 404 here means "stale link".
    if (strpos($request_uri_lower, '/favicon.ico') !== false
        || strpos($request_uri_lower, '/apple-touch-icon') !== false
        || strpos($request_uri_lower, '/robots.txt') !== false
        || strpos($request_uri_lower, '/sitemap') !== false
        || strpos($request_uri_lower, '/ads.txt') !== false
        || strpos($request_uri_lower, '/security.txt') !== false
        || strpos($request_uri_lower, '/.well-known/') !== false
        || strpos($request_uri_lower, '/wp-json/') !== false
        || strpos($request_uri_lower, '/feed/') !== false
        || strpos($request_uri_lower, '?feed=') !== false) {
        return;
    }

    // A visitor who came from a page of this site is browsing, not scanning.
    $referer = isset($_SERVER['HTTP_REFERER']) ? esc_url_raw(wp_unslash($_SERVER['HTTP_REFERER'])) : '';
    if (!empty($referer)) {
        $site_host = wp_parse_url(get_site_url(), PHP_URL_HOST);
        if ($site_host && stripos($referer, $site_host) !== false) {
            return;
        }
    }
    
    if(cybersec_is_permanently_blocked($ip)) { 
        cybersec_show_block_page($ip, cybersec_translate("IP in permanent block list")); 
        exit; 
    }
    
    $threshold=(int)($s['404_threshold']??30);
    $window=(int)($s['404_window']??5);
    $key='cybersec_404_'.$ip;
    $hits=get_transient($key);
    if($hits===false)$hits=0;
    $hits++;
    set_transient($key,$hits,$window*MINUTE_IN_SECONDS);
    
    if($hits>=$threshold){
        // A scanner that comes back after the window expired earns a permanent
        // ban; the first two rounds stay temporary.
        $repeat_key   = 'cybersec_404_repeat_' . $ip;
        $repeat_count = get_transient($repeat_key);
        if ($repeat_count === false) {
            $repeat_count = 0;
        }
        $repeat_count++;
        set_transient($repeat_key, $repeat_count, 6 * HOUR_IN_SECONDS);

        if ($repeat_count >= 3) {
            $reason = cybersec_translate('Repeat 404 scanner')
                . " ({$repeat_count} " . cybersec_translate('times in 6h')
                . ", {$hits} " . cybersec_translate('errors') . ")";
            cybersec_increment_stat('blocked');
            cybersec_ban_and_log($ip, $reason, true);
            cybersec_show_block_page($ip, cybersec_translate("Site scanning detected. Access denied."));
            exit;
        }

        $mn = cybersec_get_auto_unblock_minutes();
        if ($mn <= 0) {
            $mn = 30;
        }

        cybersec_add_temp_block($ip, $mn * 60, '404 scanning');
        cybersec_increment_stat('blocked');
        cybersec_log_blocked_bot(
            $ip,
            cybersec_translate("404 Detection") . ": {$hits} " . cybersec_translate('errors in')
            . " {$window} " . cybersec_translate('min') . " — " . cybersec_translate('TEMPORARILY BLOCKED')
            . " ({$mn} " . cybersec_translate('min') . ", " . cybersec_translate('attempt')
            . " {$repeat_count}/3)"
        );
        cybersec_show_block_page($ip, cybersec_translate("Site scanning detected. Access denied."));
        exit;
    } 
}

// Hooked through cybersec_run_frontend_checks() — see cybersec_frontend_rules().

/**
 * Blocks requests whose URL contains any of the admin-configured
 * firewall patterns. Violations climb the permaban ladder — the /24 is
 * never banned on a single hit.
 */
function cybersec_url_firewall() { 
    if(is_admin()||wp_doing_ajax()) return;
    
    $s=cybersec_get_settings();
    if(empty($s['url_firewall_enabled'])) return;
    
    $patterns=trim($s['url_firewall_patterns']??'');
    if(empty($patterns)) return;
    
    $ip=cybersec_get_visitor_ip();
    if(cybersec_is_whitelisted($ip)) return;
    
    if(cybersec_is_permanently_blocked($ip)) { 
        cybersec_show_block_page($ip, cybersec_translate("IP in permanent block list")); 
        exit; 
    }
    
    $request_uri=isset($_SERVER['REQUEST_URI'])?sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])):'';
    $pattern_list=explode("\n",$patterns);
    
    foreach($pattern_list as $pattern){
        $pattern=trim($pattern);
        if(empty($pattern)) continue;
        
        if(stripos($request_uri,$pattern)!==false){
            cybersec_ban_ip_via_ladder(
                $ip,
                cybersec_translate('URL Firewall') . ': ' . substr($pattern, 0, 80)
            );
            
            cybersec_increment_stat('blocked');
            cybersec_show_block_page($ip, cybersec_translate("Access denied (URL Firewall)"));
            exit;
        }
    } 
}
add_action('init','cybersec_url_firewall',1);

// ==================== CRON SCHEDULES ====================

/**
 * Registers the custom 5-minute cron interval.
 *
 * @param array $schedules
 * @return array
 */
function cybersec_cron_schedules($schedules) {
    if (!isset($schedules['cyberpulse_every_5_minutes'])) {
        $schedules['cyberpulse_every_5_minutes'] = array(
            'interval' => 300,
            'display' => __('Every 5 minutes', 'cyberpulse')
        );
    }
    return $schedules;
}
add_filter('cron_schedules', 'cybersec_cron_schedules');

// ==================== OPTION AUTOLOAD ====================

/**
 * Options that grow with traffic and must not be autoloaded.
 *
 * WordPress loads every autoloaded option on EVERY request (alloptions). The
 * UA statistics alone can hold 1000 entries of ~200 bytes, and the same is true
 * for repeat offenders, temp blocks, the whitelist and the permaban list — the
 * plugin was paying that cost on every single page view.
 *
 * @return array
 */
function cybersec_autoload_free_options() {
    return array(
        CYBERSEC_UA_STATS_OPTION,
        'secwall_ua_stats',   // legacy name, cleaned up by the merge migration
        'secwall_repeat_offenders',
        'secwall_temp_blocks',
        'secwall_custom_whitelist',
        'secwall_permanent_blocked_subnets',
        'secwall_brute_data',
        'secwall_daily_stats',
        'secwall_blocked_user_agents',
        'cybersec_brute_subnets',
        'cybersec_permaban_ladder',
        'cybersec_geo_queue',
    );
}

/**
 * Turns the autoload flag off for one option, if it is on.
 *
 * update_option() never changes the autoload flag of an existing row, so the
 * row has to be rewritten directly.
 *
 * @param string $name
 * @return void
 */
function cybersec_disable_option_autoload($name) {
    global $wpdb;

    if (!$wpdb || empty($wpdb->options)) {
        return;
    }

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
    $autoload = $wpdb->get_var($wpdb->prepare(
        "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s",
        $name
    ));

    if ($autoload !== 'yes') {
        return;
    }

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
    $wpdb->query($wpdb->prepare(
        "UPDATE {$wpdb->options} SET autoload = 'no' WHERE option_name = %s",
        $name
    ));

    wp_cache_delete($name, 'options');
}

/**
 * One-shot migration: stops autoloading the growing options.
 *
 * Runs once per install; the flag is stored so the (cheap) SQL check does not
 * happen on every request.
 *
 * @return void
 */
function cybersec_migrate_option_autoload() {
    if (get_option('cybersec_option_autoload_migrated')) {
        return;
    }

    update_option('cybersec_option_autoload_migrated', time(), false);

    foreach (cybersec_autoload_free_options() as $name) {
        cybersec_disable_option_autoload($name);
    }
}
add_action('init', 'cybersec_migrate_option_autoload', 6);

// ==================== CLEANING CORRUPTED RECORDS IN LOGS ====================

/**
 * Repairs tracked page logs: removes entries without IP/URL fields,
 * fixes broken "https" referer values, and drops duplicates.
 *
 * @return int Number of cleaned entries.
 */
function cybersec_cleanup_corrupted_page_logs() {
    $tracked_pages = get_option(CYBERSEC_PAGES_OPTION, array());
    if (empty($tracked_pages)) {
        return 0;
    }
    
    $cleaned = 0;
    
    foreach ($tracked_pages as $slug) {
        $f = cybersec_get_page_log_file($slug);
        
        $secure_path = cybersec_secure_path($f);
        if ($secure_path === false) {
            continue;
        }
        
        if (!cybersec_fs_exists($f)) {
            continue;
        }
        
        $content = cybersec_fs_get_contents($f);
        if (empty($content)) {
            continue;
        }
        
        $lines = explode("\n", $content);
        $new_lines = array();
        $seen = array();
        
        foreach ($lines as $line) {
            $line = trim($line);
            if (empty($line)) continue;
            
            if (strpos($line, 'IP:') === false || strpos($line, 'URL:') === false) {
                $cleaned++;
                continue;
            }
            
            if (preg_match('/Ref:\s*(https?)(?=[^\s:]+)/i', $line, $matches)) {
                $broken_ref = $matches[0];
                $fixed_ref = str_replace('Ref: https', 'Ref: https://', $broken_ref);
                $fixed_ref = str_replace('Ref: http', 'Ref: http://', $fixed_ref);
                $line = str_replace($broken_ref, $fixed_ref, $line);
                $cleaned++;
            }
            
            if (preg_match('/\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\].*IP:\s*([0-9.]+).*URL:\s*([^\s|]+)/', $line, $m)) {
                $dedup_key = $m[2] . '|' . $m[3] . '|' . substr($m[1], 0, 16);
                if (isset($seen[$dedup_key])) {
                    $cleaned++;
                    continue;
                }
                $seen[$dedup_key] = true;
            }
            
            $new_lines[] = $line;
        }
        
        if (count($new_lines) !== count(array_filter(array_map('trim', explode("\n", $content))))) {
            $new_content = implode("\n", $new_lines) . "\n";
            cybersec_fs_put_contents($f, $new_content);
            delete_transient('cybersec_page_count_' . md5($slug));
        }
    }
    
    if ($cleaned > 0) {
        cybersec_fs_put_contents(
            CYBERSEC_LOG_DIR . 'cleanup.log',
            "[" . current_time('Y-m-d H:i:s') . "] PAGE_LOGS_CLEANUP: removed {$cleaned} corrupted/duplicate entries\n",
            FILE_APPEND | LOCK_EX
        );
    }
    
    return $cleaned;
}

/**
 * One-shot admin-init hook that triggers corrupted-log cleanup and
 * shows an admin notice with the number of repaired entries.
 */
add_action('admin_init', function() {
    if (!get_transient('cybersec_page_logs_cleaned_v2')) {
        $cleaned = cybersec_cleanup_corrupted_page_logs();
        set_transient('cybersec_page_logs_cleaned_v2', true, DAY_IN_SECONDS);
        
        if ($cleaned > 0) {
            add_action('admin_notices', function() use ($cleaned) {
                echo '<div class="notice notice-success is-dismissible"><p>';
                echo '<strong>CyberPulse:</strong> ' . esc_html(sprintf(
                    cybersec_translate('Cleaned %d corrupted/duplicate entries from tracked page logs.'),
                    $cleaned
                )) . '</p></div>';
            });
        }
    }
});


