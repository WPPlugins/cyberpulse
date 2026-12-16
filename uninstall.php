<?php
/**
 * CyberPulse — uninstall handler.
 *
 * Runs only when the plugin is deleted via the WordPress admin
 * (WP_UNINSTALL_PLUGIN is defined by wp_delete_plugin()). On
 * deactivation this file is NOT executed, so logs and settings
 * survive a simple deactivate/reactivate cycle.
 *
 * Cleanup order:
 *   1. All plugin options (settings, whitelist, blocks, stats).
 *   2. Scheduled cron events.
 *   3. All cybersec_* and cyberpulse_* transients.
 *   4. The log directory with its files.
 *
 * @package CyberPulse
 */
if (!defined('WP_UNINSTALL_PLUGIN')) exit;

/**
 * If CyberPulse PRO is present, it owns every shared store: the same options
 * (settings, whitelist, bans, license key), the same log directory, the same
 * temporary-block table and the same .htaccess block. PRO deactivates FREE on
 * activation, so the free plugin is usually still installed but inactive — and
 * deleting it must not wipe the paid plugin's license, settings, logs, bans or
 * firewall rules.
 *
 * The check uses the plugin file on disk, not the "active" state: a customer
 * who deactivated PRO for a moment still expects their data to survive.
 */
$cybersec_pro_present = false;
$cybersec_pro_paths   = array();

if (defined('WP_PLUGIN_DIR')) {
    $cybersec_pro_paths[] = WP_PLUGIN_DIR . '/cyberpulse-pro/cyberpulse.php';
}

if (defined('WPMU_PLUGIN_DIR')) {
    $cybersec_pro_paths[] = WPMU_PLUGIN_DIR . '/cyberpulse-pro/cyberpulse.php';
}

foreach ($cybersec_pro_paths as $cybersec_pro_path) {
    if (file_exists($cybersec_pro_path)) {
        $cybersec_pro_present = true;
        break;
    }
}

if ($cybersec_pro_present) {
    return;
}

// ==================== OPTIONS ====================

// Free-plugin settings and runtime state
delete_option('secwall_settings');
delete_option('secwall_tracked_pages');
delete_option('secwall_blocked_subnets');
delete_option('secwall_bot_detection_options');
delete_option('secwall_custom_whitelist');
delete_option('secwall_temp_blocks');
delete_option('secwall_daily_stats');
delete_option('secwall_brute_data');
delete_option('secwall_repeat_offenders');
delete_option('secwall_permanent_blocked_subnets');
delete_option('secwall_blocked_user_agents');
delete_option('secwall_ua_stats'); // legacy name
delete_option('cybersec_ua_stats'); // canonical store
delete_option('secwall_file_hashes');
delete_option('cybersec_brute_subnets');
delete_option('cybersec_permaban_ladder');
delete_option('cybersec_permaban_migrated');
delete_option('cybersec_permaban_expiry_repaired');
delete_option('cybersec_geo_queue');

// Runtime caches created during normal operation
delete_option('cybersec_server_ip_saved');
delete_option('cybersec_trusted_proxies');
delete_option('cybersec_htaccess_version');
delete_option('cybersec_htaccess_last_error');
delete_option('cybersec_htaccess_legacy_purged');
delete_option('cybersec_htaccess_dirty');
delete_option('cybersec_tb_lock');
delete_option('cybersec_option_autoload_migrated');
delete_option('cybersec_referer_merged');
delete_option('cybersec_bot_options_repaired');
delete_option('cybersec_hide_options_merged');
delete_option('cybersec_flood_threshold_v2');
delete_option('cybersec_flood_threshold_v3');
delete_option('cybersec_ghost_ip_log_safe_provider');
delete_option('cybersec_pages_normalized');
delete_option('cybersec_permanent_version');
delete_option('cybersec_log_dir_slug');
delete_option('cybersec_log_dir_lock');
delete_option('cybersec_tb_bridge_present');
delete_option('cybersec_tb_present');
delete_option('cybersec_tb_context');
delete_option('cybersec_tb_schema');
delete_option('cybersec_tb_schema_failed');
delete_option('cybersec_tb_migrated_v2');
delete_option('cybersec_403_build');

// Runtime markers. Small, but leaving them means a reinstall inherits state
// that no longer matches the install: a stale "highest permaban count" that
// suppresses the first real alert, and a "version already seen" flag that
// hides the upgrade notice on a fresh install.
delete_option('cybersec_permaban_hwm');
delete_option('cybersec_seen_version');
delete_option('cybersec_tb_has_cidr');

// Legacy license keys from older builds
delete_option('cybersec_license_key');
delete_option('cybersec_license_status');
delete_transient('cybersec_license_status');
delete_transient('cyberpulse_license_last_check');

// PRO leftovers — deleted defensively so a FREE install that
// previously ran PRO (or upgraded from a PRO build) does not leave
// stale rows behind. No-op on a pure FREE install.
delete_option('cyberpulse_pro_settings');
delete_option('cyberpulse_file_hashes');
delete_option('cyberpulse_malware_scan_results');
delete_option('cyberpulse_malware_whitelist');
delete_option('cyberpulse_malware_last_scan_time');
delete_option('cyberpulse_malware_skip_folders');
delete_option('cyberpulse_threat_intel_updated');
delete_option('cyberpulse_threat_intel_stats');
delete_option('cyberpulse_threat_intel_last_good');
delete_option('cyberpulse_pulse_key');
delete_option('cyberpulse_pulse_reported');
delete_option('cyberpulse_heartbeat_data');
delete_option('cyberpulse_license_info');
delete_option('cyberpulse_license_last_known_status');
delete_option('cyberpulse_license_last_verified');
delete_option('cyberpulse_pro_just_activated');
delete_option('cyberpulse_pro_ever_initialized');
delete_option('cyberpulse_profile');

// The PRO build keeps temporary blocks in a dedicated table. FREE reads and
// writes it through the bridge, so a site that ran PRO would otherwise keep
// the table — and the blocked IPs in it — after the plugin is deleted.
global $wpdb;
if ($wpdb && !empty($wpdb->prefix)) {
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Uninstall cleanup, table name is built from $wpdb->prefix and a hardcoded string
    $wpdb->query('DROP TABLE IF EXISTS `' . $wpdb->prefix . 'cyberpulse_temp_blocks`');
}

// ==================== UNSCHEDULE CRON EVENTS ====================

// Both current and legacy hook names are cleared — an upgrade from
// an older release might still have old events queued, and a site
// that ran multiple builds may have several active.
$cybersec_cron_hooks = array(
    'cybersec_daily_cleanup_cron',
    'cybersec_cleanup_transients_cron',
    'cybersec_sync_stats_cron',
    'cybersec_sync_page_logs_cron',
    'cybersec_check_logs_size_cron',
    'cybersec_heartbeat_event',
    'cybersec_weekly_report_cron',
    'cybersec_geo_cron',
    'cybersec_log_dedupe_event',
    'cybersec_htaccess_sync_event',
    // Scheduled on demand by cybersec_htaccess_mark_dirty() after a ban change;
    // leaving it behind kept firing into a plugin that no longer exists.
    'cybersec_htaccess_fast_sync',
    'cyberpulse_daily_scans',
    'cyberpulse_weekly_report_cron',
    'cyberpulse_heartbeat_event',
    'cyberpulse_pulse_sync_event',
);
foreach ($cybersec_cron_hooks as $cybersec_hook) {
    wp_clear_scheduled_hook($cybersec_hook);
}

// ==================== .HTACCESS AND STATIC 403 PAGE ====================

/**
 * Removes the plugin's marked block from .htaccess and deletes the generated
 * error page.
 *
 * The markers are searched for literally and the surrounding content is kept
 * byte-for-byte — a regex replace could eat a neighbouring plugin's rules.
 */
function cybersec_uninstall_htaccess_cleanup() {
    if (!function_exists('WP_Filesystem')) {
        require_once ABSPATH . 'wp-admin/includes/file.php';
    }

    $begin = '# BEGIN CyberPulse Protection';
    $end   = '# END CyberPulse Protection';

    $htaccess = ABSPATH . '.htaccess';

    if (file_exists($htaccess) && is_readable($htaccess)) {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading the plugin log with bounded tail reads; WP_Filesystem cannot seek and may require credentials on some hosts.
        $content = file_get_contents($htaccess);

        if ($content !== false && strpos($content, $begin) !== false) {
            $start = strpos($content, $begin);
            $stop  = strpos($content, $end, $start);
            $stop  = ($stop === false) ? strlen($content) : $stop + strlen($end);

            $new = substr($content, 0, $start) . substr($content, $stop);
            $new = preg_replace("/\n{3,}/", "\n\n", $new);

            global $wp_filesystem;
            if ($wp_filesystem || WP_Filesystem()) {
                $wp_filesystem->put_contents($htaccess, $new, FS_CHMOD_FILE);
            }
        }
    }

    // Helpers written by the atomic writer, plus the 403 page it referenced.
    foreach (array('.htaccess.cyberpulse.tmp', '.htaccess.cyberpulse.bak', 'cyberpulse-403.html') as $file) {
        $path = ABSPATH . $file;
        if (file_exists($path)) {
            wp_delete_file($path);
        }
    }
}
cybersec_uninstall_htaccess_cleanup();

// ==================== TRANSIENTS ====================

// Bulk SQL delete because transient names are dynamic (per-IP,
// per-hash, per-subnet) — enumerating them individually would be
// impractical. Both cybersec_ and cyberpulse_ prefixes are cleared
// to handle sites that previously ran PRO or an older build.
//
// The pattern goes through esc_like(): "_" is a LIKE wildcard, so the
// unescaped version matched more than the plugin's own rows (and WPCS flags
// it). The prefix is passed separately and escaped here.
global $wpdb;
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
foreach (array('_transient_cybersec_', '_transient_timeout_cybersec_', '_transient_cyberpulse_', '_transient_timeout_cyberpulse_', '_site_transient_cybersec_', '_site_transient_timeout_cybersec_') as $cybersec_prefix) {
    $wpdb->query($wpdb->prepare(
        "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
        $wpdb->esc_like($cybersec_prefix) . '%'
    ));
}
// phpcs:enable

// ==================== FILES ====================

/**
 * Recursively deletes a directory and all of its contents.
 *
 * Files are removed with wp_delete_file() so WordPress's filesystem
 * filters run. Empty subdirectories are removed via rmdir() after
 * their contents have been cleared.
 *
 * @param string $dir Absolute path.
 */
function cybersec_uninstall_rmdir($dir) {
    if (!is_dir($dir)) return;
    // scandir() returns false when the directory cannot be read, and
    // array_diff(false, [...]) would raise a TypeError on PHP 8. Falling back
    // to an empty list makes the walker skip an unreadable directory instead.
    $entries = scandir($dir);
    if ($entries === false) return;
    $files = array_diff($entries, array('.', '..'));
    foreach ($files as $file) {
        $path = $dir . '/' . $file;
        is_dir($path) ? cybersec_uninstall_rmdir($path) : wp_delete_file($path);
    }
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
    rmdir($dir);
}

// Delete log files and directory
$cybersec_upload_dir = wp_upload_dir();
$cybersec_log_dir = $cybersec_upload_dir['basedir'] . '/cyber-pulse-logs/';
cybersec_uninstall_rmdir($cybersec_log_dir);

// The PRO build keeps the same logs in a folder with a random suffix; the
// bridge reads it, so uninstall must remove it too.
$cybersec_pro_slug = get_option('cybersec_log_dir_slug');
if (is_string($cybersec_pro_slug) && preg_match('/^cyber-pulse-logs-[a-z0-9]{8,32}$/', $cybersec_pro_slug)) {
    cybersec_uninstall_rmdir($cybersec_upload_dir['basedir'] . '/' . $cybersec_pro_slug . '/');
    delete_option('cybersec_log_dir_slug');
}
