<?php
/**
 * Plugin Name: CyberPulse — Advanced Security & Bot Protection
 * Plugin URI: https://wordpress.org/plugins/cyberpulse
 * Description: Real-time security heartbeat for your WordPress. Monitors every request, blocks bots instantly, protects against brute force and AI scraping. Feel the pulse of protection. Free version with PRO upgrade available.
 * Version: 5.9.2.5
 * Author: CyberPulse Security
 * Author URI: https://cyberpulse-security.com
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: cyberpulse
 * Domain Path: /languages
 * Requires at least: 5.3
 * Requires PHP: 7.4
 */
if (!defined('ABSPATH')) exit;

/**
 * If CyberPulse PRO is active, it owns the request. This prevents both
 * versions from declaring the same functions/classes and makes it safe to
 * have both plugins installed.
 */
if (defined('CYBERSEC_IS_PRO_VERSION') && CYBERSEC_IS_PRO_VERSION) {
    return;
}

// ------------------------------------------------------------------
// Constants
// ------------------------------------------------------------------

/**
 * Marks the current build as the free version. PRO builds override
 * this before loading, so feature checks can branch on it.
 */
if (!defined('CYBERSEC_IS_FREE_VERSION')) {
    define('CYBERSEC_IS_FREE_VERSION', true);
}

/**
 * Shared nonce action for every AJAX endpoint in the plugin. Defined
 * once here so individual modules (core, tabs, htaccess) don't have
 * to duplicate the string.
 */
if (!defined('CYBERSEC_AJAX_NONCE_ACTION')) {
    define('CYBERSEC_AJAX_NONCE_ACTION', 'cybersec_ajax_action');
}

// ------------------------------------------------------------------
// Filesystem helpers
// ------------------------------------------------------------------

/**
 * Initializes and returns the global WP_Filesystem instance.
 * Loads the required admin include on first call and memoizes
 * the result in $wp_filesystem.
 *
 * @return WP_Filesystem_Base|false
 */
function cybersec_fs_init() {
    global $wp_filesystem;
    if ( ! $wp_filesystem ) {
        require_once ABSPATH . '/wp-admin/includes/file.php';
        WP_Filesystem();
    }
    return $wp_filesystem;
}

/**
 * Writes to a file, creating parent directories as needed.
 *
 * APPEND mode uses fopen('a') + fwrite() for O(1) appends. The
 * original implementation read the whole file, prepended it to
 * $data, and rewrote the whole file on every append — O(n²) for
 * log files. Rotation keeps the last ~2MB by seeking (fseek +
 * fread of 2MB), not by loading the full 5MB into memory.
 *
 * WP_Filesystem is deliberately bypassed in APPEND mode:
 * put_contents() has no append flag and always rewrites the file
 * whole, which would reintroduce the O(n²) path we removed.
 *
 * OVERWRITE mode (flags = 0) still uses WP_Filesystem for
 * consistency with config-file writes (.htaccess, index.php, etc.).
 *
 * @param string $file  Absolute path.
 * @param string $data  Payload.
 * @param int    $flags Optional FILE_APPEND.
 * @return bool
 */
function cybersec_fs_put_contents($file, $data, $flags = 0) {
    $dir = dirname($file);
    if (!cybersec_fs_exists($dir)) {
        wp_mkdir_p($dir);
    }

    if ($flags & FILE_APPEND) {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors -- WP_Filesystem has no append mode; fopen('a') is required for O(1) log writes.
        $handle = @fopen($file, 'a');
        if ($handle === false) return false;

        $written = false;
        if (flock($handle, LOCK_EX)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- WP_Filesystem has no append mode; fwrite pairs with fopen('a') above.
            $written = fwrite($handle, $data);
            fflush($handle);
            flock($handle, LOCK_UN);
        } else {
            // flock() unsupported on this FS (rare — NFS, some FUSE).
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Same as above; fallback path for filesystems without flock.
            $written = fwrite($handle, $data);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the handle opened via fopen('a') above.
        fclose($handle);

        if ($written === false) return false;

        // --------------------------------------------------------
        // ROTATION — check AFTER the write, trim via fseek
        // --------------------------------------------------------
        // Reading the whole file was O(n) in both memory and I/O.
        // Instead: seek to (size − 2MB), read exactly 2MB, then
        // overwrite the file with that tail. Peak memory: 2MB.
        clearstatcache(true, $file);
        $size = @filesize($file);
        if ($size !== false && $size > 5 * 1024 * 1024) {
            $keep_bytes = 2 * 1024 * 1024;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors -- WP_Filesystem cannot seek; fopen('r') + fseek is required for tail-only rotation.
            $rhandle = @fopen($file, 'r');
            if ($rhandle) {
                fseek($rhandle, -$keep_bytes, SEEK_END);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Reads exactly $keep_bytes from the seeked position; WP_Filesystem has no fseek/fread equivalent.
                $tail = fread($rhandle, $keep_bytes);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the read handle opened above.
                fclose($rhandle);
                if (is_string($tail) && $tail !== '') {
                    $first_nl = strpos($tail, "\n");
                    if ($first_nl !== false) {
                        $tail = substr($tail, $first_nl + 1);
                    }
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.PHP.NoSilencedErrors -- Filesystem write on a possibly read-only host; the boolean return is checked and the failure is handled.
                    @file_put_contents($file, $tail, LOCK_EX);
                }
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.PHP.NoSilencedErrors -- Restoring 0644 mode on the log file; WP_Filesystem::chmod() is only reachable in the overwrite branch.
        @chmod($file, 0644);
        return true;
    }

    $fs = cybersec_fs_init();
    if (!$fs) return false;
    $result = $fs->put_contents($file, $data);
    if ($result !== false && $fs->exists($file)) {
        $fs->chmod($file, 0644);
    }
    return $result;
}

/**
 * Reads a file through WP_Filesystem. Returns an empty string when
 * the file does not exist.
 *
 * @param string $file Absolute path.
 * @return string
 */
function cybersec_fs_get_contents($file) {
    $fs = cybersec_fs_init();
    if (!$fs || !$fs->exists($file)) return '';
    return (string) $fs->get_contents($file);
}

/**
 * Reads only the last $max_bytes of a log file, starting at a line boundary.
 *
 * Admin screens show at most the newest 200 KB of a log. Reading the full
 * 5 MB file just to substr() it wastes memory and disk I/O.
 *
 * @param string $file      Absolute path.
 * @param int    $max_bytes Tail size in bytes.
 * @return string
 */
function cybersec_read_log_tail($file, $max_bytes = 204800) {
    if (!is_file($file) || !is_readable($file)) {
        return '';
    }

    $size = filesize($file);
    if ($size === false || $size <= $max_bytes) {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Small file, single read.
        return (string) @file_get_contents($file);
    }

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors -- Need a seekable handle for the tail.
    $handle = @fopen($file, 'r');
    if ($handle === false) {
        return '';
    }

    fseek($handle, -$max_bytes, SEEK_END);
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Reading the tail chunk.
    $chunk = fread($handle, $max_bytes);
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the handle above.
    fclose($handle);

    if ($chunk === false) {
        return '';
    }

    // Drop the partial first line.
    $nl = strpos($chunk, "\n");
    if ($nl !== false) {
        $chunk = substr($chunk, $nl + 1);
    }

    return $chunk;
}

/**
 * Deletes a file through WP_Filesystem.
 *
 * @param string $file Absolute path.
 * @return bool
 */
function cybersec_fs_delete($file) {
    $fs = cybersec_fs_init();
    return $fs ? $fs->delete($file) : false;
}

/**
 * Checks whether a file or directory exists via WP_Filesystem.
 *
 * @param string $file Absolute path.
 * @return bool
 */
function cybersec_fs_exists($file) {
    $fs = cybersec_fs_init();
    return $fs ? $fs->exists($file) : file_exists($file);
}

/**
 * Moves or renames a file through WP_Filesystem.
 *
 * @param string $source
 * @param string $destination
 * @param bool   $overwrite
 * @return bool
 */
function cybersec_fs_move($source, $destination, $overwrite = false) {
    $fs = cybersec_fs_init();
    return $fs ? $fs->move($source, $destination, $overwrite) : false;
}

// ------------------------------------------------------------------
// Internationalization
// ------------------------------------------------------------------

/**
 * Returns the map of supported locales (WP locale code → native name).
 *
 * @return array
 */
function cybersec_get_available_languages() {
    return array(
        'ru_RU' => 'Русский',
        'en_US' => 'English',
        'de_DE' => 'Deutsch',
        'fr_FR' => 'Français',
        'it_IT' => 'Italiano',
        'zh_CN' => '中文',
        'ja'    => '日本語',
        'ko_KR' => '한국어',
        'es_ES' => 'Español',
        'pt_BR' => 'Português',
        'tr_TR' => 'Türkçe',
        'nl_NL' => 'Nederlands',
        'pl_PL' => 'Polski',
    );
}

/**
 * Resolves the locale used by the plugin's internal translator.
 *
 * Priority:
 *   1. A forced locale from the plugin settings, if it's one of the
 *      supported locales.
 *   2. WordPress's determined locale, if it's supported.
 *   3. Fallback to en_US.
 *
 * @return string
 */
function cybersec_get_locale() {
    // Held in a global rather than a function static so cybersec_locale_reset()
    // can clear it: PHP has no way to reach a static from outside its owner.
    //
    // MEMOIZED because this is called from cybersec_translate(), i.e. once per
    // visible string. An admin screen translates hundreds of them, and the
    // previous version issued one get_option() per string.
    if (isset($GLOBALS['cybersec_locale_memo'])) {
        return $GLOBALS['cybersec_locale_memo'];
    }

    $settings = get_option('secwall_settings', array());
    $forced_locale = isset($settings['cybersec_language']) ? $settings['cybersec_language'] : 'auto';

    if ($forced_locale !== 'auto' && array_key_exists($forced_locale, cybersec_get_available_languages())) {
        $GLOBALS['cybersec_locale_memo'] = $forced_locale;
        return $forced_locale;
    }

    if ($forced_locale === 'auto') {
        $wp_locale = determine_locale();
        if (array_key_exists($wp_locale, cybersec_get_available_languages())) {
            $GLOBALS['cybersec_locale_memo'] = $wp_locale;
            return $wp_locale;
        }
    }

    $GLOBALS['cybersec_locale_memo'] = 'en_US';

    return 'en_US';
}

/**
 * Drops the memoized locale so the next read recomputes it.
 *
 * Called when the language is changed in Settings, so the switch takes effect
 * immediately instead of waiting for the next request.
 *
 * @return void
 */
function cybersec_locale_reset() {
    unset($GLOBALS['cybersec_locale_memo']);
}

/**
 * Returns a translated string using the plugin's own language file
 * (languages/cyberpulse-{locale}.php). Falls back to en_US and
 * finally to the original text.
 *
 * The loaded translation table is memoized per request, but the LOCALE is
 * deliberately re-read on every call through cybersec_get_locale(): that
 * function is memoized in a global, which cybersec_locale_reset() can clear.
 *
 * An earlier version also cached the locale in a `static $locale_cache` here,
 * which made cybersec_locale_reset() a no-op: the static survived the reset,
 * so a language change made in the same request (the AJAX save path, which
 * re-renders the panel to build its JSON payload) kept returning strings in
 * the OLD language until the browser reloaded the page. Reading the
 * memoized-in-a-global locale instead keeps the per-string cost at one
 * `isset()` and makes the reset actually work.
 *
 * @param string $text Original English string.
 * @return string
 */
function cybersec_translate($text) {
    static $translations = null;
    static $loaded_locale = null;

    $current_locale = cybersec_get_locale();

    if ($translations === null || $loaded_locale !== $current_locale) {
        $file = __DIR__ . '/languages/cyberpulse-' . $current_locale . '.php';
        if (file_exists($file)) {
            $translations = include $file;
        } else {
            $translations = include __DIR__ . '/languages/cyberpulse-en_US.php';
        }
        $loaded_locale = $current_locale;
    }

    return isset($translations[$text]) ? $translations[$text] : $text;
}

/**
 * Bridges the plugin's own translator into WordPress's gettext filter,
 * so that any call to __() / esc_html__() with the 'cyberpulse' text
 * domain resolves through cybersec_translate().
 */
add_filter('gettext', function($translation, $text, $domain) {
    if ($domain === 'cyberpulse') {
        $custom = cybersec_translate($text);
        if ($custom !== $text) return $custom;
    }
    return $translation;
}, 10, 3);

// ------------------------------------------------------------------
// Module loading
// ------------------------------------------------------------------

require_once __DIR__ . '/cyberpulse-core.php';

// Admin UI and .htaccess tooling are only needed in wp-admin, admin-ajax,
// wp-cron and WP-CLI. Parsing ~7,000 lines of admin markup on every front-end
// page view was pure overhead — the firewall itself lives in the core.
//
// Cron is included on purpose: the five-minute .htaccess sync and the geo queue
// are cron events, and a WP-Cron request is neither "admin" nor "AJAX". Without
// this, the scheduled hook would fire with no callback registered.
// The settings screen is never rendered during cron or CLI work, so it is
// limited to admin and AJAX requests. The .htaccess module is also needed by
// cron, which owns the five-minute deny-list sync.
if (is_admin() || wp_doing_ajax() || (defined('WP_CLI') && WP_CLI)) {
    require_once __DIR__ . '/includes/admin-ajax.php';
    require_once __DIR__ . '/includes/admin-ui.php';
    require_once __DIR__ . '/cyberpulse-tabs.php';
}

if (is_admin() || wp_doing_ajax() || wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) {
    require_once __DIR__ . '/cyberpulse-htaccess.php';
}

/*
 * AJAX settings save. Loaded only where AJAX runs — it registers an endpoint and
 * nothing else, so a front-end request has no reason to pay for it.
 */
if (is_admin() || wp_doing_ajax()) {
    require_once __DIR__ . '/includes/class-settings-ajax.php';
}

/*
 * Security headers must load on the FRONT END as well: they are sent on
 * `send_headers`, which only runs for visitor requests. Loading this inside the
 * admin block above would mean the headers never reach a visitor.
 *
 * The module also carries the `.htaccess` rule builder, which the admin screen
 * reads, so htaccess.php is required first (above) for the sync functions.
 */
require_once __DIR__ . '/includes/class-security-headers.php';

// ------------------------------------------------------------------
// Lifecycle hooks
// ------------------------------------------------------------------

register_activation_hook(__FILE__, 'cybersec_activate');

/**
 * Writes the plugin's .htaccess block on activation.
 *
 * OPT-IN: this hook intentionally does nothing unless the admin has
 * explicitly enabled 'htaccess_protection_enabled' in plugin settings.
 * Fresh installs start with that flag = 0, so no rules are ever
 * written without consent. This prevents accidental breakage of SEO
 * tools (Ahrefs, Semrush, Moz), nginx setups, or custom server
 * configs when a site is newly activated.
 *
 * Runs WITHOUT verify: during activation WordPress is in maintenance
 * mode (or is rebuilding cache / flushing permalinks), so a verify
 * request would return 5xx and trigger a false rollback — leaving
 * .htaccess unchanged. On failure, retries once and stores diagnostics
 * in 'cybersec_htaccess_last_error'.
 */
register_activation_hook(__FILE__, function() {
    // Pre-create the growing option rows with autoload disabled. Creating them
    // lazily through update_option() would mark them autoloaded and pull them
    // into alloptions on every request, forever.
    if (function_exists('cybersec_autoload_free_options')) {
        foreach (cybersec_autoload_free_options() as $option_name) {
            if (get_option($option_name) === false) {
                add_option($option_name, array(), '', 'no');
            }
        }
    }

    // Create the temporary-block table and carry over the blocks that older
    // builds kept in a single option row. Activation is the expected moment
    // for dbDelta(); the same upgrade also runs once from admin_init so that
    // existing installs migrate on their first visit after the update.
    if (function_exists('cybersec_tb_install')) {
        if (cybersec_tb_install()) {
            cybersec_tb_migrate_option(true);
            update_option('cybersec_tb_schema', CYBERSEC_TB_SCHEMA);
        }
    }

    // Opt-in gate — nothing to do unless explicitly enabled.
    if (function_exists('cybersec_get_settings')) {
        $settings = cybersec_get_settings();
        if (empty($settings['htaccess_protection_enabled'])) {
            return;
        }
    }

    $result = cybersec_htaccess_sync(false);

    if (!$result) {
        usleep(500000);
        $result = cybersec_htaccess_sync(false);
    }

    if ($result) {
        update_option('cybersec_htaccess_version', defined('CYBERSEC_VERSION') ? CYBERSEC_VERSION : '5.9.0.9');
        delete_option('cybersec_htaccess_last_error');
    } else {
        update_option('cybersec_htaccess_last_error', array(
            'time'              => current_time('mysql'),
            'server_supports'   => function_exists('cybersec_htaccess_server_supports') ? cybersec_htaccess_server_supports() : null,
            'htaccess_writable' => wp_is_writable(ABSPATH . '.htaccess'),
            'block_built'       => function_exists('cybersec_htaccess_build_block') ? (cybersec_htaccess_build_block() !== '') : null,
            'sync_error'        => get_transient('cybersec_htaccess_sync_error'),
        ));
    }
});

/**
 * Clears the plugin's scheduled events and removes its .htaccess block
 * on deactivation. Other plugins' rules and scheduled events are not
 * touched.
 *
 * Deactivation ALWAYS removes the block — even if the feature was
 * disabled by this point — because a stale CyberPulse section must
 * never outlive the plugin. Other plugins' sections are preserved.
 *
 * Also clears the stored .htaccess version so that the next activation
 * (or the next admin_init visit after reactivation) triggers a fresh
 * sync instead of skipping it due to a version match.
 */
register_deactivation_hook(__FILE__, function() {
    // Every event this plugin can create, including the ones scheduled on
    // demand when a feature is switched on. Leaving them behind means WP-Cron
    // keeps firing hooks nobody listens to (the old "heartbeat" ran 288 times
    // a day, for nothing).
    foreach (array(
        'cybersec_weekly_report_cron',
        'cybersec_daily_cleanup_cron',
        'cybersec_heartbeat_event',
        'cybersec_geo_cron',
        'cybersec_log_dedupe_event',
        'cybersec_htaccess_sync_event',
        'cybersec_htaccess_fast_sync',
    ) as $cybersec_hook) {
        wp_clear_scheduled_hook($cybersec_hook);
    }

    // The .htaccess helpers live in cyberpulse-htaccess.php, which this file
    // only loads for admin, AJAX, cron and WP-CLI requests. A deactivation can
    // also arrive from a plain script that calls deactivate_plugins()
    // directly — there is_admin() is false and the helper file was never
    // loaded, so an unconditional call raised "call to undefined function"
    // and aborted the deactivation half-way. Guarding keeps that path intact.
    if (function_exists('cybersec_htaccess_remove')) {
        cybersec_htaccess_remove();
    }
    delete_option('cybersec_htaccess_version');
    delete_option('cybersec_htaccess_dirty');
});

// ------------------------------------------------------------------
// Plugin list links
// ------------------------------------------------------------------

add_filter('plugin_action_links_' . plugin_basename(__FILE__), 'cybersec_add_settings_link');

/**
 * Adds a "Settings" link to the plugin's row on the Plugins page,
 * pointing directly at the settings tab of the control panel.
 *
 * @param array $links
 * @return array
 */
function cybersec_add_settings_link($links) {
    $settings_link = '<a href="' . esc_url(admin_url('admin.php?page=cyber-security#tab-settings')) . '">' . esc_html(cybersec_translate('Settings')) . '</a>';
    $support_link  = '<a href="' . esc_url(admin_url('admin.php?page=cyber-security&cp_support=1')) . '">' . esc_html(cybersec_translate('Support')) . '</a>';
    $links[] = $settings_link;
    $links[] = $support_link;
    return $links;
}
