<?php
/**
 * CyberPulse — security headers.
 *
 * RESPONSIBILITY
 * --------------
 * Sends the browser-hardening headers and, when the administrator opts in, writes
 * them into `.htaccess` so they keep working after the plugin is deactivated.
 *
 * WHY THIS EXISTS
 * ---------------
 * Headers sent from PHP exist only while the plugin runs: deactivate it and an
 * external auditor correctly reports "no security headers". Persisting them at
 * the web-server level fixes that without the site owner editing anything.
 *
 * The `.htaccess` half is wrapped in `<IfModule mod_headers.c>`, so a server
 * without that module ignores it rather than failing. While the rules are present
 * PHP stops sending the same fields, so no header is ever duplicated.
 *
 * Servers that do not read `.htaccess` (Nginx, IIS, Cloudflare) get a
 * ready-to-paste snippet instead — the plugin cannot write their configuration,
 * and pretending otherwise would be worse than saying so.
 *
 * @package CyberPulse
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Header switches and the value each one sends.
 *
 * One table drives the PHP sender, the `.htaccess` rules and the manual
 * snippets, so the three cannot drift apart.
 *
 * @return array<string,array{option:string,value:string}>
 */
function cybersec_header_definitions() {
    return array(
        'X-Content-Type-Options' => array(
            'option' => 'enable_nosniff_header',
            'value'  => 'nosniff',
        ),
        'Referrer-Policy' => array(
            'option' => 'enable_referrer_policy',
            'value'  => 'strict-origin-when-cross-origin',
        ),
        'Permissions-Policy' => array(
            'option' => 'enable_permissions_policy',
            'value'  => 'microphone=(), camera=(), geolocation=()',
        ),
        'X-XSS-Protection' => array(
            'option' => 'enable_xss_protection_header',
            'value'  => '1; mode=block',
        ),
        'Strict-Transport-Security' => array(
            'option' => 'enable_hsts_header',
            'value'  => 'max-age=31536000; includeSubDomains',
        ),
        /*
         * X-Frame-Options travels with the CSP switch in this build, exactly as
         * the core sender pairs them. Without it here, enabling "keep headers when
         * the plugin is off" preserved five headers but silently dropped this one
         * — the option promises "the headers", not "some of them".
         *
         * The CSP itself is NOT listed: its policy is built in the core sender from
         * a dozen sources and would have to be duplicated to reproduce it here. It
         * stays PHP-sent, which is why the card states the limitation instead of
         * over-promising.
         */
        'X-Frame-Options' => array(
            'option' => 'enable_csp_headers',
            'value'  => 'SAMEORIGIN',
        ),
    );
}

/**
 * Whether the web server reads `.htaccess` files.
 *
 * Reuses the plugin's existing detection so both features agree.
 *
 * @return bool
 */
function cybersec_headers_server_supports_htaccess() {
    if (!function_exists('cybersec_htaccess_server_supports')) {
        return false;
    }

    return (bool) cybersec_htaccess_server_supports();
}

/**
 * Whether `.htaccess` can actually be written.
 *
 * `wp_is_writable()` reports false in some sandboxed and containerised setups
 * where writing in fact succeeds. A real write probe gives a truthful answer, so
 * the check falls back to one when the cheap test says no.
 *
 * @return bool
 */
function cybersec_headers_htaccess_writable() {
    $path = ABSPATH . '.htaccess';

    if (file_exists($path) && wp_is_writable($path)) {
        return true;
    }

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Writability probe only; WP_Filesystem may demand credentials on a front-end request.
    $handle = @fopen($path, 'ab');
    if ($handle === false) {
        return false;
    }

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the probe handle above.
    fclose($handle);

    return true;
}

/**
 * Whether the persistent-header mode is switched on.
 *
 * @return bool
 */
function cybersec_headers_persist_enabled() {
    $settings = cybersec_get_settings();

    return !empty($settings['headers_persist_in_htaccess']);
}

/**
 * Whether the headers are CURRENTLY served by the web server.
 *
 * The PHP sender asks this before emitting anything, and it answers "yes" only
 * when the rules are genuinely present in the file — otherwise enabling the
 * feature but failing to write could leave the site without headers.
 *
 * @return bool
 */
function cybersec_headers_are_in_htaccess() {
    static $cached = null;

    if ($cached !== null) {
        return $cached;
    }

    if (!cybersec_headers_persist_enabled()) {
        $cached = false;
        return $cached;
    }

    $path = ABSPATH . '.htaccess';
    if (!file_exists($path) || !is_readable($path)) {
        $cached = false;
        return $cached;
    }

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.PHP.NoSilencedErrors.Discouraged -- Local file read of the site's own .htaccess; wp_remote_get() cannot read a local path.
    $contents = @file_get_contents($path);
    if ($contents === false) {
        $cached = false;
        return $cached;
    }

    // The marker is written by the block builder; its presence means the rules
    // are live. Checking a marker rather than parsing keeps this cheap.
    $cached = strpos($contents, '# CyberPulse security headers') !== false;

    return $cached;
}

/**
 * Builds the `<IfModule mod_headers.c>` fragment for the enabled headers.
 *
 * Returns '' when nothing is enabled, which lets the caller drop the section
 * rather than leave an empty shell.
 *
 * @return string
 */
function cybersec_headers_build_htaccess_rules() {
    $s = cybersec_get_settings();

    $lines = array();

    foreach (cybersec_header_definitions() as $name => $def) {
        if (empty($s[$def['option']])) {
            continue;
        }

        /*
         * HSTS is only meaningful over HTTPS, and emitting it on a plain-HTTP
         * site would tell browsers to refuse that site for a year. `env=HTTPS`
         * makes the rule conditional, so one file is correct on both hosts.
         */
        $condition = ($name === 'Strict-Transport-Security') ? ' env=HTTPS' : '';

        $lines[] = '    Header always set ' . $name . ' "' . $def['value'] . '"' . $condition;
    }

    if (empty($lines)) {
        return '';
    }

    return "# CyberPulse security headers — written by the plugin, do not edit by hand\n"
         . "<IfModule mod_headers.c>\n"
         . implode("\n", $lines) . "\n"
         . "</IfModule>\n";
}

/**
 * Rewrites the CyberPulse `.htaccess` block so it carries the header rules.
 *
 * Delegates to the existing sync, which regenerates the whole block from
 * settings — enabling or disabling this feature therefore rewrites the block
 * rather than appending a second copy.
 *
 * @return bool
 */
function cybersec_headers_sync_htaccess() {
    if (!function_exists('cybersec_htaccess_sync')) {
        return false;
    }

    return (bool) cybersec_htaccess_sync(false);
}

/**
 * Ready-to-paste configuration for servers that ignore `.htaccess`.
 *
 * Generated from the same switches as the automatic route, so the two can never
 * disagree. Nothing has to be edited beyond pasting.
 *
 * @return array<string,string>
 */
function cybersec_headers_manual_snippets() {
    $s = cybersec_get_settings();

    $pairs = array();

    foreach (cybersec_header_definitions() as $name => $def) {
        if (!empty($s[$def['option']])) {
            $pairs[$name] = $def['value'];
        }
    }

    if (empty($pairs)) {
        return array('nginx' => '', 'apache' => '', 'cloudflare' => '');
    }

    $nginx = "# Nginx — add inside the server { } block, then reload nginx\n";
    foreach ($pairs as $name => $value) {
        $nginx .= 'add_header ' . $name . ' "' . $value . '" always;' . "\n";
    }

    $apache = "# Apache — add to the site's VirtualHost or .conf\n<IfModule mod_headers.c>\n";
    foreach ($pairs as $name => $value) {
        $apache .= '    Header always set ' . $name . ' "' . $value . '"' . "\n";
    }
    $apache .= "</IfModule>\n";

    $cloudflare = "# Cloudflare — Rules › Transform Rules › Modify Response Header\n";
    foreach ($pairs as $name => $value) {
        $cloudflare .= 'Set header ' . $name . ' = ' . $value . "\n";
    }

    return array('nginx' => $nginx, 'apache' => $apache, 'cloudflare' => $cloudflare);
}

/**
 * Does this host need a manual snippet instead of the automatic route?
 *
 * @return bool
 */
function cybersec_headers_needs_manual_snippet() {
    return !cybersec_headers_server_supports_htaccess();
}

/**
 * Sends the enabled headers that are not already served by the web server.
 *
 * Called on `send_headers`. The CSP and X-Frame-Options pair stays in the core
 * function because it depends on the CSP builder there; this covers the simpler
 * hardening headers, which are all plain constants.
 *
 * @return void
 */
function cybersec_send_hardening_headers() {
    if (headers_sent() || is_admin()) {
        return;
    }

    /*
     * If the web server already sends these fields, PHP must stay silent: both
     * sources read the same switches, so emitting them here as well would send
     * every field twice. The function answers "yes" only when the rules are
     * actually in .htaccess.
     */
    if (cybersec_headers_are_in_htaccess()) {
        return;
    }

    $s = cybersec_get_settings();

    foreach (cybersec_header_definitions() as $name => $def) {
        if (empty($s[$def['option']])) {
            continue;
        }

        // HSTS without HTTPS would be harmful, not merely useless.
        if ($name === 'Strict-Transport-Security' && !is_ssl()) {
            continue;
        }

        header($name . ': ' . $def['value']);
    }
}
add_action('send_headers', 'cybersec_send_hardening_headers', 21);
