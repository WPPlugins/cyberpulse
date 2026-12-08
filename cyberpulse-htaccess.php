<?php
if (!defined('ABSPATH')) exit;

if (!defined('CYBERSEC_HTACCESS_BEGIN')) {
    define('CYBERSEC_HTACCESS_BEGIN', '# BEGIN CyberPulse Protection');
}
if (!defined('CYBERSEC_HTACCESS_END')) {
    define('CYBERSEC_HTACCESS_END', '# END CyberPulse Protection');
}

/**
 * Checks whether the current web server honors .htaccess files.
 *
 * Apache and LiteSpeed read .htaccess natively; nginx does not.
 * When SERVER_SOFTWARE is unavailable (CLI, some FPM setups), the
 * function assumes .htaccess works — the caller is expected to
 * handle any resulting error gracefully via the verification step
 * in cybersec_htaccess_sync().
 *
 * @return bool True when .htaccess rules will actually take effect.
 */
function cybersec_htaccess_server_supports() {
    $server = isset($_SERVER['SERVER_SOFTWARE'])
        ? sanitize_text_field(wp_unslash($_SERVER['SERVER_SOFTWARE']))
        : '';

    if ($server === '') {
        return !defined('WP_CLI') || !WP_CLI;
    }

    return (stripos($server, 'apache') !== false)
        || (stripos($server, 'litespeed') !== false);
}

/**
 * Regex fragment matching one IPv4 octet (0-255, no leading zeros).
 *
 * @return string
 */
function cybersec_htaccess_any_octet_regex() {
    return '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])';
}

/**
 * Regex fragment for decimal numbers of equal digit length inside [$lo, $hi].
 *
 * Both arguments are digit strings of the same length; leading zeros are
 * allowed inside them because this is used for the tail of an octet
 * ("05".."99"), not for the first digit.
 *
 * @param string $lo
 * @param string $hi
 * @return string
 */
function cybersec_htaccess_digit_range_regex($lo, $hi) {
    $len = strlen($lo);

    if ($len === 0) {
        return '';
    }

    if ($len === 1) {
        return ($lo === $hi) ? $lo : '[' . $lo . '-' . $hi . ']';
    }

    $tail_len = $len - 1;
    $lo_tail  = substr($lo, 1);
    $hi_tail  = substr($hi, 1);
    $lo_d     = (int) $lo[0];
    $hi_d     = (int) $hi[0];

    if ($lo_d === $hi_d) {
        return $lo[0] . cybersec_htaccess_digit_range_regex($lo_tail, $hi_tail);
    }

    $any_tail = ($tail_len === 1) ? '[0-9]' : '[0-9]{' . $tail_len . '}';

    // Whole tail range → a single "any digits" group.
    if ($lo_tail === str_repeat('0', $tail_len) && $hi_tail === str_repeat('9', $tail_len)) {
        return '[' . $lo_d . '-' . $hi_d . ']' . $any_tail;
    }

    $alts = array();

    // Lower block: first digit = lo_d, tail from lo_tail to 9…9.
    $alts[] = $lo[0] . cybersec_htaccess_digit_range_regex($lo_tail, str_repeat('9', $tail_len));

    // Middle: whole first-digit range with any tail.
    if ($hi_d - $lo_d > 1) {
        $middle = ($hi_d - $lo_d === 2) ? (string) ($lo_d + 1) : '[' . ($lo_d + 1) . '-' . ($hi_d - 1) . ']';
        $alts[] = $middle . $any_tail;
    }

    // Upper block: first digit = hi_d, tail from 0…0 to hi_tail.
    $alts[] = $hi[0] . cybersec_htaccess_digit_range_regex(str_repeat('0', $tail_len), $hi_tail);

    return '(?:' . implode('|', array_unique($alts)) . ')';
}

/**
 * Regex fragment matching every value in [$min, $max] (0-255, no leading
 * zeros).
 *
 * @param int $min
 * @param int $max
 * @return string
 */
function cybersec_htaccess_octet_range_regex($min, $max) {
    $min = max(0, (int) $min);
    $max = min(255, (int) $max);

    if ($min > $max) {
        return '(?!)';
    }

    if ($min === $max) {
        return (string) $min;
    }

    $parts = array();

    // 1 digit: 0-9 (no leading-zero problem), 2 digits: 10-99, 3 digits: 100-255.
    $bounds = array(array(0, 9), array(10, 99), array(100, 255));

    foreach ($bounds as $bound) {
        $lo = max($min, $bound[0]);
        $hi = min($max, $bound[1]);
        if ($lo > $hi) {
            continue;
        }
        $parts[] = cybersec_htaccess_digit_range_regex((string) $lo, (string) $hi);
    }

    if (count($parts) === 1) {
        return $parts[0];
    }

    return '(?:' . implode('|', $parts) . ')';
}

/**
 * Converts a CIDR block into .htaccess-compatible regex prefixes.
 *
 * Only IPv4 is supported. The returned strings are the LHS of
 * mod_rewrite REMOTE_ADDR conditions (escaped dots included), so
 * they can be used directly as `RewriteCond %{REMOTE_ADDR} ^<prefix>`.
 *
 * Every mask from /8 to /32 is expressed exactly — as a fixed octet prefix
 * where the mask is octet-aligned, and as a digit-range group inside the
 * octet that carries the boundary for every other mask. The host bits of the
 * given address are masked off first, so "192.241.128.0/16" is treated as the
 * /16 it claims to be.
 *
 * The previous implementation had two opposite bugs:
 *   - /17…/23 returned an empty list, so the range was never blocked;
 *   - /25…/31 emitted the /24 prefix, so a single /28 ban blocked 256
 *     addresses instead of 16.
 *
 * Anything outside /8–/32 is refused to keep the rule set small; such bans
 * stay enforced by the PHP layer.
 *
 * @param string $cidr CIDR string, e.g. "192.168.1.0/24".
 * @return array List of regex prefixes (empty on invalid input).
 */
function cybersec_htaccess_cidr_to_prefixes($cidr) {
    $parts = explode('/', (string) $cidr);
    if (count($parts) !== 2) return array();

    $ip = $parts[0];
    $mask = (int) $parts[1];

    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) return array();
    if ($mask < 8 || $mask > 32) return array();

    $long = ip2long($ip);
    if ($long === false) return array();

    // Normalise: host bits are not part of the network.
    $bits = (0xFFFFFFFF << (32 - $mask)) & 0xFFFFFFFF;
    $base = $long & $bits;

    $o = array(
        ($base >> 24) & 0xFF,
        ($base >> 16) & 0xFF,
        ($base >> 8) & 0xFF,
        $base & 0xFF,
    );

    if ($mask === 32) {
        return array($o[0] . '\\.' . $o[1] . '\\.' . $o[2] . '\\.' . $o[3] . '$');
    }

    if ($mask === 24) {
        return array($o[0] . '\\.' . $o[1] . '\\.' . $o[2] . '\\.');
    }

    if ($mask > 24) {
        $size = 1 << (32 - $mask);
        return array(
            $o[0] . '\\.' . $o[1] . '\\.' . $o[2] . '\\.'
            . cybersec_htaccess_octet_range_regex($o[3], $o[3] + $size - 1) . '$'
        );
    }

    if ($mask === 16) {
        return array($o[0] . '\\.' . $o[1] . '\\.');
    }

    $any = cybersec_htaccess_any_octet_regex();

    if ($mask > 16) {
        $size = 1 << (24 - $mask);
        return array(
            $o[0] . '\\.' . $o[1] . '\\.'
            . cybersec_htaccess_octet_range_regex($o[2], $o[2] + $size - 1)
            . '\\.' . $any . '$'
        );
    }

    if ($mask === 8) {
        return array($o[0] . '\\.');
    }

    $size = 1 << (16 - $mask);
    return array(
        $o[0] . '\\.' . cybersec_htaccess_octet_range_regex($o[1], $o[1] + $size - 1)
        . '\\.' . $any . '\\.' . $any . '$'
    );
}

/**
 * Builds the .htaccess protection block from current settings.
 *
 * Returns an empty string when the feature is disabled, the server
 * does not support .htaccess, or the file is not writable — callers
 * must treat an empty return as "do nothing" rather than "write empty".
 *
 * The block does three things:
 *   1. Blocks access to sensitive paths (.git, .env, SSH keys,
 *      crypto wallets, DB dumps, etc.) — defence-in-depth even if
 *      the PHP-level checks fail.
 *   2. Blocks known AI / data-scraping bots by User-Agent. This
 *      happens before PHP runs, saving server resources.
 *
 * IP addresses are deliberately NOT written to .htaccess: the deny list is
 * dynamic and belongs to the PHP firewall. Edge IP blocking, when needed, is
 * done by Cloudflare/fail2ban or the optional early drop-in, not by
 * rewriting .htaccess on every ban.
 *
 * Server's own IP is always excluded from the deny conditions so
 * the site cannot lock itself out.
 *
 * @param string $existing Existing .htaccess content, with this plugin's own
 *                         previous block already removed. Used to detect a
 *                         custom ErrorDocument the site already defines.
 * @return string The complete BEGIN/END-wrapped block, or ''.
 */
function cybersec_htaccess_build_block($existing = '') {
    $settings = function_exists('cybersec_get_settings') ? (array) cybersec_get_settings() : array();

    /*
     * Two independent opt-ins share this block: the firewall rules and the
     * persistent security headers. Either one being on is enough to generate it —
     * a site that wants only the headers (so they survive deactivation) must not
     * be forced to enable the whole firewall.
     */
    $firewall_on = !empty($settings['htaccess_protection_enabled']);
    $headers_on  = !empty($settings['headers_persist_in_htaccess']);

    if (!$firewall_on && !$headers_on) return '';

    /*
     * The server check applies to the FIREWALL half only. Those rules deny access
     * and rewrite URLs, so writing them to a host that does not honour
     * .htaccess would be pointless at best. The header block is different: it is
     * wrapped in `<IfModule mod_headers.c>`, so an unsupported server ignores it,
     * and refusing would leave administrators on reverse proxies and containers
     * unable to persist the headers at all.
     */
    if ($firewall_on && !cybersec_htaccess_server_supports()) return '';

    $htaccess_path = ABSPATH . '.htaccess';
    $can_write = file_exists($htaccess_path)
        ? wp_is_writable($htaccess_path)
        : wp_is_writable(ABSPATH);

    if (!$can_write) return '';

    $server_ip = function_exists('cybersec_get_server_ip') ? cybersec_get_server_ip() : '';

    // URL of the generated 403 page relative to the SITE root. On a
    // subdirectory install ("https://example.com/blog/") the old hardcoded
    // "/cyberpulse-403.html" pointed at the domain root, so Apache could not
    // find it and served its own bare 403 page instead.
    $site_path = '/';

    if (function_exists('home_url')) {
        $home_path = (string) wp_parse_url(home_url('/'), PHP_URL_PATH);

        if ($home_path !== '' && $home_path !== '/') {
            $site_path = '/' . trim($home_path, '/') . '/';
        }
    }

    $block_403_url     = $site_path . 'cyberpulse-403.html';
    $block_403_pattern = str_replace('.', '\\.', $block_403_url);

    // A site that already declares its own 403 handler keeps it: our
    // ErrorDocument line would silently override it for the whole domain.
    $has_own_403 = ($existing !== '' && preg_match('/^[ \t]*ErrorDocument[ \t]+403[ \t]+\S/mi', $existing) === 1);

    // Collect CIDR prefixes from the 30 most recent permabans.
    // Sorting by blocked_at DESC keeps the freshest threats present
    // when the 64-condition cap is hit.
    $deny_prefixes = array();
    $permanent = get_option('secwall_permanent_blocked_subnets', array());
    if (!empty($permanent) && is_array($permanent)) {
        uasort($permanent, function($a, $b) {
            $ta = isset($a['blocked_at']) ? strtotime($a['blocked_at']) : 0;
            $tb = isset($b['blocked_at']) ? strtotime($b['blocked_at']) : 0;
            return $tb - $ta;
        });
        $permanent = array_slice($permanent, 0, 30, true);

        foreach ($permanent as $subnet => $data) {
            foreach (cybersec_htaccess_cidr_to_prefixes($subnet) as $p) {
                $deny_prefixes[] = $p;
            }
            if (count($deny_prefixes) >= 64) break;
        }
    }

    // Active temporary blocks: these are the hot threats (the overnight log
    // showed a temp-blocked scanner still hitting PHP 164 times). They are
    // added after the permabans, up to a combined cap that keeps .htaccess
    // small.
    // Merged view: the table is authoritative, the option is the rollback
    // mirror. The edge list must contain both or a blocked scanner keeps
    // reaching PHP after a build switch.
    $tb = cybersec_temp_blocks_all();
    if (!empty($tb) && is_array($tb)) {
        uasort($tb, function($a, $b) {
            return cybersec_temp_block_expires($b) <=> cybersec_temp_block_expires($a);
        });
        $tb = array_slice($tb, 0, 30, true);

        foreach ($tb as $subnet => $entry) {
            if (cybersec_temp_block_expires($entry) <= time()) {
                continue;
            }
            foreach (cybersec_htaccess_cidr_to_prefixes($subnet) as $p) {
                $deny_prefixes[] = $p;
            }
            if (count($deny_prefixes) >= 96) break;
        }
    }

    $deny_prefixes = array_values(array_unique($deny_prefixes));

    // Never let an edge rule lock out a whitelisted admin/visitor: a stale
    // whitelist IP can sit inside a banned /24. These exclusions come from the
    // same automatic whitelist the PHP firewall uses.
    $allow_conditions = array();
    $wl = get_option(CYBERSEC_WHITELIST_OPTION, array());
    if (!empty($wl) && is_array($wl)) {
        foreach ($wl as $item) {
            if (count($allow_conditions) >= 32) break;
            if (!is_array($item) || empty($item['type']) || empty($item['value'])) continue;
            if (!empty($item['expires_at']) && (int) $item['expires_at'] < time()) continue;

            if ($item['type'] === 'ip' && filter_var($item['value'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $allow_conditions[] = str_replace('.', '\\.', $item['value']) . '$';
            } elseif ($item['type'] === 'subnet') {
                foreach (cybersec_htaccess_cidr_to_prefixes($item['value']) as $prefix) {
                    if (count($allow_conditions) >= 32) break;
                    $allow_conditions[] = $prefix;
                }
            }
        }
    }

    $allow_conditions = array_values(array_unique($allow_conditions));

    $block  = CYBERSEC_HTACCESS_BEGIN . "\n";
    $block .= "# Generated: " . gmdate('Y-m-d H:i:s') . " UTC\n";

    /*
     * EVERYTHING BELOW, DOWN TO THE HEADER SECTION, IS FIREWALL RULES.
     *
     * It is gated because the block can now exist for the headers alone: a
     * site that only wants its security headers to survive deactivation must
     * not silently receive deny rules and file-protection rewrites it never
     * enabled. Without this gate, "headers only" still produced 23
     * RewriteRules and an ErrorDocument.
     *
     * The header section below is emitted independently, so the two opt-ins
     * stay genuinely separate.
     */
    if ($firewall_on) {
    
    // Custom 403 page — only when the site does not already define one.
    if (!$has_own_403) {
        $block .= "ErrorDocument 403 " . $block_403_url . "\n\n";
    }
    
    $block .= "<IfModule mod_rewrite.c>\n";
    $block .= "RewriteEngine On\n";

    // ============================================================
    // PERMABAN DENY LIST
    // Server's own IP is excluded first so a misconfigured ban of
    // its own subnet cannot break admin access.
    // ============================================================
    if (!empty($deny_prefixes)) {
        // ErrorDocument is served through an internal subrequest that keeps the
        // client's REMOTE_ADDR. Without this exclusion the deny rule blocks the
        // error page itself and Apache reports "additionally, a 403 error was
        // encountered while trying to use an ErrorDocument".
        $block .= "RewriteCond %{REQUEST_URI} !" . $block_403_pattern . "\n";

        if ($server_ip && filter_var($server_ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $block .= "RewriteCond %{REMOTE_ADDR} !^" . str_replace('.', '\\.', $server_ip) . "$\n";
        }

        foreach ($allow_conditions as $allow_re) {
            $block .= "RewriteCond %{REMOTE_ADDR} !^" . $allow_re . "\n";
        }

        $last = count($deny_prefixes) - 1;
        foreach ($deny_prefixes as $i => $p) {
            $block .= "RewriteCond %{REMOTE_ADDR} ^" . $p . ($i < $last ? " [OR]" : "") . "\n";
        }
        $block .= "RewriteRule .* - [F,L]\n\n";
    }

    // ============================================================
    // SENSITIVE CONFIG & SYSTEM FILES
    // ============================================================
    
    // Configuration files that must NEVER be exposed to the web.
    // Apache usually blocks .htaccess via <FilesMatch "^\.ht"> in the
    // main config, but not all shared hosts do this — defense in depth.
    $block .= "RewriteRule (^|/)\\.htaccess($|\\.) - [F,L]\n";
    $block .= "RewriteRule (^|/)\\.htpasswd($|\\.) - [F,L]\n";
    $block .= "RewriteRule (^|/)\\.user\\.ini($|\\.) - [F,L]\n";

    // WordPress default files leaking version / plugin info.
    // PHP-level check (cybersec_hide_wordpress) also blocks these,
    // but blocking at .htaccess saves the PHP round-trip.
    $block .= "RewriteRule (^|/)(readme|license|changelog)\\.(html|txt|md)$ - [F,L,NC]\n";

    // VCS directories, env/secret files, SSH keys, crypto wallets,
    // container/IDE probes, and DB dumps. Runs before PHP, so it
    // catches scanners that would otherwise hit PHP and log.
    $block .= "RewriteRule (^|/)\\.git(/|$) - [F,L]\n";
    $block .= "RewriteRule (^|/)\\.svn(/|$) - [F,L]\n";
    $block .= "RewriteRule (^|/)\\.hg(/|$) - [F,L]\n";
    $block .= "RewriteRule (^|/)\\.bzr(/|$) - [F,L]\n";
    $block .= "RewriteRule (^|/)\\.env($|\\.) - [F,L]\n";
    $block .= "RewriteRule (^|/)\\.envrc$ - [F,L]\n";
    $block .= "RewriteRule (^|/)\\.(aws|ssh|docker|kube|npmrc|netrc|pypirc|s3cfg)/ - [F,L]\n";
    $block .= "RewriteRule (^|/)\\.(bashrc|zshrc|dockerenv|DS_Store)$ - [F,L]\n";
    $block .= "RewriteRule (^|/)id_(rsa|ed25519|ecdsa)($|\\.) - [F,L]\n";
    $block .= "RewriteRule (^|/)(server|private|localhost)\\.key$ - [F,L]\n";
    $block .= "RewriteRule (^|/)key\\.pem$ - [F,L]\n";
    $block .= "RewriteRule (^|/)wallet\\.dat($|\\.) - [F,L]\n";
    $block .= "RewriteRule (^|/)keystore/ - [F,L]\n";
    $block .= "RewriteRule (^|/)@fs(/|$) - [F,L]\n";
    $block .= "RewriteRule (^|/)proc/self(/|$) - [F,L]\n";
    
    // wp-config backups — covers wp-config.bak, wp-config.php.bak,
    // wp-config.php.zip, wp-config.php.tar.gz, etc.
    $block .= "RewriteRule (^|/)wp-config(\\.php)?\\.(bak|old|txt|save|orig|tmp|swp|zip|tar\\.gz)$ - [F,L]\n";
    
    // Direct blocking of critical files
    $block .= "RewriteRule ^wp-config\\.php$ - [F,L]\n";


    $block .= "RewriteRule (^|/)(database|dump|db|users|backup)\\.sql$ - [F,L]\n";

    // ============================================================
    // AI / DATA-SCRAPING BOT BLOCK
    // Fires before PHP. Signatures come from the ACTIVE list only,
    // respecting ai_training_block_enabled / ai_search_block_enabled.
    // When both are off, this section is skipped entirely.
    // ============================================================
    $active_ai = function_exists('cybersec_get_active_ai_bot_signatures')
        ? cybersec_get_active_ai_bot_signatures()
        : array();

    if (!empty($active_ai)) {
        // preg_quote: protects against regex injection.
        // str_replace: replaces literal spaces (e.g. "IAS Crawler")
        // with \s+ so Apache parses the regex correctly.
        $escaped = array();
        foreach ($active_ai as $sig) {
            $safe = preg_quote($sig, '/');
            $safe = str_replace(' ', '\s+', $safe);
            $escaped[] = $safe;
        }
        $bot_ua = '(' . implode('|', $escaped) . ')';
        
        // Exclude the custom 403 HTML page so a blocked bot does not loop:
        // its internal ErrorDocument subrequest carries the same User-Agent.
        $block .= "RewriteCond %{REQUEST_URI} !" . $block_403_pattern . " [NC]\n";
        $block .= "RewriteCond %{REQUEST_URI} !/wp-cron\\.php [NC]\n";
        $block .= "RewriteCond %{REQUEST_URI} !/wp-admin/admin-ajax\\.php [NC]\n";
        $block .= "RewriteCond %{HTTP_USER_AGENT} " . $bot_ua . " [NC]\n";
        $block .= "RewriteRule .* - [F,L]\n\n";
    }

    $block .= "</IfModule>\n";

    } // end firewall rules

    /*
     * Persistent security headers.
     *
     * Written into this same block so enabling or disabling the feature rewrites
     * it rather than appending a second copy. The rules live in
     * `<IfModule mod_headers.c>`, so a server without that module ignores them.
     * The PHP sender checks cybersec_headers_are_in_htaccess() and stays silent
     * while these are present, which is what prevents duplicated fields.
     */
    if (function_exists('cybersec_headers_build_htaccess_rules')
        && function_exists('cybersec_headers_persist_enabled')
        && cybersec_headers_persist_enabled()) {
        $header_rules = cybersec_headers_build_htaccess_rules();
        if ($header_rules !== '') {
            $block .= "\n" . $header_rules;
        }
    }

    $block .= CYBERSEC_HTACCESS_END . "\n";

    return $block;
}

/**
 * Returns a data-URI SVG favicon for the static 403 page.
 *
 * Inlined so the favicon renders even when the visitor's IP is
 * blocked at the .htaccess level and every external request
 * (including /favicon.ico) returns 403. No network round-trip,
 * no dependency on WordPress being bootstrapped.
 *
 * @return string `data:image/svg+xml,...` URI ready for <link rel="icon">.
 */
function cybersec_htaccess_favicon_data_uri() {
    static $uri = null;
    if ($uri !== null) return $uri;

    $svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36">'
        . '<path d="M 18.0,4.5 C 10.9,4.5 6.8,6.8 6.8,10.4 C 7.0,25.8 16.0,30.9 18.0,32.3 C 20.0,30.9 29.0,25.8 29.2,10.4 C 29.2,6.8 25.1,4.5 18.0,4.5 Z"'
        . ' fill="#1a1e18" stroke="#000000" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/>'
        . '<path d="M 18.0,5.6 C 11.5,5.6 8.0,7.6 8.0,10.6 C 8.2,24.8 16.5,29.6 18.0,30.9 C 19.5,29.6 27.8,24.8 28.0,10.6 C 28.0,7.6 24.5,5.6 18.0,5.6 Z"'
        . ' fill="none" stroke="#00e048" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'
        . '<path fill="none" stroke="#00e048" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"'
        . ' d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/>'
        . '</svg>';

    $uri = 'data:image/svg+xml;charset=utf-8,' . rawurlencode($svg);
    return $uri;
}

/**
 * Writes a file atomically: temp file → size check → backup → rename.
 *
 * The previous code truncated the target and wrote into it. A crash, a full
 * disk or a killed worker in that window leaves a half-written .htaccess, and
 * a broken .htaccess is a 500 for the whole site. Here the new content is
 * written next to the target, its size is verified, the current file is copied
 * to a backup, and rename(2) — atomic on the same filesystem — swaps it in.
 *
 * Both helper files start with ".htaccess", so the standard Apache rule for
 * `^\.ht` keeps them unreachable over HTTP.
 *
 * @param string $path    Target file.
 * @param string $content Full new content.
 * @param bool   $backed  Set to true when the previous content was saved.
 * @return bool
 */
function cybersec_htaccess_write_atomic($path, $content, &$backed = false) {
    $backed = false;

    $tmp = $path . '.cyberpulse.tmp';
    $bak = $path . '.cyberpulse.bak';

    if (!cybersec_fs_put_contents($tmp, $content)) {
        return false;
    }

    clearstatcache(true, $tmp);
    $size = @filesize($tmp);

    if ($size === false || $size !== strlen($content)) {
        cybersec_fs_delete($tmp);
        return false;
    }

    $previous = cybersec_fs_exists($path) ? cybersec_fs_get_contents($path) : '';
    if ($previous !== '' && cybersec_fs_put_contents($bak, $previous)) {
        $backed = true;
    }

    if (!cybersec_fs_move($tmp, $path, true)) {
        // Hosts without a working rename(): fall back to a direct write rather
        // than leaving the site with stale rules.
        $ok = cybersec_fs_put_contents($path, $content);
        cybersec_fs_delete($tmp);

        return (bool) $ok;
    }

    clearstatcache(true, $path);

    return true;
}

/**
 * Marks the .htaccess deny list as out of date.
 *
 * Called whenever a permanent ban is added or lifted. The file is NOT rewritten
 * on that request — .htaccess is regenerated by the 5-minute maintenance cron,
 * so banning an IP never costs a file write on a hot path.
 *
 * @return void
 */
function cybersec_htaccess_mark_dirty() {
    if (!cybersec_htaccess_server_supports()) {
        return;
    }

    $settings = function_exists('cybersec_get_settings') ? cybersec_get_settings() : array();

    if (empty($settings['htaccess_protection_enabled'])) {
        return;
    }

    update_option('cybersec_htaccess_dirty', time(), false);

    // Don't wait five minutes while a temp-blocked scanner is hammering PHP.
    if (!wp_next_scheduled('cybersec_htaccess_fast_sync')) {
        wp_schedule_single_event(time() + 30, 'cybersec_htaccess_fast_sync');
    }
}

/**
 * Regenerates .htaccess when the deny list changed since the last sync.
 *
 * Hooked to the 5-minute maintenance event. The dirty flag is cleared first and
 * restored on failure, so a broken write is retried on the next tick instead of
 * being silently dropped.
 *
 * @return bool True when a sync actually ran and succeeded.
 */
function cybersec_htaccess_run_pending_sync() {
    $dirty = get_option('cybersec_htaccess_dirty', 0);

    if (empty($dirty)) {
        return false;
    }

    delete_option('cybersec_htaccess_dirty');

    if (!cybersec_htaccess_sync(false)) {
        update_option('cybersec_htaccess_dirty', time(), false);
        return false;
    }

    $current = defined('CYBERPULSE_PRO_VERSION')
        ? CYBERPULSE_PRO_VERSION
        : (defined('CYBERSEC_VERSION') ? CYBERSEC_VERSION : '0');
    update_option('cybersec_htaccess_version', $current);

    return true;
}
add_action('cybersec_htaccess_sync_event', 'cybersec_htaccess_run_pending_sync');
add_action('cybersec_htaccess_fast_sync', 'cybersec_htaccess_run_pending_sync');

/**
 * Ensures the 5-minute .htaccess sync event exists while the feature is on.
 *
 * @return void
 */
function cybersec_htaccess_schedule_sync() {
    $settings = function_exists('cybersec_get_settings') ? cybersec_get_settings() : array();

    if (empty($settings['htaccess_protection_enabled'])) {
        return;
    }

    if (!wp_next_scheduled('cybersec_htaccess_sync_event')) {
        wp_schedule_event(time() + 300, 'cyberpulse_every_5_minutes', 'cybersec_htaccess_sync_event');
    }
}
add_action('init', 'cybersec_htaccess_schedule_sync', 20);

/**
 * Writes the protection block into .htaccess and optionally verifies it.
 *
 * Uses WordPress's BEGIN/END markers to replace an existing block
 * in place. New blocks are placed BEFORE the `# BEGIN WordPress`
 * marker so they can deny access before WP rewrite rules run.
 *
 * Three safety measures:
 *   - Whitespace-in-UA-regex guard: if the built block contains a
 *     literal space inside the bot UA condition, .htaccess parsing
 *     would fail and break the whole site. Refuses to write.
 *   - Atomic write: temp file + size check + backup + rename (see
 *     cybersec_htaccess_write_atomic()).
 *   - Optional HTTP verification: sends a request to the front page.
 *     On 5xx (500/502/504) the previous .htaccess is restored — but only when
 *     the file still contains exactly what this run wrote, so a concurrent
 *     edit by another plugin is never reverted.
 *
 * Errors are stored in the `cybersec_htaccess_sync_error` transient
 * for 5 minutes and surfaced via the AJAX handler / admin error panel.
 *
 * @param bool $verify Run the HTTP self-test after writing.
 * @return bool True on success, false on any failure.
 */
function cybersec_htaccess_sync($verify = true) {
    $htaccess_path = ABSPATH . '.htaccess';

    if (!cybersec_fs_exists($htaccess_path)) {
        cybersec_fs_put_contents($htaccess_path, "# BEGIN WordPress\n");
    }

    $original = cybersec_fs_get_contents($htaccess_path);
    if ($original === '') {
        set_transient('cybersec_htaccess_sync_error', array(
            'reason' => 'original_empty',
            'time' => time(),
        ), 300);
        return false;
    }

    // Strip any existing CyberPulse block first so we do not duplicate it —
    // and so our own previous ErrorDocument line is not mistaken for one the
    // site owner wrote.
    $pattern = '/' . preg_quote(CYBERSEC_HTACCESS_BEGIN, '/') . '.*?' . preg_quote(CYBERSEC_HTACCESS_END, '/') . "\n?/s";
    $content = preg_replace($pattern, '', $original);

    $block = cybersec_htaccess_build_block($content);
    if (empty($block)) {
        set_transient('cybersec_htaccess_sync_error', array(
            'reason' => 'empty_block',
            'server_supports' => cybersec_htaccess_server_supports(),
            'writable' => wp_is_writable(ABSPATH . '.htaccess'),
            'time' => time(),
        ), 300);
        return false;
    }

    // Whitespace inside the UA condition would break Apache parsing.
    // Fail closed rather than write an invalid .htaccess.
    if (strpos($block, 'RewriteCond %{HTTP_USER_AGENT}') !== false) {
        if (!preg_match('/RewriteCond\s+%\{HTTP_USER_AGENT\}\s+\S+\s+\[NC\]/', $block)) {
            set_transient('cybersec_htaccess_sync_error', array(
                'reason' => 'whitespace_in_ua_regex',
                'time' => time(),
            ), 300);
            return false;
        }
    }

    // ============================================================
    // GENERATE STATIC 403 PAGE
    // We use a distinct filename (cyberpulse-403.html) so we never
    // overwrite a custom 403.html that the user might already have.
    //
    // This file is served directly by Apache via ErrorDocument — it
    // does NOT go through WordPress, so wp_enqueue_style() and
    // wp_enqueue_script() are unavailable. To comply with Plugin
    // Check (WordPress.WP.EnqueuedResources.*) and keep the page
    // fully self-contained, the CSS and JS are embedded inline
    // instead of being loaded via <link>/<script src>.
    //
    // Same pattern as cybersec_show_unified_block_page() in
    // cyberpulse-core.php — that path is already Plugin-Check clean.
    //
    // The favicon is also a data URI (cybersec_htaccess_favicon_data_uri):
    // a normal /favicon.ico request would be blocked by the same
    // permaban / AI-bot rule that produced this page, so the icon
    // must be embedded rather than linked.
    // ============================================================
    $html_403_path = ABSPATH . 'cyberpulse-403.html';

    // Rebuild the static page when the favicon/design changes. Checking only
    // "file exists" left an old favicon on every site that had ever synced.
    $needs_403_rebuild = !cybersec_fs_exists($html_403_path);
    if (!$needs_403_rebuild) {
        $existing_403 = cybersec_fs_get_contents($html_403_path);
        $needs_403_rebuild = (strpos($existing_403, 'cp-403-build" content="2') === false);
    }

    if ($needs_403_rebuild) {
        $lang = substr(cybersec_get_locale(), 0, 2);

        $css_path = plugin_dir_path(__FILE__) . 'assets/css/cyberpulse-403.css';
        $js_path  = plugin_dir_path(__FILE__) . 'assets/js/cyberpulse-403.js';

        $inline_css = cybersec_fs_get_contents($css_path);
        $inline_js  = cybersec_fs_get_contents($js_path);

        // Minify inline CSS — identical to cybersec_show_unified_block_page().
        // Safe regex: strips comments, collapses whitespace, tightens around
        // structural symbols. calc() operators keep their spaces because
        // they're not in the [{};:,>] class.
        if (!empty($inline_css)) {
            $inline_css = preg_replace('#/\*.*?\*/#s', '', $inline_css);
            $inline_css = preg_replace('/\s+/', ' ', $inline_css);
            $inline_css = preg_replace('/\s*([{};:,>])\s*/', '$1', $inline_css);
            $inline_css = trim($inline_css);
        }

        $favicon_uri = cybersec_htaccess_favicon_data_uri();

        $html_403 = '<!DOCTYPE html>
<html lang="' . esc_attr($lang) . '">
<head>
    <meta charset="UTF-8">
    <meta name="robots" content="noindex,nofollow,noarchive">
    <meta name="viewport" content="width=device-width,initial-scale=1.0">
    <meta name="cp-403-build" content="2">
    <title>403 Forbidden | CyberPulse Security</title>
    <link rel="icon" type="image/svg+xml" href="' . esc_attr($favicon_uri) . '">
    <style>' . $inline_css . '</style>
</head>
<body>
    <div class="sw-card">
        <div class="sw-icon">
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#ff4040" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
            </svg>
        </div>
        <h1 class="sw-title" id="cp-403-title">403 ' . esc_html(cybersec_translate('Access Denied')) . '</h1>
        <p class="sw-description" id="cp-403-desc">' . esc_html(cybersec_translate('Your request was blocked by the server security system.')) . '</p>
        <a href="javascript:location.reload();" class="sw-btn" id="cp-403-btn">' . esc_html(cybersec_translate('Refresh Page')) . '</a>
        <div class="sw-footer">
            <a href="https://cyberpulse-security.com" target="_blank" rel="noopener" class="sw-brand">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" fill="none">
                    <path d="M 18.0,4.5 C 10.9,4.5 6.8,6.8 6.8,10.4 C 7.0,25.8 16.0,30.9 18.0,32.3 C 20.0,30.9 29.0,25.8 29.2,10.4 C 29.2,6.8 25.1,4.5 18.0,4.5 Z" fill="none" stroke="#00e048" stroke-width="2"/>
                    <path fill="none" stroke="#00e048" stroke-width="1.6" d="M 9.0,18.0 L 13.2,18.0 L 15.0,14.0 L 18.0,23.6 L 21.0,10.0 L 22.8,18.0 L 27.0,18.0"/>
                </svg>
                Protected by CyberPulse
            </a>
        </div>
    </div>
    <script>' . $inline_js . '</script>
</body>
</html>';
        cybersec_fs_put_contents($html_403_path, $html_403);
    }

    // Insert before the WordPress block so our F,L rules win.
    $wp_marker = '# BEGIN WordPress';
    $pos = strpos($content, $wp_marker);

    if ($pos !== false) {
        $content = substr($content, 0, $pos) . $block . "\n" . substr($content, $pos);
    } else {
        $content = $block . "\n" . $content;
    }

    $backed_up = false;

    if (!cybersec_htaccess_write_atomic($htaccess_path, $content, $backed_up)) {
        set_transient('cybersec_htaccess_sync_error', array(
            'reason' => 'write_failed',
            'time' => time(),
        ), 300);
        return false;
    }

    if (!$verify) {
        delete_transient('cybersec_htaccess_sync_error');
        return true;
    }

    // ============================================================
    // SELF-TEST
    // Fetch the front page. A 5xx response almost certainly means
    // our new rules broke the server — roll back to the original.
    // 4xx is fine (auth-protected sites, 404 on non-existent query
    // string, etc.) and does not trigger rollback.
    // ============================================================
    $verify_resp = wp_remote_get(home_url('/?cyberpulse_verify=' . wp_rand(1000, 9999)), array(
        'timeout' => 5,
        'sslverify' => false,
        'redirection' => 0,
        'headers' => array(
            'Cache-Control' => 'no-cache',
            'X-CyberPulse-Verify' => '1',
        ),
    ));

    if (!is_wp_error($verify_resp)) {
        $code = wp_remote_retrieve_response_code($verify_resp);
        if (in_array($code, array(500, 502, 504), true)) {
            // Roll back only when the file still holds exactly what this run
            // wrote. Another plugin may have edited .htaccess in the meantime,
            // and restoring a stale copy would silently revert that change.
            $current = cybersec_fs_get_contents($htaccess_path);

            if ($current === $content) {
                cybersec_fs_put_contents($htaccess_path, $original);
                set_transient('cybersec_htaccess_sync_error', array(
                    'reason' => 'verify_fatal_error',
                    'code' => $code,
                    'rolled_back' => true,
                    'time' => time(),
                ), 300);
            } else {
                set_transient('cybersec_htaccess_sync_error', array(
                    'reason' => 'verify_fatal_error_not_rolled_back',
                    'code' => $code,
                    'rolled_back' => false,
                    'time' => time(),
                ), 300);
            }

            return false;
        }
    }

    delete_transient('cybersec_htaccess_sync_error');
    return true;
}

/**
 * Removes the CyberPulse block from .htaccess.
 *
 * Uses the BEGIN/END markers so user-added rules above or below the
 * block are preserved untouched. Safe to call when no block exists
 * (returns true) or when .htaccess is missing (returns true).
 *
 * @return bool True if the file no longer contains a CyberPulse block.
 */
function cybersec_htaccess_remove() {
    // Clean up the static 403 page we generated and the atomic-write helpers.
    $html_403_path = ABSPATH . 'cyberpulse-403.html';
    if (cybersec_fs_exists($html_403_path)) {
        cybersec_fs_delete($html_403_path);
    }

    $htaccess_path = ABSPATH . '.htaccess';

    foreach (array('.cyberpulse.tmp', '.cyberpulse.bak') as $suffix) {
        if (cybersec_fs_exists($htaccess_path . $suffix)) {
            cybersec_fs_delete($htaccess_path . $suffix);
        }
    }

    // Nothing left to sync once the block is gone.
    delete_option('cybersec_htaccess_dirty');

    if (!cybersec_fs_exists($htaccess_path)) return true;

    $content = cybersec_fs_get_contents($htaccess_path);
    if ($content === '') return true;

    $pattern = '/' . preg_quote(CYBERSEC_HTACCESS_BEGIN, '/') . '.*?' . preg_quote(CYBERSEC_HTACCESS_END, '/') . "\n?/s";
    $new_content = preg_replace($pattern, '', $content);

    if ($new_content === $content) return true;

    /*
     * Keep the header rules if the administrator asked them to outlive the
     * plugin.
     *
     * The block has two halves: firewall rules and persistent headers. The
     * firewall half MUST go on deactivation — a plugin that is no longer running
     * must not keep enforcing blocks nobody can undo from its UI. The header half
     * is the opposite: the option exists precisely so the site keeps its security
     * posture, and deleting it would make the setting a lie.
     *
     * The surviving block carries the same BEGIN/END markers, so a later
     * reactivation rewrites it cleanly instead of stacking a second copy.
     */
    $keep_headers = function_exists('cybersec_headers_persist_enabled')
        && cybersec_headers_persist_enabled()
        && function_exists('cybersec_headers_build_htaccess_rules');

    if ($keep_headers) {
        $header_rules = cybersec_headers_build_htaccess_rules();

        if ($header_rules !== '') {
            $surviving = CYBERSEC_HTACCESS_BEGIN . "\n"
                       . "# Firewall rules removed: the plugin is deactivated.\n"
                       . "# Security headers are kept by the \"keep headers when the plugin is off\" option.\n"
                       . $header_rules
                       . CYBERSEC_HTACCESS_END . "\n";

            $new_content = $surviving . $new_content;
        }
    }

    // Atomic as well: a truncated .htaccess breaks the whole site.
    return cybersec_htaccess_write_atomic($htaccess_path, $new_content);
}

/**
 * One-time rebuild of the static 403 page after a plugin update.
 *
 * The page is normally written by cybersec_htaccess_sync(), which only runs
 * when the deny list changes or the settings are saved. Without this check an
 * old favicon could live in cyberpulse-403.html indefinitely.
 *
 * @return void
 */
function cybersec_htaccess_maybe_rebuild_403() {
    if (get_option('cybersec_403_build') === '2') {
        return;
    }

    $settings = function_exists('cybersec_get_settings') ? cybersec_get_settings() : array();
    if (empty($settings['htaccess_protection_enabled'])) {
        return;
    }

    if (cybersec_htaccess_sync(false)) {
        update_option('cybersec_403_build', '2', false);
    }
}
add_action('admin_init', 'cybersec_htaccess_maybe_rebuild_403', 20);

// ==================== AJAX: MANUAL SYNC ====================
/**
 * AJAX: writes .htaccess rules on demand from the admin UI.
 *
 * Requires the "htaccess_protection_enabled" option to be ON —
 * this is a safety check, not just a convenience: the admin must
 * have explicitly opted in before we touch .htaccess. On failure
 * the transient error reason is surfaced in the JSON response.
 */
add_action('wp_ajax_cyberpulse_htaccess_sync', function() {
    $nonce_action = defined('CYBERSEC_AJAX_NONCE_ACTION') ? CYBERSEC_AJAX_NONCE_ACTION : 'cybersec_ajax_action';
    check_ajax_referer($nonce_action, 'nonce');
    if (!current_user_can('manage_options')) {
        wp_send_json_error(array('message' => 'Access denied'));
    }

    $settings = cybersec_get_settings();
    if (empty($settings['htaccess_protection_enabled'])) {
        wp_send_json_error(array('message' => 'Enable .htaccess protection in Settings first.'));
    }

    if (!cybersec_htaccess_server_supports()) {
        wp_send_json_error(array(
            'message' => 'Server does not use .htaccess (nginx?). Configure rules in nginx directly.',
        ));
    }

    if (cybersec_htaccess_sync()) {
        wp_send_json_success(array('message' => 'Rules written to .htaccess'));
    } else {
        $err = get_transient('cybersec_htaccess_sync_error');
        $msg = 'Failed to write .htaccess. Check permissions or revert: rules may break the site.';
        if (is_array($err) && !empty($err['reason'])) {
            $msg .= ' Reason: ' . $err['reason'];
            if (!empty($err['code'])) $msg .= ' (HTTP ' . $err['code'] . ')';
        }
        wp_send_json_error(array('message' => $msg));
    }
});

// ==================== AUTO-SYNC ON VERSION CHANGE ====================

/**
 * Hooked on `admin_init` priority 20.
 *
 * Responsibilities:
 *   1. One-time cleanup of legacy blocks if the feature is now
 *      disabled (migration from an older build that shipped rules
 *      unconditionally).
 *   2. Automatic re-sync when the plugin version changes, so the
 *      block stays in sync with the current deny list / bot list.
 *      Stores the sync state (or error) for admin visibility.
 *
 * Runs ONLY when the feature is enabled — otherwise it just cleans
 * up and exits.
 */
add_action('admin_init', function() {
    $settings = function_exists('cybersec_get_settings') ? cybersec_get_settings() : array();
    $enabled  = !empty($settings['htaccess_protection_enabled']);

    // One-time migration: remove legacy blocks if the feature was disabled.
    if (!$enabled && !get_option('cybersec_htaccess_legacy_purged')) {
        $htaccess_path = ABSPATH . '.htaccess';
        if (cybersec_fs_exists($htaccess_path)) {
            $content = cybersec_fs_get_contents($htaccess_path);
            if ($content !== '' && strpos($content, CYBERSEC_HTACCESS_BEGIN) !== false) {
                cybersec_htaccess_remove();
            }
        }
        delete_option('cybersec_htaccess_version');
        update_option('cybersec_htaccess_legacy_purged', 1);
    }

    if (!$enabled) return;

    // Version guard — avoid touching .htaccess on every admin page load.
    $stored = get_option('cybersec_htaccess_version', '');
    $current = defined('CYBERPULSE_PRO_VERSION') ? CYBERPULSE_PRO_VERSION : (defined('CYBERSEC_VERSION') ? CYBERSEC_VERSION : '0');

    if ($stored === $current) return;

    $result = cybersec_htaccess_sync(false);

    if ($result) {
        update_option('cybersec_htaccess_version', $current);
        delete_option('cybersec_htaccess_last_error');
    } else {
        update_option('cybersec_htaccess_last_error', array(
            'time' => current_time('mysql'),
            'server_supports' => cybersec_htaccess_server_supports(),
            'htaccess_writable' => wp_is_writable(ABSPATH . '.htaccess'),
            'block_built' => cybersec_htaccess_build_block() !== '',
            'sync_error' => get_transient('cybersec_htaccess_sync_error'),
        ));
    }
}, 20);