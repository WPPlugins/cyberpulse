<?php
/**
 * CyberPulse — saving the settings form without a page reload.
 *
 * WHY
 * ---
 * The settings screen is a plain POST form. Saving reloads the page: the browser
 * jumps to the top, the reading position is lost, and on a screen with 19 cards
 * that is the most noticeable thing about the panel.
 *
 * HOW
 * ---
 * The endpoint does NOT re-implement the sanitiser. It re-dispatches to the same
 * request the form would make, by setting the fields the existing handler checks
 * and letting it run. One copy of the saving logic, both callers.
 *
 * The alternative — extracting 180 lines into a shared function — was tried and
 * abandoned: the block is interleaved with `return` statements, tab switching and
 * two redirect paths, and a mechanical extraction broke the file. Reusing the
 * handler as-is is smaller and cannot drift.
 *
 * @package CyberPulse
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Runs the existing settings handler against the posted fields.
 *
 * The handler is a block inside cybersec_admin_page(), interleaved with `return`
 * statements and tab switching. Extracting it mechanically was tried and broke the
 * file; duplicating its 180 lines of sanitisation would guarantee drift.
 *
 * So the page function is invoked and its OUTPUT discarded. The handler runs
 * exactly as it does on a normal submit — same sanitising, same writes, same
 * .htaccess sync — and the rendered HTML is thrown away because the AJAX caller
 * redraws from the JSON payload instead.
 *
 * Caveats this handles:
 *   - the handler may `return` early (language change): the output is then short,
 *     which is fine — the writes have already happened;
 *   - `$_POST` must look like a real submit, so the button and nonce fields are
 *     supplied when the caller did not send them.
 *
 * @return array{ok:bool,message:string,reload_url:string}
 */
function cybersec_ajax_apply_settings_post() {
    if (!function_exists('cybersec_admin_page')) {
        return array(
            'ok'         => false,
            'message'    => cybersec_translate('Settings could not be saved.'),
            'reload_url' => '',
        );
    }

    /*
     * The handler checks `$_POST['cybersec_save_settings']` and the nonce. The JS
     * sends every form field, so the button is usually present — but a caller that
     * posts a subset would otherwise silently do nothing, which is worse than a
     * clear failure.
     *
     * The nonce has already been verified by check_ajax_referer() in the caller
     * before this function runs, which is what the suppression records.
     */
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- check_ajax_referer() verified the nonce before this point.
    if (!isset($_POST['cybersec_save_settings'])) {
        $_POST['cybersec_save_settings'] = 'Save Settings';
    }

    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- check_ajax_referer() verified the nonce before this point.
    if (!isset($_POST['cybersec_nonce'])) {
        $_POST['cybersec_nonce'] = wp_create_nonce('cybersec_action');
    }

    $before_lang = (string) (cybersec_get_settings()['cybersec_language'] ?? 'auto');

    // The page renders the whole admin screen; none of it is wanted here.
    ob_start();
    try {
        cybersec_admin_page();
    } catch (\Throwable $e) {
        ob_end_clean();

        return array(
            'ok'         => false,
            'message'    => cybersec_translate('Settings could not be saved.'),
            'reload_url' => '',
        );
    }
    ob_end_clean();

    unset($GLOBALS['cybersec_settings_cache']);
    wp_cache_delete('cybersec_settings', 'cybersec');

    $after_lang = (string) (cybersec_get_settings()['cybersec_language'] ?? 'auto');

    $reload = '';
    if ($before_lang !== $after_lang) {
        // Every string on the page is already rendered in the old language, so a
        // reload is the honest way to show the new one.
        $reload = admin_url('admin.php?page=cyber-security&cybersec_tab=settings');
    }

    return array(
        'ok'         => true,
        'message'    => cybersec_translate('Settings saved.'),
        'reload_url' => $reload,
    );
}

/**
 * AJAX: saves the settings form and returns what the panel needs to redraw.
 *
 * The caller posts only the fields that changed plus the form's hidden inputs, so
 * the handler sees exactly what a full submit would have sent.
 *
 * @return void
 */
function cybersec_ajax_save_settings() {
    check_ajax_referer('cybersec_ajax_action', 'cybersec_ajax_nonce');

    if (!current_user_can('manage_options')) {
        wp_send_json_error(array('message' => 'Access denied'));
    }

    if (!function_exists('cybersec_ajax_apply_settings_post')) {
        wp_send_json_error(array(
            'message' => cybersec_translate('Settings could not be saved.'),
        ));
    }

    $result = cybersec_ajax_apply_settings_post();

    if (empty($result['ok'])) {
        wp_send_json_error(array('message' => $result['message']));
    }

    $payload = array(
        'message' => $result['message'],
        'reload'  => false,
        'score'   => null,
        'level'   => '',
        'headers' => array(),
    );

    if (function_exists('cybersec_get_security_score')) {
        $score = cybersec_get_security_score();
        if (is_array($score) && isset($score['score'])) {
            $letter = '';
            if (isset($score['grade']['letter'])) {
                $letter = (string) $score['grade']['letter'];
            } elseif (isset($score['grade']['grade'])) {
                $letter = (string) $score['grade']['grade'];
            }
            $payload['score'] = array(
                'score'  => (int) $score['score'],
                'letter' => $letter,
                'label'  => isset($score['grade']['label']) ? (string) $score['grade']['label'] : '',
                'color'  => isset($score['grade']['color']) ? (string) $score['grade']['color'] : '',
            );
        }
    }

    $settings = cybersec_get_settings();
    foreach (array(
        'enable_nosniff_header',
        'enable_referrer_policy',
        'enable_permissions_policy',
        'enable_hsts_header',
        'enable_xss_protection_header',
        'enable_csp_headers',
    ) as $key) {
        $payload['headers'][$key] = !empty($settings[$key]);
    }

    /*
     * A language change needs a reload: every string on the page is already
     * rendered in the old language, and swapping them in place would be a second
     * rendering path to keep correct. The handler already does exactly this for a
     * POST, so the endpoint reports it and the JS follows the same URL.
     */
    if (!empty($result['reload_url'])) {
        $payload['reload'] = true;
        $payload['reload_url'] = $result['reload_url'];
    }

    wp_send_json_success($payload);
}
add_action('wp_ajax_cyberpulse_save_settings', 'cybersec_ajax_save_settings');
