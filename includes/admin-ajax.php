<?php
/**
 * Admin-only AJAX handlers.
 * Loaded only in wp-admin / admin-ajax / WP-CLI.
 */
if (!defined('ABSPATH')) exit;

add_action('wp_ajax_cybersec_ajax_temp_block', function(){ 
    check_ajax_referer('cybersec_ajax_action','cybersec_ajax_nonce'); 
    if (!current_user_can('manage_options')) { wp_send_json_error(array('message' => 'Access denied')); }
    
    $input = trim(sanitize_text_field(wp_unslash($_POST['subnet'] ?? ''))); 
    $minutes = isset($_POST['minutes']) ? absint(wp_unslash($_POST['minutes'])) : 30; 
    $blocked = 0; 
    $skipped = 0; 
    
    if (!empty($input)) {
        $is_cidr = strpos($input, '/') !== false;

        // Validate as entered: an address, or a well-formed CIDR.
        $valid = $is_cidr ? cybersec_valid_cidr($input) : (bool) filter_var($input, FILTER_VALIDATE_IP);
        $probe = $is_cidr ? (string) strtok($input, '/') : $input;

        if ($valid && filter_var($probe, FILTER_VALIDATE_IP) && !cybersec_is_whitelisted($probe)) {
            if (cybersec_add_temp_block($input, max(1, (int) $minutes) * 60)) {
                $blocked++;
            } else {
                $skipped++;
            }
        } else { 
            $skipped++; 
        }
    } 
    wp_send_json_success(array('blocked'=>$blocked,'skipped'=>$skipped)); 
});

add_action('wp_ajax_cybersec_block_ua', function() {
    check_ajax_referer('cybersec_ajax_action', 'cybersec_ajax_nonce');
    if (!current_user_can('manage_options')) { wp_send_json_error(array('message' => 'Access denied')); }
    $ua = sanitize_text_field(wp_unslash($_POST['user_agent'] ?? ''));
    if (empty($ua)) wp_send_json_error(array('message' => cybersec_translate('Empty User-Agent')));
    $result = cybersec_add_blocked_user_agent($ua);
    if ($result) { wp_send_json_success(array('message' => cybersec_translate('User-Agent added to blacklist.'))); }
    else { wp_send_json_error(array('message' => cybersec_translate('User-Agent already in blacklist.'))); }
});

add_action('wp_ajax_cybersec_unblock_ua', function() {
    check_ajax_referer('cybersec_ajax_action', 'cybersec_ajax_nonce');
    if (!current_user_can('manage_options')) { wp_send_json_error(array('message' => 'Access denied')); }
    $ua = sanitize_text_field(wp_unslash($_POST['user_agent'] ?? ''));
    if (empty($ua)) wp_send_json_error(array('message' => cybersec_translate('Empty User-Agent')));
    $result = cybersec_remove_blocked_user_agent($ua);
    if ($result) { wp_send_json_success(array('message' => cybersec_translate('User-Agent removed from blacklist.'))); }
    else { wp_send_json_error(array('message' => cybersec_translate('User-Agent not found in blacklist.'))); }
});

add_action('wp_ajax_cybersec_ajax_clear', function(){ 
    check_ajax_referer('cybersec_ajax_action','cybersec_ajax_nonce');
    if (!current_user_can('manage_options')) { wp_send_json_error(array('message' => 'Access denied')); }
    $action = sanitize_text_field(wp_unslash($_POST['sub_action'] ?? ''));
    switch ($action) {
        case 'clear_log': 
            $slug = sanitize_text_field(wp_unslash($_POST['slug'] ?? '')); 
            $f = cybersec_get_page_log_file($slug);
            if(cybersec_fs_exists($f)) {
                cybersec_fs_put_contents($f,'');
                delete_transient('cybersec_page_count_' . md5($slug));
                wp_cache_delete('cybersec_daily_stats_' . current_time('Y-m-d'), 'cybersec_stats');
            }
            break;
            
        case 'clear_all_page_logs': 
            // Exactly the page-tracking logs, nothing else. The previous glob
            // over "*.log*" also truncated login-attempts.log, integrity.log
            // and every other file that happened to end with .log.
            foreach (cybersec_page_log_files() as $f) {
                if (cybersec_fs_exists($f)) {
                    cybersec_fs_put_contents($f, '');
                }
            }
            // All per-page counters become stale — drop them in bulk.
            global $wpdb;
            if ($wpdb && $wpdb->options) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Bulk transient cleanup
                $wpdb->query($wpdb->prepare(
                    "DELETE FROM $wpdb->options WHERE option_name LIKE %s",
                    $wpdb->esc_like('_transient_cybersec_page_count_') . '%'
                ));
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Bulk transient cleanup
                $wpdb->query($wpdb->prepare(
                    "DELETE FROM $wpdb->options WHERE option_name LIKE %s",
                    $wpdb->esc_like('_transient_timeout_cybersec_page_count_') . '%'
                ));
            }
            wp_cache_delete('cybersec_daily_stats_' . current_time('Y-m-d'), 'cybersec_stats');
            break;
            
        case 'clear_blocked_log': 
            cybersec_fs_put_contents(CYBERSEC_LOG_DIR . 'blocked-bots-' . current_time('Y-m-d') . '.log', '');
            // Invalidate every counter that depends on the blocked log.
            delete_transient('cybersec_blocked_hour_' . current_time('Y-m-d_H'));
            delete_transient('cybersec_hidden_blocked_' . current_time('Y-m-d'));
            wp_cache_delete('cybersec_daily_stats_' . current_time('Y-m-d'), 'cybersec_stats');
            wp_cache_delete('cybersec_threat_level_' . current_time('Y-m-d_H'), 'cybersec_threat');
            break;
            
        case 'clear_allowed_log': 
            cybersec_fs_put_contents(CYBERSEC_LOG_DIR . 'allowed-bots-' . current_time('Y-m-d') . '.log', '');
            delete_transient('cybersec_hidden_allowed_' . current_time('Y-m-d'));
            wp_cache_delete('cybersec_daily_stats_' . current_time('Y-m-d'), 'cybersec_stats');
            break;
            
        case 'clear_audit_log': 
            cybersec_fs_put_contents(CYBERSEC_LOG_DIR.'audit.log',''); 
            break;
            
        case 'reset_stats': 
            update_option(CYBERSEC_STATS_OPTION, array()); 
            // Repeat offenders are cumulative history: they feed the automatic
            // permaban ladder. A "today" reset must not give an attacker a
            // clean slate. PRO intentionally preserves this option as well.
            update_option(CYBERSEC_BRUTE_OPTION, array());
            cybersec_clear_all_temp_blocks();

            // Only today's logs and legacy main logs are cleared here;
            // historical daily logs are preserved. *.log* also covers
            // leftover .log.1 files from the old rename rotation.
            $today = current_time('Y-m-d');
            $log_files = glob(CYBERSEC_LOG_DIR . '*.log*');
            if (is_array($log_files)) {
                foreach($log_files as $f){ 
                    $bn = basename($f); 
                    
                    // Protected logs — never touch (shared list, not a local copy).
                    if (in_array($bn, cybersec_protected_log_basenames(), true)) {
                        continue;
                    }
                    
                    if (strpos($bn, 'blocked-bots-' . $today) === 0 || 
                        strpos($bn, 'allowed-bots-' . $today) === 0 || 
                        $bn === 'blocked-bots.log' || 
                        $bn === 'allowed-bots.log') {
                        cybersec_fs_put_contents($f, '');
                    }
                }
            }
            
            $t = current_time('Y-m-d');
            delete_transient('cybersec_hidden_blocked_' . $t);
            delete_transient('cybersec_hidden_allowed_' . $t);
            delete_transient('cybersec_blocked_hour_' . current_time('Y-m-d_H'));
            
            cybersec_clear_cache_stats();
            
            wp_send_json_success(array('message' => 'Statistics and logs have been reset'));
            break;
            
        case 'clear_offenders': 
            update_option(CYBERSEC_REPEAT_OPTION, array()); 
            wp_cache_delete('cybersec_top_offenders_20', 'cybersec_offenders');
            wp_cache_delete('cybersec_top_offenders_100', 'cybersec_offenders');
            break;
            
        case 'clear_ua_stats': 
            update_option(CYBERSEC_UA_STATS_OPTION, array(), false);
            delete_option('secwall_ua_stats'); 
            wp_cache_delete('cybersec_ua_stats', 'cybersec_ua');
            break;
            
        case 'clear_brute': 
            update_option(CYBERSEC_BRUTE_OPTION, array()); 
            break;
            
        case 'clear_integrity_log': 
            cybersec_fs_put_contents(CYBERSEC_LOG_DIR . 'integrity.log', ''); 
            break;
            
        case 'reset_hashes': 
            update_option('secwall_file_hashes', array()); 
            break;
            
        case 'clear_all_bot_logs': 
            cybersec_fs_put_contents(CYBERSEC_LOG_DIR . 'blocked-bots-' . current_time('Y-m-d') . '.log', ''); 
            cybersec_fs_put_contents(CYBERSEC_LOG_DIR . 'allowed-bots-' . current_time('Y-m-d') . '.log', '');
            delete_transient('cybersec_hidden_blocked_' . current_time('Y-m-d'));
            delete_transient('cybersec_hidden_allowed_' . current_time('Y-m-d'));
            delete_transient('cybersec_blocked_hour_' . current_time('Y-m-d_H'));
            wp_cache_delete('cybersec_daily_stats_' . current_time('Y-m-d'), 'cybersec_stats');
            wp_cache_delete('cybersec_threat_level_' . current_time('Y-m-d_H'), 'cybersec_threat');
            break;
    }
    wp_send_json_success();
});

add_action('wp_ajax_cybersec_ajax_row_action', function () {
    check_ajax_referer('cybersec_ajax_action', 'cybersec_ajax_nonce');

    if (!current_user_can('manage_options')) {
        wp_send_json_error(array('message' => cybersec_translate('Access denied.')));
    }

    $sub   = isset($_POST['sub_action']) ? sanitize_key(wp_unslash($_POST['sub_action'])) : '';
    $value = isset($_POST['value']) ? sanitize_text_field(wp_unslash($_POST['value'])) : '';

    switch ($sub) {
        case 'unblock_temp':
            if (!filter_var($value, FILTER_VALIDATE_IP)) {
                wp_send_json_error(array('message' => cybersec_translate('Invalid IP')));
            }

            if (cybersec_remove_temp_block($value)) {
                cybersec_increment_stat('unblocked');
            }
            break;

        case 'unblock_brute':
            if (!filter_var($value, FILTER_VALIDATE_IP)) {
                wp_send_json_error(array('message' => cybersec_translate('Invalid IP')));
            }

            $brute = get_option(CYBERSEC_BRUTE_OPTION, array());
            if (isset($brute[$value])) {
                unset($brute[$value]);
                update_option(CYBERSEC_BRUTE_OPTION, $brute);
            }
            break;

        case 'unblock_permanent':
            if ($value === '') {
                wp_send_json_error(array('message' => cybersec_translate('Invalid subnet')));
            }

            cybersec_remove_permanent_blocked_subnet($value);
            break;

        case 'remove_offender':
            if (!filter_var($value, FILTER_VALIDATE_IP)) {
                wp_send_json_error(array('message' => cybersec_translate('Invalid IP')));
            }

            $offenders = get_option(CYBERSEC_REPEAT_OPTION, array());
            if (isset($offenders[$value])) {
                unset($offenders[$value]);
                update_option(CYBERSEC_REPEAT_OPTION, $offenders);
                wp_cache_delete('cybersec_top_offenders_20', 'cybersec_offenders');
                wp_cache_delete('cybersec_top_offenders_' . 20, 'cybersec_offenders');
            }
            break;

        case 'block_offender':
            if (!filter_var($value, FILTER_VALIDATE_IP) || cybersec_is_whitelisted($value)) {
                wp_send_json_error(array('message' => cybersec_translate('Invalid IP')));
            }

            cybersec_add_permanent_blocked_subnet(
                cybersec_get_subnet_24($value),
                cybersec_translate('TOP offender'),
                $value
            );
            break;

        case 'remove_page':
            if ($value === '') {
                wp_send_json_error(array('message' => cybersec_translate('Invalid page')));
            }

            $tracked = get_option(CYBERSEC_PAGES_OPTION, array());
            $key     = array_search($value, $tracked, true);

            if ($key !== false) {
                unset($tracked[$key]);
                update_option(CYBERSEC_PAGES_OPTION, array_values($tracked));
            }
            break;

        case 'wl_remove':
            $index     = absint($value);
            $whitelist = get_option(CYBERSEC_WHITELIST_OPTION, array());

            if (isset($whitelist[$index]) && !cybersec_is_server_ip($whitelist[$index]['value'])) {
                unset($whitelist[$index]);
                update_option(CYBERSEC_WHITELIST_OPTION, array_values($whitelist));
                cybersec_clear_cache_whitelist();
                wp_cache_delete('cybersec_top_offenders_20', 'cybersec_offenders');
            }
            break;

        default:
            wp_send_json_error(array('message' => cybersec_translate('Unknown action')));
    }

    wp_send_json_success(array('message' => cybersec_translate('Done.')));
});

add_action('wp_ajax_nopriv_cybersec_human_verify','cybersec_ajax_human_verify');

add_action('wp_ajax_cybersec_human_verify','cybersec_ajax_human_verify');

add_action('wp_ajax_cybersec_run_security_test', function() { 
    check_ajax_referer('cybersec_ajax_action','cybersec_ajax_nonce'); 
    // The run fires ~20 outbound requests, toggles the test-mode exemption
    // and touches fileperms() on server paths — admin-only.
    if (!current_user_can('manage_options')) {
        wp_send_json_error(array('message' => esc_html(cybersec_translate('Access denied.'))), 403);
    }
    cybersec_test_mode_begin(cybersec_test_mode_candidate_ips(), 300); 
    $results=array(); 
    $site_url=get_site_url(); 
    $args=array('timeout'=>10,'sslverify'=>false,'blocking'=>true);
    
    $args['user-agent']=''; 
    $response=wp_remote_get($site_url.'/?t='.wp_rand(1000,9999),$args); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('Bot protection (no User-Agent)')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $results[]=array('test'=>esc_html(cybersec_translate('Bot protection (no User-Agent)')),'passed'=>in_array($code,array(403,429,503), true),'code'=>$code,'detail'=>in_array($code,array(403,429,503), true)?esc_html(cybersec_translate('Working - bot blocked')):esc_html(cybersec_translate('Not working - bot allowed'))." ({$code})");
    }
    usleep(200000);
    
    $args['user-agent']='Mozilla/5.0'; 
    $response=wp_remote_get($site_url.'/readme.html?t='.wp_rand(1000,9999),$args); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('System file hiding')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $results[]=array('test'=>esc_html(cybersec_translate('System file hiding')),'passed'=>in_array($code,array(403,404), true),'code'=>$code,'detail'=>in_array($code,array(403,404), true)?esc_html(cybersec_translate('Working - access denied')):esc_html(cybersec_translate('Not working - file accessible'))." ({$code})");
    }
    usleep(200000);
    
    $args['user-agent']='curl/7.68.0'; 
    $response=wp_remote_get($site_url.'/?t='.wp_rand(1000,9999),$args); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('Script and tool blocking')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $results[]=array('test'=>esc_html(cybersec_translate('Script and tool blocking')),'passed'=>in_array($code,array(403,429,503), true),'code'=>$code,'detail'=>in_array($code,array(403,429,503), true)?esc_html(cybersec_translate('Working - script blocked')):esc_html(cybersec_translate('Not working - script allowed'))." ({$code})");
    }
    usleep(200000);
    
    $args['user-agent']='Mozilla/5.0'; 
    $response=wp_remote_get($site_url.'/wp-json/wp/v2/users?t='.wp_rand(1000,9999),$args); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('User list protection')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $body=wp_remote_retrieve_body($response);
        $has_users=(strpos($body,'"id":')!==false&&strpos($body,'"name":')!==false);
        $results[]=array('test'=>esc_html(cybersec_translate('User list protection')),'passed'=>!$has_users||$code===403,'code'=>$code,'detail'=>(!$has_users||$code===403)?esc_html(cybersec_translate('Working - list hidden')):esc_html(cybersec_translate('Not working - list accessible')));
    }
    usleep(200000);
    
    $response=wp_remote_get($site_url.'/wp-config.php?t='.wp_rand(1000,9999),$args); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('wp-config.php protection')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $results[]=array('test'=>esc_html(cybersec_translate('wp-config.php protection')),'passed'=>in_array($code,array(403,404), true),'code'=>$code,'detail'=>in_array($code,array(403,404), true)?esc_html(cybersec_translate('Working - access denied')):esc_html(cybersec_translate('Not working - file accessible'))." ({$code})");
    }
    usleep(200000);
    
    $response=wp_remote_get($site_url.'/.env?t='.wp_rand(1000,9999),$args); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('Environment file protection (.env)')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $results[]=array('test'=>esc_html(cybersec_translate('Environment file protection (.env)')),'passed'=>in_array($code,array(403,404), true),'code'=>$code,'detail'=>in_array($code,array(403,404), true)?esc_html(cybersec_translate('Working - access denied')):esc_html(cybersec_translate('Not working - file accessible'))." ({$code})");
    }
    usleep(200000);
    
    $response=wp_remote_get($site_url.'/wp-content/plugins/?t='.wp_rand(1000,9999),$args); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('Plugin directory hiding')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $results[]=array('test'=>esc_html(cybersec_translate('Plugin directory hiding')),'passed'=>in_array($code,array(403,404), true),'code'=>$code,'detail'=>in_array($code,array(403,404), true)?esc_html(cybersec_translate('Working - access denied')):esc_html(cybersec_translate('Not working - directory accessible'))." ({$code})");
    }
    usleep(200000);
    
    $args['user-agent']='GPTBot/1.0'; 
    $response=wp_remote_get($site_url.'/?t='.wp_rand(1000,9999),$args); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('AI scraping protection')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $results[]=array('test'=>esc_html(cybersec_translate('AI scraping protection')),'passed'=>in_array($code,array(403,429,503), true),'code'=>$code,'detail'=>in_array($code,array(403,429,503), true)?esc_html(cybersec_translate('Working - AI bot blocked')):esc_html(cybersec_translate('Not working - AI bot allowed'))." ({$code})");
    }
    usleep(200000);
    
    $args['user-agent']='Mozilla/5.0'; 
    $response=wp_remote_get($site_url.'/wp-includes/?t='.wp_rand(1000,9999),$args); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('wp-includes directory hiding')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $results[]=array('test'=>esc_html(cybersec_translate('wp-includes directory hiding')),'passed'=>in_array($code,array(403,404), true),'code'=>$code,'detail'=>in_array($code,array(403,404), true)?esc_html(cybersec_translate('Working - access denied')):esc_html(cybersec_translate('Not working - directory accessible'))." ({$code})");
    }
    usleep(200000);
    
    // Probe the way a scanner does: connect to the server IP and send that IP
    // in the Host header. The old test sent the domain as Host, so the direct-IP
    // rule never saw an IP host and always reported "open".
    $server_ip = cybersec_get_server_ip();
    $response=wp_remote_get('http://'.$server_ip.'/?t='.wp_rand(1000,9999),array_merge($args,array('headers'=>array('Host'=>$server_ip)))); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('Direct IP access protection')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $results[]=array('test'=>esc_html(cybersec_translate('Direct IP access protection')),'passed'=>$code===403,'code'=>$code,'detail'=>$code===403?esc_html(cybersec_translate('Working - access denied')):esc_html(cybersec_translate('Not working - access open'))." ({$code})");
    }
    usleep(200000);
    
    $response=wp_remote_get($site_url.'/?t='.wp_rand(1000,9999),$args); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('WordPress version hiding')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $body=wp_remote_retrieve_body($response);
        $has_generator=(stripos($body,'meta name="generator"')!==false);
        $results[]=array('test'=>esc_html(cybersec_translate('WordPress version hiding')),'passed'=>!$has_generator,'code'=>wp_remote_retrieve_response_code($response),'detail'=>!$has_generator?esc_html(cybersec_translate('Working - version hidden')):esc_html(cybersec_translate('Not working - version visible')));
    }
    usleep(200000);
    
    $response=wp_remote_get($site_url.'/?t='.wp_rand(1000,9999),array_merge($args,array('httpversion'=>'1.0'))); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('HTTP/1.0 scanner blocking')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $results[]=array('test'=>esc_html(cybersec_translate('HTTP/1.0 scanner blocking')),'passed'=>in_array($code,array(403,429,503), true),'code'=>$code,'detail'=>in_array($code,array(403,429,503), true)?esc_html(cybersec_translate('Working - scanner blocked')):esc_html(cybersec_translate('Not working - request allowed'))." ({$code})");
    }
    usleep(200000);
    
    $args['httpversion']='1.1'; 
    $response=wp_remote_post($site_url.'/xmlrpc.php?t='.wp_rand(1000,9999),array_merge($args,array('body'=>'<?xml version="1.0"?><methodCall><methodName>pingback.ping</methodName></methodCall>'))); 
    if(is_wp_error($response)){
        $results[]=array('test'=>esc_html(cybersec_translate('XML-RPC pingback protection')),'passed'=>false,'code'=>'ERR','detail'=>$response->get_error_message());
    }else{
        $code=wp_remote_retrieve_response_code($response);
        $body=wp_remote_retrieve_body($response);
        // WordPress disables pingback by removing the method; xmlrpc.php then
        // answers 200 with a <fault> instead of 403. Treating that as "open"
        // produced a false negative even though the method is gone.
        $blocked = in_array($code,array(403,404,405), true)
            || stripos($body,'<fault>') !== false
            || stripos($body,'faultCode') !== false
            || stripos($body,'XML-RPC services are disabled') !== false;
        $results[]=array('test'=>esc_html(cybersec_translate('XML-RPC pingback protection')),'passed'=>$blocked,'code'=>$code,'detail'=>$blocked?esc_html(cybersec_translate('Working - access denied')):esc_html(cybersec_translate('Not working - access open'))." ({$code})");
    }
    usleep(200000);
    
    $config_file=ABSPATH.'wp-config.php'; 
    if(file_exists($config_file)){
        $perms=substr(sprintf('%o',fileperms($config_file)),-4);
        $passed=($perms==='0400'||$perms==='0440'||$perms==='0600');
        $results[]=array('test'=>esc_html(cybersec_translate('wp-config.php permissions')),'passed'=>$passed,'code'=>$perms,'detail'=>$passed?esc_html(cybersec_translate('Secure'))." ({$perms})":esc_html(cybersec_translate('Dangerous!'))." ({$perms}) ".esc_html(cybersec_translate('440 recommended')));
    }else{
        $results[]=array('test'=>esc_html(cybersec_translate('wp-config.php permissions')),'passed'=>false,'code'=>'-','detail'=>esc_html(cybersec_translate('File not found')));
    }
    usleep(200000);
    
    $uploads_dir=wp_upload_dir()['basedir']; 
    if(file_exists($uploads_dir)){
        $perms=substr(sprintf('%o',fileperms($uploads_dir)),-4);
        $passed=($perms==='0755'||$perms==='0750');
        $results[]=array('test'=>esc_html(cybersec_translate('/wp-content/uploads/ permissions')),'passed'=>$passed,'code'=>$perms,'detail'=>$passed?esc_html(cybersec_translate('Secure'))." ({$perms})":esc_html(cybersec_translate('Warning'))." ({$perms}) ".esc_html(cybersec_translate('755 recommended')));
    }else{
        $results[]=array('test'=>esc_html(cybersec_translate('/wp-content/uploads/ permissions')),'passed'=>false,'code'=>'-','detail'=>esc_html(cybersec_translate('Directory not found')));
    }
    usleep(200000);
    
    if(file_exists(ABSPATH.'wp-admin')){
        $perms=substr(sprintf('%o',fileperms(ABSPATH.'wp-admin')),-4);
        $passed=($perms==='0755'||$perms==='0750');
        $results[]=array('test'=>esc_html(cybersec_translate('/wp-admin/ permissions')),'passed'=>$passed,'code'=>$perms,'detail'=>$passed?esc_html(cybersec_translate('Secure'))." ({$perms})":esc_html(cybersec_translate('Warning'))." ({$perms}) ".esc_html(cybersec_translate('755 recommended')));
    }else{
        $results[]=array('test'=>esc_html(cybersec_translate('/wp-admin/ permissions')),'passed'=>false,'code'=>'-','detail'=>esc_html(cybersec_translate('Directory not found')));
    }
    usleep(200000);
    
    if(file_exists(ABSPATH.'wp-includes')){
        $perms=substr(sprintf('%o',fileperms(ABSPATH.'wp-includes')),-4);
        $passed=($perms==='0755'||$perms==='0750');
        $results[]=array('test'=>esc_html(cybersec_translate('/wp-includes/ permissions')),'passed'=>$passed,'code'=>$perms,'detail'=>$passed?esc_html(cybersec_translate('Secure'))." ({$perms})":esc_html(cybersec_translate('Warning'))." ({$perms}) ".esc_html(cybersec_translate('755 recommended')));
    }else{
        $results[]=array('test'=>esc_html(cybersec_translate('/wp-includes/ permissions')),'passed'=>false,'code'=>'-','detail'=>esc_html(cybersec_translate('Directory not found')));
    }
    cybersec_test_mode_end(); 
    $passed=count(array_filter($results,function($r){return $r['passed'];})); 
    $total=count($results);
    wp_send_json_success(array('results'=>$results,'passed'=>$passed,'total'=>$total,'grade'=>$passed===$total?'A':($passed>=$total-1?'B':($passed>=$total-3?'C':($passed>=$total-6?'D':'F')))));
});

/**
 * AJAX: sends a direct support message or an optional deactivation feedback
 * note to the CyberPulse Security contact endpoint.
 *
 * Strictly user-initiated: only runs when an administrator clicks Send inside
 * the support modal or the optional deactivation dialog.
 */
add_action('wp_ajax_cybersec_send_feedback', function () {
    check_ajax_referer('cybersec_ajax_action', 'cybersec_ajax_nonce');

    if (!current_user_can('manage_options')) {
        wp_send_json_error(array('message' => cybersec_translate('Access denied.')), 403);
    }

    $kind    = isset($_POST['feedback_kind']) ? sanitize_key(wp_unslash($_POST['feedback_kind'])) : 'support';
    $name    = isset($_POST['name']) ? sanitize_text_field(wp_unslash($_POST['name'])) : '';
    $email   = isset($_POST['email']) ? sanitize_email(wp_unslash($_POST['email'])) : '';
    $subject = isset($_POST['subject']) ? sanitize_text_field(wp_unslash($_POST['subject'])) : '';
    $message = isset($_POST['message']) ? sanitize_textarea_field(wp_unslash($_POST['message'])) : '';
    $reason  = isset($_POST['reason']) ? sanitize_text_field(wp_unslash($_POST['reason'])) : '';
    $include_diag = !empty($_POST['include_diag']);

    $current_user = wp_get_current_user();
    if ($name === '' && $current_user instanceof \WP_User && $current_user->exists()) {
        $name = $current_user->display_name ? $current_user->display_name : $current_user->user_login;
    }

    if ($email === '' || !is_email($email)) {
        if ($kind === 'deactivation') {
            $admin_email = (string) get_option('admin_email');
            $email = is_email($admin_email) ? $admin_email : 'noreply@cyberpulse-security.com';
        } else {
            wp_send_json_error(array('message' => cybersec_translate('Please enter a valid email address.')));
        }
    }

    if ($kind === 'deactivation') {
        $reason_map = array(
            'False positive / blocked legitimate visitors or bots'     => 'Ложное срабатывание / заблокировал посетителей, ботов или мой IP (403)',
            'Conflict with another plugin, theme, or caching'          => 'Конфликт с другим плагином, темой или кэшированием',
            'Missing a feature or difficult to configure'              => 'Не хватает функции или сложно настроить',
            'Temporary deactivation / troubleshooting'                 => 'Временное отключение для проверки / отладки',
            'Switched to another security plugin'                      => 'Переход на другой плагин безопасности',
            'Switched to another security plugin or CyberPulse PRO'    => 'Переход на другой плагин или обновление до CyberPulse PRO',
            'Other'                                                    => 'Другая причина',
            'Not specified'                                            => 'Без указания причины',
        );
        if (isset($reason_map[$reason])) {
            $reason = $reason_map[$reason];
        }

        $source_tag = 'wp-plugin-deactivation';
        $subject    = '[Плагин WordPress • Деактивация] ' . ($reason !== '' ? $reason : 'Без указания причины');
        $body       = "Источник: Плагин CyberPulse FREE (WordPress) — Опрос при деактивации\n"
                    . "Причина деактивации: " . ($reason !== '' ? $reason : 'Не указана') . "\n";
        if ($message !== '') {
            $body .= "\nКомментарий пользователя:\n" . $message . "\n";
        }
    } else {
        if (strlen(trim($message)) < 2) {
            wp_send_json_error(array('message' => cybersec_translate('Please enter a message.')));
        }
        $source_tag = 'wp-plugin-support';
        $subject    = '[Плагин WordPress • Поддержка] ' . ($subject !== '' ? $subject : 'Вопрос из админки плагина');
        $body       = "Источник: Плагин CyberPulse FREE (WordPress) — Окно прямой поддержки\n\n"
                    . $message . "\n";
    }

    if ($include_diag) {
        $body .= "\n--- Техническая диагностика (с согласия пользователя) ---\n";
        $body .= 'Плагин: CyberPulse FREE v' . (defined('CYBERSEC_VERSION') ? CYBERSEC_VERSION : '') . "\n";
        $body .= 'WordPress: ' . get_bloginfo('version') . "\n";
        $body .= 'PHP: ' . PHP_VERSION . "\n";
        $body .= 'Локаль: ' . (function_exists('cybersec_get_locale') ? cybersec_get_locale() : get_locale()) . "\n";
        $body .= 'Сайт: ' . home_url() . "\n";
    }

    $payload = wp_json_encode(array(
        'name'     => $name !== '' ? $name : 'Администратор WordPress',
        'email'    => $email,
        'subject'  => $subject,
        'source'   => $source_tag,
        'message'  => $body,
        'honeypot' => '',
    ));

    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- User-initiated support/feedback submission to the developer's contact API endpoint.
    $response = wp_remote_post('https://cyberpulse-security.com/api/send-message.php', array(
        'timeout' => 8,
        'headers' => array(
            'Content-Type' => 'application/json; charset=utf-8',
            'Origin'       => 'https://cyberpulse-security.com',
            'User-Agent'   => 'CyberPulse Security/' . (defined('CYBERSEC_VERSION') ? CYBERSEC_VERSION : '5.9.2.4'),
        ),
        'body'    => $payload ? $payload : '{}',
    ));

    if (!is_wp_error($response) && (int) wp_remote_retrieve_response_code($response) === 200) {
        wp_send_json_success(array(
            'message' => cybersec_translate('Message sent! We will respond within 24 hours.'),
        ));
    }

    if ($kind === 'deactivation') {
        // Never block or delay plugin deactivation if the network call fails.
        wp_send_json_success(array(
            'message' => cybersec_translate('Thank you for your feedback!'),
        ));
    }

    wp_send_json_error(array(
        'message' => cybersec_translate('Could not send message. Please try again later or use the forum.'),
    ));
});

/**
 * AJAX: exports the current FREE plugin configuration and custom whitelist as JSON.
 */
add_action('wp_ajax_cybersec_export_settings', function () {
    check_ajax_referer('cybersec_ajax_action', 'cybersec_ajax_nonce');

    if (!current_user_can('manage_options')) {
        wp_send_json_error(array('message' => cybersec_translate('Access denied.')), 403);
    }

    $bundle = array(
        'plugin'        => 'cyberpulse',
        'version'       => defined('CYBERSEC_VERSION') ? CYBERSEC_VERSION : '5.9.2.4',
        'exported_at'   => gmdate('c'),
        'settings'      => get_option(CYBERSEC_SETTINGS_OPTION, array()),
        'bot_options'   => get_option(CYBERSEC_BOT_OPTIONS, array()),
        'whitelist'     => get_option(CYBERSEC_WHITELIST_OPTION, array()),
        'tracked_pages' => get_option(CYBERSEC_PAGES_OPTION, array()),
    );

    wp_send_json_success(array(
        'filename' => 'cyberpulse-settings-' . gmdate('Y-m-d') . '.json',
        'payload'  => wp_json_encode($bundle, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
    ));
});

/**
 * AJAX: imports a JSON configuration bundle exported from CyberPulse.
 */
add_action('wp_ajax_cybersec_import_settings', function () {
    check_ajax_referer('cybersec_ajax_action', 'cybersec_ajax_nonce');

    if (!current_user_can('manage_options')) {
        wp_send_json_error(array('message' => cybersec_translate('Access denied.')), 403);
    }

    // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- JSON payload is decoded and validated field by field below.
    $raw = isset($_POST['payload']) ? trim((string) wp_unslash($_POST['payload'])) : '';
    if ($raw === '') {
        wp_send_json_error(array('message' => cybersec_translate('Please select or paste a valid JSON settings file.')));
    }

    $data = json_decode($raw, true);
    if (!is_array($data) || empty($data['settings']) || !is_array($data['settings'])) {
        wp_send_json_error(array('message' => cybersec_translate('Invalid settings file format.')));
    }

    $defaults = cybersec_get_settings();
    $clean_settings = array();
    foreach ($defaults as $k => $default_val) {
        if (array_key_exists($k, $data['settings'])) {
            $val = $data['settings'][$k];
            if (is_int($default_val)) {
                $clean_settings[$k] = (int) $val;
            } else {
                $clean_settings[$k] = is_scalar($val) ? sanitize_textarea_field((string) $val) : $default_val;
            }
        }
    }

    if (!isset($clean_settings['force_secure_cookies']) || !cybersec_site_is_https()) {
        $clean_settings['force_secure_cookies'] = 0;
        $clean_settings['force_https']          = 0;
    }

    $existing = get_option(CYBERSEC_SETTINGS_OPTION, array());
    $existing = is_array($existing) ? $existing : array();
    update_option(CYBERSEC_SETTINGS_OPTION, array_merge($existing, $clean_settings));

    if (!empty($data['bot_options']) && is_array($data['bot_options'])) {
        $bot_defaults = cybersec_get_default_bot_options();
        $clean_bot    = array();
        foreach ($bot_defaults as $bk => $bdef) {
            $clean_bot[$bk] = !empty($data['bot_options'][$bk]) ? 1 : 0;
        }
        update_option(CYBERSEC_BOT_OPTIONS, $clean_bot);
    }

    if (isset($data['whitelist']) && is_array($data['whitelist'])) {
        $clean_wl = array();
        foreach ($data['whitelist'] as $item) {
            if (!is_array($item) || empty($item['type']) || empty($item['value'])) {
                continue;
            }
            $clean_wl[] = array(
                'type'  => sanitize_key((string) $item['type']),
                'value' => sanitize_text_field((string) $item['value']),
                'note'  => isset($item['note']) ? sanitize_text_field((string) $item['note']) : '',
            );
        }
        update_option(CYBERSEC_WHITELIST_OPTION, $clean_wl);
        if (function_exists('cybersec_clear_cache_whitelist')) {
            cybersec_clear_cache_whitelist();
        }
    }

    wp_cache_delete('cybersec_settings', 'cybersec');

    if (function_exists('cybersec_audit_log')) {
        cybersec_audit_log('SETTINGS_IMPORTED', 'Configuration imported from JSON');
    }

    wp_send_json_success(array(
        'message' => cybersec_translate('Settings imported successfully. Reloading...'),
    ));
});

/**
 * AJAX: applies a protection profile without reloading the Settings tab.
 *
 * The profile buttons used to submit their own form and reload the whole admin
 * screen, which made the applied change look like nothing happened (especially
 * when the page came back on the Dashboard tab). The client now posts here and
 * shows a confirmation toast.
 */
add_action('wp_ajax_cyberpulse_apply_profile', function () {
    check_ajax_referer('cybersec_ajax_action', 'cybersec_ajax_nonce');

    if (!current_user_can('manage_options')) {
        wp_send_json_error(array('message' => cybersec_translate('Access denied.')), 403);
    }

    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified above
    $level = isset($_POST['level']) ? sanitize_key(wp_unslash($_POST['level'])) : '';

    $defs = cybersec_profiles_definitions();
    if ($level === '' || !isset($defs[$level])) {
        wp_send_json_error(array('message' => cybersec_translate('Unknown profile.')));
    }

    if (!cybersec_profiles_apply($level)) {
        wp_send_json_error(array('message' => cybersec_translate('The profile could not be applied.')));
    }

    $label = isset($defs[$level]['label']) ? (string) $defs[$level]['label'] : $level;

    $current_settings = cybersec_get_settings();
    $profile_settings = array();
    foreach ($defs[$level]['settings'] as $key => $fallback) {
        $profile_settings[$key] = array_key_exists($key, $current_settings) ? $current_settings[$key] : $fallback;
    }

    $current_bot = cybersec_get_bot_options();
    $profile_bot = array();
    foreach ($defs[$level]['bot'] as $key => $fallback) {
        $profile_bot[$key] = array_key_exists($key, $current_bot) ? $current_bot[$key] : $fallback;
    }

    wp_send_json_success(array(
        'level'           => $level,
        'label'           => $label,
        // translators: %s: profile name
        'message'         => sprintf(cybersec_translate('Profile applied: %s'), $label),
        'summary'         => cybersec_settings_protection_summary(),
        'recommendations' => cybersec_settings_recommendations(),
        // Values the form fields should now display, so the applied profile is
        // visible in the settings cards instead of only in the database.
        'settings'        => $profile_settings,
        'bot_options'     => $profile_bot,
    ));
});
