<?php
/*
 * Plugin Name: ThreatLens Audit Logger
 * Description: Out-of-band app-layer security audit logging for Wazuh.
 *   Install to: wp-content/mu-plugins/threatlens-audit.php (must-use = auto-loads,
 *   cannot be toggled from the admin UI).
 *   Harden after install:
 *     sudo chattr +i wp-content/mu-plugins/threatlens-audit.php   # immutable
 *     sudo chattr +a /var/log/wordpress/wp_audit.log             # append-only
 */
if (!defined('ABSPATH')) exit;

function tl_audit($event, $extra = array()) {
    $actor = function_exists('wp_get_current_user') ? wp_get_current_user() : null;
    $data = array_merge(array(
        'src'   => 'threatlens_audit',
        'ts'    => gmdate('c'),
        'event' => $event,
        'srcip' => isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '-',
        'actor' => ($actor && $actor->ID) ? $actor->user_login : '-',
        'ua'    => isset($_SERVER['HTTP_USER_AGENT']) ? substr($_SERVER['HTTP_USER_AGENT'], 0, 160) : '-',
    ), $extra);
    @file_put_contents('/var/log/wordpress/wp_audit.log', wp_json_encode($data) . "\n", FILE_APPEND | LOCK_EX);
}

add_action('wp_login',           function($login, $user){ tl_audit('login_success', array('user'=>$login, 'roles'=>implode(',', (array)$user->roles))); }, 10, 2);
add_action('wp_login_failed',    function($u){ tl_audit('login_failed', array('user'=>$u)); });
add_action('user_register',      function($id){ $u=get_userdata($id); tl_audit('user_created', array('new_user'=>$u->user_login, 'email'=>$u->user_email, 'roles'=>implode(',', (array)$u->roles))); });
add_action('set_user_role',      function($id,$role,$old){ $u=get_userdata($id); tl_audit('role_changed', array('target'=>$u->user_login, 'new_role'=>$role, 'old'=>implode(',', (array)$old))); }, 10, 3);
add_action('activated_plugin',   function($p){ tl_audit('plugin_activated', array('plugin'=>$p)); });
add_action('deactivated_plugin', function($p){ tl_audit('plugin_deactivated', array('plugin'=>$p)); });
add_action('switch_theme',       function($n){ tl_audit('theme_switched', array('theme'=>$n)); });
