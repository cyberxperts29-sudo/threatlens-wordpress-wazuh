#!/bin/bash
# ThreatLens attack simulation - fires every detection scenario (run on the WordPress host).
WP=/var/www/wordpress
wpc(){ sudo -u www-data HOME=/tmp wp --path=$WP "$@" 2>/dev/null; }
echo "[1] brute force";        for i in $(seq 1 10); do curl -s -X POST "http://localhost/wp-login.php" --data "log=admin&pwd=bad$i" -o /dev/null; done
echo "[2] card testing";       for i in $(seq 1 15); do curl -s -X POST "http://localhost/?wc-ajax=checkout" -o /dev/null; done
echo "[3] user enum";          curl -s "http://localhost/?author=1" -o /dev/null; curl -s "http://localhost/wp-json/wp/v2/users" -o /dev/null
echo "[4] xmlrpc";             for i in $(seq 1 12); do curl -s -X POST "http://localhost/xmlrpc.php" -o /dev/null; done
echo "[5] SQLi/LFI";           curl -s "http://localhost/?id=1'union/**/select/**/1,2" -o /dev/null; curl -s "http://localhost/?q=../../../../etc/passwd" -o /dev/null
echo "[6] webshell drop+exec"; echo '<?php echo "sim"; ?>' | sudo tee $WP/wp-content/uploads/tl-sim-shell.php >/dev/null; sudo chown www-data:www-data $WP/wp-content/uploads/tl-sim-shell.php; sleep 2; sudo sh -c "echo '// m' >> $WP/wp-content/uploads/tl-sim-shell.php"; sleep 2; curl -s "http://localhost/wp-content/uploads/tl-sim-shell.php" -o /dev/null
echo "[7] wp2shell chain";     curl -s -X POST "http://localhost/?rest_route=/batch/v1" -o /dev/null; sleep 2; curl -s -X POST "http://localhost/wp-admin/update.php?action=upload-plugin" -o /dev/null; sleep 2; curl -s "http://localhost/wp-content/uploads/tl-sim-shell.php" -o /dev/null
echo "[8] auditd RCE";         sudo -u www-data HOME=/tmp sh -c 'id; whoami; uname -a' >/dev/null 2>&1; sleep 3
echo "[9] rogue user+privesc"; wpc user delete tl_sim --yes; wpc user create tl_sim tlsim@test.local --role=subscriber --user_pass='Xtemp123!'; sleep 1; wpc user set-role tl_sim administrator; sleep 2
echo "[10] plugin toggle";     wpc plugin activate classic-editor; sleep 1; wpc plugin deactivate classic-editor; sleep 2
echo "[11] login success";     wpc eval 'do_action("wp_login","admin",get_userdata(1));'
echo "[12] WooCommerce DB";    sudo mysql wordpress -e "INSERT INTO wp_woocommerce_api_keys (user_id,description,permissions,consumer_key,consumer_secret,truncated_key,last_access) VALUES (1,'sim','read_write','ck_s','cs_s','sim',NOW());" 2>/dev/null; sudo mysql wordpress -e "UPDATE wp_posts SET post_status='wc-completed' WHERE ID=9999;" 2>/dev/null
echo "[13] logger tamper";     sudo sh -c "echo '// t' >> $WP/wp-content/mu-plugins/threatlens-audit.php"
echo "[14] log delete";        sudo -u www-data HOME=/tmp rm -f /var/log/wordpress/wp_audit.log 2>/dev/null; sleep 3
echo "[15] wp-config modify";  sudo sh -c "echo '// s' >> $WP/wp-config.php"
echo "[16] core file modify";  sudo sh -c "echo '// s' >> $WP/wp-includes/tl-backdoor.php"
echo "[17] outdated plugin";   echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) TL_PLUGIN_OUTDATED name=akismet installed=1.0 available=5.0" | sudo tee -a /var/log/wordpress/plugin-updates.log >/dev/null
echo "[*] flush 15s..."; sleep 15
echo "[18] agent restart";     sudo systemctl restart wazuh-agent
echo "done. Run tl-verify.sh on the MANAGER after ~20s."
