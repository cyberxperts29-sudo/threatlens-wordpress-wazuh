#!/bin/bash
# Coverage verifier - run on the Wazuh MANAGER after tl-attack-sim.sh.
# Set a boundary first:  sudo sh -c 'wc -l < /var/ossec/logs/alerts/alerts.json > /tmp/tl_before'
AL=/var/ossec/logs/alerts/alerts.json
B=$(cat /tmp/tl_before 2>/dev/null || echo 0)
sudo tail -n +$((B+1)) "$AL" > /tmp/tl_new.json
pass=0; fail=0
chk(){ if grep -q "\"id\":\"$1\"" /tmp/tl_new.json; then printf "  PASS  %-7s %s\n" "$1" "$2"; pass=$((pass+1)); else printf "  FAIL  %-7s %s\n" "$1" "$2"; fail=$((fail+1)); fi; }
echo "===== ThreatLens Detection Coverage ====="
chk 100231 "wp-login brute force"; chk 100251 "app failed login"; chk 100252 "app brute force"; chk 100241 "card testing"; chk 100300 "user enum"; chk 100301 "xmlrpc POST"; chk 100302 "xmlrpc abuse"; chk 100303 "SQLi/LFI"; chk 100210 "DB new user"; chk 100253 "app user created"; chk 100211 "DB admin role"; chk 100254 "app role->admin"; chk 100212 "DB plugin toggle"; chk 100255 "app plugin deactiv"; chk 100257 "app login success"; chk 100320 "WooCommerce API key"; chk 100321 "order tampering"; chk 100220 "webshell drop FIM"; chk 100291 "file attribution"; chk 100270 "webshell execution"; chk 100272 "wp2shell exploit"; chk 100273 "plugin upload"; chk 100280 "wp2shell INCIDENT"; chk 100290 "auditd RCE"; chk 100260 "logger tamper"; chk 100311 "log delete"; chk 100330 "wp-config modified"; chk 100331 "core file modified"; chk 100340 "outdated plugin"; chk 100310 "agent restart"
echo "========================================="
echo "  PASS=$pass  FAIL=$fail  / 30"
