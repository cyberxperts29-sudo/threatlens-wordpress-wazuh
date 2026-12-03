# ThreatLens — Plugin-Free WordPress + WooCommerce Threat Detection for Wazuh

> 📖 **Full write-up:** https://medium.com/@muhammadahmadabid019/building-a-plugin-free-tamper-proof-wordpress-woocommerce-threat-detection-suite-on-wazuh-and-d349ab18e761


A **server-side, out-of-band** detection suite for WordPress & WooCommerce on
[Wazuh](https://wazuh.com) — ~31 custom rules across 8 layers, a correlated **wp2shell
webshell kill-chain**, and a 3-round validation (detection → evasion → false-positive).

> **Why plugin-free?** The first thing an attacker does after popping admin is disable your
> security plugin — and nobody gets an alert. So every detection here lives where WordPress
> admin can't quietly switch it off: **database audit, web logs, FIM, auditd**, plus a
> hardened must-use plugin (append-only log + immutable file + tamper alert) for app context.

Tested on **Wazuh 4.14**, Ubuntu 24.04, Nginx + PHP-FPM + MariaDB.

## Coverage (9 MITRE ATT&CK tactics)

| Layer | Rule IDs | Detects |
|---|---|---|
| Database (server_audit) | 100210/211/212, 100320/321 | rogue admin, priv-esc, plugin toggle, WooCommerce API-key backdoor, order tampering |
| App audit (mu-plugin) | 100250–257 | who logged in / created a user / changed a role / toggled a plugin (+ source IP) |
| HTTP | 100231, 100240/241, 100300–303 | brute force, card testing, user enum, xmlrpc abuse, SQLi/LFI |
| Webshell kill-chain | 100220/221, 100270/272/273 | drop, execution, REST exploit, plugin upload |
| Correlation | **100280** | wp2shell incident (exploit → execution), level 14 |
| OS / auditd | 100290/291 | web-shell RCE, file-write attribution |
| Integrity | 100260, 100310/311, 100330/331 | logger tamper, agent restart, log delete, wp-config, core files |
| Vulnerability | 100340 | outdated/vulnerable plugins (Wazuh's WP blind spot) |

## Repo layout
```
rules/local_rules.xml            all ~31 custom rules      -> MANAGER: /var/ossec/etc/rules/
agent/ossec.conf.snippet         localfiles + FIM blocks   -> AGENT:   inside <ossec_config>
agent/local_internal_options.conf  enable command localfile -> AGENT
wordpress/mu-plugins/threatlens-audit.php  app-layer logger -> WP: wp-content/mu-plugins/
mariadb/99-audit.cnf             server_audit config       -> WP: /etc/mysql/mariadb.conf.d/
auditd/threatlens-wp.rules       auditd rules              -> WP: /etc/audit/rules.d/
scripts/setup.sh                 lab provisioner (WordPress + WooCommerce)
scripts/tl-plugin-check.sh       plugin-vuln check (cron)
scripts/tl-attack-sim.sh         fires every detection
scripts/tl-verify.sh             PASS/FAIL coverage table
testing/TESTING.md               3-round methodology + results
```

## Quick start
1. **WordPress host** — provision the lab, then install the sensors:
   ```bash
   bash scripts/setup.sh
   sudo cp wordpress/mu-plugins/threatlens-audit.php /var/www/wordpress/wp-content/mu-plugins/
   sudo mkdir -p /var/log/wordpress && sudo chown www-data:www-data /var/log/wordpress
   sudo cp mariadb/99-audit.cnf /etc/mysql/mariadb.conf.d/ && sudo systemctl restart mariadb
   sudo cp auditd/threatlens-wp.rules /etc/audit/rules.d/ && sudo augenrules --load
   cat agent/local_internal_options.conf | sudo tee -a /var/ossec/etc/local_internal_options.conf
   # merge agent/ossec.conf.snippet into the agent's /var/ossec/etc/ossec.conf, then:
   sudo systemctl restart wazuh-agent
   # harden the logger:
   sudo chattr +i /var/www/wordpress/wp-content/mu-plugins/threatlens-audit.php
   sudo chattr +a /var/log/wordpress/wp_audit.log
   echo '0 * * * * root /usr/local/bin/tl-plugin-check.sh' | sudo tee /etc/cron.d/tl-plugin-check
   ```
2. **Wazuh manager** — add the rules and validate **before** restart:
   ```bash
   sudo cp rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml
   sudo /var/ossec/bin/wazuh-analysisd -t    # must be clean
   sudo systemctl restart wazuh-manager
   ```
3. **Validate** — see [testing/TESTING.md](testing/TESTING.md).

## Honest note
This builds on Wazuh's own [web-shell](https://wazuh.com/blog/web-shell-attack-detection-with-wazuh/)
and [PHP2Shell](https://wazuh.com/blog/detecting-php2shell-remote-code-execution-with-wazuh/)
guidance. What's new here is the complete **WordPress + WooCommerce** suite, the correlated
wp2shell incident, and the adversarial evasion/false-positive testing.

Feedback and PRs welcome — especially rules you'd tune differently.

## License
MIT — see [LICENSE](LICENSE).
