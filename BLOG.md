# Building a Plugin-Free, Tamper-Proof WordPress + WooCommerce Threat Detection Suite on Wazuh — and Testing It Like an Attacker

*How I turned an open-source SIEM into a server-side detection layer for WordPress and WooCommerce: ~31 custom rules across 8 detection layers, a correlated webshell (wp2shell) kill-chain, and a three-round validation (detection → evasion → false-positive) that actually found and fixed real gaps.*

---

> **TL;DR**
> - Deployed a real WooCommerce store on AWS EC2 and monitored it with Wazuh (manager + agent).
> - Built detection **without any third-party WordPress security plugin** — because a plugin can be disabled or deleted by an attacker who already has admin. Everything lives server-side and out-of-band: database audit logs, web server logs, FIM, auditd, and a hardened must-use plugin for app-layer context.
> - ~31 custom rules mapped to **9 MITRE ATT&CK tactics**, including a **correlated wp2shell webshell kill-chain** (exploit → plugin upload → webshell drop → execution → single level-14 incident).
> - Then I attacked my own detections in **three rounds** — detection (30/30), evasion (found 3 real gaps, fixed them), and false-positive (clean). That testing step is the part most tutorials skip, and it's where the real learning happened.
>
> Honest framing up front: the individual techniques here (FIM webshell detection, auditd `execve` monitoring, SCA hardening) are documented by Wazuh itself. What I'm sharing is the **complete, cohesive WordPress + WooCommerce suite** and the **adversarial testing** around it.

---

## Why WordPress, and why "plugin-free"?

WordPress runs a huge share of the web, and WooCommerce turns a big chunk of that into payment-processing e-commerce. That makes it one of the most attacked surfaces on the internet — and in 2026 the attacks got loud: mass webshell campaigns, the `wp2shell` pre-auth RCE chain in WordPress Core, and WooCommerce plugin bugs weaponized to drop PHP backdoors.

The obvious answer is "install a security plugin." But think like an attacker: if the first thing you do after popping an admin account is **disable the security plugin**, then all your monitoring just went dark — and nobody got an alert. A plugin that lives inside the thing it's protecting can be turned off by whoever controls that thing.

So the design rule for this project was simple:

> **Detection must live outside WordPress's reach.** Database-level, web-server-level, and OS-level — places an attacker with WordPress admin cannot quietly switch off.

![EC2 instance running](images/01-ec2-instance-running.png)
*The lab: a single `t3.medium` EC2 instance running the WooCommerce store, with a separate Wazuh manager.*

---

## The lab

- **Target**: WordPress + WooCommerce ("ThreatLens Demo Store") on AWS EC2 (Ubuntu 24.04), Nginx + PHP-FPM + MariaDB, provisioned with a single idempotent `setup.sh`.
- **SIEM**: Wazuh 4.14 (manager, indexer, dashboard) on a separate EC2 instance; Wazuh agent on the WordPress host.

![Setup complete](images/02-setup-complete.png)
*One script stands up the whole store: WooCommerce, Storefront theme, demo products, Nginx vhost.*

![Store frontend](images/03-store-frontend.png)
![WordPress admin dashboard](images/04-wp-admin-dashboard.png)
*A real store with a real admin panel — the thing we're defending.*

![Wazuh endpoints](images/07-wazuh-dashboard.png)
*The agent enrolled and active on the WordPress host.*

---

## Part 1 — Start with what Wazuh gives you for free

Before writing a single custom rule, I wired up and verified the built-in capabilities, because half of good detection engineering is not reinventing what already works:

- **File Integrity Monitoring (FIM)** on `wp-config.php`, `wp-admin`, `wp-includes`, `wp-content/plugins`, `themes`, `uploads`, and `mu-plugins`.
- **Vulnerability Detection** against the host's packages.
- **SCA** for WordPress hardening checks.
- **Web** and **SSHD** log analysis via the default ruleset.

![FIM file added](images/09-fim-file-added-alert.png)
*FIM catching a new file land in `wp-content/uploads` — the raw signal we'll later turn into a webshell rule.*

![Vulnerability detection](images/11-vulnerability-detection.png)
*Built-in vulnerability detection on the host packages.*

![SSH brute force](images/12-ssh-bruteforce-alert.png)
*The internet immediately introduced itself: 467 SSH "non-existent user" attempts on a fresh box (rule 5710).*

![Web 400 errors](images/10-Web_attack.png)
*Built-in web rules flagging repeated 400s from one source (rule 31151).*

A quick but important note: Wazuh's vulnerability detector focuses on **OS packages**. It does **not** track WordPress plugin/theme CVEs — which is exactly the surface that gets mass-exploited. I come back to this gap in Part 6.

---

## Part 2 — The out-of-band app-layer logger (done right)

The database and web layers tell you *what* changed, but not always *who* did it in WordPress terms. For "which WordPress user created this account / changed this role / toggled this plugin — and from which IP," you need an application-layer signal.

A third-party plugin would give that — and could be disabled. So I wrote a tiny **must-use plugin** (`mu-plugins/threatlens-audit.php`). Must-use plugins auto-load and can't be toggled from the admin UI, which is already a meaningful bar higher.

![mu-plugin audit logger](images/17-app-audit-logger.png)
*A ~40-line mu-plugin hooks WordPress actions (`wp_login`, `user_register`, `set_user_role`, `activated_plugin`…) and writes structured JSON.*

Two concerns always get raised about self-built logging, and both are solvable:

1. **"FIM on the log file will flood you with false positives."** True — if you watch the log with FIM. So don't. Wazuh reads the log as a **stream** (logcollector), exactly like an Nginx access log. No per-line "file modified" noise.
2. **"An attacker can just delete the log or the plugin."** Three answers, layered:
   - Every event is **streamed to the manager in real time** — once it's on the manager/indexer, deleting the local file erases nothing.
   - The log is **append-only** (`chattr +a`) and the plugin file is **immutable** (`chattr +i`).
   - FIM watches the plugin file, so **tampering is itself a high-severity alert**.

![App-audit detections](images/18-app-audit-detections.png)
*Rich app-layer alerts: failed login (with username), brute force, new user created, role elevated to administrator — each with the acting user and source IP.*

![Logger tamper detection](images/19-logger-tamper-detection.png)
*Touch the logger and rule 100260 fires: "security audit logger tampered or removed" (T1562.001).*

![Immutability proof](images/20-immutability-proof.png)
*Prevention, not just detection: `www-data` cannot delete the immutable logger — `Operation not permitted`.*

**Defense-in-depth summary:** the app layer is *tamper-evident* rich context; the database/web/OS layers are the *tamper-proof* backstop that keeps working even if the whole application is compromised.

---

## Part 3 — The custom detection suite

With the plumbing in place, I built out detections across layers. A sample of the ~31 rules:

| Rule | Layer | Detects | MITRE |
|---|---|---|---|
| 100210 | DB audit | New WP user inserted directly in DB | T1136.001 |
| 100211 | DB audit | Administrator role granted in DB | T1098 |
| 100212 | DB audit | `active_plugins` modified | T1543 |
| 100220 | FIM | PHP file dropped in uploads (webshell) | T1505.003 |
| 100221 | FIM | New PHP in themes/plugins (webshell) | T1505.003 |
| 100231 | HTTP | wp-login brute force (same source IP) | T1110.001 |
| 100241 | HTTP | WooCommerce checkout flooding (card testing) | T1110.001 |
| 100251/252 | App audit | Failed login → brute force (with username) | T1110.001 |
| 100253 | App audit | New user created (actor + role) | T1136.001 |
| 100254 | App audit | User elevated to administrator | T1098 |
| 100255 | App audit | Plugin deactivated (defense evasion) | T1562.001 |
| 100260 | Integrity | Audit logger tampered/removed | T1562.001 |
| 100270 | HTTP | Webshell execution (PHP in uploads accessed) | T1505.003 |
| 100272 | HTTP | REST batch endpoint POST (wp2shell vector) | T1190 |
| 100273 | HTTP | Admin plugin upload (backdoor install) | T1505.003 |
| 100280 | Correlation | **wp2shell incident** (exploit → execution) | T1190 |
| 100290 | auditd | Web user ran shell/recon command (RCE) | T1059 |
| 100291 | auditd | PHP written to uploads — process + uid attribution | T1505.003 |
| 100300 | HTTP | User enumeration | T1087.001 |
| 100301/302 | HTTP | xmlrpc.php abuse / amplification | T1110.001 |
| 100303 | HTTP | SQLi / LFI payloads | T1190 |
| 100310 | Integrity | Agent stopped/restarted (blind-spot) | T1562.001 |
| 100311 | auditd | Security log tamper attempt | T1070.002 |
| 100320 | DB audit | WooCommerce REST API key created (backdoor) | T1098 |
| 100321 | DB audit | Order status changed directly in DB (tampering) | T1565.001 |
| 100330 | FIM | `wp-config.php` modified (creds at risk) | T1552.001 |
| 100331 | FIM | Core file modified (wp-admin/wp-includes) | T1554 |
| 100340 | Vuln | Outdated/vulnerable plugin detected | T1190 |

Rogue-admin creation is a great example of the out-of-band philosophy: it fires at **two independent layers** — the database audit (100210/100211) *and* the app logger (100253/100254). An attacker would have to evade both.

![DB detections](images/13-db-detections.png)
*Database-layer detections: new user, admin role granted, active_plugins changed — straight from MariaDB's audit log, below WordPress's reach.*

![Rogue admin detection](images/13-rogue-admin-detection.png)
![wp-login brute force](images/15-wp-login-bruteforce.png)
![WooCommerce card testing](images/16-woocommerce-card-testing.png)
*WordPress and WooCommerce-specific detections: privilege escalation, wp-login brute force, and checkout flooding (card testing).*

---

## Part 4 — The headline: a wp2shell webshell kill-chain, correlated into one incident

The 2026 campaigns I wanted to detect follow a consistent shape: exploit a public-facing endpoint → drop a PHP webshell → run OS commands through it. `wp2shell` (CVE-2026-63030, CVE-2026-60137) abuses WordPress REST API batch endpoints; WP-SHELLSTORM and the WooCommerce Wholesale Lead Capture bug drop webshells at scale.

Elastic published a walkthrough of detecting this on their own stack. I wanted the same story on **open-source Wazuh**, stage by stage:

1. **Exploit entry** — `POST /?rest_route=/batch/v1` or `/wp-json/*batch` → rule 100272 (T1190)
2. **Backdoor install** — `POST /wp-admin/update.php?action=upload-plugin` → rule 100273
3. **Webshell drop** — new `.php` in uploads, caught by FIM (100220) *and* attributed to a process/uid by auditd (100291)
4. **Execution** — the shell accessed over HTTP (100270) *and* spawning OS commands as `www-data` (100290)
5. **Incident** — rule 100280 correlates an exploit followed by execution from the same source IP into a single **level-14 incident**

![Webshell kill-chain](images/21-webshell-killchain.png)
*Drop (FIM) + execution (web access) detected end-to-end.*

![wp2shell incident](images/22-wp2shell-incident.png)
*The payoff: a single correlated level-14 "wp2shell INCIDENT" alert instead of scattered signals — that's the difference between noise and a story an analyst can action.*

---

## Part 5 — Catch the shell actually running (auditd)

HTTP tells you someone *requested* a PHP file in uploads. auditd tells you the web server actually **spawned a shell** — the durable, hard-to-evade signal.

> **Why this isn't "just server monitoring."** Generic `execve` auditing alerts on every command on the box — cron, systemd, admin shells — which is pure noise. This rule is scoped to a single user: **`www-data` (uid 33), which is WordPress's own execution identity.** Every line of PHP runs as that user, so when `www-data` spawns a process, *WordPress itself* ran that command — nothing else could have. And legitimate WordPress essentially never shells out to `sh`, `bash`, `nc`, `python`, `wget` or `curl`, so this signal is near-zero false-positive by design.
>
> That makes it the **confirmation layer**. HTTP and FIM tell you something suspicious *arrived* — a request came in, a file dropped. auditd tells you the attack actually **succeeded and is now executing on the OS**. It's the difference between "someone knocked" and "someone is inside running commands."
>
> It's also **attack-vector-independent**. However the RCE got in — a plugin bug, an obfuscated webshell, deserialization, a zero-day — if the attacker wants to *do* anything on the host, they eventually make `www-data` run a command. The layers above can be evaded; this is the chokepoint.
>
> **The honest limit:** an attacker who only wants to steal data or plant a backdoor admin can stay entirely inside PHP (reading the DB with WordPress's own credentials, writing `wp_users`, tampering orders) and never trigger `execve` at all — which is exactly why this rule is *one* layer, not the whole defense. Those in-process attacks land on the **database-audit, FIM, and web-log** rules instead. No single layer is airtight; together they cover each other's blind spots.

![auditd RCE detection](images/23-auditd-rce-detection.png)
*`www-data` running `id`, `whoami`, `uname` — classic post-exploitation recon — caught at the syscall level (rule 100290, T1059).*

And the "who modified this file" question that FIM alone can't answer:

![File-write attribution](images/24-file-write-attribution.png)
*auditd attributes the webshell write to the exact process and uid — and the full command line via proctitle.*

---

## Part 6 — The rest of the surface

- **Web attacks** — user enumeration, xmlrpc.php abuse, SQLi/LFI payloads.
- **Monitoring integrity** — agent stop/restart and log-deletion attempts (the attacker trying to blind you).
- **WooCommerce DB abuse** — a backdoor REST API key, and direct order-status tampering.
- **Core file integrity** — `wp-config.php` (which holds DB creds + secret keys) and core PHP files.
- **Plugin vulnerability detection** — filling Wazuh's blind spot via a scheduled `wp-cli` check that reports outdated plugins into a log Wazuh reads.

![Web attack detection](images/25-web-attack-detection.png)
![Monitoring integrity](images/26-monitoring-integrity.png)
![WooCommerce DB detection](images/27-woocommerce-db-detection.png)
![Core file integrity](images/28-core-file-integrity.png)
![Plugin vuln detection](images/29-plugin-vuln-detection.png)

---

## Part 7 — The part most tutorials skip: testing like an attacker

Here's the uncomfortable truth about detection content online: most of it stops at "I triggered my rule and it fired." That proves almost nothing. A rule can fire on your happy-path test and still be useless in production.

So I ran **three rounds** of validation.

### Round 1 — Detection (true positives)
A single simulation script fired every attack scenario; a verifier produced a PASS/FAIL coverage table. Result: **30/30**.

### Round 2 — Evasion (false negatives)
Then I attacked the detections themselves. This round found **three real gaps**:

- **Alternate webshell extensions** (`.phtml`, `.pht`, `.phar`) slipped past the `\.php` regex — only generic low-severity FIM fired, not the high-severity webshell rule. → **Fixed**: broadened to `php[0-9]?|phtml|phar|pht|phps`.
- **Webshells dropped in `themes/` or `plugins/`** (not `uploads/`) weren't classified as webshells. → **Fixed**: added rule 100221.
- **User enumeration via `rest_route=/wp/v2/users`** fully evaded the rule. → **Fixed**: broadened 100300.

The deepest find came from a simple `.jpg` test that exposed a Wazuh behavior: by default, **new-file creation doesn't alert** unless `alert_new_files` is enabled — so webshell *drops* were only being caught on later modification. Enabling it closed the gap. I also found (and fixed) a rule that was misfiring on FIM events because two rules shared a regex.

### Round 3 — False positives
Finally, benign activity: a legitimate image upload, a few normal checkouts, a couple of typo logins, normal browsing, a successful admin login. Result: **zero high-severity false positives**. Low-level "file added" noise on an image upload is expected and acceptable.

**This round is the real differentiator.** Detection that hasn't been attacked and tuned isn't finished — it's a first draft.

---

## Engineering notes (Wazuh gotchas worth knowing)

- **Built-in rules override custom base rules.** Anchor custom rules as children of the built-in via `<if_sid>` / `<if_group>` (e.g., 31509, 31530, `web`, `syscheck`, `audit`).
- **A `level="0"` base rule is not counted by frequency correlation.** Use level 1–2 for a rule that must stay silent but still feed a frequency rule.
- **Static vs dynamic fields matter.** `url`, `srcip`, `protocol` are *static* and need dedicated tags, not `<field name="url">` (that one crashes the manager with "Field 'url' is static"). JSON fields auto-map (e.g. `user` → `dstuser`).
- **Always validate with `wazuh-analysisd -t` before restarting the manager.** Learned the hard way.
- **`alert_new_files=yes`** is required if you want alerts on file *creation* (webshell drops), not just modification.

---

## An honest word on prior art

I'm not claiming a world-first. Wazuh itself documents [web shell detection](https://wazuh.com/blog/web-shell-attack-detection-with-wazuh/) and, very recently, [PHP2Shell RCE detection](https://wazuh.com/blog/detecting-php2shell-remote-code-execution-with-wazuh/) using the same `execve` auditd technique; there's a Wazuh [WordPress SCA](https://wazuh.com/blog/how-to-perform-wordpress-security-assessment-with-wazuh/) guide; and [Elastic](https://www.elastic.co/security-labs/wp2shell-wordpress-rce-detection-elastic-defend) covered wp2shell on their stack.

What I think is genuinely useful here is the **combination**: a single cohesive WordPress **and WooCommerce** suite, the strict plugin-free/out-of-band design, the correlated wp2shell incident on open-source Wazuh, and — above all — the **adversarial evasion + false-positive testing** that turned a "it fires" demo into something closer to production-grade.

---

## What's next

This detection layer is the first phase of a larger project (**ThreatLens**, an open-source, AI-assisted detection + SOAR build). Next on the roadmap:

- **Active Response** — auto-block attacker IPs on high-confidence rules (now that the rules are tuned, auto-blocking won't DoS the site).
- **SOAR automation (n8n)** — open a TheHive case, post to Slack, trigger response, automatically.

---

## Resources

- **GitHub** (rules, mu-plugin, configs, test harness): *link*
- **Wazuh**: https://wazuh.com
- Questions, improvements, or a rule you'd tune differently? I'd genuinely like the feedback.

*If you build on this, I'd love to hear what you'd change — especially on the evasion side.*
