# ThreatLens - Detection Validation (3 rounds)

Detection that has never been attacked isn't finished - it's a first draft. Every rule in
this suite was validated in three rounds. The first two scripts live in `../scripts/`.

## Round 1 - Detection (true positives)
1. Manager: `sudo sh -c 'wc -l < /var/ossec/logs/alerts/alerts.json > /tmp/tl_before'`
2. WordPress host: `bash scripts/tl-attack-sim.sh`
3. Manager (after ~20s): `bash scripts/tl-verify.sh`

**Result: 30/30 PASS.**

## Round 2 - Evasion (false negatives) - found & fixed 3 real gaps
| Evasion tried | Before | Fix |
|---|---|---|
| `.phtml` / `.pht` / `.phar` webshell in uploads | only generic FIM (L7) | regex broadened to `php[0-9]?\|phtml\|phar\|pht\|phps` |
| webshell `.php` in `themes/` or `plugins/` | not classified as webshell | added rule 100221 |
| user enum via `rest_route=/wp/v2/users` | fully evaded | broadened rule 100300 |

Deeper finds while testing:
- **`alert_new_files=yes`** is required or webshell *drops* (new files) never alert - only modifications do.
- A web-exec rule (100270) was misfiring on FIM events because two rules shared a regex;
  fixed by anchoring 100270 to the HTTP-method prefix (`"GET/POST ...`).

## Round 3 - False positives
Benign activity (image upload, a few checkouts, typo logins, normal browsing, a real admin
login) produced **zero high-severity false positives**. A low-level "file added" on an image
upload is expected and acceptable.

## Wazuh gotchas learned
- Built-in rules override custom base rules - anchor via `<if_sid>` / `<if_group>`.
- A `level="0"` base rule is **not** counted by frequency correlation - use level 1-2.
- Static fields (`url`, `srcip`, `protocol`) need dedicated tags, not `<field name="url">`.
- Always `sudo /var/ossec/bin/wazuh-analysisd -t` before restarting the manager.
