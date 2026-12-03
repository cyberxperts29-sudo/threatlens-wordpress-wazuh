#!/bin/bash
# Reports outdated/vulnerable WordPress plugins into a log Wazuh reads.
# Run via cron on the WordPress host:  0 * * * * root /usr/local/bin/tl-plugin-check.sh
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH
LOG=/var/log/wordpress/plugin-updates.log
runuser -u www-data -- env HOME=/tmp wp --path=/var/www/wordpress plugin list \
  --update=available --fields=name,version,update_version --format=csv 2>/dev/null \
  | tail -n +2 | while IFS=, read -r name ver upd; do
    [ -n "$name" ] && echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) TL_PLUGIN_OUTDATED name=$name installed=$ver available=$upd" >> "$LOG"
  done
