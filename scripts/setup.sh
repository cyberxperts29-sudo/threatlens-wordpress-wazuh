#!/bin/bash
# ThreatLens lab provisioner - stands up WordPress + WooCommerce on Ubuntu (Nginx + PHP-FPM + MariaDB).
# Idempotent: safe to re-run. Run as a sudo-capable user on a fresh Ubuntu host.
set -e
WP_PATH="/var/www/wordpress"
DB_NAME="wordpress"; DB_USER="wpuser"; DB_PASS="wppass"
WP_URL="http://$(curl -s ifconfig.me || echo localhost)"
run_wp(){ sudo -u www-data HOME=/tmp wp --path="${WP_PATH}" "$@"; }

echo "==> packages"
sudo apt-get update -qq
sudo apt-get install -y nginx mariadb-server php-fpm php-mysql php-curl php-xml php-gd php-mbstring php-zip curl unzip

echo "==> wp-cli"
if ! command -v wp >/dev/null; then
  curl -sO https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar
  chmod +x wp-cli.phar; sudo mv wp-cli.phar /usr/local/bin/wp
fi

echo "==> database"
sudo mysql -e "CREATE DATABASE IF NOT EXISTS ${DB_NAME};"
sudo mysql -e "CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';"
sudo mysql -e "GRANT ALL ON ${DB_NAME}.* TO '${DB_USER}'@'localhost'; FLUSH PRIVILEGES;"

echo "==> WordPress core"
sudo mkdir -p "${WP_PATH}"; sudo chown -R www-data:www-data "${WP_PATH}"
run_wp core is-installed 2>/dev/null || {
  run_wp core download
  run_wp config create --dbname="${DB_NAME}" --dbuser="${DB_USER}" --dbpass="${DB_PASS}"
  run_wp core install --url="${WP_URL}" --title="ThreatLens Demo Store" --admin_user=admin --admin_password='Admin#12345' --admin_email=admin@example.com
}
run_wp rewrite structure '/%postname%/'

echo "==> WooCommerce + Storefront + demo data"
run_wp plugin is-installed woocommerce || run_wp plugin install woocommerce --activate
run_wp theme install storefront --activate
run_wp wc tool run install_pages --user=admin 2>/dev/null || true

echo "==> Nginx vhost (logs to wordpress_access.log for Wazuh)"
sudo tee /etc/nginx/sites-available/wordpress >/dev/null <<NGINX
server {
    listen 80 default_server;
    root ${WP_PATH};
    index index.php;
    access_log /var/log/nginx/wordpress_access.log;
    location / { try_files \$uri \$uri/ /index.php?\$args; }
    location ~ \.php\$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php-fpm.sock;
    }
}
NGINX
sudo ln -sf /etc/nginx/sites-available/wordpress /etc/nginx/sites-enabled/wordpress
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl reload nginx
sudo chown -R www-data:www-data "${WP_PATH}"
echo "DONE -> Store: ${WP_URL}   Admin: ${WP_URL}/wp-admin"
