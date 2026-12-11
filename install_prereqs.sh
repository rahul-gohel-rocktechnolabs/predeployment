#!/usr/bin/env bash
# Installs the development toolchain on Ubuntu 22.04 (jammy). Safe to re-run:
# steps are skipped when the tool is already present.
# Usage: bash scripts/install_prereqs.sh            (asks for sudo password)
#        SKIP_OPTIONAL=1 bash scripts/install_prereqs.sh   (skip GitHub CLI)
set -euo pipefail

NODE_MAJOR=24
PG_MAJOR=17
PHP_VERSIONS="8.1 8.2 8.3 8.4"
PHP_DEFAULT=8.3
# Codebase location (owned by you, group www-data so a web server can read it later).
PROJECT_DIR="${PROJECT_DIR:-/var/www/html/magento-ai-review}"
# Extension packages installed for every PHP version.
# Note: "sockets" comes with phpX-common; pdo-mysql/mysqli come with phpX-mysql; dom comes with phpX-xml.
PHP_EXTS="common opcache cli gd curl mysql soap intl bcmath mbstring xml xsl zip fpm"

have() { command -v "$1" >/dev/null 2>&1; }
step() { printf '\n\033[1;34m==> %s\033[0m\n' "$1"; }

step "1. Base tools"
sudo apt-get update
sudo apt-get install -y git curl wget gnupg ca-certificates lsb-release \
  build-essential unzip jq software-properties-common apt-transport-https acl

step "2. Python extras (python3 already present)"
sudo apt-get install -y python3-pip python3-venv

step "3. Node.js ${NODE_MAJOR} LTS system-wide (NodeSource apt repo -> /usr/bin) + pnpm (-> /usr/local/bin)"
if ! have node || [ "$(node -p 'process.versions.node.split(".")[0]')" != "$NODE_MAJOR" ]; then
  sudo install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
    | sudo gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main" \
    | sudo tee /etc/apt/sources.list.d/nodesource.list >/dev/null
  sudo apt-get update
  sudo apt-get install -y nodejs
fi
if ! have pnpm; then
  sudo npm install -g --prefix /usr/local pnpm@10
fi

step "4. PostgreSQL ${PG_MAJOR} (official PGDG repo)"
if ! dpkg -s "postgresql-${PG_MAJOR}" >/dev/null 2>&1; then
  sudo install -d /usr/share/postgresql-common/pgdg
  sudo curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc \
    https://www.postgresql.org/media/keys/ACCC4CF8.asc
  echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt $(lsb_release -cs)-pgdg main" \
    | sudo tee /etc/apt/sources.list.d/pgdg.list >/dev/null
  sudo apt-get update
  sudo apt-get install -y "postgresql-${PG_MAJOR}" "postgresql-client-${PG_MAJOR}"
fi
sudo systemctl enable --now postgresql

step "5. PHP ${PHP_VERSIONS} (ondrej PPA)"
if ! ls /etc/apt/sources.list.d/ 2>/dev/null | grep -q ondrej; then
  sudo add-apt-repository -y ppa:ondrej/php
fi
sudo apt-get update
pkgs=""
for v in $PHP_VERSIONS; do
  for e in $PHP_EXTS; do pkgs="$pkgs php${v}-${e}"; done
done
# shellcheck disable=SC2086
sudo apt-get install -y $pkgs
sudo update-alternatives --set php "/usr/bin/php${PHP_DEFAULT}"
# The fpm services are not needed for this project; stop them to free memory (re-enable any time).
for v in $PHP_VERSIONS; do
  sudo systemctl disable --now "php${v}-fpm" >/dev/null 2>&1 || true
done

step "6. Composer 2"
if ! have composer; then
  EXPECTED="$(curl -fsSL https://composer.github.io/installer.sig)"
  php -r "copy('https://getcomposer.org/installer', '/tmp/composer-setup.php');"
  ACTUAL="$(php -r "echo hash_file('sha384', '/tmp/composer-setup.php');")"
  if [ "$EXPECTED" != "$ACTUAL" ]; then echo "Composer installer checksum mismatch"; rm -f /tmp/composer-setup.php; exit 1; fi
  sudo php /tmp/composer-setup.php --install-dir=/usr/local/bin --filename=composer
  rm -f /tmp/composer-setup.php
fi

step "7. mkcert (local HTTPS)"
have mkcert || sudo apt-get install -y mkcert libnss3-tools
mkcert -install || true

if [ "${SKIP_OPTIONAL:-0}" != "1" ]; then
  step "8. GitHub CLI (optional)"
  if ! have gh; then
    sudo curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
      -o /usr/share/keyrings/githubcli-archive-keyring.gpg
    sudo chmod go+r /usr/share/keyrings/githubcli-archive-keyring.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
      | sudo tee /etc/apt/sources.list.d/github-cli.list >/dev/null
    sudo apt-get update
    sudo apt-get install -y gh
  fi
fi

step "9. Project folder ${PROJECT_DIR}"
sudo mkdir -p "$PROJECT_DIR"
sudo chown "$USER":www-data "$PROJECT_DIR"
sudo chmod 2775 "$PROJECT_DIR"   # setgid: new files keep group www-data
ls -ld "$PROJECT_DIR"

step "Done"
echo "Next: bash scripts/check_prereqs.sh"
echo "Switch PHP version any time with: sudo update-alternatives --config php"
