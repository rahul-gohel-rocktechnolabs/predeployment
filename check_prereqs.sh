#!/usr/bin/env bash
# Read-only check: shows which development tools are installed and their versions.
# Usage: bash scripts/check_prereqs.sh

PROJECT_DIR="${PROJECT_DIR:-/var/www/html/magento-ai-review}"

ok=0; missing=0
good() { printf '  \033[32m✅\033[0m %-24s %s\n' "$1" "$2"; ok=$((ok+1)); }
bad()  { printf '  \033[31m❌\033[0m %-24s not installed\n' "$1"; missing=$((missing+1)); }
check() {  # check "<label>" "<command>" "<version command>"
  if command -v "$2" >/dev/null 2>&1; then good "$1" "$(eval "$3" 2>&1 | head -n1)"; else bad "$1"; fi
}
check_pkg() {  # check_pkg "<label>" "<apt package>"
  if dpkg -s "$2" >/dev/null 2>&1; then good "$1" "$(dpkg-query -W -f='${Version}' "$2")"; else bad "$1"; fi
}

echo "OS: $(lsb_release -ds 2>/dev/null || grep PRETTY_NAME /etc/os-release | cut -d= -f2)"

echo; echo "== Base tools =="
check "git"            git     "git --version"
check "curl"           curl    "curl --version"
check "wget"           wget    "wget --version"
check "gpg"            gpg     "gpg --version"
check "make"           make    "make --version"
check "gcc"            gcc     "gcc --version"
check "unzip"          unzip   "unzip -v"
check "jq"             jq      "jq --version"
check "setfacl (acl)"  setfacl "setfacl --version"

echo; echo "== Python =="
check "python3"        python3 "python3 --version"
check "pip3"           pip3    "pip3 --version"
check_pkg "python3-venv" python3-venv

echo; echo "== Node.js (system-wide) =="
check "node"           node     'echo "$(node --version)  ($(command -v node))"'
check "npm"            npm      'echo "$(npm --version)  ($(command -v npm))"'
check "pnpm"           pnpm     'echo "$(pnpm --version)  ($(command -v pnpm))"'
[ -d "$HOME/.nvm" ] && echo "     ⚠️  ~/.nvm exists: a per-user Node may shadow the system one in your shell"

echo; echo "== Database =="
check "psql (client)"  psql "psql --version"
check_pkg "postgresql-17 server" postgresql-17
printf '     service: %s\n' "$(systemctl is-active postgresql 2>/dev/null)"

echo; echo "== PHP =="
for v in 8.1 8.2 8.3 8.4; do
  if command -v "php$v" >/dev/null 2>&1; then
    good "php$v" "$("php$v" -r 'echo PHP_VERSION;')"
    miss=""
    mods="$("php$v" -m 2>/dev/null)"
    for ext in "Zend OPcache" gd curl mysqli pdo_mysql soap intl bcmath sockets mbstring dom xml xsl zip; do
      printf '%s\n' "$mods" | grep -qix "$ext" || miss="$miss [$ext]"
    done
    [ -n "$miss" ] && echo "     missing extensions:$miss" || echo "     all required extensions present"
    check_pkg "  php$v-fpm" "php$v-fpm"
  else
    bad "php$v"
  fi
done
check "php (default)"  php      "php -r 'echo PHP_VERSION;'"
check "composer"       composer "composer --version 2>/dev/null"

echo; echo "== Dev helpers =="
check "mkcert"           mkcert "mkcert -version"
check "GitHub CLI (opt)" gh     "gh --version"
check "Cursor"           cursor "cursor --version"

echo; echo "== Project folder =="
if [ -d "$PROJECT_DIR" ]; then
  good "$PROJECT_DIR" "$(stat -c '%U:%G %a' "$PROJECT_DIR")"
  [ -w "$PROJECT_DIR" ] || echo "     ⚠️  not writable by $USER"
else
  bad "$PROJECT_DIR"
fi

echo; echo "Summary: $ok found, $missing missing."
