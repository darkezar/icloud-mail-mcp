#!/usr/bin/env bash
# Установка или обновление службы icloud-mail-mcp. Запускать от root из корня репозитория:
#   sudo ./deploy/install.sh
# Что делает: ставит python3.12-venv (если нет), кладёт код в /opt/icloud-mail-mcp/app,
# создаёт venv с зависимостями строго по хешам из requirements.lock, пишет
# /etc/icloud-mail-mcp/config.env (если его ещё нет), ставит и включает службу.
# Секреты задаются отдельно: sudo ./deploy/set-secrets.sh
set -euo pipefail
umask 022

[[ $EUID -eq 0 ]] || { echo "Запустите от root: sudo $0" >&2; exit 1; }
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd / # не тянуть модули из текущего каталога в процессы root
APP=/opt/icloud-mail-mcp
ETC=/etc/icloud-mail-mcp

if ! python3 -I -c 'import ensurepip' 2>/dev/null; then
  echo "== Ставлю python3.12-venv (нужен для виртуального окружения)"
  apt-get install -y python3.12-venv
fi

echo "== Код: $APP/app (снимок закоммиченного HEAD, без рабочих файлов)"
rm -rf "$APP/app.new"
mkdir -p "$APP/app.new"
git -C "$REPO" archive HEAD | tar -x -C "$APP/app.new"
rm -rf "$APP/app"
mv "$APP/app.new" "$APP/app"
chown -R root:root "$APP"

echo "== Зависимости: $APP/venv (только пакеты с совпавшим хешем)"
if [[ ! -x "$APP/venv/bin/python" ]]; then
  python3 -m venv "$APP/venv"
fi
"$APP/venv/bin/pip" install --quiet --require-hashes --no-deps -r "$APP/app/requirements.lock"
SITE="$("$APP/venv/bin/python" -I -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
echo "$APP/app/src" > "$SITE/icloud_mail_mcp.pth"
"$APP/venv/bin/python" -I -c 'import icloud_mail_mcp.app' # проверка импорта

echo "== Настройки: $ETC"
install -d -m 0755 -o root -g root "$ETC"
install -d -m 0700 -o root -g root "$ETC/credentials"
if [[ ! -f "$ETC/config.env" ]]; then
  read -rp "Адрес почты iCloud (Apple ID): " ICLOUD_USER
  read -rp "Публичный адрес коннектора (https://имя.tailXXXX.ts.net): " PUBLIC_URL
  CLIENT_ID="claude-$(python3 -I -c 'import secrets; print(secrets.token_hex(8))')"
  cat > "$ETC/config.env" <<CONF
ICLOUD_MAIL_USER=$ICLOUD_USER
ICLOUD_MAIL_PUBLIC_URL=${PUBLIC_URL%/}
ICLOUD_MAIL_OAUTH_CLIENT_ID=$CLIENT_ID
ICLOUD_MAIL_PORT=8140
CONF
  chmod 0644 "$ETC/config.env"
  echo "   записан $ETC/config.env, OAuth Client ID: $CLIENT_ID"
else
  echo "   $ETC/config.env уже есть, не трогаю"
fi

echo "== Служба"
install -m 0644 "$APP/app/deploy/icloud-mail-mcp.service" /etc/systemd/system/icloud-mail-mcp.service
systemctl daemon-reload
missing=0
for f in imap-password oauth-client-secret owner-passphrase-hash; do
  [[ -s "$ETC/credentials/$f" ]] || { echo "   нет секрета $f"; missing=1; }
done
if [[ $missing -eq 1 ]]; then
  echo "Задайте секреты: sudo $APP/app/deploy/set-secrets.sh — служба запустится после этого."
  exit 0
fi
systemctl enable icloud-mail-mcp.service
systemctl restart icloud-mail-mcp.service
sleep 2
systemctl --no-pager --lines=5 status icloud-mail-mcp.service || true
