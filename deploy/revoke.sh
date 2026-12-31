#!/usr/bin/env bash
# Отзыв доступа Claude к почте. Запускать от root:
#   sudo ./deploy/revoke.sh           # отозвать все токены (Claude придётся подключиться заново)
#   sudo ./deploy/revoke.sh --rotate  # плюс сменить секрет OAuth-клиента (старый коннектор не войдёт)
# Полный отзыв доступа к почте — удалить пароль приложения на account.apple.com (см. docs/SETUP.md).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Запустите от root: sudo $0" >&2; exit 1; }
DIR="$(cd "$(dirname "$0")" && pwd)"
STATE=/var/lib/private/icloud-mail-mcp
[[ -d $STATE ]] || STATE=/var/lib/icloud-mail-mcp
# Служба держит состояние в памяти: сначала остановить, иначе она перезапишет файл.
systemctl stop icloud-mail-mcp.service
/opt/icloud-mail-mcp/venv/bin/python -I -m icloud_mail_mcp.cli revoke-all --state-dir "$STATE"
# Файл переписан от root: вернуть владельца каталога службы, иначе служба его не прочитает.
chown --reference="$STATE" "$STATE/state.json"
if [[ ${1:-} == --rotate ]]; then
  "$DIR/set-secrets.sh" client
fi
systemctl start icloud-mail-mcp.service
echo "Готово. В claude.ai удалите или переподключите коннектор."
