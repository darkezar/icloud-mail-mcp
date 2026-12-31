#!/usr/bin/env bash
# Ввод секретов службы. Запускать от root прямо на сервере (не через чат и не через агента):
#   sudo ./deploy/set-secrets.sh            # все три по очереди
#   sudo ./deploy/set-secrets.sh imap       # только пароль приложения Apple
#   sudo ./deploy/set-secrets.sh client     # новый секрет OAuth-клиента (старый перестанет работать)
#   sudo ./deploy/set-secrets.sh passphrase # новая парольная фраза владельца
# Ввод не отображается и не попадает в историю shell. Файлы — /etc/icloud-mail-mcp/credentials, 0600 root.
set -euo pipefail
umask 077

[[ $EUID -eq 0 ]] || { echo "Запустите от root: sudo $0" >&2; exit 1; }
CRED=/etc/icloud-mail-mcp/credentials
PY=/opt/icloud-mail-mcp/venv/bin/python
install -d -m 0700 -o root -g root "$CRED"
what="${1:-all}"

write_secret() { # имя, значение через stdin; пустое значение не заменяет прежнее
  local tmp
  tmp="$(mktemp "$CRED/.$1.XXXXXX")"
  cat > "$tmp"
  if [[ ! -s $tmp ]]; then
    rm -f "$tmp"; echo "Пустое значение, «$1» не изменён." >&2; exit 1
  fi
  chmod 0600 "$tmp"
  mv -f "$tmp" "$CRED/$1"
}

STATE=/var/lib/private/icloud-mail-mcp
[[ -d $STATE ]] || STATE=/var/lib/icloud-mail-mcp
revoke_tokens() { # смена фразы или секрета клиента должна обрывать уже выданный доступ
  [[ -f $STATE/state.json ]] || return 0
  systemctl stop icloud-mail-mcp.service 2>/dev/null || true
  "$PY" -I -m icloud_mail_mcp.cli revoke-all --state-dir "$STATE"
  chown --reference="$STATE" "$STATE/state.json"
}

if [[ $what == all || $what == imap ]]; then
  echo "Пароль приложения Apple (вида xxxx-xxxx-xxxx-xxxx). Ввод не виден."
  read -rsp "Пароль: " pw; echo
  if ! LC_ALL=C grep -q '^[ -~]*$' <<<"$pw"; then
    unset pw; echo "В пароле не-ASCII символ (русская раскладка?). Не сохранён." >&2; exit 1
  fi
  [[ $pw =~ ^[a-z]{4}-[a-z]{4}-[a-z]{4}-[a-z]{4}$ ]] || echo "  (формат необычный, но сохраняю)"
  printf '%s' "$pw" | write_secret imap-password
  unset pw
  echo "  сохранён $CRED/imap-password"
fi

if [[ $what == all || $what == client ]]; then
  "$PY" -I -c 'import secrets; print(secrets.token_urlsafe(32), end="")' | write_secret oauth-client-secret
  revoke_tokens
  echo "OAuth Client Secret для claude.ai (скопируйте сейчас; посмотреть снова: sudo cat $CRED/oauth-client-secret):"
  echo
  cat "$CRED/oauth-client-secret"; echo
  echo
fi

if [[ $what == all || $what == passphrase ]]; then
  echo "Парольная фраза владельца: её спросит страница входа при подключении коннектора."
  if ! hash="$("$PY" -I -m icloud_mail_mcp.cli hash-passphrase)" || [[ $hash != scrypt\$* ]]; then
    echo "Фраза не сохранена, прежняя осталась в силе." >&2; exit 1
  fi
  printf '%s' "$hash" | write_secret owner-passphrase-hash
  unset hash
  revoke_tokens
  echo "  сохранён хеш в $CRED/owner-passphrase-hash"
fi

if systemctl is-enabled --quiet icloud-mail-mcp.service 2>/dev/null; then
  systemctl restart icloud-mail-mcp.service
  echo "Служба перезапущена. После смены фразы или секрета все прежние токены отозваны."
else
  echo "Служба ещё не включена: sudo systemctl enable --now icloud-mail-mcp.service"
fi
