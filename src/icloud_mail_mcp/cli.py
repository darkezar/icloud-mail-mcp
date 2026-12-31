"""Командная строка: запуск службы и служебные команды владельца."""

from __future__ import annotations

import argparse
import getpass
import logging
import sys
from pathlib import Path

from .config import ConfigError, load_config


def _serve() -> int:
    import uvicorn

    from .app import build_app
    from .imap import MailClient, MailError

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    log = logging.getLogger("icloud_mail_mcp")
    try:
        cfg = load_config()
        for check in (cfg.oauth_client_secret, cfg.owner_passphrase_hash):
            check()
    except ConfigError as exc:
        log.error("конфигурация: %s", exc)
        return 2
    client = MailClient(cfg)
    try:
        with client.session() as s:
            log.info("вход в iCloud проверен, папок: %d", len(s.mailboxes()))
    except (MailError, ConfigError) as exc:
        # Не падаем: пароль могут ввести позже, а claude.ai получит понятную ошибку инструмента.
        log.warning("проверка входа в iCloud не прошла: %s", exc)
    app = build_app(cfg, client)
    # Журнал доступа uvicorn выключен: в нём адреса со строкой запроса. Свои строки пишут инструменты.
    uvicorn.run(
        app,
        host=cfg.bind_host,
        port=cfg.bind_port,
        access_log=False,
        proxy_headers=False,
        server_header=False,
        limit_concurrency=64,
        log_level="info",
    )
    return 0


def _hash_passphrase() -> int:
    from .auth import MIN_PASSPHRASE_CHARS, hash_passphrase

    first = getpass.getpass(f"Парольная фраза для входа (не короче {MIN_PASSPHRASE_CHARS} символов): ")
    second = getpass.getpass("Повторите: ")
    if first != second:
        print("Фразы не совпали.", file=sys.stderr)
        return 1
    try:
        print(hash_passphrase(first))
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


def _revoke_all(state_dir: str) -> int:
    from .state import StateStore

    count = StateStore(Path(state_dir)).revoke_all_tokens()
    print(f"Отозвано токенов: {count}. Claude придётся подключиться заново.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="icloud-mail-mcp")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="запустить сервер (из службы systemd)")
    sub.add_parser("hash-passphrase", help="спросить парольную фразу и напечатать её scrypt-хеш")
    revoke = sub.add_parser("revoke-all", help="отозвать все выданные токены")
    revoke.add_argument("--state-dir", required=True)
    args = parser.parse_args(argv)
    if args.cmd == "serve":
        return _serve()
    if args.cmd == "hash-passphrase":
        return _hash_passphrase()
    return _revoke_all(args.state_dir)


if __name__ == "__main__":
    raise SystemExit(main())
