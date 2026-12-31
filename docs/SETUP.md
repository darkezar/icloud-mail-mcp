# Установка и подключение

Все команды с `sudo` выполняет владелец сам, на сервере. Пароль приложения Apple и парольную
фразу никому не передавать: ни в чат, ни агенту, ни в git.

## 1. Пароль приложения Apple

1. Откройте https://account.apple.com и войдите (нужна двухфакторная защита Apple ID).
2. «Вход и безопасность» → «Пароли приложений» → «+».
3. Название, например `mail MCP` → «Создать». Apple покажет пароль вида
   `abcd-efgh-ijkl-mnop` один раз. Не закрывайте окно до шага 3.

Пароль приложения даёт полный доступ к почте по IMAP и SMTP. Запрет отправки и удаления
держится на коде этого сервера: проверка IMAP-команд по белому списку, отправки нет вовсе.

## 2. Установка службы

```bash
git clone https://github.com/darkezar/icloud-mail-mcp.git
cd icloud-mail-mcp
sudo ./deploy/install.sh
```

Скрипт спросит адрес iCloud и публичный адрес коннектора (`https://icloud-mail.<тайнет>.ts.net`),
сгенерирует OAuth Client ID и запишет `/etc/icloud-mail-mcp/config.env`. Код ляжет в
`/opt/icloud-mail-mcp`, зависимости поставятся строго по хешам из `requirements.lock`, а служба
`icloud-mail-mcp.service` установится в systemd.

## 3. Секреты

```bash
sudo /opt/icloud-mail-mcp/app/deploy/set-secrets.sh
```

Скрипты секретов и отзыва запускаются из `/opt` — это копия, принадлежащая root. Рабочее дерево
может быть доступно на запись обычному пользователю. По очереди:

- **пароль приложения** — вставьте его из шага 1, ввод не отображается;
- **OAuth Client Secret** — скрипт сгенерирует и покажет его, скопируйте для шага 5;
- **парольная фраза владельца** — придумайте фразу не короче 12 символов. Её спросит страница
  входа при подключении коннектора. На сервере хранится только её scrypt-хеш.

Файлы лежат в `/etc/icloud-mail-mcp/credentials/` (root, 0600). Служба получает их через
`LoadCredential` и запускается от отдельного временного пользователя. Проверка:

```bash
sudo systemctl status icloud-mail-mcp
sudo journalctl -u icloud-mail-mcp -n 20   # ждём «вход в iCloud проверен»
```

## 4. Публичный адрес

Делается после решения владельца (варианты — в отчёте и в `docs/SECURITY.md`). Для варианта
с Tailscale Funnel:

1. В админке Tailscale (Access controls) у узлов должен быть атрибут `funnel` (по умолчанию он есть у участников тайнета).
2. Положить в отдельный каталог (например, `~/ts-proxies`) `docker-compose.yml` с сервисом из
   `deploy/tailscale/compose-service.yml` и рядом `deploy/tailscale/serve-icloud-mail.json`.
   Ключ авторизации Tailscale (Reusable, Pre-approved) — в `.env` как `TS_AUTHKEY`.
3. `cd ~/ts-proxies && docker compose up -d ts-icloud-mail`.
4. Снаружи (телефон без Tailscale): `https://icloud-mail.<тайнет>.ts.net/healthz` → `ok`, а
   `/mcp` → 401.

## 5. Подключение в claude.ai

1. claude.ai → «Настройки» → «Коннекторы» → «Добавить свой коннектор».
2. URL: `https://icloud-mail.<тайнет>.ts.net/mcp`.
3. «Дополнительные настройки» → «Your own OAuth client»: Client ID из
   `/etc/icloud-mail-mcp/config.env` (`ICLOUD_MAIL_OAUTH_CLIENT_ID`), Client Secret из шага 3
   (`sudo cat /etc/icloud-mail-mcp/credentials/oauth-client-secret`).
4. «Добавить» → «Подключить». Откроется страница «Доступ к почте» на вашем адресе: проверьте,
   что в адресной строке ваш домен, введите парольную фразу → «Разрешить».
5. В чате включите коннектор и попросите, например, «покажи новые письма».

## 6. Как отозвать доступ

От быстрого к полному:

| Что | Как | Действие |
|---|---|---|
| Отключить коннектор у Claude | claude.ai → Коннекторы → коннектор → «Отключить» или «Удалить» | Claude перестаёт вызывать сервер |
| Отозвать все токены | `sudo /opt/icloud-mail-mcp/app/deploy/revoke.sh` | Выданные токены перестают действовать сразу |
| Плюс сменить секрет клиента | `sudo /opt/icloud-mail-mcp/app/deploy/revoke.sh --rotate` | Старые данные клиента больше не войдут |
| Закрыть публичный адрес | `docker compose stop ts-icloud-mail` в каталоге сайдкара | Адрес недоступен из интернета |
| Остановить службу | `sudo systemctl disable --now icloud-mail-mcp` | Сервер не работает |
| Полностью закрыть доступ к почте | account.apple.com → «Пароли приложений» → удалить пароль | Пароль перестаёт работать у Apple, даже если его украли с сервера |

После утечки или подозрения на неё: удалить пароль приложения у Apple, `revoke.sh --rotate`,
сменить парольную фразу (`sudo /opt/icloud-mail-mcp/app/deploy/set-secrets.sh passphrase`).

## Обновление

```bash
cd icloud-mail-mcp && git pull && sudo ./deploy/install.sh
```

## Тесты

Тесты идут в контейнере, без сети и без настоящей почты:

```bash
docker build -t icloud-mail-mcp-test -f tests/Dockerfile .
docker run --rm --network none -v "$PWD":/w:ro icloud-mail-mcp-test python -m pytest -q -p no:cacheprovider
docker run --rm --network none -v "$PWD":/w:ro icloud-mail-mcp-test ruff check --no-cache src tests
```
