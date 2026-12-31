# Окружение для тестов: на srv1 у пользователя dev нет pip, поэтому тесты идут в контейнере.
# Сеть нужна только на сборке образа (PyPI); сами тесты ходят лишь на 127.0.0.1 внутри контейнера.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY requirements.lock requirements-test.lock /tmp/
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock -r /tmp/requirements-test.lock
WORKDIR /w
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/w/src
