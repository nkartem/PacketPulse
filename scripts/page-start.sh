#!/bin/bash
# Поднять уже собранный контейнер со страницей. Нужен значку в строке меню:
# тот лежит вне папки проекта, поэтому здесь нет ни make, ни docker compose.
# Коды выхода: 20 — Docker не установлен или не запустился, 21 — страница не собрана (make up).
set -uo pipefail
export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin:$HOME/.docker/bin:/Applications/Docker.app/Contents/Resources/bin"
page_ok() { curl -fsS -m 2 http://127.0.0.1:8080/healthz >/dev/null 2>&1; }

page_ok && exit 0
command -v docker >/dev/null || exit 20
if ! docker info >/dev/null 2>&1; then
  open -ga Docker || exit 20
  for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 2; done
  docker info >/dev/null 2>&1 || exit 20
fi
docker start packetpulse >/dev/null 2>&1 || exit 21
for _ in $(seq 1 30); do page_ok && exit 0; sleep 0.5; done
exit 1
