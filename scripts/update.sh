#!/bin/bash
# make update: обновить всё после слияния pull request. Можно запускать повторно.
#
# Порядок выбран так, чтобы при ошибке продолжало работать то, что работало:
# сначала проверки, потом сборка, и только в конце перезапуск агента.
set -euo pipefail
cd "$(dirname "$0")/.."

die() { echo "Ошибка: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }

pull() {
  if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    git status --short --untracked-files=no >&2
    die "в папке есть незакоммиченные изменения. Сохраните их (git commit или git stash) и повторите."
  fi
  command -v go >/dev/null || die "не найден Go"
  docker info >/dev/null 2>&1 || die "Docker не отвечает: запустите Docker Desktop и повторите."
  local branch
  branch=$(git rev-parse --abbrev-ref HEAD)
  if [ "$branch" != main ]; then
    step "Переключаюсь с ветки $branch на main (ветка остаётся)"
    git switch main
  fi
  step "Скачиваю изменения"
  git pull --ff-only origin main || die "git pull не прошёл. Агент и страница не тронуты."
}

# newer <программа> <исходники...>: исходники новее собранной программы
newer() {
  local bin=$1; shift
  [ -n "$(find "$@" -type f -newer "$bin" -print -quit)" ]
}

rebuild() {
  step "Собираю агента"
  # Новый файл рядом, потом замена: работающую программу macOS может завершить,
  # если переписать её на месте.
  go build -o bin/packetpulse.new ./cmd/packetpulse
  mv -f bin/packetpulse.new bin/packetpulse

  step "Собираю и запускаю страницу в Docker"
  make up

  # Помощников пересобираем, только если менялся их код: после пересборки
  # macOS может снова спросить у них разрешения.
  local wifi=bin/PacketPulseWiFi.app/Contents/MacOS/PacketPulseWiFi
  local menu="/Library/Application Support/PacketPulse/PacketPulse.app/Contents/MacOS/PacketPulseMenu"
  if [ -e "$wifi" ] && newer "$wifi" helper/wifi; then
    step "Обновляю помощника Wi-Fi"
    make wifi-helper
  fi
  local old="$HOME/Applications/PacketPulse.app" # до переноса в /Library значок лежал здесь
  if { [ -e "$menu" ] && newer "$menu" helper/menu scripts/agent-service.sh scripts/page-start.sh; } ||
    { [ -d "$old" ] && [ ! -L "$old" ]; }; then
    step "Обновляю значок в строке меню"
    make menu
  fi

  step "Перезапускаю агента"
  local mode
  mode=$(scripts/agent-service.sh mode)
  case "$mode" in
    user) make install-agent ;;
    root) make install-agent-sudo ;;
    manual|manual-root)
      echo "Агент был запущен в окне Терминала. Останавливаю его и запускаю новый здесь: не закрывайте это окно."
      scripts/agent-service.sh stop
      if [ "$mode" = manual ]; then exec make agent; else exec make agent-sudo; fi ;;
    none) echo "Агент не был запущен. Запустите: make agent-sudo (или make agent)." ;;
  esac
  step "Готово: $(git log -1 --format='%h %s')"
}

case "${1:-}" in
  "")
    pull
    # git pull мог заменить и этот файл: дальше работает уже новая версия.
    exec scripts/update.sh rebuild ;;
  rebuild) rebuild ;;
  *) die "запускайте make update" ;;
esac
