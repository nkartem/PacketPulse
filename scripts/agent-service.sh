#!/bin/bash
# Автозапуск агента PacketPulse через launchd (macOS).
#
#   agent-service.sh install        от вашего пользователя, при входе в систему
#   agent-service.sh install-sudo   от root, при включении Mac, с захватом пакетов
#   agent-service.sh uninstall      убрать любой из них, история остаётся
#   agent-service.sh status
#   agent-service.sh migrate        перенести историю из data/ (делает make agent)
#
# Запускайте без sudo: пароль спросят только те команды, которым он нужен.
set -euo pipefail
cd "$(dirname "$0")/.."

LABEL=io.packetpulse.agent
PORT=9100
USER_DIR="$HOME/Library/Application Support/PacketPulse"
USER_PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
USER_LOG="$HOME/Library/Logs/PacketPulse.log"
# Всё, что запускает root, лежит там, куда обычный пользователь писать не
# может: иначе любая программа подменила бы файл и получила права root.
ROOT_DIR="/Library/Application Support/PacketPulse"
ROOT_PLIST="/Library/LaunchDaemons/$LABEL.plist"
ROOT_LOG="/Library/Logs/PacketPulse.log"

die() { echo "Ошибка: $*" >&2; exit 1; }
port_busy() { /usr/bin/nc -z 127.0.0.1 "$PORT" >/dev/null 2>&1; }
wait_port() { # wait_port free|busy
  for _ in $(seq 1 50); do
    if port_busy; then [ "$1" = busy ] && return 0; else [ "$1" = free ] && return 0; fi
    sleep 0.2
  done
  return 1
}
agent_stopped() {
  port_busy && die "порт $PORT занят: остановите запущенного агента (Ctrl+C в его окне) и повторите."
  return 0
}

# Раньше история лежала в папке проекта, но у программ из launchd нет
# доступа к ~/Documents.
migrate() {
  [ -f data/packetpulse.db ] || return 0
  [ -e "$USER_DIR/packetpulse.db" ] && return 0
  port_busy && return 0
  mkdir -p "$USER_DIR"
  for f in data/packetpulse.db-wal data/packetpulse.db-shm data/packetpulse.db; do
    if [ -f "$f" ]; then mv "$f" "$USER_DIR/"; fi
  done
  echo "История перенесена в $USER_DIR"
}

xml() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }

# plist <папка> <файл журнала> [дополнительные ключи]
plist() {
  local dir log
  dir=$(xml "$1"); log=$(xml "$2")
  cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array>
    <string>$dir/packetpulse</string>
    <string>-mode=agent</string>
    <string>-env-file=$dir/agent.env</string>
    <string>-db=$dir/packetpulse.db</string>
  </array>
  <key>WorkingDirectory</key><string>$dir</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>StandardOutPath</key><string>$log</string>
  <key>StandardErrorPath</key><string>$log</string>
  ${3:-}
</dict></plist>
PLIST
}

token_line() { grep -m1 '^PP_TOKEN=.' .env || die "в .env нет PP_TOKEN, выполните make token"; }

started() {
  wait_port busy || die "агент не запустился, смотрите журнал: $1"
  echo "Готово: агент работает и будет запускаться сам."
  echo "Страница: http://127.0.0.1:8080 (Docker)"
  if [ -t 1 ]; then echo "Без Docker: http://127.0.0.1:$PORT/?token=$(token_line | cut -d= -f2-)"; fi
  echo "Журнал: $1"
}

stop_user() { launchctl bootout "gui/$UID/$LABEL" 2>/dev/null || true; }
stop_root() { sudo launchctl bootout "system/$LABEL" 2>/dev/null || true; }

install_user() {
  [ -e "$ROOT_PLIST" ] && die "уже установлен вариант с root, сначала make uninstall-agent."
  token_line >/dev/null
  if [ -e "$USER_PLIST" ]; then stop_user; wait_port free || true; fi
  agent_stopped
  migrate
  mkdir -p "$USER_DIR" "$(dirname "$USER_PLIST")" "$(dirname "$USER_LOG")"
  # Сначала новый файл, потом замена: macOS может завершить программу,
  # если переписать её исполняемый файл на месте.
  install -m 700 bin/packetpulse "$USER_DIR/packetpulse.new"
  mv -f "$USER_DIR/packetpulse.new" "$USER_DIR/packetpulse"
  (umask 077; token_line > "$USER_DIR/agent.env")
  plist "$USER_DIR" "$USER_LOG" > "$USER_PLIST"
  plutil -lint -s "$USER_PLIST"
  launchctl bootstrap "gui/$UID" "$USER_PLIST"
  started "$USER_LOG"
}

# root_put <права> <куда>: содержимое читает обычный пользователь, root только пишет.
root_put() {
  sudo /bin/sh -c 'umask 077; cat > "$2.new" && chmod "$1" "$2.new" && mv -f "$2.new" "$2"' sh "$1" "$2"
}

install_root() {
  [ -e "$USER_PLIST" ] && die "уже установлен обычный вариант, сначала make uninstall-agent."
  token_line >/dev/null
  echo "Нужен пароль администратора: агент будет работать от root, чтобы видеть пакеты."
  sudo -v
  if [ -e "$ROOT_PLIST" ]; then stop_root; wait_port free || true; fi
  agent_stopped
  migrate
  sudo install -d -o root -g wheel -m 755 "$ROOT_DIR"
  root_put 755 "$ROOT_DIR/packetpulse" < bin/packetpulse
  token_line | root_put 600 "$ROOT_DIR/agent.env"
  # Историю root хранит у себя. При удалении она вернётся обратно.
  if [ -f "$USER_DIR/packetpulse.db" ] && ! sudo test -e "$ROOT_DIR/packetpulse.db"; then
    for s in -wal ""; do
      if [ -f "$USER_DIR/packetpulse.db$s" ]; then root_put 600 "$ROOT_DIR/packetpulse.db$s" < "$USER_DIR/packetpulse.db$s"; fi
    done
    mv "$USER_DIR/packetpulse.db" "$USER_DIR/packetpulse-before-root.db"
    rm -f "$USER_DIR/packetpulse.db-wal" "$USER_DIR/packetpulse.db-shm"
  fi
  # SUDO_UID и SUDO_USER говорят агенту, кому показывать уведомления. SUDO_GID
  # не задаём нарочно: с ним агент отдал бы базу и папку root пользователю.
  plist "$ROOT_DIR" "$ROOT_LOG" "<key>EnvironmentVariables</key><dict>
    <key>SUDO_UID</key><string>$UID</string><key>SUDO_USER</key><string>$(xml "$(id -un)")</string></dict>" |
    root_put 644 "$ROOT_PLIST"
  plutil -lint -s "$ROOT_PLIST"
  sudo launchctl bootstrap system "$ROOT_PLIST"
  started "$ROOT_LOG"
}

uninstall() {
  local found=
  if [ -e "$USER_PLIST" ]; then
    found=1
    stop_user
    wait_port free || true
    rm -f "$USER_PLIST" "$USER_DIR/packetpulse" "$USER_DIR/agent.env" "$USER_LOG"
  fi
  if [ -e "$ROOT_PLIST" ]; then
    found=1
    # Проверяем до остановки, чтобы не бросить дело на полпути.
    if [ -e "$USER_DIR/packetpulse.db" ]; then
      die "в $USER_DIR уже есть packetpulse.db: уберите его и повторите, чтобы не потерять историю."
    fi
    stop_root
    wait_port free || true
    if sudo test -e "$ROOT_DIR/packetpulse.db"; then
      mkdir -p "$USER_DIR"
      for s in -wal ""; do
        if sudo test -e "$ROOT_DIR/packetpulse.db$s"; then
          # shellcheck disable=SC2024  # файл нарочно создаёт обычный пользователь
          (umask 077; sudo cat "$ROOT_DIR/packetpulse.db$s" > "$USER_DIR/packetpulse.db$s")
        fi
      done
      rm -f "$USER_DIR/packetpulse-before-root.db"
    fi
    sudo rm -f "$ROOT_PLIST" "$ROOT_LOG" "$ROOT_DIR/packetpulse" "$ROOT_DIR/agent.env" \
      "$ROOT_DIR/packetpulse.db" "$ROOT_DIR/packetpulse.db-wal" "$ROOT_DIR/packetpulse.db-shm"
    sudo rmdir "$ROOT_DIR" 2>/dev/null || true
  fi
  if [ -z "$found" ]; then echo "Автозапуск не установлен."; return; fi
  echo "Автозапуск убран. История осталась в $USER_DIR"
}

status() {
  if [ -e "$USER_PLIST" ]; then
    echo "Автозапуск: от вашего пользователя, журнал $USER_LOG"
    launchctl print "gui/$UID/$LABEL" 2>/dev/null | grep -E '^\s(state|pid|last exit code) ' || echo "  не загружен"
  elif [ -e "$ROOT_PLIST" ]; then
    echo "Автозапуск: от root, журнал $ROOT_LOG"
    launchctl print "system/$LABEL" 2>/dev/null | grep -E '^\s(state|pid|last exit code) ' || echo "  не загружен"
  else
    echo "Автозапуск не установлен."
  fi
  if port_busy; then echo "Агент отвечает на 127.0.0.1:$PORT"; else echo "Агент не запущен"; fi
}

[ "$(uname)" = Darwin ] || die "автозапуск пока есть только для macOS"
[ "$(id -u)" != 0 ] || die "запускайте без sudo: пароль спросят отдельные команды"
case "${1:-}" in
  install) install_user ;;
  install-sudo) install_root ;;
  uninstall) uninstall ;;
  status) status ;;
  migrate) migrate ;;
  *) die "нужно install, install-sudo, uninstall, status или migrate" ;;
esac
