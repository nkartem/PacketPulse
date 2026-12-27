#!/bin/bash
# Автозапуск агента PacketPulse через launchd (macOS).
#
#   agent-service.sh install        от вашего пользователя, при входе в систему
#   agent-service.sh install-sudo   от root, при включении Mac, с захватом пакетов
#   agent-service.sh uninstall      убрать любой из них, история остаётся
#   agent-service.sh status
#   agent-service.sh migrate        перенести историю из data/ (делает make agent)
#   agent-service.sh start|stop|restart   установленный автозапуск; stop
#                                   останавливает и агента из окна Терминала
#   agent-service.sh mode           как запущен: root, user, manual, manual-root, none
#
# С PP_GUI=1 (значок в строке меню) пароль спрашивает системное окно, а не sudo.
# Коды выхода start и restart: 10 — автозапуск не установлен; 11 — пароль не ввели.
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

# Команды ниже выполняет и пользователь, и root. В них попадают только
# постоянные значения из начала файла, root не запускает ничего из папки проекта.
# Слушает порт агента и называется packetpulse: чужую программу не трогаем.
STOP_LISTENER="for p in \$(/usr/sbin/lsof -nP -iTCP@127.0.0.1:$PORT -sTCP:LISTEN -t); do
  case \$(/bin/ps -o comm= -p \$p) in packetpulse|*/packetpulse) /bin/kill -TERM \$p;; esac
done"
# Агенту нужно время, чтобы дописать базу и вернуть сеть в прежнее состояние.
WAIT_FREE="i=0; while /usr/bin/nc -z 127.0.0.1 $PORT >/dev/null 2>&1; do
  i=\$((i+1)); [ \$i -gt 100 ] && exit 1; /bin/sleep 0.2
done"

# stop_cmd <домен launchd>
stop_cmd() { printf '%s\n' "/bin/launchctl bootout $1/$LABEL 2>/dev/null" "$STOP_LISTENER" "$WAIT_FREE"; }
# start_cmd <домен launchd> <plist>: сразу после остановки launchd ещё занят, поэтому повторяем.
start_cmd() {
  cat <<CMD
i=0
until /bin/launchctl bootstrap $1 '$2' 2>/dev/null; do
  if /bin/launchctl print $1/$LABEL >/dev/null 2>&1; then /bin/launchctl kickstart $1/$LABEL && break; fi
  i=\$((i+1)); [ \$i -gt 20 ] && exit 1; /bin/sleep 0.5
done
CMD
}

as_root() { # as_root <команды sh>
  if [ "${PP_GUI:-}" != 1 ]; then sudo /bin/sh -c "$1"; return; fi
  local err
  err=$(/usr/bin/osascript -e 'on run argv' \
    -e 'do shell script (item 1 of argv) with prompt (item 2 of argv) with administrator privileges' \
    -e 'end run' "$1" "${PP_PROMPT:-PacketPulse}" 2>&1 >/dev/null) && return 0
  case "$err" in *-128*) exit 11 ;; esac # нажали «Отменить»
  echo "$err" >&2
  return 1
}

own_listener() { /usr/sbin/lsof -nP -iTCP@127.0.0.1:"$PORT" -sTCP:LISTEN -t >/dev/null 2>&1; }

mode() {
  if [ -e "$ROOT_PLIST" ]; then echo root
  elif [ -e "$USER_PLIST" ]; then echo user
  elif ! port_busy; then echo none
  elif own_listener; then echo manual
  else echo manual-root # чужие процессы lsof без root не показывает
  fi
}

stop() {
  case "$(mode)" in
    root|manual-root) as_root "$(stop_cmd system)" || die "агент не остановился" ;;
    user|manual)
      if port_busy && ! own_listener; then
        stop_user # автозапуск обычный, но сейчас работает агент из окна с sudo
        as_root "$(stop_cmd system)" || die "агент не остановился"
      else
        /bin/sh -c "$(stop_cmd "gui/$UID")" || die "агент не остановился"
      fi ;;
  esac
  echo "Агент остановлен."
}

not_installed() { echo "Автозапуск не установлен: make install-agent-sudo или make install-agent" >&2; exit 10; }

start() {
  if port_busy; then echo "Агент уже работает."; return; fi
  case "$(mode)" in
    root) as_root "$(start_cmd system "$ROOT_PLIST")" ;;
    user) /bin/sh -c "$(start_cmd "gui/$UID" "$USER_PLIST")" ;;
    *) not_installed ;;
  esac || die "launchd не запустил агента"
  wait_port busy || die "агент не запустился, смотрите журнал"
  echo "Агент запущен."
}

restart() {
  case "$(mode)" in
    # Одной командой, чтобы пароль спросили один раз.
    root) as_root "$(stop_cmd system; start_cmd system "$ROOT_PLIST")" || die "агент не перезапустился"
      wait_port busy || die "агент не запустился, смотрите журнал"
      echo "Агент перезапущен." ;;
    user) stop; start ;;
    *) not_installed ;;
  esac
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
  mode) mode ;;
  start) start ;;
  stop) stop ;;
  restart) restart ;;
  *) die "нужно install, install-sudo, uninstall, status, mode, start, stop, restart или migrate" ;;
esac
