#!/bin/bash
# Установить или убрать значок в строке меню (make menu, make uninstall-menu).
#
# Значок просит пароль администратора, поэтому обычная программа не должна иметь
# возможности его подменить. ~/Applications и /Applications не подходят: туда пишут
# сам пользователь и любой администратор. В /Library/Application Support пишет только root.
set -euo pipefail
cd "$(dirname "$0")/.."

ROOT_DIR="/Library/Application Support/PacketPulse"
APP="$ROOT_DIR/PacketPulse.app"
LINK="$HOME/Applications/PacketPulse.app" # ярлык, чтобы значок было легко найти

quit_menu() {
  pkill -x PacketPulseMenu || true
  for _ in $(seq 1 10); do pgrep -qx PacketPulseMenu || break; sleep 0.3; done
}

case "${1:-}" in
  install)
    echo "Нужен пароль администратора: значок ставится туда, где его не подменит другая программа."
    # Сначала копия рядом, потом замена: при ошибке остаётся старый значок.
    # shellcheck disable=SC2016  # $1 и $2 раскрывает sh, запущенный от root
    sudo /bin/sh -c 'set -e
      /usr/bin/install -d -o root -g wheel -m 755 "$2"
      new="$2/PacketPulse.app.new"
      /bin/rm -rf "$new"
      /usr/bin/ditto --noacl "$1" "$new"
      /usr/sbin/chown -R root:wheel "$new"
      /bin/chmod -R u=rwX,go=rX "$new"
      /bin/rm -rf "$2/PacketPulse.app"
      /bin/mv "$new" "$2/PacketPulse.app"' sh "$PWD/${2:?нужна папка собранной программы}" "$ROOT_DIR"
    quit_menu
    mkdir -p "$(dirname "$LINK")"
    if [ -L "$LINK" ] || [ ! -e "$LINK" ]; then ln -sfn "$APP" "$LINK"; fi
    open "$APP"
    echo "Готово: значок PacketPulse в строке меню, программа в $APP" ;;
  uninstall)
    quit_menu
    if [ -L "$LINK" ]; then rm -f "$LINK"; fi
    if [ -e "$APP" ]; then
      sudo /bin/rm -rf "$APP"
      sudo /bin/rmdir "$ROOT_DIR" 2>/dev/null || true # там может жить агент
    fi
    echo "Значок убран." ;;
  *) echo "нужно install <программа> или uninstall" >&2; exit 1 ;;
esac
