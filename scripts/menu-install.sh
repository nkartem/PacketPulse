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

# Содержимое программы читает обычный пользователь, root получает его потоком:
# открой root сам папку проекта, ему могли бы подложить ссылку на чужие файлы.
pack() { COPYFILE_DISABLE=1 /usr/bin/tar --format ustar -C "$(dirname "$1")" -cf - "$(basename "$1")"; }

# Первая версия ставила программу прямо в ~/Applications, где её можно подменить.
remove_old() {
  if [ -L "$LINK" ] || [ ! -e "$LINK" ]; then return 0; fi
  if [ "$(plutil -extract CFBundleIdentifier raw "$LINK/Contents/Info.plist" 2>/dev/null)" != io.packetpulse.menu ]; then
    echo "Ошибка: $LINK — не значок PacketPulse. Уберите его и повторите." >&2
    exit 1
  fi
  rm -rf "$LINK"
}

# shellcheck disable=SC2016  # $1 и $2 раскрывает sh, запущенный от root
ROOT_INSTALL='set -e
  dir=$1
  /usr/bin/install -d -o root -g wheel -m 755 "$dir"
  tmp=$(/usr/bin/mktemp -d "$dir/.menu.XXXXXX") # права 0700
  trap "/bin/rm -rf \"$tmp\"" EXIT
  /bin/cat > "$tmp/app.tar"
  # Сумма посчитана до ввода пароля: пока его вводили, файлы могли подменить.
  sum=$(/usr/bin/shasum -a 256 < "$tmp/app.tar")
  [ "$sum" = "$2" ] || { echo "Ошибка: программа изменилась во время установки" >&2; exit 1; }
  /usr/bin/tar -C "$tmp" --no-same-owner --no-same-permissions -xf "$tmp/app.tar"
  new="$tmp/PacketPulse.app"
  [ -d "$new" ] && [ ! -L "$new" ] || exit 1
  [ -z "$(/usr/bin/find "$new" ! -type f ! -type d)" ] || { echo "Ошибка: в программе есть ссылки" >&2; exit 1; }
  /usr/sbin/chown -R root:wheel "$new"
  /bin/chmod -R u=rwX,go=rX "$new"
  /bin/rm -rf "$dir/PacketPulse.app"
  /bin/mv "$new" "$dir/PacketPulse.app"'

case "${1:-}" in
  install)
    src=${2:?нужна папка собранной программы}
    sum=$(pack "$src" | /usr/bin/shasum -a 256)
    remove_old
    echo "Нужен пароль администратора: значок ставится туда, где его не подменит другая программа."
    sudo -v
    pack "$src" | sudo /bin/sh -c "$ROOT_INSTALL" sh "$ROOT_DIR" "$sum"
    quit_menu
    mkdir -p "$(dirname "$LINK")"
    ln -sfn "$APP" "$LINK"
    open "$APP"
    echo "Готово: значок PacketPulse в строке меню, программа в $APP" ;;
  uninstall)
    quit_menu
    remove_old
    if [ -L "$LINK" ]; then rm -f "$LINK"; fi
    if [ -e "$APP" ]; then
      sudo /bin/rm -rf "$APP"
      sudo /bin/rmdir "$ROOT_DIR" 2>/dev/null || true # там может жить агент
    fi
    echo "Значок убран." ;;
  *) echo "нужно install <программа> или uninstall" >&2; exit 1 ;;
esac
