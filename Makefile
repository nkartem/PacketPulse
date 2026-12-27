.PHONY: token agent agent-sudo build test test-web up start stop restart logs status down wifi-helper helper-start migrate install-agent install-agent-sudo uninstall-agent agent-status

# Общий секрет агента и Docker. Создаётся один раз, лежит в .env (не в git).
token:
	@grep -qs '^PP_TOKEN=.' .env || (umask 077; echo "PP_TOKEN=$$(openssl rand -hex 32)" >> .env)

# Запустить агента на Mac (собирает данные о сети)
agent: token migrate helper-start
	go run ./cmd/packetpulse -mode=agent -env-file=.env

# Запустить агента с правами администратора: включает просмотр отдельных
# пакетов (libpcap/BPF) и попытку получить имя Wi-Fi через wdutil.
agent-sudo: token build migrate helper-start
	sudo ./bin/packetpulse -mode=agent -env-file=.env

# Автозапуск через launchd: агент работает без окна терминала и сам
# стартует при входе в систему. Повторный запуск обновляет установленного.
install-agent: token build
	@scripts/agent-service.sh install

# То же от root (спросит пароль): видны пакеты и имена сайтов, старт при включении Mac.
install-agent-sudo: token build
	@scripts/agent-service.sh install-sudo

# Убрать автозапуск (любой из двух). История сохраняется.
uninstall-agent:
	@scripts/agent-service.sh uninstall

agent-status:
	@scripts/agent-service.sh status

# История из старых версий лежала в data/: переносим один раз.
migrate:
	@if [ "$$(uname)" = Darwin ]; then scripts/agent-service.sh migrate; fi

# Собрать бинарник в bin/
build:
	go build -o bin/packetpulse ./cmd/packetpulse

test:
	go test ./...

# Тесты расчётов страницы (нужен Node.js)
test-web:
	node --test test/*.test.js

# Собрать образ из текущего кода и поднять веб-интерфейс в Docker.
# Нужно в первый раз и после изменений в коде.
up: token
	docker compose up -d --build

# Запустить уже собранный образ без пересборки (быстро).
start: token
	docker compose up -d --no-build

# Остановить контейнер, не удаляя его. Запустить снова: make start
stop:
	docker compose stop

restart:
	docker compose restart

logs:
	docker compose logs -f --tail=100

status:
	@docker compose ps
	@curl -fsS -m 2 http://127.0.0.1:9100/healthz >/dev/null 2>&1 && echo "agent: ok" || echo "agent: not running"

# Остановить и удалить контейнер (образ остаётся, make start его поднимет).
down:
	docker compose down

# Помощник PacketPulse Wi-Fi: показывает имена Wi-Fi-сетей (нужен доступ к
# геолокации, см. README). Собрать и запустить один раз: make wifi-helper
HELPER = bin/PacketPulseWiFi.app
wifi-helper:
	mkdir -p $(HELPER)/Contents/MacOS
	cp helper/wifi/Info.plist $(HELPER)/Contents/
	xcrun swiftc -O -o $(HELPER)/Contents/MacOS/PacketPulseWiFi helper/wifi/main.swift \
		-framework CoreWLAN -framework CoreLocation -framework AppKit
	codesign --force -s - $(HELPER)
	@# open не перезапускает работающее приложение: без этого остался бы старый помощник
	@pkill -x PacketPulseWiFi; for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -qx PacketPulseWiFi || break; sleep 0.3; done
	open -g $(HELPER)

# Если помощник собран, запускаем его (от вашего пользователя, не от root).
helper-start:
	@if [ -d $(HELPER) ] && ! pgrep -qf PacketPulseWiFi; then open -g $(HELPER); fi
