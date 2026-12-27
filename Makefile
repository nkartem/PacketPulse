# На Linux агент тоже работает в Docker, поэтому там свой файл compose.
COMPOSE = docker compose$(if $(filter Linux,$(shell uname)), -f docker-compose.linux.yml)

.PHONY: token link agent agent-sudo build test test-web up start stop restart logs status down wifi-helper helper-start migrate install-agent install-agent-sudo uninstall-agent agent-status agent-start agent-stop agent-restart update menu uninstall-menu test-menu

# Общий секрет агента и Docker. Создаётся один раз, лежит в .env (не в git).
token:
	@grep -qs '^PP_TOKEN=.' .env || (umask 077; echo "PP_TOKEN=$$(openssl rand -hex 32)" >> .env)

# Ссылка на страницу агента. Браузер помнит вход, пока его не закроют.
# Ссылка заменяет пароль, поэтому никому её не показывайте.
link: token
	@sed -n 's|^PP_TOKEN=\(..*\)|http://localhost:9100/?token=\1|p' .env | head -1

# На Linux страницу отдаёт сам агент, туда входят по ссылке.
LINUX_LINK = $(if $(filter Linux,$(shell uname)),@$(MAKE) -s link)

# Запустить агента (собирает данные о сети). На Linux он и так работает в Docker
# после make up, эта команда там нужна только для запуска без Docker.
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

# Управление установленным автозапуском. agent-stop останавливает и агента,
# запущенного в окне Терминала.
agent-start:
	@scripts/agent-service.sh start

agent-stop:
	@scripts/agent-service.sh stop

agent-restart:
	@scripts/agent-service.sh restart

# Обновить всё после слияния pull request: код, страницу, агента и помощников.
update:
	@scripts/update.sh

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
	$(COMPOSE) up -d --build
	$(LINUX_LINK)

# Запустить уже собранный образ без пересборки (быстро).
start: token
	$(COMPOSE) up -d --no-build
	$(LINUX_LINK)

# Остановить контейнер, не удаляя его. Запустить снова: make start
stop:
	$(COMPOSE) stop

restart:
	$(COMPOSE) restart

logs:
	$(COMPOSE) logs -f --tail=100

status:
	@$(COMPOSE) ps
	@curl -fsS -m 2 http://127.0.0.1:9100/healthz >/dev/null 2>&1 && echo "agent: ok" || echo "agent: not running"

# Остановить и удалить контейнер (образ остаётся, make start его поднимет).
down:
	$(COMPOSE) down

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

# Значок в строке меню: запуск и остановка агента, открыть страницу, обновить.
# Повторный запуск обновляет установленный. Спросит пароль администратора.
MENU_BUILD = bin/menu/PacketPulse.app
menu:
	rm -rf $(MENU_BUILD)
	mkdir -p $(MENU_BUILD)/Contents/MacOS $(MENU_BUILD)/Contents/Resources
	cp helper/menu/Info.plist $(MENU_BUILD)/Contents/
	plutil -replace PPProject -string "$(CURDIR)" $(MENU_BUILD)/Contents/Info.plist
	cp scripts/agent-service.sh scripts/page-start.sh $(MENU_BUILD)/Contents/Resources/
	xcrun swiftc -O -o $(MENU_BUILD)/Contents/MacOS/PacketPulseMenu helper/menu/main.swift helper/menu/model.swift \
		-framework AppKit
	codesign --force --options runtime -s - $(MENU_BUILD)
	@scripts/menu-install.sh install $(MENU_BUILD)
	rm -rf $(MENU_BUILD)

uninstall-menu:
	@scripts/menu-install.sh uninstall

# Тесты текста и пунктов меню (нужны Command Line Tools)
test-menu:
	mkdir -p bin
	xcrun swiftc -o bin/menu-test helper/menu/model.swift helper/menu/test/main.swift
	./bin/menu-test
