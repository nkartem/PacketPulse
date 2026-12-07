.PHONY: agent agent-sudo build test up down wifi-helper

# Запустить агента на Mac (собирает данные о сети)
agent: helper-start
	go run ./cmd/packetpulse -mode=agent

# Запустить агента с правами администратора: включает просмотр отдельных
# пакетов (libpcap/BPF) и попытку получить имя Wi-Fi через wdutil.
agent-sudo: build helper-start
	sudo ./bin/packetpulse -mode=agent

# Собрать бинарник в bin/
build:
	go build -o bin/packetpulse ./cmd/packetpulse

test:
	go test ./...

# Поднять веб-интерфейс в Docker
up:
	docker compose up -d --build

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
	open -g $(HELPER)

# Если помощник собран, запускаем его (от вашего пользователя, не от root).
helper-start:
	@if [ -d $(HELPER) ] && ! pgrep -qf PacketPulseWiFi; then open -g $(HELPER); fi
