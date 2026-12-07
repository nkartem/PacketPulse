.PHONY: agent agent-sudo build test up down

# Запустить агента на Mac (собирает данные о сети)
agent:
	go run ./cmd/packetpulse -mode=agent

# Запустить агента с правами администратора: включает просмотр отдельных
# пакетов (libpcap/BPF) и попытку получить имя Wi-Fi через wdutil.
agent-sudo: build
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
