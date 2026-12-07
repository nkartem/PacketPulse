# Сборка
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/packetpulse ./cmd/packetpulse

# Запуск
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/packetpulse /packetpulse
ENV PP_MODE=ui \
    PP_LISTEN=:8080 \
    PP_AGENT_URL=http://host.docker.internal:9100
EXPOSE 8080
ENTRYPOINT ["/packetpulse"]
