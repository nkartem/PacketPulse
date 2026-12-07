// PacketPulse показывает сетевые карты и то, какие приложения
// отправляют и принимают пакеты.
//
// Режимы:
//
//	agent: работает прямо на компьютере, собирает данные и отдаёт API + UI.
//	ui:    работает в Docker, отдаёт UI и проксирует /api к агенту.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	packetpulse "github.com/packetpulse/packetpulse"
	"github.com/packetpulse/packetpulse/internal/collector"
	"github.com/packetpulse/packetpulse/internal/server"
)

func main() {
	mode := flag.String("mode", env("PP_MODE", "agent"), "режим: agent или ui")
	listen := flag.String("listen", "", "адрес для HTTP (по умолчанию agent: 127.0.0.1:9100, ui: :8080)")
	agent := flag.String("agent", env("PP_AGENT_URL", "http://host.docker.internal:9100"), "адрес агента (для режима ui)")
	interval := flag.Duration("interval", 2*time.Second, "как часто делать замер (для режима agent)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	static := packetpulse.WebFS()
	var handler http.Handler

	switch *mode {
	case "agent":
		if *listen == "" {
			*listen = env("PP_LISTEN", "127.0.0.1:9100")
		}
		collector.StartCapture()
		c := collector.New(*interval)
		go c.Run(ctx)
		handler = server.NewAgent(c, static)
	case "ui":
		if *listen == "" {
			*listen = env("PP_LISTEN", ":8080")
		}
		u, err := url.Parse(*agent)
		if err != nil {
			log.Fatalf("неверный адрес агента: %v", err)
		}
		handler = server.NewUI(u, static)
		log.Printf("агент: %s", u)
	default:
		log.Fatalf("неизвестный режим %q, нужен agent или ui", *mode)
	}

	srv := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()

	log.Printf("PacketPulse (%s) слушает http://%s", *mode, *listen)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
