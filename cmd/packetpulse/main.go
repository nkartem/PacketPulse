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
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	packetpulse "github.com/nkartem/PacketPulse"
	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/phone"
	"github.com/nkartem/PacketPulse/internal/server"
	"github.com/nkartem/PacketPulse/internal/store"
	"github.com/nkartem/PacketPulse/internal/wire"
)

func main() {
	mode := flag.String("mode", env("PP_MODE", "agent"), "режим: agent или ui")
	listen := flag.String("listen", "", "адрес для HTTP (по умолчанию agent: 127.0.0.1:9100, ui: :8080)")
	agent := flag.String("agent", env("PP_AGENT_URL", "http://host.docker.internal:9100"), "адрес агента (для режима ui)")
	interval := flag.Duration("interval", 2*time.Second, "как часто делать замер (для режима agent)")
	envFile := flag.String("env-file", "", "файл с PP_TOKEN (по умолчанию токен берётся из окружения)")
	dbFile := flag.String("db", env("PP_DB", filepath.Join(collector.DataDir(), "packetpulse.db")), "файл с историей (для режима agent)")
	lanScan := flag.Bool("lan-scan", true, "искать новые устройства в фоне (для режима agent)")
	flag.Parse()

	token, err := readToken(*envFile)
	if err != nil {
		log.Fatalf("токен: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP) // SIGHUP: закрыли окно терминала
	defer stop()

	if *listen == "" {
		def := ":8080"
		if *mode == "agent" {
			def = "127.0.0.1:9100"
		}
		*listen = env("PP_LISTEN", def)
	}
	// Порт занимаем первым: если агент уже запущен, второй не должен трогать базу.
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("не удалось занять %s (PacketPulse уже запущен?): %v", *listen, err)
	}

	static := packetpulse.WebFS()
	var handler http.Handler
	var ph *phone.Service
	finish := func() {} // дождаться записи истории перед выходом

	switch *mode {
	case "agent":
		collector.StartCapture()
		wire.Rec.Setup(filepath.Dir(*dbFile), nil) // долгая запись лежит рядом с базой
		c := collector.New(*interval)
		go c.Run(ctx)
		st, err := store.Open(*dbFile)
		if err != nil {
			log.Printf("история и уведомления выключены: %v", err)
		} else {
			done := make(chan struct{})
			m := collector.NewMonitor(c, st, *lanScan)
			if ph, err = phone.New(st, phone.English(static)); err != nil {
				log.Printf("уведомления на телефон: %v", err)
			}
			m.Phone = ph.Push
			go func() {
				var wg sync.WaitGroup
				wg.Go(func() { server.NewDigests(c, st, wire.Default).Run(ctx, m.Emit) })
				wg.Go(func() { ph.Run(ctx) })
				m.Run(ctx)
				wg.Wait()
				close(done)
			}()
			finish = func() {
				stop()
				<-done
				st.Close()
			}
		}
		handler = server.NewAgent(c, st, ph, static, token)
		if token == "" {
			log.Print("внимание: PP_TOKEN не задан, API доступен любой программе на этом компьютере")
		} else if isTerminal(os.Stderr) { // в файл журнала токен не пишем
			log.Printf("страница без Docker: http://%s/?token=%s", *listen, token)
		}
	case "ui":
		u, err := url.Parse(*agent)
		if err != nil {
			log.Fatalf("неверный адрес агента: %v", err)
		}
		handler = server.NewUI(u, static, token)
		log.Printf("агент: %s", u)
	default:
		log.Fatalf("неизвестный режим %q, нужен agent или ui", *mode)
	}

	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()

	log.Printf("PacketPulse (%s) слушает http://%s", *mode, *listen)
	err = srv.Serve(ln)
	collector.CloseWatch() // вернуть связь устройству, трафик которого смотрели
	wire.Rec.Stop()        // дописать и закрыть файл записи
	finish()
	if err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// readToken берёт PP_TOKEN из файла вида .env, а если файл не указан, из
// окружения. Файл нужен для sudo: он не передаёт переменные окружения.
func readToken(file string) (string, error) {
	if file == "" {
		return os.Getenv("PP_TOKEN"), nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "PP_TOKEN="); ok && v != "" {
			return v, nil
		}
	}
	return "", fmt.Errorf("в файле %s нет PP_TOKEN", file)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
