package collector

import (
	"cmp"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Подробности события: что за программа и чей это адрес. Узнать это надо
// сразу, пока программа не закрылась, но не задерживая замеры.

const (
	copySame  = "same"
	copyOther = "other"

	agentPackage = "github.com/nkartem/PacketPulse/cmd/packetpulse"
	describeMax  = 30 * time.Second
)

// sameAgent: этот процесс — тот же PacketPulse, что и агент. Подменяется в тестах.
var sameAgent = sameCode

func (m *Monitor) describe(id int64, at time.Time, d store.EventDetails) {
	ctx, cancel := context.WithTimeout(m.ctx, describeMax)
	defer cancel()
	if len(d.PIDs) > 0 {
		before := pidPath(d.PIDs[0])
		card, ok := m.c.eventProc(ctx, d.PIDs[0], d.Path, at)
		if ok {
			if d.Copy == "" && claimsAgent(card.Path) {
				d.Copy = copyOther
			}
			// Процесс мог за это время запустить вместо себя другую программу
			// (execve) или номер занял другой. Сравниваем только пути от ядра.
			if len(card.PIDs) > 0 {
				d.Checked = sameFile(d.Path, before, cmp.Or(card.Sign.exe, card.Path), pidPath(d.PIDs[0]))
			}
			b, err := json.Marshal(card)
			logErr("программа из события", err)
			d.Proc = b
		}
	}
	if d.Addr != "" && scopeOf(d.Addr) == "lan" {
		for _, dev := range m.c.LAN().Devices {
			if dev.IP == d.Addr {
				d.MAC = dev.MAC
			}
		}
	}
	logErr("подробности события", m.st.SetEventDetails(id, d))
}

// sameFile сравнивает файл процесса во время события, до проверки, в карточке и
// после проверки. Если какой-то путь неизвестен, подтвердить совпадение нельзя.
func sameFile(paths ...string) string {
	known := slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return p == "" })
	switch {
	case len(slices.Compact(slices.Clone(known))) > 1:
		return "changed"
	case len(known) < len(paths):
		return ""
	}
	return "same"
}

// eventProc описывает программу. Если она уже закрылась, смотрит на её файл:
// такая карточка без PID, и страница предупреждает, что файл могли подменить.
// Процесс, запущенный после события, занял освободившийся номер: он не виноват.
func (c *Collector) eventProc(ctx context.Context, pid int, path string, at time.Time) (ProcCard, bool) {
	cards, err := c.Processes(ctx, []int{pid})
	if err == nil && len(cards) == 1 && cards[0].Started != nil && !cards[0].Started.After(at) {
		return cards[0], true
	}
	return fileCard(ctx, path)
}

// claimsAgent: в файле написано, что это PacketPulse. Подделать это легко,
// поэтому на тревогу такая запись не влияет, она только подсказка.
func claimsAgent(path string) bool {
	if path == "" {
		return false
	}
	f, err := openRegular(path)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := buildinfo.Read(f)
	return err == nil && strings.EqualFold(info.Path, agentPackage)
}

// openRegular открывает обычный файл не больше maxHashFile. Путь выбирает чужая
// программа: на канале (FIFO) простое открытие зависло бы навсегда, а проверка
// до открытия не спасает от подмены.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && (!st.Mode().IsRegular() || st.Size() > maxHashFile) {
		err = errors.New("не файл или слишком большой")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
