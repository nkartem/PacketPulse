package collector

import (
	"context"
	"debug/buildinfo"
	"encoding/json"
	"strings"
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

func (m *Monitor) describe(id int64, d store.EventDetails) {
	ctx, cancel := context.WithTimeout(m.ctx, describeMax)
	defer cancel()
	if len(d.PIDs) > 0 {
		card, ok := m.c.eventProc(ctx, d.PIDs[0], d.Path)
		if ok {
			if d.Copy == "" && claimsAgent(card.Path) {
				d.Copy = copyOther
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

// eventProc описывает программу. Если она уже закрылась, смотрит на её файл.
func (c *Collector) eventProc(ctx context.Context, pid int, path string) (ProcCard, bool) {
	cards, err := c.Processes(ctx, []int{pid})
	if err == nil && len(cards) == 1 {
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
	info, err := buildinfo.ReadFile(path)
	return err == nil && strings.EqualFold(info.Path, agentPackage)
}
