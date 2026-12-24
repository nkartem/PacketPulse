package collector

import (
	"fmt"
	"testing"
	"time"
)

func TestDeviceFixes(t *testing.T) {
	at := time.Now()
	r := DevCheck{
		Ports:   &PortScan{At: at, Ports: append(tcpPorts(22, 23, 80, 554, 45678), OpenPort{Port: 53, Proto: "udp"})},
		PortLog: []PortDiff{{At: at, Changes: []PortChange{{Port: 45678, Kind: portOpened}, {Port: 53, Kind: portOpened}, {Port: 22, Kind: portFound}, {Port: 8080, Kind: portClosed}}}},
		Vulns: &VulnScan{At: at.Add(-time.Hour), Checked: []VulnCheck{{Name: "OpenSSH 8.4", Distro: true}}, Vulns: []Vuln{
			{ID: "a", Product: "OpenSSH 8.4", Port: 22, Severity: "high", Score: 8},
			{ID: "b", Product: "OpenSSH 8.4", Port: 22, Severity: "medium", Score: 5, Exploited: true},
			{ID: "c", Product: "OpenSSH 8.4", Port: 22, Severity: "critical", Score: 9.8},
			{ID: "d", Product: "OpenSSH 8.4", Port: 22, Severity: "critical", Score: 9.1},
			{ID: "e", Product: "OpenSSH 8.4", Port: 22, Severity: "medium", Score: 5},
			{ID: "gone", Product: "nginx 1.0", Port: 8080, Severity: "critical", Score: 9},
			{ID: "model", Product: "TV", ByModel: true, Severity: "critical", Score: 9, Exploited: true},
			{ID: "other", Product: "TV2", ByModel: true, Similar: true, Severity: "critical", Score: 9},
		}},
	}
	got := ""
	items := deviceFixes(Device{IP: "192.0.2.5"}, r)
	sortFixes(items)
	for _, f := range items {
		got += fmt.Sprintf("%d %s %d %v %d/%d %v %v;", f.rank, f.Level, f.Port, f.Opened, f.Exploited, f.Count, f.IDs, f.Distro)
	}
	want := fmt.Sprintf("%d bad 0 false 1/4 [b c d] true;%d bad 23 false 0/0 [] false;%d warn 0 false 1/1 [model] false;", fixExploited, fixBadPort, fixModel) +
		fmt.Sprintf("%d warn 45678 true 0/0 [] false;%d warn 554 false 0/0 [] false;", fixNewPort, fixWarnPort)
	if got != want {
		t.Errorf("получили %s\nнужно    %s", got, want)
	}
	if n := len(deviceFixes(Device{}, DevCheck{})); n != 0 {
		t.Errorf("устройство не проверяли, а дел %d", n)
	}
	// Порт промолчал или программа осталась на другом порту: дыру не прячем.
	r.PortLog[0].Changes[3].Kind = portSilent
	if n := len(vulnFixes(Device{}, &r)); n != 3 {
		t.Errorf("порт промолчал: дел %d, нужно 3", n)
	}
	r.PortLog[0].Changes[3].Kind = portClosed
	r.Ports.Ports[2].Products = []Product{{Name: "nginx", Version: "1.0"}}
	if n := len(vulnFixes(Device{}, &r)); n != 3 {
		t.Errorf("программа на другом порту: дел %d, нужно 3", n)
	}
	// Устройство спит: о закрытых портах это ничего не говорит.
	r.Ports = &PortScan{At: at, Silent: true}
	if n := len(vulnFixes(Device{}, &r)); n != 3 {
		t.Errorf("дел %d, нужно 3", n)
	}
	// Одинаковые дела: роутер первым, потом недавно открытые.
	items = []Fix{{IP: "a"}, {IP: "b", Opened: true}, {IP: "c", Router: true}}
	if sortFixes(items); items[0].IP != "c" || items[1].IP != "b" {
		t.Errorf("%+v", items)
	}
}
