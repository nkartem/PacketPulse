package server

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/collector"
	"github.com/nkartem/PacketPulse/internal/store"
	"github.com/nkartem/PacketPulse/internal/wire"
)

func codes(v flowView) (res []string) {
	for _, r := range v.Reasons {
		res = append(res, r.Code)
	}
	return res
}

func TestAddSigns(t *testing.T) {
	ok := []reason{{"ok", "x"}}
	isNew := []reason{{"new", "x"}}
	beacon := collector.Beacon{App: "Helper", Host: "c2.example", Addr: "203.0.113.5", Port: "4444", Scope: "internet", Every: 300, Odd: true}
	event := func(text string) store.Event { return store.Event{Kind: "autostart", Text: text} }
	bad := []collector.Note{{Level: "bad"}}
	for name, tc := range map[string]struct {
		flow  flowView
		f     findings
		label string
		codes []string
	}{
		"обычный": {flowView{App: "Chrome", Addr: "203.0.113.1", Label: "normal", Reasons: ok}, findings{}, "normal", []string{"ok"}},
		"маяк, адрес сайта сменился": {flowView{App: "Helper", Host: "c2.example", Addr: "203.0.113.9", Port: "4444", Label: "normal", Reasons: ok},
			findings{beacons: []collector.Beacon{beacon}}, "standard", []string{"rhythm"}},
		"маяк к новому адресату": {flowView{App: "Helper", Addr: "203.0.113.5", Port: "4444", Label: "standard", Reasons: isNew},
			findings{beacons: []collector.Beacon{beacon}}, "suspicious", []string{"new", "rhythm"}},
		"атака, повтор не нужен": {flowView{App: "nginx", Addr: "192.0.2.7", Label: "normal", Reasons: ok},
			findings{attacks: []wire.Attack{{Client: "192.0.2.7", AttackSign: wire.AttackSign{Title: "A"}}, {Client: "192.0.2.7", AttackSign: wire.AttackSign{Title: "A"}}}}, "suspicious", []string{"attack"}},
		"новый автозапуск": {flowView{App: "Updater", Addr: "203.0.113.1", Scope: "internet", Label: "normal", Reasons: ok},
			findings{events: []store.Event{event("com.x · /Applications/Updater.app/Contents/MacOS/Updater")}}, "standard", []string{"autostart"}},
		"опасный автозапуск": {flowView{App: "evil", Addr: "203.0.113.1", Scope: "internet", Label: "normal", Reasons: ok},
			findings{autostart: []collector.AutostartItem{{Program: "/tmp/evil", Notes: bad}}}, "suspicious", []string{"autostart"}},
		"выключенный автозапуск": {flowView{App: "evil", Addr: "203.0.113.1", Scope: "internet", Label: "normal", Reasons: ok},
			findings{autostart: []collector.AutostartItem{{Program: "/tmp/evil", Notes: bad, Disabled: true}}}, "normal", []string{"ok"}},
		"скрипт не бросает тень на весь python": {flowView{App: "python3", Addr: "203.0.113.1", Scope: "internet", Label: "normal", Reasons: ok},
			findings{autostart: []collector.AutostartItem{{Program: "/usr/bin/python3", Script: "/tmp/a.py", Notes: bad}}}, "normal", []string{"ok"}},
		"уязвимое устройство": {flowView{App: "Finder", Addr: "192.168.0.20", Scope: "lan", Label: "normal", Reasons: ok},
			findings{fixes: []collector.Fix{{IP: "192.168.0.20", Level: "warn", Name: "a"}, {IP: "192.168.0.20", Level: "bad", Name: "b", Count: 2}}}, "standard", []string{"device"}},
	} {
		a := analysis{Counts: map[string]int{tc.flow.Label: 1}, Flows: []flowView{tc.flow}}
		addSigns(&a, tc.f)
		if len(a.Flows) != 1 {
			t.Fatalf("%s: соединений %d", name, len(a.Flows))
		}
		got := a.Flows[0]
		if got.Label != tc.label || !slices.Equal(codes(got), tc.codes) || a.Counts[tc.label] != 1 {
			t.Errorf("%s: %s %v %v, нужно %s %v", name, got.Label, codes(got), a.Counts, tc.label, tc.codes)
		}
	}
}

// Маяк почти ничего не весит и мог не попасть в 400 крупнейших соединений.
func TestAddSignsKeepsSmallBeacon(t *testing.T) {
	a := analysis{Counts: map[string]int{"normal": 1}, Flows: []flowView{{App: "Chrome", Addr: "203.0.113.1", Rx: 1 << 30, Label: "normal"}}}
	addSigns(&a, findings{beacons: []collector.Beacon{
		{App: "Helper", Addr: "203.0.113.5", Port: "4444", Odd: true, Rx: 10},
		{App: "Mail", Addr: "203.0.113.6", Port: "993"},
	}})
	if len(a.Flows) != 2 || a.Flows[0].App != "Helper" || a.Counts["standard"] != 1 || a.Counts["normal"] != 1 || a.TotalRx != 10 {
		t.Errorf("%+v", a)
	}
}

func TestLazy(t *testing.T) {
	calls, release := 0, make(chan struct{})
	l := lazy[int]{ttl: time.Hour, load: func(context.Context) (int, bool) { calls++; <-release; return 7, true }}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if v := l.get(ctx); v != 0 { // ещё не готово: не ждём
		t.Errorf("до готовности: %d", v)
	}
	close(release)
	for range 3 {
		if v := l.get(t.Context()); v != 7 {
			t.Errorf("после готовности: %d", v)
		}
	}
	if calls != 1 {
		t.Errorf("загрузок: %d", calls)
	}
}

func TestAnalysisAPIUsesFindings(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	st.SaveConns([]*store.Conn{{First: now, Last: now, App: "Updater", Proto: "tcp4", RemoteAddr: "203.0.113.1", RemotePort: "443", Rx: 5}})
	st.AddEvent(store.Event{Time: now, Kind: "autostart", Title: "t", Text: "x · /opt/x/Updater"})
	c := collector.New(time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go c.Run(ctx)
	w := get(NewAgent(c, st, nil, static, ""), "/api/analysis?range=hour", "localhost", nil)
	var a analysis
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil || w.Code != http.StatusOK {
		t.Fatal(w.Code, err)
	}
	if len(a.Flows) != 1 || a.Flows[0].Label != "suspicious" || !slices.Equal(codes(a.Flows[0]), []string{"new", "autostart"}) {
		t.Errorf("%+v", a.Flows)
	}
}

func TestSignsTranslated(t *testing.T) {
	dict, err := os.ReadFile("../../web/i18n-en.js")
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "signs.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	cyr := regexp.MustCompile(`[А-Яа-яЁё]`)
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, _ := strconv.Unquote(lit.Value); cyr.MatchString(s) && !strings.Contains(string(dict), strconv.Quote(strings.TrimRight(s, ": "))+":") {
				t.Errorf("нет перевода: %s", s)
			}
		}
		return true
	})
}
