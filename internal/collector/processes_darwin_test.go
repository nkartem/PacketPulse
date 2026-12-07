//go:build darwin

package collector

import "testing"

func TestParseNettop(t *testing.T) {
	raw := []byte(",packets_in,bytes_in,packets_out,bytes_out,\n" +
		"Google Chrome H.1166,3163,2195547,2284,1023936,\n" +
		"mDNSResponder.485,71706,23389028,2229,190521,\n")
	rows, err := parseNettop(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("ожидали 2 строки, получили %d", len(rows))
	}
	r := rows[0]
	if r.PID != 1166 || r.Name != "Google Chrome H" || r.PacketsIn != 3163 || r.BytesIn != 2195547 || r.PacketsOut != 2284 || r.BytesOut != 1023936 {
		t.Fatalf("неверно разобрано: %+v", r)
	}
}

func TestAppName(t *testing.T) {
	got := appName("/Applications/Notion.app/Contents/Frameworks/Notion Helper.app/Contents/MacOS/Notion Helper")
	if got != "Notion" {
		t.Fatalf("got %q", got)
	}
	if appName("/usr/sbin/mDNSResponder") != "" {
		t.Fatal("ожидали пустое имя для не-.app")
	}
}
