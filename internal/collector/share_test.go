package collector

import (
	"slices"
	"strings"
	"testing"
)

func TestShareMembers(t *testing.T) {
	phone := "bridge100: flags=8a63<UP> mtu 1500\n\tinet 192.168.2.1 netmask 0xffffff00\n\tmember: ap1 flags=3<LEARNING,DISCOVER>\n\t        ifmaxaddr 0 port 15\n\tmember: en7 flags=3<LEARNING,DISCOVER>\n"
	if got := shareMembers(bridgeMembers(phone)); !slices.Equal(got, []string{"ap1", "en7"}) {
		t.Errorf("раздача: %v", got)
	}
	// мост виртуальной машины это не раздача
	if got := shareMembers(bridgeMembers("bridge101: flags=8a63<UP>\n\tmember: vmenet0 flags=3<LEARNING>\n")); len(got) != 0 {
		t.Errorf("виртуальная машина: %v", got)
	}
}

func TestIsShareBridge(t *testing.T) {
	for name, want := range map[string]bool{"bridge100": true, "bridge101": true, "bridge0": false, "bridge": false, "en100": false, "bridge10x": false} {
		if isShareBridge(name) != want {
			t.Errorf("%s: нужно %v", name, want)
		}
	}
}

func TestParseLeases(t *testing.T) {
	text := "{\n\tname=Test-Phone\n\tip_address=192.168.2.2\n\thw_address=1,2:0:0:0:0:1\n\tlease=0x1\n}\n" +
		"{\n\tip_address=192.168.2.3\n}\n{\n\tname=broken\n\tip_address=что-то\n}\n{\n\tname=" + strings.Repeat("я", 100) + "\n\tip_address=192.168.2.4\n}\n{\n\tname=без конца"
	got := parseLeases(text)
	if len(got) != 2 || got["192.168.2.2"] != "Test-Phone" || len([]rune(got["192.168.2.4"])) != 64 {
		t.Errorf("%v", got)
	}
}
