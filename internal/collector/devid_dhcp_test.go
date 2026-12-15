package collector

import "testing"

// applyDHCPVendor должен выводить тип и ОС из vendor class, но не трогать
// уже известный тип.
func TestApplyDHCPVendor(t *testing.T) {
	cases := []struct {
		vendor, wantType, wantOS string
	}{
		{"android-dhcp-14", "phone", "Android"},
		{"MSFT 5.0", "computer", "Windows"},
		{"dhcpcd-9.4.1", "", "Linux"},
		{"", "", ""},
	}
	for _, c := range cases {
		d := &Device{}
		applyDHCPVendor(d, c.vendor)
		gotType, gotOS := "", ""
		if d.FP != nil {
			gotType, gotOS = d.FP.Type, d.FP.OS
		}
		if gotType != c.wantType || gotOS != c.wantOS {
			t.Errorf("vendor %q: тип=%q ос=%q, ждали тип=%q ос=%q", c.vendor, gotType, gotOS, c.wantType, c.wantOS)
		}
	}

	// Уже определённый тип vendor class не перетирает.
	d := &Device{FP: &Fingerprint{Type: "router", TypeLabel: "Роутер или точка доступа"}}
	applyDHCPVendor(d, "android-dhcp-14")
	if d.FP.Type != "router" {
		t.Errorf("vendor перетёр известный тип: %q", d.FP.Type)
	}
	if d.FP.OS != "Android" {
		t.Errorf("vendor должен был добавить ОС: %q", d.FP.OS)
	}
}

// Ручной тип важнее любого автоопределения.
func TestApplyManualType(t *testing.T) {
	d := &Device{FP: &Fingerprint{Type: "router", Confidence: "точно"}}
	applyManualType(d, "camera")
	if d.FP.Type != "camera" || d.FP.TypeLabel != "Камера" || d.FP.Confidence != "вручную" {
		t.Errorf("ручной тип не применён: %+v", d.FP)
	}
}

func TestValidDeviceType(t *testing.T) {
	for _, ok := range []string{"", "phone", "iot", "camera"} {
		if !ValidDeviceType(ok) {
			t.Errorf("тип %q должен быть допустим", ok)
		}
	}
	for _, bad := range []string{"console", "smart", "banana"} {
		if ValidDeviceType(bad) {
			t.Errorf("тип %q не должен быть допустим", bad)
		}
	}
}
