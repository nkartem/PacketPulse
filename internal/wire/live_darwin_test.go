package wire

import "testing"

// Проверка фильтра не должна ронять агента: Close у неоткрытого захвата
// падал внутри libpcap.
func TestCheckBPF(t *testing.T) {
	for expr, ok := range map[string]bool{"": true, "tcp port 80": true, "port 53 or host 192.0.2.1": true, "tcp prt": false, "((": false} {
		if err := CheckBPF(expr); (err == nil) != ok {
			t.Errorf("%q: %v", expr, err)
		}
	}
}
