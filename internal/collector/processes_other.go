//go:build !darwin && !linux

package collector

// Заглушка для Windows. Здесь появится своя реализация: GetExtendedTcpTable
// и ETW.
const processesSupported = false

func readProcessCounters() ([]processCounters, error) {
	return nil, ErrNotSupported
}
