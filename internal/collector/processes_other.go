//go:build !darwin

package collector

// Заглушка для Linux и Windows. Здесь появится своя реализация:
//   - Linux: /proc/net/* + /proc/<pid>/fd или eBPF;
//   - Windows: GetExtendedTcpTable / ETW.
const processesSupported = false

func readProcessCounters() ([]processCounters, error) {
	return nil, ErrNotSupported
}
