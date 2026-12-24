package wire

/*
#include <stdlib.h>
#include <pcap/pcap.h>
*/
import "C"

import (
	"errors"
	"unsafe"
)

// compileBPF проверяет фильтр захвата без сетевой карты и без прав root.
//
// Не через pcap.CompileBPFFilter: тот при закрытии вызывает pcap_breakloop, а у
// захвата из pcap_open_dead в libpcap этой функции нет. Агент падал целиком,
// стоило ввести любой фильтр.
func compileBPF(expr string) error {
	h := C.pcap_open_dead(C.DLT_EN10MB, 65535)
	if h == nil {
		return errors.New("не удалось проверить фильтр захвата")
	}
	defer C.pcap_close(h)
	s := C.CString(expr)
	defer C.free(unsafe.Pointer(s))
	var prog C.struct_bpf_program
	if C.pcap_compile(h, &prog, s, 1, C.PCAP_NETMASK_UNKNOWN) != 0 {
		return errors.New(C.GoString(C.pcap_geterr(h)))
	}
	C.pcap_freecode(&prog)
	return nil
}
