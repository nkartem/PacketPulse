//go:build darwin

package collector

import (
	"os"
	"sync"
	"syscall"
	"unsafe"
)

// Отпечаток кода (CDHash) работающего процесса хранит ядро macOS. Имя и путь
// программа может выбрать любые, файл на диске может подменить, а отпечаток
// самой программы нет: ядро сверяет с ним каждую страницу её кода.

const (
	sysCSOps    = 169 // csops(pid, op, buf, size) из bsd/sys/codesign.h
	csOpStatus  = 0
	csOpCDHash  = 5
	csValid     = 0x00000001
	csDebugged  = 0x10000000 // код меняли отладчиком
	cdHashBytes = 20
)

func csops(pid, op int, buf unsafe.Pointer, size uintptr) bool {
	_, _, e := syscall.Syscall6(sysCSOps, uintptr(pid), uintptr(op), uintptr(buf), size, 0, 0)
	return e == 0
}

func cdHash(pid int) (hash [cdHashBytes]byte, ok bool) {
	var flags uint32
	if !csops(pid, csOpStatus, unsafe.Pointer(&flags), unsafe.Sizeof(flags)) || flags&csValid == 0 || flags&csDebugged != 0 {
		return hash, false
	}
	ok = csops(pid, csOpCDHash, unsafe.Pointer(&hash), cdHashBytes) && hash != [cdHashBytes]byte{}
	return hash, ok
}

var ownHash = sync.OnceValues(func() ([cdHashBytes]byte, bool) { return cdHash(os.Getpid()) })

// sameCode: процесс pid выполняет ту же программу, что и агент. На Mac с Intel
// у программы нет подписи, и ответ всегда «нет». «Да» не значит «безопасно»: в
// копию могли подгрузить чужую библиотеку, и отпечаток этого не покажет.
func sameCode(pid int) bool {
	own, ok := ownHash()
	if !ok || pid <= 0 {
		return false
	}
	h, ok := cdHash(pid)
	return ok && h == own
}
