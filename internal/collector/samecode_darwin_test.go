//go:build darwin

package collector

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// Вторая копия той же программы узнаётся под любым именем, а другая
// программа не узнаётся даже под именем агента.
func TestSameCode(t *testing.T) {
	if os.Getenv("PP_WAIT") != "" {
		os.Stdin.Read(make([]byte, 1))
		return
	}
	if runtime.GOARCH != "arm64" {
		t.Skip("на Intel у программ Go нет подписи")
	}
	if !sameCode(os.Getpid()) {
		t.Fatal("агент не узнал сам себя")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Ссылка, а не копия: скопированную системную программу macOS сразу убивает.
	start := func(from, name string, args ...string) int {
		path := filepath.Join(t.TempDir(), name)
		if err := os.Symlink(from, path); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(path, args...)
		cmd.Env = append(os.Environ(), "PP_WAIT=1")
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close(); cmd.Wait() })
		return cmd.Process.Pid
	}
	if !sameCode(start(exe, "other-name", "-test.run=^TestSameCode$")) {
		t.Error("копия под другим именем не узнана")
	}
	pid := start("/bin/cat", "packetpulse")
	if _, ok := cdHash(pid); !ok {
		t.Error("отпечаток чужой программы не прочитался: проверка ничего не проверила")
	}
	if sameCode(pid) {
		t.Error("чужая программа принята за агента")
	}
	if sameCode(1) || sameCode(0) || sameCode(-1) {
		t.Error("launchd и неверные номера")
	}
}
