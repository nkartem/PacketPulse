//go:build darwin

package collector

import (
	"context"
	"os"
	"strconv"
	"time"
)

// notify показывает уведомление macOS. Текст передаётся аргументами, а не
// вставляется в скрипт: имена устройств приходят из сети, им нельзя верить.
func notify(title, text string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := []string{"/usr/bin/osascript",
		"-e", "on run argv",
		"-e", `display notification (item 2 of argv) with title "PacketPulse" subtitle (item 1 of argv)`,
		"-e", "end run", title, text}
	// Под sudo уведомление нужно показать в сеансе пользователя, а не root.
	if uid, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil && os.Geteuid() == 0 {
		id := strconv.Itoa(uid)
		cmd = append([]string{"/bin/launchctl", "asuser", id, "/usr/bin/sudo", "-u", "#" + id}, cmd...)
	}
	_, err := run(ctx, cmd[0], cmd[1:]...)
	logErr("уведомление", err)
}
