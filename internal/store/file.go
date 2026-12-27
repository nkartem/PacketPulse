package store

import (
	"cmp"
	"os"
	"path/filepath"
	"strconv"
)

// prepareFile создаёт файл с правами владельца. Под sudo отдаёт его
// обычному пользователю, иначе потом «make agent» не смог бы в него писать.
// Файлам -wal и -shm SQLite сам ставит того же владельца.
func prepareFile(path string) error {
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if os.Geteuid() == 0 && uid != 0 && err1 == nil && err2 == nil {
		return prepareFor(path, uid, gid)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	return cmp.Or(err, f.Close())
}
