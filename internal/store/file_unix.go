//go:build darwin || linux

package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// prepareFor готовит файл базы, когда агент работает от root, а папка
// принадлежит пользователю uid. Любая программа этого пользователя может
// положить туда ссылку на системный файл. Если пойти по ней и сменить хозяина,
// она получит права root, поэтому трогаем только обычные файлы без других имён
// и только в папке самого пользователя.
func prepareFor(path string, uid, gid int) error {
	dir, name := filepath.Split(filepath.Clean(path))
	dir = filepath.Clean(dir)
	if err := makeDir(dir, uid, gid); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	fi, err := root.Stat(".")
	if err != nil {
		return err
	}
	if !ownedBy(fi, uid) {
		return fmt.Errorf("папка %s принадлежит не вам, выберите для базы свою папку", dir)
	}
	// Рядом с базой SQLite ведёт свои файлы и тоже открывает их от root.
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		fi, err := root.Lstat(name + suffix)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !plain(fi) {
			return fmt.Errorf("%s%s: это не обычный файл, уберите его", path, suffix)
		}
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err = f.Stat()
	if err != nil {
		return err
	}
	if !plain(fi) || !ownedBy(fi, uid) && !ownedBy(fi, os.Geteuid()) {
		return fmt.Errorf("%s: это не обычный файл или он принадлежит не вам, уберите его", path)
	}
	return f.Chown(uid, gid)
}

// makeDir создаёт папку для пользователя, если её ещё нет.
func makeDir(dir string, uid, gid int) error {
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	parent, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer parent.Close()
	if fi, err := parent.Stat("."); err != nil || !ownedBy(fi, uid) {
		return fmt.Errorf("папка %s принадлежит не вам, создайте %s сами", filepath.Dir(dir), dir)
	}
	name := filepath.Base(dir)
	if err := parent.Mkdir(name, 0o700); err != nil {
		return err
	}
	d, err := parent.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	// Папку между созданием и открытием могли подменить: отдаём только свою.
	if fi, err := d.Stat(); err != nil || !fi.IsDir() || !ownedBy(fi, os.Geteuid()) {
		return fmt.Errorf("папку %s подменили", dir)
	}
	return d.Chown(uid, gid)
}

func ownedBy(fi fs.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// plain: обычный файл с одним именем, то есть не жёсткая ссылка на чужой.
func plain(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && fi.Mode().IsRegular() && st.Nlink == 1
}
