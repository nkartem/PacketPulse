//go:build darwin || linux

package store

import (
	"os"
	"path/filepath"
	"testing"
)

// Папку базы контролирует пользователь, а агент работает от root: подложенные
// ссылки не должны увести его к чужим файлам.
func TestPrepareForRefusesLinks(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	victim := filepath.Join(t.TempDir(), "victim")
	must(os.WriteFile(victim, []byte("x"), 0o600))
	for name, put := range map[string]func(db string) error{
		"ссылка вместо базы":   func(db string) error { return os.Symlink(victim, db) },
		"ссылка в никуда":      func(db string) error { return os.Symlink(victim+"-new", db) },
		"жёсткая ссылка":       func(db string) error { return os.Link(victim, db) },
		"ссылка вместо wal":    func(db string) error { return os.Symlink(victim, db+"-wal") },
		"жёсткая ссылка в shm": func(db string) error { return os.Link(victim, db+"-shm") },
		"папка вместо базы":    func(db string) error { return os.Mkdir(db, 0o700) },
	} {
		db := filepath.Join(t.TempDir(), "t.db")
		must(put(db))
		if prepareFor(db, uid, gid) == nil {
			t.Errorf("%s: не отказали", name)
		}
	}
	if _, err := os.Lstat(victim + "-new"); err == nil {
		t.Error("создали файл по чужой ссылке")
	}
	// Папка другого пользователя.
	if prepareFor(filepath.Join(t.TempDir(), "t.db"), uid+1, gid) == nil {
		t.Error("чужая папка: не отказали")
	}
	// Обычный случай: папки ещё нет, потом она уже есть.
	db := filepath.Join(t.TempDir(), "new", "t.db")
	must(prepareFor(db, uid, gid))
	must(prepareFor(db, uid, gid))
	fi, err := os.Stat(db)
	must(err)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("права %v", fi.Mode())
	}
}
