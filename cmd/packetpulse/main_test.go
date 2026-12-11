package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadToken(t *testing.T) {
	f := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(f, []byte("# комментарий\nOTHER=1\nPP_TOKEN=abc123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readToken(f); err != nil || got != "abc123" {
		t.Errorf("из файла: %q, %v", got, err)
	}
	if _, err := readToken(f + ".missing"); err == nil {
		t.Error("нет файла: нужна ошибка, а не запуск без защиты")
	}
	t.Setenv("PP_TOKEN", "from-env")
	if got, err := readToken(""); err != nil || got != "from-env" {
		t.Errorf("из окружения: %q, %v", got, err)
	}
}
