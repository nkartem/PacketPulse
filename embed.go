// Package packetpulse встраивает файлы веб-интерфейса в бинарник.
package packetpulse

import (
	"embed"
	"io/fs"
)

//go:embed web
var webFiles embed.FS

// WebFS возвращает содержимое папки web.
func WebFS() fs.FS {
	sub, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	return sub
}
