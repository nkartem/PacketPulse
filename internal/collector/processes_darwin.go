//go:build darwin

package collector

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

const processesSupported = true

// readProcessCounters на macOS использует встроенную утилиту nettop.
// Она показывает накопительные байты и пакеты по каждому процессу
// и не требует прав администратора.
func readProcessCounters() ([]processCounters, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "/usr/bin/nettop",
		"-P", "-L", "1", "-x", "-n", // -n: без DNS, иначе nettop может зависнуть
		"-J", "bytes_in,bytes_out,packets_in,packets_out")
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("nettop: %w", err)
	}

	rows, err := parseNettop(raw)
	if err != nil {
		return nil, err
	}

	ids := make([]procID, len(rows))
	for i, r := range rows {
		ids[i] = procID{r.PID, r.Name}
	}
	names := countNames.of(ctx, ids)
	for i, id := range ids {
		n := names[id]
		rows[i].Path, rows[i].Name, rows[i].App = n.comm, n.name, n.app
	}
	return rows, nil
}

// nettopRows делит вывод nettop на строки и столбцы. Это похоже на CSV, но
// кавычек nettop не ставит, а имя программы может содержать и кавычку, и
// запятую. Поэтому числа считаем справа, а всё остальное это имя: иначе
// программа с кавычкой в имени спрятала бы от агента себя и соседей.
func nettopRows(raw []byte) [][]string {
	var rows [][]string
	head := "" // начало имени, в котором есть перевод строки
	for line := range strings.Lines(string(raw)) {
		line = head + strings.TrimRight(line, "\r\n")
		head = ""
		rec := strings.Split(line, ",")
		if len(rows) > 0 {
			if len(rec) < len(rows[0]) { // столбцов не хватает: имя продолжается на следующей строке
				head = line + "\n"
				continue
			}
			if extra := len(rec) - len(rows[0]); extra > 0 { // запятые в имени программы
				rec = append([]string{strings.Join(rec[:extra+1], ",")}, rec[extra+1:]...)
			}
		}
		rows = append(rows, rec)
	}
	return rows
}

// parseNettop разбирает CSV вида:
//
//	,packets_in,bytes_in,packets_out,bytes_out,
//	Google Chrome H.1166,3163,2195547,2284,1023936,
//
// Порядок колонок nettop выбирает сам, поэтому читаем его из заголовка.
func parseNettop(raw []byte) ([]processCounters, error) {
	records := nettopRows(raw)
	if len(records) == 0 {
		return nil, nil
	}

	col := map[string]int{}
	for i, h := range records[0] {
		col[strings.TrimSpace(h)] = i
	}
	get := func(rec []string, name string) uint64 {
		i, ok := col[name]
		if !ok || i >= len(rec) {
			return 0
		}
		v, _ := strconv.ParseUint(strings.TrimSpace(rec[i]), 10, 64)
		return v
	}

	out := make([]processCounters, 0, len(records)-1)
	seen := map[int]int{} // PID -> место в out
	for _, rec := range records[1:] {
		if len(rec) == 0 || rec[0] == "" {
			continue
		}
		// Имя и PID разделены последней точкой: "Google Chrome H.1166".
		dot := strings.LastIndex(rec[0], ".")
		if dot < 0 {
			continue
		}
		pid, err := strconv.Atoi(rec[0][dot+1:])
		if err != nil {
			continue
		}
		if slices.Contains(rec[1:len(records[0])-1], "") {
			continue // у настоящей строки заполнены все числа
		}
		row := processCounters{
			PID:        pid,
			Name:       rec[0][:dot],
			BytesIn:    get(rec, "bytes_in"),
			BytesOut:   get(rec, "bytes_out"),
			PacketsIn:  get(rec, "packets_in"),
			PacketsOut: get(rec, "packets_out"),
		}
		// Один PID дважды: программа вписала в своё имя чужую строку. Имя короче 16
		// знаков, со всеми числами в него влезет не больше 999 байт трафика, поэтому
		// настоящая строка та, где байт больше. Меньше этого подделка и не скроет.
		if i, dup := seen[pid]; dup {
			if row.BytesIn+row.BytesOut > out[i].BytesIn+out[i].BytesOut {
				out[i] = row
			}
			continue
		}
		seen[pid] = len(out)
		out = append(out, row)
	}
	return out, nil
}

// readProcessPaths возвращает полный путь к исполняемому файлу для каждого PID.
// nettop обрезает имена до 15 символов, а ps показывает их целиком.
func readProcessPaths(ctx context.Context) map[int]string {
	out := map[int]string{}
	raw, err := exec.CommandContext(ctx, "/bin/ps", "-axo", "pid=,comm=").Output()
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		sp := strings.IndexByte(line, ' ')
		if sp < 0 {
			continue
		}
		pid, err := strconv.Atoi(line[:sp])
		if err != nil {
			continue
		}
		out[pid] = strings.TrimSpace(line[sp+1:])
	}
	return out
}
