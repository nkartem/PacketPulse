package store

// Управление базой: размер, структура и очистка по запросу владельца.

import (
	"cmp"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// dataKind это таблица, которую можно чистить по времени.
type dataKind struct {
	table, col string        // таблица и колонка с unix-временем записи
	keep       time.Duration // сколько агент хранит сам (Prune)
}

// kinds: какие данные можно удалять и по какой колонке смотреть возраст.
// Чего здесь нет (ваши имена и типы устройств, список известных устройств,
// настройки автопроверки), то очистка не трогает.
var kinds = []dataKind{
	{"traffic", "minute", keepTraffic},
	{"conns", "last", keepConns},
	{"devflow", "last", keepConns},
	{"devid", "updated", keepConns},
	{"events", "time", keepEvents},
	{"quality", "minute", keepQuality},
	{"autoname", "at", keepTraffic},
	{"devcheck", "at", keepTraffic},
	{"vulncache", "at", keepConns},
	{"digest", "at", keepDigest},
	{"speed", "at", keepSpeed},
}

// tableTitles: что лежит в каждой таблице, словами для окна «Управление БД».
var tableTitles = map[string]string{
	"traffic":   "Трафик программ по минутам",
	"conns":     "Журнал соединений",
	"devflow":   "Трафик устройств сети (перехват)",
	"devid":     "Определение устройств по трафику",
	"events":    "Журнал событий и уведомления",
	"quality":   "Качество связи (пинг)",
	"autoname":  "Имена устройств из DHCP и mDNS",
	"devcheck":  "Проверки устройств: порты и уязвимости",
	"vulncache": "Кэш ответов базы уязвимостей",
	"wifiap":    "Точки доступа ваших сетей Wi-Fi",
	"devices":   "Известные устройства в каждой сети",
	"names":     "Имена устройств, которые вы задали",
	"devtype":   "Типы устройств, которые вы задали",
	"devmark":   "Пометки устройств: доверенные и нежелательные",
	"speed":     "Тесты скорости",
	"devmodel":  "Модели устройств, которые вы задали",
	"digest":    "Ежедневные сводки",
	"settings":  "Настройки агента",
	"autocheck": "Автопроверка устройств по сетям",
}

// ErrBadKind: попросили очистить таблицу, которую чистить нельзя.
var ErrBadKind = errors.New("неизвестный тип данных для очистки")

func kindOf(table string) (dataKind, bool) {
	i := slices.IndexFunc(kinds, func(k dataKind) bool { return k.table == table })
	if i < 0 {
		return dataKind{}, false
	}
	return kinds[i], true
}

type Column struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	PK      bool   `json:"pk"`
	NotNull bool   `json:"notNull"`
}

type TableInfo struct {
	Name      string     `json:"name"`
	Title     string     `json:"title"`
	Cleanable bool       `json:"cleanable"`
	KeepDays  int        `json:"keepDays,omitempty"` // сколько агент хранит сам
	Rows      int64      `json:"rows"`
	Bytes     int64      `json:"bytes"` // вместе с индексами
	Oldest    *time.Time `json:"oldest,omitempty"`
	Newest    *time.Time `json:"newest,omitempty"`
	Columns   []Column   `json:"columns"`
	Indexes   []string   `json:"indexes"`
}

type DBInfo struct {
	Path      string      `json:"path"`
	FileBytes int64       `json:"fileBytes"` // основной файл
	WALBytes  int64       `json:"walBytes"`  // журнал -wal, ещё не перенесённый в файл
	SHMBytes  int64       `json:"shmBytes"`
	PageSize  int64       `json:"pageSize"`
	Pages     int64       `json:"pages"`
	FreePages int64       `json:"freePages"` // пустое место: вернёт VACUUM
	Tables    []TableInfo `json:"tables"`
}

func fileSize(p string) int64 {
	if fi, err := os.Stat(p); err == nil {
		return fi.Size()
	}
	return 0
}

// quote берёт имя таблицы в кавычки для SQL. Имена берутся из sqlite_schema
// или списка kinds, не из запроса, но лишняя осторожность не мешает.
func quote(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

// Info описывает базу: где лежит, сколько весит, какие в ней таблицы.
func (s *Store) Info() (DBInfo, error) {
	info := DBInfo{Path: s.path, FileBytes: fileSize(s.path), WALBytes: fileSize(s.path + "-wal"), SHMBytes: fileSize(s.path + "-shm"), Tables: []TableInfo{}}
	for q, p := range map[string]*int64{"PRAGMA page_size": &info.PageSize, "PRAGMA page_count": &info.Pages, "PRAGMA freelist_count": &info.FreePages} {
		if err := s.db.QueryRow(q).Scan(p); err != nil {
			return info, err
		}
	}

	// Размер таблиц вместе с индексами. dbstat есть в сборке modernc.org/sqlite;
	// если его не окажется, размеры будут нулями, остальное покажем.
	bytes := map[string]int64{}
	if rows, err := s.db.Query(`SELECT m.tbl_name, sum(d.pgsize) FROM dbstat d JOIN sqlite_schema m ON m.name = d.name GROUP BY m.tbl_name`); err == nil {
		for rows.Next() {
			var t string
			var n int64
			if rows.Scan(&t, &n) == nil {
				bytes[t] = n
			}
		}
		rows.Close()
	}

	type obj struct{ typ, name, tbl string }
	var objs []obj
	rows, err := s.db.Query(`SELECT type, name, tbl_name FROM sqlite_schema WHERE type IN ('table','index') AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return info, err
	}
	for rows.Next() {
		var o obj
		if err := rows.Scan(&o.typ, &o.name, &o.tbl); err != nil {
			rows.Close()
			return info, err
		}
		objs = append(objs, o)
	}
	rows.Close()

	for _, o := range objs {
		if o.typ != "table" {
			continue
		}
		t := TableInfo{Name: o.name, Title: tableTitles[o.name], Bytes: bytes[o.name], Columns: []Column{}, Indexes: []string{}}
		if err := s.db.QueryRow(`SELECT count(*) FROM ` + quote(o.name)).Scan(&t.Rows); err != nil {
			return info, err
		}
		if k, ok := kindOf(o.name); ok {
			t.Cleanable, t.KeepDays = true, int(k.keep/(24*time.Hour))
			var lo, hi sql.NullInt64
			if err := s.db.QueryRow(fmt.Sprintf(`SELECT min(%[1]s), max(%[1]s) FROM %[2]s`, quote(k.col), quote(k.table))).Scan(&lo, &hi); err != nil {
				return info, err
			}
			if lo.Valid {
				a, b := time.Unix(lo.Int64, 0), time.Unix(hi.Int64, 0)
				t.Oldest, t.Newest = &a, &b
			}
		}
		cols, err := s.db.Query(`SELECT name, type, "notnull", pk FROM pragma_table_info(?)`, o.name)
		if err != nil {
			return info, err
		}
		for cols.Next() {
			var c Column
			var pk int
			if err := cols.Scan(&c.Name, &c.Type, &c.NotNull, &pk); err != nil {
				cols.Close()
				return info, err
			}
			c.PK = pk > 0
			t.Columns = append(t.Columns, c)
		}
		cols.Close()
		for _, ix := range objs {
			if ix.typ == "index" && ix.tbl == o.name {
				t.Indexes = append(t.Indexes, ix.name)
			}
		}
		info.Tables = append(info.Tables, t)
	}
	// Сначала самые большие: их и хочется чистить.
	slices.SortStableFunc(info.Tables, func(a, b TableInfo) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(b.Rows, a.Rows), strings.Compare(a.Name, b.Name))
	})
	return info, nil
}

// CleanItem: сколько записей таблицы старше срока и сколько они занимают.
type CleanItem struct {
	Table string `json:"table"`
	Rows  int64  `json:"rows"`  // будет удалено (или удалено)
	Total int64  `json:"total"` // всего в таблице до очистки
	Bytes int64  `json:"bytes"` // примерно: доля строк от размера таблицы
}

type CleanPlan struct {
	Before time.Time   `json:"before"` // удаляются записи старше этого времени
	Items  []CleanItem `json:"items"`
	Rows   int64       `json:"rows"`
	Bytes  int64       `json:"bytes"`
}

type CleanResult struct {
	CleanPlan
	SizeBefore int64 `json:"sizeBefore"` // файл + журнал -wal
	SizeAfter  int64 `json:"sizeAfter"`
	Vacuumed   bool  `json:"vacuumed"`
}

// cutoff: записи с временем раньше этого удаляются. days == 0 значит «все».
func cutoff(now time.Time, days int) (time.Time, int64) {
	if days <= 0 {
		return now, 1 << 62
	}
	t := now.Add(-time.Duration(days) * 24 * time.Hour)
	return t, t.Unix()
}

func checkTables(tables []string) ([]dataKind, error) {
	if len(tables) == 0 {
		return nil, ErrBadKind
	}
	var res []dataKind
	for _, t := range tables {
		k, ok := kindOf(t)
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrBadKind, t)
		}
		if !slices.Contains(res, k) {
			res = append(res, k)
		}
	}
	return res, nil
}

// PlanClean считает, что удалит очистка, ничего не удаляя.
func (s *Store) PlanClean(tables []string, days int, now time.Time) (CleanPlan, error) {
	ks, err := checkTables(tables)
	if err != nil {
		return CleanPlan{}, err
	}
	before, cut := cutoff(now, days)
	plan := CleanPlan{Before: before, Items: []CleanItem{}}
	info, err := s.Info()
	if err != nil {
		return plan, err
	}
	for _, k := range ks {
		it := CleanItem{Table: k.table}
		if err := s.db.QueryRow(fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s < ?`, quote(k.table), quote(k.col)), cut).Scan(&it.Rows); err != nil {
			return plan, err
		}
		for _, t := range info.Tables {
			if t.Name == k.table {
				it.Total = t.Rows
				if t.Rows > 0 {
					it.Bytes = t.Bytes * it.Rows / t.Rows
				}
			}
		}
		plan.Items = append(plan.Items, it)
		plan.Rows += it.Rows
		plan.Bytes += it.Bytes
	}
	return plan, nil
}

// Clean удаляет записи выбранных типов старше days дней (0: все) и, если
// vacuum, сжимает файл: без этого SQLite лишь помечает место свободным.
func (s *Store) Clean(tables []string, days int, vacuum bool, now time.Time) (CleanResult, error) {
	plan, err := s.PlanClean(tables, days, now)
	if err != nil {
		return CleanResult{}, err
	}
	res := CleanResult{CleanPlan: plan, SizeBefore: s.Size()}
	_, cut := cutoff(now, days)
	err = s.tx(func(tx *sql.Tx) error {
		for i, it := range res.Items {
			k, _ := kindOf(it.Table)
			r, err := tx.Exec(fmt.Sprintf(`DELETE FROM %s WHERE %s < ?`, quote(k.table), quote(k.col)), cut)
			if err != nil {
				return err
			}
			n, _ := r.RowsAffected()
			res.Items[i].Rows = n
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	res.Rows = 0
	for _, it := range res.Items {
		res.Rows += it.Rows
	}
	if vacuum {
		if err := s.Vacuum(); err != nil {
			return res, err
		}
		res.Vacuumed = true
	}
	res.SizeAfter = s.Size()
	return res, nil
}

// Size: сколько база занимает на диске сейчас (файл и журнал -wal).
func (s *Store) Size() int64 { return fileSize(s.path) + fileSize(s.path+"-wal") }

// Vacuum переписывает файл без пустого места и переносит журнал -wal в файл.
func (s *Store) Vacuum() error {
	for _, q := range []string{`PRAGMA wal_checkpoint(TRUNCATE)`, `VACUUM`, `PRAGMA wal_checkpoint(TRUNCATE)`} {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	return nil
}
