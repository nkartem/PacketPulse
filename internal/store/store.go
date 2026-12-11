// Package store хранит историю PacketPulse в SQLite: трафик программ по
// минутам, журнал соединений, знакомые устройства и события.
//
// Файл лежит только на этом компьютере и доступен только владельцу:
// в нём видно, какие сайты открывали программы.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // драйвер без cgo: образ Docker собирается с CGO_ENABLED=0
)

const (
	keepTraffic = 31 * 24 * time.Hour
	keepConns   = 7 * 24 * time.Hour
	keepEvents  = 31 * 24 * time.Hour
)

const schema = `
CREATE TABLE IF NOT EXISTS traffic (
	minute INTEGER NOT NULL, app TEXT NOT NULL,
	rx INTEGER NOT NULL, tx INTEGER NOT NULL, tx_inet INTEGER NOT NULL,
	PRIMARY KEY (minute, app)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS conns (
	id INTEGER PRIMARY KEY, first INTEGER NOT NULL, last INTEGER NOT NULL,
	app TEXT NOT NULL, process TEXT NOT NULL, pid INTEGER NOT NULL, proto TEXT NOT NULL,
	raddr TEXT NOT NULL, rport TEXT NOT NULL, site TEXT NOT NULL, iface TEXT NOT NULL,
	rx INTEGER NOT NULL, tx INTEGER NOT NULL, open INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS conns_last ON conns (last);
CREATE TABLE IF NOT EXISTS devices (
	net TEXT NOT NULL, mac TEXT NOT NULL, name TEXT NOT NULL, first INTEGER NOT NULL,
	PRIMARY KEY (net, mac)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY, time INTEGER NOT NULL, kind TEXT NOT NULL,
	title TEXT NOT NULL, text TEXT NOT NULL, read INTEGER NOT NULL DEFAULT 0);
UPDATE conns SET open = 0 WHERE open = 1;`

type Store struct{ db *sql.DB }

// Open открывает базу, а если её нет, создаёт.
func Open(path string) (*Store, error) {
	if err := prepareFile(path); err != nil {
		return nil, err
	}
	dsn := "file:" + (&url.URL{Path: path}).EscapedPath() + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("база %s: %w", path, err)
	}
	return &Store{db}, nil
}

// prepareFile создаёт файл с правами владельца. Под sudo отдаёт его
// обычному пользователю, иначе потом «make agent» не смог бы в него писать.
// Файлам -wal и -shm SQLite сам ставит того же владельца.
func prepareFile(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if os.Geteuid() == 0 && err1 == nil && err2 == nil {
		return errors.Join(os.Chown(dir, uid, gid), os.Chown(path, uid, gid))
	}
	return nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) tx(f func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ---------- трафик ----------

// Traffic это байты программы за минуту. TxInet: сколько из Tx ушло в интернет.
type Traffic struct {
	Minute         time.Time
	App            string
	Rx, Tx, TxInet uint64
}

func (s *Store) AddTraffic(rows []Traffic) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, r := range rows {
			if _, err := tx.Exec(`INSERT INTO traffic VALUES (?,?,?,?,?) ON CONFLICT DO UPDATE SET
				rx = rx + excluded.rx, tx = tx + excluded.tx, tx_inet = tx_inet + excluded.tx_inet`,
				r.Minute.Unix(), r.App, r.Rx, r.Tx, r.TxInet); err != nil {
				return err
			}
		}
		return nil
	})
}

// Range это отрезок истории: N столбиков по Step.
type Range struct {
	Step time.Duration
	N    int
}

var Ranges = map[string]Range{
	"hour": {time.Minute, 60},
	"day":  {30 * time.Minute, 48},
	"week": {3 * time.Hour, 56},
}

type Bucket struct {
	Time time.Time `json:"time"`
	Rx   uint64    `json:"rx"`
	Tx   uint64    `json:"tx"`
}

type AppTotal struct {
	App string `json:"app"`
	Rx  uint64 `json:"rx"`
	Tx  uint64 `json:"tx"`
}

type History struct {
	StepSec int        `json:"stepSec"`
	Since   *time.Time `json:"since"` // с какого времени вообще есть данные
	Buckets []Bucket   `json:"buckets"`
	Apps    []AppTotal `json:"apps"` // по убыванию объёма
}

// History возвращает трафик за отрезок, который заканчивается сейчас.
func (s *Store) History(now time.Time, r Range) (History, error) {
	step := int64(r.Step / time.Second)
	_, off := now.Zone() // столбики по 3 часа выравниваем по местной полуночи
	last := (now.Unix()+int64(off))/step*step - int64(off)
	from := last - int64(r.N-1)*step
	h := History{StepSec: int(step), Buckets: make([]Bucket, r.N), Apps: []AppTotal{}}
	for i := range h.Buckets {
		h.Buckets[i].Time = time.Unix(from+int64(i)*step, 0)
	}

	var first sql.NullInt64
	if err := s.db.QueryRow(`SELECT min(minute) FROM traffic`).Scan(&first); err != nil {
		return h, err
	}
	if first.Valid {
		t := time.Unix(first.Int64, 0)
		h.Since = &t
	}

	rows, err := s.db.Query(`SELECT (minute - ?) / ?, sum(rx), sum(tx) FROM traffic WHERE minute >= ? GROUP BY 1`, from, step, from)
	if err != nil {
		return h, err
	}
	defer rows.Close()
	for rows.Next() {
		var i int
		var b Bucket
		if err := rows.Scan(&i, &b.Rx, &b.Tx); err != nil {
			return h, err
		}
		i = min(i, r.N-1) // часы могли перевести назад
		h.Buckets[i].Rx += b.Rx
		h.Buckets[i].Tx += b.Tx
	}
	if err := rows.Err(); err != nil {
		return h, err
	}
	rows.Close()

	apps, err := s.db.Query(`SELECT app, sum(rx), sum(tx) FROM traffic WHERE minute >= ? GROUP BY app ORDER BY sum(rx) + sum(tx) DESC`, from)
	if err != nil {
		return h, err
	}
	defer apps.Close()
	for apps.Next() {
		var a AppTotal
		if err := apps.Scan(&a.App, &a.Rx, &a.Tx); err != nil {
			return h, err
		}
		h.Apps = append(h.Apps, a)
	}
	return h, apps.Err()
}

// TypicalUpload: сколько байт программа обычно отправляет в интернет за
// 10 минут, когда вообще что-то отправляет (больше 1 МБ). 0, если истории нет.
func (s *Store) TypicalUpload(app string, now time.Time) (float64, error) {
	var v sql.NullFloat64
	err := s.db.QueryRow(`SELECT avg(b) FROM (SELECT sum(tx_inet) AS b FROM traffic
		WHERE app = ? AND minute >= ? AND minute < ? GROUP BY minute / 600 HAVING b > 1048576)`,
		app, now.Add(-7*24*time.Hour).Unix(), now.Add(-10*time.Minute).Unix()).Scan(&v)
	return v.Float64, err
}

// ---------- журнал соединений ----------

// Conn это запись журнала. ID проставляет SaveConns при первой записи.
type Conn struct {
	ID         int64     `json:"id"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	App        string    `json:"app"` // пусто: соединение закрылось раньше, чем узнали программу
	Process    string    `json:"process"`
	PID        int       `json:"pid"`
	Proto      string    `json:"proto"`
	RemoteAddr string    `json:"remoteAddr"`
	RemotePort string    `json:"remotePort"`
	Site       string    `json:"site"`
	Host       string    `json:"host"` // обратный DNS, в базе не хранится
	Interface  string    `json:"interface"`
	Rx         uint64    `json:"rx"`
	Tx         uint64    `json:"tx"`
	Open       bool      `json:"open"`
}

// SaveConns добавляет новые записи и обновляет уже сохранённые.
func (s *Store) SaveConns(conns []*Conn) error {
	ids := make([]int64, len(conns))
	err := s.tx(func(tx *sql.Tx) error {
		for i, c := range conns {
			if c.ID != 0 {
				if _, err := tx.Exec(`UPDATE conns SET last=?, site=?, rx=?, tx=?, open=? WHERE id=?`,
					c.Last.Unix(), c.Site, c.Rx, c.Tx, c.Open, c.ID); err != nil {
					return err
				}
				continue
			}
			res, err := tx.Exec(`INSERT INTO conns (first,last,app,process,pid,proto,raddr,rport,site,iface,rx,tx,open) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				c.First.Unix(), c.Last.Unix(), c.App, c.Process, c.PID, c.Proto, c.RemoteAddr, c.RemotePort, c.Site, c.Interface, c.Rx, c.Tx, c.Open)
			if err != nil {
				return err
			}
			if ids[i], err = res.LastInsertId(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i, id := range ids {
		if id != 0 {
			conns[i].ID = id // только после commit: иначе при ошибке запись потерялась бы
		}
	}
	return nil
}

type JournalQuery struct {
	Search string // программа, сайт или адрес
	Before int64  // записи старше этого ID (следующая страница)
	Limit  int
}

// Journal возвращает записи, новые сверху.
func (s *Store) Journal(q JournalQuery) ([]Conn, error) {
	if q.Before <= 0 {
		q.Before = 1<<63 - 1
	}
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q.Search) + "%"
	rows, err := s.db.Query(`SELECT id,first,last,app,process,pid,proto,raddr,rport,site,iface,rx,tx,open FROM conns
		WHERE id < ?1 AND (app LIKE ?2 ESCAPE '\' OR process LIKE ?2 ESCAPE '\' OR site LIKE ?2 ESCAPE '\' OR raddr LIKE ?2 ESCAPE '\')
		ORDER BY id DESC LIMIT ?3`, q.Before, like, q.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := []Conn{}
	for rows.Next() {
		var c Conn
		var first, last int64
		if err := rows.Scan(&c.ID, &first, &last, &c.App, &c.Process, &c.PID, &c.Proto, &c.RemoteAddr, &c.RemotePort,
			&c.Site, &c.Interface, &c.Rx, &c.Tx, &c.Open); err != nil {
			return nil, err
		}
		c.First, c.Last = time.Unix(first, 0), time.Unix(last, 0)
		res = append(res, c)
	}
	return res, rows.Err()
}

// ---------- устройства ----------

// Devices возвращает MAC-адреса, которые уже видели в сети net (её
// обозначает MAC роутера), и когда эту сеть увидели впервые.
func (s *Store) Devices(net string) (map[string]bool, time.Time, error) {
	rows, err := s.db.Query(`SELECT mac, first FROM devices WHERE net = ?`, net)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	known := map[string]bool{}
	var since time.Time
	for rows.Next() {
		var mac string
		var first int64
		if err := rows.Scan(&mac, &first); err != nil {
			return nil, since, err
		}
		known[mac] = true
		if t := time.Unix(first, 0); since.IsZero() || t.Before(since) {
			since = t
		}
	}
	return known, since, rows.Err()
}

func (s *Store) AddDevice(net, mac, name string, at time.Time) error {
	_, err := s.db.Exec(`INSERT INTO devices VALUES (?,?,?,?) ON CONFLICT DO NOTHING`, net, mac, name, at.Unix())
	return err
}

// ---------- события ----------

// Event это уведомление. Kind: device, upload, offline, online.
type Event struct {
	ID    int64     `json:"id"`
	Time  time.Time `json:"time"`
	Kind  string    `json:"kind"`
	Title string    `json:"title"`
	Text  string    `json:"text"`
	Read  bool      `json:"read"`
}

func (s *Store) AddEvent(e Event) error {
	_, err := s.db.Exec(`INSERT INTO events (time,kind,title,text) VALUES (?,?,?,?)`, e.Time.Unix(), e.Kind, e.Title, e.Text)
	return err
}

// Events возвращает последние события и число непрочитанных.
func (s *Store) Events(limit int) ([]Event, int, error) {
	var unread int
	if err := s.db.QueryRow(`SELECT count(*) FROM events WHERE read = 0`).Scan(&unread); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.Query(`SELECT id,time,kind,title,text,read FROM events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	res := []Event{}
	for rows.Next() {
		var e Event
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Kind, &e.Title, &e.Text, &e.Read); err != nil {
			return nil, 0, err
		}
		e.Time = time.Unix(at, 0)
		res = append(res, e)
	}
	return res, unread, rows.Err()
}

func (s *Store) MarkRead() error {
	_, err := s.db.Exec(`UPDATE events SET read = 1 WHERE read = 0`)
	return err
}

// Prune удаляет старые записи.
func (s *Store) Prune(now time.Time) error {
	for q, keep := range map[string]time.Duration{
		`DELETE FROM traffic WHERE minute < ?`: keepTraffic,
		`DELETE FROM conns WHERE last < ?`:     keepConns,
		`DELETE FROM events WHERE time < ?`:    keepEvents,
	} {
		if _, err := s.db.Exec(q, now.Add(-keep).Unix()); err != nil {
			return err
		}
	}
	return nil
}
