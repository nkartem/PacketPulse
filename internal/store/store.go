// Package store хранит историю PacketPulse в SQLite: трафик программ по
// минутам, журнал соединений, устройства и их имена, качество связи и события.
//
// Файл лежит только на этом компьютере и доступен только владельцу:
// в нём видно, какие сайты открывали программы.
package store

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite" // драйвер без cgo: образ Docker собирается с CGO_ENABLED=0
)

const (
	keepTraffic = 31 * 24 * time.Hour
	keepConns   = 7 * 24 * time.Hour
	keepEvents  = 31 * 24 * time.Hour
	keepQuality = 31 * 24 * time.Hour
	keepDigest  = 31 * 24 * time.Hour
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
CREATE TABLE IF NOT EXISTS wifiap (
	ssid TEXT NOT NULL, bssid TEXT NOT NULL, security TEXT NOT NULL, first INTEGER NOT NULL, trusted INTEGER NOT NULL,
	PRIMARY KEY (ssid, bssid)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS names (mac TEXT PRIMARY KEY, name TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS quality (
	minute INTEGER NOT NULL, target TEXT NOT NULL,
	sent INTEGER NOT NULL, lost INTEGER NOT NULL, sum_ms REAL NOT NULL, max_ms REAL NOT NULL,
	PRIMARY KEY (minute, target)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS devflow (
	mac TEXT NOT NULL, raddr TEXT NOT NULL, rport TEXT NOT NULL, proto TEXT NOT NULL,
	site TEXT NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, pkts INTEGER NOT NULL,
	first INTEGER NOT NULL, last INTEGER NOT NULL,
	PRIMARY KEY (mac, raddr, rport)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS devflow_last ON devflow (last);
CREATE TABLE IF NOT EXISTS devid (
	mac TEXT PRIMARY KEY, type TEXT NOT NULL, os TEXT NOT NULL, brand TEXT NOT NULL,
	why TEXT NOT NULL, updated INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS autoname (
	mac TEXT PRIMARY KEY, host TEXT NOT NULL, vendor TEXT NOT NULL, at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS devtype (mac TEXT PRIMARY KEY, type TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS devmodel (mac TEXT PRIMARY KEY, model TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS devcheck (mac TEXT PRIMARY KEY, at INTEGER NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS vulncache (query TEXT PRIMARY KEY, at INTEGER NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS autocheck (net TEXT PRIMARY KEY, enabled INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS digest (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, data BLOB NOT NULL);
UPDATE conns SET open = 0 WHERE open = 1;`

type Store struct {
	db   *sql.DB
	path string // файл базы: его размер показывает «Управление БД»
}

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
	return &Store{db: db, path: path}, nil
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

// Start возвращает начало отрезка (unix-секунды).
func (r Range) Start(now time.Time) int64 { return r.start(now) }

// start возвращает начало первого столбика отрезка, который заканчивается сейчас.
func (r Range) start(now time.Time) int64 {
	step := int64(r.Step / time.Second)
	_, off := now.Zone() // столбики по 3 часа выравниваем по местной полуночи
	last := (now.Unix()+int64(off))/step*step - int64(off)
	return last - int64(r.N-1)*step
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
	step, from := int64(r.Step/time.Second), r.start(now)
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

// TrafficRows возвращает трафик за отрезок по столбикам и программам, для CSV.
func (s *Store) TrafficRows(now time.Time, r Range) ([]Traffic, error) {
	step, from := int64(r.Step/time.Second), r.start(now)
	rows, err := s.db.Query(`SELECT ?1 + (minute - ?1) / ?2 * ?2, app, sum(rx), sum(tx), sum(tx_inet)
		FROM traffic WHERE minute >= ?1 GROUP BY 1, app ORDER BY 1, app`, from, step)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []Traffic
	for rows.Next() {
		var t Traffic
		var at int64
		if err := rows.Scan(&at, &t.App, &t.Rx, &t.Tx, &t.TxInet); err != nil {
			return nil, err
		}
		t.Minute = time.Unix(at, 0)
		res = append(res, t)
	}
	return res, rows.Err()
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
	Host       string    `json:"host"`            // обратный DNS, в базе не хранится
	Brand      string    `json:"brand,omitempty"` // известный сервис по имени сайта, в базе не хранится
	BrandBy    string    `json:"brandBy,omitempty"`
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

// NoLimit: все записи журнала, без разбивки на страницы.
const NoLimit = -1

type JournalQuery struct {
	// Слова через пробел: программа, сайт или адрес. Подходят записи, где есть
	// все слова. «-слово» исключает, «:443» ищет порт.
	Search   string
	Proto    string    // tcp, udp или пусто
	Scope    string    // internet, lan или пусто
	OpenOnly bool      // только открытые сейчас
	Since    time.Time // были активны не раньше
	MinBytes int64     // принято и отправлено не меньше
	Before   int64     // записи старше этого ID (следующая страница)
	Limit    int
}

// pp_lan(адрес): 1, если адрес из локальной сети.
func init() {
	sqlite.MustRegisterDeterministicScalarFunction("pp_lan", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		s, _ := args[0].(string)
		a, err := netip.ParseAddr(s)
		if err == nil && (a.IsPrivate() || a.IsLinkLocalUnicast()) {
			return int64(1), nil
		}
		return int64(0), nil
	})
}

// where собирает условие и его значения.
func (q JournalQuery) where() (string, []any) {
	cond, args := []string{"id < ?"}, []any{q.Before}
	add := func(c string, v ...any) { cond, args = append(cond, c), append(args, v...) }
	for _, word := range strings.Fields(q.Search) {
		not := ""
		if w := strings.TrimPrefix(word, "-"); w != word && w != "" {
			not, word = "NOT ", w
		}
		if p, ok := strings.CutPrefix(word, ":"); ok {
			if _, err := strconv.ParseUint(p, 10, 16); err == nil {
				add(not+"rport = ?", p)
				continue
			}
		}
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(word) + "%"
		add(not+`(app LIKE ? ESCAPE '\' OR process LIKE ? ESCAPE '\' OR site LIKE ? ESCAPE '\' OR raddr LIKE ? ESCAPE '\')`, like, like, like, like)
	}
	if q.Proto != "" {
		add("substr(proto, 1, 3) = ?", q.Proto) // в базе tcp4, tcp6, udp4, udp6
	}
	switch q.Scope {
	case "lan":
		add("pp_lan(raddr) = 1")
	case "internet":
		add("pp_lan(raddr) = 0")
	}
	if q.OpenOnly {
		add("open = 1")
	}
	if !q.Since.IsZero() {
		add("last >= ?", q.Since.Unix())
	}
	if q.MinBytes > 0 {
		add("rx + tx >= ?", q.MinBytes)
	}
	return strings.Join(cond, " AND "), args
}

// Journal возвращает записи, новые сверху.
func (s *Store) Journal(q JournalQuery) ([]Conn, error) {
	if q.Before <= 0 {
		q.Before = 1<<63 - 1
	}
	where, args := q.where()
	rows, err := s.db.Query(`SELECT id,first,last,app,process,pid,proto,raddr,rport,site,iface,rx,tx,open FROM conns
		WHERE `+where+` ORDER BY id DESC LIMIT ?`, append(args, q.Limit)...)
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

// WiFiPoint это точка доступа сети, к которой подключался Mac.
type WiFiPoint struct {
	SSID, BSSID, Security string
	First                 time.Time
	Trusted               bool // своя, а не похожая на двойника
}

func (s *Store) WiFiPoints() ([]WiFiPoint, error) {
	rows, err := s.db.Query(`SELECT ssid, bssid, security, first, trusted FROM wifiap`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []WiFiPoint
	for rows.Next() {
		var p WiFiPoint
		var first int64
		if err := rows.Scan(&p.SSID, &p.BSSID, &p.Security, &first, &p.Trusted); err != nil {
			return nil, err
		}
		p.First = time.Unix(first, 0)
		res = append(res, p)
	}
	return res, rows.Err()
}

func (s *Store) DeleteWiFiPoint(ssid, bssid string) error {
	_, err := s.db.Exec(`DELETE FROM wifiap WHERE ssid = ? AND bssid = ?`, ssid, bssid)
	return err
}

func (s *Store) SaveWiFiPoint(p WiFiPoint) error {
	_, err := s.db.Exec(`INSERT INTO wifiap VALUES (?,?,?,?,?) ON CONFLICT DO UPDATE SET security = excluded.security, trusted = excluded.trusted`,
		p.SSID, p.BSSID, p.Security, p.First.Unix(), p.Trusted)
	return err
}

// DeviceNames возвращает имена, которые дал устройствам пользователь: MAC -> имя.
func (s *Store) DeviceNames() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT mac, name FROM names`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := map[string]string{}
	for rows.Next() {
		var mac, name string
		if err := rows.Scan(&mac, &name); err != nil {
			return nil, err
		}
		res[mac] = name
	}
	return res, rows.Err()
}

// SetDeviceName запоминает имя, пустое имя удаляет запись.
func (s *Store) SetDeviceName(mac, name string) error {
	if name == "" {
		_, err := s.db.Exec(`DELETE FROM names WHERE mac = ?`, mac)
		return err
	}
	_, err := s.db.Exec(`INSERT INTO names VALUES (?,?) ON CONFLICT DO UPDATE SET name = excluded.name`, mac, name)
	return err
}

// ---------- качество связи ----------

// Кого проверяем пингом.
const (
	TargetRouter   = "router"
	TargetInternet = "internet"
)

// Quality это итог проверок одной цели за минуту.
type Quality struct {
	Minute       time.Time
	Target       string
	Sent, Lost   int
	SumMs, MaxMs float64 // сумма и максимум задержек по ответам
}

func (s *Store) AddQuality(rows []Quality) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, r := range rows {
			if _, err := tx.Exec(`INSERT INTO quality VALUES (?,?,?,?,?,?) ON CONFLICT DO UPDATE SET
				sent = sent + excluded.sent, lost = lost + excluded.lost,
				sum_ms = sum_ms + excluded.sum_ms, max_ms = max(max_ms, excluded.max_ms)`,
				r.Minute.Unix(), r.Target, r.Sent, r.Lost, r.SumMs, r.MaxMs); err != nil {
				return err
			}
		}
		return nil
	})
}

// Ping это сводка проверок. AvgMs нет, если не пришло ни одного ответа.
type Ping struct {
	Sent  int      `json:"sent"`
	Lost  int      `json:"lost"`
	AvgMs *float64 `json:"avgMs"`
	MaxMs float64  `json:"maxMs"`

	sum float64
}

func (p *Ping) add(sent, lost int, sum, maxMs float64) {
	p.Sent, p.Lost, p.sum, p.MaxMs = p.Sent+sent, p.Lost+lost, p.sum+sum, max(p.MaxMs, maxMs)
	if got := p.Sent - p.Lost; got > 0 {
		avg := p.sum / float64(got)
		p.AvgMs = &avg
	}
}

type Pings struct {
	Router   Ping `json:"router"`
	Internet Ping `json:"internet"`
}

func (p *Pings) target(name string) *Ping {
	if name == TargetRouter {
		return &p.Router
	}
	return &p.Internet
}

type QualityBucket struct {
	Time time.Time `json:"time"`
	Pings
}

type QualityHistory struct {
	StepSec int             `json:"stepSec"`
	Buckets []QualityBucket `json:"buckets"`
	Recent  Pings           `json:"recent"` // за последние recentQuality: по ним судим о связи сейчас
}

const recentQuality = 5 * time.Minute

func (s *Store) QualityHistory(now time.Time, r Range) (QualityHistory, error) {
	step, from := int64(r.Step/time.Second), r.start(now)
	h := QualityHistory{StepSec: int(step), Buckets: make([]QualityBucket, r.N)}
	for i := range h.Buckets {
		h.Buckets[i].Time = time.Unix(from+int64(i)*step, 0)
	}
	rows, err := s.db.Query(`SELECT minute, target, sent, lost, sum_ms, max_ms FROM quality WHERE minute >= ?`, from)
	if err != nil {
		return h, err
	}
	defer rows.Close()
	recent := now.Add(-recentQuality).Unix()
	for rows.Next() {
		var at int64
		var target string
		var sent, lost int
		var sum, maxMs float64
		if err := rows.Scan(&at, &target, &sent, &lost, &sum, &maxMs); err != nil {
			return h, err
		}
		i := min(int((at-from)/step), r.N-1) // часы могли перевести назад
		h.Buckets[i].target(target).add(sent, lost, sum, maxMs)
		if at >= recent {
			h.Recent.target(target).add(sent, lost, sum, maxMs)
		}
	}
	return h, rows.Err()
}

// ---------- события ----------

// Event это уведомление. Kind: device, upload, suspicious, offline, online, vuln, camera, mic, stream, digest.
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

// EventsBetween возвращает события за отрезок (from, to], старые сверху.
func (s *Store) EventsBetween(from, to time.Time) ([]Event, error) {
	rows, err := s.db.Query(`SELECT id,time,kind,title,text,read FROM events WHERE time > ? AND time <= ? ORDER BY id`, from.Unix(), to.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []Event
	for rows.Next() {
		var e Event
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Kind, &e.Title, &e.Text, &e.Read); err != nil {
			return nil, err
		}
		e.Time = time.Unix(at, 0)
		res = append(res, e)
	}
	return res, rows.Err()
}

// TrafficSum возвращает, сколько программы приняли и отправили за отрезок.
func (s *Store) TrafficSum(from, to time.Time) (rx, tx uint64, err error) {
	err = s.db.QueryRow(`SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM traffic WHERE minute > ? AND minute <= ?`, from.Unix(), to.Unix()).Scan(&rx, &tx)
	return rx, tx, err
}

func (s *Store) MarkRead() error {
	_, err := s.db.Exec(`UPDATE events SET read = 1 WHERE read = 0`)
	return err
}

// Prune удаляет старые записи: сроки хранения у каждого типа данных свои (kinds).
func (s *Store) Prune(now time.Time) error {
	for _, k := range kinds {
		q := fmt.Sprintf(`DELETE FROM %s WHERE %s < ?`, quote(k.table), quote(k.col))
		if _, err := s.db.Exec(q, now.Add(-k.keep).Unix()); err != nil {
			return err
		}
	}
	return nil
}

// ---------- анализ трафика ----------

// Flow это сводка соединений этого Mac с одним адресатом за отрезок времени.
type Flow struct {
	App       string
	Addr      string
	Port      string
	Proto     string
	Site      string
	Rx, Tx    uint64
	Count     int
	First     time.Time
	Last      time.Time
	FirstEver time.Time // когда адресат впервые встретился в журнале
}

// AnalyzeFlows собирает соединения за отрезок, сгруппированные по программе и
// адресату, и для каждого адресата добавляет, когда его впервые видели.
func (s *Store) AnalyzeFlows(now time.Time, r Range) ([]Flow, error) {
	start := r.start(now)
	first := map[string]int64{}
	if rows, err := s.db.Query(`SELECT raddr, MIN(first) FROM conns GROUP BY raddr`); err == nil {
		for rows.Next() {
			var addr string
			var f int64
			if rows.Scan(&addr, &f) == nil {
				first[addr] = f
			}
		}
		rows.Close()
	}
	rows, err := s.db.Query(`SELECT app, raddr, rport, proto, MAX(site), SUM(rx), SUM(tx), COUNT(*), MIN(first), MAX(last)
		FROM conns WHERE last >= ?1 AND raddr <> '' GROUP BY app, raddr, rport
		ORDER BY SUM(rx)+SUM(tx) DESC LIMIT 400`, start)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []Flow
	for rows.Next() {
		var f Flow
		var fi, la int64
		if err := rows.Scan(&f.App, &f.Addr, &f.Port, &f.Proto, &f.Site, &f.Rx, &f.Tx, &f.Count, &fi, &la); err != nil {
			return nil, err
		}
		f.First, f.Last = time.Unix(fi, 0), time.Unix(la, 0)
		if fe, ok := first[f.Addr]; ok {
			f.FirstEver = time.Unix(fe, 0)
		}
		res = append(res, f)
	}
	return res, rows.Err()
}

// ---------- трафик отдельных устройств (перехват «Смотреть трафик») ----------

// DevFlow это один адресат чужого устройства за время перехвата.
type DevFlow struct {
	Addr, Port, Proto, Site string
	Rx, Tx, Packets         uint64
	First, Last             time.Time
}

// SaveDevFlows сохраняет адресатов устройства mac, накапливая счётчики. Данные
// хранятся столько же, сколько журнал (7 дней), и потом удаляются Prune.
func (s *Store) SaveDevFlows(mac string, flows []DevFlow) error {
	if mac == "" || len(flows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, f := range flows {
		if _, err := tx.Exec(`INSERT INTO devflow (mac,raddr,rport,proto,site,rx,tx,pkts,first,last)
			VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
			ON CONFLICT(mac,raddr,rport) DO UPDATE SET
				rx=rx+?6, tx=tx+?7, pkts=pkts+?8, last=max(last,?10),
				site=CASE WHEN ?5<>'' THEN ?5 ELSE site END,
				proto=CASE WHEN ?4<>'' THEN ?4 ELSE proto END`,
			mac, f.Addr, f.Port, f.Proto, f.Site, f.Rx, f.Tx, f.Packets, f.First.Unix(), f.Last.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AnalyzeDeviceFlows отдаёт сохранённые адресаты устройства mac за отрезок, в том
// же виде, что AnalyzeFlows для самого Mac; FirstEver — когда адресат впервые
// встретился у этого устройства.
func (s *Store) AnalyzeDeviceFlows(mac string, now time.Time, r Range) ([]Flow, error) {
	start := r.Start(now)
	first := map[string]int64{}
	if rows, err := s.db.Query(`SELECT raddr, MIN(first) FROM devflow WHERE mac = ? GROUP BY raddr`, mac); err == nil {
		for rows.Next() {
			var a string
			var f int64
			if rows.Scan(&a, &f) == nil {
				first[a] = f
			}
		}
		rows.Close()
	}
	rows, err := s.db.Query(`SELECT raddr, rport, proto, site, rx, tx, pkts, first, last
		FROM devflow WHERE mac = ?1 AND last >= ?2
		ORDER BY rx+tx DESC LIMIT 400`, mac, start)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []Flow
	for rows.Next() {
		var f Flow
		var fi, la int64
		var pkts uint64 // у чужого устройства считаем пакеты, а не соединения:
		if err := rows.Scan(&f.Addr, &f.Port, &f.Proto, &f.Site, &f.Rx, &f.Tx, &pkts, &fi, &la); err != nil {
			return nil, err
		}
		// f.Count (число соединений) оставляем 0: признак «частые соединения»
		// для чужого устройства недоступен, его не применяем.
		f.First, f.Last = time.Unix(fi, 0), time.Unix(la, 0)
		if fe, ok := first[f.Addr]; ok {
			f.FirstEver = time.Unix(fe, 0)
		}
		res = append(res, f)
	}
	return res, rows.Err()
}

// DevicesWithFlows возвращает MAC-адреса, по которым есть сохранённый трафик.
func (s *Store) DevicesWithFlows() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT mac FROM devflow ORDER BY mac`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var macs []string
	for rows.Next() {
		var m string
		if rows.Scan(&m) == nil {
			macs = append(macs, m)
		}
	}
	return macs, rows.Err()
}

// DevIdent это тип/ОС/бренд устройства, выведенные из его трафика.
type DevIdent struct {
	Type, OS, Brand string
	Why             []string
	Updated         time.Time
}

// SaveDevID сохраняет выведенную по трафику опознавалку устройства.
func (s *Store) SaveDevID(mac, typ, os, brand string, why string, now time.Time) error {
	if mac == "" {
		return nil
	}
	_, err := s.db.Exec(`INSERT INTO devid (mac,type,os,brand,why,updated) VALUES (?1,?2,?3,?4,?5,?6)
		ON CONFLICT(mac) DO UPDATE SET type=?2, os=?3, brand=?4, why=?5, updated=?6`,
		mac, typ, os, brand, why, now.Unix())
	return err
}

// DevID читает сохранённую опознавалку устройства; why разделён символом '|'.
func (s *Store) DevID(mac string) (DevIdent, bool) {
	var d DevIdent
	var why string
	var upd int64
	err := s.db.QueryRow(`SELECT type, os, brand, why, updated FROM devid WHERE mac = ?`, mac).
		Scan(&d.Type, &d.OS, &d.Brand, &why, &upd)
	if err != nil {
		return DevIdent{}, false
	}
	if why != "" {
		d.Why = strings.Split(why, "|")
	}
	d.Updated = time.Unix(upd, 0)
	return d, true
}

// ---------- имена из DHCP и ручной тип устройства ----------

// AutoName это имя и класс поставщика, которые устройство сообщило по DHCP.
type AutoName struct {
	Host, Vendor string
	At           time.Time
}

// SaveAutoName запоминает имя устройства, услышанное по DHCP (option 12) и его
// vendor class (option 60). Пустые значения не затирают уже известные.
func (s *Store) SaveAutoName(mac, host, vendor string, at time.Time) error {
	if mac == "" || (host == "" && vendor == "") {
		return nil
	}
	_, err := s.db.Exec(`INSERT INTO autoname (mac,host,vendor,at) VALUES (?1,?2,?3,?4)
		ON CONFLICT(mac) DO UPDATE SET
			host=CASE WHEN ?2<>'' THEN ?2 ELSE host END,
			vendor=CASE WHEN ?3<>'' THEN ?3 ELSE vendor END,
			at=?4`,
		mac, host, vendor, at.Unix())
	return err
}

// AutoNames возвращает все имена из DHCP: MAC -> имя и vendor class.
func (s *Store) AutoNames() (map[string]AutoName, error) {
	rows, err := s.db.Query(`SELECT mac, host, vendor, at FROM autoname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := map[string]AutoName{}
	for rows.Next() {
		var mac, host, vendor string
		var at int64
		if err := rows.Scan(&mac, &host, &vendor, &at); err != nil {
			return nil, err
		}
		res[mac] = AutoName{Host: host, Vendor: vendor, At: time.Unix(at, 0)}
	}
	return res, rows.Err()
}

// SetDeviceType запоминает тип устройства, заданный пользователем; пустой удаляет.
func (s *Store) SetDeviceType(mac, typ string) error {
	if typ == "" {
		_, err := s.db.Exec(`DELETE FROM devtype WHERE mac = ?`, mac)
		return err
	}
	_, err := s.db.Exec(`INSERT INTO devtype VALUES (?,?) ON CONFLICT DO UPDATE SET type = excluded.type`, mac, typ)
	return err
}

// SetDeviceModel запоминает модель, вписанную пользователем; пустая удаляет.
func (s *Store) SetDeviceModel(mac, model string) error {
	if model == "" {
		_, err := s.db.Exec(`DELETE FROM devmodel WHERE mac = ?`, mac)
		return err
	}
	_, err := s.db.Exec(`INSERT INTO devmodel VALUES (?,?) ON CONFLICT DO UPDATE SET model = excluded.model`, mac, model)
	return err
}

// DeviceTypes возвращает заданные пользователем типы устройств: MAC -> тип.
func (s *Store) DeviceTypes() (map[string]string, error) {
	return s.byMAC(`SELECT mac, type FROM devtype`)
}

// DeviceModels возвращает вписанные пользователем модели: MAC -> модель.
func (s *Store) DeviceModels() (map[string]string, error) {
	return s.byMAC(`SELECT mac, model FROM devmodel`)
}

func (s *Store) byMAC(query string) (map[string]string, error) {
	rows, err := s.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := map[string]string{}
	for rows.Next() {
		var mac, typ string
		if err := rows.Scan(&mac, &typ); err != nil {
			return nil, err
		}
		res[mac] = typ
	}
	return res, rows.Err()
}

// ---------- проверка портов и уязвимостей ----------

// SaveDevCheck сохраняет результат проверки устройства (JSON).
func (s *Store) SaveDevCheck(mac string, data []byte, at time.Time) error {
	_, err := s.db.Exec(`INSERT INTO devcheck VALUES (?,?,?) ON CONFLICT DO UPDATE SET at = excluded.at, data = excluded.data`, mac, at.Unix(), data)
	return err
}

// DevChecks возвращает результаты проверок: MAC -> JSON.
func (s *Store) DevChecks() (map[string][]byte, error) {
	rows, err := s.db.Query(`SELECT mac, data FROM devcheck`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := map[string][]byte{}
	for rows.Next() {
		var mac string
		var data []byte
		if err := rows.Scan(&mac, &data); err != nil {
			return nil, err
		}
		res[mac] = data
	}
	return res, rows.Err()
}

// SaveVulnCache запоминает ответ базы уязвимостей.
func (s *Store) SaveVulnCache(query string, data []byte, at time.Time) error {
	_, err := s.db.Exec(`INSERT INTO vulncache VALUES (?,?,?) ON CONFLICT DO UPDATE SET at = excluded.at, data = excluded.data`, query, at.Unix(), data)
	return err
}

// VulnCache возвращает сохранённый ответ и когда он получен.
func (s *Store) VulnCache(query string) (data []byte, at time.Time, ok bool) {
	var sec int64
	if s.db.QueryRow(`SELECT at, data FROM vulncache WHERE query = ?`, query).Scan(&sec, &data) != nil {
		return nil, time.Time{}, false
	}
	return data, time.Unix(sec, 0), true
}

// SetAutoCheck включает или выключает автопроверку устройств в сети net.
func (s *Store) SetAutoCheck(net string, on bool) error {
	_, err := s.db.Exec(`INSERT INTO autocheck VALUES (?,?) ON CONFLICT DO UPDATE SET enabled = excluded.enabled`, net, on)
	return err
}

// AutoCheckNets возвращает сети, для которых пользователь сделал выбор.
func (s *Store) AutoCheckNets() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT net, enabled FROM autocheck`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := map[string]bool{}
	for rows.Next() {
		var net string
		var on bool
		if err := rows.Scan(&net, &on); err != nil {
			return nil, err
		}
		res[net] = on
	}
	return res, rows.Err()
}

// FirstNet возвращает сеть, которую агент увидел первой, пусто: ещё никакой.
func (s *Store) FirstNet() (string, error) {
	var net string
	err := s.db.QueryRow(`SELECT net FROM devices ORDER BY first LIMIT 1`).Scan(&net)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return net, err
}

// ConnStart: когда программа открыла соединение и куда.
type ConnStart struct {
	App, Addr, Port, Site, Proto string
	At                           time.Time
	Rx, Tx                       uint64
}

const maxStarts = 100_000

// ConnStarts возвращает начала соединений после since, по порядку. Если их
// слишком много, остаются последние.
func (s *Store) ConnStarts(since time.Time) ([]ConnStart, error) {
	rows, err := s.db.Query(`SELECT app, raddr, rport, site, proto, first, rx, tx FROM conns
		WHERE last >= ?1 AND first >= ?1 AND raddr <> '' ORDER BY first DESC LIMIT ?2`, since.Unix(), maxStarts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []ConnStart
	for rows.Next() {
		var c ConnStart
		var at int64
		if err := rows.Scan(&c.App, &c.Addr, &c.Port, &c.Site, &c.Proto, &at, &c.Rx, &c.Tx); err != nil {
			return nil, err
		}
		c.At = time.Unix(at, 0)
		res = append(res, c)
	}
	slices.Reverse(res)
	return res, rows.Err()
}
