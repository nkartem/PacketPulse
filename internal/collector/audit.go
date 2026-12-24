package collector

import (
	"cmp"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Аудит настроек устройства: веб-страницы, TLS, SSH, SMB и забытые файлы.
// Запускается только по кнопке и только для устройств своей сети. Агент не
// входит на устройство, не подбирает пароли и ничего не меняет: он читает то,
// что устройство отдаёт любому соседу ещё до входа. Содержимое найденных
// файлов не сохраняет и не показывает.

const (
	auditTimeout  = 4 * time.Second
	auditWebPorts = 6 // веб-портов проверяем не больше
	auditPageGap  = 50 * time.Millisecond
	auditMaxFails = 3 // столько запросов подряд без ответа, и порт оставляем в покое
)

// Finding это одна находка аудита. Level: bad, warn или info.
type Finding struct {
	ID    string `json:"id"`
	Port  int    `json:"port"`
	Level string `json:"level"`
	Title string `json:"title"`
	Desc  string `json:"desc"`
	Do    string `json:"do"`
	Proof string `json:"proof,omitempty"` // что именно увидели: путь, версии, алгоритмы
}

// AuditCheck это проверенный сервис. Kind: web, tls, ssh, smb, pages.
type AuditCheck struct {
	Kind string `json:"kind"`
	Port int    `json:"port"`
}

// AuditScan это результат аудита.
type AuditScan struct {
	At       time.Time    `json:"at"`
	Checked  []AuditCheck `json:"checked"`
	Findings []Finding    `json:"findings"`
}

// Тексты показывает страница: каждый нужен и в web/i18n-en.js
// (за этим следит TestAuditTextsAreTranslated).
var auditTexts = map[string][4]string{ // level, title, desc, do
	"http-basic": {"bad", "Пароль уходит без шифрования", "Страница спрашивает пароль по HTTP. Его может прочитать любой, кто слушает эту сеть.",
		"Включите HTTPS в настройках устройства и заходите только по адресу с https://."},
	"http-login": {"warn", "Вход на странице без шифрования", "Поле для пароля открывается по HTTP. Если страница не шифрует пароль сама, его можно подслушать.",
		"Включите HTTPS в настройках устройства и заходите только по адресу с https://."},
	"dir-list": {"warn", "Виден список файлов", "Веб-сервер показывает содержимое папки всем в сети.",
		"Выключите показ списка файлов (directory listing) в настройках веб-сервера."},
	"web-headers": {"info", "Страница входа без дополнительной защиты", "Нет заголовков, которые мешают чужому сайту встроить эту страницу в себя или прочитать её cookie.",
		"Обычно это исправляет только новая прошивка. Не открывайте незнакомые сайты, пока вы вошли в настройки устройства."},
	"tls-old": {"warn", "Принимает устаревшее шифрование", "Сервис соглашается на TLS 1.0 или 1.1. У этих версий есть известные слабые места, браузеры от них отказались.",
		"Обновите прошивку или оставьте в настройках только TLS 1.2 и новее."},
	"tls-only-old": {"bad", "Умеет только устаревшее шифрование", "TLS 1.2 и новее сервис не поддерживает, а у старых версий есть известные слабые места.",
		"Обновите прошивку. Если обновлений нет, не заходите на это устройство через чужие сети."},
	"tls-cipher": {"warn", "Принимает слабые шифры", "Сервис соглашается на RC4 или 3DES. Такое шифрование считается ненадёжным.",
		"Обновите прошивку или выключите старые шифры в настройках."},
	"cert-expired": {"warn", "Срок сертификата истёк", "Браузер будет предупреждать об опасности, и подмену страницы станет трудно заметить.",
		"Выпустите новый сертификат в настройках устройства и проверьте, что на нём верная дата."},
	"cert-weak": {"warn", "Слабый ключ сертификата", "Ключ RSA короче 2048 бит, такой уже считается ненадёжным.",
		"Выпустите новый сертификат в настройках устройства или обновите прошивку."},
	"cert-self": {"info", "Сертификат выпустило само устройство", "Для домашней техники это обычное дело. Браузер предупреждает о нём, потому что проверить владельца не может.",
		"Ничего срочного. Если предупреждение вдруг изменилось, не вводите пароль и проверьте, то ли это устройство."},
	"ssh-v1": {"bad", "Поддерживает SSH версии 1", "Эта версия взломана много лет назад: соединение можно расшифровать и подменить.",
		"Обновите прошивку или оставьте в настройках только SSH версии 2."},
	"ssh-none": {"bad", "SSH может работать без шифрования", "Сервер предлагает режим none: в нём данные идут открытым текстом.",
		"Уберите none из списка шифров в настройках SSH."},
	"ssh-weak": {"warn", "SSH принимает устаревшие алгоритмы", "Современные программы выберут надёжные, но старая программа может согласиться на слабые.",
		"Обновите прошивку или уберите эти алгоритмы из настроек SSH."},
	"smb-v1": {"bad", "Включён старый SMBv1", "Через эту версию общего доступа распространялся вирус WannaCry.",
		"Выключите SMBv1 (его называют и CIFS, и NT1) в настройках общего доступа."},
	"smb-sign": {"warn", "SMB не требует подписи", "Тот, кто уже попал в вашу сеть, может вклиниться в обмен файлами и действовать от вашего имени.",
		"Включите обязательную подпись SMB в настройках общего доступа, если устройство это умеет."},
	"page-secret": {"bad", "Доступен файл с секретами", "Такой файл обычно содержит пароли, ключи или копию данных, а отдают его без входа.",
		"Удалите файл из папки сайта или закройте к нему доступ, а пароли и ключи из него смените."},
	"page-service": {"warn", "Доступна служебная страница", "Она рассказывает об устройстве лишнее или ведёт к управлению им.",
		"Удалите её или закройте паролем, если она вам не нужна."},
}

func (r *AuditScan) add(id string, port int, proof string) {
	t := auditTexts[id]
	r.Findings = append(r.Findings, Finding{ID: id, Port: port, Level: t[0], Title: t[1], Desc: t[2], Do: t[3], Proof: cleanBanner(proof)})
}

type auditor struct {
	ctx  context.Context
	ip   string
	done *atomic.Int64
	res  *AuditScan
}

// auditDevice проверяет настройки сервисов на открытых портах.
func auditDevice(ctx context.Context, ip string, ports []OpenPort, printer bool, progress func(total int), done *atomic.Int64) (*AuditScan, error) {
	a := &auditor{ctx, ip, done, &AuditScan{At: time.Now(), Checked: []AuditCheck{}, Findings: []Finding{}}}
	type step struct {
		size int
		run  func()
	}
	var steps []step
	web := 0
	for _, p := range ports {
		if p.Proto != "" {
			continue
		}
		k, known := knownPorts[p.Port]
		switch {
		case p.Port == 445:
			steps = append(steps, step{1, func() { a.smb(p.Port) }})
		case strings.HasPrefix(p.Banner, "SSH-"):
			steps = append(steps, step{1, func() { a.ssh(p.Port) }})
		case p.Port == 993 || p.Port == 995 || p.Port == 8883:
			steps = append(steps, step{1, func() { a.tls(p.Port) }})
		// Принтеру на незнакомый порт ничего не шлём: он бы это напечатал.
		case known && (k.probe == probeHTTP || k.probe == probeTLS) || !known && !printer && p.Name == webAppName:
			if web++; web <= auditWebPorts {
				steps = append(steps, step{2 + len(auditPages), func() { a.web(p.Port, k.probe == probeTLS || !known) }})
			}
		}
	}
	total := 0
	for _, s := range steps {
		total += s.size
	}
	progress(total)
	sum := int64(0)
	for _, s := range steps {
		s.run()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		sum += int64(s.size)
		done.Store(sum)
	}
	rank := map[string]int{"bad": 0, "warn": 1, "info": 2}
	slices.SortStableFunc(a.res.Findings, func(x, y Finding) int { return cmp.Compare(rank[x.Level], rank[y.Level]) })
	return a.res, nil
}

func (a *auditor) checked(kind string, port int) {
	a.res.Checked = append(a.res.Checked, AuditCheck{kind, port})
}

func (a *auditor) addr(port int) string { return net.JoinHostPort(a.ip, strconv.Itoa(port)) }

// ---------- TLS ----------

func allCiphers() (ids []uint16) {
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, s.ID)
	}
	return
}

var weakCiphers = []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
	tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA}

// handshake только здоровается и сразу кладёт трубку. Сертификату не верим и
// секретов не отправляем: нам нужно узнать, на что сервис соглашается.
func (a *auditor) handshake(port int, maxVersion uint16, ciphers []uint16) *tls.ConnectionState {
	ctx, cancel := context.WithTimeout(a.ctx, auditTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: maxVersion, CipherSuites: ciphers}}
	conn, err := d.DialContext(ctx, "tcp", a.addr(port))
	if err != nil {
		return nil
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	return &st
}

// tls проверяет версии, шифры и сертификат. false: это не TLS.
func (a *auditor) tls(port int) bool {
	st := a.handshake(port, tls.VersionTLS13, allCiphers())
	if st == nil {
		return false
	}
	a.checked("tls", port)
	if st.Version < tls.VersionTLS12 {
		a.res.add("tls-only-old", port, tls.VersionName(st.Version))
	} else if old := a.handshake(port, tls.VersionTLS11, allCiphers()); old != nil {
		a.res.add("tls-old", port, tls.VersionName(old.Version))
	}
	if weak := a.handshake(port, tls.VersionTLS12, weakCiphers); weak != nil {
		a.res.add("tls-cipher", port, tls.CipherSuiteName(weak.CipherSuite))
	}
	if len(st.PeerCertificates) > 0 {
		a.cert(port, st.PeerCertificates[0], time.Now())
	}
	return true
}

func (a *auditor) cert(port int, c *x509.Certificate, now time.Time) {
	if now.After(c.NotAfter) {
		a.res.add("cert-expired", port, c.NotAfter.Format(time.DateOnly))
	}
	if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
		a.res.add("cert-weak", port, fmt.Sprintf("RSA %d", k.N.BitLen()))
	}
	if c.Issuer.String() == c.Subject.String() {
		a.res.add("cert-self", port, "")
	}
}

// ---------- веб ----------

type webPage struct {
	status int
	header http.Header
	body   string
	secure bool // сервер сам отправил на HTTPS
}

func (a *auditor) client() *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy: nil, DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: allCiphers()},
		},
	}
}

// get читает начало страницы. nil: ответа нет.
func (a *auditor) get(cl *http.Client, addr string, limit int64) *webPage {
	ctx, cancel := context.WithTimeout(a.ctx, auditTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", addr, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "PacketPulse")
	resp, err := cl.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	return &webPage{status: resp.StatusCode, header: resp.Header, body: string(b)}
}

// front открывает главную страницу. По переходам идёт, только пока они ведут
// на тот же адрес и порт: устройство не должно отправлять агента куда-то ещё.
func (a *auditor) front(cl *http.Client, base string) *webPage {
	cur, err := url.Parse(base + "/")
	if err != nil {
		return nil
	}
	for hop := 0; ; hop++ {
		p := a.get(cl, cur.String(), 256<<10)
		if p == nil || p.status < 300 || p.status > 399 || hop == 3 {
			return p
		}
		next, err := cur.Parse(p.header.Get("Location"))
		if err != nil {
			return p
		}
		if next.Scheme == "https" && cur.Scheme == "http" {
			p.secure = true
			return p
		}
		if next.Scheme != cur.Scheme || next.Host != cur.Host {
			return p
		}
		cur = next
	}
}

var (
	rePassword = regexp.MustCompile(`(?i)<input[^>]{0,500}type\s*=\s*["']?password`)
	reIndexOf  = regexp.MustCompile(`(?i)<title>\s*(index of /|directory listing for /)`)
)

// web проверяет веб-сервер на порту.
func (a *auditor) web(port int, tryTLS bool) {
	cl, base := a.client(), "http://"+a.addr(port)
	secure := tryTLS && a.tls(port)
	a.done.Add(1)
	if secure {
		base = "https://" + a.addr(port)
	}
	p := a.front(cl, base)
	if !secure && !tryTLS && p != nil && p.status == http.StatusBadRequest && a.tls(port) {
		// Сервер с TLS отвечает на простой HTTP кодом 400.
		secure, base = true, "https://"+a.addr(port)
		p = a.front(cl, base)
	}
	a.done.Add(1)
	if p == nil {
		return
	}
	a.checked("web", port)
	a.login(port, p, secure)
	if reIndexOf.MatchString(p.body) {
		a.res.add("dir-list", port, "/")
	}
	if !p.secure { // иначе здесь только переход на HTTPS
		a.pages(cl, port, base)
	}
}

func (a *auditor) login(port int, p *webPage, secure bool) {
	auth := strings.ToLower(p.header.Get("WWW-Authenticate"))
	form := rePassword.MatchString(p.body)
	switch {
	case secure || p.secure:
	case p.status == http.StatusUnauthorized && strings.HasPrefix(auth, "basic"):
		a.res.add("http-basic", port, "")
	case form:
		a.res.add("http-login", port, "")
	}
	if !form {
		return
	}
	var miss []string
	if p.header.Get("X-Frame-Options") == "" && !strings.Contains(p.header.Get("Content-Security-Policy"), "frame-ancestors") {
		miss = append(miss, "X-Frame-Options")
	}
	for _, c := range p.header.Values("Set-Cookie") {
		if !strings.Contains(strings.ToLower(c), "httponly") {
			miss = append(miss, "HttpOnly")
			break
		}
	}
	if len(miss) > 0 {
		a.res.add("web-headers", port, strings.Join(miss, ", "))
	}
}

// ---------- забытые страницы ----------

// auditPages: короткий список. Каждая находка подтверждается содержимым,
// потому что многие устройства отвечают «200» на любой адрес. Здесь нет
// адресов, которые что-то меняют или обходят вход.
var auditPages = []struct {
	path, id string
	re       *regexp.Regexp
}{
	{"/.git/HEAD", "page-secret", regexp.MustCompile(`^(ref: refs/|[0-9a-f]{40}\s*$)`)},
	{"/.svn/wc.db", "page-secret", regexp.MustCompile(`^SQLite format 3`)},
	{"/.env", "page-secret", regexp.MustCompile(`(?m)\A(\s*#.*\n|\s*\n)*(export )?[A-Z][A-Z0-9_]*=`)},
	{"/.htpasswd", "page-secret", regexp.MustCompile(`^[^:\s<]{1,64}:(\$|\{SHA)`)},
	{"/.ssh/id_rsa", "page-secret", regexp.MustCompile(`^-----BEGIN [A-Z ]*PRIVATE KEY`)},
	{"/id_rsa", "page-secret", regexp.MustCompile(`^-----BEGIN [A-Z ]*PRIVATE KEY`)},
	{"/wp-config.php.bak", "page-secret", regexp.MustCompile(`DB_PASSWORD`)},
	{"/backup.zip", "page-secret", regexp.MustCompile(`^PK\x03\x04`)},
	{"/backup.tar.gz", "page-secret", regexp.MustCompile(`^\x1f\x8b`)},
	{"/backup.sql", "page-secret", regexp.MustCompile(`(?i)(create table|insert into)`)},
	{"/dump.sql", "page-secret", regexp.MustCompile(`(?i)(create table|insert into)`)},
	{"/actuator/env", "page-secret", regexp.MustCompile(`"propertySources"`)},
	{"/v2/_catalog", "page-service", regexp.MustCompile(`^\s*\{"repositories"`)},
	{"/.DS_Store", "page-service", regexp.MustCompile(`^\x00\x00\x00\x01Bud1`)},
	{"/phpinfo.php", "page-service", regexp.MustCompile(`(?i)<title>[^<]*phpinfo\(\)`)},
	{"/info.php", "page-service", regexp.MustCompile(`(?i)<title>[^<]*phpinfo\(\)`)},
	{"/server-status", "page-service", regexp.MustCompile(`(?i)<title>Apache Status`)},
	{"/phpmyadmin/", "page-service", regexp.MustCompile(`(?i)<title>[^<]*phpMyAdmin`)},
	{"/adminer.php", "page-service", regexp.MustCompile(`(?i)<title>[^<]*Adminer`)},
	{"/debug/pprof/", "page-service", regexp.MustCompile(`Types of profiles available`)},
	{"/metrics", "page-service", regexp.MustCompile(`(?m)^# HELP `)},
}

func (a *auditor) pages(cl *http.Client, port int, base string) {
	a.checked("pages", port)
	fails := 0
	for _, pg := range auditPages {
		// По одному запросу с паузой: у роутеров и камер слабые процессоры.
		select {
		case <-time.After(auditPageGap):
		case <-a.ctx.Done():
			return
		}
		p := a.get(cl, base+pg.path, 4<<10)
		a.done.Add(1)
		if p == nil {
			if fails++; fails == auditMaxFails {
				return
			}
			continue
		}
		fails = 0
		if p.status == http.StatusOK && pg.re.MatchString(p.body) {
			a.res.add(pg.id, port, pg.path)
		}
	}
}
