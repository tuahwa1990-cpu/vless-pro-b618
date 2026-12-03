package main

// laju.go: penalaan kestabilan dan kelajuan sambungan ke nod.
//
//   - keepalive TCP ke nod (elak sambungan senyap diputuskan NAT telco)
//   - BBR (kawalan kesesakan) jika kernel menyokongnya
//   - TCP Fast Open (pilihan, kernel 4.11 ke atas sahaja)
//   - Mux/XUDP (pilihan, nod tanpa flow XTLS-Vision)
//   - MTU probing kernel (elak laman "tersangkut loading" bila laluan mudah alih ada MTU lebih kecil)
//   - cache IP terakhir setiap nod (sandaran bila DNS ISP gagal)
//
// VP_SAFE=1 (ditetapkan vp bila xray menolak konfigurasi) mematikan semua tambahan ini, supaya
// VLESS Pro tetap boleh bersambung dengan konfigurasi asas pada xray/kernel lama.

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

func safeGen() bool { return os.Getenv("VP_SAFE") == "1" }

// kernelVer: versi kernel (major, minor) daripada /proc/sys/kernel/osrelease, cth "4.4.60" -> 4, 4.
func kernelVer() (int, int) {
	return parseKVer(readStr("/proc/sys/kernel/osrelease", ""))
}

func parseKVer(s string) (int, int) {
	f := strings.FieldsFunc(strings.TrimSpace(s), func(r rune) bool { return r == '.' || r == '-' })
	if len(f) < 2 {
		return 0, 0
	}
	a, _ := strconv.Atoi(f[0])
	b, _ := strconv.Atoi(f[1])
	return a, b
}

// tfoOK: Xray guna TCP_FASTOPEN_CONNECT (kernel 4.11+). Pada kernel lebih lama setsockopt gagal dan
// sambungan ke nod gagal terus, jadi TFO hanya dihidupkan bila kernel menyokongnya.
func tfoOK() bool {
	a, b := kernelVer()
	return a > 4 || (a == 4 && b >= 11)
}

var (
	bbrOnce sync.Once
	bbrHas  bool
)

// bbrOK: BBR tersedia dalam kernel (cuba muatkan modul tcp_bbr sekali jika belum). Xray gagal
// mendail jika kawalan kesesakan yang diminta tiada, jadi ia hanya ditetapkan bila tersedia.
func bbrOK() bool {
	bbrOnce.Do(func() {
		f := "/proc/sys/net/ipv4/tcp_available_congestion_control"
		has := func() bool {
			for _, w := range strings.Fields(readStr(f, "")) {
				if w == "bbr" {
					return true
				}
			}
			return false
		}
		if !has() {
			ctx, c := context.WithTimeout(context.Background(), 3*time.Second)
			_ = exec.CommandContext(ctx, "modprobe", "tcp_bbr").Run()
			c()
		}
		bbrHas = has()
	})
	return bbrHas
}

// sockTune: sockopt untuk outbound ke nod dan outbound terus.
func sockTune(o Opts) map[string]any {
	s := map[string]any{"mark": 254, "domainStrategy": "UseIPv4"}
	if safeGen() {
		return s
	}
	s["tcpKeepAliveIdle"] = 30
	s["tcpKeepAliveInterval"] = 15
	if o.TFO && tfoOK() {
		s["tcpFastOpen"] = true
	}
	if bbrOK() {
		s["tcpcongestion"] = "bbr"
	}
	return s
}

// muxFor: Mux.Cool + XUDP bila dipilih. Tidak serasi dengan flow XTLS-Vision; xhttp ada
// pemultipleksan sendiri; WireGuard dan SSH bukan outbound Xray biasa.
func muxFor(p *Parsed, o Opts) map[string]any {
	if !o.Mux || safeGen() || p.Flow != "" || p.Net == "xhttp" || p.Proto == "wg" || p.Proto == "ssh" {
		return nil
	}
	return map[string]any{"enabled": true, "concurrency": 8, "xudpConcurrency": 16, "xudpProxyUDP443": "reject"}
}

// kernelTune: tetapan kernel yang selamat untuk semua modem (dipanggil semasa jana konfigurasi).
func kernelTune(o Opts) {
	// MTU probing: bila laluan data mudah alih ada MTU lebih kecil dan ICMP disekat, sambungan TCP
	// ke nod boleh tersangkut. Nilai 1 = kesan blackhole dan kecilkan MSS secara automatik.
	setSysctl("/proc/sys/net/ipv4/tcp_mtu_probing", func(v int) int {
		if v == 0 {
			return 1
		}
		return v
	})
	if o.TFO && tfoOK() {
		setSysctl("/proc/sys/net/ipv4/tcp_fastopen", func(v int) int { return v | 1 })
	}
}

func setSysctl(f string, fn func(int) int) {
	b, err := os.ReadFile(f)
	if err != nil {
		return
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return
	}
	if n := fn(v); n != v {
		_ = os.WriteFile(f, []byte(strconv.Itoa(n)), 0644)
	}
}

// ---- cache IP nod ----

var nipMu sync.Mutex

func nodeIPFile() string { return home + "/etc/nodeip.json" }

func loadNodeIPs() map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(nodeIPFile()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func saveNodeIP(host, ip string) {
	if host == "" || ip == "" || net.ParseIP(host) != nil {
		return
	}
	nipMu.Lock()
	defer nipMu.Unlock()
	m := loadNodeIPs()
	if m[host] == ip {
		return
	}
	if len(m) > 200 { // had saiz: buang semua bila terlalu banyak (senarai nod lama)
		m = map[string]string{}
	}
	m[host] = ip
	b, _ := json.Marshal(m)
	tmp := nodeIPFile() + ".tmp"
	if os.WriteFile(tmp, b, 0600) == nil {
		_ = os.Rename(tmp, nodeIPFile())
	}
}

func cachedNodeIP(host string) string {
	nipMu.Lock()
	defer nipMu.Unlock()
	return loadNodeIPs()[host]
}

// lookup4 diganti dalam ujian.
var lookup4 = func(ctx context.Context, host string) (string, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", &net.DNSError{Err: "tiada alamat IPv4", Name: host}
	}
	return ips[0].String(), nil
}

// pinNodeHosts: semak DNS setiap hos nod (serentak, had 4 saat). Berjaya -> simpan IP dalam cache.
// Gagal -> guna IP terakhir yang berjaya, dan kekalkan nama asal sebagai SNI/Host supaya TLS dan
// WebSocket tetap sah.
func pinNodeHosts(ps []*Parsed) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, p := range ps {
		if p == nil || p.Proto == "wg" || p.Proto == "ssh" || p.Host == "" || net.ParseIP(p.Host) != nil {
			continue
		}
		wg.Add(1)
		go func(p *Parsed) {
			defer wg.Done()
			ip, err := lookup4(ctx, p.Host)
			if err == nil {
				saveNodeIP(p.Host, ip)
				return
			}
			c := cachedNodeIP(p.Host)
			if c == "" {
				return
			}
			pinHost(p, c)
		}(p)
	}
	wg.Wait()
}

func pinHost(p *Parsed, ip string) {
	orig := p.Host
	if p.SNI == "" {
		p.SNI = orig
	}
	if p.HHost == "" {
		switch p.Net {
		case "ws", "httpupgrade", "xhttp", "h2", "http":
			p.HHost = orig
		}
	}
	p.Host = ip
}

// dialNodeTCP4: dail IPv4 ke host:port nod (SSH) dengan keepalive 30 saat. Berjaya -> simpan IP
// dalam cache. DNS gagal -> cuba IP terakhir yang berjaya.
func dialNodeTCP4(target string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	host, port, _ := net.SplitHostPort(target)
	conn, err := d.Dial("tcp4", target)
	if err == nil {
		if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			saveNodeIP(host, a.IP.String())
		}
		return conn, nil
	}
	if isDNSErr(err) {
		if c := cachedNodeIP(host); c != "" {
			if conn2, err2 := d.Dial("tcp4", net.JoinHostPort(c, port)); err2 == nil {
				return conn2, nil
			}
		}
	}
	return nil, err
}

func isDNSErr(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de)
}
