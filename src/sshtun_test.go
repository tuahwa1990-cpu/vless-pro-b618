package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// connUji: net.Conn palsu — tulisan dibuang, bacaan daripada teks tetap.
type connUji struct {
	io.Reader
	ditulis strings.Builder
}

func (c *connUji) Write(b []byte) (int, error)      { return c.ditulis.Write(b) }
func (c *connUji) Close() error                     { return nil }
func (c *connUji) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *connUji) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *connUji) SetDeadline(time.Time) error      { return nil }
func (c *connUji) SetReadDeadline(time.Time) error  { return nil }
func (c *connUji) SetWriteDeadline(time.Time) error { return nil }

func TestHantarPayloadUmpan(t *testing.T) {
	cf403 := "HTTP/1.1 403 Forbidden\r\nContent-Length: 16\r\n\r\nerror code: 1003"
	up := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
	dua := "GET /a HTTP/1.1[crlf][crlf][split]GET /b HTTP/1.1[crlf][crlf]"
	cases := []struct {
		in, pl string
		want   string // "" = berjaya, selain itu sebahagian mesej ralat
		st     string
	}{
		{cf403 + up + "SSH-2.0-x", dua, "", "403 → 101"}, // umpan 403 diabaikan
		{"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc" + up, dua, "", "200 → 101"},
		{"HTTP/1.1 400 Bad\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n" + up, dua, "", "400 → 101"},
		{up, dua, "", "101"},                                                       // 101 terus pada balasan pertama
		{"SSH-2.0-dropbear\r\n", dua, "", ""},                                      // terus banner SSH
		{cf403 + up, "A[instant_split]B", "", "403 → 101"},                         // tanpa tunggu
		{cf403, "GET / HTTP/1.1[crlf][crlf]", "menolak payload (HTTP 403)", "403"}, // satu bahagian
		{cf403 + "HTTP/1.1 403 Forbidden\r\n\r\n", dua, "menolak payload (HTTP 403)", "403 → 403"},
		{cf403, dua, "menutup sambungan selepas balasan HTTP 403", "403"}, // pelayan tutup selepas umpan
		{"", "GET / HTTP/1.1[crlf][crlf]", "tidak membalas", ""},
	}
	for i, c := range cases {
		conn := &connUji{Reader: strings.NewReader(c.in)}
		st, err := hantarPayload(conn, bufio.NewReader(conn), payloadParts(c.pl, "h", 80), time.Now().Add(time.Second))
		if c.want == "" && err != nil {
			t.Fatalf("kes %d: %v", i, err)
		}
		if c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Fatalf("kes %d: mahu %q, dapat %v", i, c.want, err)
		}
		if statusStr(st) != c.st {
			t.Fatalf("kes %d: status %q, mahu %q", i, statusStr(st), c.st)
		}
	}
}

func TestPayloadPenanda(t *testing.T) {
	p := payloadParts("[method] [host_port] [protocol][lfcr][real_raw][split=50]X[instant_split]Y[delay_split]Z", "h", 8)
	if len(p) != 4 || p[0].teks != "CONNECT h:8 HTTP/1.1\n\rCONNECT h:8 HTTP/1.1\r\n\r\n" || p[0].tunggu != 50*time.Millisecond ||
		!p[1].segera || p[2].segera || p[2].tunggu != 0 || p[3].teks != "Z" {
		t.Fatalf("%+v", p)
	}
	a := expandPayload("[rotate=a;b;c]", "h", 1)[0]
	b := expandPayload("[rotate=a;b;c]", "h", 1)[0]
	if a == b || !strings.Contains("abc", a) {
		t.Fatalf("putaran: %q %q", a, b)
	}
	if r := expandPayload("[random=x;y]", "h", 1)[0]; r != "x" && r != "y" {
		t.Fatal(r)
	}
	if !strings.HasPrefix(versiKlien(), "SSH-2.0-OpenSSH_") {
		t.Fatal(versiKlien())
	}
}

// Pautan nod sebenar (Expsim): umpan /cdn-cgi/trace dibalas 403 oleh "Cloudflare", kemudian 101 dan SSH.
func TestSSHPayloadUmpan403(t *testing.T) {
	_, pk, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(pk)
	sc := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "sshmax-expsim03" && string(p) == "0909" {
			return nil, nil
		}
		return nil, fmt.Errorf("salah")
	}}
	sc.AddHostKey(signer)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	got := make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		var reqs []string
		for i := 0; i < 2; i++ {
			l, _ := br.ReadString('\n')
			reqs = append(reqs, strings.TrimSpace(l))
			for {
				h, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(h, "Host:") {
					reqs = append(reqs, strings.TrimSpace(h))
				}
				if h == "\r\n" {
					break
				}
			}
			if i == 0 {
				io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 16\r\n\r\nerror code: 1003")
			} else {
				io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\n\r\n")
			}
		}
		got <- reqs
		_, _, _, _ = ssh.NewServerConn(&bufConn{Conn: c, r: br}, sc)
	}()
	link := "ssh://sshmax-expsim03:0909@sg1.sshtun.site:80?mode=ws&payload=GET%20%2Fcdn-cgi%2Ftrace%20HTTP%2F1.1%5Cr%0AHost%3A%20speedtest%5Cr%0A%5Cr%0A%5Bsplit%5DSSHWS%20%2F%20HTTP%2F1.1%5Cr%0AHost%3A%20%5Bhost%5D%5Cr%0AConnection%3A%20upgrade%5Cr%0AUpgrade%3A%20websocket%5Cr%0A%5Cr%0A%5Bsplit%5D&proxy=" +
		strings.Replace(ln.Addr().String(), ":", "%3A", 1) + "#Expsim"
	home = t.TempDir()
	p, err := parseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := sshConnect(p)
	if err != nil {
		t.Fatalf("patut bersambung walaupun umpan dibalas 403: %v", err)
	}
	cl.Close()
	r := <-got
	want := []string{"GET /cdn-cgi/trace HTTP/1.1", "Host: speedtest", "SSHWS / HTTP/1.1", "Host: sg1.sshtun.site"}
	if strings.Join(r, "|") != strings.Join(want, "|") {
		t.Fatalf("permintaan: %v", r)
	}
}

// pelayan SSH tiruan: `tutupAwal` sambungan pertama ditutup serta-merta (seperti pelayan sibuk),
// selepas itu layan SSH biasa. chanFn menentukan cara saluran dikendalikan.
func mockSSH(t *testing.T, tutupAwal int, chanFn func(<-chan ssh.NewChannel)) (string, *int32, func()) {
	_, pk, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(pk)
	sc := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "u" && string(p) == "p" {
			return nil, nil
		}
		return nil, fmt.Errorf("salah")
	}}
	sc.AddHostKey(signer)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	var n int32
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if int(atomic.AddInt32(&n, 1)) <= tutupAwal {
				c.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func(c net.Conn) {
				_, chans, reqs, err := ssh.NewServerConn(c, sc)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				chanFn(chans)
			}(c)
		}
	}()
	return ln.Addr().String(), &n, func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	}
}

func tunUji(t *testing.T, addr string) *sshTun {
	home = t.TempDir()
	p, err := parseLink("ssh://u:p@" + addr + "#Uji")
	if err != nil {
		t.Fatal(err)
	}
	p.SSH.Mode = "mentah" // SSH terus tanpa payload/TLS (pelayan tiruan)
	return &sshTun{p: p, quit: make(chan struct{})}
}

func TestSSHCubaSemulaTutupAwal(t *testing.T) {
	old := sshRetryGap
	sshRetryGap = 10 * time.Millisecond
	defer func() { sshRetryGap = old }()
	addr, n, stop := mockSSH(t, 2, func(ch <-chan ssh.NewChannel) {
		for c := range ch {
			c.Reject(ssh.Prohibited, "x")
		}
	})
	defer stop()
	tn := tunUji(t, addr)
	defer tn.close()
	cl, _, err := tn.client()
	if err != nil || cl == nil {
		t.Fatalf("patut berjaya selepas cuba semula: %v", err)
	}
	if v := atomic.LoadInt32(n); v != 3 {
		t.Fatalf("cubaan = %d, mahu 3", v)
	}
}

func TestSSHTutupAwalMesej(t *testing.T) {
	old := sshRetryGap
	sshRetryGap = 10 * time.Millisecond
	defer func() { sshRetryGap = old }()
	addr, n, stop := mockSSH(t, 99, func(<-chan ssh.NewChannel) {})
	defer stop()
	tn := tunUji(t, addr)
	_, _, err := tn.client()
	if err == nil || !strings.Contains(err.Error(), "menutup sambungan sebelum log masuk") {
		t.Fatalf("mesej: %v", err)
	}
	if v := atomic.LoadInt32(n); v != int32(sshConnectTries) {
		t.Fatalf("cubaan = %d", v)
	}
	if sshHandshakeErr(fmt.Errorf("ssh: handshake failed: %w", io.EOF)).Error() != msgSSHTutup {
		t.Fatal("EOF patut jadi mesej tutup awal")
	}
	if !strings.Contains(sshHandshakeErr(fmt.Errorf("ssh: handshake failed: ssh: unable to authenticate")).Error(), "kata laluan") {
		t.Fatal("mesej pengesahan")
	}
}

func TestSSHSaluranTamatMasaDanPelayanTutup(t *testing.T) {
	old := sshChanTimeout
	sshChanTimeout = 300 * time.Millisecond
	defer func() { sshChanTimeout = old }()
	// pelayan tidak pernah membalas permintaan saluran (sesi tersangkut)
	addr, nSamb, stop := mockSSH(t, 0, func(ch <-chan ssh.NewChannel) {
		for range ch {
		}
	})
	tn := tunUji(t, addr)
	defer tn.close()
	cl, ac, err := tn.client()
	if err != nil {
		t.Fatal(err)
	}
	c, err, to := openChan(cl, "1.1.1.1:443", 200*time.Millisecond)
	if c != nil || err == nil || !to {
		t.Fatalf("patut tamat masa: %v %v", err, to)
	}
	// data masih mengalir dalam sesi (saluran lain aktif) -> sesi tidak diputuskan
	henti := make(chan struct{})
	go func() {
		for {
			select {
			case <-henti:
				return
			case <-time.After(30 * time.Millisecond):
				ac.touch()
			}
		}
	}()
	_, err = tn.dial("1.1.1.1:443")
	close(henti)
	if err == nil {
		t.Fatal("dail patut gagal")
	}
	tn.mu.Lock()
	masih := tn.cl == cl
	tn.mu.Unlock()
	if !masih {
		t.Fatal("sesi aktif tidak patut diputuskan")
	}
	// tiada data langsung -> sesi tersangkut diputuskan, dail cuba dengan sesi baharu
	time.Sleep(sshChanTimeout)
	if _, err := tn.dial("1.1.1.1:443"); err == nil {
		t.Fatal("dail patut gagal")
	}
	tn.mu.Lock()
	diganti := tn.cl != cl
	tn.mu.Unlock()
	if !diganti || atomic.LoadInt32(nSamb) < 2 {
		t.Fatalf("sesi tersangkut patut diputuskan dan sesi baharu dicuba (sambungan=%d)", atomic.LoadInt32(nSamb))
	}
	// pelayan tutup sesi -> watch kesan dan kosongkan klien
	if _, _, err := tn.client(); err != nil {
		t.Fatal(err)
	}
	stop()
	for i := 0; i < 50; i++ {
		tn.mu.Lock()
		kosong := tn.cl == nil
		tn.mu.Unlock()
		if kosong {
			tn.mu.Lock()
			m := tn.msg
			tn.mu.Unlock()
			if !strings.Contains(m, "ditutup oleh pelayan") {
				t.Fatalf("msg: %s", m)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("sesi yang ditutup pelayan tidak dikesan")
}

// Pelayan yang hanya membalas selepas menerima SEMUA bahagian (tiada balasan untuk umpan dahulu):
// klien menunggu sebentar, kemudian terus menghantar bahagian seterusnya.
func TestPayloadPelayanTungguSemua(t *testing.T) {
	old := umpanTunggu
	umpanTunggu = 100 * time.Millisecond
	defer func() { umpanTunggu = old }()
	c, s := net.Pipe()
	defer c.Close()
	go func() {
		br := bufio.NewReader(s)
		for n := 0; n < 2; {
			l, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if l == "\r\n" {
				n++
			}
		}
		io.WriteString(s, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		io.WriteString(s, "HTTP/1.1 101 Switching Protocols\r\n\r\nSSH-2.0-x\r\n")
	}()
	br := bufio.NewReader(c)
	st, err := hantarPayload(c, br, payloadParts("GET /a HTTP/1.1[crlf][crlf][split]GET /b HTTP/1.1[crlf][crlf]", "h", 80), time.Now().Add(3*time.Second))
	if err != nil || statusStr(st) != "200 → 101" {
		t.Fatalf("%v %v", st, err)
	}
	if l, _ := br.ReadString('\n'); l != "SSH-2.0-x\r\n" {
		t.Fatalf("banner hilang: %q", l)
	}
}
