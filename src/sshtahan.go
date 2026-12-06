package main

// sshtahan.go: ketahanan terowong SSH (nod SSH) — cuba semula bila pelayan menutup sambungan
// sebelum log masuk, had masa membuka saluran, dan rekod aktiviti sambungan untuk keepalive pintar.

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	sshConnectTries = 3
	sshRetryGap     = time.Second
	sshChanTimeout  = 15 * time.Second
)

// actConn merekod masa terakhir data diterima daripada pelayan.
type actConn struct {
	net.Conn
	last int64
}

func (c *actConn) touch() { atomic.StoreInt64(&c.last, time.Now().UnixNano()) }

func (c *actConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func (c *actConn) idle() time.Duration {
	return time.Since(time.Unix(0, atomic.LoadInt64(&c.last)))
}

const msgSSHTutup = "pelayan SSH menutup sambungan sebelum log masuk (pelayan sibuk, atau akaun sedang digunakan pada peranti lain)"

// sshHandshakeErr: tukar ralat jabat tangan SSH kepada mesej yang difahami pelanggan.
func sshHandshakeErr(err error) error {
	s := err.Error()
	switch {
	case strings.Contains(s, "unable to authenticate"):
		return errors.New("nama pengguna atau kata laluan SSH salah, atau akaun telah tamat tempoh")
	case errors.Is(err, io.EOF) || strings.Contains(s, "EOF") || strings.Contains(s, "connection reset") ||
		strings.Contains(s, "broken pipe"):
		return errors.New(msgSSHTutup)
	case strings.Contains(s, "no common algorithm"):
		return errors.New("pelayan SSH guna algoritma yang tidak disokong: " + shortErr(err))
	}
	return errors.New("SSH gagal: " + shortErr(err))
}

// sshTransient: ralat yang lazimnya hilang bila dicuba semula (pelayan sibuk menutup sambungan awal).
func sshTransient(err error) bool {
	s := err.Error()
	return strings.Contains(s, msgSSHTutup) || strings.Contains(s, "pelayan menutup sambungan selepas balasan") ||
		strings.Contains(s, "pelayan tidak membalas payload")
}

// openChan membuka saluran direct-tcpip dengan had masa. Jika had masa tamat, saluran yang
// mungkin terbuka kemudian ditutup supaya tidak bocor.
func openChan(cl *ssh.Client, addr string, d time.Duration) (net.Conn, error, bool) {
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := cl.Dial("tcp", addr)
		ch <- res{c, err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err, false
	case <-time.After(d):
		go func() {
			if r := <-ch; r.c != nil {
				r.c.Close()
			}
		}()
		return nil, errors.New("pelayan SSH lambat membuka sambungan ke " + addr), true
	}
}
