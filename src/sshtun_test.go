package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func rd(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }

func TestReadHTTPRepliesUmpan(t *testing.T) {
	cf403 := "HTTP/1.1 403 Forbidden\r\nContent-Length: 16\r\n\r\nerror code: 1003"
	up := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
	cases := []struct {
		in   string
		n    int
		want string // "" = berjaya, selain itu sebahagian mesej ralat
	}{
		{cf403 + up + "SSH-2.0-x", 2, ""},                               // umpan 403 diabaikan
		{"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc" + up, 2, ""}, // umpan 200
		{"HTTP/1.1 400 Bad\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n" + up, 2, ""},
		{up, 2, ""},             // 101 terus pada balasan pertama
		{cf403, 1, "HTTP 403)"}, // satu bahagian: 403 tetap ditolak
		{cf403 + "HTTP/1.1 403 Forbidden\r\n\r\n", 2, "bahagian terakhir"}, // bahagian terakhir ditolak
		{cf403, 2, "menutup sambungan selepas balasan HTTP 403"},           // pelayan tutup selepas umpan
		{"", 1, "tidak membalas"},
	}
	for i, c := range cases {
		err := readHTTPReplies(rd(c.in), c.n)
		if c.want == "" && err != nil {
			t.Fatalf("kes %d: %v", i, err)
		}
		if c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Fatalf("kes %d: mahu %q, dapat %v", i, c.want, err)
		}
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
