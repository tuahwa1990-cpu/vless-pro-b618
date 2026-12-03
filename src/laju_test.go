package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func lajuHome(t *testing.T, opts string) {
	d := t.TempDir()
	home = d
	_ = os.MkdirAll(d+"/etc", 0700)
	if opts != "" {
		_ = os.WriteFile(d+"/etc/opts.json", []byte(opts), 0600)
	}
}

func TestParseKVer(t *testing.T) {
	for s, w := range map[string][2]int{"3.10.49": {3, 10}, "4.11.0-foo": {4, 11}, "5.4.238": {5, 4}, "": {0, 0}, "x": {0, 0}} {
		a, b := parseKVer(s)
		if a != w[0] || b != w[1] {
			t.Fatalf("%q -> %d.%d", s, a, b)
		}
	}
}

func TestMuxFor(t *testing.T) {
	on := Opts{Mux: true}
	if muxFor(&Parsed{Net: "ws"}, on) == nil {
		t.Fatal("ws tanpa flow patut ada mux")
	}
	for _, p := range []*Parsed{{Net: "tcp", Flow: "xtls-rprx-vision"}, {Net: "xhttp"}, {Proto: "wg"}, {Proto: "ssh"}} {
		if muxFor(p, on) != nil {
			t.Fatalf("mux tidak patut untuk %+v", p)
		}
	}
	if muxFor(&Parsed{Net: "ws"}, Opts{}) != nil {
		t.Fatal("mux mati secara lalai")
	}
}

func TestSockTuneSafe(t *testing.T) {
	lajuHome(t, "")
	t.Setenv("VP_SAFE", "1")
	s := sockTune(Opts{TFO: true})
	if len(s) != 2 || s["mark"] != 254 || s["domainStrategy"] != "UseIPv4" {
		t.Fatalf("mod selamat patut asas sahaja: %v", s)
	}
	t.Setenv("VP_SAFE", "")
	s = sockTune(Opts{})
	if s["tcpKeepAliveIdle"] != 30 || s["tcpKeepAliveInterval"] != 15 {
		t.Fatalf("keepalive tiada: %v", s)
	}
	if _, ok := s["tcpFastOpen"]; ok {
		t.Fatal("TFO mati secara lalai")
	}
}

func TestPinNodeHosts(t *testing.T) {
	lajuHome(t, "")
	old := lookup4
	defer func() { lookup4 = old }()
	// berjaya -> cache
	lookup4 = func(ctx context.Context, h string) (string, error) { return "203.0.113.7", nil }
	p, _ := parseLink("vless://11111111-1111-1111-1111-111111111111@nod.example:443?security=tls&type=ws&path=/w#n")
	pinNodeHosts([]*Parsed{p})
	if p.Host != "nod.example" || cachedNodeIP("nod.example") != "203.0.113.7" {
		t.Fatalf("host=%s cache=%s", p.Host, cachedNodeIP("nod.example"))
	}
	// DNS gagal -> guna IP cache, SNI dan Host kekal nama asal
	lookup4 = func(ctx context.Context, h string) (string, error) { return "", errors.New("dns gagal") }
	p2, _ := parseLink("vless://11111111-1111-1111-1111-111111111111@nod.example:443?security=tls&type=ws&path=/w#n")
	pinNodeHosts([]*Parsed{p2})
	if p2.Host != "203.0.113.7" || p2.SNI != "nod.example" || p2.HHost != "nod.example" {
		t.Fatalf("%+v", p2)
	}
	// tiada cache -> tidak diubah
	p3, _ := parseLink("vless://11111111-1111-1111-1111-111111111111@lain.example:443?security=tls#n")
	pinNodeHosts([]*Parsed{p3})
	if p3.Host != "lain.example" {
		t.Fatal(p3.Host)
	}
}

func TestConfigLaju(t *testing.T) {
	lajuHome(t, `{"mux":true}`)
	p, _ := parseLink("vless://11111111-1111-1111-1111-111111111111@nod.example:443?security=tls&type=ws&path=/w#n")
	c := buildConfig([]*Parsed{p}, nil)
	b, _ := json.Marshal(c)
	js := string(b)
	for _, w := range []string{`"dns-internal"`, `"localhost"`, `"mux":{`, `"tcpKeepAliveIdle":30`} {
		if !strings.Contains(js, w) {
			t.Fatalf("tiada %s dalam %s", w, js)
		}
	}
	// peraturan dns-internal -> direct mesti sebelum peraturan tangkap-semua
	rules := c["routing"].(map[string]any)["rules"].([]any)
	if r := rules[1].(map[string]any); r["outboundTag"] != "direct" {
		t.Fatalf("%v", r)
	}
	// mod selamat: tiada tambahan
	t.Setenv("VP_SAFE", "1")
	b, _ = json.Marshal(buildConfig([]*Parsed{p}, nil))
	js = string(b)
	for _, w := range []string{`"mux":{`, `tcpKeepAlive`, `"localhost"`} {
		if strings.Contains(js, w) {
			t.Fatalf("mod selamat masih ada %s", w)
		}
	}
}
