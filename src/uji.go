package main

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"sync/atomic"
	"time"
)

// Uji sambungan: via="vless" melalui proksi VLESS tempatan, via="sim" terus
// melalui data SIM asal (tanpa terowong). Memulangkan kependaman, kehilangan,
// IP awam dan kelajuan muat turun ringkas.

var ujiBerjalan int32

func ujiClient(via string, t time.Duration) *http.Client {
	if via == "vless" {
		return proxyClient(t)
	}
	return &http.Client{Timeout: t, Transport: &http.Transport{DisableKeepAlives: true, DialContext: dialIPv4, TLSClientConfig: &tls.Config{RootCAs: netTLSPool}}}
}

func ujiSambungan(via string, cepat bool) map[string]any {
	res := map[string]any{"ok": false, "via": via}
	if via != "vless" && via != "sim" {
		res["kod"] = "salah"
		res["msg"] = "Mod ujian tidak sah"
		return res
	}
	if via == "vless" && !vlessUp() {
		res["kod"] = "off"
		res["msg"] = "VLESS tidak aktif. Sambung dahulu."
		return res
	}
	if !atomic.CompareAndSwapInt32(&ujiBerjalan, 0, 1) {
		res["kod"] = "sibuk"
		res["msg"] = "Ujian lain sedang berjalan"
		return res
	}
	defer atomic.StoreInt32(&ujiBerjalan, 0)

	hantar := 3
	if cepat {
		hantar = 1
	}
	var ms []int
	for i := 0; i < hantar; i++ {
		cl := ujiClient(via, 5*time.Second)
		t0 := time.Now()
		r, err := cl.Get("http://cp.cloudflare.com/generate_204")
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(r.Body, 1024))
			r.Body.Close()
			if r.StatusCode == 204 || r.StatusCode == 200 {
				ms = append(ms, int(time.Since(t0)/time.Millisecond))
			}
		}
	}
	res["sent"] = hantar
	res["got"] = len(ms)
	res["loss"] = (hantar - len(ms)) * 100 / hantar
	if len(ms) == 0 {
		res["kod"] = "tiada"
		if via == "vless" {
			res["msg"] = "Tiada jawapan melalui VLESS. Node mungkin tidak berfungsi."
		} else {
			res["msg"] = "Tiada jawapan melalui data SIM. Semak liputan atau kuota."
		}
		return res
	}
	sort.Ints(ms)
	sum := 0
	for _, v := range ms {
		sum += v
	}
	res["ok"] = true
	res["kod"] = "ok"
	res["min"], res["max"], res["ms"] = ms[0], ms[len(ms)-1], sum/len(ms)

	if r, err := ujiClient(via, 5*time.Second).Get("http://ip-api.com/json/?fields=status,query,country,countryCode,isp"); err == nil {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		r.Body.Close()
		var j map[string]any
		if json.Unmarshal(b, &j) == nil && j["status"] == "success" {
			res["ip"], res["country"], res["cc"], res["isp"] = j["query"], j["country"], j["countryCode"], j["isp"]
		}
	}

	if cepat {
		return res
	}
	t0 := time.Now()
	if r, err := ujiClient(via, 8*time.Second).Get("https://speed.cloudflare.com/__down?bytes=1500000"); err == nil {
		n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1500000))
		r.Body.Close()
		if d := time.Since(t0).Seconds(); n > 50000 && d > 0 {
			res["kbps"] = int(float64(n) / 1024 / d)
		}
	}
	return res
}
