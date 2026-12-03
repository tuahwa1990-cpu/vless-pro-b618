package main

import "testing"

func TestUjiTidakSah(t *testing.T) {
	if r := ujiSambungan("lain"); r["ok"] != false {
		t.Fatal("mod tidak sah patut gagal")
	}
	if r := ujiSambungan("vless"); r["ok"] != false || r["via"] != "vless" {
		t.Fatalf("vless tidak aktif patut gagal: %v", r)
	}
}
