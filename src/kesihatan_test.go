package main

import (
	"testing"
	"time"
)

func TestKesihatan(t *testing.T) {
	k := khKesihatan()
	s, ok := k["skor"].(int)
	if !ok || s < 0 || s > 100 {
		t.Fatalf("skor tidak sah: %v", k["skor"])
	}
	if len(k["tips"].([]string)) == 0 {
		t.Fatal("tips kosong")
	}
	if k["ram_jum"].(int) <= 0 {
		t.Fatal("ram_jum")
	}
}

func TestUICache(t *testing.T) {
	tag, gz := uiCache([]byte("<html>abc</html>"))
	if len(tag) < 6 || len(gz) == 0 {
		t.Fatal("cache ui kosong")
	}
	tag2, _ := uiCache([]byte("<html>abd</html>"))
	if tag == tag2 {
		t.Fatal("etag mesti berbeza")
	}
}

func TestKhCacheRehat(t *testing.T) {
	khMu.Lock()
	khCacheAkhir = time.Now()
	khMu.Unlock()
	r := khCache()
	if r["ok"] != false || r["kod"] != "rehat" || r["baki"].(int) <= 0 {
		t.Fatalf("mesti rehat: %v", r)
	}
	khMu.Lock()
	khCacheAkhir = time.Time{}
	khMu.Unlock()
	if khCacheBaki() != 0 {
		t.Fatal("baki mesti 0")
	}
}
