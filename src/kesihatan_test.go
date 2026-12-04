package main

import "testing"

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
