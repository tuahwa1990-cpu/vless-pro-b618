package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
)

// uiCache: ETag ikut kandungan dan salinan gzip dibuat sekali semasa mula,
// supaya pelayar tidak memuat turun semula halaman yang sama dan tidak ada halaman lama selepas kemas kini.
func uiCache(ui []byte) (string, []byte) {
	h := sha256.Sum256(ui)
	tag := `"` + hex.EncodeToString(h[:8]) + `"`
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	_, _ = zw.Write(ui)
	_ = zw.Close()
	return tag, b.Bytes()
}
