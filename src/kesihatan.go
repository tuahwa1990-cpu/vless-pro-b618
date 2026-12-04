package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Kesihatan modem: bacaan sahaja (selamat), skor 0-100, proses paling banyak guna RAM,
// trend 24 jam untuk mengesan kebocoran, dan satu tindakan selamat (lepas cache halaman RAM).

type khProc struct {
	Nama string `json:"nama"`
	MB   int    `json:"mb"`
}

type khSampel struct {
	T     int64
	Avail int
	Tmp   int
	Proc  map[string]int
}

var (
	khMu   sync.Mutex
	khHist []khSampel // setiap 10 minit, maksimum 144 (24 jam)
)

func khMemInfo() map[string]uint64 {
	m := map[string]uint64{}
	b, _ := os.ReadFile("/proc/meminfo")
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(f[1], 10, 64)
		m[strings.TrimSuffix(f[0], ":")] = v
	}
	return m
}

func khAvailKB(m map[string]uint64) uint64 {
	if a, ok := m["MemAvailable"]; ok {
		return a
	}
	return m["MemFree"] + m["Buffers"] + m["Cached"]
}

func khProcs(n int) []khProc {
	ents, _ := os.ReadDir("/proc")
	agg := map[string]int{}
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/status")
		if err != nil {
			continue
		}
		name, rss := "", 0
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "Name:") {
				name = strings.TrimSpace(l[5:])
			} else if strings.HasPrefix(l, "VmRSS:") {
				f := strings.Fields(l)
				if len(f) > 1 {
					rss, _ = strconv.Atoi(f[1])
				}
			}
		}
		if name != "" && rss > 0 {
			agg[name] += rss
		}
	}
	out := []khProc{}
	for k, v := range agg {
		out = append(out, khProc{k, v / 1024})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MB > out[j].MB })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func khReadInt(p string) int {
	b, err := os.ReadFile(p)
	if err != nil {
		return -1
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return -1
	}
	return v
}

// khCPU: peratus CPU sebenar diukur selama 1 saat dari /proc/stat.
// Beban purata (loadavg) mengelirukan pada firmware Huawei kerana ia turut mengira proses yang sekadar menunggu.
func khCPU() int {
	baca := func() (busy, total uint64, ok bool) {
		b, err := os.ReadFile("/proc/stat")
		if err != nil {
			return
		}
		l := strings.SplitN(string(b), "\n", 2)[0]
		f := strings.Fields(l)
		if len(f) < 5 || f[0] != "cpu" {
			return
		}
		for i, x := range f[1:] {
			v, _ := strconv.ParseUint(x, 10, 64)
			total += v
			if i != 3 && i != 4 { // idle, iowait
				busy += v
			}
		}
		return busy, total, true
	}
	b1, t1, ok1 := baca()
	time.Sleep(time.Second)
	b2, t2, ok2 := baca()
	if !ok1 || !ok2 || t2 <= t1 {
		return -1
	}
	return int((b2 - b1) * 100 / (t2 - t1))
}

// khTmp: saiz fail dalam /tmp (MB) dan kapasiti (MB, 0 jika tiada had, contohnya ramfs).
// Pada firmware Huawei /tmp tidak melaporkan kapasiti, jadi fail dijumlahkan terus.
func khTmp() (guna, had int) {
	var st syscall.Statfs_t
	if syscall.Statfs("/tmp", &st) == nil && st.Blocks > 0 {
		had = int(uint64(st.Blocks) * uint64(st.Bsize) >> 20)
	}
	var jum int64
	n := 0
	root, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		root = "/tmp"
	}
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		n++
		if n > 20000 {
			return filepath.SkipAll
		}
		if d.Type().IsRegular() {
			if i, e := d.Info(); e == nil {
				jum += i.Size()
			}
		}
		return nil
	})
	return int(jum >> 20), had
}

// khPSI: avg10 "some" tekanan memori (peratus). -1 jika kernel tiada PSI.
func khPSI() float64 {
	b, err := os.ReadFile("/proc/pressure/memory")
	if err != nil {
		return -1
	}
	for _, l := range strings.Fields(strings.SplitN(string(b), "\n", 2)[0]) {
		if strings.HasPrefix(l, "avg10=") {
			v, _ := strconv.ParseFloat(l[6:], 64)
			return v
		}
	}
	return -1
}

func khSample() {
	m := khMemInfo()
	tg, _ := khTmp()
	s := khSampel{T: time.Now().Unix(), Avail: int(khAvailKB(m) / 1024), Tmp: tg, Proc: map[string]int{}}
	for _, p := range khProcs(8) {
		s.Proc[p.Nama] = p.MB
	}
	khMu.Lock()
	khHist = append(khHist, s)
	if len(khHist) > 144 {
		khHist = khHist[len(khHist)-144:]
	}
	khMu.Unlock()
}

func khLoop() {
	time.Sleep(20 * time.Second)
	for {
		khSample()
		time.Sleep(10 * time.Minute)
	}
}

// khBocor: proses yang RSS-nya naik >30% dan >=8 MB sepanjang sekurang-kurangnya 1 jam.
func khBocor() []string {
	khMu.Lock()
	defer khMu.Unlock()
	out := []string{}
	if len(khHist) < 7 {
		return out
	}
	a, b := khHist[0], khHist[len(khHist)-1]
	if b.T-a.T < 3600 {
		return out
	}
	for n, nb := range b.Proc {
		na, ok := a.Proc[n]
		if ok && nb-na >= 8 && nb*10 > na*13 {
			out = append(out, n+" "+strconv.Itoa(na)+"→"+strconv.Itoa(nb)+" MB")
		}
	}
	sort.Strings(out)
	return out
}

func khKesihatan() map[string]any {
	m := khMemInfo()
	tot := int(m["MemTotal"] / 1024)
	av := int(khAvailKB(m) / 1024)
	pct := 0
	if tot > 0 {
		pct = av * 100 / tot
	}
	swT, swF := int(m["SwapTotal"]/1024), int(m["SwapFree"]/1024)
	tmpG, tmpH := khTmp()
	cpu := khCPU()
	ct, cm := khReadInt("/proc/sys/net/netfilter/nf_conntrack_count"), khReadInt("/proc/sys/net/netfilter/nf_conntrack_max")
	psi := khPSI()
	load := 0.0
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		load, _ = strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	}
	up := 0
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		v, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
		up = int(v)
	}
	score := 100
	tips := []string{}
	cut := func(n int, tip string) {
		score -= n
		tips = append(tips, tip)
	}
	switch {
	case pct < 10:
		cut(35, "RAM hampir habis. Tekan Lepas cache RAM. Jika berulang, kurangkan ciri yang tidak perlu.")
	case pct < 20:
		cut(20, "RAM tersedia rendah. Tekan Lepas cache RAM dan semak proses paling banyak guna RAM.")
	case pct < 30:
		cut(8, "RAM tersedia agak rendah.")
	}
	tmpPct := -1
	if tmpH > 0 {
		tmpPct = tmpG * 100 / tmpH
	} else if tot > 0 {
		tmpPct = tmpG * 100 / tot // tiada had: fail /tmp memakan RAM terus
	}
	switch {
	case tmpH > 0 && tmpPct >= 85, tmpH == 0 && tmpPct >= 30:
		cut(25, "Ruang sementara (/tmp) hampir penuh. Mulakan semula modem pada waktu senggang.")
	case tmpH > 0 && tmpPct >= 60, tmpH == 0 && tmpPct >= 15:
		cut(10, "Ruang sementara (/tmp) semakin penuh.")
	}
	if ct >= 0 && cm > 0 {
		switch {
		case ct*100/cm >= 85:
			cut(20, "Jadual sambungan hampir penuh. Banyak peranti atau aplikasi membuka terlalu banyak sambungan.")
		case ct*100/cm >= 60:
			cut(8, "Jadual sambungan agak penuh.")
		}
	}
	switch {
	case cpu >= 90:
		cut(15, "CPU hampir penuh digunakan.")
	case cpu >= 70:
		cut(6, "CPU agak sibuk.")
	}
	if swT > 0 && (swT-swF)*2 > swT {
		cut(10, "Swap banyak digunakan. RAM tidak mencukupi.")
	}
	if psi > 25 {
		cut(25, "Tekanan memori tinggi. Modem sedang tersekat menunggu RAM.")
	} else if psi > 10 {
		cut(12, "Tekanan memori meningkat.")
	}
	boc := khBocor()
	if len(boc) > 0 {
		cut(10, "Kemungkinan kebocoran memori: "+strings.Join(boc, ", ")+". Mulakan semula perkhidmatan itu pada waktu senggang.")
	}
	if score < 0 {
		score = 0
	}
	c := "ok"
	if score < 55 {
		c = "bad"
	} else if score < 80 {
		c = "mid"
	}
	if len(tips) == 0 {
		tips = append(tips, "Semuanya baik. Tiada tindakan diperlukan.")
	}
	khMu.Lock()
	minAv, maxAv := av, av
	for _, s := range khHist {
		if s.Avail < minAv {
			minAv = s.Avail
		}
		if s.Avail > maxAv {
			maxAv = s.Avail
		}
	}
	nh := len(khHist)
	khMu.Unlock()
	return map[string]any{"skor": score, "tahap": c, "tips": tips, "ram_jum": tot, "ram_sedia": av, "ram_pct": pct,
		"swap_jum": swT, "swap_guna": swT - swF, "tmp_pct": tmpPct, "tmp_mb": tmpG, "tmp_had": tmpH, "cpu": cpu, "teras": runtime.NumCPU(), "cache_perlu": pct < khCachePct, "cache_paras": khCachePct, "cache_baki": khCacheBaki(), "conn": ct, "conn_maks": cm, "psi": psi,
		"beban": load, "hidup": up, "proses": khProcs(6), "min24": minAv, "maks24": maxAv, "sampel": nh}
}

const khCachePct = 30                // butang aktif bila RAM tersedia bawah paras ini
const khCacheRehat = 5 * time.Minute // rehat selepas ditekan

var khCacheAkhir time.Time

// khCacheBaki: saat sebelum butang boleh ditekan semula (0 = boleh).
func khCacheBaki() int {
	khMu.Lock()
	defer khMu.Unlock()
	if khCacheAkhir.IsZero() {
		return 0
	}
	d := khCacheRehat - time.Since(khCacheAkhir)
	if d <= 0 {
		return 0
	}
	return int(d.Seconds()) + 1
}

func khRamPct() int {
	m := khMemInfo()
	if m["MemTotal"] == 0 {
		return 100
	}
	return int(khAvailKB(m) * 100 / m["MemTotal"])
}

// khCache: lepas cache halaman RAM sahaja (selamat, tidak mematikan apa-apa, tidak menyentuh fail atau tetapan).
// Syarat dikuatkuasakan di sini supaya panel web dan semua versi apl berkelakuan sama.
func khCache() map[string]any {
	if b := khCacheBaki(); b > 0 {
		return map[string]any{"ok": false, "kod": "rehat", "baki": b, "msg": "Tunggu sebentar sebelum menekan semula"}
	}
	if p := khRamPct(); p >= khCachePct {
		return map[string]any{"ok": false, "kod": "cukup", "pct": p, "msg": "RAM mencukupi, tiada cache perlu dilepaskan."}
	}
	a := int(khAvailKB(khMemInfo()) / 1024)
	syscall.Sync()
	if err := os.WriteFile("/proc/sys/vm/drop_caches", []byte("1"), 0200); err != nil {
		return map[string]any{"ok": false, "msg": "Kernel modem ini tidak membenarkan pelepasan cache"}
	}
	khMu.Lock()
	khCacheAkhir = time.Now()
	khMu.Unlock()
	time.Sleep(300 * time.Millisecond)
	b := int(khAvailKB(khMemInfo()) / 1024)
	return map[string]any{"ok": true, "sebelum": a, "selepas": b, "bebas": b - a, "baki": int(khCacheRehat.Seconds())}
}
