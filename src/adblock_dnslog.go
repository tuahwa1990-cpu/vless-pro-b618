package main

import (
	"bufio"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Kaunter Sekat Iklan untuk laluan dnsmasq (adblock_dnsmasq.go). Pada laluan
// ini soalan DNS dijawab terus oleh dnsmasq, jadi pelayan DNS dalaman kita
// tidak nampak apa-apa dan kaunter kekal 0. Sebagai ganti, kita ikuti log
// dnsmasq (logread -f) dan kira:
//
//	"... query[A] <nama> from <ip>"                -> satu soalan
//	"... <fail>/dnsmasq-hosts.txt <nama> is 0.0.0.0" -> satu disekat
//
// Hanya rekod A dikira supaya A + AAAA bagi domain yang sama tidak dikira dua kali.

var (
	dnsLogOnce sync.Once
	dnsLogOn   atomic.Bool
)

// dnsLogStart: mulakan pengikut log sekali sahaja; dinyahaktifkan melalui dnsLogOn.
func dnsLogStart() {
	dnsLogOn.Store(true)
	dnsLogOnce.Do(func() { go dnsLogLoop() })
}

func dnsLogStop() { dnsLogOn.Store(false) }

func dnsLogLoop() {
	bin := findBin("logread")
	if bin == "" {
		return
	}
	for {
		cmd := exec.Command(bin, "-f", "-e", "dnsmasq")
		out, err := cmd.StdoutPipe()
		if err == nil && cmd.Start() == nil {
			sc := bufio.NewScanner(out)
			sc.Buffer(make([]byte, 64*1024), 1<<20)
			for sc.Scan() {
				if dnsLogOn.Load() {
					dnsLogLine(sc.Text())
				}
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		time.Sleep(10 * time.Second)
	}
}

// dnsLogLine mengurai satu baris log dnsmasq dan mengemas kini statistik.
func dnsLogLine(ln string) {
	if i := strings.Index(ln, " query[A] "); i >= 0 {
		f := strings.Fields(ln[i+len(" query[A] "):])
		if len(f) > 0 {
			adCountDNS(strings.ToLower(f[0]), false)
		}
		return
	}
	if strings.HasSuffix(ln, " is 0.0.0.0") {
		i := strings.Index(ln, "dnsmasq-hosts.txt ")
		if i < 0 {
			return
		}
		f := strings.Fields(ln[i+len("dnsmasq-hosts.txt "):])
		if len(f) > 0 {
			adCountDNS(strings.ToLower(f[0]), true)
		}
	}
}

// adCountDNS: seperti adCount, tetapi soalan dan sekatan datang daripada dua
// baris log berasingan — baris sekatan hanya menambah "disekat", bukan soalan.
func adCountDNS(name string, blocked bool) {
	if !blocked {
		adCount(name, false)
		return
	}
	stMu.Lock()
	defer stMu.Unlock()
	if len(stData.Days) == 0 || len(stData.Hours) == 0 {
		return
	}
	stData.Hours[len(stData.Hours)-1].B++
	stData.Days[len(stData.Days)-1].B++
	stData.AllB++
	if _, ok := stData.Top[name]; ok || len(stData.Top) < 3000 {
		stData.Top[name]++
	}
	stData.Recent = append(stData.Recent, adRecent{T: time.Now().Unix(), D: name})
	if len(stData.Recent) > 50 {
		stData.Recent = stData.Recent[len(stData.Recent)-50:]
	}
	stDirty = true
}
