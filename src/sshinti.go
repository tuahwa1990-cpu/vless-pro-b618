package main

// sshinti.go — teras payload untuk nod SSH (WebSocket/injector). Fail ini SAMA dalam modem VLESS Pro
// (vless-pro-b618/src) dan pembantu VPN Telefon (vlesspro-apl/vpnssh): ubah kedua-duanya bersama.
//
// Tingkah laku (serasi apl injector seperti HTTP Custom/NetMod):
//   - penanda: [crlf] [cr] [lf] [lfcr] \r \n [host] [port] [host_port] [protocol] [method] [ua]
//     [raw] [netdata] [real_raw] [auth] [rotate=a;b] [random=a;b]
//   - pemisah: [split] [delay_split] [split_delay] = hantar, tunggu balasan sebentar, kemudian bahagian
//     seterusnya; [instant_split] = terus tanpa tunggu; [split=N] = tunggu N milisaat.
//   - balasan HTTP bahagian umpan diabaikan statusnya; hanya balasan bahagian terakhir mesti 101/2xx.
//     101 pada mana-mana bahagian, atau banner "SSH-" daripada pelayan, bermakna terowong sedia.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const defPayload = "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]"

// bahagianPayload: satu bahagian payload dan cara menghantar bahagian SELEPASNYA.
type bahagianPayload struct {
	teks   string
	segera bool          // [instant_split]: bahagian seterusnya terus dihantar
	tunggu time.Duration // [split=N]: tidur N ms sebelum bahagian seterusnya
}

var (
	rePemisah = regexp.MustCompile(`\[(?:split|delay_split|split_delay|instant_split)\]|\[split=([0-9]{1,5})\]`)
	reRotate  = regexp.MustCompile(`\[rotate=([^\]]*)\]`)
	reRandom  = regexp.MustCompile(`\[random=([^\]]*)\]`)
	putaran   uint32
	// umpanTunggu: masa menunggu balasan bahagian umpan sebelum menghantar bahagian seterusnya.
	umpanTunggu = 2500 * time.Millisecond
)

const uaLalai = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"

func pilihSenarai(s string, rawak bool) string {
	var opsyen []string
	for _, o := range strings.Split(s, ";") {
		if o = strings.TrimSpace(o); o != "" {
			opsyen = append(opsyen, o)
		}
	}
	if len(opsyen) == 0 {
		return ""
	}
	if rawak {
		return opsyen[rand.Intn(len(opsyen))]
	}
	return opsyen[int(atomic.AddUint32(&putaran, 1)-1)%len(opsyen)]
}

// payloadParts: tukar payload kepada bahagian yang akan dihantar.
func payloadParts(pl, host string, port int) []bahagianPayload {
	if strings.TrimSpace(pl) == "" {
		pl = defPayload
	}
	pl = reRotate.ReplaceAllStringFunc(pl, func(m string) string { return pilihSenarai(reRotate.FindStringSubmatch(m)[1], false) })
	pl = reRandom.ReplaceAllStringFunc(pl, func(m string) string { return pilihSenarai(reRandom.FindStringSubmatch(m)[1], true) })
	hp := net.JoinHostPort(host, strconv.Itoa(port))
	raw := "CONNECT " + hp + " HTTP/1.1"
	r := strings.NewReplacer(
		"[crlf]", "\r\n", "[CRLF]", "\r\n", "[lfcr]", "\n\r", "[cr]", "\r", "[lf]", "\n", "\\r", "\r", "\\n", "\n",
		"[host_port]", hp, "[host]", host, "[port]", strconv.Itoa(port),
		"[protocol]", "HTTP/1.1", "[method]", "CONNECT", "[ua]", uaLalai,
		"[real_raw]", raw+"\r\n\r\n", "[raw]", raw, "[netdata]", raw, "[netData]", raw, "[auth]", "",
	)
	pl = r.Replace(pl)
	var out []bahagianPayload
	mula := 0
	jenisSeterusnya := func(m []int) (bool, time.Duration) {
		tag := pl[m[0]:m[1]]
		if tag == "[instant_split]" {
			return true, 0
		}
		if m[2] >= 0 {
			n, _ := strconv.Atoi(pl[m[2]:m[3]])
			return false, time.Duration(n) * time.Millisecond
		}
		return false, 0
	}
	for _, m := range rePemisah.FindAllStringSubmatchIndex(pl, -1) {
		segera, tunggu := jenisSeterusnya(m)
		if t := pl[mula:m[0]]; t != "" {
			out = append(out, bahagianPayload{teks: t, segera: segera, tunggu: tunggu})
		}
		mula = m[1]
	}
	if t := pl[mula:]; t != "" {
		out = append(out, bahagianPayload{teks: t})
	}
	return out
}

// expandPayload: teks setiap bahagian sahaja (untuk ujian dan paparan).
func expandPayload(pl, host string, port int) []string {
	var s []string
	for _, b := range payloadParts(pl, host, port) {
		s = append(s, b.teks)
	}
	return s
}

func adalahTamatMasa(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// hantarPayload menghantar bahagian payload dan membaca balasan HTTP. `tamat` = had masa keseluruhan.
// Pulangkan senarai status HTTP yang diterima (untuk butiran ralat).
func hantarPayload(conn net.Conn, br *bufio.Reader, parts []bahagianPayload, tamat time.Time) ([]int, error) {
	var status []int
	baki := 0 // bahagian yang belum dibaca balasannya
	for i, b := range parts {
		if _, err := io.WriteString(conn, b.teks); err != nil {
			return status, err
		}
		baki++
		if i == len(parts)-1 {
			break
		}
		switch {
		case b.tunggu > 0:
			time.Sleep(b.tunggu)
		case b.segera:
		default:
			// Tunggu sebentar balasan umpan sebelum bahagian seterusnya (proksi/pelayan yang tidak
			// menyokong permintaan bertindih). Tiada balasan dalam tempoh itu -> teruskan juga.
			_ = conn.SetReadDeadline(time.Now().Add(umpanTunggu))
			_, err := br.Peek(1)
			_ = conn.SetReadDeadline(tamat)
			if err == nil {
				if b4, e := br.Peek(4); e == nil && string(b4) == "SSH-" {
					return status, nil
				}
				kod, selesai, err := bacaSatuBalasan(br, false)
				if err != nil {
					if kod != 0 {
						status = append(status, kod)
					}
					return status, err
				}
				status = append(status, kod)
				baki--
				if selesai {
					return status, nil
				}
			} else if !adalahTamatMasa(err) {
				return status, fmt.Errorf("pelayan menutup sambungan selepas bahagian %d payload", i+1)
			}
		}
	}
	for baki > 0 {
		if b4, err := br.Peek(4); err == nil && string(b4) == "SSH-" {
			return status, nil // pelayan terus hantar banner SSH tanpa balasan HTTP untuk baki bahagian
		}
		kod, selesai, err := bacaSatuBalasan(br, baki == 1)
		if err != nil {
			if kod == 0 && len(status) > 0 && strings.Contains(err.Error(), "tidak membalas") {
				return status, fmt.Errorf("pelayan menutup sambungan selepas balasan HTTP %d", status[len(status)-1])
			}
			if kod != 0 {
				status = append(status, kod)
			}
			return status, err
		}
		status = append(status, kod)
		baki--
		if selesai {
			return status, nil
		}
	}
	return status, nil
}

// bacaSatuBalasan membaca satu respons HTTP (baris status, pengepala, badan). `akhir`: status mesti
// 101 atau 2xx. Pulangkan selesai=true bila 101 (baki aliran ialah data terowong mentah).
func bacaSatuBalasan(br *bufio.Reader, akhir bool) (int, bool, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, false, errors.New("pelayan tidak membalas payload")
	}
	f := strings.Fields(line)
	if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/") {
		return 0, false, errors.New("balasan pelayan bukan HTTP: " + strings.TrimSpace(line))
	}
	code, _ := strconv.Atoi(f[1])
	contentLen := -1
	chunked := false
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			return code, false, errors.New("balasan HTTP terputus")
		}
		if strings.TrimSpace(h) == "" {
			break
		}
		hl := strings.ToLower(h)
		switch {
		case strings.HasPrefix(hl, "content-length:"):
			if v, e := strconv.Atoi(strings.TrimSpace(h[len("content-length:"):])); e == nil {
				contentLen = v
			}
		case strings.HasPrefix(hl, "transfer-encoding:") && strings.Contains(hl, "chunked"):
			chunked = true
		}
	}
	if akhir && code != 101 && (code < 200 || code > 299) {
		return code, false, fmt.Errorf("pelayan menolak payload (HTTP %d)", code)
	}
	if code == 101 {
		return code, true, nil
	}
	if chunked {
		if err := skipChunkedBody(br); err != nil {
			return code, false, errors.New("badan HTTP (chunked) tidak lengkap")
		}
	} else if contentLen > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(contentLen)); err != nil {
			return code, false, errors.New("badan HTTP tidak lengkap")
		}
	}
	return code, false, nil
}

// skipChunkedBody menghabiskan badan HTTP "Transfer-Encoding: chunked" tanpa menyimpannya.
func skipChunkedBody(br *bufio.Reader) error {
	for {
		sizeLine, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		sz := strings.TrimSpace(sizeLine)
		if i := strings.IndexByte(sz, ';'); i >= 0 {
			sz = sz[:i]
		}
		n, err := strconv.ParseInt(sz, 16, 64)
		if err != nil {
			return err
		}
		if n == 0 {
			for {
				l, err := br.ReadString('\n')
				if err != nil || strings.TrimSpace(l) == "" {
					return err
				}
			}
		}
		if _, err := io.CopyN(io.Discard, br, n+2); err != nil {
			return err
		}
	}
}

// versiKlien: rentetan versi klien SSH gaya OpenSSH (dipilih rawak setiap sambungan). Sesetengah
// pelayan/rangkaian melayan klien "SSH-2.0-Go"/"JSCH" secara berbeza; klien popular (NetMod dan lain-lain)
// juga memperkenalkan diri sebagai OpenSSH.
func versiKlien() string {
	v := []string{"OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "OpenSSH_8.4p1 Debian-5+deb11u3",
		"OpenSSH_9.2p1 Debian-2+deb12u3", "OpenSSH_9.7", "OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"}
	return "SSH-2.0-" + v[rand.Intn(len(v))]
}
