package main

import "testing"

func TestDnsLogLine(t *testing.T) {
	old := stData
	stData = adStats{Top: map[string]int{}}
	defer func() { stData = old }()
	L := func(s string) { dnsLogLine(s) }
	L("Mon Nov 30 17:06:48 2026 daemon.info dnsmasq[1]: 822 192.168.1.173/61509 query[A] clevertap-prod.com from 192.168.1.173")
	L("Mon Nov 30 17:06:48 2026 daemon.info dnsmasq[1]: 822 192.168.1.173/61509 /data/vlesspro/etc/ads/dnsmasq-hosts.txt clevertap-prod.com is 0.0.0.0")
	L("Mon Nov 30 17:06:49 2026 daemon.info dnsmasq[1]: 823 1.2.3.4/1 query[AAAA] clevertap-prod.com from 1.2.3.4")
	L("Mon Nov 30 17:06:49 2026 daemon.info dnsmasq[1]: 823 1.2.3.4/1 /data/vlesspro/etc/ads/dnsmasq-hosts.txt clevertap-prod.com is ::")
	L("Mon Nov 30 17:06:50 2026 daemon.info dnsmasq[1]: 824 1.2.3.4/2 query[A] google.com from 1.2.3.4")
	L("Mon Nov 30 17:06:50 2026 daemon.info dnsmasq[1]: 824 1.2.3.4/2 reply google.com is 1.1.1.1")
	if stData.AllQ != 2 || stData.AllB != 1 || stData.Top["clevertap-prod.com"] != 1 {
		t.Fatalf("q=%d b=%d top=%v", stData.AllQ, stData.AllB, stData.Top)
	}
}
