package main

import (
	"strings"
	"testing"
)

func TestParseIfaceListWindows(t *testing.T) {
	out := "1. \\Device\\NPF_{CC840F01-841D-4B45-A4F5-EF3E806B89AC} (以太网)\r\n" +
		"2. \\Device\\NPF_{11DD3C2A-9C0E-4E2E-9A9F-2F3E6E5A4B3C} (WLAN 2)\r\n" +
		"3. \\Device\\NPF_{AABBCCDD-0000-1111-2222-333344445555} (Network adapter 'Intel(R) Ethernet Connection (2)' on local host)\r\n" +
		"4. \\Device\\NPF_{DCEEFF00-0000-0000-0000-000000000000}\r\n"
	list := parseIfaceList(out)
	if len(list) != 4 {
		t.Fatalf("条数 = %d, 要 4", len(list))
	}
	if list[0]["name"] != `\Device\NPF_{CC840F01-841D-4B45-A4F5-EF3E806B89AC}` || list[0]["desc"] != "以太网" {
		t.Errorf("第 1 条解析错: %v", list[0])
	}
	if list[1]["desc"] != "WLAN 2" {
		t.Errorf("第 2 条说明错: %v", list[1])
	}
	if list[2]["desc"] != "Network adapter 'Intel(R) Ethernet Connection (2)' on local host" {
		t.Errorf("带嵌套括号的说明错: %v", list[2])
	}
	if list[3]["name"] != `\Device\NPF_{DCEEFF00-0000-0000-0000-000000000000}` || list[3]["desc"] != "" {
		t.Errorf("无说明的条目错: %v", list[3])
	}
}

func TestParseIfaceListLinux(t *testing.T) {
	out := "1. eth0 [Up, Running]\n2. any (Pseudo-device that captures on all interfaces)\n" +
		"3. lo [Up, Running, Loopback]\n4. ens33 [Up]\n\nrandom text\nxx. bad\n"
	list := parseIfaceList(out)
	if len(list) != 4 {
		t.Fatalf("条数 = %d, 要 4: %v", len(list), list)
	}
	if list[0]["name"] != "eth0" || list[0]["desc"] != "Up, Running" {
		t.Errorf("eth0 解析错: %v", list[0])
	}
	if list[1]["name"] != "any" || !startsWith(list[1]["desc"], "Pseudo-device") {
		t.Errorf("any 解析错: %v", list[1])
	}
	if list[2]["name"] != "lo" || list[2]["desc"] != "Up, Running, Loopback" {
		t.Errorf("lo 解析错: %v", list[2])
	}
	if list[3]["desc"] != "Up" {
		t.Errorf("ens33 解析错: %v", list[3])
	}
}

func startsWith(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}

func TestParseIfaceListEmpty(t *testing.T) {
	if got := parseIfaceList(""); len(got) != 0 {
		t.Errorf("空输入应得空清单, 得到 %v", got)
	}
	if got := parseIfaceList("Capturing on 'eth0'\n0 packets captured\n"); len(got) != 0 {
		t.Errorf("非网卡清单的输出应得空清单, 得到 %v", got)
	}
}

func TestNeedStart(t *testing.T) {
	cases := []struct {
		cur, want, kind string
		start, stop     bool
	}{
		{"", "", "stopped", false, false},         // 中心没选: 什么也不做
		{"eth0", "", "running", false, true},      // 中心撤掉选择: 停
		{"", "eth0", "stopped", true, false},      // 中心选了网卡: 起
		{"eth0", "eth0", "running", false, false}, // 同一块且在抓: 不重启
		{"eth0", "eth0", "error", true, false},    // 上次失败: 重试
		{"eth0", "eth1", "running", true, false},  // 换网卡: 重起
		{"", " eth0 ", "stopped", true, false},    // 首尾空格不影响
	}
	for _, c := range cases {
		s, st := needStart(c.cur, c.want, c.kind)
		if s != c.start || st != c.stop {
			t.Errorf("needStart(%q,%q,%q) = (%v,%v), 要 (%v,%v)", c.cur, c.want, c.kind, s, st, c.start, c.stop)
		}
	}
}

func TestTsharkMsgDropsBanner(t *testing.T) {
	// Linux 下 tshark 每次启动都写这两句到 stderr，不算错误
	banner := "Running as user \"root\" and group \"root\". This could be dangerous.\nCapturing on 'eth0'\n"
	if got := tsharkMsg(banner); got != "" {
		t.Fatalf("banner 应被滤空, got %q", got)
	}
	// 真错误要留下，且不夹带 banner
	real := banner + "tshark: The capture session could not be initiated on interface 'eth0' (You don't have permission)\n"
	got := tsharkMsg(real)
	if !strings.Contains(got, "could not be initiated") || strings.Contains(got, "dangerous") {
		t.Fatalf("真错误没留下或被 banner 干扰: %q", got)
	}
	if strings.Contains(got, "\n") {
		t.Fatalf("多行应合并成一行: %q", got)
	}
	// 超长只留尾部 400 字
	long := strings.Repeat("x", 900)
	if n := len(tsharkMsg(long)); n != 400 {
		t.Fatalf("截断后长度 = %d, 要 400", n)
	}
}

func TestFilterPseudo(t *testing.T) {
	list := []map[string]string{{"name": "eth0"}, {"name": "lo"}, {"name": "any"},
		{"name": "nflog"}, {"name": "nfqueue"}, {"name": "dbus-system"}, {"name": "sshdump"}}
	got := filterPseudo(list, map[string]bool{"eth0": true, "lo": true})
	if len(got) != 3 || got[0]["name"] != "eth0" || got[1]["name"] != "lo" || got[2]["name"] != "any" {
		t.Fatalf("应只留 eth0 / lo / any, got %v", got)
	}
	if n := len(filterPseudo(list, nil)); n != len(list) {
		t.Fatalf("拿不到系统接口时不应过滤, got %d", n)
	}
	if n := len(filterPseudo(list, map[string]bool{"ppp0": true})); n != len(list) {
		t.Fatalf("全被滤掉时应退回原列表, got %d", n)
	}
}

func TestRingSplit(t *testing.T) {
	cases := []struct{ totalMB, fileKB, files int }{
		{10240, 65536, 160},
		{1024, 65536, 16},
		{64, 65536, 2},
		{32, 32768, 2},
	}
	for _, c := range cases {
		kb, n := ringSplit(c.totalMB)
		if kb != c.fileKB || n != c.files {
			t.Fatalf("ringSplit(%d) = %d,%d, 要 %d,%d", c.totalMB, kb, n, c.fileKB, c.files)
		}
	}
}

func TestSelfCaptureFilter(t *testing.T) {
	old := probeConf
	defer func() { probeConf = old }()
	probeConf = &probeCfg{Center: "http://192.168.21.1:5002"}
	if got := selfCaptureFilter(); got != "not (host 192.168.21.1 and port 5002)" {
		t.Fatalf("过滤器 = %q", got)
	}
	probeConf = &probeCfg{Center: "http://center.local:5002"} // 域名不启用，避免触发解析
	if got := selfCaptureFilter(); got != "" {
		t.Fatalf("域名应返回空, 得到 %q", got)
	}
	probeConf = nil
	if got := selfCaptureFilter(); got != "" {
		t.Fatalf("非探针模式应返回空, 得到 %q", got)
	}
}
