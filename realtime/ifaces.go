package main

// 网卡清单：调 tshark -D 列出本机可抓包的网卡，整理成「设备名 + 说明」。
// 探针模式把它随心跳报给中心，由中心决定抓哪块网卡。

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"
)

// parseIfaceList 解析 tshark -D 的输出。两种形态：
//
//	Windows  1. \Device\NPF_{GUID} (以太网)
//	Linux    1. eth0 [Up, Running]
//
// 设备名里没有空格：第一个空格之前是传给 -i 的设备名，其余是说明。
func parseIfaceList(out string) []map[string]string {
	list := []map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		i := strings.Index(line, ".")
		if i <= 0 || !isDigits(line[:i]) {
			continue
		}
		rest := strings.TrimSpace(line[i+1:])
		if rest == "" {
			continue
		}
		name, desc := rest, ""
		if j := strings.IndexAny(rest, " \t"); j > 0 {
			name, desc = rest[:j], strings.TrimSpace(rest[j+1:])
		}
		desc = strings.TrimSuffix(strings.TrimPrefix(desc, "("), ")")
		desc = strings.TrimSuffix(strings.TrimPrefix(desc, "["), "]")
		list = append(list, map[string]string{"name": name, "desc": desc, "ips": ""})
	}
	return list
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// attachIPs 给网卡补上 IPv4 地址（按设备名匹配，只在 Linux 上能对上；
// Windows 的 -D 输出是 NPF 设备名，与系统网卡名不同，保持为空）。
func attachIPs(list []map[string]string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	byName := map[string]string{}
	for _, it := range ifaces {
		var ips []string
		addrs, _ := it.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				ips = append(ips, ipn.IP.String())
			}
		}
		if len(ips) > 0 {
			byName[it.Name] = strings.Join(ips, ", ")
		}
	}
	for _, m := range list {
		if ip, ok := byName[m["name"]]; ok {
			m["ips"] = ip
		}
	}
}

// realIfaceNames 取系统里真实存在的网络接口名。Linux 的 tshark -D 会把 nflog、
// nfqueue、dbus-system、ciscodump、sshdump 这些抓包后端也当成一行列出，看着像网卡，
// 实际选错了就抓不到包。拿不到系统接口时返回空集合，调用方按「不过滤」处理。
func realIfaceNames() map[string]bool {
	out := map[string]bool{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, it := range ifaces {
		out[it.Name] = true
	}
	return out
}

// filterPseudo 只保留系统真实接口，外加 any（抓全部网卡时要用）。
// real 为空、或过滤后一个不剩（说明判断不准）时退回原列表，宁可多列也不漏。
func filterPseudo(list []map[string]string, real map[string]bool) []map[string]string {
	if len(real) == 0 {
		return list
	}
	out := make([]map[string]string, 0, len(list))
	matched := 0
	for _, m := range list {
		switch {
		case real[m["name"]]:
			out = append(out, m)
			matched++
		case m["name"] == "any":
			out = append(out, m) // any 不在系统接口里，但抓全部网卡时要用
		}
	}
	if matched == 0 { // 一块系统接口都没对上，说明判断不准，退回原列表
		return list
	}
	return out
}

// listInterfaces 列出本机网卡；找不到 tshark 或 tshark 报错时返回错误原文。
func listInterfaces() ([]map[string]string, error) {
	if tsharkPath == "" {
		return nil, fmt.Errorf("未找到 tshark")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := newCmd(ctx, tsharkPath, "-D").Output()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		if i := strings.Index(msg, "You don't have permission"); i >= 0 {
			return nil, fmt.Errorf("没有抓包权限：需要 root，或把运行账号加入 wireshark 组后重新登录")
		}
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		return nil, fmt.Errorf("%s", msg)
	}
	list := parseIfaceList(string(out))
	if len(list) == 0 {
		return nil, fmt.Errorf("tshark -D 没有列出任何网卡")
	}
	attachIPs(list)
	// Windows 的 -D 给的是 \Device\NPF_{GUID}，与系统接口名对不上，不做过滤
	if runtime.GOOS == "linux" {
		list = filterPseudo(list, realIfaceNames())
	}
	return list, nil
}
