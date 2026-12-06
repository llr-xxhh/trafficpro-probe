package main

// 测试用的假 tshark：-D 列出网卡；-i X 持续输出字段行；有 -w 时同时写一个能合并的 pcap。
// 虽然不真抓包，但 pcap 结构与真 tshark 一致（全局头 + 每包 16 字节记录头），
// 这样探针的分片合并、sha256 校验、中心落盘整条链路都能被测试覆盖。
// 每次调用的参数记到 FAKE_LOG。

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	args := os.Args[1:]
	if f, err := os.OpenFile(os.Getenv("FAKE_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		fmt.Fprintln(f, strings.Join(args, "\x1f"))
		f.Close()
	}
	iface, pcapPath := "", ""
	for i, a := range args {
		if a == "-D" {
			fmt.Println("1. \\Device\\NPF_{CC840F01-841D-4B45-A4F5-EF3E806B89AC} (以太网)")
			fmt.Println("2. \\Device\\NPF_{11DD3C2A-9C0E-4E2E-9A9F-2F3E6E5A4B3C} (WLAN)")
			return
		}
		if i+1 < len(args) {
			switch a {
			case "-i":
				iface = args[i+1]
			case "-w":
				pcapPath = args[i+1]
			}
		}
	}
	if iface == "" || strings.Contains(iface, "BADIFACE") {
		fmt.Fprintln(os.Stderr, "fake tshark: cannot open "+iface)
		os.Exit(1)
	}
	var pcap *os.File
	if pcapPath != "" {
		// 真 tshark 在 -b 环形模式下会把输出写成 live_00001_<时间>.pcap，探针按 live_*.pcap 收分片，
		// 这里照它的命名来，才能覆盖分片合并逻辑
		if strings.HasSuffix(pcapPath, "live.pcap") {
			pcapPath = strings.TrimSuffix(pcapPath, "live.pcap") +
				"live_00001_" + time.Now().Format("20060102150405") + ".pcap"
		}
		if f, err := os.Create(pcapPath); err == nil {
			pcap = f
			defer pcap.Close()
			hdr := make([]byte, 24) // 小端 pcap 全局头：magic / 版本 2.4 / 链路层 Ethernet
			binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4)
			binary.LittleEndian.PutUint16(hdr[4:], 2)
			binary.LittleEndian.PutUint16(hdr[6:], 4)
			binary.LittleEndian.PutUint32(hdr[16:], 65535)
			binary.LittleEndian.PutUint32(hdr[20:], 1)
			pcap.Write(hdr)
		}
	}
	w := bufio.NewWriter(os.Stdout)
	for n := 0; n < 3000; n++ {
		now := time.Now()
		ts := strconv.FormatFloat(float64(now.UnixNano())/1e9, 'f', 6, 64)
		fmt.Fprintf(w, "%s\t192.168.1.10\t192.168.1.1\tTCP\t74\tGET / HTTP/1.1\t%d\t443\t0\t0\n", ts, 40000+n)
		w.Flush()
		if pcap != nil {
			rec := make([]byte, 16+74)
			binary.LittleEndian.PutUint32(rec[0:], uint32(now.Unix()))
			binary.LittleEndian.PutUint32(rec[4:], uint32(now.Nanosecond()/1000))
			binary.LittleEndian.PutUint32(rec[8:], 74)
			binary.LittleEndian.PutUint32(rec[12:], 74)
			binary.LittleEndian.PutUint16(rec[12+12:], 0x0800) // EtherType IPv4
			pcap.Write(rec)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
