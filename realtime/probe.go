package main

// 探针远程模式：同一 exe 双角色。probe.json 存在且 mode=probe 时启用。
// 所有请求均由探针主动出站发起（穿 NAT）：register/hb/poll长轮询/shard上传/stream采样/detail回传。
// 拉语义：中心通过 poll 下发 pull(since)，探针合并增量分片流式上传；中心控节奏=天然背压。
// 内存恒定：分片上传用文件句柄流式 Body，采样流批量 POST，环即队列不另建上传队列。
//
// 启动顺序：先回连中心（register）→ 把本机网卡清单随心跳报给中心 → 中心选好网卡后才抓包。
// 中心没选网卡时探针只保持在线，不起 tshark。

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const probeVersion = "1.1"

// selfCaptureFilter 生成「不抓自己回传中心那条流」的抓包过滤器（BPF）。
// 探针抓的若正好是出口网卡，上传的分片会被自己再抓一遍：下一片更大，再上传、再被抓，
// 数据量指数增长（实测分片从 1.7MB 涨到 1GB，中心一天十几 G）。
// 只在中心地址是 IP 时启用；域名交给 BPF 会触发 DNS 解析，还可能被 CDN 换成别的地址。
func selfCaptureFilter() string {
	if probeConf == nil || probeConf.Center == "" {
		return ""
	}
	u, err := url.Parse(probeConf.Center)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	if net.ParseIP(host) == nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return fmt.Sprintf("not (host %s and port %s)", host, port)
}

type probeCfg struct {
	Mode       string  `json:"mode"`
	Center     string  `json:"center"`
	ProbeID    string  `json:"probe_id"`
	Token      string  `json:"token"`
	Iface      string  `json:"iface"` // 可留空。填了只作为「预选网卡」在首次注册时报给中心
	RingMB     int     `json:"ring_mb"`
	RingFiles  int     `json:"ring_files"`
	SampleRate int     `json:"sample_rate"`
	ClockOff   float64 `json:"-"`
}

var probeConf *probeCfg

// probeState 是探针报给中心的自身状态：网卡清单 + 当前抓包状态。
var probeState struct {
	mu      sync.Mutex
	ifaces  []map[string]string // nil = 还没列出来
	ifErr   string
	capKind string // starting / running / stopped / error
	capMsg  string
}

type probeStateSnap struct {
	ifaces   []map[string]string
	ifErr    string
	capKind  string
	capMsg   string
	capIface string
}

func probeSnapshot() probeStateSnap {
	probeState.mu.Lock()
	defer probeState.mu.Unlock()
	s := probeStateSnap{ifaces: probeState.ifaces, ifErr: probeState.ifErr,
		capKind: probeState.capKind, capMsg: probeState.capMsg}
	if s.capKind == "running" || s.capKind == "starting" {
		sessMu.Lock()
		s.capIface = sessIface
		sessMu.Unlock()
	}
	return s
}

func setCapture(kind, msg string) {
	probeState.mu.Lock()
	probeState.capKind, probeState.capMsg = kind, msg
	probeState.mu.Unlock()
}

// needStart 判断中心下发网卡（want）后要不要动抓包会话。cur 是正在抓的网卡。
// 返回 start=true 表示按 want 起一次新的抓包；stop=true 表示停掉当前的。
func needStart(cur, want, capKind string) (start, stop bool) {
	want = strings.TrimSpace(want)
	if want == "" {
		return false, cur != ""
	}
	if want == cur && capKind == "running" {
		return false, false // 同一块网卡且在正常抓，不重启（重启会清掉还没上传的缓冲）
	}
	return true, false
}

func applyConfig(want string) {
	sessMu.Lock()
	cur := sessIface
	sessMu.Unlock()
	start, stop := needStart(cur, want, probeSnapshot().capKind)
	switch {
	case stop:
		log.Println("中心要求停止抓包")
		stopSession()
	case start:
		log.Println("按中心下发的网卡抓包:", strings.TrimSpace(want))
		setCapture("starting", "")
		startSession("live", strings.TrimSpace(want), "", 0)
	default:
		if strings.TrimSpace(want) == "" {
			sendStatus("stopped|") // 没在抓：把上一次的出错状态清掉
		}
	}
}

// probeIfaceLoop 每 30 秒重新列一次本机网卡（换网卡、插拔网线后中心能看到变化）。
func probeIfaceLoop() {
	for {
		list, err := listInterfaces()
		probeState.mu.Lock()
		probeState.ifaces, probeState.ifErr = list, ""
		if err != nil {
			probeState.ifErr = err.Error()
		}
		probeState.mu.Unlock()
		time.Sleep(30 * time.Second)
	}
}

func loadProbeCfg() *probeCfg {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	p := filepath.Join(filepath.Dir(exe), "probe.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var c probeCfg
	if json.Unmarshal(raw, &c) != nil || c.Mode != "probe" || c.Center == "" {
		return nil
	}
	if c.SampleRate <= 0 {
		c.SampleRate = 50
	}
	if c.RingMB > 0 {
		ringMB = c.RingMB
	}
	if c.RingFiles > 1 {
		ringFiles = c.RingFiles
	}
	// 恢复中心上次分配的 id（重启不重复注册）
	if c.ProbeID == "" {
		if st, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "probe_state.json")); err == nil {
			var s map[string]string
			if json.Unmarshal(st, &s) == nil {
				c.ProbeID = s["probe_id"]
			}
		}
	}
	return &c
}

func (c *probeCfg) saveID() {
	exe, _ := os.Executable()
	raw, _ := json.Marshal(map[string]string{"probe_id": c.ProbeID})
	os.WriteFile(filepath.Join(filepath.Dir(exe), "probe_state.json"), raw, 0o600)
}

func probeURL(path string) string {
	return strings.TrimRight(probeConf.Center, "/") + path
}

func probePost(path string, body any, out any) error {
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest("POST", probeURL(path), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	cli := &http.Client{Timeout: 60 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("center http %d", resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	io.Copy(io.Discard, resp.Body)
	return nil
}

// probeRegister 回连中心。成功后返回中心为这个探针选定的网卡（空串 = 暂不抓包）。
func probeRegister() (string, error) {
	host, _ := os.Hostname()
	var ack struct {
		Code     int     `json:"code"`
		ID       string  `json:"id"`
		Token    string  `json:"token"`
		ClockOff float64 `json:"clock_offset"`
		Msg      string  `json:"msg"`
		Iface    string  `json:"iface"`
	}
	pre := strings.TrimSpace(probeConf.Iface)
	err := probePost("/api/probe/register", map[string]any{
		"id": probeConf.ProbeID, "token": probeConf.Token, "name": host,
		"iface": pre, "version": probeVersion, "ring_mb": ringMB, "os": runtime.GOOS,
		"tshark": tsharkPath != "",
		"clock":  float64(time.Now().UnixNano()) / 1e9,
	}, &ack)
	if err != nil {
		return "", err
	}
	if ack.Code != 0 {
		return "", fmt.Errorf("register: %s", ack.Msg)
	}
	probeConf.ProbeID = ack.ID
	if ack.Token != "" {
		probeConf.Token = ack.Token
	}
	probeConf.ClockOff = ack.ClockOff
	probeConf.saveID()
	return strings.TrimSpace(ack.Iface), nil
}

// 计数器 + 采样：订阅本地 hub，全量计数、1/N 采样批量上送。
func probeStreamLoop() {
	ch := hub.Add()
	defer hub.Remove(ch)
	var pkts, bytesUp, bytesDown, upN, downN int64
	var batch []string
	n := 0
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		probePost("/api/probe/stream", map[string]any{
			"id": probeConf.ProbeID, "token": probeConf.Token, "lines": batch,
		}, nil)
		batch = nil
	}
	for {
		select {
		case msg, ok := <-ch:
			if !ok {
				return
			}
			if !strings.Contains(msg, "event: pkt") {
				continue
			}
			i := strings.Index(msg, "data: ")
			if i < 0 {
				continue
			}
			line := msg[i+6:]
			line = strings.TrimRight(line, "\n")
			p := strings.Split(line, "\t")
			if len(p) < 6 {
				continue
			}
			pkts++
			l, _ := strconv.ParseInt(p[4], 10, 64)
			sp, _ := strconv.Atoi(p[6])
			dp, _ := strconv.Atoi(p[7])
			if sp == 0 {
				sp, _ = strconv.Atoi(p[8])
			}
			if dp == 0 {
				dp, _ = strconv.Atoi(p[9])
			}
			if sp > 0 && dp > 0 {
				if dp < sp {
					upN++
					bytesUp += l
				} else {
					downN++
					bytesDown += l
				}
			}
			n++
			if n%probeConf.SampleRate == 0 {
				batch = append(batch, line)
				if len(batch) > 500 {
					flush()
				}
			}
			probeCounters.mu.Lock()
			probeCounters.pkts, probeCounters.up, probeCounters.down = pkts, bytesUp, bytesDown
			probeCounters.upN, probeCounters.downN = upN, downN
			probeCounters.mu.Unlock()
		case <-tick.C:
			flush()
		}
	}
}

var probeCounters struct {
	mu             sync.Mutex
	pkts, up, down int64
	upN, downN     int64
}

func probeHbLoop() {
	for {
		probeCounters.mu.Lock()
		c := map[string]any{"pkts": probeCounters.pkts, "up": probeCounters.up, "down": probeCounters.down,
			"up_n": probeCounters.upN, "down_n": probeCounters.downN}
		probeCounters.mu.Unlock()
		track := shardTrackMap()
		var cf, cl float64
		for _, s := range track {
			if cf == 0 || s.first < cf {
				cf = s.first
			}
			if s.last > cl {
				cl = s.last
			}
		}
		sessMu.Lock()
		mode := sessMode
		sessMu.Unlock()
		ps := probeSnapshot()
		probePost("/api/probe/hb", map[string]any{
			"id": probeConf.ProbeID, "token": probeConf.Token, "counters": c,
			"cover_first": cf, "cover_last": cl, "sess_mode": mode,
			"version": probeVersion, "clock": float64(time.Now().UnixNano()) / 1e9,
			"os": runtime.GOOS, "tshark": tsharkPath != "",
			"ifaces": ps.ifaces, "ifaces_err": ps.ifErr,
			"capture": ps.capKind, "capture_msg": ps.capMsg, "iface": ps.capIface,
		}, nil)
		time.Sleep(5 * time.Second)
	}
}

var (
	uploadMu     sync.Mutex
	lastUploaded float64 // 最近一次成功推给中心的数据末尾时间，探针自己记
)

// probeUploadShard 把 since 之后的分片合并上传；since 传 0 表示全部。
// 返回 nil 表示中心已收下（或没有新数据），失败时返回原因。
func probeUploadShard(since float64, timeout time.Duration) error {
	res, err := snapshot(since)
	if err != nil {
		return err // 无新增：中心游标不动，下轮再拉
	}
	path, _ := res["path"].(string)
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	defer os.Remove(path)
	st, _ := f.Stat()
	h := sha256.New()
	// 先流式算 hash 再上传：两遍读盘，内存恒定
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	f.Seek(0, io.SeekStart)
	track := shardTrackMap()
	var first, last float64
	for _, s := range track {
		if first == 0 || s.first < first {
			first = s.first
		}
		if s.last > last {
			last = s.last
		}
	}
	url := probeURL(fmt.Sprintf("/api/probe/shard?id=%s&token=%s&first=%.6f&last=%.6f&sha=%s&size=%d",
		probeConf.ProbeID, probeConf.Token, first, last, hex.EncodeToString(h.Sum(nil)), st.Size()))
	req, err := http.NewRequest("POST", url, f)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = st.Size()
	cli := &http.Client{Timeout: timeout}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("中心返回 %s", resp.Status)
	}
	uploadMu.Lock()
	if last > lastUploaded {
		lastUploaded = last
	}
	uploadMu.Unlock()
	return nil
}

func probePollLoop() {
	backoff := time.Second
	for {
		cli := &http.Client{Timeout: 40 * time.Second}
		resp, err := cli.Get(probeURL(fmt.Sprintf("/api/probe/poll?id=%s&token=%s", probeConf.ProbeID, probeConf.Token)))
		if err != nil {
			time.Sleep(backoff)
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		var cmd struct {
			Cmd   string  `json:"cmd"`
			Since float64 `json:"since"`
			Epoch float64 `json:"epoch"`
			ReqID string  `json:"req_id"`
			Iface string  `json:"iface"`
		}
		json.NewDecoder(resp.Body).Decode(&cmd)
		resp.Body.Close()
		backoff = time.Second
		switch cmd.Cmd {
		case "pull":
			probeUploadShard(cmd.Since, 10*time.Minute)
		case "detail":
			raw, err := packetDetail(cmd.Epoch)
			body := map[string]any{"id": probeConf.ProbeID, "token": probeConf.Token, "req_id": cmd.ReqID}
			if err != nil {
				body["error"] = err.Error()
			} else {
				body["raw"] = json.RawMessage(raw)
			}
			probePost("/api/probe/detail_resp", body, nil)
		case "config":
			applyConfig(cmd.Iface)
		}
	}
}

func probeMain() {
	go func() {
		backoff := time.Second
		var chosen string
		for {
			var err error
			chosen, err = probeRegister()
			if err != nil {
				log.Println("探针回连中心失败:", err, "重试", backoff)
				time.Sleep(backoff)
				if backoff < 30*time.Second {
					backoff *= 2
				}
				continue
			}
			log.Println("探针已回连中心:", probeConf.ProbeID, "中心:", probeConf.Center, "系统:", runtime.GOOS)
			break
		}
		go probeIfaceLoop() // 回连后先报网卡清单
		go probeStreamLoop()
		go probeHbLoop()
		if chosen != "" {
			applyConfig(chosen) // 中心之前已为这个探针选好网卡：接着抓
		}
		probePollLoop()
	}()
}
