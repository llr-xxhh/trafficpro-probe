package main

import (
	"bufio"
	"context"
	"embed"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var webFS embed.FS

var (
	tsharkPath  string
	defaultFile string
	ringDir     string
	ringMB      int
	ringFiles   int
	hub         = NewHub()
	sessMu      sync.Mutex
	sessCancel  context.CancelFunc
	sessMode    string // live / file
	sessFile    string // 回放源文件
	sessIface   string // live 模式正在抓的网卡
	sessGen     int64  // 会话代号：旧会话退出时发出的状态不覆盖新会话
)

// ---------- SSE hub（慢客户端丢帧，绝不阻塞采集，内存恒定） ----------

type hubEvent struct {
	id  int64
	msg string
}

type Hub struct {
	mu      sync.Mutex
	clients map[chan string]struct{}
	ring    []hubEvent // 最近 2000 条，供断线补帧
	nextID  int64
}

func NewHub() *Hub { return &Hub{clients: map[chan string]struct{}{}} }

func (h *Hub) Add() chan string {
	ch := make(chan string, 256)
	h.mu.Lock()
	h.clients[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *Hub) Remove(ch chan string) {
	h.mu.Lock()
	delete(h.clients, ch)
	h.mu.Unlock()
	close(ch)
}

func (h *Hub) Send(event, data string) {
	h.mu.Lock()
	h.nextID++
	msg := fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n",
		h.nextID, event, strings.ReplaceAll(data, "\n", " "))
	h.ring = append(h.ring, hubEvent{h.nextID, msg})
	if len(h.ring) > 2000 {
		h.ring = h.ring[len(h.ring)-2000:]
	}
	for ch := range h.clients {
		select {
		case ch <- msg:
		default:
		}
	}
	h.mu.Unlock()
}

// Catchup 返回 id 大于 lastID 的留存事件（重连补洞），以及最大 id。
func (h *Hub) Catchup(lastID int64) ([]string, int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	var maxID int64
	for _, e := range h.ring {
		if e.id > lastID {
			out = append(out, e.msg)
			maxID = e.id
		}
	}
	return out, maxID
}

func msgID(msg string) int64 {
	if strings.HasPrefix(msg, "id: ") {
		if i := strings.Index(msg, "\n"); i > 4 {
			n, _ := strconv.ParseInt(msg[4:i], 10, 64)
			return n
		}
	}
	return 0
}

// ---------- tshark ----------

// newCmd / findTshark / openBrowser 的实现随系统不同，见 proc_windows.go 与 proc_unix.go。

func fieldArgs() []string {
	return []string{"-l", "-n", "-T", "fields", "-E", "separator=/t",
		"-e", "frame.time_epoch", "-e", "_ws.col.Source", "-e", "_ws.col.Destination",
		"-e", "_ws.col.Protocol", "-e", "frame.len", "-e", "_ws.col.Info",
		"-e", "tcp.srcport", "-e", "tcp.dstport", "-e", "udp.srcport", "-e", "udp.dstport"}
}

func stopSession() {
	sessMu.Lock()
	if sessCancel != nil {
		sessCancel()
		sessCancel = nil
	}
	sessMu.Unlock()
}

func startSession(mode, iface, file string, speed float64) {
	stopSession()
	time.Sleep(120 * time.Millisecond) // 等旧 tshark 退出，避免环形文件句柄冲突
	ctx, cancel := context.WithCancel(context.Background())
	sessMu.Lock()
	sessCancel = cancel
	sessMode = mode
	sessFile = file
	sessGen++
	gen := sessGen
	sessIface = ""
	if mode == "live" {
		sessIface = iface
	}
	sessMu.Unlock()
	if mode == "file" {
		go runReplay(ctx, file, speed)
	} else {
		go runLive(ctx, iface, gen)
	}
}

// sendStatus 发状态到本地界面；探针模式下同时记下抓包状态，随心跳报给中心。
func sendStatus(s string) {
	kind, msg, _ := strings.Cut(s, "|")
	probeState.mu.Lock()
	probeState.capKind, probeState.capMsg = kind, msg
	probeState.mu.Unlock()
	hub.Send("status", s)
}

// sendSessStatus 属于某次抓包会话的状态；会话已被替换时丢弃，避免旧会话的 stopped 覆盖新会话的 running。
func sendSessStatus(gen int64, s string) {
	sessMu.Lock()
	stale := gen != sessGen
	sessMu.Unlock()
	if stale {
		return
	}
	sendStatus(s)
}

func scanLines(sc *bufio.Scanner, fn func(string)) {
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) != "" {
			fn(line)
		}
	}
}

// ringFilesList 返回环形分片（按修改时间升序）。
func ringFilesList() []string {
	matches, _ := filepath.Glob(filepath.Join(ringDir, "live_*.pcap"))
	sort.Slice(matches, func(i, j int) bool {
		si, _ := os.Stat(matches[i])
		sj, _ := os.Stat(matches[j])
		if si == nil || sj == nil {
			return matches[i] < matches[j]
		}
		return si.ModTime().Before(sj.ModTime())
	})
	return matches
}

// ringSplit 把「断网缓存总大小」拆成 tshark 的环形参数：单文件固定 64MB，文件数由总量决定。
// 单文件不能太大——回传是「按文件合并」，文件多大分片就多大，跟中心的 32MB 阈值对不上。
func ringSplit(totalMB int) (fileKB, files int) {
	const capMB = 64
	if totalMB <= capMB {
		if totalMB <= 0 {
			totalMB = capMB
		}
		return totalMB * 1024, 2
	}
	files = totalMB / capMB
	if files > 500 {
		files = 500
	}
	return capMB * 1024, files
}

func runLive(ctx context.Context, iface string, gen int64) {
	if err := os.MkdirAll(ringDir, 0o755); err != nil {
		sendSessStatus(gen, "error|创建缓冲目录失败: "+err.Error())
		return
	}
	// 新会话清掉上一轮分片（只删本工具自己生成的 live_*.pcap）
	for _, f := range ringFilesList() {
		os.Remove(f)
	}
	shardMu.Lock()
	shards, shardCur, shardLast, shardChk = nil, "", 0, time.Time{}
	shardMu.Unlock()
	args := append([]string{"-i", iface}, fieldArgs()...)
	// 不抓自己回传中心的那条流：探针抓的若正好是出口网卡，上传的分片会被自己再抓一遍，
	// 下一片更大、再上传、再被抓——数据指数增长（实测 1.7MB 涨到 1GB，中心一天十几 G）。
	if f := selfCaptureFilter(); f != "" {
		args = append(args, "-f", f)
	}
	// 同一 tshark 进程：stdout 出字段流给界面，-w 环形落盘（-F pcap 便于分片合并）
	fileKB, files := ringSplit(ringMB)
	args = append(args, "-w", filepath.Join(ringDir, "live.pcap"), "-F", "pcap",
		"-b", fmt.Sprintf("filesize:%d", fileKB),
		"-b", fmt.Sprintf("files:%d", files))
	// tshark 被结束、驱动异常、USB 网卡掉线时不该就此停手：按退避自动重起。
	backoff, attempts := liveBackoffMin, 0
	for {
		begin := time.Now()
		cmd, msg := runTsharkOnce(ctx, args, gen)
		ran := time.Since(begin)
		if ctx.Err() != nil { // 中心要求停，或换网卡：正常收尾
			sendSessStatus(gen, "stopped|")
			return
		}
		// tshark 被外部强杀时它的 dumpcap 会残留并占着缓冲文件，重起前先收掉整组
		if cmd != nil {
			killTree(cmd)
		}
		// 新 tshark 会重写 live.pcap：先把还没推走的数据传给中心，否则这一段就没了。
		// 分片粒度改成 5 分钟后，这个窗口比原来大，必须补上。
		uploadMu.Lock()
		up := lastUploaded
		uploadMu.Unlock()
		if err := probeUploadShard(up, 30*time.Second); err != nil {
			log.Println("重启抓包前回传缓冲失败:", err)
		}
		if ran >= liveFastFail { // 跑够久再挂，算偶发，重新计数
			backoff, attempts = liveBackoffMin, 0
		} else if attempts++; attempts >= liveFastLimit {
			sendSessStatus(gen, "error|tshark 连续 "+strconv.Itoa(attempts)+" 次起不来: "+msg)
			return
		}
		log.Printf("tshark 退出（%s），%v 后重启", msg, backoff)
		sendSessStatus(gen, fmt.Sprintf("starting|tshark 退出（%s），%v 后自动重启（第 %d 次）", msg, backoff, attempts))
		select {
		case <-ctx.Done():
			sendSessStatus(gen, "stopped|")
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > liveBackoffMax {
			backoff = liveBackoffMax
		}
	}
}

const (
	liveBackoffMin = 2 * time.Second
	liveBackoffMax = 30 * time.Second
	liveFastFail   = 10 * time.Second // 起来不到这么久就退出，算一次失败
	liveFastLimit  = 5                // 连续失败这么多次就不再重试
)

// runTsharkOnce 起一次 tshark，把字段流喂给界面和分片跟踪，等它退出。
// Wait 放到单独协程里与读管道并行：tshark 被外部强杀时 dumpcap 还攥着输出管道，
// 光等读循环会永远等不到结尾；Wait 到点关掉读端，这里就能返回。
func runTsharkOnce(ctx context.Context, args []string, gen int64) (*exec.Cmd, string) {
	cmd := newCmd(ctx, tsharkPath, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err.Error()
	}
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return nil, "启动 tshark 失败: " + err.Error()
	}
	_, files := ringSplit(ringMB)
	sendSessStatus(gen, fmt.Sprintf("running|live 环形缓冲 %dMB（%d 个文件，每个 64MB）", ringMB, files))
	scanDone := make(chan struct{})
	go func() {
		scanLines(bufio.NewScanner(stdout), func(line string) {
			hub.Send("pkt", line)
			trackShard(line)
		})
		close(scanDone)
	}()
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	var werr error
	select {
	case werr = <-waitCh:
		<-scanDone
	case <-scanDone:
		werr = <-waitCh
	}
	if ctx.Err() != nil {
		return cmd, ""
	}
	if msg := tsharkMsg(errBuf.String()); msg != "" {
		return cmd, msg
	}
	if werr != nil {
		return cmd, werr.Error()
	}
	return cmd, "tshark 自行退出"
}

// tsharkMsg 从 tshark 的 stderr 里挑出真正有用的行。Linux 下 tshark 每次启动都会打印
// 「Running as user "root" ... could be dangerous.」和「Capturing on 'eth0'」，这两句不是错误，
// 混进状态里会让中心显示成「抓包出错」，反把真正的原因盖掉。
func tsharkMsg(stderr string) string {
	var keep []string
	for _, ln := range strings.Split(stderr, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "Running as user ") || strings.HasPrefix(t, "Capturing on ") {
			continue
		}
		keep = append(keep, t)
	}
	msg := strings.Join(keep, " | ")
	if len(msg) > 400 {
		msg = msg[len(msg)-400:]
	}
	return msg
}

// ---------- 分片时间跟踪：供缓冲覆盖范围显示与增量快照 ----------

type shardInfo struct {
	name  string
	first float64
	last  float64
}

var (
	shardMu   sync.Mutex
	shards    []shardInfo
	shardCur  string
	shardLast float64
	shardChk  time.Time
)

func trackShard(line string) {
	e, _ := strconv.ParseFloat(strings.SplitN(line, "\t", 2)[0], 64)
	shardMu.Lock()
	defer shardMu.Unlock()
	if time.Since(shardChk) > time.Second {
		shardChk = time.Now()
		files := ringFilesList()
		if len(files) > 0 {
			cur := filepath.Base(files[len(files)-1])
			if cur != shardCur {
				if shardCur != "" && len(shards) > 0 {
					shards[len(shards)-1].last = shardLast
				}
				shardCur = cur
				shards = append(shards, shardInfo{name: cur, first: e})
				if len(shards) > ringFiles+2 {
					shards = shards[len(shards)-ringFiles-2:]
				}
			}
		}
	}
	if len(shards) > 0 {
		shards[len(shards)-1].last = e
		shardLast = e
	}
}

func shardTrackMap() map[string]shardInfo {
	shardMu.Lock()
	defer shardMu.Unlock()
	m := map[string]shardInfo{}
	for _, s := range shards {
		m[s.name] = s
	}
	return m
}

func runReplay(ctx context.Context, file string, speed float64) {
	if speed <= 0 {
		speed = 60
	}
	if strings.TrimSpace(file) == "" {
		hub.Send("status", "error|回放模式需要先填写 pcap 文件路径")
		return
	}
	if st, err := os.Stat(file); err != nil || st.IsDir() {
		hub.Send("status", "error|文件不存在或不是文件: "+file)
		return
	}
	args := append([]string{"-r", file}, fieldArgs()...)
	cmd := newCmd(ctx, tsharkPath, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		hub.Send("status", "error|"+err.Error())
		return
	}
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		hub.Send("status", "error|启动 tshark 失败: "+err.Error())
		return
	}
	// 流式回放：读一行发一行，按 epoch 差 pacing。
	// 不整文件缓冲进内存——几 GB 的 pcap 回放内存也恒定。
	var base float64
	var start time.Time
	n := 0
	scanLines(bufio.NewScanner(stdout), func(line string) {
		if ctx.Err() != nil {
			return
		}
		t, _ := strconv.ParseFloat(strings.SplitN(line, "\t", 2)[0], 64)
		if n == 0 {
			base = t
			start = time.Now()
			hub.Send("status", fmt.Sprintf("running|replay x%g", speed))
		}
		n++
		wait := time.Duration((t - base) / speed * float64(time.Second))
		if d := time.Until(start.Add(wait)); d > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(d):
			}
		}
		hub.Send("pkt", line)
	})
	err = cmd.Wait()
	if ctx.Err() != nil {
		hub.Send("status", "stopped|")
		return
	}
	if n == 0 {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if msg == "" {
			msg = "pcap 中没有包"
		}
		if len(msg) > 400 {
			msg = msg[len(msg)-400:]
		}
		hub.Send("status", "error|读取 pcap 失败 ["+filepath.Base(file)+"]: "+msg)
		return
	}
	hub.Send("status", "done|回放完成")
}

// ---------- 包详情：按时间戳回读磁盘，现读现解析，内存零驻留 ----------

func packetDetail(epoch float64) ([]byte, error) {
	sessMu.Lock()
	mode, file := sessMode, sessFile
	sessMu.Unlock()
	var candidates []string
	if mode == "file" && file != "" {
		candidates = []string{file}
	} else {
		candidates = ringFilesList()
		//  newest first
		for i, j := 0, len(candidates)-1; i < j; i, j = i+1, j-1 {
			candidates[i], candidates[j] = candidates[j], candidates[i]
		}
	}
	lo, hi := epoch-0.0005, epoch+0.0005
	filter := fmt.Sprintf("frame.time_epoch>=%.6f && frame.time_epoch<=%.6f", lo, hi)
	for _, f := range candidates {
		// 注意不能用 -c 1：它限制的是"读入包数"而非"匹配包数"，
		// 会导致只扫第一包、点任何后续行都查不到。全滤扫描只输出匹配项。
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := newCmd(ctx, tsharkPath, "-r", f, "-Y", filter, "-T", "json", "-x")
		out, err := cmd.Output()
		cancel()
		if err != nil {
			continue
		}
		if len(out) > 8*1024*1024 {
			out = out[:8*1024*1024]
		}
		var arr []json.RawMessage
		if json.Unmarshal(out, &arr) == nil && len(arr) > 0 {
			return arr[0], nil
		}
	}
	return nil, fmt.Errorf("未在缓冲中找到该包（可能已被滚动覆盖）")
}

// ---------- 快照：合并环形分片为单个 pcap（流式拷贝，不整读内存） ----------
// since>0 时只合并 last epoch >= since 的分片（微批检测增量窗口）。
// 合并前校验 pcap magic/字节序/链路类型/snaplen，不一致的分片跳过防坏包。

func snapshot(since float64) (map[string]any, error) {
	sessMu.Lock()
	mode, file := sessMode, sessFile
	sessMu.Unlock()
	if mode == "file" && file != "" {
		return map[string]any{"path": file}, nil
	}
	files := ringFilesList()
	if since > 0 {
		track := shardTrackMap()
		var sel []string
		for _, f := range files {
			s, ok := track[filepath.Base(f)]
			if !ok || s.last == 0 || s.last >= since {
				sel = append(sel, f)
			}
		}
		files = sel
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("环形缓冲为空或无新增数据，先开始抓包")
	}
	outPath := filepath.Join(ringDir, fmt.Sprintf("snapshot_%s.pcap", time.Now().Format("20060102_150405")))
	out, err := os.Create(outPath)
	if err != nil {
		return nil, err
	}
	defer out.Close()
	var magic, link, snap uint32
	skipped, written := 0, 0
	for _, f := range files {
		in, err := os.Open(f)
		if err != nil {
			skipped++
			continue
		}
		hdr := make([]byte, 24)
		if _, err := io.ReadFull(in, hdr); err != nil {
			in.Close()
			skipped++
			continue
		}
		order := binary.ByteOrder(binary.LittleEndian)
		m := binary.LittleEndian.Uint32(hdr[0:4])
		if m == 0xd4c3b2a1 || m == 0x4d3cb2a1 {
			order = binary.BigEndian
			m = order.Uint32(hdr[0:4])
		}
		if m != 0xa1b2c3d4 && m != 0xa1b23c4d {
			in.Close()
			skipped++
			continue
		}
		lt, sl := order.Uint32(hdr[20:24]), order.Uint32(hdr[16:20])
		if written == 0 {
			magic, link, snap = m, lt, sl
			out.Write(hdr)
		} else if m != magic || lt != link || sl != snap {
			in.Close()
			skipped++
			continue
		}
		io.Copy(out, in) // in 已读过 24 字节全局头，后续分片自然跳过
		in.Close()
		written++
	}
	if written == 0 {
		os.Remove(outPath)
		return nil, fmt.Errorf("无可用分片（格式校验全部失败）")
	}
	return map[string]any{"path": outPath, "skipped": skipped}, nil
}

// ---------- HTTP ----------

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "*")
		if r.Method == "OPTIONS" {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func main() {
	addr := flag.String("addr", "127.0.0.1:7830", "监听地址")
	ts := flag.String("tshark", "", "tshark 路径（默认自动查找）")
	file := flag.String("file", "", "回放模式默认 pcap 路径")
	open := flag.Bool("open", true, "启动后自动打开浏览器")
	forceLocal := flag.Bool("local", false, "强制本机模式（忽略 probe.json，中心拉起的采集端用）")
	flag.StringVar(&ringDir, "ringdir", "ring", "环形缓冲目录")
	flag.IntVar(&ringMB, "ringmb", 100, "单个缓冲分片大小 MB")
	flag.IntVar(&ringFiles, "ringfiles", 10, "缓冲分片数量上限")
	flag.Parse()
	defaultFile = *file
	tsharkPath = findTshark(*ts)
	if tsharkPath == "" {
		log.Println("警告: 未找到 tshark")
	}
	if ringMB < 1 {
		ringMB = 1
	}
	if ringFiles < 2 {
		ringFiles = 2
	}

	// 探针远程模式：probe.json 存在即启用，同一 exe 双角色
	if !*forceLocal {
		probeConf = loadProbeCfg()
	}
	if probeConf != nil {
		*open = false
		probeMain()
	}

	sub, _ := fs.Sub(webFS, ".")
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(sub)))

	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		sessMu.Lock()
		mode, file := sessMode, sessFile
		sessMu.Unlock()
		writeJSON(w, map[string]any{"tshark": tsharkPath, "defaultFile": defaultFile,
			"ringMB": ringMB, "ringFiles": ringFiles, "sessMode": mode, "sessFile": file})
	})

	mux.HandleFunc("/api/interfaces", func(w http.ResponseWriter, r *http.Request) {
		if tsharkPath == "" {
			writeJSON(w, map[string]any{"error": "未找到 tshark"})
			return
		}
		out, err := newCmd(context.Background(), tsharkPath, "-D").Output()
		if err != nil {
			writeJSON(w, map[string]any{"error": err.Error()})
			return
		}
		re := regexp.MustCompile(`^(\d+)\.\s+(.*)$`)
		var list []map[string]string
		for _, line := range strings.Split(string(out), "\n") {
			if m := re.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				list = append(list, map[string]string{"id": m[1], "name": m[2]})
			}
		}
		writeJSON(w, map[string]any{"interfaces": list})
	})

	mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		speed, _ := strconv.ParseFloat(q.Get("speed"), 64)
		startSession(q.Get("mode"), q.Get("iface"), q.Get("file"), speed)
		writeJSON(w, map[string]string{"ok": "1"})
	})

	mux.HandleFunc("/api/stop", func(w http.ResponseWriter, r *http.Request) {
		stopSession()
		writeJSON(w, map[string]string{"ok": "1"})
	})

	mux.HandleFunc("/api/detail", func(w http.ResponseWriter, r *http.Request) {
		t, _ := strconv.ParseFloat(r.URL.Query().Get("t"), 64)
		if t <= 0 {
			writeJSON(w, map[string]string{"error": "缺少时间戳"})
			return
		}
		raw, err := packetDetail(t)
		if err != nil {
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Write(raw)
	})

	mux.HandleFunc("/api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseFloat(r.URL.Query().Get("since"), 64)
		res, err := snapshot(since)
		if err != nil {
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, res)
	})

	mux.HandleFunc("/api/ring", func(w http.ResponseWriter, r *http.Request) {
		track := shardTrackMap()
		var files []map[string]any
		var total int64
		var coverFirst, coverLast float64
		for _, f := range ringFilesList() {
			st, err := os.Stat(f)
			if err != nil {
				continue
			}
			item := map[string]any{"name": filepath.Base(f), "size": st.Size()}
			if s, ok := track[filepath.Base(f)]; ok {
				item["first"], item["last"] = s.first, s.last
				if coverFirst == 0 || s.first < coverFirst {
					coverFirst = s.first
				}
				if s.last > coverLast {
					coverLast = s.last
				}
			}
			files = append(files, item)
			total += st.Size()
		}
		writeJSON(w, map[string]any{"files": files, "total": total,
			"capMB": ringMB * ringFiles, "coverFirst": coverFirst, "coverLast": coverLast})
	})

	mux.HandleFunc("/api/stream", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "stream unsupported", 500)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		ch := hub.Add()
		defer hub.Remove(ch)
		fmt.Fprint(w, ": connected\n\n")
		flusher.Flush()
		// 断线补帧：EventSource 重连自动带 Last-Event-ID，补发留存缺口；
		// 补发期间 live 通道里 id 不大于补发上限的消息跳过，避免重复。
		var catchupMax int64
		if lid := r.Header.Get("Last-Event-ID"); lid != "" {
			if n, err := strconv.ParseInt(lid, 10, 64); err == nil {
				var msgs []string
				msgs, catchupMax = hub.Catchup(n)
				for _, m := range msgs {
					fmt.Fprint(w, m)
				}
				flusher.Flush()
			}
		}
		ctx := r.Context()
		for {
			select {
			case <-ctx.Done():
				return
			case msg := <-ch:
				if catchupMax > 0 && msgID(msg) <= catchupMax {
					continue
				}
				fmt.Fprint(w, msg)
				flusher.Flush()
			}
		}
	})

	url := "http://" + *addr
	log.Println("tshark-live 监听", url, " tshark:", tsharkPath, " ring:", ringDir)
	if *open {
		openBrowser(url)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil && probeConf != nil {
		// 探针模式本机诊断端口被占（如同机中心 sidecar）时顺延，不影响外联通道
		host, ps, _ := net.SplitHostPort(*addr)
		port, _ := strconv.Atoi(ps)
		for i := 1; i <= 20 && err != nil; i++ {
			ln, err = net.Listen("tcp", fmt.Sprintf("%s:%d", host, port+i))
		}
	}
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.Serve(ln, cors(mux)))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}
