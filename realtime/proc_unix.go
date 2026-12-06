//go:build unix

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// newCmd Linux/macOS 版。tshark 会再拉起 dumpcap 子进程，整组放进独立进程组；
// 取消时向整组发 SIGTERM，否则 dumpcap 会残留并继续占用环形缓冲文件。
// WaitDelay 兜底：tshark 被外部强杀、dumpcap 还攥着输出管道时，3 秒后强制关管道，
// 不让读循环永远等下去。
func newCmd(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		}
		return nil
	}
	cmd.WaitDelay = 3 * time.Second
	return cmd
}

// killTree 强杀 tshark 和它拉起的 dumpcap（同一进程组）。
// tshark 被外部 kill -9 时 dumpcap 会被过继给 1 号进程残留下来，重启前必须先收掉，
// 否则新起的 tshark 打不开同一个环形缓冲文件。
func killTree(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

func fileUsable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func findTshark(override string) string {
	if override != "" {
		return override
	}
	// Linux 版不随包带 tshark：先看 PATH（apt install tshark 后在 /usr/bin），再看常见位置。
	// systemd 服务的 PATH 不含 /usr/sbin 等目录，所以固定位置也要查一遍。
	if p, err := exec.LookPath("tshark"); err == nil {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		for _, base := range []string{filepath.Dir(exe), filepath.Dir(filepath.Dir(exe))} {
			p := filepath.Join(base, "lib", "tshark")
			if fileUsable(p) {
				return p
			}
		}
	}
	for _, p := range []string{"/usr/bin/tshark", "/usr/local/bin/tshark", "/usr/sbin/tshark", "/opt/wireshark/tshark"} {
		if fileUsable(p) {
			return p
		}
	}
	return ""
}

func openBrowser(url string) {
	exec.Command("xdg-open", url).Start()
}
