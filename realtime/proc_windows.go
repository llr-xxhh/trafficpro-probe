//go:build windows

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// newCmd 统一隐藏子进程控制台窗口（tshark/dumpcap 均为控制台子系统，
// 不加 CREATE_NO_WINDOW 每次起停都会闪黑窗）。
func newCmd(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
		HideWindow:    true,
	}
	cmd.WaitDelay = 3 * time.Second // tshark 退出后孙进程还占着输出管道时不无限等
	return cmd
}

// killTree 用 taskkill /T 收掉 tshark 及其拉起的 dumpcap。
func killTree(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	k := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
	k.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000, HideWindow: true}
	k.Run()
}

func findTshark(override string) string {
	if override != "" {
		return override
	}
	// 优先随包 lib（exe 同目录或项目根），保证换机/无系统 Wireshark 可运行
	if exe, err := os.Executable(); err == nil {
		for _, base := range []string{filepath.Dir(exe), filepath.Dir(filepath.Dir(exe))} {
			p := filepath.Join(base, "lib", "tshark.exe")
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	if p, err := exec.LookPath("tshark"); err == nil {
		return p
	}
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if dir := os.Getenv(env); dir != "" {
			p := filepath.Join(dir, "Wireshark", "tshark.exe")
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return ""
}

func openBrowser(url string) {
	exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}
