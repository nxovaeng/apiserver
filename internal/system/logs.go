package system

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// Known service log targets.
const (
	LogSourceXray      = "xray"
	LogSourcePanel     = "panel"
	LogSourceWireguard = "wireguard"
	LogSourceNginx     = "nginx"
)

// IsValidLogSource reports whether the given log service name is supported.
func IsValidLogSource(service string) bool {
	switch service {
	case LogSourceXray, LogSourcePanel, LogSourceWireguard, LogSourceNginx:
		return true
	default:
		return false
	}
}

// GetServiceLogs retrieves the latest lines of logs for a given service.
func GetServiceLogs(service string, lines int) (string, error) {
	if lines <= 0 {
		lines = 100
	}
	if lines > 1000 {
		lines = 1000
	}

	if runtime.GOOS == "linux" {
		journalOut, err := getJournalLogs(service, lines)
		if err == nil && len(strings.TrimSpace(journalOut)) > 0 {
			return journalOut, nil
		}

		fileOut, fileErr := getFileLogs(service, lines)
		if fileErr == nil && len(strings.TrimSpace(fileOut)) > 0 {
			return fileOut, nil
		}

		if err != nil && fileErr != nil {
			return fmt.Sprintf("暂无日志输出或读取失败: [journalctl 提示: %v] [文件日志提示: %v]", err, fileErr), nil
		}
		return "暂无日志记录（服务运行正常或尚未产生新日志）", nil
	}

	fileOut, err := getFileLogs(service, lines)
	if err == nil && len(strings.TrimSpace(fileOut)) > 0 {
		return fileOut, nil
	}
	return fmt.Sprintf("非 Linux 系统仅支持本地日志文件读取。当前服务 [%s] 暂未发现本地日志文件。", service), nil
}

func getJournalLogs(service string, lines int) (string, error) {
	var unit string
	switch service {
	case LogSourceXray:
		unit = "xray"
	case LogSourcePanel:
		unit = "xray-panel-server"
	case LogSourceWireguard:
		unit = "wg-quick@wg0"
	case LogSourceNginx:
		unit = "nginx"
	default:
		unit = service
	}

	cmd := exec.Command("journalctl", "-u", unit, "-n", fmt.Sprintf("%d", lines), "--no-pager", "-o", "short-iso")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// logFileCandidates 是各服务的文件日志候选路径，读取与清理共用同一份
// 定义。WireGuard 无文件日志（回落 dmesg 内核环形缓冲，不可清）。
var logFileCandidates = map[string][]string{
	LogSourceXray: {
		"/var/log/xray/access.log",
		"/var/log/xray/error.log",
		"/usr/local/var/log/xray/error.log",
	},
	LogSourcePanel: {
		"/opt/xray-panel/logs/panel.log",
		"/var/log/xray-panel/panel.log",
		"logs/panel.log",
	},
	LogSourceNginx: {
		"/var/log/nginx/error.log",
		"/var/log/nginx/access.log",
	},
}

func getFileLogs(service string, lines int) (string, error) {
	candidates := logFileCandidates[service]
	switch service {
	case LogSourceWireguard:
		cmd := exec.Command("dmesg", "-T")
		out, err := cmd.Output()
		if err == nil {
			all := string(out)
			var wgLines []string
			for _, l := range strings.Split(all, "\n") {
				if strings.Contains(strings.ToLower(l), "wireguard") {
					wgLines = append(wgLines, l)
				}
			}
			if len(wgLines) > 0 {
				if len(wgLines) > lines {
					wgLines = wgLines[len(wgLines)-lines:]
				}
				return strings.Join(wgLines, "\n"), nil
			}
		}
	}

	for _, path := range candidates {
		if data, err := readLastLines(path, lines); err == nil && len(strings.TrimSpace(data)) > 0 {
			return data, nil
		}
	}
	return "", fmt.Errorf("no log file found for service %s", service)
}

func readLastLines(path string, count int) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > count {
		lines = lines[len(lines)-count:]
	}
	return strings.Join(lines, "\n"), nil
}

// journalVacuumTime 是 journal 清理保留窗口：只清 7 天以前的，
// 最近 7 天保留。journald 没有按 unit 删除的官方方式，vacuum 作用于
// 全部服务，故取 7 天窗口而非全清，避免误删其他服务近期日志。
const journalVacuumTime = "7d"

// ClearResult 分项报告一次日志清理实际做了什么。JournalCleared 为真时
// 已对全部 systemd journal 做 --rotate + --vacuum-time=7d（清 7 天以前、
// 保留最近 7 天），不是只有该服务。
type ClearResult struct {
	Service        string
	TruncatedFiles []string
	JournalCleared bool
	Warnings       []string
}

// journalClearFn 执行 journal 清理（全部服务、只清 7 天以前），
// 变量形式便于测试注入跳过。
var journalClearFn = func() error {
	if out, err := exec.Command("journalctl", "--rotate").CombinedOutput(); err != nil {
		return fmt.Errorf("journalctl --rotate: %v: %s", err, strings.TrimSpace(string(out)))
	}
	vacuumArg := "--vacuum-time=" + journalVacuumTime
	if out, err := exec.Command("journalctl", vacuumArg).CombinedOutput(); err != nil {
		return fmt.Errorf("journalctl %s: %v: %s", vacuumArg, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ClearServiceLogs 清理某服务的日志：候选文件日志存在则 truncate 到 0
// （保留 inode/属主/权限，写入中的进程 fd 不受影响）；Linux 上再做
// journal 清理（全部服务、只清 7 天以前），失败只记 warning 不整体报错。非 Linux 只清文件。
// WireGuard 的 dmesg 是内核环形缓冲，不清，响应 warning 注明。
func ClearServiceLogs(service string) (ClearResult, error) {
	res := ClearResult{Service: service, TruncatedFiles: []string{}, Warnings: []string{}}
	if !IsValidLogSource(service) {
		return res, fmt.Errorf("unsupported log service %q", service)
	}
	for _, path := range logFileCandidates[service] {
		info, err := os.Stat(path)
		if err != nil {
			continue // 不存在不报错
		}
		if info.IsDir() {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s 是目录，跳过", path))
			continue
		}
		if err := os.Truncate(path, 0); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("truncate %s 失败: %v", path, err))
			continue
		}
		res.TruncatedFiles = append(res.TruncatedFiles, path)
	}
	if service == LogSourceWireguard {
		res.Warnings = append(res.Warnings, "WireGuard 日志来自 dmesg 内核环形缓冲，未清理")
	}
	if runtime.GOOS == "linux" {
		if err := journalClearFn(); err != nil {
			res.Warnings = append(res.Warnings, "journal 清理（7 天以前）失败: "+err.Error())
		} else {
			res.JournalCleared = true
		}
	}
	return res, nil
}
