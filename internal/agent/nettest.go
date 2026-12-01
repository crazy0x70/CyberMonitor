package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"cyber_monitor/internal/cmdutil"
	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/netguard"
)

const (
	defaultTCPPort           = 80
	icmpTimeout              = 8 * time.Second
	tcpTimeout               = 3 * time.Second
	publicProbeLookupTimeout = 2 * time.Second
	pingSampleCount          = 3
	maxNetTestWorkers        = 16
)

// 轮次总预算：每候选预算 = min(名义单候选预算, 轮剩余)，多候选全败时整轮时长
// 仍有上界（服务端 12s 判离线契约内；TCP 6s = 两个完整 3s 切片）。设为 var 便于测试注入。
var (
	tcpRoundTimeout  = 6 * time.Second
	icmpRoundTimeout = 10 * time.Second
)

var (
	pingLossRegex             = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)%\s*(?:packet\s+)?loss`)
	pingTxRxRegex             = regexp.MustCompile(`(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received`)
	pingWindowsCountRegex     = regexp.MustCompile(`(?is)sent\s*=\s*(\d+).*received\s*=\s*(\d+)`)
	pingChineseCountRegex     = regexp.MustCompile(`(?is)已发送\s*=\s*(\d+).*已接收\s*=\s*(\d+)`)
	pingWindowsAverageRegex   = regexp.MustCompile(`(?i)(?:Average|平均)\s*=\s*(\d+(?:\.\d+)?)\s*ms`)
	pingWindowsReplyTimeRegex = regexp.MustCompile(`(?i)([=<])\s*(\d+(?:\.\d+)?)\s*ms`)
	pingUnixAverageRegex      = regexp.MustCompile(`=\s*(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)`)
	pingReplyTimeRegex        = regexp.MustCompile(`(?i)\btime[=<]\s*(\d+(?:\.\d+)?)\s*ms\b`)
	pingCountRegexes          = []*regexp.Regexp{pingTxRxRegex, pingWindowsCountRegex, pingChineseCountRegex}
)

func ParseNetTests(raw string) []metrics.NetworkTestConfig {
	items := strings.Split(raw, ",")
	results := make([]metrics.NetworkTestConfig, 0, len(items))
	for _, item := range items {
		config, ok := parseNetTestItem(item)
		if ok {
			results = append(results, config)
		}
	}
	return results
}

func parseNetTestItem(item string) (metrics.NetworkTestConfig, bool) {
	target := strings.TrimSpace(item)
	if target == "" {
		return metrics.NetworkTestConfig{}, false
	}

	name, target := splitNamedTarget(target)
	if name == "" {
		if idx := strings.IndexAny(target, " \t"); idx > 0 {
			name = strings.TrimSpace(target[:idx])
			target = strings.TrimSpace(target[idx+1:])
		}
	}
	kind, target := splitNetTestType(target)
	host, port := splitHostPort(target)
	if host == "" {
		log.Printf("忽略无法解析的网络测试目标 %q: host 为空（IPv6 请使用方括号，如 tcp:[::1]:443）", item)
		return metrics.NetworkTestConfig{}, false
	}
	if err := validateProbeHost(host); err != nil {
		log.Printf("忽略无法解析的网络测试目标 %q: %v", item, err)
		return metrics.NetworkTestConfig{}, false
	}

	kind, port = normalizeNetTestTarget(kind, port)
	if name == "" {
		name = host
	}

	return metrics.NetworkTestConfig{
		Name: name,
		Type: kind,
		Host: host,
		Port: port,
	}, true
}

func splitNamedTarget(value string) (string, string) {
	name, target, ok := strings.Cut(value, "@")
	if !ok {
		return "", value
	}
	return strings.TrimSpace(name), strings.TrimSpace(target)
}

func splitNetTestType(value string) (string, string) {
	kind, target, ok := cutNetTestTypePrefix(value)
	if !ok {
		return "", value
	}
	return kind, target
}

func normalizeNetTestTarget(kind string, port int) (string, int) {
	if kind == "" {
		if port > 0 {
			kind = "tcp"
		} else {
			kind = "icmp"
		}
	}
	if kind == "icmp" {
		return kind, 0
	}
	if port == 0 {
		port = defaultTCPPort
	}
	return kind, port
}

func cutNetTestTypePrefix(value string) (kind, target string, ok bool) {
	prefix, rest, found := strings.Cut(strings.TrimSpace(value), ":")
	if !found {
		return "", "", false
	}
	switch strings.ToLower(strings.TrimSpace(prefix)) {
	case "icmp", "tcp":
		return strings.ToLower(strings.TrimSpace(prefix)), strings.TrimSpace(rest), true
	default:
		return "", "", false
	}
}

func RunNetworkTests(ctx context.Context, configs []metrics.NetworkTestConfig) []metrics.NetworkTestResult {
	if len(configs) == 0 {
		return nil
	}
	results := make([]metrics.NetworkTestResult, len(configs))
	type indexedResult struct {
		index  int
		result metrics.NetworkTestResult
	}
	out := make(chan indexedResult, len(configs))
	workers := maxNetTestWorkers
	if len(configs) < workers {
		workers = len(configs)
	}
	sem := make(chan struct{}, workers)

	for i, cfg := range configs {
		if ctx != nil && ctx.Err() != nil {
			status := "error"
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				status = "timeout"
			}
			out <- indexedResult{
				index: i,
				result: metrics.NetworkTestResult{
					Name:       cfg.Name,
					Type:       cfg.Type,
					Host:       cfg.Host,
					Port:       cfg.Port,
					PacketLoss: 100,
					Status:     status,
					Error:      ctx.Err().Error(),
					CheckedAt:  time.Now().Unix(),
				},
			}
			continue
		}
		sem <- struct{}{}
		go func(index int, config metrics.NetworkTestConfig) {
			defer func() { <-sem }()
			result := metrics.NetworkTestResult{
				Name:   config.Name,
				Type:   config.Type,
				Host:   config.Host,
				Port:   config.Port,
				Status: "error",
			}
			// recover 必须在 deferred 函数内才生效；投递统一放在 defer 里，
			// panic 与正常路径都恰好投递一次。
			defer func() {
				if rec := recover(); rec != nil {
					log.Printf("网络测试 %s panic 已恢复: %v", config.Name, rec)
					result = metrics.NetworkTestResult{
						Name:       config.Name,
						Type:       config.Type,
						Host:       config.Host,
						Port:       config.Port,
						PacketLoss: 100,
						Status:     "error",
						Error:      fmt.Sprintf("panic: %v", rec),
						CheckedAt:  time.Now().Unix(),
					}
				}
				out <- indexedResult{index: index, result: result}
			}()
			result = runSingleNetworkTest(ctx, config, time.Now, testTCP, pingHost)
		}(i, cfg)
	}

	for range configs {
		indexed := <-out
		results[indexed.index] = indexed.result
	}
	return results
}

func runSingleNetworkTest(
	ctx context.Context,
	config metrics.NetworkTestConfig,
	now func() time.Time,
	tcpProbe func(context.Context, string, int) (*float64, string, string),
	icmpProbe func(context.Context, string) (*float64, float64, string, string),
) metrics.NetworkTestResult {
	result := metrics.NetworkTestResult{
		Name:   config.Name,
		Type:   config.Type,
		Host:   config.Host,
		Port:   config.Port,
		Status: "error",
	}

	kind := strings.ToLower(strings.TrimSpace(config.Type))
	if kind == "" {
		if config.Port > 0 {
			kind = "tcp"
		} else {
			kind = "icmp"
		}
	}
	port := config.Port
	if kind == "tcp" {
		if port == 0 {
			port = defaultTCPPort
		}
		if port < 1 || port > 65535 {
			result.Type = kind
			result.Port = port
			result.Error = fmt.Sprintf("TCP 端口无效: %d", port)
			result.PacketLoss = 100
			result.CheckedAt = now().Unix()
			return result
		}
	} else if kind == "icmp" {
		port = 0
	} else {
		result.Type = kind
		result.Error = fmt.Sprintf("不支持的网络测试类型: %s", kind)
		result.PacketLoss = 100
		result.CheckedAt = now().Unix()
		return result
	}
	result.Type = kind
	result.Port = port

	probeHosts, err := resolveNetworkTestProbeHost(ctx, config)
	if err != nil {
		result.Error = err.Error()
		result.PacketLoss = 100
		result.CheckedAt = now().Unix()
		return result
	}

	switch kind {
	case "tcp":
		latency, status, errText := probeTCPCandidates(ctx, probeHosts, port, tcpProbe)
		result.LatencyMs = latency
		result.Status = status
		if status == "ok" {
			result.PacketLoss = 0
		} else {
			result.PacketLoss = 100
		}
		result.Error = errText
	default:
		latency, loss, status, errText := probeICMPCandidates(ctx, probeHosts, icmpProbe)
		result.LatencyMs = latency
		result.PacketLoss = loss
		result.Status = status
		result.Error = errText
	}

	result.CheckedAt = now().Unix()
	return result
}

func resolveNetworkTestProbeHost(ctx context.Context, config metrics.NetworkTestConfig) ([]string, error) {
	if config.PublicOnly {
		return resolvePublicProbeHost(ctx, config.Host)
	}
	host := strings.TrimSpace(config.Host)
	if err := validateProbeHost(host); err != nil {
		return nil, err
	}
	return []string{host}, nil
}

// var 仅为允许测试注入 panic/故障探测函数。
var testTCP = func(ctx context.Context, host string, port int) (*float64, string, string) {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	conn, err := (&net.Dialer{Timeout: tcpTimeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, "timeout", err.Error()
		}
		return nil, "error", err.Error()
	}
	_ = conn.Close()
	latency := float64(time.Since(start).Nanoseconds()) / 1e6
	return &latency, "ok", ""
}

var pingPathOnce = sync.OnceValue(func() string {
	path, err := exec.LookPath("ping")
	if err != nil {
		return ""
	}
	return path
})

var ping6PathOnce = sync.OnceValue(func() string {
	if path, err := exec.LookPath("ping6"); err == nil && path != "" {
		return path
	}
	if _, err := os.Stat("/sbin/ping6"); err == nil {
		return "/sbin/ping6"
	}
	return ""
})

// var 仅为允许测试注入 panic/故障探测函数。
var pingHost = func(ctx context.Context, host string) (*float64, float64, string, string) {
	if err := validateProbeHost(host); err != nil {
		return nil, 100, "error", err.Error()
	}

	ctx, cancel := context.WithTimeout(ctx, icmpTimeout)
	defer cancel()

	pingPath := pingPathOnce()
	if pingPath == "" {
		return nil, 100, "error", "ping 命令不可用"
	}

	cmd := newPingCommand(ctx, pingPath, host)

	output, err := cmd.CombinedOutput()
	if err != nil && len(output) == 0 {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, 100, "timeout", ctx.Err().Error()
		}
		return nil, 100, "error", err.Error()
	}

	latency, loss, status, parseErr := parsePingOutput(string(output))
	if parseErr == "" && err != nil {
		parseErr = err.Error()
	}
	if err != nil && (loss == 0 || latency == nil) {
		loss = 100
	}
	if err != nil && status == "ok" {
		status = "error"
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && status != "ok" {
		status = "timeout"
		loss = 100
		if parseErr == "" {
			parseErr = ctx.Err().Error()
		}
	}
	if loss >= 100 || status != "ok" {
		latency = nil
	}

	return latency, loss, status, parseErr
}

// candidateBudget 返回当前候选的预算：名义单候选预算与轮剩余时间的较小者
// （≤0 时 WithTimeout 立即过期，即轮预算耗尽后剩余候选快速失败）。
func candidateBudget(ctx context.Context, nominal time.Duration) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < nominal {
			return remaining
		}
	}
	return nominal
}

func probeICMPCandidates(ctx context.Context, hosts []string, probe func(context.Context, string) (*float64, float64, string, string)) (*float64, float64, string, string) {
	ctx, cancelRound := context.WithTimeout(ctx, icmpRoundTimeout)
	defer cancelRound()
	var latency *float64
	var loss float64
	var status, errText string
	probed := false
	for _, host := range hosts {
		if ctx.Err() != nil {
			if !probed {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return nil, 100, "timeout", ctx.Err().Error()
				}
				return nil, 100, "error", ctx.Err().Error()
			}
			break
		}
		budget := candidateBudget(ctx, icmpTimeout)
		if budget <= 0 {
			if !probed {
				return nil, 100, "timeout", context.DeadlineExceeded.Error()
			}
			break
		}
		// 每候选切片 = min(名义预算, 轮剩余)：v4 耗尽超时后 v6 仍有剩余可用，且整轮有上界。
		probeCtx, cancelProbe := context.WithTimeout(ctx, budget)
		latency, loss, status, errText = probe(probeCtx, host)
		cancelProbe()
		probed = true
		if status == "ok" {
			return latency, loss, status, ""
		}
	}
	return latency, loss, status, errText
}

func probeTCPCandidates(ctx context.Context, hosts []string, port int, probe func(context.Context, string, int) (*float64, string, string)) (*float64, string, string) {
	ctx, cancelRound := context.WithTimeout(ctx, tcpRoundTimeout)
	defer cancelRound()
	var latency *float64
	var status, errText string
	var failures []string
	for _, host := range hosts {
		if ctx.Err() != nil {
			if len(failures) == 0 {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return nil, "timeout", ctx.Err().Error()
				}
				return nil, "error", ctx.Err().Error()
			}
			break
		}
		budget := candidateBudget(ctx, tcpTimeout)
		if budget <= 0 {
			if len(failures) == 0 {
				return nil, "timeout", context.DeadlineExceeded.Error()
			}
			break
		}
		// 每候选切片 = min(名义预算, 轮剩余)：v4 耗尽超时后 v6 仍有剩余可用，且整轮有上界。
		probeCtx, cancelProbe := context.WithTimeout(ctx, budget)
		latency, status, errText = probe(probeCtx, host, port)
		cancelProbe()
		if status == "ok" {
			return latency, status, ""
		}
		failures = append(failures, host+": "+errText)
	}
	if len(failures) > 1 {
		shown := failures
		if len(shown) > 3 {
			shown = shown[:3]
		}
		aggregated := strings.Join(shown, "; ")
		if len(failures) > len(shown) {
			aggregated += fmt.Sprintf("（另有 %d 个地址失败）", len(failures)-len(shown))
		}
		return latency, status, aggregated
	}
	return latency, status, errText
}

func validateProbeHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("host 不能为空")
	}
	if len(host) > 253 {
		return errors.New("host 超长（>253 字节）")
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	for _, label := range strings.Split(host, ".") {
		if !isValidDNSLabel(label) {
			return errors.New("host 格式无效")
		}
	}
	return nil
}

type probeLookupFunc func(context.Context, string) ([]net.IP, error)

const maxProbeCandidates = 4

func resolvePublicProbeHost(ctx context.Context, host string) ([]string, error) {
	return resolvePublicProbeHostWithResolver(ctx, host, lookupProbeHostIPs)
}

func resolvePublicProbeHostWithResolver(ctx context.Context, host string, lookup probeLookupFunc) ([]string, error) {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		if err := validatePublicProbeIP(ip); err != nil {
			return nil, err
		}
		return []string{canonicalProbeIP(ip)}, nil
	}
	name := normalizeProbeHostname(host)
	if ip := net.ParseIP(name); ip != nil {
		if err := validatePublicProbeIP(ip); err != nil {
			return nil, err
		}
		return []string{canonicalProbeIP(ip)}, nil
	}
	if err := validateProbeHost(name); err != nil {
		return nil, err
	}
	if name == "localhost" || strings.HasSuffix(name, ".localhost") || !strings.Contains(name, ".") {
		return nil, errors.New("远程网络测试不允许使用本地或内网主机名")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if lookup == nil {
		lookup = lookupProbeHostIPs
	}
	lookupCtx, cancel := context.WithTimeout(ctx, publicProbeLookupTimeout)
	defer cancel()
	ips, err := lookup(lookupCtx, name)
	if err != nil {
		return nil, fmt.Errorf("解析远程网络测试主机失败: %w", err)
	}
	if len(ips) == 0 {
		return nil, errors.New("解析远程网络测试主机失败: empty address set")
	}
	seen := make(map[string]struct{}, len(ips))
	resolved := make([]string, 0, min(len(ips), maxProbeCandidates))
	for _, ip := range ips {
		if err := validatePublicProbeIP(ip); err != nil {
			return nil, err
		}
		literal := canonicalProbeIP(ip)
		if _, dup := seen[literal]; dup {
			continue
		}
		seen[literal] = struct{}{}
		if len(resolved) < maxProbeCandidates {
			resolved = append(resolved, literal)
		}
	}
	return resolved, nil
}

var lookupProbeHostIPs probeLookupFunc = defaultLookupProbeHostIPs

func defaultLookupProbeHostIPs(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		if addr.IP != nil {
			ips = append(ips, addr.IP)
		}
	}
	return ips, nil
}

func validatePublicProbeIP(ip net.IP) error {
	if !netguard.IsAllowedPublicIP(ip) {
		return errors.New("远程网络测试不允许使用本地或内网地址")
	}
	return nil
}

func canonicalProbeIP(ip net.IP) string {
	addr, ok := netguard.AddrFromIP(ip)
	if !ok {
		return strings.TrimSpace(ip.String())
	}
	return addr.String()
}

func normalizeProbeHostname(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func isValidDNSLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, char := range label {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '-':
		default:
			return false
		}
	}
	return true
}

func newPingCommand(ctx context.Context, pingPath string, host string) *exec.Cmd {
	return newPingCommandForOS(ctx, runtime.GOOS, pingPath, ping6PathOnce(), host)
}

func newPingCommandForOS(ctx context.Context, goos, pingPath, ping6Path, host string) *exec.Cmd {
	count := strconv.Itoa(pingSampleCount)
	isIPv6 := strings.Contains(host, ":")
	var cmd *exec.Cmd
	switch goos {
	case "windows":
		cmd = exec.CommandContext(ctx, pingPath, "-n", count, "-w", "2000", host)
	case "darwin":
		if isIPv6 {
			p6 := strings.TrimSpace(ping6Path)
			if p6 == "" {
				p6 = "/sbin/ping6"
			}
			cmd = exec.CommandContext(ctx, p6, "-c", count, host)
		} else {
			cmd = exec.CommandContext(ctx, pingPath, "-c", count, "-W", "2000", host)
		}
	case "freebsd":
		if isIPv6 {
			cmd = exec.CommandContext(ctx, pingPath, "-6", "-c", count, host)
		} else {
			cmd = exec.CommandContext(ctx, pingPath, "-c", count, "-W", "2000", host)
		}
	default:
		cmd = exec.CommandContext(ctx, pingPath, "-c", count, "-W", "2", host)
	}
	cmdutil.HideWindow(cmd)
	return cmd
}

func parsePingOutput(output string) (*float64, float64, string, string) {
	return parsePingOutputForOS(runtime.GOOS, output)
}

func parsePingOutputForOS(goos, output string) (*float64, float64, string, string) {
	packetLoss, lossParsed := parsePacketLossForOS(goos, output)
	latency := parsePingLatencyForOS(goos, output)
	status, loss := resolvePingStatus(output, packetLoss, lossParsed, latency)
	if loss >= 100 || status != "ok" {
		latency = nil
	}
	return latency, loss, status, ""
}

func resolvePingStatus(output string, packetLoss float64, lossParsed bool, latency *float64) (string, float64) {
	// 仅在未解析到统计丢包且无延迟样本时，才从文本中的 "100%" / "timeout" 推断全超时，
	// 避免 macOS 局部丢包（输出单包 "Request timeout"）或主机名含 "timeout" 被误判为 100% 丢包。
	if !lossParsed && latency == nil {
		lower := strings.ToLower(output)
		if strings.Contains(output, "100%") || strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out") {
			packetLoss = 100
		}
	}
	switch {
	case packetLoss >= 100:
		return "timeout", 100
	case latency == nil:
		return "error", packetLoss
	default:
		return "ok", packetLoss
	}
}

func parsePacketLoss(output string) (float64, bool) {
	return parsePacketLossForOS(runtime.GOOS, output)
}

func parsePacketLossForOS(goos, output string) (float64, bool) {
	loss, ok := parsePacketLossPercent(output)
	if ok && loss != 0 {
		return loss, true
	}
	for _, pattern := range pingCountRegexes {
		if countLoss, matched := parsePacketLossCounts(output, pattern); matched {
			return countLoss, true
		}
	}
	if ok {
		return loss, true
	}
	if goos == "windows" {
		replyCount := len(extractWindowsReplyRTTs(output))
		if replyCount > 0 && replyCount <= pingSampleCount {
			return float64(pingSampleCount-replyCount) * 100 / float64(pingSampleCount), true
		}
	}
	return 0, false
}

func parsePacketLossPercent(output string) (float64, bool) {
	matches := pingLossRegex.FindStringSubmatch(output)
	if len(matches) <= 1 {
		return 0, false
	}
	loss, err := strconv.ParseFloat(matches[1], 64)
	if err != nil {
		return 0, false
	}
	return loss, true
}

func parsePacketLossCounts(output string, pattern *regexp.Regexp) (float64, bool) {
	if pattern == nil {
		return 0, false
	}
	matches := pattern.FindStringSubmatch(output)
	if len(matches) <= 2 {
		return 0, false
	}
	return packetLossFromCounts(matches[1], matches[2]), true
}

func extractWindowsReplyRTTs(output string) []float64 {
	var rtts []float64
	for _, line := range strings.Split(output, "\n") {
		matches := pingWindowsReplyTimeRegex.FindAllStringSubmatch(line, -1)
		// Summary lines contain three RTT values (Minimum/Maximum/Average); reply lines contain one.
		if len(matches) != 1 {
			continue
		}
		val, err := strconv.ParseFloat(matches[0][2], 64)
		if err != nil {
			continue
		}
		if matches[0][1] == "<" && val <= 1 {
			val = 0.5
		}
		rtts = append(rtts, val)
	}
	return rtts
}

func parsePingLatency(output string) *float64 {
	return parsePingLatencyForOS(runtime.GOOS, output)
}

func parsePingLatencyForOS(goos, output string) *float64 {
	if goos == "windows" {
		if latency := parseLatencyFromPattern(output, pingWindowsAverageRegex, 1); latency != nil {
			return latency
		}
		rtts := extractWindowsReplyRTTs(output)
		if len(rtts) == 0 {
			return nil
		}
		var sum float64
		for _, v := range rtts {
			sum += v
		}
		avg := sum / float64(len(rtts))
		return &avg
	}
	if latency := parseLatencyFromPattern(output, pingUnixAverageRegex, 2); latency != nil {
		return latency
	}
	matches := pingReplyTimeRegex.FindAllStringSubmatch(output, -1)
	if len(matches) == 0 {
		return nil
	}
	return parseLatencySubmatch(matches[len(matches)-1], 1)
}

func parseLatencyFromPattern(output string, pattern *regexp.Regexp, index int) *float64 {
	if pattern == nil {
		return nil
	}
	return parseLatencySubmatch(pattern.FindStringSubmatch(output), index)
}

func parseLatencySubmatch(matches []string, index int) *float64 {
	if len(matches) <= index {
		return nil
	}
	latency, err := strconv.ParseFloat(matches[index], 64)
	if err != nil {
		return nil
	}
	return &latency
}

func packetLossFromCounts(sentText, receivedText string) float64 {
	sent, err := strconv.Atoi(sentText)
	if err != nil || sent <= 0 {
		return 0
	}
	received, err := strconv.Atoi(receivedText)
	if err != nil {
		return 0
	}
	return float64(sent-received) / float64(sent) * 100
}

func splitHostPort(value string) (string, int) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", 0
	}

	if strings.HasPrefix(trimmed, "[") && strings.Contains(trimmed, "]") {
		if host, port, err := net.SplitHostPort(trimmed); err == nil {
			parsed, _ := strconv.Atoi(port)
			return host, parsed
		}
		return strings.Trim(trimmed, "[]"), 0
	}

	if strings.Count(trimmed, ":") > 1 {
		return trimmed, 0
	}

	lastColon := strings.LastIndex(trimmed, ":")
	if lastColon == -1 {
		return trimmed, 0
	}
	if lastColon == len(trimmed)-1 {
		return strings.TrimSuffix(trimmed, ":"), 0
	}

	portPart := trimmed[lastColon+1:]
	if port, err := strconv.Atoi(portPart); err == nil {
		return trimmed[:lastColon], port
	}

	return trimmed, 0
}
