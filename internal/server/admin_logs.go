package server

import (
	"bufio"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	adminLogLevelDebug   = "debug"
	adminLogLevelInfo    = "info"
	adminLogLevelWarning = "warning"
	adminLogLevelError   = "error"
	adminLogLevelSilent  = "silent"
	adminLogLevelAll     = "all"
	maxAdminLogEntries   = 1000
	defaultAdminLogLimit = 300
	maxAdminLogLimit     = 1000
)

type adminLogEntry struct {
	ID        int64  `json:"id"`
	Timestamp int64  `json:"timestamp"`
	Time      string `json:"time"`
	Level     string `json:"level"`
	Source    string `json:"source"`
	Message   string `json:"message"`
}

type adminLogBuffer struct {
	mu      sync.RWMutex
	nextID  int64
	entries []adminLogEntry
	max     int
}

type adminLogCaptureWriter struct {
	source string
}

var runtimeAdminLogs = &adminLogBuffer{max: maxAdminLogEntries}

func (w adminLogCaptureWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(string(p), "\n") {
		runtimeAdminLogs.AppendLine(w.source, line)
	}
	return len(p), nil
}

func (b *adminLogBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID = 0
	b.entries = nil
}

func (b *adminLogBuffer) AppendLine(source, raw string) {
	message, occurredAt, ok := normalizeAdminLogLine(raw)
	if !ok {
		return
	}
	b.append(adminLogEntry{
		Timestamp: occurredAt.Unix(),
		Time:      occurredAt.Format(time.RFC3339),
		Level:     inferAdminLogLevel(message),
		Source:    normalizeAdminLogSource(source),
		Message:   message,
	})
}

type sanitizingLogWriter struct {
	dst io.Writer
}

func (w sanitizingLogWriter) Write(p []byte) (int, error) {
	if w.dst == nil || len(p) == 0 {
		return len(p), nil
	}
	sanitized := sanitizeLogSecrets(string(p))
	if _, err := io.WriteString(w.dst, sanitized); err != nil {
		return 0, err
	}
	// 严格遵循 io.Writer 约定：写入成功时返回原始切片长度 len(p)，避免 io.MultiWriter
	// 因脱敏后字节长度变化误判 io.ErrShortWrite。
	return len(p), nil
}

type logSecretRule struct {
	pattern     *regexp.Regexp
	replacement string
}

var (
	logSecretRules = []logSecretRule{
		{
			pattern:     regexp.MustCompile(`(?i)(/bot)\d+:[A-Za-z0-9_-]{10,}`),
			replacement: `${1}[REDACTED]`,
		},
		{
			pattern:     regexp.MustCompile(`(?i)(/open-apis/bot/v2/hook/)[^\s"'/?#&]+`),
			replacement: `${1}[REDACTED]`,
		},
		{
			pattern:     regexp.MustCompile(`(/services/T[A-Z0-9]+/B[A-Z0-9]+/)[^\s"'/?#&]+`),
			replacement: `${1}[REDACTED]`,
		},
		{
			pattern:     regexp.MustCompile(`(?i)(https?://api\.day\.app/)[^/\s"'?#]+`),
			replacement: `${1}[REDACTED]`,
		},
		{
			pattern:     regexp.MustCompile(`(?i)([?&](?:access_token|api_key|apikey|bot_token|client_secret|password|secret|token|sign|key)=)[^&\s"',;]+`),
			replacement: `${1}[REDACTED]`,
		},
		{
			pattern:     regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`),
			replacement: `${1}[REDACTED]`,
		},
		{
			pattern:     regexp.MustCompile(`(cm_admin_(?:session|oauth_state)=)[^;\s"']+`),
			replacement: `${1}[REDACTED]`,
		},
		{
			pattern:     regexp.MustCompile(`(?i)((?:x-agent-token|agent_token|client_secret|bot_token|turnstile_secret_key|jwt_secret)\s*[:=]\s*)[^\s"',;]+`),
			replacement: `${1}[REDACTED]`,
		},
	}
	legacyInitialPassLogPattern = regexp.MustCompile(`(初始管理员密码[:：]\s*)([^\s（(]+)`)
)

// sanitizeLogSecrets 脱敏日志中的各类凭据（webhook token、Telegram bot token、
// 查询串密钥、Bearer/Cookie、以及旧 server.log 中残留的明文初始密码），防止外泄。
func sanitizeLogSecrets(text string) string {
	if text == "" {
		return text
	}
	out := text
	for _, rule := range logSecretRules {
		out = rule.pattern.ReplaceAllString(out, rule.replacement)
	}
	if strings.Contains(out, "初始管理员密码") {
		out = legacyInitialPassLogPattern.ReplaceAllStringFunc(out, func(match string) string {
			sub := legacyInitialPassLogPattern.FindStringSubmatch(match)
			if len(sub) != 3 {
				return match
			}
			val := sub[2]
			if strings.HasPrefix(val, "已设置") || strings.HasPrefix(val, "已自动生成") || val == "[REDACTED]" {
				return match
			}
			return sub[1] + "[REDACTED]"
		})
	}
	return out
}

func normalizeAdminLogLimit(limit int) int {
	if limit <= 0 {
		return defaultAdminLogLimit
	}
	if limit > maxAdminLogLimit {
		return maxAdminLogLimit
	}
	return limit
}

func (b *adminLogBuffer) SeedFile(path, source string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()

	ring := make([]string, maxAdminLogEntries)
	writeIdx := 0
	count := 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		ring[writeIdx] = scanner.Text()
		writeIdx = (writeIdx + 1) % maxAdminLogEntries
		if count < maxAdminLogEntries {
			count++
		}
	}
	start := 0
	if count == maxAdminLogEntries {
		start = writeIdx
	}
	for i := 0; i < count; i++ {
		b.AppendLine(source, ring[(start+i)%maxAdminLogEntries])
	}
}

func (b *adminLogBuffer) Snapshot(level string, limit int) []adminLogEntry {
	level = normalizeAdminLogLevel(level)
	if level == adminLogLevelSilent {
		return []adminLogEntry{}
	}
	limit = normalizeAdminLogLimit(limit)

	b.mu.RLock()
	defer b.mu.RUnlock()

	entries := make([]adminLogEntry, 0, len(b.entries))
	for _, entry := range b.entries {
		if level == adminLogLevelAll || entry.Level == level {
			entries = append(entries, entry)
		}
	}
	sort.SliceStable(entries, func(left, right int) bool {
		if entries[left].Timestamp == entries[right].Timestamp {
			return entries[left].ID < entries[right].ID
		}
		return entries[left].Timestamp < entries[right].Timestamp
	})
	if len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	return entries
}

func (b *adminLogBuffer) append(entry adminLogEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	entry.ID = b.nextID
	if b.max <= 0 {
		b.max = maxAdminLogEntries
	}
	b.entries = append(b.entries, entry)
	if len(b.entries) > b.max {
		copy(b.entries, b.entries[len(b.entries)-b.max:])
		b.entries = b.entries[:b.max]
	}
}

func handleAdminLogsRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	limit := defaultAdminLogLimit
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if parsed, err := strconv.Atoi(rawLimit); err == nil {
			limit = parsed
		}
	}
	limit = normalizeAdminLogLimit(limit)
	level := normalizeAdminLogLevel(r.URL.Query().Get("level"))
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": runtimeAdminLogs.Snapshot(level, limit),
		"levels":  []string{adminLogLevelAll, adminLogLevelInfo, adminLogLevelWarning, adminLogLevelError, adminLogLevelDebug, adminLogLevelSilent},
		"limit":   limit,
	})
}

func normalizeAdminLogLine(raw string) (string, time.Time, bool) {
	line := strings.TrimSpace(raw)
	if line == "" {
		return "", time.Time{}, false
	}
	occurredAt := time.Now()
	if len(line) > len("2006/01/02 15:04:05 ") {
		if parsed, err := time.ParseInLocation("2006/01/02 15:04:05", line[:19], time.Local); err == nil {
			occurredAt = parsed
			line = strings.TrimSpace(line[20:])
		}
	}
	line = sanitizeLogSecrets(line)
	if line == "" {
		return "", time.Time{}, false
	}
	return line, occurredAt, true
}

func normalizeAdminLogSource(source string) string {
	switch strings.TrimSpace(source) {
	case "report":
		return "report"
	default:
		return "server"
	}
}

func normalizeAdminLogLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case adminLogLevelDebug:
		return adminLogLevelDebug
	case adminLogLevelInfo, "information":
		return adminLogLevelInfo
	case adminLogLevelWarning, "warn":
		return adminLogLevelWarning
	case adminLogLevelError, "err":
		return adminLogLevelError
	case adminLogLevelSilent:
		return adminLogLevelSilent
	default:
		return adminLogLevelAll
	}
}

func inferAdminLogLevel(message string) string {
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "[debug]") || strings.Contains(message, "调试"):
		return adminLogLevelDebug
	case strings.Contains(lower, "fatal") ||
		strings.Contains(lower, "error") ||
		strings.Contains(message, "错误") ||
		strings.Contains(message, "失败") ||
		strings.Contains(message, "拒绝"):
		return adminLogLevelError
	case strings.Contains(lower, "warn") ||
		strings.Contains(message, "警告") ||
		strings.Contains(message, "不可用") ||
		strings.Contains(message, "回退") ||
		strings.Contains(message, "跳过"):
		return adminLogLevelWarning
	default:
		return adminLogLevelInfo
	}
}
