package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	notifySendTimeout       = 15 * time.Second
	notifyPrivateTargetHint = "如果服务器使用 Clash/Surge 等 fake-ip 代理，或目标是内网自建服务，请在该渠道中开启“允许内网地址”"
	defaultBarkServerURL    = "https://api.day.app"
	barkTitleRuneLimit      = 150
	barkBodyByteLimit       = 3000
	defaultEmailPort        = 587
)

var (
	notifyGlobalSendSem                                      = make(chan struct{}, 16)
	sfNotifyClient                                           = sync.OnceValue(func() *http.Client { return sfNewHTTPClient(10*time.Second, 8*time.Second, false, false, nil) })
	sfNotifyClientAllowPrivate                               = sync.OnceValue(func() *http.Client { return sfNewHTTPClient(10*time.Second, 8*time.Second, true, false, nil) })
	notifySendHTTP                                           = func(req *http.Request) (*http.Response, error) { return sfNotifyClient().Do(req) }
	notifySendHTTPAllowPrivate                               = func(req *http.Request) (*http.Response, error) { return sfNotifyClientAllowPrivate().Do(req) }
	notifyValidateWebhookURL                                 = validateWebhookURL
	notifyValidateWebhookURLAllowPrivate                     = validateWebhookURLAllowPrivate
	notifySMTPDialContext                callbackDialContext = restrictedCallbackDialContext(defaultCallbackResolver, defaultCallbackDialer)
	notifySMTPDialContextAllowPrivate    callbackDialContext = defaultCallbackDialer
	sfHTMLReplacer                                           = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	sfCRLFReplacer                                           = strings.NewReplacer("\r", "", "\n", "")
)

type NotifyMessage struct{ Text string }
type Notifier interface {
	Send(ctx context.Context, msg NotifyMessage) error
}
type sfNotifierFunc func(context.Context, NotifyMessage) error
type sfRuleCheck struct {
	bad bool
	msg string
}

func (f sfNotifierFunc) Send(ctx context.Context, msg NotifyMessage) error { return f(ctx, msg) }
func notifyChannelAllowsPrivate(ch NotifyChannel) bool                     { return ch.Config["allow_private"] == "true" }
func sfWriteErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
func sfUTCNow(t time.Time) time.Time { return sfIf(t.IsZero(), time.Now().UTC(), t.UTC()) }
func sfPtr[T any](v T) *T            { return &v }
func splitTelegramMessage(text string, limit int, w func(rune) int) []string {
	return sfSplitText(text, limit, w, false)
}
func sfClonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	return sfPtr(*p)
}
func sfFirstErr(checks ...sfRuleCheck) error {
	for _, c := range checks {
		if c.bad {
			return errors.New(c.msg)
		}
	}
	return nil
}
func sfJoinErrs(errs []string) error {
	if len(errs) == 0 {
		return nil
	}
	return errors.New(strings.Join(errs, "; "))
}
func sfIf[T any](cond bool, a, b T) T {
	if cond {
		return a
	}
	return b
}
func sfDefaultStr(raw, fallback string) string {
	if v := strings.TrimSpace(raw); v != "" {
		return v
	}
	return fallback
}
func sfFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
type proxyAwareRestrictedTransport struct {
	direct      *http.Transport
	proxied     *http.Transport
	wrapDialErr func(error) error
}

func (t *proxyAwareRestrictedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errors.New("http: nil Request.URL")
	}
	var proxyURL *url.URL
	var err error
	if t.proxied != nil && t.proxied.Proxy != nil {
		proxyURL, err = t.proxied.Proxy(req)
	}
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if proxyURL == nil {
		return t.direct.RoundTrip(req)
	}
	if err := validatePublicCallbackHost(req.Context(), req.URL.Hostname(), defaultCallbackResolver); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		if t.wrapDialErr != nil {
			err = t.wrapDialErr(err)
		}
		return nil, err
	}
	return t.proxied.RoundTrip(req)
}

func (t *proxyAwareRestrictedTransport) CloseIdleConnections() {
	t.direct.CloseIdleConnections()
	t.proxied.CloseIdleConnections()
}

func validatePublicCallbackHost(ctx context.Context, rawHost string, resolver callbackResolver) error {
	host := canonicalCallbackHost(rawHost)
	if host == "" || strings.Contains(host, "%") || isAmbiguousIPv4LiteralHost(host) {
		return errors.New("callback host invalid")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return &privateTargetError{host, nil}
	}
	if ip := net.ParseIP(host); ip != nil {
		if isPrivateCallbackIP(ip) {
			return &privateTargetError{host, ip}
		}
		return nil
	}
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return fmt.Errorf("callback host resolve failed: %w", err)
	}
	if len(ips) == 0 {
		return errors.New("callback host has no resolved ip")
	}
	for _, ip := range ips {
		if ip.IP == nil {
			return errors.New("callback host resolved empty ip")
		}
		if isPrivateCallbackIP(ip.IP) {
			return &privateTargetError{host, ip.IP}
		}
	}
	return nil
}

func sfNewHTTPClient(timeout, respHeaderTimeout time.Duration, allowPrivate, http2 bool, wrapDialErr func(error) error) *http.Client {
	dial := sfIf(allowPrivate, defaultCallbackDialer, restrictedCallbackDialContext(defaultCallbackResolver, defaultCallbackDialer))
	if wrapDialErr != nil {
		base := dial
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if conn, err := base(ctx, network, addr); err != nil {
				return nil, wrapDialErr(err)
			} else {
				return conn, nil
			}
		}
	}
	mkTr := func(d callbackDialContext, proxy func(*http.Request) (*url.URL, error)) *http.Transport {
		return &http.Transport{
			Proxy:                 proxy,
			DialContext:           d,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: respHeaderTimeout,
			ExpectContinueTimeout: time.Second,
			IdleConnTimeout:       60 * time.Second,
			ForceAttemptHTTP2:     http2,
		}
	}
	var rt http.RoundTripper
	if allowPrivate {
		rt = mkTr(dial, http.ProxyFromEnvironment)
	} else {
		rt = &proxyAwareRestrictedTransport{
			direct:      mkTr(dial, nil),
			proxied:     mkTr(defaultCallbackDialer, http.ProxyFromEnvironment),
			wrapDialErr: wrapDialErr,
		}
	}
	return &http.Client{Timeout: timeout, Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func sfRunPool[T, R any](items []T, maxWorkers int, fn func(int, T) R) []R {
	out := make([]R, len(items))
	if len(items) <= 1 || maxWorkers <= 1 {
		for i, item := range items {
			out[i] = fn(i, item)
		}
		return out
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(len(items), maxWorkers) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := int(next.Add(1) - 1); i < len(items); i = int(next.Add(1) - 1) {
				out[i] = fn(i, items[i])
			}
		}()
	}
	wg.Wait()
	return out
}
func sfDecoratePrivateErr(err error) error {
	var target *privateTargetError
	if err == nil || !errors.As(err, &target) {
		return err
	}
	return fmt.Errorf("目标 %s 是内网/保留地址，已被安全策略拒绝。%s", target.target(), notifyPrivateTargetHint)
}
func sfValidateNotifyBaseURL(raw string, allowPrivate bool) error {
	trimmed := strings.TrimSpace(raw)
	if err := sfDecoratePrivateErr(sfIf(allowPrivate, notifyValidateWebhookURLAllowPrivate, notifyValidateWebhookURL)(trimmed)); err != nil {
		return err
	}
	parsed, err := url.Parse(trimmed)
	return sfFirstErr(
		sfRuleCheck{err != nil, "基础 URL 格式无效"},
		sfRuleCheck{err == nil && (parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(trimmed, "?#")), "基础 URL 不允许包含查询参数或锚点"},
	)
}
func sfValidateNotifyHost(raw string, allowPrivate bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	unbracketed, badBracket := trimmed, false
	if strings.HasPrefix(trimmed, "[") || strings.HasSuffix(trimmed, "]") {
		if inner, ok := strings.CutPrefix(trimmed, "["); ok && strings.HasSuffix(inner, "]") && net.ParseIP(inner[:len(inner)-1]) != nil {
			unbracketed = inner[:len(inner)-1]
		} else {
			badBracket = true
		}
	}
	canon := canonicalCallbackHost(unbracketed)
	ip := net.ParseIP(canon)
	if err := sfFirstErr(
		sfRuleCheck{trimmed == "", "目标主机不能为空"},
		sfRuleCheck{badBracket || canon == "" || strings.Contains(canon, "%") || isAmbiguousIPv4LiteralHost(canon) || strings.ContainsAny(trimmed, " \t\r\n/?#@\\") || strings.ContainsFunc(trimmed, func(r rune) bool { return r < 0x20 || r == 0x7f }), "目标主机格式无效"},
		sfRuleCheck{ip == nil && strings.Contains(unbracketed, ":"), "目标主机不应包含端口或冒号"},
	); err != nil {
		return "", err
	}
	if !allowPrivate && (canon == "localhost" || strings.HasSuffix(canon, ".localhost") || (ip != nil && isPrivateCallbackIP(ip))) {
		return "", sfDecoratePrivateErr(&privateTargetError{Host: canon, IP: ip})
	}
	return unbracketed, nil
}
func newNotifier(ch NotifyChannel) (Notifier, error) {
	builders := map[string]func(NotifyChannel) (Notifier, error){
		notifyChannelTypeTelegram: newTelegramNotifier, notifyChannelTypeFeishu: sfNewFeishuNotifier,
		notifyChannelTypeBark: newBarkNotifier, notifyChannelTypeSlack: sfNewSlackNotifier,
		notifyChannelTypeDingtalk: sfNewDingtalkNotifier, notifyChannelTypeWecom: sfNewWecomNotifier,
		notifyChannelTypeEmail: newEmailNotifier,
	}
	if build, ok := builders[normalizeNotifyChannelType(ch.Type)]; ok {
		return build(ch)
	}
	return nil, fmt.Errorf("通知渠道类型 %q 的发送暂未支持", strings.TrimSpace(ch.Type))
}
func dispatchNotifyChannels(channels []NotifyChannel, buildMessage func(string) (string, bool), logFailure func(string, error)) map[string]bool {
	type task struct {
		ch   NotifyChannel
		text string
	}
	results, tasks := make(map[string]bool, len(channels)), make([]task, 0, len(channels))
	for _, ch := range channels {
		if text, needed := buildMessage(ch.ID); !needed {
			results[ch.ID] = true
		} else {
			tasks = append(tasks, task{ch, text})
		}
	}
	for i, ok := range sfRunPool(tasks, 4, func(_ int, t task) bool {
		notifier, err := newNotifier(t.ch)
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), notifySendTimeout)
			select {
			case notifyGlobalSendSem <- struct{}{}:
				err = notifier.Send(ctx, NotifyMessage{Text: t.text})
				<-notifyGlobalSendSem
			case <-ctx.Done():
				err = errors.New("通知投递排队超时")
			}
			cancel()
		}
		if err != nil && logFailure != nil {
			logFailure(t.ch.ID, err)
		}
		return err == nil
	}) {
		results[tasks[i].ch.ID] = ok
	}
	return results
}
func dispatchChannelNotices(channels []NotifyChannel, siteTitle string, events []AlertEvent, build func(string, []AlertEvent) string, label string) map[string]bool {
	return dispatchNotifyChannels(channels, func(chID string) (string, bool) {
		if owed := owedAlertEvents(events, chID); len(owed) > 0 {
			return build(siteTitle, owed), true
		}
		return "", false
	}, func(chID string, err error) { log.Printf("%s发送失败（渠道 %s）: %v", label, chID, err) })
}
func allChannelNoticesOK(results map[string]bool) bool {
	for _, ok := range results {
		if !ok {
			return false
		}
	}
	return true
}
func sendChannelTestMessage(ctx context.Context, channel NotifyChannel, siteTitle string) error {
	if strings.TrimSpace(channel.ID) == "" {
		return errors.New("渠道缺少 id")
	}
	notifier, err := newNotifier(channel)
	if err != nil {
		return err
	}
	return notifier.Send(ctx, NotifyMessage{Text: fmt.Sprintf("【%s】通知渠道测试·%s %s", normalizeSiteTitle(siteTitle), sfFirstNonEmpty(channel.Name, channel.Type), time.Now().Format("2006-01-02 15:04:05"))})
}
func splitNotifyTitleBody(text string) (title, body string) {
	first, rest, ok := strings.Cut(strings.TrimRight(text, "\n"), "\n")
	title = strings.TrimSpace(first)
	if ok {
		body = strings.TrimSpace(rest)
	}
	return title, sfIf(body == "", title, body)
}
func sfSplitText(text string, limit int, weight func(rune) int, dropBlank bool) []string {
	if dropBlank && (limit <= 0 || strings.TrimSpace(text) == "") {
		return nil
	}
	runeW := sfIf(weight != nil, weight, utf8.RuneLen)
	measure := func(s string) (n int) {
		if weight == nil {
			return len(s)
		}
		for _, r := range s {
			n += weight(r)
		}
		return n
	}
	if measure(text) <= limit {
		return []string{text}
	}
	sep, cur, curLen, hasCur, chunks := runeW('\n'), "", 0, false, []string(nil)
	for _, line := range strings.Split(text, "\n") {
		if lineLen := measure(line); hasCur && curLen+sep+lineLen <= limit {
			cur, curLen = cur+"\n"+line, curLen+sep+lineLen
			continue
		} else {
			if hasCur && sfIf(dropBlank, strings.TrimSpace(cur) != "", cur != "") {
				chunks = append(chunks, cur)
			}
			cur, curLen, hasCur = "", 0, false
			if lineLen <= limit {
				cur, curLen, hasCur = line, lineLen, dropBlank || line != ""
				continue
			}
		}
		for rem := line; rem != ""; {
			cut, used := len(rem), 0
			for i, r := range rem {
				if w := runeW(r); i > 0 && used+w > limit {
					cut = i
					break
				}
				used += runeW(r)
			}
			part := rem[:cut]
			rem = rem[cut:]
			if dropBlank && rem == "" && strings.TrimSpace(part) != "" {
				cur, curLen, hasCur = part, measure(part), true
			} else if !dropBlank || (rem != "" && strings.TrimSpace(part) != "") {
				chunks = append(chunks, part)
			}
		}
	}
	if hasCur && sfIf(dropBlank, strings.TrimSpace(cur) != "", cur != "") {
		chunks = append(chunks, cur)
	}
	return chunks
}
func sfTruncateRunes(text string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if runes := []rune(text); len(runes) > limit {
		return sfIf(limit == 1, "…", string(runes[:limit-1])+"…")
	}
	return text
}
func sfTruncateBytes(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return sfIf(limit <= 0, "", text)
	}
	withEllipsis, out := limit >= len("…"), strings.Builder{}
	budget := sfIf(withEllipsis, limit-len("…"), limit)
	for _, r := range text {
		if out.Len()+utf8.RuneLen(r) > budget {
			break
		}
		out.WriteRune(r)
	}
	if withEllipsis {
		out.WriteString("…")
	}
	return out.String()
}
func sfSampleBody(body []byte) string {
	text := strings.TrimSpace(string(body))
	if runes := []rune(text); len(runes) > 120 {
		return string(runes[:120]) + "…"
	}
	return text
}
func sfDoJSONHTTP(ctx context.Context, do func(*http.Request) (*http.Response, error), method, endpoint string, payload any, label string, asTelegram bool) (int, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("%s消息编码失败: %w", label, err)
		}
		bodyReader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("%s请求创建失败: %s", label, telegramRequestErrorMessage(err))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s发送失败: %s", label, telegramRequestErrorMessage(err))
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(sfIf(asTelegram && resp.StatusCode < 300, 1<<20, maxHTTPErrorBodyBytes))))
	if resp.StatusCode >= 300 {
		errTag := sfIf(asTelegram, label, "webhook ")
		msg := sfIf(resp.StatusCode < 400, fmt.Sprintf("%s返回重定向(%d)，已拒绝跟随重定向", errTag, resp.StatusCode), fmt.Sprintf("%s响应错误: %d %s", errTag, resp.StatusCode, sfSampleBody(body)))
		if !asTelegram {
			return resp.StatusCode, body, errors.New(msg)
		}
		apiErr := &telegramAPIError{statusCode: resp.StatusCode, err: errors.New(msg)}
		if sec, e := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); resp.StatusCode >= 400 && e == nil && sec > 0 {
			apiErr.retryAfter = time.Duration(sec) * time.Second
		}
		return resp.StatusCode, body, apiErr
	}
	return resp.StatusCode, body, sfIf(asTelegram, readErr, nil)
}
func sfNotifyDo(allowPrivate bool) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		resp, err := sfIf(allowPrivate, notifySendHTTPAllowPrivate, notifySendHTTP)(r)
		return resp, sfDecoratePrivateErr(err)
	}
}
func sfPostNotifyJSON(ctx context.Context, endpoint string, payload any, allowPrivate bool) (int, []byte, error) {
	return sfDoJSONHTTP(ctx, sfNotifyDo(allowPrivate), http.MethodPost, endpoint, payload, "告警", false)
}
func sfTelegramDoJSON(ctx context.Context, do func(*http.Request) (*http.Response, error), method, endpoint string, payload any, label string, out any) error {
	_, body, err := sfDoJSONHTTP(ctx, do, method, endpoint, payload, "telegram "+label, true)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("telegram %s响应解析失败: %w", label, err)
	}
	return nil
}
func sfSendNotifyChunks[T any](items []T, prefix string, send func(int, T) error) error {
	for i, item := range items {
		if err := send(i, item); err != nil {
			return sfIf(len(items) > 1, fmt.Errorf("%s第 %d/%d 条消息发送失败: %w", prefix, i+1, len(items), err), err)
		}
	}
	return nil
}
func sfPostNotifyJSONCheck(ctx context.Context, endpoint string, payload any, allowPrivate bool, label, codeField string, okCode int, logNonJSON bool) error {
	_, body, err := sfPostNotifyJSON(ctx, endpoint, payload, allowPrivate)
	if err != nil {
		return err
	}
	var resp struct {
		Code, StatusCode, ErrCode           *int
		Message, Msg, StatusMessage, ErrMsg string
	}
	if json.Unmarshal(body, &resp) != nil {
		if logNonJSON {
			log.Printf("%s webhook 响应非 JSON: %s", label, sfSampleBody(body))
		}
		return errors.New(label + "响应非 JSON，投递结果未知")
	}
	if codeField == "code/StatusCode" {
		if resp.Code == nil && resp.StatusCode == nil {
			return fmt.Errorf("%s响应缺少 %s 字段，投递结果未知: %s", label, codeField, sfSampleBody(body))
		}
		if resp.Code != nil && *resp.Code != okCode {
			return fmt.Errorf("%s返回错误 code=%d: %s", label, *resp.Code, strings.TrimSpace(sfFirstNonEmpty(resp.Msg, resp.Message, resp.StatusMessage)))
		}
		if resp.StatusCode != nil && *resp.StatusCode != okCode {
			return fmt.Errorf("%s返回错误 StatusCode=%d: %s", label, *resp.StatusCode, strings.TrimSpace(sfFirstNonEmpty(resp.StatusMessage, resp.Msg, resp.Message)))
		}
		return nil
	}
	code, msg := sfIf(codeField == "errcode", resp.ErrCode, resp.Code), sfIf(codeField == "errcode", resp.ErrMsg, sfFirstNonEmpty(resp.Msg, resp.Message))
	if code == nil {
		return fmt.Errorf("%s响应缺少 %s 字段，投递结果未知: %s", label, codeField, sfSampleBody(body))
	}
	if *code != okCode {
		return fmt.Errorf("%s返回错误 %s=%d: %s", label, codeField, *code, strings.TrimSpace(msg))
	}
	return nil
}
func sfWebhookNotifier(ch NotifyChannel, label string, sendFn func(ctx context.Context, text, webhook string, allowPrivate bool) error) (Notifier, error) {
	webhook, allowPrivate := strings.TrimSpace(ch.Secrets["webhook"]), notifyChannelAllowsPrivate(ch)
	if webhook == "" {
		return nil, errors.New(label + " webhook 未配置")
	}
	if err := sfDecoratePrivateErr(sfIf(allowPrivate, notifyValidateWebhookURLAllowPrivate, notifyValidateWebhookURL)(webhook)); err != nil {
		return nil, err
	}
	return sfNotifierFunc(func(ctx context.Context, msg NotifyMessage) error {
		if text := strings.TrimSpace(msg.Text); text == "" {
			return errors.New(label + sfIf(label[0] < 128, " ", "") + "消息为空")
		} else {
			return sendFn(ctx, text, webhook, allowPrivate)
		}
	}), nil
}
func newBarkNotifier(ch NotifyChannel) (Notifier, error) {
	deviceKey, serverURL := strings.TrimSpace(ch.Secrets["device_key"]), sfDefaultStr(ch.Config["server_url"], defaultBarkServerURL)
	group, level, allowPrivate := sfDefaultStr(ch.Config["group"], "CyberMonitor"), sfDefaultStr(ch.Config["level"], "timeSensitive"), notifyChannelAllowsPrivate(ch)
	if err := sfFirstErr(
		sfRuleCheck{deviceKey == "", "bark device_key 未配置"},
		sfRuleCheck{!slices.Contains([]string{"active", "timeSensitive", "passive", "critical"}, level), "bark level 需为 active/timeSensitive/passive/critical"},
	); err != nil {
		return nil, err
	}
	if err := sfValidateNotifyBaseURL(serverURL, allowPrivate); err != nil {
		return nil, err
	}
	endpoint, sound, icon := strings.TrimRight(serverURL, "/")+"/push", strings.TrimSpace(ch.Config["sound"]), strings.TrimSpace(ch.Config["icon"])
	return sfNotifierFunc(func(ctx context.Context, msg NotifyMessage) error {
		title, body := splitNotifyTitleBody(msg.Text)
		if title == "" {
			return errors.New("bark 消息为空")
		}
		payload := map[string]any{"device_key": deviceKey, "title": sfTruncateRunes(title, barkTitleRuneLimit), "body": sfTruncateBytes(body, barkBodyByteLimit), "group": group, "level": level}
		for _, kv := range [2][2]string{{"sound", sound}, {"icon", icon}} {
			if kv[1] != "" {
				payload[kv[0]] = kv[1]
			}
		}
		return sfPostNotifyJSONCheck(ctx, endpoint, payload, allowPrivate, "bark ", "code", http.StatusOK, false)
	}), nil
}
func sfNewFeishuNotifier(ch NotifyChannel) (Notifier, error) {
	signSecret := strings.TrimSpace(ch.Secrets["sign_secret"])
	return sfWebhookNotifier(ch, "feishu", func(ctx context.Context, text, webhook string, allowPrivate bool) error {
		return sfSendNotifyChunks(sfSplitText(text, 18000, nil, true), "飞书", func(_ int, chunk string) error {
			payload := map[string]any{"msg_type": "text", "content": map[string]string{"text": chunk}}
			if signSecret != "" {
				ts := time.Now().Unix()
				mac := hmac.New(sha256.New, []byte(fmt.Sprintf("%d\n%s", ts, signSecret)))
				payload["timestamp"], payload["sign"] = strconv.FormatInt(ts, 10), base64.StdEncoding.EncodeToString(mac.Sum(nil))
			}
			return sfPostNotifyJSONCheck(ctx, webhook, payload, allowPrivate, "飞书", "code/StatusCode", 0, true)
		})
	})
}
func sfNewDingtalkNotifier(ch NotifyChannel) (Notifier, error) {
	var atAll bool
	if raw := strings.TrimSpace(ch.Config["at_all"]); raw != "" {
		var err error
		if atAll, err = strconv.ParseBool(raw); err != nil {
			return nil, errors.New("钉钉 at_all 需为 true/false")
		}
	}
	signSecret, atMobiles := strings.TrimSpace(ch.Secrets["sign_secret"]), sfNormalizeList(strings.Split(ch.Config["at_mobiles"], ","), nil, false)
	return sfWebhookNotifier(ch, "钉钉", func(ctx context.Context, text, webhook string, allowPrivate bool) error {
		title, _ := splitNotifyTitleBody(text)
		chunks := sfSplitText(text, 18000, nil, true)
		return sfSendNotifyChunks(chunks, "钉钉", func(i int, chunk string) error {
			last := i == len(chunks)-1
			payload := map[string]any{
				"msgtype": "markdown", "markdown": map[string]string{"title": title, "text": chunk},
				"at": map[string]any{"atMobiles": sfIf(last && len(atMobiles) > 0, atMobiles, []string{}), "isAtAll": last && atAll},
			}
			return sfPostNotifyJSONCheck(ctx, dingtalkSignedWebhook(webhook, time.Now().UnixMilli(), signSecret), payload, allowPrivate, "钉钉", "errcode", 0, false)
		})
	})
}
func dingtalkSignedWebhook(webhook string, tsMillis int64, secret string) string {
	if secret == "" {
		return webhook
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("%d\n%s", tsMillis, secret)))
	signed := fmt.Sprintf("timestamp=%d&sign=%s", tsMillis, url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil))))
	parsed, err := url.Parse(webhook)
	if err != nil {
		return webhook + sfIf(strings.Contains(webhook, "?"), "&", "?") + signed
	}
	parsed.Fragment, parsed.RawQuery = "", sfIf(parsed.RawQuery == "", signed, parsed.RawQuery+"&"+signed)
	return parsed.String()
}
func sfNewSlackNotifier(ch NotifyChannel) (Notifier, error) {
	return sfWebhookNotifier(ch, "slack", func(ctx context.Context, text, webhook string, allowPrivate bool) error {
		title, body := splitNotifyTitleBody(text)
		header, sections := sfTruncateRunes(title, 150), sfSplitText(body, 3000, func(rune) int { return 1 }, true)
		if len(sections) == 0 {
			sections = []string{header}
		}
		var payloads []map[string]any
		for group := range slices.Chunk(sections, 49) {
			blocks := []map[string]any{{"type": "header", "text": map[string]string{"type": "plain_text", "text": header}}}
			for _, s := range group {
				blocks = append(blocks, map[string]any{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": s}})
			}
			payloads = append(payloads, map[string]any{"text": sfTruncateRunes(sfIf(len(sections) > 49, header+"\n"+strings.Join(group, "\n"), text), 40000), "blocks": blocks})
		}
		return sfSendNotifyChunks(payloads, "slack ", func(_ int, p map[string]any) error {
			status, respBody, err := sfPostNotifyJSON(ctx, webhook, p, allowPrivate)
			if err == nil && (status != 200 || strings.TrimSpace(string(respBody)) != "ok") {
				return errors.New("slack 响应异常: " + sfSampleBody(respBody))
			}
			return err
		})
	})
}
func sfNewWecomNotifier(ch NotifyChannel) (Notifier, error) {
	mentions := ""
	if m := sfNormalizeList(strings.Split(ch.Config["mentioned_mobiles"], ","), nil, false); len(m) > 0 {
		if mentions = "@" + strings.Join(m, " @"); len(mentions) > 4096 {
			return nil, fmt.Errorf("企业微信 @手机号 列表过长（%d 字节），单条消息上限 %d 字节", len(mentions), 4096)
		}
	}
	return sfWebhookNotifier(ch, "企业微信", func(ctx context.Context, text, webhook string, allowPrivate bool) error {
		first, rest, hasRest := strings.Cut(text, "\n")
		title, body, single, budget := strings.TrimSpace(first), sfIf(hasRest, rest, text), !hasRest, 4096
		if !single {
			title = sfTruncateBytes(title, 1024)
			budget -= len(title) + 1
		}
		if mentions != "" && budget-(len(mentions)+2) >= 256 {
			budget -= len(mentions) + 2
		}
		contents := sfSplitText(body, budget, nil, true)
		if !single {
			for i, c := range contents {
				contents[i] = title + "\n" + c
			}
		}
		if len(contents) == 0 {
			contents = []string{title}
		}
		if mentions != "" {
			if last := len(contents) - 1; len(contents[last])+2+len(mentions) <= 4096 {
				contents[last] += "\n\n" + mentions
			} else if !single && len(title)+1+len(mentions) <= 4096 {
				contents = append(contents, title+"\n"+mentions)
			} else if len(mentions) <= 4096 {
				contents = append(contents, mentions)
			} else {
				return fmt.Errorf("企业微信 @手机号 列表过长（%d 字节），无法放入单条消息", len(mentions))
			}
		}
		return sfSendNotifyChunks(contents, "企业微信", func(_ int, c string) error {
			return sfPostNotifyJSONCheck(ctx, webhook, map[string]any{"msgtype": "markdown", "markdown": map[string]string{"content": c}}, allowPrivate, "企业微信", "errcode", 0, false)
		})
	})
}

type sfUnencryptedPlainAuth struct{ username, password, host string }

func (a sfUnencryptedPlainAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if server.Name != a.host {
		return "", nil, errors.New("wrong host name")
	}
	return "PLAIN", []byte("\x00" + a.username + "\x00" + a.password), nil
}
func (a sfUnencryptedPlainAuth) Next(_ []byte, more bool) ([]byte, error) {
	return nil, sfIf(more, errors.New("unexpected server challenge"), nil)
}
func sfEmailAuth(security, username, password, host string) smtp.Auth {
	return sfIf[smtp.Auth](security == "none", sfUnencryptedPlainAuth{username, password, host}, smtp.PlainAuth("", username, password, host))
}

type emailNotifier struct {
	host, security, username, password, from, fromName string
	port                                               int
	to                                                 []string
	allowPrivate                                       bool
}

func sfValidateEmailAddr(raw string) (string, error) {
	if trimmed := strings.TrimSpace(raw); trimmed != "" && !strings.ContainsAny(trimmed, "\r\n") {
		if p, err := mail.ParseAddress(trimmed); err == nil && p != nil && p.Name == "" && strings.TrimSpace(p.Address) == trimmed && !strings.ContainsAny(p.Address, "\r\n") {
			return p.Address, nil
		}
	}
	return "", errors.New("邮件地址无效")
}
func newEmailNotifier(ch NotifyChannel) (Notifier, error) {
	allowPrivate, rawHost := notifyChannelAllowsPrivate(ch), strings.TrimSpace(ch.Config["host"])
	if rawHost == "" {
		return nil, errors.New("邮件服务器 host 未配置")
	}
	host, err := sfValidateNotifyHost(rawHost, allowPrivate)
	if err != nil {
		return nil, fmt.Errorf("邮件服务器 host 无效: %w", err)
	}
	port := defaultEmailPort
	if raw := strings.TrimSpace(ch.Config["port"]); raw != "" {
		if port, err = strconv.Atoi(raw); err != nil || port < 1 || port > 65535 {
			return nil, errors.New("邮件服务器 port 需为 1-65535")
		}
	}
	security, rawTo := sfDefaultStr(strings.ToLower(ch.Config["security"]), "starttls"), sfNormalizeList(strings.Split(ch.Config["to"], ","), nil, false)
	from, fromErr := sfValidateEmailAddr(ch.Config["from"])
	if err := sfFirstErr(
		sfRuleCheck{!slices.Contains([]string{"starttls", "tls", "none"}, security), "邮件 security 需为 starttls/tls/none"},
		sfRuleCheck{fromErr != nil, "邮件 from 未配置或无效"},
		sfRuleCheck{len(rawTo) == 0, "邮件收件人 to 未配置"},
	); err != nil {
		return nil, err
	}
	recipients := make([]string, len(rawTo))
	for i, r := range rawTo {
		if recipients[i], err = sfValidateEmailAddr(r); err != nil {
			return nil, errors.New("邮件收件人 to 含无效地址")
		}
	}
	return &emailNotifier{host, security, strings.TrimSpace(ch.Config["username"]), strings.TrimSpace(ch.Secrets["password"]), from, strings.TrimSpace(ch.Config["from_name"]), port, recipients, allowPrivate}, nil
}
func (n *emailNotifier) Send(ctx context.Context, msg NotifyMessage) error {
	subject, body := splitNotifyTitleBody(msg.Text)
	if subject == "" {
		return errors.New("邮件消息为空")
	}
	token, err := randomToken(24)
	if err != nil {
		return fmt.Errorf("生成邮件 boundary 失败: %w", err)
	}
	message := buildEmailMessage(n.from, n.fromName, n.to, subject, body, "=_CyberMonitor_"+token)
	fail := func(prefix string, err error) error {
		return fmt.Errorf("%s: %s", prefix, telegramRequestErrorMessage(err))
	}
	conn, err := sfIf(n.allowPrivate, notifySMTPDialContextAllowPrivate, notifySMTPDialContext)(ctx, "tcp", net.JoinHostPort(n.host, strconv.Itoa(n.port)))
	if err != nil {
		return fail("邮件服务器连接失败", sfDecoratePrivateErr(err))
	}
	deadline, ok := ctx.Deadline()
	rawConn := conn
	_ = rawConn.SetDeadline(sfIf(ok, deadline, time.Now().Add(notifySendTimeout)))
	defer context.AfterFunc(ctx, func() { _ = rawConn.SetDeadline(time.Now()) })()
	tlsCfg := &tls.Config{ServerName: n.host, MinVersion: tls.VersionTLS12}
	if n.security == "tls" {
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return fail("邮件 TLS 握手失败", err)
		}
		conn = tlsConn
	}
	client, err := smtp.NewClient(conn, n.host)
	if err != nil {
		conn.Close()
		return fail("邮件服务器问候失败", err)
	}
	defer client.Close()
	if n.security == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("邮件服务器不支持 STARTTLS")
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fail("邮件 STARTTLS 失败", err)
		}
	}
	if n.username != "" {
		if err := client.Auth(sfEmailAuth(n.security, n.username, n.password, n.host)); err != nil {
			return fail("邮件认证失败", err)
		}
	}
	if err := client.Mail(n.from); err != nil {
		return fail("邮件发件被拒绝", err)
	}
	for _, r := range n.to {
		if err := client.Rcpt(r); err != nil {
			return fail("邮件收件被拒绝", err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return fail("邮件数据通道打开失败", err)
	}
	if _, err := w.Write(message); err != nil {
		w.Close()
		return fail("邮件写入失败", err)
	}
	if err := w.Close(); err != nil {
		return fail("邮件提交失败", err)
	}
	_ = client.Quit()
	return nil
}
func buildEmailMessage(from, fromName string, recipients []string, subject, body, boundary string) []byte {
	norm := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\r", "\n")
	fromHeader := (&mail.Address{Name: strings.TrimSpace(sfCRLFReplacer.Replace(fromName)), Address: from}).String()
	subjHeader := mime.QEncoding.Encode("UTF-8", strings.TrimSpace(sfCRLFReplacer.Replace(subject)))
	html := `<!DOCTYPE html><html><body><div style="font-family:system-ui,-apple-system,sans-serif;white-space:pre-line;line-height:1.6">` +
		strings.ReplaceAll(sfHTMLReplacer.Replace(norm), "\n", "<br>") + "</div></body></html>"
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "From: %s\r\nTo: %s\r\nDate: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%q\r\n\r\n"+
		"--%s\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s\r\n"+
		"--%s\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s\r\n--%s--\r\n",
		fromHeader, strings.Join(recipients, ", "), time.Now().Format(time.RFC1123Z), subjHeader, boundary,
		boundary, strings.ReplaceAll(norm, "\n", "\r\n"), boundary, html, boundary)
	return buf.Bytes()
}
func newTelegramNotifier(ch NotifyChannel) (Notifier, error) {
	token, chatIDs, allowPrivate := strings.TrimSpace(ch.Secrets["bot_token"]), parseNotifyChatIDs(ch.Config["chat_ids"]), notifyChannelAllowsPrivate(ch)
	if err := validateTelegramToken(token); err != nil {
		return nil, err
	}
	if len(chatIDs) == 0 {
		return nil, errors.New("telegram chat_ids 未配置")
	}
	endpoint := sfDefaultStr(ch.Config["api_endpoint"], defaultTelegramAPIEndpoint)
	if strings.TrimSpace(ch.Config["api_endpoint"]) != "" {
		if err := sfValidateNotifyBaseURL(endpoint, allowPrivate); err != nil {
			return nil, fmt.Errorf("telegram API 地址无效: %w", err)
		}
	}
	var threadVal int64
	if raw := strings.TrimSpace(ch.Config["message_thread_id"]); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err != nil || v <= 0 {
			return nil, errors.New("telegram message_thread_id 需为正整数")
		} else {
			threadVal = v
		}
	}
	apiURL := fmt.Sprintf("%s/bot%s/sendMessage", strings.TrimRight(endpoint, "/"), token)
	return sfNotifierFunc(func(ctx context.Context, msg NotifyMessage) error {
		if strings.TrimSpace(msg.Text) == "" {
			return errors.New("telegram 消息为空")
		}
		var errs []string
		chunks := splitTelegramMessage(msg.Text, telegramMessageLimit, telegramEscapedRuneLen)
		for i, chunk := range chunks {
			if err := sfSendTelegramChunk(ctx, apiURL, threadVal, chatIDs, allowPrivate, sfHTMLReplacer.Replace(chunk)); err != nil {
				errs = append(errs, sfIf(len(chunks) > 1, fmt.Sprintf("分片 %d/%d: %s", i+1, len(chunks), err.Error()), err.Error()))
			}
		}
		return sfJoinErrs(errs)
	}), nil
}
func sfSendTelegramChunk(ctx context.Context, apiURL string, threadVal int64, chatIDs []int64, allowPrivate bool, text string) error {
	type res struct {
		chatID    int64
		permanent bool
		err       error
	}
	do := sfNotifyDo(allowPrivate)
	outcomes := sfRunPool(chatIDs, telegramSendConcurrency, func(_ int, id int64) res {
		if err := ctx.Err(); err != nil {
			return res{id, false, fmt.Errorf("telegram 发送已取消: %s", telegramRequestErrorMessage(err))}
		}
		if id == 0 {
			return res{id, false, errors.New("telegram chat ID 无效")}
		}
		payload := map[string]any{"chat_id": id, "text": text, "parse_mode": "HTML"}
		if threadVal > 0 {
			payload["message_thread_id"] = threadVal
		}
		var out telegramSendResponse
		err := sfTelegramDoJSON(ctx, do, http.MethodPost, apiURL, payload, "", &out)
		if err == nil && !out.Ok {
			err = errors.New(formatTelegramError(out.Description, "telegram 消息失败"))
		}
		var apiErr *telegramAPIError
		return res{id, err != nil && errors.As(err, &apiErr) && apiErr.permanent(), err}
	})
	successes, unreachable, errs := 0, []res(nil), []string(nil)
	for _, r := range outcomes {
		if r.err == nil {
			successes++
		} else if r.permanent {
			unreachable = append(unreachable, r)
			log.Printf("Telegram 收件人 %d 不可达，跳过该收件人: %v", r.chatID, r.err)
		} else {
			errs = append(errs, r.err.Error())
		}
	}
	slices.Sort(errs)
	if successes > 0 || len(unreachable) == 0 {
		return sfJoinErrs(errs)
	}
	slices.SortFunc(unreachable, func(a, b res) int { return cmp.Compare(a.chatID, b.chatID) })
	details := make([]string, len(unreachable))
	for i, r := range unreachable {
		details[i] = fmt.Sprintf("%d: %v", r.chatID, r.err)
	}
	return sfIf(len(errs) > 0, fmt.Errorf("没有收件人送达（永久不可达 %d 个: %s; 临时/其他错误: %s）", len(unreachable), strings.Join(details, "; "), strings.Join(errs, "; ")), fmt.Errorf("全部收件人不可达（%d 个）: %s", len(unreachable), strings.Join(details, "; ")))
}
func telegramEscapedRuneLen(r rune) int {
	return sfIf(r == '&', 5, sfIf(r == '<' || r == '>', 4, utf8.RuneLen(r)))
}
