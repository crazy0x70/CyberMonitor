package updater

import (
	"cmp"
	"context"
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
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultRepo                  = "crazy0x70/CyberMonitor"
	defaultUserAgent             = "CyberMonitor-Updater"
	maxDownloadBytes             = 512 * 1024 * 1024
	checksumAssetName            = "SHA256SUMS"
	KindServer        Kind       = "server"
	KindAgent         Kind       = "agent"
	DeployModeBinary  DeployMode = "binary"
	DeployModeDocker  DeployMode = "docker"
)

type (
	Kind         string
	DeployMode   string
	ReleaseAsset struct {
		Name        string `json:"name"`
		DownloadURL string `json:"download_url"`
		Size        int64  `json:"size"`
	}
	ReleaseInfo struct {
		CurrentVersion string         `json:"current_version"`
		LatestVersion  string         `json:"latest_version"`
		Tag            string         `json:"tag"`
		HTMLURL        string         `json:"html_url,omitempty"`
		PublishedAt    string         `json:"published_at,omitempty"`
		HasUpdate      bool           `json:"has_update"`
		AssetName      string         `json:"asset_name,omitempty"`
		DownloadURL    string         `json:"download_url,omitempty"`
		ChecksumURL    string         `json:"checksum_url,omitempty"`
		Assets         []ReleaseAsset `json:"assets,omitempty"`
	}
	Client struct {
		Repo, CurrentVersion, UserAgent, GOOS, GOARCH, Mirror string
		Kind                                                  Kind
		HTTPClient                                            *http.Client
	}
	comparableVersion struct {
		parts      [3]int
		prerelease []string
		valid      bool
	}
)

var (
	resolveExecutablePathFn    = resolveExecutablePath
	replacedExeMu              sync.Mutex
	lastReplacedExecutablePath string
	lastBackupExecutablePath   string
	stopHookMu                 sync.Mutex
	stopHook                   func()
	semverRe                   = regexp.MustCompile(`^v?\s*([0-9]+)(?:\s*\.\s*([0-9]+))?(?:\s*\.\s*([0-9]+))?(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+.*)?$`)
)

func SetStopHook(fn func()) {
	stopHookMu.Lock()
	stopHook = fn
	stopHookMu.Unlock()
}
func hasStopHook() bool {
	stopHookMu.Lock()
	ok := stopHook != nil
	stopHookMu.Unlock()
	return ok
}
func triggerStopHook() bool {
	stopHookMu.Lock()
	fn := stopHook
	stopHookMu.Unlock()
	if fn != nil {
		fn()
		return true
	}
	return false
}

func isAllowedUpdateHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	return host == "github.com" ||
		strings.HasSuffix(host, ".githubusercontent.com") ||
		host == "cnb.cool" ||
		strings.HasSuffix(host, ".cnb.cool")
}
func defaultUpdateCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 || req.URL.Scheme != "https" || req.URL.User != nil || (req.URL.Port() != "" && req.URL.Port() != "443") || !isAllowedUpdateHost(req.URL.Hostname()) {
		return fmt.Errorf("拒绝更新下载重定向: %s", req.URL)
	}
	return nil
}
func newDefaultHTTPClient() *http.Client {
	var transport http.RoundTripper
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		tr := base.Clone()
		tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		tr.TLSHandshakeTimeout = 10 * time.Second
		tr.ResponseHeaderTimeout = 15 * time.Second
		transport = tr
	}
	return &http.Client{Transport: transport, CheckRedirect: defaultUpdateCheckRedirect}
}
func NewClient(repo string, kind Kind, currentVersion string) *Client {
	return &Client{Repo: cmp.Or(strings.TrimSpace(repo), DefaultRepo), Kind: kind, CurrentVersion: strings.TrimSpace(currentVersion), HTTPClient: newDefaultHTTPClient(), UserAgent: defaultUserAgent}
}
func (c *Client) resolveMirror() string {
	raw := ""
	if c != nil {
		raw = c.Mirror
	}
	switch strings.ToLower(strings.TrimSpace(cmp.Or(raw, os.Getenv("CM_UPDATE_MIRROR"), os.Getenv("CM_MIRROR")))) {
	case "cnb":
		return "cnb"
	case "github":
		return "github"
	default:
		return "auto"
	}
}
func resolveBuildMeta(compiled, envValue, fallback string) string {
	if compiled = strings.TrimSpace(compiled); compiled != "" && !strings.EqualFold(compiled, fallback) {
		return compiled
	}
	return cmp.Or(strings.TrimSpace(envValue), compiled, fallback)
}
func ResolveRuntimeVersion(c, env string) string { return resolveBuildMeta(c, env, "dev") }
func ResolveRuntimeCommit(c, env string) string  { return resolveBuildMeta(c, env, "none") }
func CanSelfUpdate() bool                        { return DetectDeployMode() == DeployModeBinary }
func CanAgentSelfUpdate() bool                   { return CanSelfUpdate() || CanInContainerSelfUpdate() }
func CanInContainerSelfUpdate() bool {
	if runtime.GOOS == "windows" || DetectDeployMode() != DeployModeDocker {
		return false
	}
	if exePath, err := resolveExecutablePathFn(); err == nil {
		if f, err := os.Open(exePath); err == nil {
			_ = f.Close()
			if tmp, err := os.CreateTemp(filepath.Dir(exePath), ".cm-write-probe-*"); err == nil {
				_ = tmp.Close()
				_ = os.Remove(tmp.Name())
				return true
			}
		}
	}
	return false
}
func DetectDeployMode() DeployMode {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CM_DEPLOY_MODE"))) {
	case "docker", "container", "podman":
		return DeployModeDocker
	case "binary":
		return DeployModeBinary
	}
	if _, e1 := os.Stat("/.dockerenv"); e1 == nil || strings.TrimSpace(os.Getenv("container")) != "" {
		return DeployModeDocker
	}
	if _, e2 := os.Stat("/run/.containerenv"); e2 == nil {
		return DeployModeDocker
	}
	return DeployModeBinary
}
func DefaultUnsupportedUpdateMessage() string {
	if DetectDeployMode() == DeployModeDocker && !CanDockerManagedUpdate() {
		return "Docker 部署请设置 CM_ENABLE_DOCKER_UPDATE=1 并挂载 /var/run/docker.sock 以启用后台一键更新；否则请拉取最新镜像并重建容器"
	}
	return ""
}
func DefaultAgentUnsupportedUpdateMessage() string {
	if DetectDeployMode() == DeployModeDocker && !CanInContainerSelfUpdate() && !CanDockerManagedUpdate() {
		return "Docker Agent 容器内二进制目录不可写且未启用 Docker 托管更新；请保持 /app 可写以启用容器内直接更新，或在只读根文件系统下设置 CM_ENABLE_DOCKER_UPDATE=1 并挂载 /var/run/docker.sock"
	}
	return ""
}
func primaryAttemptTimeout(ctx context.Context, hasFallback bool) time.Duration {
	if !hasFallback {
		return 30 * time.Second
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 2*time.Second {
			return max(rem, 500*time.Millisecond)
		}
		return min(max(rem/2, 2*time.Second), 6*time.Second)
	}
	return 8 * time.Second
}
func (c *Client) CheckLatest(ctx context.Context) (ReleaseInfo, error) {
	switch c.resolveMirror() {
	case "github":
		return c.checkLatestGitHub(ctx, 30*time.Second)
	case "cnb":
		info, err := c.checkLatestCNB(ctx, primaryAttemptTimeout(ctx, true))
		if err == nil || ctx.Err() != nil {
			return info, err
		}
		fbInfo, fbErr := c.checkLatestGitHub(ctx, 15*time.Second)
		if fbErr == nil {
			return fbInfo, nil
		}
		return ReleaseInfo{}, fmt.Errorf("%v；GitHub 回退失败: %w", err, fbErr)
	default:
		info, err := c.checkLatestGitHub(ctx, primaryAttemptTimeout(ctx, true))
		if err == nil || ctx.Err() != nil {
			return info, err
		}
		fbInfo, fbErr := c.checkLatestCNB(ctx, 15*time.Second)
		if fbErr == nil {
			return fbInfo, nil
		}
		return ReleaseInfo{}, fmt.Errorf("%v；CNB 回退失败: %w", err, fbErr)
	}
}
func (c *Client) checkLatestGitHub(ctx context.Context, timeout time.Duration) (ReleaseInfo, error) {
	var rel struct {
		TagName     string `json:"tag_name"`
		HTMLURL     string `json:"html_url"`
		PublishedAt string `json:"published_at"`
		Assets      []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Size               int64  `json:"size"`
		} `json:"assets"`
	}
	if err := c.fetch(ctx, timeout, fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", c.Repo), "application/vnd.github+json", "获取最新 Release 失败", 1<<20, func(r io.Reader) error { return json.NewDecoder(r).Decode(&rel) }); err != nil {
		return ReleaseInfo{}, err
	}
	tag := strings.TrimSpace(rel.TagName)
	latest := strings.TrimPrefix(tag, "v")
	info := ReleaseInfo{CurrentVersion: c.CurrentVersion, LatestVersion: latest, Tag: tag, HTMLURL: strings.TrimSpace(rel.HTMLURL), PublishedAt: strings.TrimSpace(rel.PublishedAt), HasUpdate: HasVersionUpdate(c.CurrentVersion, latest), AssetName: AssetNameFor(c.Kind, c.GOOS, c.GOARCH), Assets: make([]ReleaseAsset, 0, len(rel.Assets))}
	for _, a := range rel.Assets {
		info.Assets = append(info.Assets, ReleaseAsset{Name: a.Name, DownloadURL: a.BrowserDownloadURL, Size: a.Size})
		if a.Name == info.AssetName {
			info.DownloadURL = a.BrowserDownloadURL
		} else if a.Name == checksumAssetName {
			info.ChecksumURL = a.BrowserDownloadURL
		}
	}
	return info, nil
}
func (c *Client) checkLatestCNB(ctx context.Context, timeout time.Duration) (ReleaseInfo, error) {
	var rel struct {
		TagRef       string `json:"tag_ref"`
		Title        string `json:"title"`
		PublishedAt  string `json:"published_at"`
		IsPrerelease bool   `json:"is_prerelease"`
		Assets       []struct {
			Name       string `json:"name"`
			Path       string `json:"path"`
			SizeInByte int64  `json:"size_in_byte"`
		} `json:"assets"`
	}
	if err := c.fetch(ctx, timeout, fmt.Sprintf("https://cnb.cool/%s/-/releases/latest", c.Repo), "application/vnd.cnb.web+json", "获取 CNB 最新 Release 失败", 1<<20, func(r io.Reader) error { return json.NewDecoder(r).Decode(&rel) }); err != nil {
		return ReleaseInfo{}, err
	}
	if rel.IsPrerelease {
		return ReleaseInfo{}, fmt.Errorf("获取 CNB 最新 Release 失败: 最新记录为预发布版本")
	}
	tag := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rel.TagRef), "refs/tags/"))
	if tag == "" {
		return ReleaseInfo{}, fmt.Errorf("获取 CNB 最新 Release 失败: 响应缺少 tag_ref")
	}
	latest := strings.TrimPrefix(tag, "v")
	info := ReleaseInfo{
		CurrentVersion: c.CurrentVersion,
		LatestVersion:  latest,
		Tag:            tag,
		HTMLURL:        fmt.Sprintf("https://cnb.cool/%s/-/releases/tag/%s", c.Repo, tag),
		PublishedAt:    strings.TrimSpace(rel.PublishedAt),
		HasUpdate:      HasVersionUpdate(c.CurrentVersion, latest),
		AssetName:      AssetNameFor(c.Kind, c.GOOS, c.GOARCH),
		Assets:         make([]ReleaseAsset, 0, len(rel.Assets)),
	}
	for _, a := range rel.Assets {
		name := strings.TrimSpace(a.Name)
		if name == "" {
			continue
		}
		dlURL := fmt.Sprintf("https://cnb.cool/%s/-/releases/download/%s/%s", c.Repo, tag, name)
		info.Assets = append(info.Assets, ReleaseAsset{Name: name, DownloadURL: dlURL, Size: a.SizeInByte})
		if name == info.AssetName {
			info.DownloadURL = dlURL
		} else if name == checksumAssetName {
			info.ChecksumURL = dlURL
		}
	}
	return info, nil
}

type releaseAssetPair struct {
	downloadURL string
	checksumURL string
}

func (c *Client) releaseAssetURLPair(source, tag, assetName string) releaseAssetPair {
	if source == "cnb" {
		return releaseAssetPair{
			downloadURL: fmt.Sprintf("https://cnb.cool/%s/-/releases/download/%s/%s", c.Repo, tag, assetName),
			checksumURL: fmt.Sprintf("https://cnb.cool/%s/-/releases/download/%s/%s", c.Repo, tag, checksumAssetName),
		}
	}
	return releaseAssetPair{
		downloadURL: fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", c.Repo, tag, assetName),
		checksumURL: fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", c.Repo, tag, checksumAssetName),
	}
}
func (c *Client) buildAssetDownloadCandidates(dlTag, dlSource, downloadURL, checksumURL, assetName string) []releaseAssetPair {
	ghPair := c.releaseAssetURLPair("github", dlTag, assetName)
	cnbPair := c.releaseAssetURLPair("cnb", dlTag, assetName)
	requested := releaseAssetPair{downloadURL: downloadURL, checksumURL: checksumURL}
	switch c.resolveMirror() {
	case "github":
		if dlSource == "github" {
			return []releaseAssetPair{requested}
		}
		return []releaseAssetPair{ghPair}
	case "cnb":
		return []releaseAssetPair{cnbPair, ghPair}
	default:
		if dlSource == "cnb" {
			return []releaseAssetPair{requested, ghPair}
		}
		return []releaseAssetPair{requested, cnbPair}
	}
}
func (c *Client) ApplyReleaseAsset(ctx context.Context, expectedVersion, downloadURL, checksumURL string) error {
	if !CanSelfUpdate() && !(c.Kind == KindAgent && CanInContainerSelfUpdate()) {
		return fmt.Errorf("当前平台暂不支持自更新")
	}
	expectedVersion, downloadURL, checksumURL = strings.TrimSpace(expectedVersion), strings.TrimSpace(downloadURL), strings.TrimSpace(checksumURL)
	for _, req := range [][2]string{{expectedVersion, "缺少更新目标版本"}, {downloadURL, "缺少更新下载地址"}, {checksumURL, "缺少更新校验地址"}} {
		if req[0] == "" {
			return fmt.Errorf("%s", req[1])
		}
	}
	dlTag, dlSource, err := c.validateReleaseAssetURLs(expectedVersion, downloadURL, checksumURL)
	if err != nil {
		return err
	}
	exePath, err := resolveExecutablePathFn()
	if err != nil {
		return err
	}
	exeInfo, err := os.Stat(exePath)
	if err != nil {
		return fmt.Errorf("读取当前二进制信息失败: %w", err)
	}
	exeDir := filepath.Dir(exePath)
	matches, _ := filepath.Glob(filepath.Join(exeDir, ".cm-update-*"))
	for _, m := range matches {
		if info, err := os.Stat(m); err == nil && time.Since(info.ModTime()) > time.Hour {
			_ = os.RemoveAll(m)
		}
	}
	tmpDir, err := os.MkdirTemp(exeDir, ".cm-update-*")
	if err != nil {
		return fmt.Errorf("创建更新临时目录失败: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	assetName := AssetNameFor(c.Kind, c.GOOS, c.GOARCH)
	candidates := c.buildAssetDownloadCandidates(dlTag, dlSource, downloadURL, checksumURL, assetName)
	tmpBinary := filepath.Join(tmpDir, filepath.Base(exePath))
	var downloadErr error
	for i, pair := range candidates {
		_ = os.Remove(tmpBinary)
		sum := sha256.New()
		err := c.fetch(ctx, 30*time.Minute, pair.downloadURL, "", "下载更新文件失败", maxDownloadBytes, func(r io.Reader) error {
			f, err := os.Create(tmpBinary)
			if err != nil {
				return fmt.Errorf("创建更新文件失败: %w", err)
			}
			return copyAndSyncFile(f, io.MultiWriter(f, sum), r, maxDownloadBytes)
		})
		if err == nil {
			err = c.fetch(ctx, 30*time.Second, pair.checksumURL, "", "下载校验文件失败", 1<<20, func(r io.Reader) error {
				data, err := io.ReadAll(r)
				if err != nil || len(data) > 1<<20 {
					return fmt.Errorf("读取校验文件失败或超过大小限制")
				}
				expected, err := lookupChecksum(string(data), assetName)
				if err == nil && !strings.EqualFold(expected, hex.EncodeToString(sum.Sum(nil))) {
					return fmt.Errorf("校验和不匹配")
				}
				return err
			})
		}
		if err == nil {
			downloadErr = nil
			break
		}
		downloadErr = err
		if ctx.Err() != nil || i+1 >= len(candidates) {
			return downloadErr
		}
	}
	if downloadErr != nil {
		return downloadErr
	}
	if err := os.Chmod(tmpBinary, exeInfo.Mode().Perm()|0o100); err != nil {
		return fmt.Errorf("设置新二进制权限失败: %w", err)
	}
	backupPath, err := replaceExecutableForOS(runtime.GOOS, exePath, tmpBinary)
	if err != nil {
		return err
	}
	rememberReplacedExecutable(exePath, backupPath)
	return nil
}
func (c *Client) ValidateReleaseAssetURLs(expectedVersion, downloadURL, checksumURL string) error {
	_, _, err := c.validateReleaseAssetURLs(expectedVersion, downloadURL, checksumURL)
	return err
}
func (c *Client) validateReleaseAssetURLs(expectedVersion, downloadURL, checksumURL string) (string, string, error) {
	dlTag, dlSource, err := c.parseReleaseAssetTag(downloadURL, AssetNameFor(c.Kind, c.GOOS, c.GOARCH))
	if err != nil {
		return "", "", fmt.Errorf("拒绝更新下载地址: %w", err)
	}
	csTag, csSource, err := c.parseReleaseAssetTag(checksumURL, checksumAssetName)
	if err != nil {
		return "", "", fmt.Errorf("拒绝更新校验地址: %w", err)
	}
	if dlTag != csTag || !VersionsEqual(dlTag, expectedVersion) {
		return "", "", fmt.Errorf("更新地址版本 %s 与校验地址 %s 或目标版本 %s 不一致", dlTag, csTag, expectedVersion)
	}
	if dlSource != csSource {
		return "", "", fmt.Errorf("更新下载地址来源 %s 与校验地址来源 %s 不一致", dlSource, csSource)
	}
	return dlTag, dlSource, nil
}
func (c *Client) parseReleaseAssetTag(rawURL, expectedAsset string) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	owner, repo, ok := strings.Cut(strings.Trim(strings.TrimSpace(c.Repo), "/"), "/")
	if err != nil || u == nil {
		return "", "", fmt.Errorf("必须使用 %s 的标准 HTTPS GitHub 或 CNB release 地址", c.Repo)
	}
	host := strings.ToLower(strings.TrimSpace(u.Host))
	if u.Scheme != "https" || u.User != nil || (host != "github.com" && host != "cnb.cool") || u.RawQuery != "" || u.Fragment != "" || !ok || owner == "" || repo == "" {
		return "", "", fmt.Errorf("必须使用 %s 的标准 HTTPS GitHub 或 CNB release 地址", c.Repo)
	}
	rawSegs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	segs := make([]string, len(rawSegs))
	for i, raw := range rawSegs {
		seg, err := url.PathUnescape(raw)
		if err != nil || seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `/\`) {
			return "", "", fmt.Errorf("release 地址路径包含非法片段")
		}
		segs[i] = seg
	}
	if host == "github.com" {
		if len(segs) != 6 {
			return "", "", fmt.Errorf("必须指向 %s 的 release asset", c.Repo)
		}
		if !strings.EqualFold(segs[0], owner) || !strings.EqualFold(segs[1], repo) || segs[2] != "releases" || segs[3] != "download" || segs[5] != expectedAsset {
			return "", "", fmt.Errorf("必须指向 %s 的 %s asset", c.Repo, expectedAsset)
		}
		return segs[4], "github", nil
	}
	if len(segs) != 7 {
		return "", "", fmt.Errorf("必须指向 %s 的 release asset", c.Repo)
	}
	if !strings.EqualFold(segs[0], owner) || !strings.EqualFold(segs[1], repo) || segs[2] != "-" || segs[3] != "releases" || segs[4] != "download" || segs[6] != expectedAsset {
		return "", "", fmt.Errorf("必须指向 %s 的 %s asset", c.Repo, expectedAsset)
	}
	return segs[5], "cnb", nil
}
func (c *Client) fetch(ctx context.Context, timeout time.Duration, rawURL, accept, errPrefix string, maxBytes int64, handle func(io.Reader) error) error {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	req.Header.Set("User-Agent", cmp.Or(strings.TrimSpace(c.UserAgent), defaultUserAgent))
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", errPrefix, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s: %s", errPrefix, cmp.Or(strings.TrimSpace(string(body)), fmt.Sprintf("状态码 %d", resp.StatusCode)))
	}
	if resp.ContentLength > maxBytes {
		return fmt.Errorf("%s: 文件过大 (%d bytes)", errPrefix, resp.ContentLength)
	}
	return handle(io.LimitReader(resp.Body, maxBytes+1))
}

func lookupChecksum(contents, filename string) (string, error) {
	found := ""
	for line := range strings.SplitSeq(contents, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || strings.TrimPrefix(strings.TrimPrefix(fields[1], "*"), "./") != filename {
			continue
		}
		digest := strings.ToLower(strings.TrimSpace(fields[0]))
		if !isValidSHA256Hex(digest) {
			return "", fmt.Errorf("%s 的校验和格式无效", filename)
		}
		if found != "" && found != digest {
			return "", fmt.Errorf("校验文件中存在冲突的 %s 校验和", filename)
		}
		found = digest
	}
	if found == "" {
		return "", fmt.Errorf("未找到 %s 的校验和", filename)
	}
	return found, nil
}
func isValidSHA256Hex(v string) bool {
	_, err := hex.DecodeString(v)
	return len(v) == 64 && err == nil
}
func copyAndSyncFile(f *os.File, dst io.Writer, src io.Reader, maxBytes int64) error {
	if n, err := io.Copy(dst, src); err != nil {
		return cmp.Or(err, f.Close())
	} else if maxBytes > 0 && n > maxBytes {
		return cmp.Or(fmt.Errorf("更新文件超过大小限制"), f.Close())
	}
	return cmp.Or(f.Sync(), f.Close())
}
func syncDirForUpdate(dir string) {
	if runtime.GOOS != "windows" {
		if f, err := os.Open(dir); err == nil {
			_ = f.Sync()
			_ = f.Close()
		}
	}
}
func replaceExecutable(targetPath, nextPath string) error {
	_, err := replaceExecutableForOS(runtime.GOOS, targetPath, nextPath)
	return err
}
func replaceExecutableForOS(goos, targetPath, nextPath string) (string, error) {
	dir, backupPath := filepath.Dir(targetPath), targetPath+".backup"
	if goos == "windows" {
		_ = os.Remove(backupPath)
		if _, err := os.Stat(backupPath); err == nil {
			backupPath = fmt.Sprintf("%s.old.%d", targetPath, os.Getpid())
			_ = os.Remove(backupPath)
		}
		if err := os.Rename(targetPath, backupPath); err != nil {
			return "", fmt.Errorf("备份当前二进制失败: %w", err)
		}
		if err := os.Rename(nextPath, targetPath); err != nil {
			_ = os.Rename(backupPath, targetPath)
			return "", fmt.Errorf("替换当前二进制失败: %w", err)
		}
		return backupPath, nil
	}
	source, err := os.Open(targetPath)
	if err != nil {
		return "", fmt.Errorf("备份当前二进制失败: %w", err)
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil {
		return "", fmt.Errorf("备份当前二进制失败: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(backupPath)+".*.tmp")
	if err != nil {
		return "", fmt.Errorf("备份当前二进制失败: %w", err)
	}
	if err = tmp.Chmod(info.Mode().Perm()); err == nil {
		err = copyAndSyncFile(tmp, tmp, source, 0)
	} else {
		_ = tmp.Close()
	}
	if err == nil {
		err = os.Rename(tmp.Name(), backupPath)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("备份当前二进制失败: %w", err)
	}
	if err := os.Rename(nextPath, targetPath); err != nil {
		return "", fmt.Errorf("替换当前二进制失败: %w", err)
	}
	syncDirForUpdate(dir)
	return backupPath, nil
}
func rememberReplacedExecutablePath(p string) { rememberReplacedExecutable(p, "") }
func rememberReplacedExecutable(p, backup string) {
	replacedExeMu.Lock()
	lastReplacedExecutablePath, lastBackupExecutablePath = strings.TrimSpace(p), strings.TrimSpace(backup)
	replacedExeMu.Unlock()
}
func rememberedReplacedExecutablePath() string {
	replacedExeMu.Lock()
	defer replacedExeMu.Unlock()
	return lastReplacedExecutablePath
}
func rememberedBackupExecutablePath() string {
	replacedExeMu.Lock()
	defer replacedExeMu.Unlock()
	return lastBackupExecutablePath
}
func RestoreExecutableBackup() error { return restoreExecutableBackupForOS(runtime.GOOS) }
func restoreExecutableBackupForOS(goos string) error {
	replacedExeMu.Lock()
	targetPath, backupPath := lastReplacedExecutablePath, lastBackupExecutablePath
	replacedExeMu.Unlock()
	if targetPath == "" {
		return fmt.Errorf("未记录待恢复的二进制路径")
	}
	backupPath = cmp.Or(backupPath, targetPath+".backup")
	if goos == "windows" {
		_ = os.Remove(targetPath)
	}
	if err := os.Rename(backupPath, targetPath); err != nil {
		return fmt.Errorf("恢复二进制备份失败: %w", err)
	}
	syncDirForUpdate(filepath.Dir(targetPath))
	rememberReplacedExecutable("", "")
	return nil
}
func CleanupDockerExecutableBackup() {
	if exePath, err := resolveExecutablePathFn(); DetectDeployMode() == DeployModeDocker && err == nil {
		if err := os.Remove(exePath + ".backup"); err != nil && !os.IsNotExist(err) {
			log.Printf("清理容器内旧二进制备份 %s.backup 失败: %v", exePath, err)
		}
	}
}
func resolveExecutablePath() (string, error) {
	if exePath, err := os.Executable(); err != nil {
		return "", fmt.Errorf("获取当前可执行文件路径失败: %w", err)
	} else {
		return filepath.EvalSymlinks(exePath)
	}
}
func AssetNameFor(kind Kind, goos, goarch string) string {
	goos, goarch = strings.ToLower(cmp.Or(strings.TrimSpace(goos), runtime.GOOS)), strings.ToLower(cmp.Or(strings.TrimSpace(goarch), runtime.GOARCH))
	if goarch == "arm" {
		goarch = "armv7"
	}
	if goos == "windows" {
		return fmt.Sprintf("cyber-monitor-%s-%s-%s.exe", kind, goos, goarch)
	}
	return fmt.Sprintf("cyber-monitor-%s-%s-%s", kind, goos, goarch)
}

func ValidReleaseVersion(version string) bool { return parseComparableVersion(version).valid }
func VersionsEqual(current, latest string) bool {
	current, latest = strings.TrimSpace(current), strings.TrimSpace(latest)
	if current == "" || latest == "" {
		return false
	}
	c, ok := compareVersions(current, latest)
	return current == latest || (ok && c == 0)
}
func HasVersionUpdate(current, latest string) bool {
	c, ok := compareVersions(current, latest)
	return ok && c < 0
}
func VersionCurrentOrNewer(current, latest string) bool {
	c, ok := compareVersions(current, latest)
	return VersionsEqual(current, latest) || (ok && c >= 0)
}
func compareVersions(a, b string) (int, bool) {
	va, vb := parseComparableVersion(a), parseComparableVersion(b)
	if !va.valid || !vb.valid {
		return 0, false
	}
	for i := range va.parts {
		if d := cmp.Compare(va.parts[i], vb.parts[i]); d != 0 {
			return d, true
		}
	}
	if len(va.prerelease) == 0 || len(vb.prerelease) == 0 {
		return cmp.Compare(len(vb.prerelease), len(va.prerelease)), true
	}
	for i := range min(len(va.prerelease), len(vb.prerelease)) {
		pa, pb := va.prerelease[i], vb.prerelease[i]
		if pa == pb {
			continue
		}
		an, errA := strconv.Atoi(pa)
		bn, errB := strconv.Atoi(pb)
		aNum, bNum := errA == nil && pa[0] != '-', errB == nil && pb[0] != '-'
		if aNum && bNum {
			return cmp.Compare(an, bn), true
		} else if aNum {
			return -1, true
		} else if bNum {
			return 1, true
		}
		return cmp.Compare(pa, pb), true
	}
	return cmp.Compare(len(va.prerelease), len(vb.prerelease)), true
}
func parseComparableVersion(value string) comparableVersion {
	m := semverRe.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return comparableVersion{}
	}
	v := comparableVersion{valid: true}
	for i := range 3 {
		if n, err := strconv.Atoi(cmp.Or(m[i+1], "0")); err != nil {
			return comparableVersion{}
		} else {
			v.parts[i] = n
		}
	}
	if m[4] != "" {
		v.prerelease = strings.Split(m[4], ".")
	}
	return v
}
func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return newDefaultHTTPClient()
}
