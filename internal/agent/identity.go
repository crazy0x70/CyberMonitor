package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/google/uuid"
)

const (
	defaultNodeIDFileName     = ".cybermonitor-node-id"
	defaultAgentTokenFileName = ".cybermonitor-agent-token"
	maxNodeIDBytes            = 128
)

type NodeIDOptions struct {
	Explicit     string
	ExplicitFile string
	IsDocker     bool
	HostRoot     string
}

type nodeRegisterResponse struct {
	NodeID     string `json:"node_id"`
	AgentToken string `json:"agent_token"`
}

var newRandomNodeUUID = uuid.NewRandom

func ResolveAgentTokenFilePath(explicit string) (string, error) {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed, nil
	}
	return defaultAgentTokenHomePath()
}

func defaultStateHomePath(fileName string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	home = strings.TrimSpace(home)
	if home == "" {
		return "", fmt.Errorf("resolve home dir: empty home dir")
	}
	return filepath.Join(home, fileName), nil
}

func ResolveOrCreateNodeIDWithOptions(opts NodeIDOptions) (string, error) {
	opts = normalizeNodeIDOptions(opts)
	nodeID, err := resolveNodeID(opts)
	if err == nil {
		if opts.Explicit != "" && opts.ExplicitFile != "" {
			existing, readErr := readTrimmedFile(opts.ExplicitFile)
			if readErr != nil || existing != nodeID {
				if writeErr := writeTrimmedFile(opts.ExplicitFile, nodeID); writeErr != nil {
					log.Printf("警告: 无法将显式节点 ID 写入 %s: %v", opts.ExplicitFile, writeErr)
				}
			}
		}
		return nodeID, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	targetPath, err := resolveNodeIDCreatePath(opts)
	if err != nil {
		return "", err
	}

	nodeID, err = generateRandomNodeUUID()
	if err != nil {
		return "", err
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return "", fmt.Errorf("generated node id is empty")
	}
	if err := writeTrimmedFile(targetPath, nodeID); err != nil {
		return "", err
	}
	return nodeID, nil
}

func normalizeNodeIDOptions(opts NodeIDOptions) NodeIDOptions {
	opts.Explicit = strings.TrimSpace(opts.Explicit)
	opts.ExplicitFile = strings.TrimSpace(opts.ExplicitFile)
	opts.HostRoot = strings.TrimSpace(opts.HostRoot)
	return opts
}

func validateNodeID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", fmt.Errorf("节点 ID 不能为空: %w", os.ErrInvalid)
	}
	if len(id) > maxNodeIDBytes {
		return "", fmt.Errorf("节点 ID 长度超过 %d 字节: %w", maxNodeIDBytes, os.ErrInvalid)
	}
	if id == "." || id == ".." || filepath.IsAbs(id) || strings.HasPrefix(id, "/") || strings.HasPrefix(id, `\`) || strings.ContainsAny(id, `/\`) {
		return "", fmt.Errorf("节点 ID %q 包含非法路径字符: %w", id, os.ErrInvalid)
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("节点 ID %q 包含非法控制字符: %w", id, os.ErrInvalid)
		}
	}
	return id, nil
}

func resolveNodeID(opts NodeIDOptions) (string, error) {
	if opts.Explicit != "" {
		return validateNodeID(opts.Explicit)
	}

	if opts.ExplicitFile != "" {
		value, err := readTrimmedFile(opts.ExplicitFile)
		if err != nil {
			return "", err
		}
		validated, err := validateNodeID(value)
		if err != nil {
			return "", fmt.Errorf("节点 ID 文件 %s 无效: %w", opts.ExplicitFile, err)
		}
		return validated, nil
	}

	homePath, homeErr := defaultNodeIDHomePath()
	if homeErr == nil {
		value, err := readTrimmedFile(homePath)
		switch {
		case err == nil:
			validated, valErr := validateNodeID(value)
			if valErr == nil {
				return validated, nil
			}
			if !errors.Is(valErr, os.ErrInvalid) {
				return "", valErr
			}
		case errors.Is(err, os.ErrNotExist), errors.Is(err, os.ErrInvalid):
		default:
			return "", err
		}
	}

	if opts.IsDocker {
		if strings.TrimSpace(opts.HostRoot) == "" {
			log.Printf("警告: Docker 部署未挂载宿主机目录(如 -v /:/host:ro)，节点身份将写入容器可写层，容器重建后会生成新节点；请挂载宿主机目录或用 CM_NODE_ID_FILE/CM_NODE_ID 固定节点 ID")
		} else {
			value, err := resolveStableDockerNodeID(opts.HostRoot)
			switch {
			case err == nil:
				return value, nil
			case !errors.Is(err, os.ErrNotExist):
				return "", err
			}
			log.Printf("警告: 宿主机目录 %s 下无可读指纹源，容器重建后将生成新节点；请用 CM_NODE_ID_FILE/CM_NODE_ID 固定节点 ID", opts.HostRoot)
		}
	}

	return "", os.ErrNotExist
}

func resolveNodeIDCreatePath(opts NodeIDOptions) (string, error) {
	if opts.ExplicitFile != "" {
		return opts.ExplicitFile, nil
	}
	return defaultNodeIDHomePath()
}

func defaultNodeIDHomePath() (string, error) {
	return defaultStateHomePath(defaultNodeIDFileName)
}

func defaultAgentTokenHomePath() (string, error) {
	return defaultStateHomePath(defaultAgentTokenFileName)
}

func resolveStableDockerNodeID(hostRoot string) (string, error) {
	fingerprint, err := readStableHostFingerprint(hostRoot)
	if err != nil {
		return "", err
	}
	return deriveStableNodeIDFromFingerprint(fingerprint), nil
}

func readStableHostFingerprint(hostRoot string) (string, error) {
	root := filepath.Clean(strings.TrimSpace(hostRoot))
	if root == "" || root == "." {
		return "", os.ErrNotExist
	}

	readSource := func(relPath string) (string, bool) {
		value, err := readHostRootTrimmedFile(root, relPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrInvalid) {
				log.Printf("机器指纹源 %s 不可读，指纹跳过该源: %v", filepath.Join(root, relPath), err)
			}
			return "", false
		}
		if isPlaceholderFingerprintValue(value) {
			return "", false
		}
		return value, true
	}

	// Tier 1: OS machine-id (world-readable 0444 across root & non-root cm user,
	// unaffected by hostname renames or enabling/disabling SMART root privileges).
	if value, ok := readSource(filepath.Join("etc", "machine-id")); ok {
		return "machine-id=" + value, nil
	}
	if value, ok := readSource(filepath.Join("var", "lib", "dbus", "machine-id")); ok {
		return "machine-id=" + value, nil
	}

	// Tier 2: hardware DMI identifiers for minimal hosts without machine-id.
	if value, ok := readSource(filepath.Join("sys", "class", "dmi", "id", "product_uuid")); ok {
		return "product-uuid=" + value, nil
	}
	var serials []string
	if value, ok := readSource(filepath.Join("sys", "class", "dmi", "id", "product_serial")); ok {
		serials = append(serials, "product-serial="+value)
	}
	if value, ok := readSource(filepath.Join("sys", "class", "dmi", "id", "board_serial")); ok {
		serials = append(serials, "board-serial="+value)
	}
	if len(serials) > 0 {
		return strings.Join(serials, "\n"), nil
	}

	// Tier 3: non-generic host hostname as last resort.
	if value, ok := readSource(filepath.Join("etc", "hostname")); ok && !isGenericHostname(value) {
		return "hostname=" + value, nil
	}

	// 全部指纹源不可读时不得用机器无关的占位符生成指纹（不同宿主会哈希出同一
	// node ID），必须走 os.ErrNotExist → 随机 node id + 告警路径。
	log.Printf("机器指纹源目录 %s 下无可读指纹源，将退回随机 node id（请检查宿主机目录挂载）", root)
	return "", os.ErrNotExist
}

func readHostRootTrimmedFile(hostRoot, relativePath string) (string, error) {
	resolved, err := resolveHostRootPath(hostRoot, relativePath)
	if err != nil {
		return "", err
	}
	return readTrimmedFile(resolved)
}

func resolveHostRootPath(hostRoot, relativePath string) (string, error) {
	root := filepath.Clean(strings.TrimSpace(hostRoot))
	if root == "" || root == "." {
		return "", os.ErrNotExist
	}
	current := filepath.Join(root, filepath.Clean(relativePath))
	for depth := 0; depth < 8; depth++ {
		current = filepath.Clean(current)
		rel, err := filepath.Rel(root, current)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", os.ErrPermission
		}
		info, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return current, nil
		}
		target, err := os.Readlink(current)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			current = filepath.Join(root, strings.TrimPrefix(filepath.Clean(target), string(filepath.Separator)))
		} else {
			current = filepath.Join(filepath.Dir(current), target)
		}
	}
	return "", os.ErrInvalid
}

func isPlaceholderFingerprintValue(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return true
	}
	switch lower {
	case "none", "n/a", "na", "null", "unknown", "invalid", "uninitialized",
		"not specified", "not settable", "not present", "not available",
		"default string", "to be filled by o.e.m.", "to be filled by oem",
		"system serial number", "system product name", "chassis serial number",
		"base board serial number", "board serial number", "empty",
		"00000000-0000-0000-0000-000000000000",
		"ffffffff-ffff-ffff-ffff-ffffffffffff":
		return true
	}
	allZeroOrF := true
	for _, r := range lower {
		if r != '0' && r != 'f' && r != '-' && r != ' ' {
			allZeroOrF = false
			break
		}
	}
	return allZeroOrF
}

func isGenericHostname(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "localhost", "localhost.localdomain", "localhost4", "localhost6":
		return true
	default:
		return false
	}
}

func deriveStableNodeIDFromFingerprint(fingerprint string) string {
	return uuid.NewSHA1(
		uuid.NameSpaceURL,
		[]byte("cybermonitor-node:"+strings.TrimSpace(fingerprint)),
	).String()
}

func loadPersistedAgentToken(filePath string) (string, error) {
	value, err := readTrimmedFile(filePath)
	if err != nil {
		return "", err
	}
	tightenSecretFileMode(filePath)
	return value, nil
}

func tightenSecretFileMode(filePath string) {
	if runtime.GOOS == "windows" {
		return
	}
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return
	}
	info, err := os.Stat(trimmed)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	if info.Mode().Perm()&0o077 != 0 {
		_ = os.Chmod(trimmed, 0o600)
	}
}

func persistAgentToken(filePath, token string) error {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return fmt.Errorf("agent token is empty")
	}
	return writeTrimmedFile(filePath, trimmed)
}

func registerNodeToken(ctx context.Context, client *http.Client, endpoint, nodeID, bootstrapToken string) (string, error) {
	nodeID = strings.TrimSpace(nodeID)
	bootstrapToken = strings.TrimSpace(bootstrapToken)
	if nodeID == "" {
		return "", fmt.Errorf("node id required")
	}
	if bootstrapToken == "" {
		return "", fmt.Errorf("bootstrap token required")
	}
	target, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("register endpoint 无效: %w", err)
	}
	query := target.Query()
	query.Set("node_id", nodeID)
	target.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-AGENT-TOKEN", bootstrapToken)
	var payload nodeRegisterResponse
	if err := performAgentRequest(client, req, "register", func(body io.Reader) error {
		return decodeAgentResponseJSON(body, &payload, "register response has trailing data")
	}); err != nil {
		return "", err
	}
	if strings.TrimSpace(payload.AgentToken) == "" {
		return "", fmt.Errorf("register response missing agent token")
	}
	return strings.TrimSpace(payload.AgentToken), nil
}

func readTrimmedFile(filePath string) (string, error) {
	trimmedPath := strings.TrimSpace(filePath)
	if trimmedPath == "" {
		return "", os.ErrNotExist
	}
	data, err := os.ReadFile(trimmedPath)
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff"))
	if trimmed == "" {
		return "", fmt.Errorf("文件 %s 内容为空: %w", trimmedPath, os.ErrInvalid)
	}
	return trimmed, nil
}

func writeTrimmedFile(filePath, value string) error {
	trimmedPath := strings.TrimSpace(filePath)
	if trimmedPath == "" {
		return fmt.Errorf("file path required")
	}
	trimmedValue := strings.TrimSpace(value)
	if trimmedValue == "" {
		return fmt.Errorf("file value required")
	}
	dir := filepath.Dir(trimmedPath)
	if _, statErr := os.Stat(dir); statErr != nil {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(trimmedPath)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(trimmedValue + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, trimmedPath); err != nil {
		return err
	}
	committed = true
	syncStateParentDir(dir)
	return nil
}

func syncStateParentDir(dir string) {
	handle, err := os.Open(dir)
	if err != nil {
		return
	}
	defer handle.Close()
	_ = handle.Sync()
}

func generateRandomNodeUUID() (string, error) {
	id, err := newRandomNodeUUID()
	if err != nil {
		return "", fmt.Errorf("generate node uuid: %w", err)
	}
	return id.String(), nil
}
