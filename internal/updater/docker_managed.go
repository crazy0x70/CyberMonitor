package updater

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/distribution/reference"
	dockertypes "github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	"github.com/docker/docker/errdefs"
)

const (
	dockerUpdateOptInEnvKey = "CM_ENABLE_DOCKER_UPDATE"
	containerVersionEnvKey  = "CM_VERSION"
	containerCommitEnvKey   = "CM_COMMIT"
	dockerDefaultSocketPath = "/var/run/docker.sock"
	dockerCleanupTimeout    = 30 * time.Second
)

var (
	mountInfoContainerIDPattern = regexp.MustCompile(`/containers/([a-f0-9]{64})/(?:hostname|hosts|resolv\.conf)\b`)
	cgroupContainerIDPattern    = regexp.MustCompile(`(?:^|[/:_-])(?:docker|cri-containerd|containerd)[-/]([a-f0-9]{64}|[a-f0-9]{12})(?:\.scope)?(?:$|[/:_.-])`)
	containerNameReplacer       = strings.NewReplacer("/", "-", ":", "-", "@", "-", ".", "-", "_", "-")
	dockerManagedProbeCache     struct {
		mu                      sync.Mutex
		until                   time.Time
		socketPath, containerID string
		err                     error
	}
)

type (
	DockerManagedUpdater struct {
		socketPath, socketSource, containerID, containerName, currentImage, helperImage string
		helperEntrypoint                                                                []string
		cli                                                                             *client.Client
	}
	dockerRollbackClient interface {
		ContainerRemove(context.Context, string, container.RemoveOptions) error
		ContainerRename(context.Context, string, string) error
		ContainerStart(context.Context, string, container.StartOptions) error
		NetworkDisconnect(context.Context, string, string, bool) error
	}
	dockerTargetImageClient interface {
		ImageInspect(context.Context, string, ...client.ImageInspectOption) (image.InspectResponse, error)
		ImagePull(context.Context, string, image.PullOptions) (io.ReadCloser, error)
	}
	dockerImageCleanupClient interface {
		ImageInspect(context.Context, string, ...client.ImageInspectOption) (image.InspectResponse, error)
		ImageRemove(context.Context, string, image.RemoveOptions) ([]image.DeleteResponse, error)
	}
)

func (u *DockerManagedUpdater) CurrentImage() string {
	if u == nil {
		return ""
	}
	return strings.TrimSpace(u.currentImage)
}
func (u *DockerManagedUpdater) Close() error {
	if u == nil || u.cli == nil {
		return nil
	}
	return u.cli.Close()
}
func CanDockerManagedUpdate() bool {
	_, _, err := probeDockerManagedUpdate()
	return err == nil
}
func CanCurrentDeployUpdate() bool { return CanSelfUpdate() || CanDockerManagedUpdate() }
func DetectUpdateMode() string {
	if DetectDeployMode() == DeployModeDocker {
		if CanDockerManagedUpdate() {
			return "docker-managed"
		}
		return string(DeployModeDocker)
	}
	if runtime.GOOS == "windows" {
		return "windows"
	}
	return string(DeployModeBinary)
}
func ResolveDockerTargetImage(currentImage, targetVersion string) (string, error) {
	currentImage, targetVersion = strings.TrimSpace(currentImage), strings.TrimSpace(targetVersion)
	if currentImage == "" || targetVersion == "" {
		return "", fmt.Errorf("当前 Docker 镜像或目标版本为空")
	}
	ref, err := reference.ParseAnyReference(currentImage)
	if err != nil {
		return "", fmt.Errorf("解析当前 Docker 镜像 %q 失败: %w", currentImage, err)
	}
	named, ok := ref.(reference.Named)
	if !ok {
		return "", fmt.Errorf("当前 Docker 镜像 %q 不是可打标签的仓库引用", currentImage)
	}
	if targetRef, err := reference.WithTag(reference.TrimNamed(named), "v"+strings.TrimPrefix(targetVersion, "v")); err != nil {
		return "", fmt.Errorf("生成目标 Docker 镜像标签失败: %w", err)
	} else {
		return targetRef.String(), nil
	}
}
func readContainerIDMatch(path string, re *regexp.Regexp) string {
	if raw, err := os.ReadFile(path); err == nil {
		if m := re.FindSubmatch(raw); len(m) >= 2 {
			return strings.TrimSpace(string(m[1]))
		}
	}
	return ""
}
func probeDockerManagedUpdate() (string, string, error) {
	if strings.TrimSpace(os.Getenv(dockerUpdateOptInEnvKey)) != "1" || DetectDeployMode() != DeployModeDocker {
		return "", "", fmt.Errorf("Docker 更新未启用或当前非 Docker 部署")
	}
	dockerManagedProbeCache.mu.Lock()
	defer dockerManagedProbeCache.mu.Unlock()
	if time.Now().Before(dockerManagedProbeCache.until) {
		return dockerManagedProbeCache.socketPath, dockerManagedProbeCache.containerID, dockerManagedProbeCache.err
	}
	sock, cid, err := cmp.Or(strings.TrimSpace(os.Getenv("CM_DOCKER_SOCKET")), dockerDefaultSocketPath), "", error(nil)
	if conn, dialErr := net.DialTimeout("unix", sock, 500*time.Millisecond); dialErr != nil {
		err = dialErr
	} else {
		_ = conn.Close()
		if cid = cmp.Or(strings.TrimSpace(os.Getenv("CM_CONTAINER_ID")), readContainerIDMatch("/proc/self/mountinfo", mountInfoContainerIDPattern), readContainerIDMatch("/proc/self/cgroup", cgroupContainerIDPattern)); cid == "" {
			err = fmt.Errorf("无法解析当前容器 ID")
		}
	}
	dockerManagedProbeCache.socketPath, dockerManagedProbeCache.containerID, dockerManagedProbeCache.err, dockerManagedProbeCache.until = sock, cid, err, time.Now().Add(2*time.Second)
	return sock, cid, err
}
func inspectValidatedContainer(ctx context.Context, cli *client.Client, id, subject string) (dockertypes.ContainerJSON, error) {
	if inspect, err := cli.ContainerInspect(ctx, id); err != nil {
		return dockertypes.ContainerJSON{}, fmt.Errorf("读取%s信息失败: %w", subject, err)
	} else if inspect.Config == nil || inspect.HostConfig == nil {
		return dockertypes.ContainerJSON{}, fmt.Errorf("%s缺少 Config 或 HostConfig 信息", subject)
	} else {
		return inspect, nil
	}
}
func NewDockerManagedUpdaterContext(ctx context.Context) (*DockerManagedUpdater, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	socketPath, containerID, err := probeDockerManagedUpdate()
	if err != nil {
		return nil, fmt.Errorf("Docker 一键更新不可用: %w", err)
	}
	cli, err := newDockerClient(socketPath)
	if err != nil {
		return nil, err
	}
	inspect, err := inspectValidatedContainer(ctx, cli, containerID, "当前容器")
	if err != nil {
		_ = cli.Close()
		return nil, err
	}
	idx := slices.IndexFunc(inspect.Mounts, func(m container.MountPoint) bool { return strings.TrimSpace(m.Destination) == socketPath })
	if idx < 0 || strings.TrimSpace(inspect.Mounts[idx].Source) == "" {
		_ = cli.Close()
		return nil, fmt.Errorf("当前容器未挂载 docker socket: %s", socketPath)
	}
	entrypoint := slices.Clone(inspect.Config.Entrypoint)
	if len(entrypoint) == 0 {
		entrypoint = []string{"/app/cyber-monitor"}
	}
	img := strings.TrimSpace(inspect.Config.Image)
	return &DockerManagedUpdater{socketPath: socketPath, socketSource: strings.TrimSpace(inspect.Mounts[idx].Source), containerID: inspect.ID, containerName: strings.TrimPrefix(inspect.Name, "/"), currentImage: img, helperImage: img, helperEntrypoint: entrypoint, cli: cli}, nil
}
func (u *DockerManagedUpdater) LaunchSelfContainerUpdate(ctx context.Context, targetImage, currentNodeID string) error {
	if u == nil || u.cli == nil || strings.TrimSpace(targetImage) == "" {
		return fmt.Errorf("docker updater 未初始化或缺少目标镜像")
	}
	targetImage = strings.TrimSpace(targetImage)
	if err := pullDockerImage(ctx, u.cli, targetImage); err != nil {
		return err
	}
	helperName, cfg, hostCfg := u.buildDockerUpdateHelperSpec(targetImage, currentNodeID, time.Now())
	resp, err := u.cli.ContainerCreate(ctx, cfg, hostCfg, nil, nil, helperName)
	if err != nil {
		return fmt.Errorf("创建 Docker 更新 helper 失败: %w", err)
	}
	if err := u.cli.ContainerStart(ctx, resp.ID, container.StartOptions{}); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerCleanupTimeout)
		defer cancel()
		if rmErr := u.cli.ContainerRemove(cleanupCtx, resp.ID, container.RemoveOptions{Force: true}); rmErr != nil && !errdefs.IsNotFound(rmErr) {
			return fmt.Errorf("启动 Docker 更新 helper 失败: %w；清理失败: %w", err, rmErr)
		}
		return fmt.Errorf("启动 Docker 更新 helper 失败: %w", err)
	}
	return nil
}
func (u *DockerManagedUpdater) buildDockerUpdateHelperSpec(targetImage, currentNodeID string, now time.Time) (string, *container.Config, *container.HostConfig) {
	return fmt.Sprintf("cm-update-helper-%s-%d", sanitizeContainerName(u.containerName), now.Unix()), &container.Config{
		Image: cmp.Or(strings.TrimSpace(targetImage), strings.TrimSpace(u.helperImage)), Entrypoint: slices.Clone(u.helperEntrypoint), Cmd: []string{"docker-recreate-helper"}, User: "0",
		Env: []string{
			"CM_RUNTIME_USER=root", dockerUpdateOptInEnvKey + "=1", "CM_DOCKER_SOCKET=" + dockerDefaultSocketPath,
			"CM_DOCKER_HELPER_TARGET_CONTAINER=" + u.containerID, "CM_DOCKER_HELPER_TARGET_IMAGE=" + targetImage,
			"CM_DOCKER_HELPER_NODE_ID=" + currentNodeID, "CM_DOCKER_HELPER_SOCKET_SOURCE=" + u.socketSource, "CM_DOCKER_HELPER_SOCKET_TARGET=" + dockerDefaultSocketPath,
		},
	}, &container.HostConfig{AutoRemove: true, NetworkMode: "none", Binds: []string{u.socketSource + ":" + dockerDefaultSocketPath}, RestartPolicy: container.RestartPolicy{Name: "no"}}
}

func RunDockerRecreateHelper(ctx context.Context) (err error) {
	targetID, targetImage := strings.TrimSpace(os.Getenv("CM_DOCKER_HELPER_TARGET_CONTAINER")), strings.TrimSpace(os.Getenv("CM_DOCKER_HELPER_TARGET_IMAGE"))
	if targetID == "" || targetImage == "" {
		return fmt.Errorf("缺少 helper 目标容器 ID 或目标镜像")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, stopSig := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
	defer stopSig()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	cli, err := newDockerClient(cmp.Or(strings.TrimSpace(os.Getenv("CM_DOCKER_HELPER_SOCKET_TARGET")), dockerDefaultSocketPath))
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	inspect, err := inspectValidatedContainer(ctx, cli, targetID, "目标容器")
	if err != nil {
		return err
	}
	targetImageID, err := ensureDockerTargetImageReady(ctx, cli, targetImage)
	if err != nil {
		return err
	}
	originalName := strings.TrimPrefix(inspect.Name, "/")
	cfg, hostCfg, netCfg, extraNetworks := buildReplacementSpec(inspect, targetImage, strings.TrimSpace(os.Getenv("CM_DOCKER_HELPER_NODE_ID")))
	created, err := cli.ContainerCreate(ctx, cfg, hostCfg, netCfg, nil, fmt.Sprintf("%s-next-%d", sanitizeContainerName(originalName), time.Now().Unix()))
	if err != nil {
		return fmt.Errorf("创建替换容器失败: %w", err)
	}
	needRollback, oldStopped, oldRenamed := true, false, false
	var connected []string
	defer func() {
		if needRollback {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), dockerCleanupTimeout)
			defer rbCancel()
			if rbErr := rollbackCreatedContainer(rbCtx, cli, created.ID, inspect.ID, originalName, oldStopped, oldRenamed, connected); rbErr != nil {
				err = errors.Join(err, fmt.Errorf("Docker 更新回滚失败: %w", rbErr))
			}
		}
	}()
	connectNetworks := func(withIPAM bool) error {
		for name, ep := range extraNetworks {
			if (ep != nil && ep.IPAMConfig != nil) == withIPAM {
				if err := cli.NetworkConnect(ctx, name, created.ID, ep); err != nil {
					return fmt.Errorf("连接附加网络 %s 失败: %w", name, err)
				}
				connected = append(connected, name)
			}
		}
		return nil
	}
	run := func(msg string, flag *bool, fn func() error) {
		if err == nil {
			if err = fn(); err != nil && msg != "" {
				err = fmt.Errorf("%s: %w", msg, err)
			} else if err == nil && flag != nil {
				*flag = true
			}
		}
	}
	stopTimeout := 20
	run("", nil, func() error {
		if ci, err := cli.ContainerInspect(ctx, created.ID); err != nil {
			return fmt.Errorf("读取替换容器镜像信息失败: %w", err)
		} else if actual := strings.TrimSpace(ci.Image); actual != targetImageID {
			return fmt.Errorf("镜像 ID 不匹配: got %s, want %s", actual, targetImageID)
		}
		return connectNetworks(false)
	})
	run("停止旧容器失败", &oldStopped, func() error { return cli.ContainerStop(ctx, inspect.ID, container.StopOptions{Timeout: &stopTimeout}) })
	run("", nil, func() error { return connectNetworks(true) })
	run("备份旧容器名称失败", &oldRenamed, func() error {
		return cli.ContainerRename(ctx, inspect.ID, fmt.Sprintf("%s-prev-%d", sanitizeContainerName(originalName), time.Now().Unix()))
	})
	run("恢复容器名称失败", nil, func() error { return cli.ContainerRename(ctx, created.ID, originalName) })
	run("启动新容器失败", nil, func() error { return cli.ContainerStart(ctx, created.ID, container.StartOptions{}) })
	run("替换容器未就绪", nil, func() error { return waitReplacementContainerReady(ctx, cli, created.ID) })
	if err != nil {
		return err
	}
	needRollback = false
	cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), dockerCleanupTimeout)
	defer cleanupCancel()
	if rmErr := cli.ContainerRemove(cleanupCtx, inspect.ID, container.RemoveOptions{Force: true}); rmErr != nil && !errdefs.IsNotFound(rmErr) {
		log.Printf("Docker 更新已完成，但清理旧容器失败 container=%s: %v", inspect.ID, rmErr)
	} else {
		cleanupOldImageAfterReplacement(cleanupCtx, cli, inspect.Image, inspect.Config.Image, targetImageID, targetImage)
	}
	return nil
}

func cleanupOldImageAfterReplacement(ctx context.Context, cli dockerImageCleanupClient, oldImageID, oldImageRef, targetImageID, targetImage string) {
	oldImageID, targetImageID = normalizeDockerImageID(oldImageID), normalizeDockerImageID(targetImageID)
	oldImageRef, targetImage = strings.TrimSpace(oldImageRef), strings.TrimSpace(targetImage)
	if cli == nil || oldImageID == "" || oldImageID == targetImageID {
		return
	}
	opts, removedRef := image.RemoveOptions{Force: false, PruneChildren: true}, false
	if oldImageRef != "" && !dockerImageRefsEqual(oldImageRef, targetImage) && normalizeDockerImageID(oldImageRef) != oldImageID {
		if refInspect, err := cli.ImageInspect(ctx, oldImageRef); err == nil && normalizeDockerImageID(refInspect.ID) == oldImageID {
			if _, rmErr := cli.ImageRemove(ctx, oldImageRef, opts); rmErr == nil {
				removedRef = true
			} else if errdefs.IsConflict(rmErr) {
				log.Printf("Docker 更新已完成，旧镜像仍被引用，跳过清理 image=%s id=%s: %v", oldImageRef, oldImageID, rmErr)
				return
			}
		}
	}
	idInspect, err := cli.ImageInspect(ctx, oldImageID)
	if err != nil {
		if errdefs.IsNotFound(err) && removedRef {
			log.Printf("Docker 更新已完成，已自动清理旧镜像 image=%s id=%s", oldImageRef, oldImageID)
		}
		return
	}
	targetRepo := cmp.Or(dockerImageRepoName(targetImage), dockerImageRepoName(oldImageRef))
	for _, raw := range idInspect.RepoTags {
		if tag := strings.TrimSpace(raw); tag != "" && tag != "<none>:<none>" && (dockerImageRefsEqual(tag, targetImage) || targetRepo == "" || dockerImageRepoName(tag) != targetRepo) {
			return
		}
	}
	if _, rmErr := cli.ImageRemove(ctx, oldImageID, opts); rmErr == nil {
		log.Printf("Docker 更新已完成，已自动清理旧镜像 id=%s", oldImageID)
	}
}
func dockerImageRepoName(ref string) string {
	if parsed, err := reference.ParseNormalizedNamed(strings.TrimSpace(ref)); err == nil {
		return reference.FamiliarName(parsed)
	}
	return ""
}
func dockerImageRefsEqual(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	pa, errA := reference.ParseNormalizedNamed(a)
	pb, errB := reference.ParseNormalizedNamed(b)
	return a == b || (errA == nil && errB == nil && reference.TagNameOnly(pa).String() == reference.TagNameOnly(pb).String())
}
func ensureDockerTargetImageReady(ctx context.Context, cli dockerTargetImageClient, targetImage string) (string, error) {
	if parsed, err := reference.ParseAnyReference(strings.TrimSpace(targetImage)); err == nil {
		_, digested := parsed.(reference.Digested)
		tagged, isTagged := parsed.(reference.Tagged)
		if digested || (isTagged && !strings.EqualFold(strings.TrimSpace(tagged.Tag()), "latest")) {
			if id, err := resolveDockerImageID(ctx, cli, targetImage); err == nil {
				return id, nil
			}
		}
	}
	if err := pullDockerImage(ctx, cli, targetImage); err != nil {
		return "", err
	}
	return resolveDockerImageID(ctx, cli, targetImage)
}
func rollbackCreatedContainer(ctx context.Context, cli dockerRollbackClient, createdID, oldID, originalName string, oldStopped, oldRenamed bool, connectedNetworks []string) error {
	var errs []error
	add := func(msg string, err error, ignoreNF bool) {
		if err != nil && (!ignoreNF || !errdefs.IsNotFound(err)) {
			errs = append(errs, fmt.Errorf("%s: %w", msg, err))
		}
	}
	for i := len(connectedNetworks) - 1; i >= 0; i-- {
		if name := strings.TrimSpace(connectedNetworks[i]); name != "" {
			add("断开替换容器附加网络 "+name+" 失败", cli.NetworkDisconnect(ctx, name, createdID, true), true)
		}
	}
	add("删除替换容器失败", cli.ContainerRemove(ctx, createdID, container.RemoveOptions{Force: true}), true)
	if oldRenamed {
		add("恢复旧容器名称失败", cli.ContainerRename(ctx, oldID, originalName), false)
	}
	if oldRenamed || oldStopped {
		add("重启旧容器失败", cli.ContainerStart(ctx, oldID, container.StartOptions{}), false)
	}
	return errors.Join(errs...)
}
func waitReplacementContainerReady(ctx context.Context, cli *client.Client, containerID string) error {
	const timeout = 120 * time.Second
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for runningSeen := false; ; {
		if inspect, err := cli.ContainerInspect(waitCtx, containerID); err == nil {
			st := inspect.State
			if st == nil || strings.TrimSpace(st.Error) != "" || st.Status == container.StateExited || st.Status == container.StateDead {
				return fmt.Errorf("替换容器状态异常: %+v", st)
			}
			ready, hasHealth := st.Running, false
			if st.Health != nil {
				if hs := strings.ToLower(strings.TrimSpace(st.Health.Status)); hs == container.Healthy {
					hasHealth = true
				} else if hs == container.Starting {
					ready, hasHealth = false, true
				} else if hs != "" && hs != container.NoHealthcheck {
					return fmt.Errorf("替换容器 healthcheck 异常: %s", st.Health.Status)
				}
			}
			if ready && (hasHealth || runningSeen) {
				return nil
			}
			runningSeen = ready
		} else if waitCtx.Err() == nil {
			return fmt.Errorf("读取替换容器状态失败: %w", err)
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("替换容器未在 %s 内就绪: %w", timeout, waitCtx.Err())
		case <-ticker.C:
		}
	}
}

func buildReplacementSpec(inspect dockertypes.ContainerJSON, targetImage, currentNodeID string) (*container.Config, *container.HostConfig, *network.NetworkingConfig, map[string]*network.EndpointSettings) {
	cfg := *inspect.Config
	cfg.Domainname, cfg.MacAddress, cfg.StopSignal, cfg.ArgsEscaped, cfg.NetworkDisabled, cfg.OnBuild, cfg.Shell, cfg.StopTimeout, cfg.Image = "", "", "", false, false, nil, nil, nil, targetImage
	if cfg.Hostname = strings.TrimSpace(cfg.Hostname); cfg.Hostname == shortContainerID(inspect.ID) {
		cfg.Hostname = ""
	}
	cfg.Env = slices.DeleteFunc(slices.Clone(cfg.Env), func(e string) bool {
		k, _, _ := strings.Cut(e, "=")
		k = strings.TrimSpace(k)
		return k == "CM_CONTAINER_ID" || k == containerVersionEnvKey || k == containerCommitEnvKey
	})
	if nodeID := strings.TrimSpace(currentNodeID); nodeID != "" {
		if !slices.ContainsFunc(cfg.Env, func(e string) bool {
			return strings.HasPrefix(e, "CM_NODE_ID=") && strings.TrimSpace(strings.TrimPrefix(e, "CM_NODE_ID=")) != ""
		}) {
			if i := slices.IndexFunc(cfg.Env, func(e string) bool { return strings.HasPrefix(e, "CM_NODE_ID=") }); i >= 0 {
				cfg.Env[i] = "CM_NODE_ID=" + nodeID
			} else {
				cfg.Env = append(cfg.Env, "CM_NODE_ID="+nodeID)
			}
		}
	}
	hc := *inspect.HostConfig
	hc.AutoRemove = false
	if hc.UTSMode.IsHost() || hc.NetworkMode.IsHost() || hc.NetworkMode.IsContainer() {
		cfg.Hostname = ""
	}
	if hc.NetworkMode.IsContainer() {
		cfg.ExposedPorts = nil
	}
	netCfg, extra := buildReplacementNetworking(inspect)
	return &cfg, &hc, netCfg, extra
}
func buildReplacementNetworking(inspect dockertypes.ContainerJSON) (*network.NetworkingConfig, map[string]*network.EndpointSettings) {
	mode := strings.TrimSpace(string(inspect.HostConfig.NetworkMode))
	if mode == "host" || mode == "none" || strings.HasPrefix(mode, "container:") || inspect.NetworkSettings == nil || len(inspect.NetworkSettings.Networks) == 0 {
		return nil, nil
	}
	nets, primary, shortID := inspect.NetworkSettings.Networks, "", shortContainerID(inspect.ID)
	if _, ok := nets[mode]; ok {
		primary = mode
	} else if _, ok := nets["bridge"]; mode == "default" && ok {
		primary = "bridge"
	} else if len(nets) == 1 {
		for name := range nets {
			primary = name
		}
	}
	var netCfg *network.NetworkingConfig
	var extra map[string]*network.EndpointSettings
	for name, ep := range nets {
		var copied *network.EndpointSettings
		if ep != nil {
			copied = &network.EndpointSettings{MacAddress: ep.MacAddress, GwPriority: ep.GwPriority, DriverOpts: maps.Clone(ep.DriverOpts), Links: slices.Clone(ep.Links), Aliases: slices.DeleteFunc(slices.Clone(ep.Aliases), func(a string) bool { return shortID != "" && a == shortID })}
			if ep.IPAMConfig != nil {
				c := *ep.IPAMConfig
				c.LinkLocalIPs = slices.Clone(c.LinkLocalIPs)
				copied.IPAMConfig = &c
			}
		}
		if name == primary {
			netCfg = &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{name: copied}}
		} else {
			if extra == nil {
				extra = make(map[string]*network.EndpointSettings)
			}
			extra[name] = copied
		}
	}
	return netCfg, extra
}

func newDockerClient(socketPath string) (*client.Client, error) {
	return client.NewClientWithOpts(client.WithHost("unix://"+cmp.Or(strings.TrimSpace(socketPath), dockerDefaultSocketPath)), client.WithAPIVersionNegotiation())
}
func pullDockerImage(ctx context.Context, cli dockerTargetImageClient, targetImage string) error {
	pullCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	reader, err := cli.ImagePull(pullCtx, targetImage, image.PullOptions{})
	if err != nil {
		return fmt.Errorf("拉取目标镜像失败: %w", err)
	}
	defer reader.Close()
	for dec := json.NewDecoder(reader); ; {
		var ev struct {
			Error       string
			ErrorDetail struct{ Message string }
		}
		if err := dec.Decode(&ev); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("读取 Docker 拉取响应失败: %w", err)
		}
		if msg := cmp.Or(strings.TrimSpace(ev.Error), strings.TrimSpace(ev.ErrorDetail.Message)); msg != "" {
			return fmt.Errorf("拉取目标镜像失败: %s", msg)
		}
	}
}
func resolveDockerImageID(ctx context.Context, cli dockerTargetImageClient, imageRef string) (string, error) {
	if inspect, err := cli.ImageInspect(ctx, strings.TrimSpace(imageRef)); err != nil {
		return "", fmt.Errorf("读取目标镜像 ID 失败: %w", err)
	} else if id := normalizeDockerImageID(inspect.ID); id != "" {
		return id, nil
	}
	return "", fmt.Errorf("目标镜像缺少有效 image ID")
}
func normalizeDockerImageID(v string) string {
	if digest, ok := strings.CutPrefix(strings.TrimSpace(v), "sha256:"); ok && isValidSHA256Hex(digest) && digest == strings.ToLower(digest) {
		return "sha256:" + digest
	}
	return ""
}
func shortContainerID(id string) string {
	return strings.TrimSpace(id)[:min(len(strings.TrimSpace(id)), 12)]
}
func sanitizeContainerName(v string) string {
	return containerNameReplacer.Replace(cmp.Or(strings.TrimSpace(strings.TrimPrefix(v, "/")), "cyber-monitor"))
}
