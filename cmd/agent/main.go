package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"cyber_monitor/internal/agent"
	"cyber_monitor/internal/cmdutil"
	"cyber_monitor/internal/updater"
)

var Version, Commit, BuildTime = "dev", "none", "unknown"

func main() {
	if updater.MaybeRunWindowsRestartHelper() {
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "docker-recreate-helper" {
		if err := updater.RunDockerRecreateHelper(context.Background()); err != nil {
			log.Fatalf("Docker helper 执行失败: %v", err)
		}
		return
	}
	var cfg agent.Config
	showVersion := flag.Bool("version", false, "输出版本信息")
	flag.StringVar(&cfg.ServerURL, "server-url", cmdutil.EnvOrDefault("CM_SERVER_URL", ""), "Agent 接入地址（public 入口）")
	flag.DurationVar(&cfg.Interval, "interval", cmdutil.EnvDuration("CM_INTERVAL", time.Second), "采样间隔")
	nodeID := flag.String("node-id", cmdutil.EnvOrDefault("CM_NODE_ID", ""), "节点 ID")
	nodeName := flag.String("node-name", cmdutil.EnvOrDefault("CM_NODE_NAME", ""), "节点名称")
	flag.StringVar(&cfg.NodeAlias, "node-alias", cmdutil.EnvOrDefault("CM_NODE_ALIAS", ""), "节点显示名称")
	flag.StringVar(&cfg.NodeGroup, "node-group", cmdutil.EnvOrDefault("CM_NODE_GROUP", ""), "节点分组")
	nodeIDFile := flag.String("node-id-file", cmdutil.EnvOrDefault("CM_NODE_ID_FILE", ""), "节点 ID 持久化文件")
	flag.StringVar(&cfg.AgentToken, "agent-token", cmdutil.EnvOrDefault("CM_AGENT_TOKEN", ""), "Agent Token")
	agentTokenFile := flag.String("agent-token-file", cmdutil.EnvOrDefault("CM_AGENT_TOKEN_FILE", ""), "Agent 专属凭据持久化文件")
	flag.BoolVar(&cfg.DisableUpdate, "disable-update", cmdutil.EnvBool("CM_DISABLE_UPDATE", false), "禁用服务端下发的 Agent 远程更新")
	flag.BoolVar(&cfg.AllowPrivateRemoteTests, "allow-private-remote-tests", cmdutil.EnvBool("CM_ALLOW_PRIVATE_REMOTE_TESTS", false), "允许服务端下发内网网络测试目标")
	netIface := flag.String("net-iface", cmdutil.EnvOrDefault("CM_NET_IFACE", ""), "采集指定网卡(逗号分隔)")
	netTestsRaw := flag.String("net-tests", cmdutil.EnvOrDefault("CM_NET_TESTS", ""), "网络测试目标列表(逗号分隔): host[:port] | icmp:host | tcp:host[:port] | 名称@目标 | 名称 目标; IPv6 用方括号, 如 \"DNS@tcp:1.1.1.1:443,DNS tcp:1.1.1.1:443\"")
	flag.DurationVar(&cfg.TestInterval, "test-interval", cmdutil.EnvDuration("CM_TEST_INTERVAL", agent.DefaultTestInterval), "网络测试间隔")
	flag.StringVar(&cfg.HostRoot, "host-root", cmdutil.EnvOrDefault("CM_HOST_ROOT", "/host"), "宿主机挂载根目录")
	flag.Parse()
	cfg.AgentVersion = updater.ResolveRuntimeVersion(Version, os.Getenv("CM_VERSION"))
	if *showVersion {
		fmt.Printf("CyberMonitor Agent %s (commit %s, build %s)\n", cfg.AgentVersion, updater.ResolveRuntimeCommit(Commit, os.Getenv("CM_COMMIT")), BuildTime)
		return
	}
	if cfg.ServerURL == "" {
		log.Fatal("必须指定 Agent 接入地址: -server-url 或 CM_SERVER_URL")
	}
	isDocker := updater.DetectDeployMode() == updater.DeployModeDocker
	var err error
	if cfg.NodeID, err = agent.ResolveOrCreateNodeIDWithOptions(agent.NodeIDOptions{Explicit: *nodeID, ExplicitFile: *nodeIDFile, IsDocker: isDocker, HostRoot: cfg.HostRoot}); err != nil {
		log.Fatalf("初始化节点 ID 失败: %v", err)
	}
	cfg.NodeName = cmp.Or(strings.TrimSpace(*nodeName), cmdutil.DefaultHostname())
	if cfg.TokenFile, err = agent.ResolveAgentTokenFilePathWithOptions(agent.TokenFileOptions{Explicit: *agentTokenFile, IsDocker: isDocker}); err != nil {
		log.Fatalf("解析 Agent 凭据文件失败: %v", err)
	}
	cfg.TokenFileExplicit, cfg.NetIfaces, cfg.NetTests = strings.TrimSpace(*agentTokenFile) != "", cmdutil.ParseCommaList(*netIface), agent.ParseNetTests(*netTestsRaw)
	if strings.TrimSpace(*netTestsRaw) != "" && len(cfg.NetTests) == 0 {
		log.Fatalf("-net-tests 配置无效，未解析出任何测试项: %q", *netTestsRaw)
	}
	run := func(ctx context.Context) error { return agent.Run(ctx, cfg) }
	cmdutil.RunApp(func() (bool, error) {
		return maybeRunWindowsService("CyberMonitorAgent", "Agent ", 20*time.Second, run)
	}, run, true, "Agent 服务启动失败: %v", "Agent 运行失败: %v")
}
