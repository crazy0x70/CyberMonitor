package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"cyber_monitor/internal/cmdutil"
	"cyber_monitor/internal/server"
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
	var cfg server.Config
	showVersion := flag.Bool("version", false, "输出版本信息")
	resetPassword := flag.Bool("reset-password", false, "重置管理员密码")
	flag.StringVar(&cfg.Addr, "listen", cmdutil.EnvOrDefault("CM_LISTEN", ":25012"), "管理端监听地址")
	flag.StringVar(&cfg.PublicAddr, "public-listen", cmdutil.EnvOrDefault("CM_PUBLIC_LISTEN", ""), "展示页监听端口(可选，直接填写端口号；留空则与管理端一致)")
	flag.StringVar(&cfg.AdminUser, "admin-user", cmdutil.EnvOrDefault("CM_ADMIN_USER", ""), "管理端用户名")
	flag.StringVar(&cfg.AdminPass, "admin-pass", cmdutil.EnvOrDefault("CM_ADMIN_PASS", ""), "管理端密码")
	flag.StringVar(&cfg.AdminPath, "admin-path", cmdutil.EnvOrDefault("CM_ADMIN_PATH", ""), "管理后台路径")
	flag.StringVar(&cfg.JWTSecret, "jwt-secret", cmdutil.EnvOrDefault("CM_JWT_SECRET", ""), "JWT 密钥")
	flag.StringVar(&cfg.AgentToken, "agent-token", cmdutil.EnvOrDefault("CM_AGENT_TOKEN", ""), "Agent Token")
	flag.StringVar(&cfg.DataDir, "data-dir", cmdutil.EnvOrDefault("CM_DATA_DIR", cmdutil.DefaultDataDir()), "数据目录")
	flag.BoolVar(&cfg.TrustedProxyHeaders, "trust-proxy-headers", cmdutil.EnvBool("CM_TRUST_PROXY_HEADERS", false), "信任反向代理设置的 X-Forwarded-* 头")
	flag.Parse()
	cfg.Version, cfg.Commit = updater.ResolveRuntimeVersion(Version, os.Getenv("CM_VERSION")), updater.ResolveRuntimeCommit(Commit, os.Getenv("CM_COMMIT"))
	if *showVersion {
		fmt.Printf("CyberMonitor Server %s (commit %s, build %s)\n", cfg.Version, cfg.Commit, BuildTime)
		return
	}
	if *resetPassword {
		res, err := server.ResetAdminPassword(cfg.DataDir)
		if err != nil {
			log.Fatalf("重置密码失败: %v", err)
		}
		fmt.Printf("管理员账号: %s\n管理员新密码: %s\n管理后台路径: %s\n", res.AdminUser, res.AdminPass, res.AdminPath)
		return
	}
	cfg.Addr, cfg.PublicAddr = cmdutil.MustListen("listen", cfg.Addr), cmdutil.MustListen("public-listen", cfg.PublicAddr)
	run := func(ctx context.Context) error { return server.Run(ctx, cfg) }
	cmdutil.RunApp(func() (bool, error) {
		return maybeRunWindowsService("CyberMonitorServer", "服务", 30*time.Second, run)
	}, run, false, "服务启动失败: %v", "服务启动失败: %v")
}
