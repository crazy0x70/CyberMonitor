package cmdutil

import (
	"cmp"
	"context"
	"errors"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func EnvOrDefault(key, def string) string { return cmp.Or(strings.TrimSpace(os.Getenv(key)), def) }
func DefaultDataDir() string              { return "./data" }
func RunNoopService(string, string, time.Duration, func(context.Context) error) (bool, error) {
	return false, nil
}
func envParse[T any](key string, def T, parse func(string) (T, error), badFmt string) T {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if parsed, err := parse(v); err == nil {
			return parsed
		} else {
			log.Printf(badFmt, key, v, err, def)
		}
	}
	return def
}
func EnvDuration(key string, def time.Duration) time.Duration {
	return envParse(key, def, time.ParseDuration, "环境变量 %s=%q 解析失败（%v），使用默认值 %s")
}
func EnvBool(key string, def bool) bool {
	return envParse(key, def, strconv.ParseBool, "环境变量 %s=%q 不是合法布尔值（%v），使用默认值 %v")
}
func ParseCommaList(raw string) []string {
	out := []string{}
	for p := range strings.SplitSeq(raw, ",") {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}
func DefaultHostname() string {
	h, _ := os.Hostname()
	return cmp.Or(h, "node")
}
func NormalizeListen(value string) string {
	if v := strings.TrimSpace(value); v == "" || strings.Contains(v, ":") {
		return v
	}
	return ":" + strings.TrimSpace(value)
}
func MustListen(flagName, value string) string {
	addr := NormalizeListen(value)
	if addr == "" {
		return ""
	}
	if _, port, err := net.SplitHostPort(addr); err != nil {
		log.Fatalf("-%s 值 %q 不是合法监听地址: %v", flagName, addr, err)
	} else if port != "" {
		if _, err := net.LookupPort("tcp", port); err != nil {
			log.Fatalf("-%s 值 %q 端口 %q 不是合法端口: %v", flagName, addr, port, err)
		}
	}
	return addr
}
func RunApp(serviceFn func() (bool, error), run func(context.Context) error, ignoreCanceled bool, svcErrFmt, runErrFmt string) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	forced := make(chan os.Signal, 2)
	signal.Notify(forced, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(forced)
	go func() {
		<-forced
		<-forced
		log.Fatalf("再次收到退出信号，强制终止")
	}()
	if handled, err := serviceFn(); handled && err != nil {
		log.Fatalf(svcErrFmt, err)
	} else if handled {
		return
	}
	if err := run(ctx); err != nil && (!ignoreCanceled || !errors.Is(err, context.Canceled)) {
		log.Fatalf(runErrFmt, err)
	}
}
