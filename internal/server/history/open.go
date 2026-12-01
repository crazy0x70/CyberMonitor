package history

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/prometheus/tsdb"
)

func openTSDBWithRecovery(dir string, opts *tsdb.Options) (*tsdb.DB, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	db, err := tsdb.Open(dir, nil, nil, opts, nil)
	if err == nil {
		return db, nil
	}
	if isNonRecoverableTSDBOpenError(err) {
		return nil, err
	}

	quarantineDir := fmt.Sprintf("%s.corrupt-%s", dir, time.Now().UTC().Format("20060102T150405.000000000Z"))
	if renameErr := os.Rename(dir, quarantineDir); renameErr != nil {
		return nil, fmt.Errorf("tsdb open failed (%w); quarantine failed: %v", err, renameErr)
	}
	log.Printf("history TSDB %s 打开失败（%v），已将损坏目录隔离至 %s 并重建", dir, err, quarantineDir)

	if mkdirErr := os.MkdirAll(dir, 0o755); mkdirErr != nil {
		return nil, mkdirErr
	}
	return tsdb.Open(dir, nil, nil, opts, nil)
}

func isNonRecoverableTSDBOpenError(err error) bool {
	if err == nil {
		return false
	}
	if os.IsPermission(err) || errors.Is(err, os.ErrPermission) ||
		errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) ||
		errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.EROFS) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "lockfile") ||
		strings.Contains(lower, "already locked") ||
		strings.Contains(lower, "resource temporarily unavailable") ||
		strings.Contains(lower, "permission denied")
}
