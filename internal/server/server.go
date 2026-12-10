package server

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"html"
	"io"
	"io/fs"
	"log"
	"maps"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"cyber_monitor/internal/agentrpc"
	"cyber_monitor/internal/cmdutil"
	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/netguard"
	"cyber_monitor/internal/server/history"
	"cyber_monitor/internal/updater"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	gopsutilLoad "github.com/shirou/gopsutil/v4/load"
	gopsutilMem "github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

const (
	maxJSONBodySize, maxPublicRequestBodySize                  = 4 * 1024 * 1024, 16 * 1024 * 1024
	wsMaxClientMessageBytes, wsSendQueueSize                   = 4 * 1024, 8
	wsWriteWait, wsPongWait, wsPingPeriod                      = 10 * time.Second, 60 * time.Second, 20 * time.Second
	wsAppHeartbeatInterval, agentIngestWindow                  = 15 * time.Second, time.Second
	agentUpdateStatePending, agentUpdateStateUpdating          = "pending", "updating"
	agentUpdateStateRestarting, agentUpdateStateSucceeded      = "restarting", "succeeded"
	agentUpdateStateFailed                                     = "failed"
	defaultAgentIngestLimit, maxNetworkTestsPerNode            = 2, 128
	maxLoginUsernameLen, maxAgentRateEntries                   = 256, 8192
	nodeStatusOnline, nodeStatusOffline                        = "online", "offline"
	nodeStatusWaitingRegistration                              = "waiting_registration"
	publicVariantBalanced, adminVariant                        = "balanced", "admin"
	adminSessionCookieName                                     = "cm_admin_session"
	publicWSGlobalLimit, publicWSPerIPLimit                    = 512, 8
	defaultTestIntervalSec, defaultDiskCheckIntervalSec        = 5, 604800
	agentUpdateDispatchTimeout, publicHistoryQueryTimeout      = time.Hour, 30 * time.Second
	adminLogLevelAll, defaultAdminLogLimit, maxAdminLogLimit   = "all", 300, 1000
	systemUpdateRefreshWindow, systemUpdateCheckTimeout        = 60 * time.Second, 15 * time.Second
	adminTokenLength, configExportVersion, maxTestCatalogItems = 12, 1, 512
	defaultSiteTitle, defaultHomeTitle, defaultHomeSub         = "CyberMonitor", "CyberMonitor", "主机监控"
	defaultLocale, testHistoryFileName                         = "zh-CN", "test_history.json"
	defaultAlertOfflineSec, maxDurationSettingSec              = 300, 30 * 24 * 3600
	defaultLoginFailLimit, defaultLoginFailWindow              = 5, 15 * 60
	defaultLoginLockSec                                        = 15 * 60
	legacyFeishuChannelID, legacyTelegramChannelID             = "feishu", "telegram"
	notifyChannelTypeTelegram, notifyChannelTypeFeishu         = "telegram", "feishu"
	notifyChannelTypeBark, notifyChannelTypeSlack              = "bark", "slack"
	notifyChannelTypeDingtalk, notifyChannelTypeWecom          = "dingtalk", "wecom"
	notifyChannelTypeEmail, defaultTelegramAPIEndpoint         = "email", "https://api.telegram.org"
	agentUpdateQueueNotFound                                   = agentUpdateQueueStatus("not_found")
	agentUpdateQueueActive                                     = agentUpdateQueueStatus("active")
	agentUpdateQueueQueued                                     = agentUpdateQueueStatus("queued")
)

//go:embed web/public/index.html web/public/assets/*.woff2 web/public/assets/*.txt web/public/assets/*.svg web/dist/public/assets/* web/dist/admin/* web/dist/admin/assets/*
var webFS embed.FS
var (
	loginGlobalAttemptLimit, reportLogger = 30, log.New(io.Discard, "", log.LstdFlags)
	webAssetRefPattern                    = regexp.MustCompile(`(?i)(?:src|href)="\.?/?assets/([^"]+)"`)
	newAgentUpdateID                      = func() (string, error) { return randomToken(16) }
	publicHandlerDecorator                func(http.Handler) http.Handler
	historyManagerCloseHook               func()
	serverRestartSelf                     = updater.RestartSelf
	serverRestoreExecutableBackup         = updater.RestoreExecutableBackup
	gzipWriterPool                        = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}
	errPersistFailed                      = errors.New("persist failed")
	errHTTPBaseURLScheme                  = errors.New("http base url scheme invalid")
	errCallbackURLScheme                  = errors.New("callback url scheme invalid")
	errSystemUpdateInProgress             = errors.New("system update already in progress")
	ErrDataDirLocked                      = errors.New("数据目录正被其他进程使用（服务可能正在运行）")
	defaultCallbackResolver               = callbackResolver(net.DefaultResolver)
	defaultCallbackDialer                 = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	scMapHashSeed, scTrim                 = maphash.MakeSeed(), strings.TrimSpace
	scSecHeaders                          = [][2]string{
		{"Content-Security-Policy", "default-src 'self'; img-src 'self' data: https: http:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self' ws: wss: https://challenges.cloudflare.com"},
		{"Cross-Origin-Opener-Policy", "same-origin"}, {"Cross-Origin-Resource-Policy", "same-origin"},
		{"X-Permitted-Cross-Domain-Policies", "none"}, {"X-Content-Type-Options", "nosniff"},
		{"X-Frame-Options", "DENY"}, {"Referrer-Policy", "same-origin"}, {"Permissions-Policy", "geolocation=(), microphone=(), camera=()"},
	}
	turnstileHTTPClient, runtimeAdminLogs = noRedirectHTTPClient(8 * time.Second), &adminLogBuffer{max: maxAdminLogLimit}
	scLogSecretPatterns                   = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(/bot)[^/\s"'?#&]+:[^/\s"'?#&]+`), regexp.MustCompile(`(?i)(/open-apis/bot/v2/hook/)[^\s"'/?#&]+`),
		regexp.MustCompile(`(/services/T[A-Z0-9]+/B[A-Z0-9]+/)[^\s"'/?#&]+`), regexp.MustCompile(`(?i)(https?://api\.day\.app/)[^/\s"'?#]+`),
		regexp.MustCompile(`(?i)([?&](?:access_token|api_key|apikey|bot_token|client_secret|password|secret|token|sign|key)=)[^&\s"',;]+`),
		regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`), regexp.MustCompile(`(cm_admin_(?:session|oauth_state)=)[^;\s"']+`),
		regexp.MustCompile(`(?i)((?:x-agent-token|agent_token|client_secret|bot_token|turnstile_secret_key|jwt_secret)\s*[:=]\s*)[^\s"',;]+`),
		regexp.MustCompile(`()\bsk-[A-Za-z0-9_-]{12,}`), regexp.MustCompile(`()\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}`),
	}
	scLegacyPassLogPattern = regexp.MustCompile(`(初始管理员密码[:：]\s*)([^\s（(]+)`)
	scAdminLogLevels       = map[string]string{"debug": "debug", "info": "info", "information": "info", "warning": "warning", "warn": "warning", "error": "error", "err": "error", "silent": "silent"}
	scAgentGRPCCodes       = map[int]codes.Code{http.StatusBadRequest: codes.InvalidArgument, http.StatusUnauthorized: codes.Unauthenticated, http.StatusNotFound: codes.NotFound, http.StatusConflict: codes.FailedPrecondition, http.StatusTooManyRequests: codes.ResourceExhausted}
	secureRandomReader     = io.Reader(rand.Reader)
	scNotifyTypes          = map[string]struct{}{
		notifyChannelTypeTelegram: {}, notifyChannelTypeFeishu: {}, notifyChannelTypeBark: {},
		notifyChannelTypeSlack: {}, notifyChannelTypeDingtalk: {}, notifyChannelTypeWecom: {}, notifyChannelTypeEmail: {},
	}
	scReservedGroups, scOK = map[string]struct{}{"全部": {}, "ALL": {}, "C&R": {}}, map[string]string{"status": "ok"}
	scHashedAdminAsset     = regexp.MustCompile(`^assets/.+-[A-Za-z0-9_-]{8,}\.[a-z0-9]+$`)
	scSharedFontAssets     = []string{"inter-latin.woff2", "geist-mono-latin.woff2"}
	scSharedLicenseAssets  = []string{"inter-OFL.txt", "geist-OFL.txt"}
	scBuiltPublicAssets    = []string{"monitor.js", "theme.js", "styles.css"}
	scGzipAssetCache       sync.Map
	scPublicIndexHTML      = sync.OnceValues(func() (string, error) { return scStrErr(webFS.ReadFile("web/public/index.html")) })
	scAdminIndexHTML       = sync.OnceValues(func() (string, error) { return scStrErr(webFS.ReadFile("web/dist/admin/index.html")) })
	scJSONContentType      = []string{"application/json; charset=utf-8"}[:1:1]
	scGzipContentEncoding  = []string{"gzip"}[:1:1]
	scVaryAcceptEncoding   = []string{"Accept-Encoding"}[:1:1]
	gzipRespWriterPool     = sync.Pool{New: func() any { return new(gzipResponseWriter) }}
	scAgentReleaseCache    = struct {
		sync.Mutex
		entries map[string]scAgentReleaseCacheEntry
	}{entries: map[string]scAgentReleaseCacheEntry{}}
	regionAliases = map[string]string{
		"新加坡": "SG", "singapore": "SG", "japan": "JP", "日本": "JP", "香港": "HK", "中国香港": "HK", "hong kong": "HK", "hongkong": "HK",
		"台湾": "TW", "中国台湾": "TW", "taiwan": "TW", "美国": "US", "united states": "US", "usa": "US", "英国": "UK", "united kingdom": "UK", "uk": "UK",
		"加拿大": "CA", "canada": "CA", "德国": "DE", "germany": "DE", "法国": "FR", "france": "FR", "荷兰": "NL", "netherlands": "NL",
		"中国": "CN", "中国大陆": "CN", "china": "CN", "韩国": "KR", "korea": "KR", "澳门": "MO", "macau": "MO", "macao": "MO",
		"澳大利亚": "AU", "australia": "AU", "俄罗斯": "RU", "russia": "RU",
	}
	scSnapBufMu     sync.Mutex
	scSnapBufFree   [2][]*scSharedBuf
	scPatchFlatPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}
)

type sizeLimitedWriter struct {
	path          string
	maxSize, size int64
	mu            sync.Mutex
	file          *os.File
}
type Config struct {
	Addr, PublicAddr, AdminUser, AdminPass, AdminPath, JWTSecret, AgentToken, DataDir, Version, Commit string
	TrustedProxyHeaders                                                                                bool
}
type Store struct {
	mu, agentMutationMu                 sync.RWMutex
	nodeMutationMu, persistMu           sync.Mutex
	periodicPersistMu                   sync.Mutex
	nodeMutationLocks                   map[string]*nodeMutationLock
	persistPending, pendingClearNodes   bool
	periodicPersistClosed               bool
	periodicPersistCh                   chan struct{}
	periodicPersistStop                 chan struct{}
	periodicPersistDone                 chan struct{}
	persistDirtyGen, persistedGen       uint64
	nodes                               map[string]NodeState
	profiles                            map[string]*NodeProfile
	settings                            Settings
	buildVersion, buildCommit, dataPath string
	lastPersist, startedAt              time.Time
	persistInterval                     time.Duration
	alerted                             map[string]AlertedState
	offlineSessions                     map[string]OfflineSessionState
	alertStates                         map[string]RuleAlertState
	ruleSamples                         map[ruleSampleKey][]ruleSample
	ruleEval                            sfRuleEvalCache
	historyManager                      *history.Manager
	pendingNodeDeletes, configRefresh   map[string]struct{}
	loginAttempts                       map[string]*loginAttempt
	loginPruneOps                       int
	agentIngestRate, agentRegisterRate  map[string]agentRateWindow
	alertDeliveryWG                     sync.WaitGroup
	restartHook                         func()
	persistSaveHook                     func(string, PersistedData) error
	expiryConfigGen, probesOverviewGen  atomic.Uint64
	scSnap                              scSnapshotCache
}
type nodeMutationLock struct {
	mu   sync.RWMutex
	refs int
}
type NodeState struct {
	Stats     metrics.NodeStats `json:"stats"`
	LastSeen  time.Time         `json:"last_seen"`
	FirstSeen time.Time         `json:"first_seen"`
}
type NodeProfile struct {
	ServerID                 string                  `json:"server_id,omitempty"`
	AgentAuthToken           string                  `json:"agent_auth_token,omitempty"`
	AlertEnabled             *bool                   `json:"alert_enabled,omitempty"`
	Alias                    string                  `json:"alias,omitempty"`
	Group                    string                  `json:"group,omitempty"`
	Tags                     []string                `json:"tags,omitempty"`
	Groups                   []string                `json:"groups,omitempty"`
	GroupSeeded              bool                    `json:"group_seeded,omitempty"`
	Region                   string                  `json:"region,omitempty"`
	HideFromCR               bool                    `json:"hide_from_cr,omitempty"`
	HideFromAll              bool                    `json:"hide_from_all,omitempty"`
	HideFromDisplay          bool                    `json:"hide_from_display,omitempty"`
	Virtualization           string                  `json:"virtualization,omitempty"`
	DiskType                 string                  `json:"disk_type,omitempty"`
	DiskCheckIntervalSec     int                     `json:"disk_check_interval_sec,omitempty"`
	NetSpeedMbps             int                     `json:"net_speed_mbps,omitempty"`
	ExpireAt                 int64                   `json:"expire_at,omitempty"`
	AutoRenew                bool                    `json:"auto_renew,omitempty"`
	RenewIntervalSec         int64                   `json:"renew_interval_sec,omitempty"`
	TrafficLimitBytes        uint64                  `json:"traffic_limit_bytes,omitempty"`
	TrafficLimitType         string                  `json:"traffic_limit_type,omitempty"`
	TrafficResetDay          int                     `json:"traffic_reset_day,omitempty"`
	TrafficCounter           *TrafficCounter         `json:"traffic_counter,omitempty"`
	TestIntervalSec          int                     `json:"test_interval_sec"`
	TestSelections           []TestSelection         `json:"test_selections,omitempty"`
	AgentUpdate              *AgentUpdateInstruction `json:"agent_update,omitempty"`
	AgentUpdateState         string                  `json:"agent_update_state,omitempty"`
	AgentUpdateTargetVersion string                  `json:"agent_update_target_version,omitempty"`
	AgentUpdateMessage       string                  `json:"agent_update_message,omitempty"`
	AgentUpdateLeaseUntil    int64                   `json:"agent_update_lease_until,omitempty"`
	AgentUpdateReportedAt    int64                   `json:"agent_update_reported_at,omitempty"`
	UpdatedAt                int64                   `json:"updated_at,omitempty"`
}
type AgentUpdateInstruction struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	DownloadURL string `json:"download_url"`
	ChecksumURL string `json:"checksum_url,omitempty"`
	RequestedAt int64  `json:"requested_at,omitempty"`
}
type TestSelection struct {
	TestID      string `json:"test_id"`
	IntervalSec int    `json:"interval_sec,omitempty"`
}
type AgentConfig struct {
	Alias                string                      `json:"alias"`
	Group                string                      `json:"group"`
	AgentToken           string                      `json:"agent_token,omitempty"`
	TestIntervalSec      int                         `json:"test_interval_sec"`
	DiskCheckIntervalSec int                         `json:"disk_check_interval_sec,omitempty"`
	Tests                []metrics.NetworkTestConfig `json:"tests"`
	Update               *AgentUpdateInstruction     `json:"update,omitempty"`
}
type NodeView struct {
	Stats                    metrics.NodeStats `json:"stats"`
	LastSeen                 int64             `json:"last_seen"`
	FirstSeen                int64             `json:"first_seen,omitempty"`
	Status                   string            `json:"status"`
	ServerID                 string            `json:"server_id,omitempty"`
	AlertEnabled             bool              `json:"alert_enabled"`
	Alias                    string            `json:"alias,omitempty"`
	Group                    string            `json:"group,omitempty"`
	Tags                     []string          `json:"tags,omitempty"`
	Groups                   []string          `json:"groups,omitempty"`
	Region                   string            `json:"region,omitempty"`
	HiddenFromDisplay        bool              `json:"hidden_from_display,omitempty"`
	HiddenFromCR             bool              `json:"hidden_from_cr,omitempty"`
	HiddenFromAll            bool              `json:"hidden_from_all,omitempty"`
	Virtualization           string            `json:"virtualization,omitempty"`
	DiskType                 string            `json:"disk_type,omitempty"`
	DiskCheckIntervalSec     int               `json:"disk_check_interval_sec,omitempty"`
	NetSpeedMbps             int               `json:"net_speed_mbps,omitempty"`
	ExpireAt                 int64             `json:"expire_at,omitempty"`
	AutoRenew                bool              `json:"auto_renew,omitempty"`
	RenewIntervalSec         int64             `json:"renew_interval_sec,omitempty"`
	TrafficLimitBytes        uint64            `json:"traffic_limit_bytes,omitempty"`
	TrafficLimitType         string            `json:"traffic_limit_type,omitempty"`
	TrafficResetDay          int               `json:"traffic_reset_day,omitempty"`
	TrafficUsedBytes         uint64            `json:"traffic_used_bytes,omitempty"`
	TrafficCycleStart        int64             `json:"traffic_cycle_start,omitempty"`
	ScopedTestIDs            []string          `json:"scoped_test_ids,omitempty"`
	TestIntervalSec          int               `json:"test_interval_sec,omitempty"`
	TestSelections           []TestSelection   `json:"test_selections,omitempty"`
	AgentUpdateSupported     bool              `json:"agent_update_supported"`
	AgentUpdateMode          string            `json:"agent_update_mode,omitempty"`
	AgentUpdateState         string            `json:"agent_update_state,omitempty"`
	AgentUpdateTargetVersion string            `json:"agent_update_target_version,omitempty"`
	AgentUpdateMessage       string            `json:"agent_update_message,omitempty"`
}
type PublicSettings struct {
	SiteTitle           string `json:"site_title,omitempty"`
	SiteIcon            string `json:"site_icon,omitempty"`
	SiteBackgroundImage string `json:"site_background_image,omitempty"`
	HomeTitle           string `json:"home_title,omitempty"`
	HomeSubtitle        string `json:"home_subtitle,omitempty"`
	Locale              string `json:"locale,omitempty"`
	RegionGroupEnabled  bool   `json:"region_group_enabled"`
}
type Snapshot struct {
	Type        string         `json:"type"`
	GeneratedAt int64          `json:"generated_at"`
	Nodes       []NodeView     `json:"nodes"`
	Groups      []string       `json:"groups,omitempty"`
	GroupTree   []GroupNode    `json:"group_tree,omitempty"`
	Settings    PublicSettings `json:"settings,omitempty"`
}
type PublicNodeHistoryResponse struct {
	NodeID   string                       `json:"node_id"`
	RangeKey string                       `json:"range_key"`
	From     int64                        `json:"from"`
	To       int64                        `json:"to"`
	Tests    map[string]*TestHistoryEntry `json:"tests"`
}
type Hub struct {
	mu      sync.RWMutex
	clients map[*websocket.Conn]*hubClient
	closed  bool
}
type hubMessage struct {
	payload  []byte
	buf      *scSharedBuf
	prepared *websocket.PreparedMessage
}
type hubClient struct {
	conn                    *websocket.Conn
	variant, adminTokenSalt string
	adminExpiresAt          time.Time
	paused                  atomic.Bool
	stateMu                 sync.Mutex
	lastSnapSeq             uint64
	resumeWinStart          time.Time
	resumeWinCount          int
	mu                      sync.Mutex
	send                    chan hubMessage
	done                    chan struct{}
	once                    sync.Once
	onClose                 func()
	onResume                func(*hubClient, bool) bool
}
type loginAttempt struct {
	failCount, inFlight          int
	firstAt, lastAt, lockedUntil time.Time
}
type agentRateWindow struct {
	count int
	until time.Time
}
type tickRunner struct {
	scLastPublicHash, scLastAdminHash, lastExpiryConfigGen uint64
	scHasPublicHash, scHasAdminHash                        bool
	lastPublicBroadcastAt, lastAdminBroadcastAt            time.Time
	lastRateSweep, lastExpiryScan, lastTrafficEval         time.Time
}
type gzipResponseWriter struct {
	http.ResponseWriter
	decided, on bool
	status      int
	gz          *gzip.Writer
	buf         []byte
}
type AlertEvent struct {
	NodeID, Display, OS  string
	LastSeen, OfflineSec int64
	OfflineSince         int64
	RetryCount           int
	Delivered            map[string]bool
	Retry                bool
}
type AlertTargets struct {
	Channels  []NotifyChannel
	SiteTitle string
}
type offlineRecoveryCandidate struct {
	NodeID      string
	StartedAt   int64
	RecoveredAt time.Time
}
type wsControlMessage struct {
	Type string `json:"type"`
	TS   int64  `json:"ts"`
}
type NodeProfileUpdate struct {
	Alias                *string          `json:"alias"`
	Group                *string          `json:"group"`
	Tags                 *[]string        `json:"tags"`
	Groups               *[]string        `json:"groups"`
	Region               *string          `json:"region"`
	Virtualization       *string          `json:"virtualization"`
	DiskType             *string          `json:"disk_type"`
	DiskCheckIntervalSec *int             `json:"disk_check_interval_sec"`
	NetSpeedMbps         *int             `json:"net_speed_mbps"`
	ExpireAt             *int64           `json:"expire_at"`
	AutoRenew            *bool            `json:"auto_renew"`
	HideFromDisplay      *bool            `json:"hide_from_display"`
	HideFromCR           *bool            `json:"hide_from_cr"`
	HideFromAll          *bool            `json:"hide_from_all"`
	RenewIntervalSec     *int64           `json:"renew_interval_sec"`
	TrafficLimitBytes    *uint64          `json:"traffic_limit_bytes"`
	TrafficLimitType     *string          `json:"traffic_limit_type"`
	TrafficResetDay      *int             `json:"traffic_reset_day"`
	TestIntervalSec      *int             `json:"test_interval_sec"`
	TestSelections       *[]TestSelection `json:"test_selections"`
	AlertEnabled         *bool            `json:"alert_enabled"`
}
type telegramBotConfig struct {
	Token, APIEndpoint string
	UserIDs            []int64
	AllowPrivate       bool
}
type historyCleanupError struct {
	op  string
	err error
}
type AgentUpdateReport struct {
	State   string `json:"state"`
	ID      string `json:"update_id,omitempty"`
	Version string `json:"version,omitempty"`
	Message string `json:"message,omitempty"`
}
type agentUpdateQueueStatus string
type scGroupMoveRule struct{ fromGroup, toGroup, toTag string }
type privateTargetError struct {
	Host string
	IP   net.IP
}
type callbackResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}
type callbackDialContext func(context.Context, string, string) (net.Conn, error)
type scAgentReleaseCacheEntry struct {
	info      updater.ReleaseInfo
	err       error
	expiresAt time.Time
}
type scFleetFP struct {
	nodeCount, profileCount      int
	nodesXOR, nodesAdd           uint64
	profXOR, profAdd, settingsFP uint64
}
type scNodeCacheEntry struct {
	nodeID, group, alias                                 string
	hasNode, publicVisible                               bool
	nodeHash, profileHash, profileMetaHash, scopeHash, groupHash, seenGen uint64
	tags, groups, scopedTestIDs                          []string
	sortKey                                              scNaturalKey
	raw                                                  [2][]byte
	rawHash, posMix                                      [2]uint64
	off, nlen                                            [2]int
}
type scNodeScan struct {
	id      string
	nh      uint64
	offline bool
}
type scSharedBuf struct {
	refs                        atomic.Int32
	data, patch                 []byte
	base                        *scSharedBuf
	baseOff, patchOff, patchEnd int
	hdrBuf                      [64]byte
	hdrLen                      int
	gzipOnce                    sync.Once
	gzipData                    []byte
	gzipLenHdr                  []string
	preparedOnce                sync.Once
	prepared                    *websocket.PreparedMessage
}
type scSnapshotCache struct {
	mu                                                      sync.Mutex
	valid, allNodesHaveProfile, treeMode                    bool
	fleetFP                                                 scFleetFP
	settingsFP, groupHash, scopeHash, settingsSuffixHash, g uint64
	settingsSuffix                                          []byte
	groupNames, tagKeys                                     map[string]struct{}
	nodes                                                   map[string]*scNodeCacheEntry
	sorted                                                  []*scNodeCacheEntry
	scanNodes                                               []scNodeScan
	nodesBytes, nodesOff                                    [2]int
	contentHash                                             [2]uint64
	payload, basePayload                                    [2]*scSharedBuf
	basePatched                                             [2]*scNodeCacheEntry
	cycleDayStart, cycleDayEnd                              int64
	cycleWindows                                            [32][2]int64
	marshalBuf                                              bytes.Buffer
	marshalEnc                                              *json.Encoder
	tmpView, tmpPubView                                     NodeView
}
type scTickResult struct {
	adminBuf, publicBuf                                                         *scSharedBuf
	adminHash, publicHash, snapSeq                                              uint64
	tokenSalt                                                                   string
	hasHistory, needReconcile, graceElapsed, needOffline, needAlerts, needRules bool
}
type scNatSeg struct {
	isNum bool
	num   uint64
	raw   string
}
type scNaturalKey []scNatSeg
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
type adminLogCaptureWriter struct{ source string }
type sanitizingLogWriter struct{ dst io.Writer }
type SystemStatus struct {
	Version    string                `json:"version"`
	Commit     string                `json:"commit"`
	GoVersion  string                `json:"go_version"`
	StartedAt  int64                 `json:"started_at"`
	UptimeSec  int64                 `json:"uptime_sec"`
	Goroutines int                   `json:"goroutines"`
	Mem        SystemStatusMem       `json:"mem"`
	Process    SystemStatusProcess   `json:"process"`
	Host       SystemStatusHost      `json:"host"`
	WSClients  SystemStatusWSClients `json:"ws_clients"`
	DataDir    SystemStatusDataDir   `json:"data_dir"`
	Alerts     SystemStatusAlerts    `json:"alerts"`
}
type SystemStatusAlerts struct {
	Firing int `json:"firing"`
	Nodes  int `json:"nodes"`
}
type SystemStatusMem struct {
	Alloc     uint64 `json:"alloc"`
	Sys       uint64 `json:"sys"`
	HeapInuse uint64 `json:"heap_inuse"`
}
type SystemStatusProcess struct {
	CPUPercent float64 `json:"cpu_percent"`
	RSS        uint64  `json:"rss"`
}
type SystemStatusHost struct {
	Load1          float64 `json:"load1"`
	CPUPercent     float64 `json:"cpu_percent"`
	MemUsedPercent float64 `json:"mem_used_percent"`
}
type SystemStatusWSClients struct {
	Admin  int `json:"admin"`
	Public int `json:"public"`
}
type SystemStatusDataDir struct {
	StateBytes int64 `json:"state_bytes"`
	TSDBBytes  int64 `json:"tsdb_bytes"`
	FreeBytes  int64 `json:"free_bytes"`
}
type systemStatusMonitor struct {
	processCPUBits, hostCPUBits atomic.Uint64
	sampleMu, dirSizeMu         sync.Mutex
	selfProc                    *process.Process
	dirSizeRoot                 string
	dirSizeBytes                int64
	dirSizeAt                   time.Time
}
type SystemUpdateView struct {
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	Available      bool   `json:"available"`
	Updating       bool   `json:"updating"`
	Supported      bool   `json:"supported"`
	Mode           string `json:"mode"`
	Message        string `json:"message,omitempty"`
	HTMLURL        string `json:"html_url,omitempty"`
	PublishedAt    string `json:"published_at,omitempty"`
	LastCheckedAt  int64  `json:"last_checked_at,omitempty"`
	LastStartedAt  int64  `json:"last_started_at,omitempty"`
	LastFinishedAt int64  `json:"last_finished_at,omitempty"`
}
type AgentUpdateView struct {
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	Available      bool   `json:"available"`
	Supported      bool   `json:"supported"`
	Mode           string `json:"mode"`
	Message        string `json:"message,omitempty"`
	HTMLURL        string `json:"html_url,omitempty"`
	PublishedAt    string `json:"published_at,omitempty"`
}
type scRefreshRes struct {
	info updater.ReleaseInfo
	err  error
}
type systemUpdateManager struct {
	mu                                                   sync.Mutex
	client                                               *updater.Client
	lastInfo                                             updater.ReleaseInfo
	lastCheckError, message                              string
	lastAttemptAt, lastCheckedAt, lastStartedAt, lastEnd time.Time
	starting, updating, refreshing                       bool
	refreshDone                                          chan struct{}
	refreshRes                                           *scRefreshRes
}
type systemUpdateStartReservation struct {
	manager *systemUpdateManager
	active  bool
}
type agentAPIError struct {
	statusCode int
	message    string
}
type agentAPI struct {
	store *Store
	hub   *Hub
}
type agentRPCServer struct {
	agentrpc.AgentServiceServer
	api *agentAPI
}
type routeDeps struct {
	cfg                            Config
	store                          *Store
	hub                            *Hub
	agentAPI                       *agentAPI
	systemUpdater                  *systemUpdateManager
	systemStatusMonitor            *systemStatusMonitor
	splitMode, trustedProxyHeaders bool
	webRoot                        fs.FS
}
type scHTTPErr struct {
	code int
	msg  string
}
type scStatusJSON struct {
	code int
	body any
}
type Settings struct {
	AdminPath            string            `json:"admin_path"`
	AdminUser            string            `json:"admin_user"`
	AdminPass            string            `json:"admin_pass"`
	AdminPassPlain       string            `json:"-"`
	TurnstileSiteKey     string            `json:"turnstile_site_key,omitempty"`
	TurnstileSecretKey   string            `json:"turnstile_secret_key,omitempty"`
	TokenSalt            string            `json:"token_salt,omitempty"`
	AuthToken            string            `json:"auth_token,omitempty"`
	AgentToken           string            `json:"agent_token,omitempty"`
	AgentEndpoint        string            `json:"agent_endpoint,omitempty"`
	SiteTitle            string            `json:"site_title,omitempty"`
	SiteIcon             string            `json:"site_icon,omitempty"`
	SiteBackgroundImage  string            `json:"site_background_image,omitempty"`
	HomeTitle            string            `json:"home_title,omitempty"`
	HomeSubtitle         string            `json:"home_subtitle,omitempty"`
	Locale               string            `json:"locale,omitempty"`
	RegionGroupDisabled  bool              `json:"region_group_disabled,omitempty"`
	AlertWebhook         string            `json:"alert_webhook,omitempty"`
	AlertOfflineSec      int64             `json:"alert_offline_sec,omitempty"`
	AlertTelegramToken   string            `json:"alert_telegram_token,omitempty"`
	AlertTelegramUserIDs []int64           `json:"alert_telegram_user_ids,omitempty"`
	AlertTelegramUserID  int64             `json:"alert_telegram_user_id,omitempty"`
	NotifyChannels       []NotifyChannel   `json:"notify_channels,omitempty"`
	LoginFailLimit       int               `json:"login_fail_limit,omitempty"`
	LoginFailWindowSec   int64             `json:"login_fail_window_sec,omitempty"`
	LoginLockSec         int64             `json:"login_lock_sec,omitempty"`
	AdminAuth            AdminAuthSettings `json:"admin_auth,omitempty"`
	AISettings           AISettings        `json:"ai_settings,omitempty"`
	Groups               []string          `json:"groups,omitempty"`
	GroupTree            []GroupNode       `json:"group_tree,omitempty"`
	TestCatalog          []TestCatalogItem `json:"test_catalog,omitempty"`
	ResourceHistoryDays  int               `json:"resource_history_days,omitempty"`
	AlertRules           []AlertRule       `json:"alert_rules,omitempty"`
}
type SettingsView struct {
	AdminPath               string                         `json:"admin_path"`
	AdminUser               string                         `json:"admin_user"`
	TurnstileSiteKey        string                         `json:"turnstile_site_key,omitempty"`
	TurnstileSecretKey      string                         `json:"turnstile_secret_key,omitempty"`
	AgentEndpoint           string                         `json:"agent_endpoint,omitempty"`
	AgentEndpointSuggestion string                         `json:"agent_endpoint_suggestion,omitempty"`
	AgentToken              string                         `json:"agent_token,omitempty"`
	AgentTokenSet           bool                           `json:"agent_token_set,omitempty"`
	SiteTitle               string                         `json:"site_title,omitempty"`
	SiteIcon                string                         `json:"site_icon,omitempty"`
	SiteBackgroundImage     string                         `json:"site_background_image,omitempty"`
	HomeTitle               string                         `json:"home_title,omitempty"`
	HomeSubtitle            string                         `json:"home_subtitle,omitempty"`
	Locale                  string                         `json:"locale,omitempty"`
	RegionGroupEnabled      *bool                          `json:"region_group_enabled,omitempty"`
	AlertWebhook            string                         `json:"alert_webhook,omitempty"`
	AlertWebhookSet         bool                           `json:"alert_webhook_set,omitempty"`
	AlertOfflineSec         int64                          `json:"alert_offline_sec,omitempty"`
	AlertTelegramToken      string                         `json:"alert_telegram_token,omitempty"`
	AlertTelegramTokenSet   bool                           `json:"alert_telegram_token_set,omitempty"`
	AlertTelegramUserIDs    []int64                        `json:"alert_telegram_user_ids,omitempty"`
	NotifyChannels          []NotifyChannel                `json:"notify_channels,omitempty"`
	LoginFailLimit          int                            `json:"login_fail_limit,omitempty"`
	LoginFailWindowSec      int64                          `json:"login_fail_window_sec,omitempty"`
	LoginLockSec            int64                          `json:"login_lock_sec,omitempty"`
	AdminAuth               AdminAuthSettings              `json:"admin_auth,omitempty"`
	AISettings              AISettings                     `json:"ai_settings,omitempty"`
	Version                 string                         `json:"version,omitempty"`
	Commit                  string                         `json:"commit,omitempty"`
	Groups                  []string                       `json:"groups,omitempty"`
	GroupTree               []GroupNode                    `json:"group_tree,omitempty"`
	TestCatalog             []TestCatalogItem              `json:"test_catalog,omitempty"`
	ResourceHistoryDays     int                            `json:"resource_history_days,omitempty"`
	AlertRules              []AlertRule                    `json:"alert_rules,omitempty"`
	AlertRuleStatus         map[string]AlertRuleStatusView `json:"alert_rule_status,omitempty"`
}
type SettingsUpdate struct {
	AdminPath            *string            `json:"admin_path"`
	AdminUser            *string            `json:"admin_user"`
	AdminPass            *string            `json:"admin_pass"`
	TurnstileSiteKey     *string            `json:"turnstile_site_key"`
	TurnstileSecretKey   *string            `json:"turnstile_secret_key"`
	AgentToken           *string            `json:"agent_token"`
	AgentEndpoint        *string            `json:"agent_endpoint"`
	SiteTitle            *string            `json:"site_title"`
	SiteIcon             *string            `json:"site_icon"`
	SiteBackgroundImage  *string            `json:"site_background_image"`
	HomeTitle            *string            `json:"home_title"`
	HomeSubtitle         *string            `json:"home_subtitle"`
	Locale               *string            `json:"locale"`
	RegionGroupEnabled   *bool              `json:"region_group_enabled"`
	AlertWebhook         *string            `json:"alert_webhook"`
	AlertOfflineSec      *int64             `json:"alert_offline_sec"`
	AlertTelegramToken   *string            `json:"alert_telegram_token"`
	AlertTelegramUserIDs *[]int64           `json:"alert_telegram_user_ids"`
	NotifyChannels       *[]NotifyChannel   `json:"notify_channels,omitempty"`
	LoginFailLimit       *int               `json:"login_fail_limit"`
	LoginFailWindowSec   *int64             `json:"login_fail_window_sec"`
	LoginLockSec         *int64             `json:"login_lock_sec"`
	AdminAuth            *AdminAuthSettings `json:"admin_auth"`
	AISettings           *AISettings        `json:"ai_settings"`
	Groups               *[]string          `json:"groups"`
	GroupTree            *[]GroupNode       `json:"group_tree"`
	GroupMoves           *[]GroupMove       `json:"group_moves,omitempty"`
	TestCatalog          *[]TestCatalogItem `json:"test_catalog"`
	ResourceHistoryDays  *int               `json:"resource_history_days"`
	AlertRules           *[]AlertRule       `json:"alert_rules,omitempty"`
}
type AdminAuthSettings struct {
	PasswordLoginEnabled bool                   `json:"password_login_enabled"`
	GitHub               OAuth2ProviderSettings `json:"github,omitempty"`
	OIDC                 OIDCProviderSettings   `json:"oidc,omitempty"`
}
type OAuth2ProviderSettings struct {
	Enabled              bool     `json:"enabled"`
	DisplayName          string   `json:"display_name,omitempty"`
	ClientID             string   `json:"client_id,omitempty"`
	ClientSecret         string   `json:"client_secret,omitempty"`
	Scopes               []string `json:"scopes,omitempty"`
	AllowedLogins        []string `json:"allowed_logins,omitempty"`
	AllowedEmails        []string `json:"allowed_emails,omitempty"`
	AllowedEmailDomains  []string `json:"allowed_email_domains,omitempty"`
	RequireVerifiedEmail bool     `json:"require_verified_email"`
}
type OIDCProviderSettings struct {
	Enabled              bool     `json:"enabled"`
	DisplayName          string   `json:"display_name,omitempty"`
	IssuerURL            string   `json:"issuer_url,omitempty"`
	ClientID             string   `json:"client_id,omitempty"`
	ClientSecret         string   `json:"client_secret,omitempty"`
	Scopes               []string `json:"scopes,omitempty"`
	AllowedSubjects      []string `json:"allowed_subjects,omitempty"`
	AllowedEmails        []string `json:"allowed_emails,omitempty"`
	AllowedEmailDomains  []string `json:"allowed_email_domains,omitempty"`
	RequireVerifiedEmail bool     `json:"require_email_verified"`
}
type PersistedData struct {
	Settings              Settings                       `json:"settings"`
	Profiles              map[string]*NodeProfile        `json:"profiles"`
	Nodes                 map[string]NodeState           `json:"nodes,omitempty"`
	OfflineSessions       map[string]OfflineSessionState `json:"offline_sessions,omitempty"`
	Alerted               map[string]AlertedState        `json:"alerted,omitempty"`
	AlertStates           map[string]RuleAlertState      `json:"alert_states,omitempty"`
	PendingHistoryClear   bool                           `json:"pending_history_clear,omitempty"`
	PendingHistoryDeletes []string                       `json:"pending_history_deletes,omitempty"`
}
type OfflineSessionState struct {
	StartedAt int64 `json:"started_at"`
}
type AlertedState struct {
	OfflineSince    time.Time       `json:"offline_since"`
	NextRetryAt     time.Time       `json:"next_retry_at,omitempty"`
	RetryCount      int             `json:"retry_count,omitempty"`
	Delivered       map[string]bool `json:"delivered,omitempty"`
	RecoveryPending bool            `json:"recovery_pending,omitempty"`
}
type AlertRule struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Enabled       bool       `json:"enabled"`
	Metric        string     `json:"metric"`
	Op            string     `json:"op"`
	Threshold     float64    `json:"threshold"`
	DurationSec   int64      `json:"duration_sec"`
	Ratio         float64    `json:"ratio"`
	Scope         AlertScope `json:"scope"`
	ChannelIDs    []string   `json:"channel_ids,omitempty"`
	NotifyRecover bool       `json:"notify_recover"`
	Repeat        string     `json:"repeat"`
	ProbeName     string     `json:"probe_name,omitempty"`
	LeadDays      []int      `json:"lead_days,omitempty"`
}
type AlertScope struct {
	Mode    string   `json:"mode"`
	Nodes   []string `json:"nodes,omitempty"`
	Groups  []string `json:"groups,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}
type RuleAlertState struct {
	State               string          `json:"state"`
	FiringSince         time.Time       `json:"firing_since,omitempty"`
	LastNotifiedAt      time.Time       `json:"last_notified_at,omitempty"`
	NextRepeatAt        time.Time       `json:"next_repeat_at,omitempty"`
	Delivered           map[string]bool `json:"delivered,omitempty"`
	FiringDelivered     bool            `json:"firing_delivered,omitempty"`
	RetryCount          int             `json:"retry_count,omitempty"`
	NextRetryAt         time.Time       `json:"next_retry_at,omitempty"`
	LastStepPct         float64         `json:"last_step_pct,omitempty"`
	SentLeadDays        []int           `json:"sent_lead_days,omitempty"`
	RecoveryValue       *float64        `json:"recovery_value,omitempty"`
	RecoveryDurationSec *int64          `json:"recovery_duration_sec,omitempty"`
	ViolatedRatio       *float64        `json:"violated_ratio,omitempty"`
	EventID             string          `json:"event_id,omitempty"`
}
type AlertRuleStatusView struct {
	Firing int `json:"firing"`
}
type TrafficCounter struct {
	CycleStart int64  `json:"cycle_start,omitempty"`
	LastSent   uint64 `json:"last_sent,omitempty"`
	LastRecv   uint64 `json:"last_recv,omitempty"`
	AccSent    uint64 `json:"acc_sent,omitempty"`
	AccRecv    uint64 `json:"acc_recv,omitempty"`
}
type NotifyChannel struct {
	ID           string             `json:"id,omitempty"`
	Type         string             `json:"type,omitempty"`
	Name         string             `json:"name,omitempty"`
	Enabled      bool               `json:"enabled,omitempty"`
	Config       map[string]string  `json:"config,omitempty"`
	Secrets      map[string]string  `json:"secrets,omitempty"`
	SecretsSet   map[string]bool    `json:"secrets_set,omitempty"`
	LastTest     *ChannelTestResult `json:"last_test,omitempty"`
	SecretsClear []string           `json:"secrets_clear,omitempty"`
}
type ChannelTestResult struct {
	At        int64  `json:"at"`
	Ok        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	LatencyMs int64  `json:"latency_ms,omitempty"`
}
type TestHistoryEntry struct {
	Latency        []*float64 `json:"latency"`
	Loss           []*float64 `json:"loss"`
	Times          []int64    `json:"times"`
	LastAt         int64      `json:"last_at"`
	MinIntervalSec int64      `json:"min_interval_sec,omitempty"`
	AvgIntervalSec float64    `json:"avg_interval_sec,omitempty"`
}
type ConfigTransferData struct {
	Version    int                               `json:"version"`
	ExportedAt int64                             `json:"exported_at"`
	Settings   SettingsView                      `json:"settings"`
	Profiles   map[string]*ConfigTransferProfile `json:"profiles,omitempty"`
}
type ConfigTransferProfile struct {
	ServerID             string          `json:"server_id,omitempty"`
	AlertEnabled         *bool           `json:"alert_enabled,omitempty"`
	Alias                string          `json:"alias,omitempty"`
	Group                string          `json:"group,omitempty"`
	Tags                 []string        `json:"tags,omitempty"`
	Groups               []string        `json:"groups,omitempty"`
	GroupSeeded          bool            `json:"group_seeded,omitempty"`
	Region               string          `json:"region,omitempty"`
	HideFromCR           bool            `json:"hide_from_cr,omitempty"`
	HideFromAll          bool            `json:"hide_from_all,omitempty"`
	HideFromDisplay      bool            `json:"hide_from_display,omitempty"`
	Virtualization       string          `json:"virtualization,omitempty"`
	DiskType             string          `json:"disk_type,omitempty"`
	DiskCheckIntervalSec int             `json:"disk_check_interval_sec,omitempty"`
	NetSpeedMbps         int             `json:"net_speed_mbps,omitempty"`
	ExpireAt             int64           `json:"expire_at,omitempty"`
	AutoRenew            bool            `json:"auto_renew,omitempty"`
	RenewIntervalSec     int64           `json:"renew_interval_sec,omitempty"`
	TrafficLimitBytes    uint64          `json:"traffic_limit_bytes,omitempty"`
	TrafficLimitType     string          `json:"traffic_limit_type,omitempty"`
	TrafficResetDay      int             `json:"traffic_reset_day,omitempty"`
	TestIntervalSec      int             `json:"test_interval_sec"`
	TestSelections       []TestSelection `json:"test_selections,omitempty"`
}
type ResetResult struct{ AdminUser, AdminPass, AdminPath string }
type TestCatalogItem struct {
	ID          string      `json:"id,omitempty"`
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Host        string      `json:"host"`
	Port        int         `json:"port,omitempty"`
	IntervalSec int         `json:"interval_sec,omitempty"`
	Scope       *AlertScope `json:"scope,omitempty"`
}
type GroupNode struct {
	Name     string      `json:"name"`
	Children []GroupNode `json:"children,omitempty"`
}
type GroupMove struct {
	From string `json:"from"`
	To   string `json:"to"`
}

func scStrErr(b []byte, e error) (string, error) { return string(b), e }
func scLow(s string) string                      { return strings.ToLower(scTrim(s)) }
func scFirst[A, B any](a A, _ B) A               { return a }
func scSecond[A, B any](_ A, b B) B              { return b }
func scHas[K comparable, V any](m map[K]V, k K) bool {
	_, ok := m[k]
	return ok
}
func scSetIf[T any](c bool, dst *T, v T) {
	if c {
		*dst = v
	}
}
func scAppendIf[T any](c bool, dst *[]T, v T) {
	if c {
		*dst = append(*dst, v)
	}
}
func scDelIf[K comparable, V any](c bool, m map[K]V, k K) {
	if c {
		delete(m, k)
	}
}
func scDefaultProfile() *NodeProfile {
	return &NodeProfile{TestIntervalSec: defaultTestIntervalSec, DiskCheckIntervalSec: defaultDiskCheckIntervalSec}
}
func scCloneNodeState(n NodeState) NodeState {
	n.Stats = cloneNodeStats(n.Stats)
	return n
}
func scDoneCh(fn func()) <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		defer close(ch)
		fn()
	}()
	return ch
}
func scDoW[T any](err *error, act, p string, fn func() (T, error)) (v T) {
	if *err == nil {
		v, *err = fn()
		*err = wrapDataPathError(act, p, *err)
	}
	return v
}
func scRLock[T any](mu *sync.RWMutex, fn func() T) T {
	mu.RLock()
	defer mu.RUnlock()
	return fn()
}
func scPtr[T any](v T) *T      { return &v }
func boolPointer(v bool) *bool { return &v }
func scSet[T any](dst, src *T) bool {
	if src == nil {
		return false
	}
	*dst = *src
	return true
}
func scSetFn[T any](dst, src *T, fn func(T) T) bool {
	if src == nil {
		return false
	}
	*dst = fn(*src)
	return true
}
func scFilterMap[A, B any](src []A, fn func(A) (B, bool)) []B {
	out := make([]B, 0, len(src))
	for _, x := range src {
		if v, ok := fn(x); ok {
			out = append(out, v)
		}
	}
	return out
}
func scCloneSliceFn[T any](src []T, fn func(*T)) []T {
	if len(src) == 0 {
		return nil
	}
	out := slices.Clone(src)
	for i := range out {
		fn(&out[i])
	}
	return out
}
func scWhen(c bool, fn func()) {
	if c {
		fn()
	}
}
func scWhenE(c bool, fn func() error) error {
	if c {
		return fn()
	}
	return nil
}
func (s *Store) scPersistIf(c bool) { scWhen(c, s.persistLogged) }
func scRecover(label string, fn func()) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("%s panic 已恢复: %v\n%s", label, rec, debug.Stack())
		}
	}()
	fn()
}
func scGoRecovered(wg *sync.WaitGroup, lbl string, fn func()) { wg.Go(func() { scRecover(lbl, fn) }) }
func (w *sizeLimitedWriter) Write(p []byte) (int, error) {
	if w == nil || w.path == "" || w.maxSize <= 0 {
		return len(p), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	open := func() error {
		_ = os.MkdirAll(filepath.Dir(w.path), 0o755)
		f, err := os.OpenFile(w.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		if info, err := f.Stat(); err != nil {
			_ = f.Close()
			return err
		} else {
			w.file, w.size = f, info.Size()
		}
		return nil
	}
	if w.file == nil {
		if err := open(); err != nil {
			return len(p), err
		}
	}
	if w.size > 0 && w.size+int64(len(p)) > w.maxSize {
		_ = w.file.Close()
		w.file = nil
		if err := cmp.Or(rotateLogFile(w.path, 3), open()); err != nil {
			return 0, err
		}
		w.size = 0
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return scIf(err != nil, n, len(p)), err
}
func (w *sizeLimitedWriter) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	f := w.file
	w.file = nil
	w.mu.Unlock()
	return scWhenE(f != nil, f.Close)
}
func rotateLogFile(path string, backups int) error {
	if path == "" || backups <= 0 {
		return nil
	}
	ign := func(e error) error { return scIf(errors.Is(e, os.ErrNotExist), nil, e) }
	err := ign(os.Remove(fmt.Sprintf("%s.%d", path, backups)))
	for i := backups; i >= 1 && err == nil; i-- {
		err = ign(os.Rename(scIf(i > 1, fmt.Sprintf("%s.%d", path, i-1), path), fmt.Sprintf("%s.%d", path, i)))
	}
	return err
}
func wrapDataPathError(act, p string, err error) error {
	if err == nil {
		return nil
	}
	suf := scIf(os.IsPermission(err) || errors.Is(err, os.ErrPermission), "（请检查 "+p+" 的所有者与读写权限）", "")
	return fmt.Errorf("%s: %w%s", act, err, suf)
}
func normalizeDiskCheckIntervalSec(s int) int { return scIf(s == 86400 || s == 2592000, s, 604800) }
func verifyEmbeddedWebAssets() error {
	for _, it := range []struct {
		page string
		dirs []string
	}{
		{"web/public/index.html", []string{"web/dist/public/assets", "web/public/assets"}},
		{"web/dist/admin/index.html", []string{"web/dist/admin/assets"}},
	} {
		data, err := webFS.ReadFile(it.page)
		if err != nil {
			return fmt.Errorf("读取内嵌页面 %s 失败: %w", it.page, err)
		}
		for _, ref := range webAssetRefPattern.FindAllStringSubmatch(string(data), -1) {
			found := false
			for _, dir := range it.dirs {
				if _, err := webFS.Open(path.Join(dir, ref[1])); err == nil {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("内嵌前端资源缺失: %s 引用的 assets/%s 不存在，dist 构建不完整（重新执行 npm run build:admin 后再编译）", it.page, ref[1])
			}
		}
	}
	for _, name := range scBuiltPublicAssets {
		data, err := webFS.ReadFile(path.Join("web/dist/public/assets", name))
		if err != nil || len(data) == 0 {
			return fmt.Errorf("内嵌公开页压缩资源缺失: web/dist/public/assets/%s 不存在或为空（重新执行 npm run build:admin 后再编译）", name)
		}
	}
	for _, name := range append(slices.Clone(scSharedFontAssets), scSharedLicenseAssets...) {
		if _, err := webFS.Open(path.Join("web/public/assets", name)); err != nil {
			return fmt.Errorf("内嵌共享静态资源缺失: web/public/assets/%s 不存在", name)
		}
	}
	if entries, err := webFS.ReadDir("web/dist/admin/assets"); err == nil {
		for _, e := range entries {
			if ext := strings.ToLower(path.Ext(e.Name())); !e.IsDir() && (ext == ".woff2" || ext == ".woff") {
				return fmt.Errorf("检测到重复内嵌字体资源: web/dist/admin/assets/%s", e.Name())
			}
		}
	}
	for _, lic := range scSharedLicenseAssets {
		if _, err := webFS.Open(path.Join("web/dist/admin", lic)); err == nil {
			return fmt.Errorf("检测到重复内嵌字体协议文件: web/dist/admin/%s", lic)
		}
	}
	return nil
}
func publicNodeView(view NodeView) NodeView { return scPublicNodeView(view, false) }
func scPublicNodeView(v NodeView, shallow bool) NodeView {
	v.ServerID, v.AlertEnabled, v.AgentUpdateSupported, v.ScopedTestIDs, v.DiskCheckIntervalSec = "", false, false, nil, 0
	v.AgentUpdateMode, v.AgentUpdateState, v.AgentUpdateTargetVersion, v.AgentUpdateMessage = "", "", "", ""
	if v.TrafficLimitBytes > 0 {
		v.TrafficLimitType, v.TrafficResetDay = normalizeTrafficLimitType(v.TrafficLimitType), normalizeTrafficResetDay(v.TrafficResetDay)
	} else {
		v.TrafficLimitBytes, v.TrafficLimitType, v.TrafficResetDay, v.TrafficUsedBytes, v.TrafficCycleStart = 0, "", 0, 0, 0
	}
	v.Stats.PublicIPv4, v.Stats.PublicIPv6, v.Stats.DeployMode, v.Stats.AgentVersion = "", "", "", ""
	v.Stats.AgentUpdateDisabled, v.Stats.AgentUpdateInsecure, v.Stats.DockerManagedUpdate, v.Stats.AgentRemoteUpdate = false, false, false, false
	v.DiskType, v.Stats.DiskType = publicDiskTypeLabel(v.DiskType), publicDiskTypeLabel(v.Stats.DiskType)
	if !shallow || slices.ContainsFunc(v.Stats.DiskDetails, func(d metrics.DiskDevice) bool { return publicDiskTypeLabel(d.Type) != d.Type }) {
		v.Stats.DiskDetails = scCloneSliceFn(v.Stats.DiskDetails, func(d *metrics.DiskDevice) {
			d.PowerOnHours, d.ReadBytes, d.WriteBytes, d.Type = scClonePtr(d.PowerOnHours), scClonePtr(d.ReadBytes), scClonePtr(d.WriteBytes), publicDiskTypeLabel(d.Type)
		})
	}
	scWhen(metrics.IsPhysicalHostMarker(v.Virtualization), func() { v.Virtualization, v.Stats.Virtualization = "", "" })
	return v
}
func (s *Store) bumpExpiryConfigGen() { scWhen(s != nil, func() { s.expiryConfigGen.Add(1) }) }
func (s *Store) ProbesOverviewGen() uint64 {
	return scG(s, func(x *Store) uint64 { return x.probesOverviewGen.Load() })
}
func (s *Store) bumpProbesOverviewGen() { scWhen(s != nil, func() { s.probesOverviewGen.Add(1) }) }
func scG[T any](s *Store, f func(*Store) T) T {
	var zero T
	if s == nil {
		return zero
	}
	return f(s)
}
func restartServerSelfWithRollback() error {
	err := serverRestartSelf()
	scWhen(err != nil, func() {
		scLogErr("服务端重启失败后恢复二进制备份失败: %v", serverRestoreExecutableBackup())
	})
	return err
}
func Run(ctx context.Context, cfg Config) error {
	var restart atomic.Bool
	if err := runServer(ctx, cfg, &restart); err != nil {
		return err
	}
	if restart.Load() {
		return restartServerSelfWithRollback()
	}
	return nil
}
func runServer(ctx context.Context, cfg Config, restartRequested *atomic.Bool) error {
	cfg.Addr, cfg.DataDir = cmp.Or(cfg.Addr, ":25012"), cmp.Or(cfg.DataDir, cmdutil.DefaultDataDir())
	cfg.PublicAddr = cmp.Or(cfg.PublicAddr, cfg.Addr)
	var err error
	scWhen(cfg.JWTSecret == "", func() { cfg.JWTSecret = scDo(&err, func() (string, error) { return randomToken(48) }) })
	scWhen(cfg.AgentToken == "", func() { cfg.AgentToken = scDo(&err, func() (string, error) { return randomToken(32) }) })
	runtimeAdminLogs.Reset()
	out, srvCap, repCap := sanitizingLogWriter{os.Stdout}, adminLogCaptureWriter{"server"}, adminLogCaptureWriter{"report"}
	resetLogs := func() {
		log.SetOutput(io.MultiWriter(out, srvCap))
		reportLogger.SetOutput(io.MultiWriter(out, repCap))
	}
	var srvW, repW *sizeLimitedWriter
	if cfg.DataDir == "" {
		resetLogs()
	} else {
		srvP, repP := filepath.Join(cfg.DataDir, "server.log"), filepath.Join(cfg.DataDir, "report.log")
		runtimeAdminLogs.SeedFile(srvP, "server")
		runtimeAdminLogs.SeedFile(repP, "report")
		srvW, repW = &sizeLimitedWriter{path: srvP, maxSize: 10 << 20}, &sizeLimitedWriter{path: repP, maxSize: 10 << 20}
		log.SetOutput(io.MultiWriter(out, srvCap, sanitizingLogWriter{srvW}))
		reportLogger.SetOutput(io.MultiWriter(repCap, sanitizingLogWriter{repW}))
	}
	finishLogs := sync.OnceFunc(func() {
		resetLogs()
		_, _ = srvW.Close(), repW.Close()
	})
	defer finishLogs()
	scDoE(&err, verifyEmbeddedWebAssets)
	lockPath, dataPath := filepath.Join(cfg.DataDir, "server.lock"), filepath.Join(cfg.DataDir, "state.json")
	lockFile := scDoW(&err, "获取数据目录锁失败", lockPath, func() (io.Closer, error) { return tryLockFile(lockPath) })
	if err != nil {
		return err
	}
	defer lockFile.Close()
	defer finishLogs()
	persisted, loaded, err := loadPersistedData(dataPath)
	if err != nil {
		return wrapDataPathError("读取持久化数据失败", dataPath, err)
	}
	settings := scDo(&err, func() (Settings, error) { return initSettings(cfg) })
	scWhen(loaded, func() {
		settings = scDo(&err, func() (Settings, error) { return mergeSettings(persisted.Settings, settings) })
	})
	persisted = applyPersistedDataDefaults(persisted)
	persisted.Settings, persisted.PendingHistoryDeletes, cfg.JWTSecret = settings, slices.Clone(persisted.PendingHistoryDeletes), scDefaultedTrim(settings.AuthToken, scTrim(cfg.JWTSecret))
	scDoE(&err, func() error { return ensureServerIDsForProfiles(persisted.Profiles, persisted.Nodes) })
	scDoE(&err, func() error {
		return wrapDataPathError("写入持久化数据失败", dataPath, savePersistedData(dataPath, persisted))
	})
	hm := scDoW(&err, "初始化历史存储失败", history.HistoryRootDir(cfg.DataDir), func() (*history.Manager, error) {
		return history.OpenManager(cfg.DataDir, normalizeResourceHistoryDays(settings.ResourceHistoryDays))
	})
	if err != nil {
		return err
	}
	defer func() {
		scWhen(historyManagerCloseHook != nil, func() { historyManagerCloseHook() })
		scLogErr("关闭历史存储失败: %v", hm.Close())
	}()
	commit, version := scTrim(cfg.Commit), cmp.Or(scTrim(cfg.Version), "dev")
	store := &Store{
		nodes: persisted.Nodes, profiles: persisted.Profiles, settings: settings, buildVersion: version, buildCommit: scIf(commit == "none", "", commit[:min(len(commit), 7)]),
		dataPath: dataPath, persistInterval: 10 * time.Second, alerted: persisted.Alerted, offlineSessions: persisted.OfflineSessions,
		alertStates: persisted.AlertStates, ruleSamples: map[ruleSampleKey][]ruleSample{}, historyManager: hm, loginAttempts: map[string]*loginAttempt{},
		configRefresh: map[string]struct{}{}, agentIngestRate: map[string]agentRateWindow{}, agentRegisterRate: map[string]agentRateWindow{}, startedAt: time.Now(),
	}
	replayed := scDoW(&err, "恢复历史清理任务失败", dataPath, func() (PersistedData, error) {
		return recoverLegacyHistoryAndPendingCleanup(dataPath, filepath.Join(cfg.DataDir, testHistoryFileName), hm, persisted)
	})
	store.pendingClearNodes = replayed.PendingHistoryClear
	for _, id := range replayed.PendingHistoryDeletes {
		scPut(&store.pendingNodeDeletes, id, struct{}{})
	}
	hub, statusMon, splitMode, trusted := &Hub{clients: map[*websocket.Conn]*hubClient{}}, newSystemStatusMonitor(), scTrim(cfg.PublicAddr) != "" && cfg.PublicAddr != cfg.Addr, cfg.TrustedProxyHeaders
	agentAPI, sysUpd := newAgentAPI(store, hub), &systemUpdateManager{client: updater.NewClient(updater.DefaultRepo, updater.KindServer, version)}
	webRoot := scDo(&err, func() (fs.FS, error) { return fs.Sub(webFS, "web") })
	if err != nil {
		return err
	}
	publicMux, adminMux, err := newRouteMuxes(routeDeps{cfg, store, hub, agentAPI, sysUpd, statusMon, splitMode, trusted, webRoot})
	if err != nil {
		return err
	}
	grpcServer := grpc.NewServer(grpc.MaxRecvMsgSize(maxJSONBodySize), grpc.MaxSendMsgSize(maxJSONBodySize), grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}), grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}))
	agentrpc.RegisterAgentServiceServer(grpcServer, &agentRPCServer{api: agentAPI})
	pubHandler := stripForwardedPrefixPath(wrapPublicHandler(publicMux, grpcServer), trusted)
	scWhen(publicHandlerDecorator != nil, func() { pubHandler = publicHandlerDecorator(pubHandler) })
	mkSrv := func(addr string, h http.Handler) *http.Server {
		secH := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isAgentGRPCRequest(r) {
				hdr := w.Header()
				scWhen(requestIsSecure(r, trusted), func() { hdr.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains") })
				for _, kv := range scSecHeaders {
					hdr.Set(kv[0], kv[1])
				}
			}
			h.ServeHTTP(w, r)
		})
		return &http.Server{Addr: addr, Handler: withGzip(secH), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	}
	pubSrv := mkSrv(cfg.PublicAddr, pubHandler)
	pubProtos := new(http.Protocols)
	pubProtos.SetHTTP1(true)
	pubProtos.SetUnencryptedHTTP2(true)
	pubSrv.Protocols = pubProtos
	pubSrv.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 250}
	servers := []*http.Server{pubSrv}
	scWhen(splitMode, func() {
		servers = append([]*http.Server{mkSrv(cfg.Addr, stripForwardedPrefixPath(adminMux, trusted))}, servers...)
	})
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	scLock(&store.mu, func() {
		store.restartHook = func() {
			scWhen(restartRequested != nil, func() { restartRequested.Store(true) })
			runCancel()
		}
	})
	statusMon.start(runCtx)
	tickDone := scDoneCh(func() {
		t, runner := time.NewTicker(time.Second), &tickRunner{}
		defer t.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
				scRecover("tick 巡检", func() { runner.runOnce(store, hub, time.Now()) })
			}
		}
	})
	defer func() { <-tickDone }()
	telegramDone := startTelegramBot(runCtx, store)
	shutdownDone := scDoneCh(func() {
		<-runCtx.Done()
		hub.CloseAll()
		var wg sync.WaitGroup
		for _, s := range servers {
			wg.Go(func() {
				c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = s.Shutdown(c)
			})
		}
		scWhen(!scWaitTimeout(scDoneCh(grpcServer.GracefulStop), 3*time.Second), grpcServer.Stop)
		wg.Wait()
	})
	log.Printf("管理后台路径已初始化")
	if splitMode {
		log.Printf("展示页监听: %s", cfg.PublicAddr)
		log.Printf("管理后台监听: %s", cfg.Addr)
	} else {
		log.Printf("监听: %s", cfg.Addr)
	}
	if !loaded {
		log.Printf("初始管理员账号: %s", settings.AdminUser)
		scWhen(settings.AdminPassPlain != "", func() {
			_, _ = fmt.Fprintf(os.Stdout, "%s 初始管理员密码: %s（自动生成，仅首次打印，请尽快登录修改）\n", time.Now().Format("2006/01/02 15:04:05"), settings.AdminPassPlain)
		})
		log.Print(scIf(settings.AdminPassPlain != "", "初始管理员密码: 已自动生成（仅输出至标准输出，不写入日志文件，请尽快登录修改）", "初始管理员密码: 已设置（不回显）"))
		log.Printf("初始 Agent Token 已生成")
	}
	drain := func(persist bool) {
		runCancel()
		<-shutdownDone
		<-tickDone
		scWaitTimeout(telegramDone, 5*time.Second)
		scWaitTimeout(scDoneCh(store.alertDeliveryWG.Wait), 5*time.Second)
		scLogErr("%v", store.close(persist))
	}
	listeners, errCh := make([]net.Listener, 0, len(servers)), make(chan error, len(servers))
	for _, srv := range servers {
		l, lErr := net.Listen("tcp", srv.Addr)
		if lErr != nil {
			drain(false)
			return lErr
		}
		defer l.Close()
		listeners = append(listeners, l)
	}
	for i, srv := range servers {
		go func(s *http.Server, l net.Listener) {
			e := s.Serve(l)
			errCh <- scIf(e != nil && !errors.Is(e, http.ErrServerClosed), e, nil)
		}(srv, listeners[i])
	}
	var serveErr error
	for range servers {
		if e := <-errCh; e != nil {
			serveErr = cmp.Or(serveErr, e)
			runCancel()
		}
	}
	drain(true)
	return serveErr
}
func (t *tickRunner) runOnce(store *Store, hub *Hub, now time.Time) {
	if t.lastRateSweep.IsZero() || now.Sub(t.lastRateSweep) >= 5*time.Minute {
		store.sweepExpiredAgentRateWindows(now)
		t.lastRateSweep = now
	}
	aAct, pAct, aTot := hub.ActiveClientCounts()
	var hb []byte
	res := store.scTickInspect(now, time.Now(), aAct > 0, pAct > 0, t.scLastAdminHash, t.scLastPublicHash, t.scHasAdminHash, t.scHasPublicHash)
	if aAct == 0 {
		t.scHasAdminHash = false
		if aTot > 0 {
			hub.EvictStaleAdminClients(res.tokenSalt, now)
		}
	}
	if pAct == 0 {
		t.scHasPublicHash = false
	}
	scWhen(res.hasHistory, func() {
		store.FlushResourceHistory(now)
		store.ReconcileResourceHistoryRetention()
	})
	push := func(active bool, hash uint64, lastHash *uint64, hasHash *bool, lastAt *time.Time, buf *scSharedBuf, variant, salt string) {
		defer buf.release()
		if !active {
			return
		}
		if !*hasHash || hash != *lastHash {
			scWhen(buf != nil, func() { hub.scBroadcastBufSeq(buf.data, buf, res.snapSeq, variant, salt) })
			*lastHash, *hasHash, *lastAt = hash, true, now
		} else if lastAt.IsZero() || now.Before(*lastAt) {
			*lastAt = now
		} else if now.Sub(*lastAt) >= wsAppHeartbeatInterval {
			scWhen(hb == nil, func() { hb = marshalWSControlMessage("heartbeat", now) })
			hub.scBroadcastBufSeq(hb, nil, 0, variant, salt)
			*lastAt = now
		}
	}
	push(aAct > 0, res.adminHash, &t.scLastAdminHash, &t.scHasAdminHash, &t.lastAdminBroadcastAt, res.adminBuf, adminVariant, res.tokenSalt)
	push(pAct > 0, res.publicHash, &t.scLastPublicHash, &t.scHasPublicHash, &t.lastPublicBroadcastAt, res.publicBuf, publicVariantBalanced, "")
	store.scPersistIf(res.needReconcile && store.reconcileProfiles(now))
	if !res.graceElapsed {
		return
	}
	scWhen(res.needOffline, func() { store.ReconcileOfflineTracker(now) })
	if res.needAlerts {
		targets, offEv, recEv, skipEv := store.CollectAlertEvents(now)
		title, fresh := normalizeSiteTitle(targets.SiteTitle), [2]int{}
		logList := func(evs []AlertEvent, idx int, kind, tsLbl, extra string) {
			for _, ev := range evs {
				if idx < 0 || !ev.Retry {
					scWhen(idx >= 0, func() { fresh[idx]++ })
					reportLogger.Printf("[%s] %s：%s（node=%s，%s=%s，时长=%s%s）", title, kind, formatAlertValue(ev.Display, "未命名节点"), formatAlertValue(ev.NodeID, "unknown"), tsLbl, cmp.Or(scUnix(ev.LastSeen, time.DateTime), "unknown"), formatAlertDuration(ev.OfflineSec), extra)
				}
			}
		}
		logList(offEv, 0, "离线", "最后", "")
		logList(recEv, 1, "恢复", "恢复", "")
		logList(skipEv, -1, "恢复", "恢复", "，离线告警未送达，跳过恢复通知")
		scWhen(len(targets.Channels) == 0 && fresh[0]+fresh[1] > 0, func() {
			reportLogger.Printf("[%s] 告警未发送：没有可用的通知渠道（离线 %d 个节点，恢复 %d 个节点）", title, fresh[0], fresh[1])
		})
		scWhen(len(offEv) > 0 || len(recEv) > 0, func() {
			scGoRecovered(&store.alertDeliveryWG, "告警投递", func() {
				if len(targets.Channels) == 0 {
					store.RecordAlertDelivery(offEv, nil, true)
					store.RecordAlertDelivery(recEv, nil, false)
					return
				}
				scWhen(len(offEv) > 0, func() {
					store.RecordAlertDelivery(offEv, dispatchChannelNotices(targets.Channels, targets.SiteTitle, offEv, buildAlertMessage, "告警"), true)
				})
				scWhen(len(recEv) > 0, func() {
					if r := dispatchChannelNotices(targets.Channels, targets.SiteTitle, recEv, buildRecoveryMessage, "恢复通知"); !allChannelNoticesOK(r) {
						store.RecordAlertDelivery(recEv, r, false)
					}
				})
			})
		})
	}
	if !res.needRules {
		return
	}
	if gen := store.expiryConfigGen.Load(); gen != t.lastExpiryConfigGen {
		t.lastExpiryScan, t.lastExpiryConfigGen = time.Time{}, gen
	}
	cad := RuleEvalCadence{ExpiryScan: t.expiryScanDue(now), TrafficScan: t.trafficEvalDue(now)}
	batches := store.CollectRuleEvents(now, cad)
	scSetIf(cad.ExpiryScan, &t.lastExpiryScan, now)
	scSetIf(cad.TrafficScan, &t.lastTrafficEval, now)
	scWhen(len(batches) > 0, func() {
		logRuleNoticeEvents(batches)
		scGoRecovered(&store.alertDeliveryWG, "规则告警投递", func() { deliverRuleBatches(store, batches) })
	})
}
func withGzip(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || isAgentGRPCRequest(r) || !acceptsGzip(r) || r.Header.Get("Upgrade") != "" || r.Header.Get("Range") != "" {
			next.ServeHTTP(w, r)
			return
		}
		if hdr := w.Header(); len(hdr["Vary"]) == 0 {
			hdr["Vary"] = scVaryAcceptEncoding
		} else {
			scEnsureVary(hdr, "Accept-Encoding")
		}
		gz := gzipRespWriterPool.Get().(*gzipResponseWriter)
		gz.ResponseWriter = w
		defer func() {
			if gz.decide(true); gz.on {
				_ = gz.gz.Close()
				gzipWriterPool.Put(gz.gz)
			}
			*gz = gzipResponseWriter{}
			gzipRespWriterPool.Put(gz)
		}()
		next.ServeHTTP(gz, r)
	})
}
func acceptsGzip(r *http.Request) bool {
	ae := r.Header.Get("Accept-Encoding")
	if ae == "gzip" {
		return true
	}
	for ae != "" {
		var part string
		part, ae, _ = strings.Cut(ae, ",")
		enc, params, has := strings.Cut(part, ";")
		if !strings.EqualFold(scTrim(enc), "gzip") {
			continue
		}
		if !has {
			return true
		}
		rejected := false
		for params != "" {
			var p string
			p, params, _ = strings.Cut(params, ";")
			k, v, ok := strings.Cut(p, "=")
			if ok && strings.EqualFold(scTrim(k), "q") {
				if q, err := strconv.ParseFloat(scTrim(v), 64); err == nil && q <= 0 {
					rejected = true
					break
				}
			}
		}
		if !rejected {
			return true
		}
	}
	return false
}
func (g *gzipResponseWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }
func (g *gzipResponseWriter) WriteHeader(s int) {
	if !g.decided {
		g.status = s
		scWhen(s < 200 || s == http.StatusNoContent || s == http.StatusNotModified || g.Header().Get("Content-Length") != "", func() { g.decide(false) })
	}
}
func (g *gzipResponseWriter) decide(finishing bool) {
	if g.decided {
		return
	}
	g.decided, g.status = true, cmp.Or(g.status, http.StatusOK)
	h := g.Header()
	var dst io.Writer = g.ResponseWriter
	if g.status >= 200 && g.status != http.StatusNoContent && g.status != http.StatusNotModified && h.Get("Content-Encoding") == "" {
		small := (finishing || len(g.buf) > 0) && len(g.buf) < 1024
		if cl := h.Get("Content-Length"); cl != "" {
			n, err := strconv.Atoi(cl)
			small = err == nil && n < 1024
		}
		if !small {
			ct, _, _ := strings.Cut(h.Get("Content-Type"), ";")
			if slices.Contains([]string{"text/html", "text/css", "text/javascript", "application/javascript", "application/json", "image/svg+xml"}, scLow(ct)) {
				g.gz, g.on = gzipWriterPool.Get().(*gzip.Writer), true
				g.gz.Reset(g.ResponseWriter)
				h["Content-Encoding"] = scGzipContentEncoding
				h.Del("Content-Length")
				h.Del("Accept-Ranges")
				dst = g.gz
			}
		}
	}
	g.ResponseWriter.WriteHeader(g.status)
	if len(g.buf) > 0 {
		_, _ = dst.Write(g.buf)
		g.buf = nil
	}
}
func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if g.decided {
		return scIf[io.Writer](g.on, g.gz, g.ResponseWriter).Write(p)
	}
	g.buf = append(g.buf, p...)
	scWhen(len(g.buf) >= 4096, func() { g.decide(false) })
	return len(p), nil
}
func isBcryptHash(v string) bool {
	return slices.Contains([]string{"$2a$", "$2b$", "$2y$"}, v[:min(len(v), 4)])
}
func hashPassword(p string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost)
	return string(h), err
}
func verifyPassword(pass, stored string) bool {
	if stored == "" || pass == "" {
		return false
	}
	if isBcryptHash(stored) {
		return bcrypt.CompareHashAndPassword([]byte(stored), []byte(pass)) == nil
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(pass)) == 1
}
func (s *Store) updateNodeStats(stats metrics.NodeStats) (bool, *offlineRecoveryCandidate, error) {
	var persist, updateReconciled bool
	var recovery *offlineRecoveryCandidate
	now := time.Now()
	s.mu.Lock()
	prev, existed := s.nodes[stats.NodeID]
	var newServerID string
	if p := s.profiles[stats.NodeID]; p == nil || scTrim(p.ServerID) == "" {
		id, err := s.scGenUniqueProfileTokenLocked(10, func(np *NodeProfile) string { return np.ServerID })
		if err != nil {
			s.mu.Unlock()
			return false, nil, err
		}
		newServerID = id
	}
	accept := scTrim(prev.Stats.NodeID) == "" || prev.Stats.Timestamp <= 0 || stats.Timestamp <= 0 || stats.Timestamp >= prev.Stats.Timestamp || prev.Stats.Timestamp-stats.Timestamp > 30 || (!prev.LastSeen.IsZero() && now.Sub(prev.LastSeen) >= 15*time.Second)
	storedStats, mergedStats := prev.Stats, metrics.NodeStats{}
	if accept {
		mergedStats = mergeNodeStatsStaticInfo(prev.Stats, stats)
		storedStats = mergedStats
		storedStats.Disk = slices.Clone(mergedStats.Disk)
		scWhen(mergedStats.StaticInfo && mergedStats.GPUCollected && len(mergedStats.GPU) > 0, func() { storedStats.GPU = cloneGPUInfos(mergedStats.GPU) })
		if !mergedStats.NetworkTestsChanged && len(mergedStats.NetworkTests) == 0 && len(prev.Stats.NetworkTests) > 0 {
			storedStats.NetworkTests = prev.Stats.NetworkTests
		} else {
			storedStats.NetworkTests = scCloneSliceFn(mergedStats.NetworkTests, func(x *metrics.NetworkTestResult) { x.LatencyMs = scClonePtr(x.LatencyMs) })
		}
	} else if stats.DiskDetailsCollected && len(stats.DiskDetails) > 0 && stats.DiskDetailsUpdatedAt >= storedStats.DiskDetailsUpdatedAt {
		storedStats.DiskDetails, storedStats.DiskDetailsCollected, storedStats.DiskDetailsUpdatedAt, storedStats.DiskType = cloneDiskDevices(stats.DiskDetails), true, stats.DiskDetailsUpdatedAt, cmp.Or(scTrim(storedStats.DiskType), stats.DiskType)
	}
	s.nodes[stats.NodeID] = NodeState{storedStats, now, scIf(prev.FirstSeen.IsZero(), now, prev.FirstSeen)}
	scWhen(!existed, s.bumpProbesOverviewGen)
	p := s.profiles[stats.NodeID]
	if p == nil || p.AlertEnabled == nil || p.DiskCheckIntervalSec != normalizeDiskCheckIntervalSec(p.DiskCheckIntervalSec) || (len(p.Groups) == 0 && (p.Group != "" || len(p.Tags) > 0)) || (len(p.Groups) > 0 && p.Group == "" && len(p.Tags) == 0) {
		p = s.ensureProfileLocked(stats.NodeID)
	}
	scWhen(newServerID != "", func() { p.ServerID, persist = newServerID, true })
	scWhen(p.TestIntervalSec == 0, func() { p.TestIntervalSec, persist = defaultTestIntervalSec, true })
	if n := normalizeDiskCheckIntervalSec(p.DiskCheckIntervalSec); p.DiskCheckIntervalSec != n {
		p.DiskCheckIntervalSec, persist = n, true
	}
	if a := cmp.Or(storedStats.NodeAlias, storedStats.NodeName, storedStats.Hostname); p.Alias == "" && a != "" {
		p.Alias, persist = a, true
	}
	if !p.GroupSeeded {
		if len(p.Groups) > 0 {
			p.GroupSeeded, persist = true, true
		} else if g, t, ok := parseSeededNodeGroup(storedStats.NodeGroup); ok {
			s.ensureSeededGroupInSettingsLocked(g, t)
			p.Groups = []string{canonicalGroupSelection(g, t)}
			p.Group, p.Tags = g, scIf(t != "", []string{t}, nil)
			p.GroupSeeded, persist = true, true
			s.markAgentConfigRefreshLocked(stats.NodeID)
		}
	}
	persist = s.applyAutoRenewLocked(p, now) || persist
	if accept {
		_, reset := s.applyTrafficCounterLocked(stats.NodeID, p, stats, prev.Stats.UptimeSec, now)
		persist = persist || reset
	}
	reconciledUpd := false
	if p.AgentUpdate != nil {
		cur, target := scTrim(storedStats.AgentVersion), scDefaultedTrim(p.AgentUpdateTargetVersion, scTrim(p.AgentUpdate.Version))
		if cur != "" && target != "" && updater.VersionsEqual(cur, target) {
			p.AgentUpdate, p.AgentUpdateState, p.AgentUpdateTargetVersion, p.AgentUpdateMessage, p.AgentUpdateLeaseUntil, p.AgentUpdateReportedAt, reconciledUpd = nil, agentUpdateStateSucceeded, target, "节点已上报目标版本，服务端已自动完成更新任务收口", 0, now.Unix(), true
		}
	}
	scWhen(reconciledUpd || expireStaleAgentUpdateLocked(p, now), func() { persist, updateReconciled = true, true })
	p.UpdatedAt = now.Unix()
	if sess, ok := s.offlineSessions[stats.NodeID]; ok && sess.StartedAt > 0 {
		recovery = &offlineRecoveryCandidate{stats.NodeID, sess.StartedAt, now.UTC()}
	}
	s.persistDirtyGen++
	periodic, hm := !persist && s.shouldPersistLocked(now), s.historyManager
	s.mu.Unlock()
	if persist {
		s.persistLogged()
	} else if periodic {
		s.schedulePeriodicPersist()
	}
	if accept && hm != nil {
		scWhen(len(storedStats.NetworkTests) > 0 && mergedStats.NetworkTestsChanged, func() {
			scLogErr("写入 network TSDB 失败: %v", hm.AppendNetworkBatch(mergedStats.NodeID, mergedStats.NetworkTests, now))
		})
		scLogErr("写入资源 TSDB 失败: %v", hm.ObserveResource(mergedStats.NodeID, mergedStats, now))
	}
	return updateReconciled, recovery, nil
}
func mergeNodeStatsStaticInfo(cur, inc metrics.NodeStats) metrics.NodeStats {
	if scTrim(cur.NodeID) == "" {
		inc.DiskDetails = cloneDiskDevices(inc.DiskDetails)
		return inc
	}
	if !inc.StaticInfo {
		inc.OS, inc.Arch, inc.StaticInfo, inc.StaticUpdatedAt, inc.CPU.Model, inc.CPU.Cores = cur.OS, cur.Arch, cur.StaticInfo, cur.StaticUpdatedAt, cur.CPU.Model, cur.CPU.Cores
		inc.Virtualization, inc.DiskType, inc.GPU = scIf(scTrim(inc.Virtualization) == "", cur.Virtualization, inc.Virtualization), scIf(scTrim(inc.DiskType) == "", cur.DiskType, inc.DiskType), mergeGPUStaticInfo(cur.GPU, inc.GPU, inc.GPUCollected)
	} else {
		scSetIf(scTrim(inc.DiskType) == "" && scTrim(cur.DiskType) != "", &inc.DiskType, cur.DiskType)
		scWhen(!inc.GPUCollected && len(inc.GPU) == 0 && len(cur.GPU) > 0, func() { inc.GPU = cloneGPUInfos(cur.GPU) })
	}
	if !inc.DiskDetailsCollected && (len(cur.DiskDetails) > 0 || cur.DiskDetailsCollected) {
		inc.DiskDetails, inc.DiskDetailsCollected, inc.DiskDetailsUpdatedAt = cloneDiskDevices(cur.DiskDetails), cur.DiskDetailsCollected, cur.DiskDetailsUpdatedAt
	} else if inc.DiskDetailsCollected && len(inc.DiskDetails) == 0 && len(cur.DiskDetails) > 0 {
		inc.DiskDetails, inc.DiskDetailsUpdatedAt = cloneDiskDevices(cur.DiskDetails), cur.DiskDetailsUpdatedAt
	} else {
		inc.DiskDetails = cloneDiskDevices(inc.DiskDetails)
	}
	return inc
}
func mergeGPUStaticInfo(cur, inc []metrics.GPUInfo, collected bool) []metrics.GPUInfo {
	if len(inc) == 0 {
		return scIf(collected, []metrics.GPUInfo(nil), cloneGPUInfos(cur))
	}
	byID, byIdx := scIndexStr(cur, func(g metrics.GPUInfo) string { return g.ID }), scIndexBy(cur, func(g metrics.GPUInfo) int { return g.Index })
	return scCloneSliceFn(inc, func(g *metrics.GPUInfo) {
		prev, ok := byID[scTrim(g.ID)]
		scWhen(!ok, func() { prev, ok = byIdx[g.Index] })
		scWhen(ok, func() {
			g.ID, g.Name, g.Vendor, g.DriverVersion, g.DriverDate, g.DirectXVersion, g.SharedMemoryTotal = cmp.Or(g.ID, prev.ID), cmp.Or(g.Name, prev.Name), cmp.Or(g.Vendor, prev.Vendor), cmp.Or(g.DriverVersion, prev.DriverVersion), cmp.Or(g.DriverDate, prev.DriverDate), cmp.Or(g.DirectXVersion, prev.DirectXVersion), cmp.Or(g.SharedMemoryTotal, prev.SharedMemoryTotal)
		})
		g.Engine3DPercent, g.EngineCopyPercent, g.EngineVideoEncodePercent, g.EngineVideoDecodePercent = scClonePtr(g.Engine3DPercent), scClonePtr(g.EngineCopyPercent), scClonePtr(g.EngineVideoEncodePercent), scClonePtr(g.EngineVideoDecodePercent)
	})
}
func (s *Store) offlineAlertThreshold() time.Duration {
	return scIf(s.settings.AlertOfflineSec > 0, time.Duration(s.settings.AlertOfflineSec)*time.Second, 5*time.Minute)
}
func (s *Store) ReconcileOfflineTracker(now time.Time) {
	var persist bool
	var cands []offlineRecoveryCandidate
	s.mu.Lock()
	th := s.offlineAlertThreshold()
	for id, node := range s.nodes {
		sess, has := s.offlineSessions[id]
		if now.Sub(node.LastSeen) >= th {
			if !has {
				scPut(&s.offlineSessions, id, OfflineSessionState{node.LastSeen.Unix()})
				persist = true
			}
		} else if has {
			switch {
			case sess.StartedAt <= 0:
				delete(s.offlineSessions, id)
				persist = true
			case sess.StartedAt > now.Unix():
				s.offlineSessions[id], persist = OfflineSessionState{now.Unix()}, true
			case now.UTC().After(time.Unix(sess.StartedAt, 0).UTC()):
				cands = append(cands, offlineRecoveryCandidate{id, sess.StartedAt, now.UTC()})
			}
		}
	}
	maps.DeleteFunc(s.offlineSessions, func(id string, _ OfflineSessionState) bool {
		_, ok := s.nodes[id]
		persist = persist || !ok
		return !ok
	})
	s.mu.Unlock()
	s.scPersistIf(persist)
	for _, c := range cands {
		s.completeOfflineRecovery(c)
	}
}
func (s *Store) completeOfflineRecovery(c offlineRecoveryCandidate) {
	if c.NodeID = scTrim(c.NodeID); c.NodeID == "" || c.StartedAt <= 0 {
		return
	}
	defer s.lockAgentNodeMutation(c.NodeID)()
	rec, start := c.RecoveredAt.UTC(), time.Unix(c.StartedAt, 0).UTC()
	dur := rec.Sub(start)
	hm := scRLock(&s.mu, func() *history.Manager {
		return scIf(scHas(s.nodes, c.NodeID) && dur > 0 && s.offlineSessions[c.NodeID].StartedAt == c.StartedAt, s.historyManager, nil)
	})
	if hm == nil {
		return
	}
	if hasEv, err := hm.HasOfflineEventForSession(c.NodeID, start); err != nil {
		log.Printf("检查 offline TSDB 去重失败 node=%s: %v", c.NodeID, err)
		return
	} else if !hasEv {
		if err := hm.AppendOfflineEvent(c.NodeID, rec, dur); err != nil {
			log.Printf("写入 offline TSDB 失败 node=%s: %v", c.NodeID, err)
			return
		}
	}
	persist := false
	scLock(&s.mu, func() {
		if cur, ok := s.offlineSessions[c.NodeID]; ok && cur.StartedAt == c.StartedAt {
			delete(s.offlineSessions, c.NodeID)
			persist = true
		}
	})
	s.scPersistIf(persist)
}
func (s *Store) CollectAlertEvents(now time.Time) (AlertTargets, []AlertEvent, []AlertEvent, []AlertEvent) {
	var offEv, recEv, skipEv []AlertEvent
	persist := false
	s.mu.Lock()
	c := s.sfEnsureRuleEvalCacheLocked()
	rule := c.offlineRule
	disabled, th := s.settings.AlertOfflineSec <= 0 || !rule.Enabled, s.offlineAlertThreshold()
	hasAlerted := len(s.alerted) > 0
	for id, node := range s.nodes {
		var state AlertedState
		var was bool
		if hasAlerted {
			state, was = s.alerted[id]
		}
		p := s.profiles[id]
		if p == nil {
			p = s.ensureProfileLocked(id)
		}
		if disabled || !s.sfNodeOfflineMatchesLocked(c, id, p) {
			if was {
				delete(s.alerted, id)
				persist = true
			}
			continue
		}
		offFor := now.Sub(node.LastSeen)
		if offFor < th {
			if !was || (state.RecoveryPending && !state.NextRetryAt.IsZero() && now.Before(state.NextRetryAt) && state.NextRetryAt.Sub(now) <= 5*time.Minute) {
				continue
			}
			disp := resolveAlertDisplay(p, node.Stats, id)
			offSec := scIf(!state.OfflineSince.IsZero(), int64(now.Sub(state.OfflineSince).Seconds()), 0)
			ev := AlertEvent{NodeID: id, Display: disp, OS: node.Stats.OS, LastSeen: node.LastSeen.Unix(), OfflineSec: offSec, OfflineSince: state.OfflineSince.UnixNano(), RetryCount: state.RetryCount, Delivered: scIf(state.RecoveryPending, scCloneMap(state.Delivered), nil), Retry: state.RecoveryPending}
			if !state.RecoveryPending && state.RetryCount > 0 && len(state.Delivered) == 0 {
				skipEv = append(skipEv, ev)
			} else {
				recEv = append(recEv, ev)
			}
			delete(s.alerted, id)
			persist = true
			continue
		}
		if was && !state.RecoveryPending {
			if state.NextRetryAt.IsZero() || (now.Before(state.NextRetryAt) && state.NextRetryAt.Sub(now) <= 5*time.Minute) {
				continue
			}
			disp := resolveAlertDisplay(p, node.Stats, id)
			offSec := scIf(!state.OfflineSince.IsZero(), int64(now.Sub(state.OfflineSince).Seconds()), 0)
			newInc := state.OfflineSince.Before(node.LastSeen)
			scWhen(newInc, func() { state, offSec = AlertedState{OfflineSince: node.LastSeen}, int64(offFor.Seconds()) })
			offEv = append(offEv, AlertEvent{NodeID: id, Display: disp, OS: node.Stats.OS, LastSeen: node.LastSeen.Unix(), OfflineSec: offSec, OfflineSince: state.OfflineSince.UnixNano(), Delivered: scCloneMap(state.Delivered), Retry: !newInc})
			state.NextRetryAt = time.Time{}
			s.alerted[id], persist = state, true
		} else {
			disp := resolveAlertDisplay(p, node.Stats, id)
			offEv = append(offEv, AlertEvent{NodeID: id, Display: disp, OS: node.Stats.OS, LastSeen: node.LastSeen.Unix(), OfflineSec: int64(offFor.Seconds()), OfflineSince: node.LastSeen.UnixNano()})
			s.alerted[id], persist, hasAlerted = AlertedState{OfflineSince: node.LastSeen}, true, true
		}
	}
	if len(s.alerted) > 0 {
		maps.DeleteFunc(s.alerted, func(id string, _ AlertedState) bool {
			ok := scHas(s.nodes, id)
			persist = persist || !ok
			return !ok
		})
	}
	var targets AlertTargets
	if len(offEv) > 0 || len(recEv) > 0 || len(skipEv) > 0 {
		targets = AlertTargets{ruleChannelsFor(rule, enabledNotifyChannels(s.settings)), normalizeSiteTitle(s.settings.SiteTitle)}
	}
	s.mu.Unlock()
	s.scPersistIf(persist)
	return targets, offEv, recEv, skipEv
}
func alertRetryBackoff(retryCount int) time.Duration {
	return min(2*time.Second<<min(max(retryCount-1, 0), 8), 5*time.Minute)
}
func owedAlertEvents(evs []AlertEvent, ch string) []AlertEvent {
	return scFilterMap(evs, func(ev AlertEvent) (AlertEvent, bool) { return ev, !ev.Delivered[ch] })
}
func (s *Store) RecordAlertDelivery(events []AlertEvent, results map[string]bool, offline bool) {
	persist := false
	s.mu.Lock()
	now := time.Now()
	allDone := func(deliv map[string]bool) bool {
		done := len(results) > 0
		for ch := range results {
			done = done && deliv[ch]
		}
		return done
	}
	for _, ev := range events {
		state, ok := s.alerted[ev.NodeID]
		if offline {
			if !ok || state.RecoveryPending || (ev.OfflineSince > 0 && !state.OfflineSince.IsZero() && state.OfflineSince.UnixNano() != ev.OfflineSince) {
				continue
			}
			changed := false
			for ch, success := range results {
				if success && !state.Delivered[ch] {
					scPut(&state.Delivered, ch, true)
					changed = true
				}
			}
			if allDone(state.Delivered) {
				state.NextRetryAt, state.RetryCount = time.Time{}, 0
				s.alerted[ev.NodeID], persist = state, persist || changed
				continue
			}
			state.RetryCount++
		} else {
			deliv := scCloneMapNonNil(ev.Delivered, nil)
			for ch, success := range results {
				scWhen(success, func() { deliv[ch] = true })
			}
			if allDone(deliv) || (!ok && !scHas(s.nodes, ev.NodeID)) {
				continue
			}
			if !ok {
				offSince := scIf(ev.OfflineSince > 0, time.Unix(0, ev.OfflineSince), now.Add(-time.Duration(ev.OfflineSec)*time.Second))
				state = AlertedState{OfflineSince: offSince, RetryCount: ev.RetryCount + 1, Delivered: deliv, RecoveryPending: true}
			} else {
				if !state.RecoveryPending || (ev.OfflineSince > 0 && !state.OfflineSince.IsZero() && state.OfflineSince.UnixNano() != ev.OfflineSince) {
					continue
				}
				state.Delivered = deliv
				state.RetryCount++
			}
		}
		state.NextRetryAt = now.Add(alertRetryBackoff(state.RetryCount))
		s.alerted[ev.NodeID], persist = state, true
	}
	s.mu.Unlock()
	s.scPersistIf(persist)
}
func resolveAlertDisplay(p *NodeProfile, stats metrics.NodeStats, id string) string {
	alias := ""
	scWhen(p != nil, func() { alias = scTrim(p.Alias) })
	return cmp.Or(alias, scTrim(stats.NodeName), id)
}
func scUnix(s int64, l string) string { return scIf(s > 0, time.Unix(s, 0).Local().Format(l), "") }
func scBuildEventNotice(siteTitle string, events []AlertEvent, heading, durLbl, tsLbl, fallback, bDur, bTs string) string {
	site := normalizeSiteTitle(siteTitle)
	if len(events) == 1 {
		ev := events[0]
		lines := []string{fmt.Sprintf("【%s】%s · %s", site, heading, formatAlertValue(ev.Display, "未命名节点"))}
		scAppendIf(ev.OfflineSec > 0, &lines, fmt.Sprintf("%s：%s", durLbl, formatAlertDuration(ev.OfflineSec)))
		ts := scUnix(ev.LastSeen, time.DateTime)
		scAppendIf(ts != "", &lines, fmt.Sprintf("%s：%s", tsLbl, ts))
		scAppendIf(len(lines) == 1, &lines, fallback)
		return strings.Join(lines, "\n")
	}
	lines := []string{fmt.Sprintf("【%s】%s（%d 台）", site, heading, len(events))}
	for _, ev := range events {
		label, parts := formatAlertValue(ev.Display, "未命名节点"), []string(nil)
		scAppendIf(ev.OfflineSec > 0, &parts, fmt.Sprintf("%s %s", bDur, formatAlertDuration(ev.OfflineSec)))
		ts := scUnix(ev.LastSeen, "15:04:05")
		scAppendIf(ts != "", &parts, fmt.Sprintf("%s %s", bTs, ts))
		lines = append(lines, scIf(len(parts) > 0, fmt.Sprintf("• %s · %s", label, strings.Join(parts, "，")), "• "+label))
	}
	return strings.Join(lines, "\n")
}
func buildAlertMessage(s string, evs []AlertEvent) string {
	return scBuildEventNotice(s, evs, "🔴 节点离线", "已离线", "最后在线", "节点已停止上报，请检查网络或服务状态。", "已离线", "最后在线")
}
func buildRecoveryMessage(s string, evs []AlertEvent) string {
	return scBuildEventNotice(s, evs, "🟢 节点恢复", "中断时长", "恢复时间", "节点已重新上线并恢复上报。", "中断", "恢复于")
}
func formatAlertDuration(sec int64) string {
	sec = max(sec, 0)
	for _, u := range []struct {
		lim, div int64
		suf      string
	}{{60, 1, "秒"}, {3600, 60, "分钟"}, {86400, 3600, "小时"}} {
		if sec < u.lim {
			return fmt.Sprintf("%d%s", sec/u.div, u.suf)
		}
	}
	return fmt.Sprintf("%d天", sec/86400)
}
func formatAlertValue(value, fallback string) string {
	return cmp.Or(strings.Map(func(r rune) rune { return scIf(r < 0x20 || r == 0x7f, -1, r) }, strings.TrimSpace(value)), fallback)
}
func isAlertEnabled(p *NodeProfile) bool { return p == nil || p.AlertEnabled == nil || *p.AlertEnabled }
func publicDiskTypeLabel(raw string) string {
	return scIf(strings.EqualFold(strings.TrimSpace(raw), "cloud") || strings.TrimSpace(raw) == "云盘", "HDD", raw)
}
func cloneDiskDevices(v []metrics.DiskDevice) []metrics.DiskDevice {
	return scCloneSliceFn(v, func(x *metrics.DiskDevice) {
		x.PowerOnHours, x.ReadBytes, x.WriteBytes = scClonePtr(x.PowerOnHours), scClonePtr(x.ReadBytes), scClonePtr(x.WriteBytes)
	})
}
func cloneGPUInfos(v []metrics.GPUInfo) []metrics.GPUInfo {
	return scCloneSliceFn(v, func(g *metrics.GPUInfo) {
		g.Engine3DPercent, g.EngineCopyPercent, g.EngineVideoEncodePercent, g.EngineVideoDecodePercent = scClonePtr(g.Engine3DPercent), scClonePtr(g.EngineCopyPercent), scClonePtr(g.EngineVideoEncodePercent), scClonePtr(g.EngineVideoDecodePercent)
	})
}
func cloneNodeStats(st metrics.NodeStats) metrics.NodeStats {
	st.Disk, st.DiskDetails, st.GPU = slices.Clone(st.Disk), cloneDiskDevices(st.DiskDetails), cloneGPUInfos(st.GPU)
	st.NetworkTests = scCloneSliceFn(st.NetworkTests, func(x *metrics.NetworkTestResult) { x.LatencyMs = scClonePtr(x.LatencyMs) })
	return st
}
func cloneGroupNodes(v []GroupNode) []GroupNode {
	return scCloneSliceFn(v, func(n *GroupNode) { n.Children = cloneGroupNodes(n.Children) })
}
func cloneAISettings(s AISettings) AISettings {
	s.OpenAICompatibles = slices.Clone(s.OpenAICompatibles)
	return s
}
func cloneTestCatalog(items []TestCatalogItem) []TestCatalogItem {
	out := slices.Clone(items)
	for i := range out {
		out[i].Scope = cloneAlertScopePtr(out[i].Scope)
	}
	return out
}
func cloneSettings(s Settings) Settings {
	s.AlertTelegramUserIDs, s.AdminAuth, s.AISettings = slices.Clone(s.AlertTelegramUserIDs), cloneAdminAuthSettings(s.AdminAuth), cloneAISettings(s.AISettings)
	s.Groups, s.GroupTree, s.TestCatalog, s.AlertRules = slices.Clone(s.Groups), cloneGroupNodes(s.GroupTree), cloneTestCatalog(s.TestCatalog), cloneAlertRules(s.AlertRules)
	s.NotifyChannels = scCloneSliceFn(s.NotifyChannels, func(ch *NotifyChannel) { *ch = cloneNotifyChannel(*ch) })
	return s
}
func isAgentUpdateTerminalState(state string) bool {
	return slices.Contains([]string{agentUpdateStateSucceeded, agentUpdateStateFailed}, strings.ToLower(strings.TrimSpace(state)))
}
func normalizeAgentUpdateReportState(state string) (string, bool) {
	s := scLow(state)
	ok := slices.Contains([]string{agentUpdateStateUpdating, agentUpdateStateRestarting, agentUpdateStateSucceeded, agentUpdateStateFailed}, s)
	return scIf(ok, s, ""), ok
}
func expireStaleAgentUpdateLocked(p *NodeProfile, now time.Time) bool {
	if p == nil || p.AgentUpdate == nil || isAgentUpdateTerminalState(p.AgentUpdateState) || p.AgentUpdate.RequestedAt <= 0 || now.Unix()-p.AgentUpdate.RequestedAt < int64(agentUpdateDispatchTimeout/time.Second) || (p.AgentUpdateReportedAt > 0 && now.Unix()-p.AgentUpdateReportedAt < 600) {
		return false
	}
	p.AgentUpdate, p.AgentUpdateState, p.AgentUpdateLeaseUntil, p.AgentUpdateReportedAt, p.AgentUpdateMessage = nil, agentUpdateStateFailed, 0, now.Unix(), "更新任务超过 1 小时未完成，已自动收口"
	return true
}
func resolveAgentUpdateMode(stats metrics.NodeStats) string {
	if strings.EqualFold(scTrim(stats.DeployMode), string(updater.DeployModeDocker)) {
		return scIf(stats.DockerManagedUpdate, "docker-managed", string(updater.DeployModeDocker))
	}
	return scIf(strings.Contains(scLow(stats.OS), "windows"), "windows", "binary")
}
func resolveAgentUpdateSupported(stats metrics.NodeStats) bool {
	return resolveAgentUpdateUnsupportedReason(stats) == ""
}
func resolveAgentUpdateUnsupportedReason(stats metrics.NodeStats) string {
	switch {
	case stats.AgentUpdateDisabled:
		return "当前 Agent 已禁用远程更新"
	case !stats.AgentRemoteUpdate:
		return scIf(strings.EqualFold(strings.TrimSpace(stats.DeployMode), string(updater.DeployModeDocker)),
			"当前 Docker Agent 未启用远程更新（请更新至支持容器内直接更新的新版镜像并保持 /app 可写；若使用只读根文件系统，可设置 CM_ENABLE_DOCKER_UPDATE=1 并挂载 /var/run/docker.sock）",
			"当前 Agent 未上报远程更新能力")
	}
	return ""
}
func normalizeTelegramUserIDs(ids []int64) []int64 {
	seen := map[int64]struct{}{}
	return scFilterMap(ids, func(id int64) (int64, bool) { return id, id > 0 && scOnce(seen, id) })
}
func normalizeSiteTitle(t string) string { return scDefaultedTrim(t, defaultSiteTitle) }
func parsePublicHistoryRange(raw string, now time.Time) (string, time.Time, time.Time, error) {
	key := cmp.Or(scLow(raw), "1h")
	key = scIf(key == "1d", "24h", key)
	dur, ok := map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}[key]
	if !ok {
		return "", time.Time{}, time.Time{}, errors.New("invalid range")
	}
	to := now.UTC()
	return key, to.Add(-dur), to, nil
}
func broadcastStoreSnapshot(hub *Hub, store *Store) {
	if hub == nil || store == nil {
		return
	}
	aAct, pAct, aTot := hub.ActiveClientCounts()
	if aAct == 0 && pAct == 0 {
		scWhen(aTot > 0, func() { hub.EvictStaleAdminClients(store.Credentials().TokenSalt, time.Now()) })
		return
	}
	now := time.Now()
	res := store.scTickInspect(now, now, aAct > 0, pAct > 0, 0, 0, false, false)
	defer res.publicBuf.release()
	defer res.adminBuf.release()
	scWhen(aAct == 0 && aTot > 0, func() { hub.EvictStaleAdminClients(res.tokenSalt, now) })
	scWhen(pAct > 0 && res.publicBuf != nil, func() { hub.scBroadcastBufSeq(res.publicBuf.data, res.publicBuf, res.snapSeq, publicVariantBalanced, "") })
	scWhen(aAct > 0 && res.adminBuf != nil, func() { hub.scBroadcastBufSeq(res.adminBuf.data, res.adminBuf, res.snapSeq, adminVariant, res.tokenSalt) })
}
func normalizeHistoryEntry(e *TestHistoryEntry) {
	if e == nil {
		return
	}
	scSetIf(e.Times == nil, &e.Times, []int64{})
	n := len(e.Times)
	fix := func(s []*float64) []*float64 {
		return scIf(len(s) > n, s[max(len(s)-n, 0):], append(slices.Grow(s, max(n-len(s), 0)), make([]*float64, max(n-len(s), 0))...))
	}
	e.Latency, e.Loss = fix(e.Latency), fix(e.Loss)
}
func (s *Store) HasNode(id string) bool {
	if id = scTrim(id); id == "" {
		return false
	}
	return scRLock(&s.mu, func() bool {
		if p := s.profiles[id]; p != nil {
			gn, tk, tm := groupSelectionSets(s.settings)
			if !nodePublicVisibleSetsLocked(gn, tk, tm, p.HideFromDisplay, p.HideFromCR, p.HideFromAll, normalizeGroupSelections(p.Groups)) {
				return false
			}
		}
		return scHas(s.nodes, id)
	})
}
func (s *Store) QueryPublicNodeHistory(ctx context.Context, id string, from, to time.Time) (map[string]*TestHistoryEntry, error) {
	if id = scTrim(id); id == "" || s == nil || s.historyManager == nil || s.historyManager.NetworkStore() == nil {
		return map[string]*TestHistoryEntry{}, nil
	}
	entries, err := s.historyManager.NetworkStore().QueryPublicRange(ctx, id, from, to)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*TestHistoryEntry, len(entries))
	for k, e := range entries {
		scWhen(e != nil, func() {
			out[k] = &TestHistoryEntry{slices.Clone(e.Latency), slices.Clone(e.Loss), slices.Clone(e.Times), e.LastAt, e.MinIntervalSec, e.AvgIntervalSec}
		})
	}
	return out, nil
}
func (s *Store) QueryNodeProbeOverviewStats(ctx context.Context, id string, from, to time.Time) (map[string]*history.NetworkOverviewStats, error) {
	if id = scTrim(id); id == "" || s == nil || s.historyManager == nil || s.historyManager.NetworkStore() == nil {
		return map[string]*history.NetworkOverviewStats{}, nil
	}
	return s.historyManager.NetworkStore().QueryOverviewStats(ctx, id, from, to)
}
func (s *Store) ReconcileResourceHistoryRetention() {
	hm := scRLock(&s.mu, func() *history.Manager { return s.historyManager })
	scWhen(hm != nil && hm.ResourceStore() != nil, func() {
		scLogErr("应用资源历史保留设置失败: %v", hm.ResourceStore().SyncRetention(s.ResourceHistoryDays))
	})
}
func (s *Store) FlushResourceHistory(now time.Time) {
	hm := scRLock(&s.mu, func() *history.Manager { return s.historyManager })
	scWhen(hm != nil, func() { scLogErr("落盘资源历史失败: %v", hm.FlushResourceHistory(now)) })
}
func (s *Store) Snapshot() []NodeView { return scRLock(&s.mu, s.publicSnapshotLocked) }
func (s *Store) AdminSnapshot() []NodeView {
	return scRLock(&s.mu, func() []NodeView { return s.snapshotLocked(true) })
}
func (s *Store) publicSnapshotLocked() []NodeView {
	gn, tk, tm := groupSelectionSets(s.settings)
	return scFilterMap(s.snapshotLocked(false), func(v NodeView) (NodeView, bool) {
		ok := nodePublicVisibleSetsLocked(gn, tk, tm, v.HiddenFromDisplay, v.HiddenFromCR, v.HiddenFromAll, v.Groups)
		return scIf(ok, publicNodeView(v), NodeView{}), ok
	})
}
func nodePublicVisibleSetsLocked(gn, tk map[string]struct{}, tm, hideDisplay, hideCR, hideAll bool, groups []string) bool {
	return !hideDisplay && (!hideCR || !hideAll || len(filterGroupSelections(groups, gn, tk, tm)) > 0)
}
func (s *Store) applyAdminScopedTestsView(view *NodeView, nodeID string, profile *NodeProfile) {
	if profile == nil {
		return
	}
	manual := scIndexStr(profile.TestSelections, func(sel TestSelection) string { return sel.TestID })
	scoped := scFilterMap(s.settings.TestCatalog, func(it TestCatalogItem) (string, bool) {
		return it.ID, it.Scope != nil && !scHas(manual, it.ID) && ruleScopeMatches(*it.Scope, nodeID, profile)
	})
	view.ScopedTestIDs = scIf(len(scoped) == 0, nil, scoped)
}
func (s *Store) snapshotLocked(includeProfileOnly bool) []NodeView {
	views, now, seen := make([]NodeView, 0, len(s.nodes)), time.Now(), make(map[string]struct{}, len(s.nodes))
	addAdmin := func(v *NodeView, id string, p *NodeProfile) {
		if p != nil {
			v.TrafficUsedBytes, v.TrafficCycleStart = effectiveTrafficView(p, now)
			s.applyAdminScopedTestsView(v, id, p)
		}
	}
	for _, node := range s.nodes {
		seen[node.Stats.NodeID] = struct{}{}
		if view, ok := s.nodeViewLocked(node.Stats.NodeID, now); ok {
			scWhen(includeProfileOnly, func() { addAdmin(&view, node.Stats.NodeID, s.profiles[node.Stats.NodeID]) })
			views = append(views, view)
		}
	}
	if includeProfileOnly {
		for id, p := range s.profiles {
			if !scHas(seen, id) {
				if view, ok := profileOnlyNodeView(id, p); ok {
					addAdmin(&view, id, p)
					views = append(views, view)
				}
			}
		}
	}
	slices.SortFunc(views, func(l, r NodeView) int {
		return cmp.Or(cmp.Compare(l.Group, r.Group), scNatCmp(scNatKey(l.Alias), scNatKey(r.Alias)), cmp.Compare(l.Alias, r.Alias), cmp.Compare(l.Stats.NodeID, r.Stats.NodeID))
	})
	return views
}
func (s *Store) reconcileProfiles(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, n := range s.nodes {
		s.ensureProfileLocked(n.Stats.NodeID)
	}
	for id, p := range s.profiles {
		a, b := s.applyAutoRenewLocked(p, now), expireStaleAgentUpdateLocked(p, now)
		c, _ := s.reconcileTrafficCounterCycleLocked(id, p, now)
		changed = changed || a || b || c
	}
	return changed
}
func scAssembleNodeView(stats metrics.NodeStats, lastSeen, firstSeen int64, status string, p *NodeProfile, alias, group string, tags, groups []string, now time.Time, deep, withUpdate bool) NodeView {
	stats.NodeGroup = group
	if status == nodeStatusOffline {
		stats.CPU.UsagePercent, stats.CPU.Load1, stats.CPU.Load5, stats.CPU.Load15 = 0, 0, 0, 0
		stats.Network.TxBytesPerSec, stats.Network.RxBytesPerSec, stats.DiskIO.ReadBytesPerSec, stats.DiskIO.WriteBytesPerSec = 0, 0, 0, 0
		if len(stats.DiskDetails) > 0 {
			scWhen(!deep, func() { stats.DiskDetails = slices.Clone(stats.DiskDetails) })
			for i := range stats.DiskDetails {
				stats.DiskDetails[i].ReadBytesPerSec, stats.DiskDetails[i].WriteBytesPerSec = 0, 0
			}
		}
		if len(stats.GPU) > 0 {
			scWhen(!deep, func() { stats.GPU = slices.Clone(stats.GPU) })
			for i := range stats.GPU {
				g := &stats.GPU[i]
				g.UtilizationPercent, g.TemperatureC, g.PowerW, g.Engine3DPercent, g.EngineCopyPercent, g.EngineVideoEncodePercent, g.EngineVideoDecodePercent = 0, 0, 0, nil, nil, nil, nil
			}
		}
	}
	tlType, trDay, tUsed, tStart := p.TrafficLimitType, p.TrafficResetDay, uint64(0), int64(0)
	if !now.IsZero() && p.TrafficLimitBytes > 0 {
		tlType, trDay = normalizeTrafficLimitType(tlType), normalizeTrafficResetDay(trDay)
		tUsed, tStart = effectiveTrafficView(p, now)
	}
	upSup, upMode, upState, upTarget, upMsg := false, "", strings.TrimSpace(p.AgentUpdateState), strings.TrimSpace(p.AgentUpdateTargetVersion), strings.TrimSpace(p.AgentUpdateMessage)
	if withUpdate {
		if upSup, upMode = resolveAgentUpdateSupported(stats), resolveAgentUpdateMode(stats); !upSup {
			upMsg = resolveAgentUpdateUnsupportedReason(stats)
		}
	}
	sels := p.TestSelections
	scWhen(deep, func() { tags, groups, sels = slices.Clone(tags), slices.Clone(groups), slices.Clone(sels) })
	return NodeView{
		Stats: stats, LastSeen: lastSeen, FirstSeen: firstSeen, Status: status, ServerID: p.ServerID, AlertEnabled: isAlertEnabled(p),
		HiddenFromDisplay: p.HideFromDisplay, HiddenFromCR: p.HideFromCR, HiddenFromAll: p.HideFromAll, Alias: alias, Group: group, Tags: tags, Groups: groups, Region: p.Region,
		Virtualization: p.Virtualization, DiskType: p.DiskType, DiskCheckIntervalSec: normalizeDiskCheckIntervalSec(p.DiskCheckIntervalSec),
		NetSpeedMbps: p.NetSpeedMbps, ExpireAt: p.ExpireAt, AutoRenew: p.AutoRenew, RenewIntervalSec: p.RenewIntervalSec,
		TrafficLimitBytes: p.TrafficLimitBytes, TrafficLimitType: tlType, TrafficResetDay: trDay, TrafficUsedBytes: tUsed, TrafficCycleStart: tStart,
		TestIntervalSec: p.TestIntervalSec, TestSelections: sels, AgentUpdateSupported: upSup, AgentUpdateMode: upMode, AgentUpdateState: upState, AgentUpdateTargetVersion: upTarget, AgentUpdateMessage: upMsg,
	}
}
func profileOnlyNodeView(id string, p *NodeProfile) (NodeView, bool) {
	if id = scTrim(id); id == "" || p == nil {
		return NodeView{}, false
	}
	alias, groups := scTrim(p.Alias), normalizeGroupSelections(p.Groups)
	group, tags := resolveProfileGroupTagsSelections(p, groups)
	return scAssembleNodeView(metrics.NodeStats{NodeID: id, NodeName: cmp.Or(alias, id), NodeAlias: alias, Hostname: id, Timestamp: p.UpdatedAt}, 0, 0, nodeStatusWaitingRegistration, p, alias, group, tags, groups, time.Time{}, true, false), true
}
func (s *Store) nodeViewLocked(id string, now time.Time) (NodeView, bool) {
	id = scTrim(id)
	node, ok := s.nodes[id]
	if id == "" || !ok {
		return NodeView{}, false
	}
	p := s.profiles[id]
	scWhen(p == nil, func() { p = scDefaultProfile() })
	scWhen(now.IsZero(), func() { now = time.Now() })
	groups := normalizeGroupSelections(p.Groups)
	group, tags := resolveProfileGroupTagsSelections(p, groups)
	return scAssembleNodeView(cloneNodeStats(node.Stats), node.LastSeen.Unix(), node.FirstSeen.Unix(), scIf(now.Sub(node.LastSeen) > 12*time.Second, nodeStatusOffline, nodeStatusOnline), p, p.Alias, group, tags, groups, now, true, true), true
}
func resolveProfileGroupTagsSelections(p *NodeProfile, sels []string) (string, []string) {
	scWhen(len(sels) == 0, func() { sels = selectionsFromGroupTags(p.Group, p.Tags) })
	return primaryGroupTagsFromSelections(sels)
}
func (s *Store) settingsGroupsLocked() []string {
	if len(s.settings.GroupTree) > 0 {
		return flattenGroupTree(s.settings.GroupTree)
	}
	return slices.Clone(s.settings.Groups)
}
func (s *Store) SettingsGroups() []string { return scRLock(&s.mu, s.settingsGroupsLocked) }
func (s *Store) SettingsGroupTree() []GroupNode {
	return scRLock(&s.mu, func() []GroupNode { return cloneGroupNodes(s.settings.GroupTree) })
}
func (s *Store) BuildVersion() string  { return scG(s, func(x *Store) string { return x.buildVersion }) }
func (s *Store) BuildCommit() string   { return scG(s, func(x *Store) string { return x.buildCommit }) }
func (s *Store) StartedAt() time.Time  { return scG(s, func(x *Store) time.Time { return x.startedAt }) }
func (s *Store) StateFilePath() string { return scG(s, func(x *Store) string { return x.dataPath }) }
func (s *Store) AdminNodeIDs() []string {
	return scG(s, func(x *Store) []string {
		return scRLock(&x.mu, func() []string { return slices.Sorted(maps.Keys(x.nodes)) })
	})
}
func (c *hubClient) writeMsg(msg hubMessage, ping bool) error {
	if c == nil || c.conn == nil {
		return errors.New("websocket 连接不存在")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if ping {
		return c.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(wsWriteWait))
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	if msg.prepared != nil {
		return c.conn.WritePreparedMessage(msg.prepared)
	}
	if msg.buf != nil && msg.buf.base != nil {
		w, err := c.conn.NextWriter(websocket.TextMessage)
		if err != nil {
			return err
		}
		return cmp.Or(msg.buf.writeTo(w), w.Close())
	}
	return c.conn.WriteMessage(websocket.TextMessage, msg.payload)
}
func (c *hubClient) drainSend() {
	if c == nil {
		return
	}
	for {
		select {
		case m := <-c.send:
			m.buf.release()
		default:
			return
		}
	}
}
func (c *hubClient) close() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() {
		close(c.done)
		c.drainSend()
		scWhen(c.onClose != nil, func() { c.onClose() })
	})
	return scWhenE(c.conn != nil, func() error { return c.conn.Close() })
}
func (c *hubClient) pause() {
	if c == nil {
		return
	}
	c.stateMu.Lock()
	c.paused.Store(true)
	c.stateMu.Unlock()
}
func (c *hubClient) resume(hub *Hub) {
	if c == nil {
		return
	}
	c.stateMu.Lock()
	wasPaused := c.paused.Load()
	now := time.Now()
	needSnap := false
	if wasPaused {
		if c.resumeWinStart.IsZero() || now.Sub(c.resumeWinStart) >= time.Second {
			c.resumeWinStart, c.resumeWinCount = now, 0
		}
		if c.resumeWinCount < 4 {
			c.resumeWinCount++
			needSnap = true
		}
	}
	remove := false
	if c.onResume != nil {
		remove = c.onResume(c, needSnap)
	} else if !wasPaused || !needSnap {
		c.enqueueNonBlocking(marshalWSControlMessage("pong", now))
	}
	if !remove && wasPaused {
		c.paused.Store(false)
	}
	c.stateMu.Unlock()
	if remove && hub != nil {
		hub.removeClient(c)
	}
}
func (c *hubClient) scEnqueue(payload []byte, buf *scSharedBuf, prepared *websocket.PreparedMessage, dropOldest bool) bool {
	if c == nil {
		return false
	}
	if prepared == nil && buf != nil {
		buf.retain()
	} else {
		buf = nil
	}
	msg, drop := hubMessage{payload, buf, prepared}, func() bool {
		buf.release()
		return false
	}
	for {
		select {
		case <-c.done:
			return drop()
		default:
		}
		select {
		case <-c.done:
			return drop()
		case c.send <- msg:
			select {
			case <-c.done:
				c.drainSend()
				return false
			default:
				return true
			}
		default:
			if !dropOldest {
				return drop()
			}
		}
		select {
		case <-c.done:
			return drop()
		case old := <-c.send:
			old.buf.release()
		default:
		}
	}
}
func (c *hubClient) enqueueNonBlocking(p []byte) bool { return c.scEnqueue(p, nil, nil, false) }
func (h *Hub) Add(conn *websocket.Conn, variant, salt string, exp time.Time, initial []byte) (*hubClient, error) {
	return h.scAddBufWithOnClose(conn, variant, salt, exp, initial, nil, 0, nil)
}
func (h *Hub) AddWithOnClose(conn *websocket.Conn, variant, salt string, exp time.Time, initial []byte, onClose func()) (*hubClient, error) {
	return h.scAddBufWithOnClose(conn, variant, salt, exp, initial, nil, 0, onClose)
}
func (h *Hub) scAddBufWithOnClose(conn *websocket.Conn, variant, salt string, exp time.Time, initial []byte, buf *scSharedBuf, initSeq uint64, onClose func()) (*hubClient, error) {
	if buf != nil {
		buf.retain()
		initial = buf.data
	}
	c := &hubClient{conn: conn, variant: variant, adminTokenSalt: scTrim(salt), adminExpiresAt: exp, lastSnapSeq: initSeq, send: make(chan hubMessage, wsSendQueueSize), done: make(chan struct{}), onClose: onClose}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		buf.release()
		return nil, errors.New("hub closed")
	}
	h.clients[conn] = c
	select {
	case c.send <- hubMessage{payload: initial, buf: buf}:
		return c, nil
	default:
		delete(h.clients, conn)
		buf.release()
		return nil, errors.New("initial snapshot queue full")
	}
}
func (h *Hub) Remove(conn *websocket.Conn) {
	if h == nil {
		return
	}
	var c *hubClient
	scLock(&h.mu, func() {
		c = h.clients[conn]
		delete(h.clients, conn)
	})
	if c != nil {
		_ = c.close()
	} else if conn != nil {
		_ = conn.Close()
	}
}
func (h *Hub) removeClient(c *hubClient) {
	if c != nil {
		scLock(&h.mu, func() { delete(h.clients, c.conn) })
		_ = c.close()
	}
}
func (h *Hub) CloseAdminClients() {
	for _, c := range scRLock(&h.mu, func() []*hubClient { return slices.Collect(maps.Values(h.clients)) }) {
		scWhen(c != nil && c.variant == adminVariant, func() { h.removeClient(c) })
	}
}
func (h *Hub) CloseAll() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.closed = true
	clients := slices.Collect(maps.Values(h.clients))
	clear(h.clients)
	h.mu.Unlock()
	for _, c := range clients {
		_ = c.close()
	}
}
func (h *Hub) scBroadcastBuf(payload []byte, buf *scSharedBuf, variant, salt string) {
	h.scBroadcastBufSeq(payload, buf, 0, variant, salt)
}
func (h *Hub) scBroadcastBufSeq(payload []byte, buf *scSharedBuf, seq uint64, variant, salt string) {
	if h == nil {
		return
	}
	scWhen(buf != nil, func() { payload = buf.data })
	var stack [16]*hubClient
	clients := stack[:0]
	h.mu.RLock()
	if n := len(h.clients); n > len(stack) {
		clients = make([]*hubClient, 0, n)
	}
	for _, c := range h.clients {
		scAppendIf(c != nil && (variant == "" || c.variant == variant), &clients, c)
	}
	h.mu.RUnlock()
	if len(clients) == 0 {
		return
	}
	curSalt := scTrim(salt)
	now := time.Now()
	var activeStack [16]*hubClient
	active := activeStack[:0]
	if len(clients) > len(activeStack) {
		active = make([]*hubClient, 0, len(clients))
	}
	for _, c := range clients {
		if variant == adminVariant && (c.adminTokenSalt != curSalt || (!c.adminExpiresAt.IsZero() && !now.Before(c.adminExpiresAt))) {
			h.removeClient(c)
			continue
		}
		if c.paused.Load() {
			continue
		}
		active = append(active, c)
	}
	if len(active) == 0 {
		return
	}
	var prepared *websocket.PreparedMessage
	if len(active) > 1 {
		if buf != nil {
			prepared = buf.preparedMessage()
		} else {
			prepared, _ = websocket.NewPreparedMessage(websocket.TextMessage, payload)
		}
	}
	for _, c := range active {
		var dead bool
		c.stateMu.Lock()
		if !c.paused.Load() && (seq == 0 || seq >= c.lastSnapSeq) {
			if seq > c.lastSnapSeq {
				c.lastSnapSeq = seq
			}
			dead = !c.scEnqueue(payload, buf, prepared, true)
		}
		c.stateMu.Unlock()
		scWhen(dead, func() { h.removeClient(c) })
	}
}
func (h *Hub) BroadcastVariant(p []byte, v string) { h.scBroadcastBuf(p, nil, v, "") }
func (h *Hub) BroadcastAdmin(p []byte, s string)   { h.scBroadcastBuf(p, nil, adminVariant, s) }
func (h *Hub) ClientCounts() (admin, public int) {
	if h == nil {
		return 0, 0
	}
	h.mu.RLock()
	for _, c := range h.clients {
		if c != nil {
			if c.variant == adminVariant {
				admin++
			} else if c.variant == publicVariantBalanced {
				public++
			}
		}
	}
	h.mu.RUnlock()
	return admin, public
}
func (h *Hub) ActiveClientCounts() (adminActive, publicActive, adminTotal int) {
	if h == nil {
		return 0, 0, 0
	}
	h.mu.RLock()
	for _, c := range h.clients {
		if c != nil {
			if c.variant == adminVariant {
				adminTotal++
				if !c.paused.Load() {
					adminActive++
				}
			} else if c.variant == publicVariantBalanced {
				if !c.paused.Load() {
					publicActive++
				}
			}
		}
	}
	h.mu.RUnlock()
	return adminActive, publicActive, adminTotal
}
func (h *Hub) EvictStaleAdminClients(salt string, now time.Time) {
	if h == nil {
		return
	}
	scWhen(now.IsZero(), func() { now = time.Now() })
	curSalt := scTrim(salt)
	var stack [16]*hubClient
	admins := stack[:0]
	h.mu.RLock()
	for _, c := range h.clients {
		scAppendIf(c != nil && c.variant == adminVariant, &admins, c)
	}
	h.mu.RUnlock()
	for _, c := range admins {
		if c.adminTokenSalt != curSalt || (!c.adminExpiresAt.IsZero() && !now.Before(c.adminExpiresAt)) {
			h.removeClient(c)
		}
	}
}
func (h *Hub) HasVariant(v string) bool {
	return h != nil && scRLock(&h.mu, func() bool {
		for _, c := range h.clients {
			if c != nil && c.variant == v {
				return true
			}
		}
		return false
	})
}
func marshalWSControlMessage(kind string, now time.Time) []byte {
	if p, err := json.Marshal(wsControlMessage{kind, now.Unix()}); err == nil {
		return p
	}
	return fmt.Appendf(nil, `{"type":%q,"ts":%d}`, kind, now.Unix())
}
func writeLoop(c *hubClient, hub *Hub) {
	if c == nil {
		return
	}
	defer c.drainSend()
	t := time.NewTicker(wsPingPeriod)
	defer t.Stop()
	for {
		var dead bool
		select {
		case <-c.done:
			return
		case msg := <-c.send:
			dead = c.writeMsg(msg, false) != nil
			msg.buf.release()
		case <-t.C:
			dead = (c.variant == adminVariant && !c.adminExpiresAt.IsZero() && !time.Now().Before(c.adminExpiresAt)) || c.writeMsg(hubMessage{}, true) != nil
		}
		if dead {
			hub.removeClient(c)
			return
		}
	}
}
func readLoop(c *hubClient, hub *Hub) {
	if c == nil {
		return
	}
	defer hub.removeClient(c)
	for {
		mt, payload, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(wsPongWait))
		var msg struct {
			Type   string `json:"type"`
			Hidden *bool  `json:"hidden,omitempty"`
		}
		if t := bytes.TrimSpace(payload); mt == websocket.TextMessage && len(t) >= 2 && t[0] == '{' && json.Unmarshal(t, &msg) == nil {
			switch strings.ToLower(strings.TrimSpace(msg.Type)) {
			case "ping":
				c.enqueueNonBlocking(marshalWSControlMessage("pong", time.Now()))
			case "pause":
				c.pause()
			case "resume":
				c.resume(hub)
			case "visibility":
				if msg.Hidden != nil {
					if *msg.Hidden {
						c.pause()
					} else {
						c.resume(hub)
					}
				}
			}
		}
	}
}
func isSameOrigin(r *http.Request, trusted bool) bool {
	return isSameOriginPolicy(r, trusted, false)
}
func isSameOriginStrict(r *http.Request, trusted bool) bool {
	return isSameOriginPolicy(r, trusted, true)
}
func isSameOriginPolicy(r *http.Request, trusted, requireEvidence bool) bool {
	if r == nil {
		return false
	}
	sfs := scLow(r.Header.Get("Sec-Fetch-Site"))
	if sfs == "cross-site" || sfs == "same-site" {
		return false
	}
	raw := scDefaultedTrim(r.Header.Get("Origin"), scTrim(r.Header.Get("Referer")))
	if raw == "" {
		return !requireEvidence || sfs == "same-origin"
	}
	p, err := url.Parse(raw)
	if err != nil || p.Host == "" || p.User != nil {
		return false
	}
	expectedScheme := scIf(requestIsSecure(r, trusted), "https", "http")
	if scLow(p.Scheme) != expectedScheme {
		return false
	}
	normHost := func(host string) string {
		if h, port, err := net.SplitHostPort(scTrim(host)); err == nil {
			hl := strings.ToLower(strings.Trim(h, "[]"))
			hl = scIf(strings.Contains(hl, ":"), "["+hl+"]", hl)
			return scIf((expectedScheme == "http" && port == "80") || (expectedScheme == "https" && port == "443"), hl, hl+":"+port)
		}
		return scLow(host)
	}
	exp := requestExternalHost(r, trusted)
	return exp != "" && normHost(p.Host) == normHost(exp)
}
func stripForwardedPrefixPath(next http.Handler, trusted bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := forwardedPrefix(r, trusted)
		if prefix == "" || r == nil || r.URL == nil || (r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, prefix+"/")) {
			next.ServeHTTP(w, r)
			return
		}
		req, u := r.Clone(r.Context()), *r.URL
		u.Path, u.RawPath = scIf(r.URL.Path == prefix, "/", strings.TrimPrefix(r.URL.Path, prefix)), ""
		if r.URL.RawPath != "" && r.URL.Path != prefix {
			escPrefix := (&url.URL{Path: prefix}).EscapedPath()
			if escPath := r.URL.EscapedPath(); strings.HasPrefix(escPath, escPrefix+"/") {
				u.RawPath = strings.TrimPrefix(escPath, escPrefix)
			}
		}
		req.URL = &u
		next.ServeHTTP(w, req)
	})
}
func trustedForwardedHeader(r *http.Request, trusted bool, name string) string {
	if !trusted || r == nil {
		return ""
	}
	return scTrim(r.Header.Get(name))
}
func forwardedPrefix(r *http.Request, trusted bool) string {
	bad := func(v string) bool {
		return v == "" || v == "/" || strings.Contains(v, "://") || strings.ContainsAny(v, ":?#\\") || scHasCtrl(v)
	}
	raw, _, _ := strings.Cut(trustedForwardedHeader(r, trusted, "X-Forwarded-Prefix"), ",")
	if raw = strings.TrimSpace(raw); bad(raw) {
		return ""
	}
	dec, ok := scUnescapePath(raw, 4, bad)
	if dec = strings.TrimSpace(dec); !ok || bad(dec) {
		return ""
	}
	var clean []string
	for _, p := range strings.Split(dec, "/") {
		if p == "." || p == ".." {
			return ""
		}
		scWhen(p != "", func() { clean = append(clean, p) })
	}
	return scIf(len(clean) == 0, "", "/"+strings.Join(clean, "/"))
}
func forwardedPrefixedPath(r *http.Request, p string, trusted bool) string {
	prefix := forwardedPrefix(r, trusted)
	return scIf(prefix == "", p, prefix+scIf(strings.HasPrefix(p, "/"), p, "/"+p))
}
func (s *Store) AdminPath() string     { return s.Credentials().AdminPath }
func (s *Store) Credentials() Settings { return scRLock(&s.mu, func() Settings { return s.settings }) }
func (s *Store) RotateAdminTokenSalt() error {
	salt, err := randomToken(16)
	if err != nil {
		return err
	}
	scLock(&s.mu, func() { s.settings.TokenSalt = salt })
	if err = s.persist(); err != nil {
		return fmt.Errorf("设置已生效但持久化失败，重启后可能回退；请检查磁盘后重试保存: %w", err)
	}
	return nil
}
func (s *Store) VerifyAdminPassword(pass string) bool {
	stored := scRLock(&s.mu, func() string { return s.settings.AdminPass })
	if stored == "" || !verifyPassword(pass, stored) {
		return false
	}
	if !isBcryptHash(stored) {
		if hash, err := hashPassword(pass); err == nil {
			changed := false
			scLock(&s.mu, func() { scWhen(s.settings.AdminPass == stored, func() { s.settings.AdminPass, changed = hash, true }) })
			s.scPersistIf(changed)
		}
	}
	return true
}
func clientIPFromRequest(r *http.Request, trusted bool) string {
	if r == nil {
		return "unknown"
	}
	if trusted {
		if ip := forwardedForClientIP(r.Header.Values("X-Forwarded-For")); ip != "" {
			return ip
		}
	}
	t := scTrim(r.RemoteAddr)
	h, _, err := net.SplitHostPort(t)
	h = scTrim(scIf(err != nil, strings.Trim(t, "[]"), h))
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return cmp.Or(h, "unknown")
}
func forwardedForClientIP(values []string) string {
	last := ""
	for _, v := range values {
		for _, p := range strings.Split(v, ",") {
			last = cmp.Or(scTrim(p), last)
		}
	}
	if h, _, err := net.SplitHostPort(last); err == nil {
		last = h
	}
	if ip := net.ParseIP(strings.Trim(last, "[]")); ip != nil {
		return ip.String()
	}
	return ""
}
func scPruneAndEvictMap[V any](m map[string]V, maxEntries, evictBatch int, expired func(V) bool, ts func(V) time.Time) {
	maps.DeleteFunc(m, func(_ string, v V) bool { return expired(v) })
	if len(m) < maxEntries || maxEntries <= 0 {
		return
	}
	type item struct {
		k  string
		at time.Time
	}
	items := make([]item, 0, len(m))
	for k, v := range m {
		items = append(items, item{k, ts(v)})
	}
	slices.SortFunc(items, func(a, b item) int { return a.at.Compare(b.at) })
	for i := range min(max(evictBatch, len(m)-maxEntries+1), len(items)) {
		delete(m, items[i].k)
	}
}
func (s *Store) scPruneLoginAttemptsLocked(now time.Time, window, lock time.Duration, forceCap bool) {
	if !forceCap {
		if s.loginPruneOps++; s.loginPruneOps < 64 {
			return
		}
		s.loginPruneOps = 0
	} else if len(s.loginAttempts) < 4096 {
		return
	}
	isActivelyLocked := func(a *loginAttempt) bool {
		return a != nil && !a.lockedUntil.IsZero() && now.Before(a.lockedUntil)
	}
	ts := func(a *loginAttempt) time.Time {
		if a == nil {
			return time.Time{}
		}
		at := scIf(a.lastAt.IsZero(), a.firstAt, a.lastAt)
		return scIf(!a.lockedUntil.IsZero() && a.lockedUntil.After(at), a.lockedUntil, at)
	}
	cutoff := now.Add(-scIf(window+lock > 0, window+lock, 30*time.Minute))
	maps.DeleteFunc(s.loginAttempts, func(_ string, a *loginAttempt) bool {
		if a == nil {
			return true
		}
		if a.inFlight > 0 || isActivelyLocked(a) {
			return false
		}
		if !a.lockedUntil.IsZero() && !now.Before(a.lockedUntil) {
			return true
		}
		if window > 0 && !a.firstAt.IsZero() && now.Sub(a.firstAt) > window {
			return true
		}
		return ts(a).Before(cutoff)
	})
	if !forceCap || len(s.loginAttempts) < 4096 {
		return
	}
	type item struct {
		k  string
		at time.Time
	}
	items := make([]item, 0, len(s.loginAttempts))
	for k, a := range s.loginAttempts {
		if a != nil && a.inFlight <= 0 && !isActivelyLocked(a) {
			items = append(items, item{k, ts(a)})
		}
	}
	slices.SortFunc(items, func(a, b item) int { return a.at.Compare(b.at) })
	for i := range min(max(256, len(s.loginAttempts)-4096+1), len(items)) {
		delete(s.loginAttempts, items[i].k)
	}
}
func (s *Store) scAcquireLoginAttempt(key string, now time.Time) (bool, time.Duration, func(outcome int) (bool, time.Duration)) {
	st := s.Credentials()
	if st.LoginFailLimit < 0 {
		return true, 0, func(int) (bool, time.Duration) { return false, 0 }
	}
	limit, window, lock := cmp.Or(st.LoginFailLimit, defaultLoginFailLimit), time.Duration(scIf(st.LoginFailWindowSec > 0, st.LoginFailWindowSec, int64(defaultLoginFailWindow)))*time.Second, time.Duration(scIf(st.LoginLockSec > 0, st.LoginLockSec, int64(defaultLoginLockSec)))*time.Second
	s.mu.Lock()
	a := s.loginAttempts[key]
	if a != nil && !a.lockedUntil.IsZero() && now.Before(a.lockedUntil) {
		retry := a.lockedUntil.Sub(now)
		s.mu.Unlock()
		return false, retry, nil
	}
	if a != nil && a.inFlight == 0 && ((!a.lockedUntil.IsZero() && !now.Before(a.lockedUntil)) || (window > 0 && !a.firstAt.IsZero() && now.Sub(a.firstAt) > window)) {
		delete(s.loginAttempts, key)
		a = nil
	}
	if a != nil && a.failCount+a.inFlight >= limit {
		s.mu.Unlock()
		return false, lock, nil
	}
	if a == nil {
		s.scPruneLoginAttemptsLocked(now, window, lock, true)
		if len(s.loginAttempts) >= 4096 {
			retry := lock
			for _, entry := range s.loginAttempts {
				if entry != nil && !entry.lockedUntil.IsZero() && now.Before(entry.lockedUntil) {
					if rem := entry.lockedUntil.Sub(now); rem < retry {
						retry = rem
					}
				}
			}
			retry = max(retry, time.Second)
			s.mu.Unlock()
			return false, retry, nil
		}
		a = &loginAttempt{}
		scPut(&s.loginAttempts, key, a)
	}
	a.inFlight++
	a.lastAt = now
	s.scPruneLoginAttemptsLocked(now, window, lock, false)
	s.mu.Unlock()
	var once sync.Once
	return true, 0, func(outcome int) (bool, time.Duration) {
		var locked bool
		var retry time.Duration
		once.Do(func() {
			doneNow := time.Now()
			s.mu.Lock()
			defer s.mu.Unlock()
			cur := s.loginAttempts[key]
			if cur == nil {
				if outcome != 1 {
					return
				}
				cur = &loginAttempt{firstAt: doneNow}
				scPut(&s.loginAttempts, key, cur)
			}
			cur.inFlight = max(cur.inFlight-1, 0)
			switch outcome {
			case 1:
				if !cur.lockedUntil.IsZero() && doneNow.Before(cur.lockedUntil) {
					locked, retry = true, cur.lockedUntil.Sub(doneNow)
					return
				}
				scWhen(cur.firstAt.IsZero() || (window > 0 && doneNow.Sub(cur.firstAt) > window), func() { cur.failCount, cur.firstAt = 0, doneNow })
				cur.failCount++
				cur.lastAt = doneNow
				locked = cur.failCount >= limit
				scWhen(locked, func() {
					cur.lockedUntil = doneNow.Add(lock)
					retry = lock
				})
				s.scPruneLoginAttemptsLocked(doneNow, window, lock, false)
			case 2:
				if !cur.lockedUntil.IsZero() && doneNow.Before(cur.lockedUntil) {
					locked, retry = true, cur.lockedUntil.Sub(doneNow)
					return
				}
				cur.failCount, cur.firstAt, cur.lockedUntil = 0, time.Time{}, time.Time{}
				scDelIf(cur.inFlight == 0, s.loginAttempts, key)
			default:
				scDelIf(cur.inFlight == 0 && cur.failCount == 0 && cur.lockedUntil.IsZero(), s.loginAttempts, key)
			}
		})
		return locked, retry
	}
}
func (s *Store) allowAgentRate(key string, window time.Duration, limit int, now time.Time, useIngestMap bool) bool {
	if key = scTrim(key); key == "" || window <= 0 || limit <= 0 {
		return false
	}
	scWhen(now.IsZero(), func() { now = time.Now() })
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allowAgentRateLocked(key, window, limit, now, useIngestMap)
}
func (s *Store) allowAgentRateLocked(key string, window time.Duration, limit int, now time.Time, useIngestMap bool) bool {
	rp := scIf(useIngestMap, &s.agentIngestRate, &s.agentRegisterRate)
	scInitMap(rp)
	rates := *rp
	st, ok := rates[key]
	if ok && !st.until.IsZero() && !now.Before(st.until) {
		delete(rates, key)
		ok = false
	}
	if !ok {
		scWhen(len(rates) >= maxAgentRateEntries, func() {
			scPruneAndEvictMap(rates, maxAgentRateEntries, 512, func(v agentRateWindow) bool { return !v.until.IsZero() && !now.Before(v.until) }, func(v agentRateWindow) time.Time { return v.until })
		})
		rates[key] = agentRateWindow{1, now.Add(window)}
		return true
	}
	if st.count >= limit {
		return false
	}
	st.count++
	rates[key] = st
	return true
}
func (s *Store) sweepExpiredAgentRateWindows(now time.Time) {
	scWhen(now.IsZero(), func() { now = time.Now() })
	scLock(&s.mu, func() {
		for _, m := range []map[string]agentRateWindow{s.agentIngestRate, s.agentRegisterRate} {
			maps.DeleteFunc(m, func(_ string, w agentRateWindow) bool { return !w.until.IsZero() && !now.Before(w.until) })
		}
	})
}
func (s *Store) PublicSettings() PublicSettings { return scRLock(&s.mu, s.publicSettingsLocked) }
func (s *Store) publicSettingsLocked() PublicSettings {
	st := &s.settings
	return PublicSettings{st.SiteTitle, safeSiteIconURL(st.SiteIcon), scFirst(normalizePublicImageURL(st.SiteBackgroundImage, "site_background_image")), st.HomeTitle, st.HomeSubtitle, normalizeLocale(st.Locale), !st.RegionGroupDisabled}
}
func (s *Store) ResourceHistoryDays() int {
	return scRLock(&s.mu, func() int { return normalizeResourceHistoryDays(s.settings.ResourceHistoryDays) })
}
func (s *Store) SettingsView() SettingsView { return scRLock(&s.mu, s.settingsViewLocked) }
func (s *Store) settingsViewLocked() SettingsView {
	st := &s.settings
	ai := cloneAISettings(st.AISettings)
	ai.OpenAI.APIKeySet, ai.OpenAI.APIKey = scTrim(ai.OpenAI.APIKey) != "", ""
	for i := range ai.OpenAICompatibles {
		ai.OpenAICompatibles[i].APIKeySet, ai.OpenAICompatibles[i].APIKey = scTrim(ai.OpenAICompatibles[i].APIKey) != "", ""
	}
	chs := scCloneSliceFn(st.NotifyChannels, func(ch *NotifyChannel) {
		*ch = cloneNotifyChannel(*ch)
		for k, v := range ch.Secrets {
			scPut(&ch.SecretsSet, k, scTrim(v) != "")
		}
		ch.Secrets, ch.SecretsClear = nil, nil
	})
	return SettingsView{
		AdminPath: st.AdminPath, AdminUser: st.AdminUser, TurnstileSiteKey: scTrim(st.TurnstileSiteKey),
		AgentEndpoint: scTrim(st.AgentEndpoint), AgentToken: scTrim(st.AgentToken), AgentTokenSet: scTrim(st.AgentToken) != "",
		AlertWebhookSet: scTrim(st.AlertWebhook) != "", AlertTelegramTokenSet: scTrim(st.AlertTelegramToken) != "",
		SiteTitle: st.SiteTitle, SiteIcon: safeSiteIconURL(st.SiteIcon), SiteBackgroundImage: scFirst(normalizePublicImageURL(st.SiteBackgroundImage, "site_background_image")),
		HomeTitle: st.HomeTitle, HomeSubtitle: st.HomeSubtitle, Locale: normalizeLocale(st.Locale),
		RegionGroupEnabled: boolPointer(!st.RegionGroupDisabled), ResourceHistoryDays: normalizeResourceHistoryDays(st.ResourceHistoryDays),
		AlertOfflineSec: st.AlertOfflineSec, AlertTelegramUserIDs: slices.Clone(st.AlertTelegramUserIDs),
		NotifyChannels: chs, LoginFailLimit: max(st.LoginFailLimit, 0),
		LoginFailWindowSec: st.LoginFailWindowSec, LoginLockSec: st.LoginLockSec,
		AdminAuth: redactAdminAuthSettings(normalizeAdminAuthSettings(st.AdminAuth)), AISettings: ai,
		Version: s.buildVersion, Commit: s.buildCommit, Groups: slices.Clone(st.Groups), GroupTree: cloneGroupNodes(st.GroupTree),
		TestCatalog: cloneTestCatalog(st.TestCatalog), AlertRules: cloneAlertRules(st.AlertRules), AlertRuleStatus: s.alertRuleStatusLocked(),
	}
}
func (s *Store) alertRuleStatusLocked() map[string]AlertRuleStatusView {
	status := make(map[string]AlertRuleStatusView, len(s.settings.AlertRules))
	s.scForEachFiringLocked(false, func(r AlertRule) { status[r.ID] = AlertRuleStatusView{} }, func(ruleID, _ string) {
		e := status[ruleID]
		e.Firing++
		status[ruleID] = e
	})
	return status
}
func (s *Store) ExportConfig() ConfigTransferData {
	s.mu.RLock()
	view := s.settingsViewLocked()
	profiles := scJSONCopyMap(s.profiles, func(d *ConfigTransferProfile) {
		d.ServerID, d.DiskCheckIntervalSec = scTrim(d.ServerID), normalizeDiskCheckIntervalSec(d.DiskCheckIntervalSec)
	})
	s.mu.RUnlock()
	view.TurnstileSiteKey, view.TurnstileSecretKey, view.AgentToken, view.AgentEndpointSuggestion = "", "", "", ""
	view.AlertWebhook, view.AlertTelegramToken, view.AlertTelegramUserIDs, view.Commit = "", "", nil, ""
	view.AgentTokenSet, view.AlertWebhookSet, view.AlertTelegramTokenSet = false, false, false
	view.NotifyChannels = scCloneSliceFn(view.NotifyChannels, func(ch *NotifyChannel) {
		*ch = cloneNotifyChannel(*ch)
		ch.Secrets, ch.SecretsSet = nil, nil
		delete(ch.Config, "chat_ids")
		delete(ch.Config, "to")
		scSetIf(len(ch.Config) == 0, &ch.Config, nil)
	})
	view.AdminAuth, view.AISettings = redactAdminAuthSettings(view.AdminAuth), cloneAISettings(view.AISettings)
	view.AISettings.OpenAI.APIKey, view.AISettings.OpenAI.APIKeySet = "", false
	for i := range view.AISettings.OpenAICompatibles {
		view.AISettings.OpenAICompatibles[i].APIKey, view.AISettings.OpenAICompatibles[i].APIKeySet = "", false
	}
	return ConfigTransferData{configExportVersion, time.Now().Unix(), view, profiles}
}
func adminCookiePath(r *http.Request, t bool) string { return cmp.Or(forwardedPrefix(r, t), "/") }
func scSetAdminCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int, exp time.Time, trusted bool) {
	scWhen(w != nil, func() {
		http.SetCookie(w, &http.Cookie{Name: adminSessionCookieName, Value: token, Path: adminCookiePath(r, trusted), HttpOnly: true, MaxAge: maxAge, Expires: exp, SameSite: http.SameSiteLaxMode, Secure: requestIsSecure(r, trusted)})
	})
}
func setAdminSessionCookie(w http.ResponseWriter, r *http.Request, token string, exp int64, trusted bool) {
	var expTime time.Time
	maxAge := 0
	if exp > 0 {
		expTime = time.Unix(exp, 0)
		maxAge = max(int(time.Until(expTime).Seconds()), 0)
	}
	scSetAdminCookie(w, r, token, maxAge, expTime, trusted)
}
func requestIsSecure(r *http.Request, trusted bool) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	for _, p := range strings.Split(trustedForwardedHeader(r, trusted, "X-Forwarded-Proto"), ",") {
		if proto := strings.TrimSpace(p); proto != "" {
			return strings.EqualFold(proto, "https")
		}
	}
	return false
}
func requestExternalHost(r *http.Request, trusted bool) string {
	if r == nil {
		return ""
	}
	for _, p := range strings.Split(trustedForwardedHeader(r, trusted, "X-Forwarded-Host"), ",") {
		if p = strings.TrimSpace(p); p != "" {
			return normalizeExternalHost(p)
		}
	}
	return normalizeExternalHost(r.Host)
}
func normalizeExternalHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if !validExternalHost(raw) {
		return ""
	}
	if ip := net.ParseIP(raw); ip != nil && strings.Contains(raw, ":") {
		return "[" + raw + "]"
	}
	return raw
}
func validExternalHost(raw string) bool {
	if v := strings.TrimSpace(raw); v == "" || v != raw || strings.ContainsAny(v, "\"'`\\/<>@,;") || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return false
	}
	if net.ParseIP(raw) != nil {
		return true
	}
	p, err := url.Parse("http://" + raw)
	return err == nil && p.Host == raw && p.Hostname() != "" && p.User == nil && p.Path == ""
}
func (s *Store) AlertWebhook() string { return scTrim(s.Credentials().AlertWebhook) }
func (s *Store) SiteTitle() string    { return normalizeSiteTitle(s.Credentials().SiteTitle) }
func (s *Store) TelegramSettings() (string, []int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return strings.TrimSpace(s.settings.AlertTelegramToken), slices.Clone(s.settings.AlertTelegramUserIDs)
}
func (s *Store) TelegramBotConfig() telegramBotConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ch := range s.settings.NotifyChannels {
		if ch.Enabled && ch.Type == notifyChannelTypeTelegram {
			if tok, ids := strings.TrimSpace(ch.Secrets["bot_token"]), normalizeTelegramUserIDs(parseNotifyChatIDs(ch.Config["chat_ids"])); tok != "" && len(ids) > 0 {
				return telegramBotConfig{tok, scDefaultedTrim(strings.TrimRight(strings.TrimSpace(ch.Config["api_endpoint"]), "/"), defaultTelegramAPIEndpoint), ids, notifyChannelAllowsPrivate(ch)}
			}
		}
	}
	return telegramBotConfig{Token: strings.TrimSpace(s.settings.AlertTelegramToken), APIEndpoint: defaultTelegramAPIEndpoint, UserIDs: slices.Clone(s.settings.AlertTelegramUserIDs)}
}
func (s *Store) NotifyChannelByID(id string) *NotifyChannel {
	if id = strings.TrimSpace(id); id == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if i := slices.IndexFunc(s.settings.NotifyChannels, func(ch NotifyChannel) bool { return ch.ID == id }); i >= 0 {
		return scPtr(cloneNotifyChannel(s.settings.NotifyChannels[i]))
	}
	return nil
}
func (s *Store) RecordChannelTest(id string, result ChannelTestResult) {
	if id = strings.TrimSpace(id); id == "" {
		return
	}
	s.mu.Lock()
	i := slices.IndexFunc(s.settings.NotifyChannels, func(ch NotifyChannel) bool { return ch.ID == id })
	scWhen(i >= 0, func() { s.settings.NotifyChannels[i].LastTest = &result })
	s.mu.Unlock()
	s.scPersistIf(i >= 0)
}
func (s *Store) UpdateSettings(u SettingsUpdate) (SettingsView, error) {
	var storedPass, newPassHash string
	var passChanged bool
	if u.AdminPass != nil {
		pass := scTrim(*u.AdminPass)
		if pass == "" {
			return SettingsView{}, errors.New("admin_pass invalid")
		}
		u.AdminPass, storedPass = &pass, scRLock(&s.mu, func() string { return s.settings.AdminPass })
		if matched := verifyPassword(pass, storedPass); !matched || !isBcryptHash(storedPass) {
			h, err := hashPassword(pass)
			if err != nil {
				return SettingsView{}, errors.New("admin_pass hash failed")
			}
			newPassHash, passChanged = h, !matched
		}
	}
	s.mu.Lock()
	orig := cloneSettings(s.settings)
	rotateSalt := func() error {
		tok, err := randomToken(adminTokenLength)
		scSetIf(err == nil, &s.settings.TokenSalt, tok)
		return err
	}
	trimCheck := func(fn func(string) error) func(string) (string, error) {
		return func(v string) (string, error) { return scTrim(v), fn(scTrim(v)) }
	}
	var normCatalog []TestCatalogItem
	apply := func() (err error) {
		st := &s.settings
		for _, f := range []struct {
			in, dst *string
			fn      func(string) (string, error)
		}{
			{u.AdminPath, &st.AdminPath, normalizeAdminPath},
			{u.AgentToken, &st.AgentToken, trimCheck(func(v string) error { return scErrIf(v == "", "agent_token invalid") })},
			{u.AgentEndpoint, &st.AgentEndpoint, trimCheck(validateAgentEndpoint)},
			{u.SiteIcon, &st.SiteIcon, func(v string) (string, error) { return normalizePublicImageURL(v, "site_icon") }},
			{u.SiteBackgroundImage, &st.SiteBackgroundImage, func(v string) (string, error) { return normalizePublicImageURL(v, "site_background_image") }},
			{u.AlertWebhook, &st.AlertWebhook, trimCheck(func(v string) error { return scWhenE(v != "", func() error { return validateWebhookURL(v) }) })},
			{u.AlertTelegramToken, &st.AlertTelegramToken, trimCheck(func(v string) error { return scWhenE(v != "", func() error { return validateTelegramToken(v) }) })},
		} {
			scWhen(f.in != nil && err == nil, func() { *f.dst = scDo(&err, func() (string, error) { return f.fn(*f.in) }) })
		}
		if u.AdminUser != nil && err == nil {
			user := scTrim(*u.AdminUser)
			err = scErrIf(user == "", "admin_user invalid")
			scWhen(err == nil && user != st.AdminUser, func() { st.AdminUser = user })
			scDoE(&err, func() error { return scWhenE(user != orig.AdminUser, rotateSalt) })
		}
		if u.AdminPass != nil && err == nil {
			if st.AdminPass != storedPass {
				err = errors.New("admin_pass changed concurrently, please retry")
			} else {
				st.AdminPass, st.AdminPassPlain = cmp.Or(newPassHash, st.AdminPass), ""
				scDoE(&err, func() error { return scWhenE(passChanged, rotateSalt) })
			}
		}
		if u.TurnstileSiteKey != nil && err == nil {
			sk := scTrim(*u.TurnstileSiteKey)
			if err = scErrIf(sk != "" && sk != scTrim(st.TurnstileSiteKey) && u.TurnstileSecretKey == nil && scTrim(st.TurnstileSecretKey) != "", "更换 turnstile_site_key 时必须同时填写新的 turnstile_secret_key"); err == nil {
				st.TurnstileSiteKey = sk
				scSetIf(sk == "", &st.TurnstileSecretKey, "")
			}
		}
		scSetFn(&st.TurnstileSecretKey, u.TurnstileSecretKey, scTrim)
		err = cmp.Or(err, scErrIf((st.TurnstileSiteKey == "") != (st.TurnstileSecretKey == ""), "turnstile 站点 Key 与 Secret Key 需要同时配置"))
		scSetFn(&st.SiteTitle, u.SiteTitle, func(v string) string { return scDefaultedTrim(v, defaultSiteTitle) })
		scSetFn(&st.HomeTitle, u.HomeTitle, func(v string) string { return scDefaultedTrim(v, defaultHomeTitle) })
		scSetFn(&st.HomeSubtitle, u.HomeSubtitle, func(v string) string { return scDefaultedTrim(v, defaultHomeSub) })
		scSetFn(&st.Locale, u.Locale, normalizeLocale)
		scSetFn(&st.RegionGroupDisabled, u.RegionGroupEnabled, func(v bool) bool { return !v })
		for _, d := range []struct {
			src, dst *int64
			def      int64
			name     string
			allowNeg bool
		}{
			{u.AlertOfflineSec, &st.AlertOfflineSec, defaultAlertOfflineSec, "alert_offline_sec", true},
			{u.LoginFailWindowSec, &st.LoginFailWindowSec, defaultLoginFailWindow, "login_fail_window_sec", false},
			{u.LoginLockSec, &st.LoginLockSec, defaultLoginLockSec, "login_lock_sec", false},
		} {
			if d.src == nil || err != nil {
				continue
			}
			v := scIf(*d.src <= 0, d.def, *d.src)
			err = cmp.Or(scErrIf(!d.allowNeg && *d.src < 0, d.name+" invalid"), scWhenE(v > maxDurationSettingSec, func() error { return fmt.Errorf("%s 超过上限 %d 秒", d.name, maxDurationSettingSec) }))
			scSetIf(err == nil, d.dst, v)
		}
		scWhen(u.AlertOfflineSec != nil && u.AlertRules == nil, func() { st.AlertRules = syncOfflineAlertRuleDuration(st.AlertRules, st.AlertOfflineSec) })
		scWhen(u.AlertRules != nil, func() {
			st.AlertRules = scDo(&err, func() ([]AlertRule, error) { return normalizeAlertRules(*u.AlertRules, st.AlertOfflineSec) })
		})
		scSetFn(&st.AlertTelegramUserIDs, u.AlertTelegramUserIDs, normalizeTelegramUserIDs)
		err = cmp.Or(err, scErrIf((st.AlertTelegramToken == "") != (len(st.AlertTelegramUserIDs) == 0), "telegram token 与 telegram 用户 ID 需要同时配置"))
		notifyTouched := u.NotifyChannels != nil || u.AlertWebhook != nil || u.AlertTelegramToken != nil || u.AlertTelegramUserIDs != nil
		if u.NotifyChannels == nil {
			scWhen(u.AlertWebhook != nil, func() {
				w := scTrim(st.AlertWebhook)
				scUpsertLegacyChannel(st, legacyFeishuChannelID, notifyChannelTypeFeishu, "飞书", w != "", nil, map[string]string{"webhook": w})
			})
			scWhen(u.AlertTelegramToken != nil || u.AlertTelegramUserIDs != nil, func() {
				tok, ids := scTrim(st.AlertTelegramToken), normalizeTelegramUserIDs(st.AlertTelegramUserIDs)
				scUpsertLegacyChannel(st, legacyTelegramChannelID, notifyChannelTypeTelegram, "Telegram", tok != "" && len(ids) > 0, map[string]string{"chat_ids": joinTelegramChatIDs(ids)}, map[string]string{"bot_token": tok})
			})
		} else if err == nil {
			merged, byID := mergeNotifyChannelSecrets(*u.NotifyChannels, st.NotifyChannels), scIndexStr(st.NotifyChannels, func(ch NotifyChannel) string { return scIf(ch.LastTest != nil, ch.ID, "") })
			for i := range merged {
				if prev, ok := byID[merged[i].ID]; merged[i].LastTest == nil && ok {
					merged[i].LastTest = scClonePtr(prev.LastTest)
				}
			}
			norm := scDo(&err, func() ([]NotifyChannel, error) { return normalizeNotifyChannels(merged) })
			for _, ch := range norm {
				scDoE(&err, func() error {
					return scWhenE(ch.Enabled, func() error {
						_, ne := newNotifier(ch)
						return scWhenE(ne != nil, func() error {
							return fmt.Errorf("通知渠道「%s」配置无效: %w", scDefaultedTrim(ch.Name, ch.ID), ne)
						})
					})
				})
			}
			scSetIf(err == nil, &st.NotifyChannels, norm)
		}
		scWhen(u.AlertRules != nil || notifyTouched, func() {
			scDoE(&err, func() error { return validateAlertRuleChannelRefs(st.AlertRules, st.NotifyChannels) })
		})
		scWhen(notifyTouched && err == nil, func() { syncLegacyAlertFieldsFromChannels(st) })
		if u.LoginFailLimit != nil && err == nil {
			err = scErrIf(*u.LoginFailLimit < -1, "login_fail_limit invalid")
			scSetIf(err == nil, &st.LoginFailLimit, scIf(*u.LoginFailLimit == 0, -1, *u.LoginFailLimit))
		}
		if u.AdminAuth != nil && err == nil {
			norm := preserveAdminAuthSecrets(*u.AdminAuth, st.AdminAuth)
			if err = validateAdminAuthSettings(norm); err == nil {
				if norm = normalizeAdminAuthSettings(norm); !adminAuthSettingsEqual(st.AdminAuth, norm) {
					st.AdminAuth = norm
					scDoE(&err, rotateSalt)
				}
			}
		}
		if u.AISettings != nil && err == nil {
			norm := scDo(&err, func() (AISettings, error) {
				return normalizeAISettings(mergeRedactedAISettings(*u.AISettings, st.AISettings))
			})
			scDoE(&err, func() error { return validateAISettings(norm) })
			scSetIf(err == nil, &st.AISettings, norm)
		}
		scWhen(u.TestCatalog != nil, func() {
			normCatalog = scDo(&err, func() ([]TestCatalogItem, error) { return normalizeTestCatalog(*u.TestCatalog) })
		})
		if u.ResourceHistoryDays != nil && err == nil {
			err = scErrIf(!history.ValidResourceRetentionDays(*u.ResourceHistoryDays), "resource_history_days invalid")
			scSetIf(err == nil, &st.ResourceHistoryDays, *u.ResourceHistoryDays)
		}
		return err
	}
	if err := apply(); err != nil {
		s.settings = orig
		s.mu.Unlock()
		return SettingsView{}, err
	}
	var scopeRulesChanged, scopeCatalogChanged bool
	applyGroupMap := func(refresh bool, fn func([]string) ([]string, bool)) {
		for id, p := range s.profiles {
			if p != nil && len(p.Groups) > 0 {
				if next, changed := fn(p.Groups); changed {
					p.Groups = next
					p.Group, p.Tags = primaryGroupTagsFromSelections(next)
					p.GroupSeeded = true
					scWhen(refresh, func() { s.markAgentConfigRefreshLocked(id) })
				}
			}
		}
		rc, cc := s.scTransformScopesLocked(func(sc *AlertScope) bool {
			next, changed := fn(sc.Groups)
			scSetIf(changed, &sc.Groups, scIf(len(next) == 0, nil, next))
			return changed
		})
		scopeRulesChanged, scopeCatalogChanged = scopeRulesChanged || rc, scopeCatalogChanged || cc
	}
	if u.GroupMoves != nil {
		if gRules, tRules := parseGroupMoves(*u.GroupMoves); len(gRules) > 0 || len(tRules) > 0 {
			applyGroupMap(true, func(g []string) ([]string, bool) { return mapGroupSelections(g, gRules, tRules) })
		}
	}
	if u.GroupTree != nil {
		s.settings.GroupTree = normalizeGroupTree(*u.GroupTree)
	} else if u.Groups != nil {
		s.settings.Groups = normalizeGroups(*u.Groups)
		if len(s.settings.GroupTree) == 0 {
			s.settings.GroupTree = buildGroupTree(s.settings.Groups)
		} else {
			byName := scIndexStr(s.settings.GroupTree, func(n GroupNode) string { return normalizeGroupName(n.Name) })
			s.settings.GroupTree = normalizeGroupTree(scFilterMap(s.settings.Groups, func(raw string) (GroupNode, bool) {
				g, t := parseGroupSelection(raw)
				if g == "" || strings.ContainsAny(g, ":/") {
					return GroupNode{}, false
				}
				ch := cloneGroupNodes(byName[g].Children)
				scAppendIf(t != "", &ch, GroupNode{Name: t})
				return GroupNode{g, ch}, true
			}))
		}
	}
	scWhen(u.GroupTree != nil || u.Groups != nil, func() { s.settings.Groups = flattenGroupTree(s.settings.GroupTree) })
	scWhen(u.TestCatalog != nil, func() {
		prevCat := cloneTestCatalog(s.settings.TestCatalog)
		s.settings.TestCatalog = normCatalog
		s.scMarkCatalogRefreshLocked(prevCat, normCatalog)
		for _, p := range s.profiles {
			scWhen(p != nil && len(p.TestSelections) > 0, func() { p.TestSelections = normalizeTestSelections(s.settings.TestCatalog, p.TestSelections) })
		}
		s.bumpProbesOverviewGen()
	})
	scWhen(u.Groups != nil || u.GroupTree != nil || u.GroupMoves != nil, func() {
		gn, tk, tm := groupSelectionSets(s.settings)
		applyGroupMap(false, func(g []string) ([]string, bool) {
			kept := filterGroupSelections(g, gn, tk, tm)
			return kept, len(kept) != len(g)
		})
	})
	scWhen(scopeCatalogChanged, func() {
		for id := range s.profiles {
			s.markAgentConfigRefreshLocked(id)
		}
		s.bumpProbesOverviewGen()
	})
	scWhen(u.AlertRules != nil || scopeRulesChanged || u.Groups != nil || u.GroupTree != nil || u.GroupMoves != nil, func() {
		s.clearRuleSamplesLocked()
		s.bumpExpiryConfigGen()
	})
	s.invalidateRuleEvalCacheLocked()
	view := s.settingsViewLocked()
	s.mu.Unlock()
	if err := s.persist(); err != nil {
		return view, err
	}
	s.ReconcileResourceHistoryRetention()
	return view, nil
}
func (s *Store) ImportConfig(payload ConfigTransferData) (SettingsView, error) {
	if payload.Version <= 0 || payload.Version > configExportVersion {
		return SettingsView{}, errors.New("导入文件版本无效")
	}
	s.agentMutationMu.Lock()
	defer s.agentMutationMu.Unlock()
	staged := scRLock(&s.mu, func() *Store {
		return &Store{nodes: scCloneMapNonNil(s.nodes, scCloneNodeState), profiles: cloneProfiles(s.profiles), settings: cloneSettings(s.settings)}
	})
	v, optStr := payload.Settings, func(raw string) *string { return scIf(scTrim(raw) != "", scPtr(scTrim(raw)), nil) }
	groups, tree, cat, rules := slices.Clone(v.Groups), cloneGroupNodes(v.GroupTree), cloneTestCatalog(v.TestCatalog), cloneAlertRules(v.AlertRules)
	if len(tree) == 0 && len(groups) > 0 {
		tree = buildGroupTree(groups)
	}
	auth := preserveAdminAuthSecrets(cloneAdminAuthSettings(v.AdminAuth), staged.settings.AdminAuth)
	auth.GitHub.Enabled, auth.OIDC.Enabled = auth.GitHub.Enabled && scTrim(auth.GitHub.ClientSecret) != "", auth.OIDC.Enabled && scTrim(auth.OIDC.ClientSecret) != ""
	auth.PasswordLoginEnabled = auth.PasswordLoginEnabled || !adminAuthProviderConfigured(auth)
	ai := mergeRedactedAISettings(cloneAISettings(v.AISettings), staged.settings.AISettings)
	u := SettingsUpdate{
		AdminPath: scPtr(scTrim(v.AdminPath)), AgentToken: optStr(v.AgentToken), AgentEndpoint: scPtr(scTrim(v.AgentEndpoint)),
		SiteTitle: scPtr(scTrim(v.SiteTitle)), SiteIcon: scPtr(scTrim(v.SiteIcon)), SiteBackgroundImage: scPtr(scTrim(v.SiteBackgroundImage)),
		HomeTitle: scPtr(scTrim(v.HomeTitle)), HomeSubtitle: scPtr(scTrim(v.HomeSubtitle)), Locale: scPtr(scTrim(v.Locale)),
		RegionGroupEnabled: v.RegionGroupEnabled, AlertWebhook: optStr(v.AlertWebhook), AlertOfflineSec: scPtr(v.AlertOfflineSec),
		LoginFailLimit: scPtr(v.LoginFailLimit), LoginFailWindowSec: scPtr(v.LoginFailWindowSec), LoginLockSec: scPtr(v.LoginLockSec),
		AdminAuth: &auth, AISettings: &ai, Groups: &groups, GroupTree: &tree, TestCatalog: &cat,
		ResourceHistoryDays: scPtr(normalizeResourceHistoryDays(v.ResourceHistoryDays)),
	}
	if sec := optStr(v.TurnstileSecretKey); sec != nil {
		u.TurnstileSiteKey, u.TurnstileSecretKey = scPtr(scTrim(v.TurnstileSiteKey)), sec
	}
	if tok := optStr(v.AlertTelegramToken); tok != nil {
		u.AlertTelegramToken, u.AlertTelegramUserIDs = tok, scPtr(slices.Clone(v.AlertTelegramUserIDs))
	}
	if len(v.NotifyChannels) > 0 {
		chs := preserveRedactedNotifyChannels(scCloneSliceFn(v.NotifyChannels, func(ch *NotifyChannel) {
			*ch = cloneNotifyChannel(*ch)
			ch.SecretsSet = nil
		}), staged.settings.NotifyChannels)
		for i := range chs {
			scWhen(chs[i].Enabled, func() { chs[i].Enabled = scSecond(newNotifier(chs[i])) == nil })
		}
		u.NotifyChannels = &chs
	}
	scSetIf(len(rules) > 0, &u.AlertRules, &rules)
	if _, err := staged.UpdateSettings(u); err != nil {
		return SettingsView{}, err
	}
	staged.mu.Lock()
	normProfiles, err := staged.normalizeProfilesForImportLocked(scJSONCopyMap(payload.Profiles, func(d *NodeProfile) {
		d.ServerID, d.Virtualization, d.DiskCheckIntervalSec = scTrim(d.ServerID), cleanAgentText(d.Virtualization, 64), normalizeDiskCheckIntervalSec(d.DiskCheckIntervalSec)
	}), staged.profiles)
	staged.mu.Unlock()
	if err != nil {
		return SettingsView{}, err
	}
	s.mu.Lock()
	now, prevCfgs := time.Now(), make(map[string]AgentConfig, len(s.profiles))
	for id, p := range s.profiles {
		if tid := scTrim(id); tid != "" && p != nil {
			prevCfgs[tid] = s.buildAgentConfigAtLocked(tid, now, false)
		}
	}
	s.settings, s.profiles = staged.settings, normProfiles
	maps.DeleteFunc(s.alerted, func(id string, _ AlertedState) bool { return !isAlertEnabled(s.profiles[id]) })
	s.clearRuleSamplesLocked()
	s.bumpExpiryConfigGen()
	s.bumpProbesOverviewGen()
	s.reconcileAgentConfigRefreshLocked(prevCfgs, now)
	s.mu.Unlock()
	if err := s.persist(); err != nil {
		return SettingsView{}, err
	}
	s.ReconcileResourceHistoryRetention()
	return s.SettingsView(), nil
}
func mergeRedactedAISettings(imp, existing AISettings) AISettings {
	imp, existing = cloneAISettings(imp), cloneAISettings(existing)
	keep := func(in, old string) string { return scIf(scTrim(in) == "", scTrim(old), in) }
	scWhen(sameAIBaseURL(applyAIProviderDefaults(aiProviderOpenAI, imp.OpenAI).BaseURL, applyAIProviderDefaults(aiProviderOpenAI, existing.OpenAI).BaseURL), func() {
		imp.OpenAI.APIKey = keep(imp.OpenAI.APIKey, existing.OpenAI.APIKey)
	})
	byID := scIndexStr(existing.OpenAICompatibles, func(it AIProviderProfile) string { return it.ID })
	for i := range imp.OpenAICompatibles {
		if old, ok := byID[scTrim(imp.OpenAICompatibles[i].ID)]; ok && sameAIBaseURL(imp.OpenAICompatibles[i].BaseURL, old.BaseURL) {
			imp.OpenAICompatibles[i].APIKey = keep(imp.OpenAICompatibles[i].APIKey, old.APIKey)
		}
	}
	return imp
}
func (s *Store) normalizeProfilesForImportLocked(profiles, existing map[string]*NodeProfile) (map[string]*NodeProfile, error) {
	if profiles == nil {
		return map[string]*NodeProfile{}, nil
	}
	now, out := time.Now().Unix(), make(map[string]*NodeProfile, len(profiles))
	gn, tk, tm := groupSelectionSets(s.settings)
	for rawID, rawP := range profiles {
		id, err := history.NormalizeNodeID(rawID)
		if err = cmp.Or(scWhenE(err != nil, func() error { return fmt.Errorf("profiles 节点 ID invalid node id: %w", err) }), scErrIf(id == "", "profiles 节点 ID 不能为空"), scWhenE(scHas(out, id), func() error { return fmt.Errorf("profiles 节点 ID 重复: %s", id) })); err != nil {
			return nil, err
		}
		p := &NodeProfile{}
		scWhen(rawP != nil, func() { *p = *rawP })
		p.Alias, p.Group, p.Tags, p.Groups = cleanAdminProfileText(p.Alias, 120), scTrim(p.Group), normalizeGroups(p.Tags), normalizeGroupSelections(p.Groups)
		scWhen(len(p.Groups) == 0 && (p.Group != "" || len(p.Tags) > 0), func() { p.Groups = selectionsFromGroupTags(p.Group, p.Tags) })
		p.Groups = filterGroupSelections(p.Groups, gn, tk, tm)
		p.Group, p.Tags = "", nil
		scWhen(len(p.Groups) > 0, func() { p.Group, p.Tags = primaryGroupTagsFromSelections(p.Groups) })
		p.Region, p.Virtualization, p.DiskType = scFirst(normalizeRegionCode(p.Region)), cleanAgentText(p.Virtualization, 64), scTrim(p.DiskType)
		p.NetSpeedMbps, p.ExpireAt, p.RenewIntervalSec = max(p.NetSpeedMbps, 0), max(p.ExpireAt, 0), max(p.RenewIntervalSec, 0)
		p.TrafficLimitType, p.TrafficResetDay = scIf(scTrim(p.TrafficLimitType) != "", normalizeTrafficLimitType(p.TrafficLimitType), ""), scIf(p.TrafficResetDay != 0, normalizeTrafficResetDay(p.TrafficResetDay), 0)
		p.TestIntervalSec, p.DiskCheckIntervalSec = scIf(p.TestIntervalSec <= 0, defaultTestIntervalSec, min(p.TestIntervalSec, 3600)), normalizeDiskCheckIntervalSec(p.DiskCheckIntervalSec)
		p.TestSelections = normalizeTestSelections(s.settings.TestCatalog, slices.Clone(p.TestSelections))
		p.AlertEnabled, p.UpdatedAt = scIf(p.AlertEnabled == nil, boolPointer(true), scClonePtr(p.AlertEnabled)), scIf(p.UpdatedAt <= 0, now, p.UpdatedAt)
		out[id] = p
	}
	copyRT := func(dst, src *NodeProfile) {
		dst.ServerID = scDefaultedTrim(dst.ServerID, scTrim(src.ServerID))
		dst.GroupSeeded = dst.GroupSeeded || src.GroupSeeded
		scWhen(dst.TrafficCounter == nil, func() { dst.TrafficCounter = scClonePtr(src.TrafficCounter) })
		dst.AgentAuthToken, dst.AgentUpdate, dst.AgentUpdateState, dst.AgentUpdateTargetVersion, dst.AgentUpdateMessage, dst.AgentUpdateLeaseUntil, dst.AgentUpdateReportedAt = scTrim(src.AgentAuthToken), scClonePtr(src.AgentUpdate), scTrim(src.AgentUpdateState), scTrim(src.AgentUpdateTargetVersion), scTrim(src.AgentUpdateMessage), src.AgentUpdateLeaseUntil, src.AgentUpdateReportedAt
	}
	if existing != nil {
		for id, p := range out {
			if old := existing[id]; old == nil {
				p.AgentAuthToken, p.AgentUpdate, p.AgentUpdateState, p.AgentUpdateTargetVersion, p.AgentUpdateMessage, p.AgentUpdateLeaseUntil, p.AgentUpdateReportedAt = "", nil, "", "", "", 0, 0
			} else {
				copyRT(p, old)
			}
		}
		for id := range s.nodes {
			if old := existing[id]; !scHas(out, id) && old != nil {
				carried := scDefaultProfile()
				carried.AlertEnabled, carried.UpdatedAt = boolPointer(true), now
				copyRT(carried, old)
				out[id] = carried
			}
		}
	}
	return out, ensureServerIDsForProfiles(out, s.nodes)
}
func (s *Store) ensureProfileLocked(nodeID string) *NodeProfile {
	p := s.profiles[nodeID]
	if p == nil {
		p = scDefaultProfile()
		s.profiles[nodeID] = p
	}
	p.DiskCheckIntervalSec = normalizeDiskCheckIntervalSec(p.DiskCheckIntervalSec)
	scWhen(p.AlertEnabled == nil, func() { p.AlertEnabled = boolPointer(true) })
	scWhen(len(p.Groups) == 0 && (p.Group != "" || len(p.Tags) > 0), func() { p.Groups = selectionsFromGroupTags(p.Group, p.Tags) })
	if len(p.Groups) > 0 && p.Group == "" && len(p.Tags) == 0 {
		if legacy := normalizeGroups(p.Groups); len(legacy) > 0 {
			p.Groups = selectionsFromGroupTags(legacy[0], legacy[1:])
		}
	}
	if len(p.Groups) > 0 {
		p.Groups = normalizeGroupSelections(p.Groups)
		g, t := primaryGroupTagsFromSelections(p.Groups)
		p.Group, p.Tags = cmp.Or(g, p.Group), t
	}
	return p
}
func (s *Store) scRestoreProfileLocked(id string, prev *NodeProfile, had bool, snap NodeProfile) {
	if !had {
		delete(s.profiles, id)
	} else if prev == nil {
		s.profiles[id] = nil
	} else {
		s.profiles[id] = &snap
	}
}
func (s *Store) registerAgentAuthToken(nodeID, bootstrapToken string, now time.Time) (string, *agentAPIError) {
	nodeID = scTrim(nodeID)
	scWhen(now.IsZero(), func() { now = time.Now() })
	bt := scTrim(bootstrapToken)
	s.mu.Lock()
	if p := s.profiles[nodeID]; p != nil {
		if existing := scTrim(p.AgentAuthToken); existing != "" && bt != "" && subtle.ConstantTimeCompare([]byte(existing), []byte(bt)) == 1 {
			s.mu.Unlock()
			return existing, nil
		}
	}
	if exp := scTrim(s.settings.AgentToken); exp == "" || bt == "" || subtle.ConstantTimeCompare([]byte(exp), []byte(bt)) != 1 {
		ok := s.allowAgentRateLocked("register-invalid:*", time.Minute, 30, now, false)
		s.mu.Unlock()
		return "", scIf(!ok, agentRateLimitError(), scAgentErr(401, "invalid bootstrap token"))
	}
	if !s.allowAgentRateLocked("register:*", time.Minute, 30, now, false) {
		s.mu.Unlock()
		return "", agentRateLimitError()
	}
	isDup := func(tok string) bool {
		if tok = scTrim(tok); tok == "" {
			return false
		}
		for k, p := range s.profiles {
			if k != nodeID && p != nil && scTrim(p.AgentAuthToken) == tok {
				return true
			}
		}
		return false
	}
	if p := s.profiles[nodeID]; p != nil {
		if tok := scTrim(p.AgentAuthToken); tok != "" && !isDup(tok) {
			s.mu.Unlock()
			var pending bool
			scLock(&s.persistMu, func() { pending = s.persistPending })
			if pending && s.persist() != nil {
				return "", agentServiceUnavailable("persist failed, retry later")
			}
			return tok, nil
		}
	}
	if !s.allowAgentRateLocked("register:"+nodeID, time.Minute, 1, now, false) {
		s.mu.Unlock()
		return "", agentRateLimitError()
	}
	prevP, hadP := s.profiles[nodeID]
	prevSnap, p, changed := cloneNodeProfileValue(prevP), s.ensureProfileLocked(nodeID), false
	if scTrim(p.AgentAuthToken) == "" || isDup(p.AgentAuthToken) {
		tok, err := s.scGenUniqueProfileTokenLocked(40, func(np *NodeProfile) string { return np.AgentAuthToken })
		if err != nil {
			log.Printf("生成 Agent 凭据失败: %v", err)
			s.scRestoreProfileLocked(nodeID, prevP, hadP, prevSnap)
			s.mu.Unlock()
			return "", agentServiceUnavailable("生成节点凭据失败")
		}
		p.AgentAuthToken, p.UpdatedAt, changed = tok, time.Now().Unix(), true
	}
	tok := scTrim(p.AgentAuthToken)
	s.mu.Unlock()
	if changed && s.persist() != nil {
		return "", agentServiceUnavailable("persist failed, retry later")
	}
	return tok, nil
}
func (s *Store) scGenUniqueProfileTokenLocked(length int, get func(*NodeProfile) string) (string, error) {
	for {
		tok, err := randomToken(length)
		if err != nil {
			return "", err
		}
		used := tok == ""
		for _, p := range s.profiles {
			if p != nil && scTrim(get(p)) == tok {
				used = true
				break
			}
		}
		if !used {
			return tok, nil
		}
	}
}
func ensureServerIDsForProfiles(profiles map[string]*NodeProfile, nodes map[string]NodeState) error {
	if profiles == nil {
		return nil
	}
	for id := range nodes {
		scWhen(profiles[id] == nil, func() { profiles[id] = scDefaultProfile() })
	}
	used := make(map[string]struct{}, len(profiles))
	for _, nodeID := range slices.Sorted(maps.Keys(profiles)) {
		p := profiles[nodeID]
		if p == nil {
			p = scDefaultProfile()
			profiles[nodeID] = p
		}
		p.DiskCheckIntervalSec = normalizeDiskCheckIntervalSec(p.DiskCheckIntervalSec)
		scWhen(p.AlertEnabled == nil, func() { p.AlertEnabled = boolPointer(true) })
		id, err := scUniqueTokenID(used, scTrim(p.ServerID), "")
		if err != nil {
			return err
		}
		p.ServerID = id
	}
	return nil
}
func (s *Store) scHasNode(id string) bool { return scHas(s.nodes, id) || scHas(s.profiles, id) }
func (s *Store) scSetAlertEnabledLocked(id string, p *NodeProfile, enabled bool) bool {
	p.AlertEnabled = boolPointer(enabled)
	if !enabled {
		delete(s.alerted, id)
		s.clearNodeRuleStatesLocked(id)
	}
	return enabled
}
func (s *Store) UpdateProfile(nodeID string, u NodeProfileUpdate) (NodeProfile, bool, error) {
	if nodeID = scTrim(nodeID); nodeID == "" {
		return NodeProfile{}, false, nil
	}
	defer s.scLockAgentNode(nodeID, false)()
	s.mu.Lock()
	if !s.scHasNode(nodeID) {
		s.mu.Unlock()
		return NodeProfile{}, false, nil
	}
	p := s.ensureProfileLocked(nodeID)
	cfgChanged, expChanged := false, u.Group != nil || u.Tags != nil || u.Groups != nil
	cfgChanged = scSetFn(&p.Alias, u.Alias, func(v string) string { return cleanAdminProfileText(v, 120) }) || cfgChanged
	cfgChanged = scSetFn(&p.Group, u.Group, func(v string) string { return cleanAdminProfileText(v, 120) }) || cfgChanged
	cfgChanged = scSetFn(&p.Tags, u.Tags, normalizeGroups) || cfgChanged
	if u.Groups != nil {
		p.Groups, cfgChanged = normalizeGroupSelections(*u.Groups), true
		p.Group, p.Tags = primaryGroupTagsFromSelections(p.Groups)
	} else if u.Group != nil || u.Tags != nil {
		p.Groups = selectionsFromGroupTags(p.Group, p.Tags)
	} else if len(p.Groups) > 0 {
		p.Groups = normalizeGroupSelections(p.Groups)
	}
	scWhen(u.Group != nil || u.Tags != nil || u.Groups != nil, func() {
		p.GroupSeeded = true
		s.pruneStaleAlertStatesLocked()
	})
	s.invalidateNodeRuleEvalLocked(nodeID)
	scSetFn(&p.Region, u.Region, func(v string) string { return scFirst(normalizeRegionCode(v)) })
	scSetFn(&p.Virtualization, u.Virtualization, func(v string) string { return cleanAgentText(v, 64) })
	scSetFn(&p.DiskType, u.DiskType, scTrim)
	cfgChanged = scSetFn(&p.DiskCheckIntervalSec, u.DiskCheckIntervalSec, normalizeDiskCheckIntervalSec) || cfgChanged
	scSetFn(&p.NetSpeedMbps, u.NetSpeedMbps, func(v int) int { return max(v, 0) })
	if u.HideFromCR != nil || u.HideFromAll != nil {
		scSet(&p.HideFromCR, u.HideFromCR)
		scSet(&p.HideFromAll, u.HideFromAll)
		p.HideFromDisplay = u.HideFromDisplay != nil && *u.HideFromDisplay
	} else if u.HideFromDisplay != nil {
		p.HideFromCR, p.HideFromAll, p.HideFromDisplay = *u.HideFromDisplay, *u.HideFromDisplay, *u.HideFromDisplay
	}
	scWhen(u.AutoRenew != nil, func() {
		expChanged, p.AutoRenew = expChanged || p.AutoRenew != *u.AutoRenew, *u.AutoRenew
		scSetIf(!p.AutoRenew, &p.RenewIntervalSec, 0)
	})
	scSetFn(&p.RenewIntervalSec, u.RenewIntervalSec, func(v int64) int64 { return max(v, 0) })
	scWhen(u.ExpireAt != nil, func() {
		exp := max(*u.ExpireAt, 0)
		expChanged, p.ExpireAt = expChanged || p.ExpireAt != exp, exp
	})
	if p.AutoRenew && p.ExpireAt > 0 {
		if u.RenewIntervalSec != nil && *u.RenewIntervalSec > 0 {
			p.RenewIntervalSec = *u.RenewIntervalSec
		} else if p.RenewIntervalSec <= 0 && u.RenewIntervalSec == nil {
			p.RenewIntervalSec = max(p.ExpireAt-time.Now().Unix(), 0)
		}
	} else {
		scSetIf(!p.AutoRenew, &p.RenewIntervalSec, 0)
	}
	scSet(&p.TrafficLimitBytes, u.TrafficLimitBytes)
	scSetFn(&p.TrafficLimitType, u.TrafficLimitType, func(v string) string { return scIf(scTrim(v) == "", "", normalizeTrafficLimitType(scTrim(v))) })
	scSetFn(&p.TrafficResetDay, u.TrafficResetDay, func(v int) int { return scIf(v == 0, 0, normalizeTrafficResetDay(v)) })
	scWhen(u.TrafficLimitBytes != nil || u.TrafficLimitType != nil || u.TrafficResetDay != nil, func() { s.reconcileTrafficCounterCycleLocked(nodeID, p, time.Now()) })
	scWhen(u.TestIntervalSec != nil && *u.TestIntervalSec > 0, func() { p.TestIntervalSec, cfgChanged = *u.TestIntervalSec, true })
	scWhen(u.TestSelections != nil, func() {
		p.TestSelections, cfgChanged = normalizeTestSelections(s.settings.TestCatalog, *u.TestSelections), true
	})
	scWhen(u.AlertEnabled != nil, func() { expChanged = s.scSetAlertEnabledLocked(nodeID, p, *u.AlertEnabled) || expChanged })
	scWhen(expChanged, s.bumpExpiryConfigGen)
	scWhen(cfgChanged, func() { s.markAgentConfigRefreshLocked(nodeID) })
	p.UpdatedAt = time.Now().Unix()
	res := cloneNodeProfileValue(p)
	s.mu.Unlock()
	return res, true, s.persist()
}
func (s *Store) UpdateAlertEnabledByServerID(serverID string, enabled bool) (string, string, bool, error) {
	if serverID = scTrim(serverID); serverID == "" {
		return "", "", false, nil
	}
	nodeID := scRLock(&s.mu, func() string {
		for id, p := range s.profiles {
			if p != nil && scTrim(p.ServerID) == serverID {
				return id
			}
		}
		return ""
	})
	if nodeID == "" {
		return "", "", false, nil
	}
	defer s.scLockAgentNode(nodeID, false)()
	s.mu.Lock()
	if p := s.profiles[nodeID]; p == nil || scTrim(p.ServerID) != serverID {
		s.mu.Unlock()
		return "", "", false, nil
	}
	p := s.ensureProfileLocked(nodeID)
	scWhen(s.scSetAlertEnabledLocked(nodeID, p, enabled), s.bumpExpiryConfigGen)
	display := resolveAlertDisplay(p, s.nodes[nodeID].Stats, nodeID)
	s.mu.Unlock()
	return nodeID, display, true, s.persist()
}
func (s *Store) scLockAgentNode(nodeID string, write bool) func() {
	s.agentMutationMu.RLock()
	nodeID = scTrim(nodeID)
	var l *nodeMutationLock
	scLock(&s.nodeMutationMu, func() {
		if l = s.nodeMutationLocks[nodeID]; l == nil {
			l = &nodeMutationLock{}
			scPut(&s.nodeMutationLocks, nodeID, l)
		}
		l.refs++
	})
	scIf(write, l.mu.Lock, l.mu.RLock)()
	return func() {
		scIf(write, l.mu.Unlock, l.mu.RUnlock)()
		scLock(&s.nodeMutationMu, func() {
			if s.nodeMutationLocks[nodeID] == l {
				if l.refs--; l.refs <= 0 {
					delete(s.nodeMutationLocks, nodeID)
				}
			}
		})
		s.agentMutationMu.RUnlock()
	}
}
func (s *Store) lockAgentNodeMutation(nodeID string) func() { return s.scLockAgentNode(nodeID, true) }
func (e *historyCleanupError) Error() string                { return e.op + "，" + e.HistoryError() }
func (e *historyCleanupError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}
func (e *historyCleanupError) HistoryError() string {
	if e == nil || e.err == nil {
		return "历史数据清理失败"
	}
	return fmt.Sprintf("历史数据清理失败: %v", e.err)
}
func (s *Store) scPersistIntent(apply, rollback func()) error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.Lock()
	apply()
	snap, gen := s.snapshotPersistedLocked(), s.persistDirtyGen
	s.mu.Unlock()
	if err := s.writePersistedSnapshotLocked(snap, gen); err != nil {
		scWhen(rollback != nil, func() { scLock(&s.mu, rollback) })
		log.Printf("%v", err)
		return err
	}
	return nil
}
func (s *Store) DeleteNode(nodeID string) (bool, error) {
	nodeID, err := history.NormalizeNodeID(nodeID)
	if err != nil || nodeID == "" {
		return false, err
	}
	defer s.lockAgentNodeMutation(nodeID)()
	s.mu.RLock()
	hasBiz, hm, hadPend := s.scHasNode(nodeID), s.historyManager, scHas(s.pendingNodeDeletes, nodeID)
	s.mu.RUnlock()
	shouldPersist := s.dataPath != ""
	unmark := func() {
		delete(s.pendingNodeDeletes, nodeID)
		scSetIf(len(s.pendingNodeDeletes) == 0, &s.pendingNodeDeletes, nil)
	}
	clearPend := func() {
		if shouldPersist {
			_ = s.scPersistIntent(unmark, nil)
		} else {
			scLock(&s.mu, unmark)
		}
	}
	if !hasBiz {
		var hasH bool
		if hm != nil {
			if hasH, err = hm.HasNodeHistory(nodeID); err != nil {
				log.Printf("查询节点 TSDB 历史失败 node=%s: %v", nodeID, err)
				return true, err
			}
		}
		if !hasH {
			scWhen(hadPend, clearPend)
			return hadPend, nil
		}
	}
	if err = scWhenE(shouldPersist, func() error {
		return s.scPersistIntent(func() { scPut(&s.pendingNodeDeletes, nodeID, struct{}{}) }, scIf(hadPend, (func())(nil), unmark))
	}); err != nil {
		return true, err
	}
	var histErr error
	if hm != nil {
		if err := hm.DeleteNode(nodeID); err != nil {
			log.Printf("删除节点 TSDB 历史失败 node=%s: %v", nodeID, err)
			if !hasBiz {
				scWhen(shouldPersist && !hadPend, clearPend)
				return true, err
			}
			histErr = err
		}
	}
	scLock(&s.mu, func() {
		delete(s.nodes, nodeID)
		delete(s.profiles, nodeID)
		delete(s.alerted, nodeID)
		s.clearNodeRuleStatesLocked(nodeID)
		delete(s.offlineSessions, nodeID)
		delete(s.configRefresh, nodeID)
		delete(s.agentRegisterRate, "register:"+nodeID)
		s.scTransformScopesLocked(func(sc *AlertScope) bool {
			rm := func(list []string) []string {
				return slices.DeleteFunc(slices.Clone(list), func(id string) bool { return id == nodeID })
			}
			scWhen(len(sc.Nodes) > 0, func() { sc.Nodes = rm(sc.Nodes) })
			scWhen(len(sc.Exclude) > 0, func() { sc.Exclude = rm(sc.Exclude) })
			return true
		})
		s.invalidateRuleEvalCacheLocked()
		s.bumpProbesOverviewGen()
		scWhen(histErr == nil, unmark)
	})
	if err := scWhenE(shouldPersist, s.persist); err != nil {
		return false, err
	}
	return true, scWhenE(histErr != nil, func() error { return &historyCleanupError{"删除节点成功", histErr} })
}
func (s *Store) ClearNodes() error {
	s.agentMutationMu.Lock()
	defer s.agentMutationMu.Unlock()
	s.mu.RLock()
	hm, hadClear := s.historyManager, s.pendingClearNodes
	s.mu.RUnlock()
	shouldPersist := s.dataPath != ""
	if err := scWhenE(shouldPersist, func() error {
		return s.scPersistIntent(func() { s.pendingClearNodes = true }, scIf(hadClear, (func())(nil), func() { s.pendingClearNodes = false }))
	}); err != nil {
		return err
	}
	var histErr error
	scWhen(hm != nil, func() {
		histErr = hm.ClearNodes()
		scLogErr("清空节点 TSDB 历史失败: %v", histErr)
	})
	scLock(&s.mu, func() {
		s.nodes, s.profiles, s.alerted = map[string]NodeState{}, map[string]*NodeProfile{}, map[string]AlertedState{}
		s.alertStates, s.ruleSamples, s.offlineSessions, s.configRefresh = map[string]RuleAlertState{}, map[ruleSampleKey][]ruleSample{}, map[string]OfflineSessionState{}, map[string]struct{}{}
		s.scTransformScopesLocked(func(sc *AlertScope) bool {
			sc.Nodes, sc.Exclude = nil, nil
			return true
		})
		s.invalidateRuleEvalCacheLocked()
		s.bumpProbesOverviewGen()
		scSetIf(histErr == nil, &s.pendingClearNodes, false)
		s.pendingNodeDeletes = nil
	})
	return cmp.Or(scWhenE(shouldPersist, s.persist), scWhenE(histErr != nil, func() error { return &historyCleanupError{"清空节点成功", histErr} }))
}
func recoverLegacyHistoryAndPendingCleanup(dataPath, historyPath string, hm *history.Manager, payload PersistedData) (PersistedData, error) {
	complete := true
	if mig, err := history.MigrateLegacyJSONIfNeeded(historyPath, hm.NetworkStore(), time.Now()); err != nil {
		complete = false
		log.Printf("%v", wrapDataPathError("迁移探测历史失败", historyPath, err))
	} else if mig.LegacyFound {
		complete = false
		if mig.SourcePath == historyPath {
			if err := os.Remove(historyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				log.Printf("%v", wrapDataPathError("清理 legacy 探测历史失败", historyPath, err))
			}
		}
		if err := history.MarkLegacyMigrationComplete(historyPath, time.Now()); err != nil {
			log.Printf("%v", wrapDataPathError("写入 legacy 迁移标记失败", mig.MarkerPath, err))
		} else {
			complete = true
			log.Printf("已将 legacy 探测历史迁移到 TSDB：%s", mig.SourcePath)
		}
	}
	if !payload.PendingHistoryClear && len(payload.PendingHistoryDeletes) == 0 {
		return payload, nil
	}
	if hm == nil {
		return payload, errors.New("history manager required for pending cleanup")
	}
	if payload.PendingHistoryClear {
		if err := hm.ClearNodes(); err != nil {
			return payload, err
		}
	} else {
		for _, id := range payload.PendingHistoryDeletes {
			if err := hm.DeleteNode(id); err != nil {
				return payload, err
			}
		}
	}
	if complete {
		payload.PendingHistoryClear, payload.PendingHistoryDeletes = false, nil
		return payload, scWhenE(dataPath != "", func() error { return savePersistedData(dataPath, payload) })
	}
	return payload, nil
}
func cloneAlertScopePtr(sc *AlertScope) *AlertScope {
	if sc == nil {
		return nil
	}
	cp := *sc
	cp.Nodes, cp.Groups, cp.Exclude = slices.Clone(sc.Nodes), slices.Clone(sc.Groups), slices.Clone(sc.Exclude)
	return &cp
}
func (s *Store) scTransformScopesLocked(fn func(*AlertScope) bool) (rulesChanged, catalogChanged bool) {
	for i := range s.settings.AlertRules {
		rulesChanged = fn(&s.settings.AlertRules[i].Scope) || rulesChanged
	}
	for i := range s.settings.TestCatalog {
		if sc := s.settings.TestCatalog[i].Scope; sc != nil {
			if cp := cloneAlertScopePtr(sc); fn(cp) {
				s.settings.TestCatalog[i].Scope, catalogChanged = cp, true
			}
		}
	}
	return rulesChanged, catalogChanged
}
func (s *Store) QueueAgentUpdate(nodeID string, inst AgentUpdateInstruction) (NodeProfile, agentUpdateQueueStatus, error) {
	if nodeID = scTrim(nodeID); nodeID == "" {
		return NodeProfile{}, agentUpdateQueueNotFound, nil
	}
	defer s.scLockAgentNode(nodeID, false)()
	s.mu.Lock()
	if !s.scHasNode(nodeID) {
		s.mu.Unlock()
		return NodeProfile{}, agentUpdateQueueNotFound, nil
	}
	p := s.ensureProfileLocked(nodeID)
	if p.AgentUpdate != nil && !isAgentUpdateTerminalState(p.AgentUpdateState) {
		res := cloneNodeProfileValue(p)
		s.mu.Unlock()
		return res, agentUpdateQueueActive, nil
	}
	inst.Version, inst.DownloadURL, inst.ChecksumURL, inst.ID = scTrim(inst.Version), scTrim(inst.DownloadURL), scTrim(inst.ChecksumURL), scTrim(inst.ID)
	if inst.ID == "" {
		id, err := newAgentUpdateID()
		if err != nil {
			s.mu.Unlock()
			return NodeProfile{}, "", fmt.Errorf("生成 Agent 更新任务 ID 失败: %w", err)
		}
		inst.ID = id
	}
	inst.RequestedAt = time.Now().Unix()
	p.AgentUpdate, p.AgentUpdateState, p.AgentUpdateTargetVersion, p.AgentUpdateMessage, p.AgentUpdateLeaseUntil, p.AgentUpdateReportedAt, p.UpdatedAt = scClonePtr(&inst), agentUpdateStatePending, inst.Version, "已下发更新任务，等待 Agent 执行", 0, inst.RequestedAt, inst.RequestedAt
	s.markAgentConfigRefreshLocked(nodeID)
	res := cloneNodeProfileValue(p)
	s.mu.Unlock()
	return res, agentUpdateQueueQueued, s.persist()
}
func (s *Store) applyAgentUpdateReportNodeLocked(nodeID string, report AgentUpdateReport) (NodeProfile, bool, error) {
	s.mu.Lock()
	if !s.scHasNode(nodeID) {
		s.mu.Unlock()
		return NodeProfile{}, false, nil
	}
	prevP, hadP := s.profiles[nodeID]
	prevSnap, p := cloneNodeProfileValue(prevP), s.ensureProfileLocked(nodeID)
	state, ok := normalizeAgentUpdateReportState(report.State)
	match := p.AgentUpdate != nil && scTrim(report.ID) != "" && scTrim(report.ID) == scTrim(p.AgentUpdate.ID) &&
		updater.VersionsEqual(scTrim(report.Version), scDefaultedTrim(p.AgentUpdateTargetVersion, scTrim(p.AgentUpdate.Version)))
	curSt := scLow(p.AgentUpdateState)
	allowed := isAgentUpdateTerminalState(state) || (curSt == "" || curSt == agentUpdateStatePending) && state == agentUpdateStateUpdating ||
		curSt == agentUpdateStateUpdating && (state == agentUpdateStateUpdating || state == agentUpdateStateRestarting) ||
		curSt == agentUpdateStateRestarting && state == agentUpdateStateRestarting
	if !ok || !match || !allowed {
		res := cloneNodeProfileValue(p)
		s.mu.Unlock()
		return res, false, nil
	}
	nowU, lease := time.Now().Unix(), map[string]int64{agentUpdateStateUpdating: 600, agentUpdateStateRestarting: 300}[state]
	p.AgentUpdateState, p.AgentUpdateMessage, p.AgentUpdateReportedAt, p.UpdatedAt = state, scTrim(report.Message), nowU, nowU
	p.AgentUpdateTargetVersion, p.AgentUpdateLeaseUntil = cmp.Or(scTrim(report.Version), p.AgentUpdateTargetVersion), scIf(lease > 0, nowU+lease, 0)
	scWhen(isAgentUpdateTerminalState(state), func() { p.AgentUpdate, p.AgentUpdateLeaseUntil = nil, 0 })
	res := cloneNodeProfileValue(p)
	s.mu.Unlock()
	if err := s.persist(); err != nil {
		scLock(&s.mu, func() { s.scRestoreProfileLocked(nodeID, prevP, hadP, prevSnap) })
		return res, true, err
	}
	return res, true, nil
}
func (s *Store) HasPendingAgentConfigRefresh(id string) bool {
	return scTrim(id) != "" && scRLock(&s.mu, func() bool { return scHas(s.configRefresh, scTrim(id)) })
}
func (s *Store) markAgentConfigRefreshLocked(id string) {
	scWhen(scTrim(id) != "", func() { scPut(&s.configRefresh, scTrim(id), struct{}{}) })
}
func (s *Store) DeliverAgentConfig(nodeID string, remoteUpdateCapable bool) (AgentConfig, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, leaseUpdated := s.buildAgentConfigAtLocked(nodeID, time.Now(), remoteUpdateCapable), false
	if cfg.Update != nil && s.profiles[nodeID] != nil {
		s.profiles[nodeID].AgentUpdateLeaseUntil, leaseUpdated = time.Now().Add(2*time.Minute).Unix(), true
	}
	delete(s.configRefresh, nodeID)
	return cfg, leaseUpdated
}
func (s *Store) buildAgentConfigAtLocked(nodeID string, now time.Time, remoteUpdateCapable bool) AgentConfig {
	p := s.profiles[nodeID]
	if p == nil {
		return AgentConfig{TestIntervalSec: defaultTestIntervalSec, DiskCheckIntervalSec: defaultDiskCheckIntervalSec}
	}
	g, _ := primaryGroupTagsFromSelections(p.Groups)
	var upd *AgentUpdateInstruction
	if node, ok := s.nodes[nodeID]; remoteUpdateCapable && ok && resolveAgentUpdateSupported(node.Stats) && p.AgentUpdate != nil && !isAgentUpdateTerminalState(p.AgentUpdateState) && p.AgentUpdateLeaseUntil <= now.Unix() {
		upd = scClonePtr(p.AgentUpdate)
	}
	return AgentConfig{p.Alias, cmp.Or(g, scTrim(p.Group)), scTrim(p.AgentAuthToken), p.TestIntervalSec, normalizeDiskCheckIntervalSec(p.DiskCheckIntervalSec), slices.Clone(s.resolveTestsLocked(nodeID, p)), upd}
}
func (s *Store) reconcileAgentConfigRefreshLocked(previous map[string]AgentConfig, now time.Time) {
	eq := func(a, b AgentConfig) bool {
		return a.Alias == b.Alias && a.Group == b.Group && a.AgentToken == b.AgentToken && a.TestIntervalSec == b.TestIntervalSec && a.DiskCheckIntervalSec == b.DiskCheckIntervalSec &&
			slices.Equal(a.Tests, b.Tests) && ((a.Update == nil && b.Update == nil) || (a.Update != nil && b.Update != nil && *a.Update == *b.Update))
	}
	for id, prev := range previous {
		if !scHas(s.profiles, id) {
			delete(s.configRefresh, id)
		} else if !eq(prev, s.buildAgentConfigAtLocked(id, now, false)) {
			s.markAgentConfigRefreshLocked(id)
		}
	}
	defCfg := AgentConfig{TestIntervalSec: defaultTestIntervalSec, DiskCheckIntervalSec: defaultDiskCheckIntervalSec, Tests: []metrics.NetworkTestConfig{}}
	for id, p := range s.profiles {
		if id = scTrim(id); id == "" || p == nil {
			delete(s.configRefresh, id)
		} else if !scHas(previous, id) && !eq(defCfg, s.buildAgentConfigAtLocked(id, now, false)) {
			s.markAgentConfigRefreshLocked(id)
		}
	}
	maps.DeleteFunc(s.configRefresh, func(id string, _ struct{}) bool { return s.profiles[id] == nil })
}
func (s *Store) snapshotPersistedLocked() PersistedData {
	snap := PersistedData{
		Settings: cloneSettings(s.settings), Profiles: cloneProfiles(s.profiles),
		Nodes: scCloneMapNonNil(s.nodes, scCloneNodeState), OfflineSessions: scCloneMapNonNil(s.offlineSessions, nil),
		Alerted: scCloneMapNonNil(s.alerted, func(a AlertedState) AlertedState {
			a.Delivered = scCloneMap(a.Delivered)
			return a
		}),
		AlertStates: scCloneMapNonNil(s.alertStates, func(r RuleAlertState) RuleAlertState {
			r.Delivered, r.SentLeadDays = scCloneMap(r.Delivered), slices.Clone(r.SentLeadDays)
			r.ViolatedRatio, r.RecoveryValue, r.RecoveryDurationSec = scClonePtr(r.ViolatedRatio), scClonePtr(r.RecoveryValue), scClonePtr(r.RecoveryDurationSec)
			return r
		}),
	}
	if s.pendingClearNodes {
		snap.Profiles, snap.Nodes, snap.OfflineSessions, snap.Alerted, snap.AlertStates, snap.PendingHistoryClear = map[string]*NodeProfile{}, map[string]NodeState{}, map[string]OfflineSessionState{}, map[string]AlertedState{}, map[string]RuleAlertState{}, true
		return snap
	}
	for id := range s.pendingNodeDeletes {
		if id = scTrim(id); id != "" {
			delete(snap.Profiles, id)
			delete(snap.Nodes, id)
			delete(snap.OfflineSessions, id)
			delete(snap.Alerted, id)
			deleteRuleAlertStatesForNode(snap.AlertStates, id)
			snap.PendingHistoryDeletes = append(snap.PendingHistoryDeletes, id)
		}
	}
	sort.Strings(snap.PendingHistoryDeletes)
	return snap
}
func (s *Store) persist() error {
	if s.dataPath == "" {
		return nil
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	return s.persistLocked()
}
func (s *Store) persistLocked() error {
	s.mu.RLock()
	snap, gen := s.snapshotPersistedLocked(), s.persistDirtyGen
	s.mu.RUnlock()
	return s.writePersistedSnapshotLocked(snap, gen)
}
func (s *Store) persistLogged() { scLogErr("%v", s.persist()) }
func (s *Store) schedulePeriodicPersist() {
	if s == nil || s.dataPath == "" {
		return
	}
	s.periodicPersistMu.Lock()
	if s.periodicPersistClosed {
		s.periodicPersistMu.Unlock()
		return
	}
	if s.periodicPersistCh == nil {
		ch, stop, done := make(chan struct{}, 1), make(chan struct{}), make(chan struct{})
		s.periodicPersistCh, s.periodicPersistStop, s.periodicPersistDone = ch, stop, done
		go s.runPeriodicPersistWorker(ch, stop, done)
	}
	ch := s.periodicPersistCh
	s.periodicPersistMu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
}
func (s *Store) runPeriodicPersistWorker(ch, stop, done chan struct{}) {
	defer close(done)
	for {
		select {
		case <-stop:
			return
		case <-ch:
			select {
			case <-stop:
				return
			default:
			}
			scRecover("周期持久化", s.runPeriodicPersistOnce)
		}
	}
}
func (s *Store) runPeriodicPersistOnce() {
	if s.dataPath == "" {
		return
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	var data PersistedData
	var gen uint64
	due := scRLock(&s.mu, func() bool {
		if !s.shouldPersistLocked(time.Now()) {
			return false
		}
		data, gen = s.snapshotPersistedLocked(), s.persistDirtyGen
		return true
	})
	scWhen(due, func() { scLogErr("%v", s.writePersistedSnapshotLocked(data, gen)) })
}
func (s *Store) stopPeriodicPersistWorker() {
	s.periodicPersistMu.Lock()
	s.periodicPersistClosed = true
	stop, done := s.periodicPersistStop, s.periodicPersistDone
	s.periodicPersistStop = nil
	s.periodicPersistMu.Unlock()
	if stop != nil {
		close(stop)
	}
	if done != nil {
		<-done
	}
}
func (s *Store) Close() error { return s.close(false) }
func (s *Store) close(forcePersist bool) error {
	if s == nil {
		return nil
	}
	s.stopPeriodicPersistWorker()
	if s.dataPath == "" {
		return nil
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	dirty := forcePersist || s.persistPending || scRLock(&s.mu, func() bool {
		return s.persistDirtyGen > s.persistedGen
	})
	if !dirty {
		return nil
	}
	return s.persistLocked()
}
func (s *Store) writePersistedSnapshotLocked(data PersistedData, gen uint64) error {
	save := savePersistedData
	if s.persistSaveHook != nil {
		save = s.persistSaveHook
	}
	if err := save(s.dataPath, data); err != nil {
		s.persistPending = true
		return fmt.Errorf("%w: %v", errPersistFailed, wrapDataPathError("持久化失败", s.dataPath, err))
	}
	s.persistPending = false
	scLock(&s.mu, func() {
		s.lastPersist = time.Now()
		if gen > s.persistedGen {
			s.persistedGen = gen
		}
	})
	return nil
}
func (s *Store) shouldPersistLocked(now time.Time) bool {
	return s.persistInterval > 0 && (s.lastPersist.IsZero() || now.Sub(s.lastPersist) >= s.persistInterval)
}
func (s *Store) applyAutoRenewLocked(p *NodeProfile, now time.Time) bool {
	if p == nil || !p.AutoRenew || p.ExpireAt <= 0 || p.RenewIntervalSec <= 0 || now.Unix() < p.ExpireAt {
		return false
	}
	nowU := now.Unix()
	if months := map[int64]int{30 * 86400: 1, 90 * 86400: 3, 180 * 86400: 6, 365 * 86400: 12}[p.RenewIntervalSec]; months > 0 {
		addM := func(b time.Time, m int) time.Time {
			tot := b.Year()*12 + int(b.Month()) - 1 + m
			y, mi := tot/12, tot%12
			scWhen(mi < 0, func() { mi, y = mi+12, y-1 })
			mo := time.Month(mi + 1)
			return time.Date(y, mo, min(b.Day(), daysInMonth(y, mo)), b.Hour(), b.Minute(), b.Second(), b.Nanosecond(), b.Location())
		}
		anchor := time.Unix(p.ExpireAt, 0).In(now.Location())
		step := max(scIf(now.Year()-anchor.Year() > 1, ((now.Year()-anchor.Year()-1)*12)/months, 1), 1)
		next := addM(anchor, step*months)
		for next.Unix() <= nowU {
			step++
			next = addM(anchor, step*months)
		}
		p.ExpireAt = next.Unix()
		return true
	}
	p.ExpireAt += ((nowU-p.ExpireAt)/p.RenewIntervalSec + 1) * p.RenewIntervalSec
	return true
}
func (s *Store) resolveTestsLocked(nodeID string, p *NodeProfile) []metrics.NetworkTestConfig {
	cat, res, done := catalogItemsByID(s.settings.TestCatalog), make([]metrics.NetworkTestConfig, 0, len(p.TestSelections)), make(map[string]struct{}, len(p.TestSelections))
	add := func(it TestCatalogItem, selInt int) bool {
		iv := cmp.Or(selInt, it.IntervalSec)
		scWhen(iv == 0 && strings.ToLower(it.Type) == "tcp", func() { iv = scIf(p.TestIntervalSec > 0, p.TestIntervalSec, defaultTestIntervalSec) })
		res = append(res, metrics.NetworkTestConfig{Name: it.Name, Type: it.Type, Host: it.Host, Port: it.Port, IntervalSec: iv})
		return len(res) >= maxNetworkTestsPerNode
	}
	for _, sel := range p.TestSelections {
		if it, ok := cat[sel.TestID]; sel.TestID != "" && ok {
			done[sel.TestID] = struct{}{}
			if add(it, sel.IntervalSec) {
				return res
			}
		}
	}
	for _, it := range s.settings.TestCatalog {
		if !scHas(done, it.ID) && it.Scope != nil && ruleScopeMatches(*it.Scope, nodeID, p) && add(it, 0) {
			break
		}
	}
	return scIf(len(res) == 0, nil, res)
}
func normalizeTestSelections(catalog []TestCatalogItem, sels []TestSelection) []TestSelection {
	if len(sels) == 0 {
		return nil
	}
	valid, seen, out := catalogItemsByID(catalog), map[string]struct{}{}, make([]TestSelection, 0, len(sels))
	for _, sel := range sels {
		if id := scTrim(sel.TestID); scHas(valid, id) && scOnce(seen, id) {
			if out = append(out, TestSelection{id, max(sel.IntervalSec, 0)}); len(out) >= maxNetworkTestsPerNode {
				break
			}
		}
	}
	return out
}
func catalogItemsByID(items []TestCatalogItem) map[string]TestCatalogItem {
	return scIndexStr(items, func(it TestCatalogItem) string { return it.ID })
}
func alertScopesValueEqual(a, b *AlertScope) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && a.Mode == b.Mode && slices.Equal(a.Nodes, b.Nodes) && slices.Equal(a.Groups, b.Groups) && slices.Equal(a.Exclude, b.Exclude))
}
func (s *Store) scMarkCatalogRefreshLocked(previous, next []TestCatalogItem) {
	if len(s.profiles) == 0 {
		return
	}
	prevByID, nextByID := catalogItemsByID(previous), catalogItemsByID(next)
	scopeChanged := slices.ContainsFunc(next, func(it TestCatalogItem) bool {
		prev, ok := prevByID[it.ID]
		return (!ok && it.Scope != nil) || (ok && !alertScopesValueEqual(prev.Scope, it.Scope))
	}) || slices.ContainsFunc(previous, func(it TestCatalogItem) bool {
		return !scHas(nextByID, it.ID) && it.Scope != nil
	})
	for id, p := range s.profiles {
		if scopeChanged || (p != nil && slices.ContainsFunc(p.TestSelections, func(sel TestSelection) bool {
			tid := scTrim(sel.TestID)
			a, okA := prevByID[tid]
			b, okB := nextByID[tid]
			return tid != "" && (!okA || !okB || a.ID != b.ID || a.Name != b.Name || a.Type != b.Type || a.Host != b.Host || a.Port != b.Port || a.IntervalSec != b.IntervalSec || !alertScopesValueEqual(a.Scope, b.Scope))
		})) {
			s.markAgentConfigRefreshLocked(id)
		}
	}
}
func parseGroupMoves(moves []GroupMove) ([]scGroupMoveRule, map[string]string) {
	var gRules []scGroupMoveRule
	tRules := make(map[string]string, len(moves))
	for _, m := range moves {
		fg, ft := parseGroupSelection(m.From)
		tg, tt := parseGroupSelection(m.To)
		if fg == "" || tg == "" || (fg == tg && ft == tt) {
			continue
		}
		if ft == "" {
			gRules = append(gRules, scGroupMoveRule{fg, tg, tt})
		} else {
			tRules[fg+"\x00"+ft] = canonicalGroupSelection(tg, tt)
		}
	}
	return gRules, tRules
}
func mapGroupSelections(sels []string, gRules []scGroupMoveRule, tRules map[string]string) ([]string, bool) {
	if len(sels) == 0 {
		return sels, false
	}
	out, seen, changed := make([]string, 0, len(sels)), map[string]struct{}{}, false
	for _, sel := range sels {
		next := sel
		if g, t := parseGroupSelection(sel); g != "" {
			scWhen(t != "", func() { next = cmp.Or(tRules[g+"\x00"+t], next) })
			if next == sel {
				if i := slices.IndexFunc(gRules, func(r scGroupMoveRule) bool { return g == r.fromGroup }); i >= 0 {
					next = canonicalGroupSelection(gRules[i].toGroup, cmp.Or(t, gRules[i].toTag))
				}
			}
		}
		if !scOnce(seen, next) {
			changed = true
			continue
		}
		changed = changed || next != sel
		out = append(out, next)
	}
	return out, changed
}
func generateToken(secret, subject, tokenSalt string) (string, int64, error) {
	if scTrim(secret) == "" || scTrim(subject) == "" || scTrim(tokenSalt) == "" {
		return "", 0, errors.New("invalid token parameters")
	}
	exp := time.Now().Add(12 * time.Hour)
	str, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{Subject: subject, ID: tokenSalt, IssuedAt: jwt.NewNumericDate(time.Now()), ExpiresAt: jwt.NewNumericDate(exp)}).SignedString([]byte(secret))
	return str, exp.Unix(), err
}
func requireAdminJWT(store *Store, secret string, trusted bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if validateAdminJWT(store, secret, r) != nil {
			scWriteErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if r != nil && extractExplicitToken(r) == "" && extractToken(r) != "" && !slices.Contains([]string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace}, r.Method) && !isSameOriginStrict(r, trusted) {
			scWriteErr(w, http.StatusForbidden, "cross-origin admin request rejected")
			return
		}
		next(w, r)
	}
}
func validateAdminJWT(store *Store, secret string, r *http.Request) error {
	return scSecond(validateAdminJWTClaims(store, secret, r))
}
func validateAdminJWTClaims(store *Store, secret string, r *http.Request) (*jwt.RegisteredClaims, error) {
	if scTrim(secret) == "" {
		return nil, errors.New("jwt secret not configured")
	}
	tok := extractToken(r)
	if tok == "" {
		return nil, errors.New("token required")
	}
	claims := &jwt.RegisteredClaims{}
	parsed, err := jwt.ParseWithClaims(tok, claims, func(t *jwt.Token) (any, error) {
		_, ok := t.Method.(*jwt.SigningMethodHMAC)
		return scIf[any](ok, []byte(secret), nil), scErrIf(!ok, "unexpected signing method")
	}, jwt.WithExpirationRequired())
	if err != nil {
		return nil, err
	}
	if store == nil {
		return nil, errors.New("store unavailable")
	}
	creds := store.Credentials()
	if err = cmp.Or(scErrIf(parsed == nil || !parsed.Valid, "token invalid"), scErrIf(scTrim(creds.AdminUser) == "" || claims.Subject != creds.AdminUser, "token subject mismatch"), scErrIf(scTrim(creds.TokenSalt) == "" || claims.ID != creds.TokenSalt, "token revoked")); err != nil {
		return nil, err
	}
	return claims, nil
}
func extractExplicitToken(r *http.Request) string {
	h, tok, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	return scIf(ok && strings.EqualFold(h, "Bearer"), tok, "")
}
func extractToken(r *http.Request) string {
	if tok := extractExplicitToken(r); tok != "" {
		return tok
	}
	if r != nil {
		if c, err := r.Cookie(adminSessionCookieName); err == nil {
			return scTrim(c.Value)
		}
	}
	return ""
}
func validateWebhookURL(raw string) error             { return validateWebhookURLPolicy(raw, false) }
func validateWebhookURLAllowPrivate(raw string) error { return validateWebhookURLPolicy(raw, true) }
func validateWebhookURLPolicy(raw string, allowPrivate bool) error {
	if scTrim(raw) == "" {
		return errors.New("webhook 不能为空")
	}
	if err := validateHTTPCallbackURLPolicy(raw, allowPrivate); err != nil {
		var pt *privateTargetError
		if errors.As(err, &pt) {
			return pt
		}
		return errors.New(scIf(errors.Is(err, errCallbackURLScheme), "webhook 协议无效", "webhook 无效"))
	}
	return nil
}
func validateAgentEndpoint(raw string) error {
	err := validateHTTPBaseURL(raw)
	return scWhenE(err != nil, func() error {
		return errors.New(scIf(errors.Is(err, errHTTPBaseURLScheme), "agent endpoint 需为 http 或 https", "agent endpoint 无效"))
	})
}
func safeSiteIconURL(raw string) string { return scFirst(normalizePublicImageURL(raw, "site_icon")) }
func normalizePublicImageURL(raw, field string) (string, error) {
	v := scTrim(raw)
	if v == "" {
		return "", nil
	}
	p, err := url.Parse(v)
	if err = cmp.Or(
		scWhenE(strings.HasPrefix(v, "//"), func() error { return fmt.Errorf("%s 不能使用协议相对 URL", field) }),
		scWhenE(strings.ContainsAny(v, "\\\x00\r\n\t") || err != nil, func() error { return fmt.Errorf("%s 无效", field) }),
	); err != nil {
		return "", err
	}
	if err = cmp.Or(
		scWhenE(p.Scheme != "" && p.Scheme != "http" && p.Scheme != "https", func() error { return fmt.Errorf("%s 需为 http/https 或相对路径", field) }),
		scWhenE(p.User != nil || p.Fragment != "" || (p.Scheme != "" && (p.Host == "" || p.Hostname() == "" || strings.Contains(p.Hostname(), "%") || isAmbiguousIPv4LiteralHost(p.Hostname()))) || (p.Scheme == "" && p.Host != ""), func() error { return fmt.Errorf("%s 无效", field) }),
		scWhenE(slices.ContainsFunc(strings.Split(scTrim(p.EscapedPath()), "/"), func(seg string) bool {
			dec, ok := scUnescapePath(seg, 3, nil)
			return ok && dec == ".."
		}), func() error { return fmt.Errorf("%s 不能包含路径穿越", field) }),
	); err != nil {
		return "", err
	}
	return v, nil
}
func normalizeLocale(raw string) string {
	return scIf(slices.Contains([]string{"en", "en-us", "en_us"}, scLow(raw)), "en-US", defaultLocale)
}
func validateHTTPBaseURL(raw string) error {
	v := scTrim(raw)
	if v == "" {
		return nil
	}
	p, err := url.Parse(v)
	if err != nil || p.Host == "" || p.Hostname() == "" {
		return errors.New("http base url invalid")
	}
	return cmp.Or(
		scIf(p.Scheme != "https" && p.Scheme != "http", errHTTPBaseURLScheme, nil),
		scErrIf(strings.Contains(p.Hostname(), "%") || isAmbiguousIPv4LiteralHost(p.Hostname()) || p.User != nil || p.RawQuery != "" || p.Fragment != "", "http base url invalid"),
	)
}
func (e *privateTargetError) Error() string {
	if e == nil {
		return "callback private target rejected"
	}
	if e.IP != nil {
		return scIf(e.Host != "" && e.Host != e.IP.String(), fmt.Sprintf("callback private ip rejected: %s (%s)", e.Host, e.IP), fmt.Sprintf("callback private ip rejected: %s", e.IP))
	}
	return fmt.Sprintf("callback private host rejected: %s", e.Host)
}
func (e *privateTargetError) target() string {
	if e == nil {
		return "未知地址"
	}
	if e.IP != nil {
		return scIf(e.Host != "" && e.Host != e.IP.String(), fmt.Sprintf("%s（%s）", e.Host, e.IP), e.IP.String())
	}
	return e.Host
}
func noRedirectHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func restrictedCallbackDialContext(resolver callbackResolver, dialContext callbackDialContext) callbackDialContext {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || scTrim(host) == "" || scTrim(port) == "" {
			return nil, errors.New("callback address invalid")
		}
		if host = canonicalCallbackHost(host); host == "" || strings.Contains(host, "%") || isAmbiguousIPv4LiteralHost(host) {
			return nil, errors.New("callback host invalid")
		}
		ips, err := resolver.LookupIPAddr(ctx, host)
		if err = cmp.Or(scWhenE(err != nil, func() error { return fmt.Errorf("callback host resolve failed: %w", err) }), scErrIf(len(ips) == 0, "callback host has no resolved ip")); err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if err = cmp.Or(scErrIf(ip.IP == nil, "callback host resolved empty ip"), scWhenE(ip.IP != nil && isPrivateCallbackIP(ip.IP), func() error { return &privateTargetError{host, ip.IP} })); err != nil {
				return nil, err
			}
		}
		var firstErr error
		for _, ip := range ips {
			if conn, err := dialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port)); err == nil {
				return conn, nil
			} else {
				firstErr = cmp.Or(firstErr, err)
			}
		}
		return nil, cmp.Or(firstErr, errors.New("callback host has no resolved ip"))
	}
}
func validateHTTPCallbackURLPolicy(raw string, allowPrivate bool) error {
	p, err := url.Parse(scTrim(raw))
	if err = cmp.Or(scErrIf(err != nil || p.Host == "" || p.User != nil, "callback url invalid"), scIf(err == nil && p.Scheme != "https" && p.Scheme != "http", errCallbackURLScheme, nil)); err != nil {
		return err
	}
	host := canonicalCallbackHost(p.Hostname())
	if host == "" || strings.Contains(host, "%") || isAmbiguousIPv4LiteralHost(host) {
		return errors.New("callback host invalid")
	}
	if !allowPrivate {
		if ip := net.ParseIP(host); host == "localhost" || strings.HasSuffix(host, ".localhost") || (ip != nil && isPrivateCallbackIP(ip)) {
			return &privateTargetError{host, ip}
		}
	}
	return nil
}
func canonicalCallbackHost(raw string) string {
	return strings.TrimRight(strings.Trim(strings.ToLower(raw), "[]"), ".")
}
func isPrivateCallbackIP(ip net.IP) bool { return !netguard.IsAllowedPublicIP(ip) }
func writeJSON(w http.ResponseWriter, status int, payload any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(payload); err != nil {
		log.Printf("序列化 JSON 响应失败: %v", err)
		scWriteRawJSON(w, http.StatusInternalServerError, []byte("{\"error\":\"encode failed\"}\n"))
		return
	}
	scWriteRawJSON(w, status, buf.Bytes())
}
func adminNodeIDFromPath(w http.ResponseWriter, raw string) (string, bool) {
	id, err := url.PathUnescape(raw)
	scWhen(err == nil, func() { id, err = history.NormalizeNodeID(id) })
	if err != nil || id == "" {
		scWriteErr(w, http.StatusBadRequest, scIf(err != nil, "invalid node id", "node id required"))
		return "", false
	}
	return id, true
}
func handleReleaseUpdateGate(w http.ResponseWriter, info updater.ReleaseInfo) bool {
	if v := scTrim(info.LatestVersion); v == "" || !updater.ValidReleaseVersion(v) {
		scWriteErr(w, http.StatusBadGateway, scIf(v == "", "缺少更新目标版本", fmt.Sprintf("更新目标版本无效: %s", v)))
		return true
	}
	if !info.HasUpdate && updater.VersionCurrentOrNewer(info.CurrentVersion, info.LatestVersion) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "up_to_date", "target_version": info.LatestVersion})
		return true
	}
	return false
}
func resolveAgentPlatform(stats metrics.NodeStats) (string, string) {
	osL := scLow(stats.OS)
	goos := scIf(osL == "", "", scIf(strings.Contains(osL, "windows"), "windows", scIf(strings.Contains(osL, "macos") || strings.Contains(osL, "darwin") || strings.Contains(osL, "os x"), "darwin", scIf(strings.Contains(osL, "freebsd"), "freebsd", "linux"))))
	return goos, scTrim(stats.Arch)
}
func scFinishNodePurge(w http.ResponseWriter, store *Store, hub *Hub, okStatus, errStatus, action string, err error) {
	var partial *historyCleanupError
	switch {
	case err == nil:
		broadcastStoreSnapshot(hub, store)
		writeJSON(w, http.StatusOK, map[string]string{"status": okStatus})
	case errors.As(err, &partial):
		broadcastStoreSnapshot(hub, store)
		writeJSON(w, http.StatusOK, map[string]string{"status": okStatus, "history_error": partial.HistoryError()})
	case errors.Is(err, history.ErrInvalidNodeID):
		scWriteErr(w, http.StatusBadRequest, "invalid node id")
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": errStatus, "error": fmt.Sprintf("%s失败，历史数据清理失败: %v", action, err)})
	}
}
func normalizeRegionCode(value string) (string, bool) {
	key := scLow(value)
	if code, ok := regionAliases[key]; ok {
		return code, true
	}
	up := strings.ToUpper(key)
	ok := len(up) == 2 && up[0] >= 'A' && up[0] <= 'Z' && up[1] >= 'A' && up[1] <= 'Z'
	return scIf(ok, up, ""), ok
}
func cleanAdminProfileText(v string, maxLen int) string {
	v = scTrim(v)
	r := []rune(v)
	return scIf(maxLen > 0 && len(r) > maxLen, string(r[:min(len(r), max(maxLen, 0))]), v)
}
func withPublicCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Content-Type")
		h.Add("Vary", "Origin")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}
func scAcquireSnapBuf(capHint int, isPatch bool) *scSharedBuf {
	idx := scIf(isPatch, 1, 0)
	var b *scSharedBuf
	scLock(&scSnapBufMu, func() {
		if n := len(scSnapBufFree[idx]); n > 0 {
			b, scSnapBufFree[idx][n-1], scSnapBufFree[idx] = scSnapBufFree[idx][n-1], nil, scSnapBufFree[idx][:n-1]
		}
	})
	if b == nil {
		b = &scSharedBuf{}
	}
	if dst, pad := scIf(isPatch, &b.patch, &b.data), scIf(isPatch, capHint/4+256, capHint/16+4096); cap(*dst) < capHint {
		*dst = make([]byte, 0, capHint+pad)
	} else {
		*dst = (*dst)[:0]
	}
	b.refs.Store(1)
	return b
}
func (b *scSharedBuf) retain() *scSharedBuf {
	scWhen(b != nil, func() { b.refs.Add(1) })
	return b
}
func (b *scSharedBuf) release() {
	if b == nil || b.refs.Add(-1) != 0 {
		return
	}
	isPatch := b.base != nil
	b.gzipOnce = sync.Once{}
	if cap(b.gzipData) > 16<<20 {
		b.gzipData = nil
	} else {
		b.gzipData = b.gzipData[:0]
	}
	b.gzipLenHdr = nil
	b.preparedOnce = sync.Once{}
	b.prepared = nil
	if isPatch {
		b.base.release()
		b.base, b.patch = nil, b.patch[:0]
	} else if cap(b.data) > 16<<20 {
		return
	} else {
		b.data = b.data[:0]
	}
	idx := scIf(isPatch, 1, 0)
	scLock(&scSnapBufMu, func() { scAppendIf(len(scSnapBufFree[idx]) < 32, &scSnapBufFree[idx], b) })
}
func (b *scSharedBuf) byteLen() int {
	if b == nil {
		return 0
	}
	if b.base == nil {
		return len(b.data)
	}
	return b.hdrLen + (b.patchOff - b.baseOff) + len(b.patch) + (len(b.base.data) - b.patchEnd)
}
func (b *scSharedBuf) gzipBytes() ([]byte, []string) {
	if b == nil {
		return nil, nil
	}
	b.gzipOnce.Do(func() {
		if b.byteLen() < 1024 {
			b.gzipData, b.gzipLenHdr = b.gzipData[:0], nil
			return
		}
		buf := bytes.NewBuffer(b.gzipData[:0])
		gz := gzipWriterPool.Get().(*gzip.Writer)
		gz.Reset(buf)
		err := b.writeTo(gz)
		closeErr := gz.Close()
		gzipWriterPool.Put(gz)
		if err != nil || closeErr != nil {
			b.gzipData, b.gzipLenHdr = b.gzipData[:0], nil
			return
		}
		b.gzipData = buf.Bytes()
		b.gzipLenHdr = []string{strconv.Itoa(len(b.gzipData))}[:1:1]
	})
	return b.gzipData, b.gzipLenHdr
}
func (b *scSharedBuf) preparedMessage() *websocket.PreparedMessage {
	if b == nil {
		return nil
	}
	b.preparedOnce.Do(func() {
		if b.base == nil {
			b.prepared, _ = websocket.NewPreparedMessage(websocket.TextMessage, b.data)
			return
		}
		tmp := scPatchFlatPool.Get().(*bytes.Buffer)
		tmp.Reset()
		tmp.Grow(b.byteLen())
		_ = b.writeTo(tmp)
		b.prepared, _ = websocket.NewPreparedMessage(websocket.TextMessage, tmp.Bytes())
		tmp.Reset()
		if tmp.Cap() <= 16<<20 {
			scPatchFlatPool.Put(tmp)
		}
	})
	return b.prepared
}
func scWriteSnapshotBuf(w http.ResponseWriter, r *http.Request, buf *scSharedBuf) {
	hdr := w.Header()
	hdr["Content-Type"] = scJSONContentType
	if r != nil && r.Method == http.MethodGet && r.Header.Get("Range") == "" && acceptsGzip(r) {
		if gz, clHdr := buf.gzipBytes(); len(gz) > 0 {
			if v := hdr["Vary"]; len(v) == 0 {
				hdr["Vary"] = scVaryAcceptEncoding
			} else if len(v) != 1 || v[0] != "Accept-Encoding" {
				scEnsureVary(hdr, "Accept-Encoding")
			}
			hdr["Content-Encoding"] = scGzipContentEncoding
			hdr["Content-Length"] = clHdr
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gz)
			return
		}
	}
	if n := buf.byteLen(); n > 0 {
		hdr.Set("Content-Length", strconv.Itoa(n))
	}
	w.WriteHeader(http.StatusOK)
	if r == nil || r.Method != http.MethodHead {
		_ = buf.writeTo(w)
	}
}
func (b *scSharedBuf) writeTo(w io.Writer) error {
	if b == nil {
		return nil
	}
	if b.base == nil {
		return scSecond(w.Write(b.data))
	}
	for _, p := range [4][]byte{b.hdrBuf[:b.hdrLen], b.base.data[b.baseOff:b.patchOff], b.patch, b.base.data[b.patchEnd:]} {
		if len(p) > 0 {
			if _, err := w.Write(p); err != nil {
				return err
			}
		}
	}
	return nil
}
func (c *scSnapshotCache) marshalViewLocked(dst []byte, v *NodeView) []byte {
	scWhen(c.marshalEnc == nil, func() { c.marshalEnc = json.NewEncoder(&c.marshalBuf) })
	c.marshalBuf.Reset()
	_ = c.marshalEnc.Encode(v)
	return append(dst[:0], bytes.TrimSuffix(c.marshalBuf.Bytes(), []byte{'\n'})...)
}
func scComputeCycleWindows(now time.Time) (int64, int64, [32][2]int64) {
	loc := now.Local()
	y, m, d := loc.Date()
	tz := loc.Location()
	ds, dim, pm := time.Date(y, m, d, 0, 0, 0, 0, tz), daysInMonth(y, m), time.Date(y, m-1, 1, 0, 0, 0, 0, tz)
	pdim := daysInMonth(pm.Year(), pm.Month())
	var wins [32][2]int64
	for rd := 1; rd <= 31; rd++ {
		cand := time.Date(y, m, min(rd, dim), 0, 0, 0, 0, tz)
		scWhen(cand.After(loc), func() { cand = time.Date(pm.Year(), pm.Month(), min(rd, pdim), 0, 0, 0, 0, tz) })
		nm := time.Date(cand.Year(), cand.Month()+1, 1, 0, 0, 0, 0, tz)
		wins[rd] = [2]int64{cand.Unix(), time.Date(nm.Year(), nm.Month(), min(rd, daysInMonth(nm.Year(), nm.Month())), 0, 0, 0, 0, tz).Unix()}
	}
	return ds.Unix(), ds.AddDate(0, 0, 1).Unix(), wins
}
func scMix64(x uint64) uint64 {
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}
func scStrHdr(s string) uint64 {
	return uint64(uintptr(unsafe.Pointer(unsafe.StringData(s)))) ^ uint64(len(s))<<48
}
func scHashProfile(id string, p *NodeProfile, tickU int64, tickW, snapW *[32][2]int64, chk, includeUpdatedAt bool) (uint64, uint64, bool) {
	v := scStrHdr(id)
	if p == nil {
		h := scMix64(v)
		return h, h, true
	}
	v ^= maphash.Bytes(scMapHashSeed, unsafe.Slice((*byte)(unsafe.Pointer(p)), unsafe.Offsetof(p.UpdatedAt)))
	scWhen(p.AlertEnabled != nil && *p.AlertEnabled, func() { v ^= 0x517cc1b727220a95 })
	for i, t := range p.Tags {
		v ^= scStrHdr(t) * (0x9e3779b97f4a7c15 + uint64(i))
	}
	for i, g := range p.Groups {
		v ^= scStrHdr(g) * (0xbf58476d1ce4e5b9 + uint64(i))
	}
	for i := range p.TestSelections {
		sel := &p.TestSelections[i]
		v ^= (scStrHdr(sel.TestID) ^ uint64(sel.IntervalSec)) * (0x94d049bb133111eb + uint64(i))
	}
	meta := scMix64(v)
	if includeUpdatedAt {
		v ^= uint64(p.UpdatedAt) * 0x517cc1b727220a95
	}
	rd := normalizeTrafficResetDay(p.TrafficResetDay)
	cs, ncs := snapW[rd][0], snapW[rd][1]
	needRec := chk && ((p.AutoRenew && p.ExpireAt > 0 && p.RenewIntervalSec > 0 && tickU >= p.ExpireAt) ||
		(p.AgentUpdate != nil && !isAgentUpdateTerminalState(p.AgentUpdateState) && p.AgentUpdate.RequestedAt > 0 &&
			tickU-p.AgentUpdate.RequestedAt >= int64(agentUpdateDispatchTimeout/time.Second) && !(p.AgentUpdateReportedAt > 0 && tickU-p.AgentUpdateReportedAt < 600)))
	if tc := p.TrafficCounter; tc != nil {
		v ^= uint64(tc.CycleStart)*0x9e3779b97f4a7c15 ^ tc.AccSent*0xbf58476d1ce4e5b9 ^ tc.AccRecv*0x94d049bb133111eb
		if tc.CycleStart > 0 {
			v ^= uint64(cs)*0x517cc1b727220a95 ^ scIf(tc.CycleStart < cs || tc.CycleStart >= ncs, uint64(0xa5a5a5a5a5a5a5a5), 0)
			needRec = needRec || (chk && (tc.CycleStart < tickW[rd][0] || tc.CycleStart >= tickW[rd][1]))
		} else if p.TrafficLimitBytes > 0 {
			v ^= uint64(cs) * 0x517cc1b727220a95
		}
	} else if p.TrafficLimitBytes > 0 {
		v ^= uint64(cs) * 0x517cc1b727220a95
	}
	return scMix64(v), meta, needRec
}
func scHashSettings(h *maphash.Hash, st *Settings) (sfp, sh, gh uint64) {
	h.Reset()
	var b [8]byte
	ws := func(ss ...string) {
		for _, s := range ss {
			_, _ = h.WriteString(s)
			_ = h.WriteByte(0)
		}
	}
	wu := func(v uint64) {
		binary.LittleEndian.PutUint64(b[:], v)
		_, _ = h.Write(b[:])
	}
	var wt func([]GroupNode)
	wt = func(ns []GroupNode) {
		wu(uint64(len(ns)))
		for i := range ns {
			ws(ns[i].Name)
			wt(ns[i].Children)
		}
	}
	wu(uint64(len(st.Groups)))
	ws(st.Groups...)
	wt(st.GroupTree)
	gh = h.Sum64()
	for i := range st.TestCatalog {
		if it := &st.TestCatalog[i]; it.Scope != nil {
			ws(it.ID, it.Scope.Mode)
			wu(uint64(len(it.Scope.Nodes)) | uint64(len(it.Scope.Groups))<<16 | uint64(len(it.Scope.Exclude))<<32)
			ws(it.Scope.Nodes...)
			ws(it.Scope.Groups...)
			ws(it.Scope.Exclude...)
		}
	}
	sh = h.Sum64()
	ws(st.SiteTitle, st.SiteIcon, st.SiteBackgroundImage, st.HomeTitle, st.HomeSubtitle, st.Locale)
	_ = h.WriteByte(scIf(st.RegionGroupDisabled, byte(1), 0))
	return h.Sum64(), sh, gh
}
func (c *scSnapshotCache) assemblePayloadLocked(nowUnix int64, admin bool) *scSharedBuf {
	const prefix, mid = `{"type":"snapshot","generated_at":`, `,"nodes":[`
	v := scIf(admin, 1, 0)
	if e, base := c.basePatched[v], c.basePayload[v]; e != nil && base != nil && (admin || e.publicVisible) && e.nlen[v] > 0 {
		if o, end, frag := e.off[v], e.off[v]+e.nlen[v], e.raw[v]; o >= c.nodesOff[v] && end <= len(base.data) {
			b := scAcquireSnapBuf(len(frag), true)
			b.hdrLen = len(append(strconv.AppendInt(append(b.hdrBuf[:0], prefix...), nowUnix, 10), mid...))
			b.base, b.baseOff, b.patchOff, b.patchEnd, b.patch = base.retain(), c.nodesOff[v], o, end, append(b.patch[:0], frag...)
			return b
		}
	}
	shared := scAcquireSnapBuf(len(prefix)+20+len(mid)+c.nodesBytes[v]+1+len(c.settingsSuffix), false)
	buf := append(strconv.AppendInt(append(shared.data, prefix...), nowUnix, 10), mid...)
	c.nodesOff[v] = len(buf)
	written := 0
	for _, e := range c.sorted {
		if !admin && !e.publicVisible {
			e.off[0], e.nlen[0] = 0, 0
			continue
		}
		if frag := e.raw[v]; len(frag) > 0 {
			scAppendIf(written > 0, &buf, ',')
			e.off[v], e.nlen[v], buf, written = len(buf), len(frag), append(buf, frag...), written+1
		}
	}
	shared.data = append(append(buf, ']'), c.settingsSuffix...)
	c.basePayload[v].release()
	c.basePayload[v], c.basePatched[v] = shared.retain(), nil
	return shared
}
func (s *Store) scRebuildCacheLocked(c *scSnapshotCache, now time.Time, fp scFleetFP, scopeHash, groupHash uint64, wins *[32][2]int64) {
	scWhen(c.nodes == nil, func() { c.nodes = make(map[string]*scNodeCacheEntry, len(s.nodes)+len(s.profiles)) })
	if !c.valid || c.groupHash != groupHash {
		c.groupNames, c.tagKeys, c.treeMode = groupSelectionSets(s.settings)
		c.groupHash = groupHash
	}
	settingsChanged := !c.valid || c.settingsFP != fp.settingsFP
	scWhen(settingsChanged, func() {
		base, _ := json.Marshal(Snapshot{Type: "snapshot", Nodes: []NodeView{}, Groups: s.settingsGroupsLocked(), GroupTree: s.settings.GroupTree, Settings: s.publicSettingsLocked()})
		_, after, ok := bytes.Cut(base, []byte(`"nodes":[]`))
		c.settingsSuffix = scIf(ok, after, []byte("}"))
		c.settingsSuffixHash, c.settingsFP = maphash.Bytes(scMapHashSeed, c.settingsSuffix), fp.settingsFP
	})
	c.scopeHash, c.g = scopeHash, c.g+1
	gen, orderDirty, allProf, active, dirtyCnt, dirty, oldHash, oldLen := c.g, !c.valid, true, 0, 0, (*scNodeCacheEntry)(nil), [2]uint64{}, [2]int{}
	profUnch := c.valid && c.fleetFP.profileCount == fp.profileCount && c.fleetFP.profXOR == fp.profXOR && c.fleetFP.profAdd == fp.profAdd
	fastProf := profUnch && c.allNodesHaveProfile
	commit := func(e *scNodeCacheEntry, id string, hasNode bool, nh, ph, pmh uint64, p *NodeProfile, v NodeView, pubVis, profReuse bool) {
		if e == nil {
			e = &scNodeCacheEntry{nodeID: id}
			c.nodes[id], orderDirty = e, true
		} else {
			scWhen(dirtyCnt == 0, func() { oldHash, oldLen = e.rawHash, [2]int{len(e.raw[0]), len(e.raw[1])} })
			orderDirty = orderDirty || e.group != v.Group || e.alias != v.Alias || e.hasNode != hasNode || (hasNode && e.publicVisible != pubVis)
		}
		if pubVis {
			c.tmpPubView = scPublicNodeView(v, true)
			e.raw[0] = c.marshalViewLocked(e.raw[0], &c.tmpPubView)
			e.rawHash[0] = maphash.Bytes(scMapHashSeed, e.raw[0])
		} else {
			e.raw[0], e.rawHash[0] = e.raw[0][:0], 0
		}
		scWhen(p != nil, func() { v.TrafficUsedBytes, v.TrafficCycleStart = effectiveTrafficView(p, now) })
		if profReuse && e.scopeHash == scopeHash {
			v.ScopedTestIDs = e.scopedTestIDs
		} else {
			s.applyAdminScopedTestsView(&v, id, p)
			e.scopedTestIDs = v.ScopedTestIDs
		}
		c.tmpView = v
		e.raw[1] = c.marshalViewLocked(e.raw[1], &c.tmpView)
		e.rawHash[1] = maphash.Bytes(scMapHashSeed, e.raw[1])
		scWhen(e.alias != v.Alias || (len(e.sortKey) == 0 && v.Alias != ""), func() { e.sortKey = scNatKey(v.Alias) })
		e.hasNode, e.nodeHash, e.profileHash, e.profileMetaHash, e.scopeHash, e.groupHash = hasNode, nh, ph, pmh, scopeHash, groupHash
		e.group, e.tags, e.groups, e.alias, e.publicVisible, e.seenGen = v.Group, v.Tags, v.Groups, v.Alias, pubVis, gen
		dirtyCnt, dirty, active = dirtyCnt+1, e, active+1
	}
	for i := range c.scanNodes {
		sc := &c.scanNodes[i]
		id, e := sc.id, c.nodes[sc.id]
		if e != nil && e.seenGen == gen {
			continue
		}
		p, ph, pmh := (*NodeProfile)(nil), uint64(0), uint64(0)
		if !(fastProf && e != nil && e.hasNode) {
			p = s.profiles[id]
			allProf = allProf && p != nil
		}
		if profUnch && e != nil && e.hasNode {
			ph, pmh = e.profileHash, e.profileMetaHash
		} else {
			ph, pmh, _ = scHashProfile(id, p, 0, wins, wins, false, false)
		}
		if e != nil && e.hasNode && e.nodeHash == sc.nh && e.profileHash == ph && e.scopeHash == scopeHash && e.groupHash == groupHash {
			e.seenGen, active = gen, active+1
			continue
		}
		if p == nil && fastProf {
			p = s.profiles[id]
			allProf = allProf && p != nil
		}
		node, profReuse, np := s.nodes[id], e != nil && e.hasNode && e.profileMetaHash == pmh, p
		scWhen(np == nil, func() { np = scDefaultProfile() })
		grp, tags, groups := "", []string(nil), []string(nil)
		if profReuse {
			grp, tags, groups = e.group, e.tags, e.groups
		} else if groups, grp, tags = np.Groups, np.Group, np.Tags; len(groups) > 0 {
			if g, t, ok := primaryGroupTagsFromNormalizedSelections(groups); ok {
				grp, tags = g, t
			} else {
				groups = normalizeGroupSelections(groups)
				grp, tags = resolveProfileGroupTagsSelections(np, groups)
			}
		} else if grp != "" || len(tags) > 0 {
			grp, tags = resolveProfileGroupTagsSelections(np, nil)
		}
		view := scAssembleNodeView(node.Stats, node.LastSeen.Unix(), node.FirstSeen.Unix(), scIf(sc.offline, nodeStatusOffline, nodeStatusOnline), np, np.Alias, grp, tags, groups, now, false, true)
		pubVis := e != nil && profReuse && e.groupHash == groupHash && e.publicVisible
		scWhen(!(profReuse && e.groupHash == groupHash), func() {
			pubVis = nodePublicVisibleSetsLocked(c.groupNames, c.tagKeys, c.treeMode, view.HiddenFromDisplay, view.HiddenFromCR, view.HiddenFromAll, view.Groups)
		})
		commit(e, id, true, sc.nh, ph, pmh, p, view, pubVis, profReuse)
	}
	if len(s.profiles) > len(s.nodes) || !allProf {
		for id, p := range s.profiles {
			tr := scTrim(id)
			e := c.nodes[tr]
			if p == nil || tr == "" || scHas(s.nodes, id) || scHas(s.nodes, tr) || (e != nil && e.seenGen == gen) {
				continue
			}
			ph, pmh, _ := scHashProfile(tr, p, 0, wins, wins, false, true)
			if e != nil && !e.hasNode && e.profileHash == ph && e.scopeHash == scopeHash && e.groupHash == groupHash {
				e.seenGen, active = gen, active+1
				continue
			}
			if view, ok := profileOnlyNodeView(tr, p); ok {
				commit(e, tr, false, 0, ph, pmh, p, view, false, false)
			}
		}
	}
	scWhen(len(c.nodes) != active, func() {
		maps.DeleteFunc(c.nodes, func(_ string, e *scNodeCacheEntry) bool { return e.seenGen != gen })
		orderDirty = true
	})
	if c.valid && !orderDirty && !settingsChanged && dirtyCnt == 1 {
		for v := range 2 {
			if v == 0 && !dirty.publicVisible {
				continue
			}
			if newH := c.contentHash[v] ^ oldHash[v]*dirty.posMix[v] ^ dirty.rawHash[v]*dirty.posMix[v]; newH != c.contentHash[v] {
				c.contentHash[v] = newH
				c.nodesBytes[v] += scIf(len(dirty.raw[v]) > 0, len(dirty.raw[v])+1, 0) - scIf(oldLen[v] > 0, oldLen[v]+1, 0)
				c.payload[v].release()
				c.payload[v] = nil
				if c.basePayload[v] != nil {
					if c.basePatched[v] == nil || c.basePatched[v] == dirty {
						c.basePatched[v] = dirty
					} else {
						c.basePayload[v].release()
						c.basePayload[v], c.basePatched[v] = nil, nil
					}
				}
			}
		}
		c.allNodesHaveProfile, c.fleetFP = allProf, fp
		return
	}
	if orderDirty || len(c.sorted) != active {
		c.sorted = slices.Grow(c.sorted[:0], active)
		for _, e := range c.nodes {
			c.sorted = append(c.sorted, e)
		}
		sort.Slice(c.sorted, func(i, j int) bool {
			a, b := c.sorted[i], c.sorted[j]
			return cmp.Or(cmp.Compare(a.group, b.group), scNatCmp(a.sortKey, b.sortKey), cmp.Compare(a.alias, b.alias), cmp.Compare(a.nodeID, b.nodeID)) < 0
		})
	}
	var nBytes, idx [2]int
	newHash := [2]uint64{c.settingsSuffixHash ^ 0x517cc1b727220a95, c.settingsSuffixHash}
	for _, e := range c.sorted {
		for v := range 2 {
			if len(e.raw[v]) > 0 && (v == 1 || e.publicVisible) {
				idx[v]++
				e.posMix[v] = scMix64(uint64(idx[v]))
				nBytes[v] += len(e.raw[v]) + 1
				newHash[v] ^= e.rawHash[v] * e.posMix[v]
			} else {
				e.posMix[v] = 0
			}
		}
	}
	c.nodesBytes = nBytes
	for v := range 2 {
		if !c.valid || newHash[v] != c.contentHash[v] {
			c.contentHash[v] = newHash[v]
			c.payload[v].release()
			c.basePayload[v].release()
			c.payload[v], c.basePayload[v], c.basePatched[v] = nil, nil, nil
		}
	}
	c.allNodesHaveProfile, c.fleetFP, c.valid = allProf, fp, true
}
func (s *Store) scTickInspect(tickNow, snapNow time.Time, needAdmin, needPublic bool, prevAdminHash, prevPublicHash uint64, hasPrevAdmin, hasPrevPublic bool) scTickResult {
	var res scTickResult
	scWhen(tickNow.IsZero(), func() { tickNow = time.Now() })
	scWhen(snapNow.IsZero(), func() { snapNow = time.Now() })
	tickU, snapU := tickNow.Unix(), snapNow.Unix()
	s.mu.RLock()
	defer s.mu.RUnlock()
	res.hasHistory, res.graceElapsed, res.tokenSalt = s.historyManager != nil, s.startedAt.IsZero() || tickNow.Sub(s.startedAt) >= 60*time.Second, strings.TrimSpace(s.settings.TokenSalt)
	offTh, offEn := s.offlineAlertThreshold(), false
	if res.graceElapsed {
		res.needOffline, res.needAlerts, res.needRules = len(s.offlineSessions) > 0, len(s.alerted) > 0, len(s.alertStates) > 0 || len(s.ruleSamples) > 0
		foundOff := false
		for i := range s.settings.AlertRules {
			if r := &s.settings.AlertRules[i]; r.Metric == "offline" || r.ID == "offline" {
				scWhen(!foundOff, func() { foundOff, offEn = true, s.settings.AlertOfflineSec > 0 && r.Enabled })
			} else {
				res.needRules = res.needRules || r.Enabled
			}
		}
		scWhen(!foundOff && s.settings.AlertOfflineSec > 0, func() { offEn = s.offlineAlertRuleLocked().Enabled })
	}
	c := &s.scSnap
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cycleDayEnd <= 0 || tickU < c.cycleDayStart || tickU >= c.cycleDayEnd {
		c.cycleDayStart, c.cycleDayEnd, c.cycleWindows = scComputeCycleWindows(tickNow)
	}
	tickW, snapW, needSnap := &c.cycleWindows, &c.cycleWindows, needAdmin || needPublic
	var snapWBuf [32][2]int64
	if needSnap && (snapU < c.cycleDayStart || snapU >= c.cycleDayEnd) {
		_, _, snapWBuf = scComputeCycleWindows(snapNow)
		snapW = &snapWBuf
	}
	scWhen(needSnap, func() { c.scanNodes = slices.Grow(c.scanNodes[:0], len(s.nodes)) })
	staleSec, offSec := snapU-12, tickNow.Add(-offTh).Unix()
	fp := scFleetFP{nodeCount: len(s.nodes), profileCount: len(s.profiles)}
	for id, node := range s.nodes {
		lsSec := node.LastSeen.Unix()
		scWhen(res.graceElapsed && lsSec <= offSec && tickNow.Sub(node.LastSeen) >= offTh, func() { res.needOffline, res.needAlerts = true, res.needAlerts || offEn })
		if !needSnap {
			res.needReconcile = res.needReconcile || s.profiles[id] == nil
			continue
		}
		off, vid := lsSec <= staleSec && snapNow.Sub(node.LastSeen) > 12*time.Second, node.Stats.NodeID
		if (unsafe.StringData(vid) != unsafe.StringData(id) || len(vid) != len(id)) && vid != id {
			if vid = scTrim(vid); vid == "" {
				continue
			}
			n2, ok := s.nodes[vid]
			if !ok {
				continue
			}
			node = n2
		}
		v := maphash.Bytes(scMapHashSeed, unsafe.Slice((*byte)(unsafe.Pointer(&node)), unsafe.Sizeof(node)))
		scWhen((unsafe.StringData(vid) != unsafe.StringData(node.Stats.NodeID) || len(vid) != len(node.Stats.NodeID)) && vid != node.Stats.NodeID, func() { v ^= maphash.String(scMapHashSeed, vid) })
		nh := scMix64(scIf(off, v^0x9e3779b97f4a7c15, v))
		c.scanNodes = append(c.scanNodes, scNodeScan{vid, nh, off})
		fp.nodesXOR, fp.nodesAdd = fp.nodesXOR^nh, fp.nodesAdd+nh*0x9e3779b97f4a7c15
	}
	for id, p := range s.profiles {
		if !needSnap && res.needReconcile {
			break
		}
		ph, _, needRec := scHashProfile(id, p, tickU, tickW, snapW, !res.needReconcile, !scHas(s.nodes, id))
		res.needReconcile, fp.profXOR, fp.profAdd = res.needReconcile || needRec, fp.profXOR^ph, fp.profAdd+ph*0x9e3779b97f4a7c15
	}
	if !needSnap {
		return res
	}
	var h maphash.Hash
	h.SetSeed(scMapHashSeed)
	var sh, gh uint64
	fp.settingsFP, sh, gh = scHashSettings(&h, &s.settings)
	res.tokenSalt = strings.TrimSpace(s.settings.TokenSalt)
	scWhen(!c.valid || c.fleetFP != fp, func() { s.scRebuildCacheLocked(c, snapNow, fp, sh, gh, snapW) })
	res.needReconcile, res.publicHash, res.adminHash, res.snapSeq = res.needReconcile || !c.allNodesHaveProfile, c.contentHash[0], c.contentHash[1], c.g
	retain := func(v int, admin bool) *scSharedBuf {
		scWhen(c.payload[v] == nil, func() { c.payload[v] = c.assemblePayloadLocked(snapU, admin) })
		return c.payload[v].retain()
	}
	scWhen(needAdmin && (!hasPrevAdmin || res.adminHash != prevAdminHash), func() { res.adminBuf = retain(1, true) })
	scWhen(needPublic && (!hasPrevPublic || res.publicHash != prevPublicHash), func() { res.publicBuf = retain(0, false) })
	return res
}
func (s *Store) scSnapshotBuf(now time.Time, admin bool) (*scSharedBuf, string) {
	b, salt, _ := s.scSnapshotBufSeq(now, admin)
	return b, salt
}
func (s *Store) scSnapshotBufSeq(now time.Time, admin bool) (*scSharedBuf, string, uint64) {
	r := s.scTickInspect(now, now, admin, !admin, 0, 0, false, false)
	return scIf(admin, r.adminBuf, r.publicBuf), scIf(admin, r.tokenSalt, ""), r.snapSeq
}
func scWriteRawJSON(w http.ResponseWriter, status int, payload []byte) {
	w.Header()["Content-Type"] = scJSONContentType
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}
func addUint64Saturating(a, b uint64) uint64 {
	return scIf(math.MaxUint64-a < b, uint64(math.MaxUint64), a+b)
}
func nodeDiskUsage(disks []metrics.DiskPartition) (used, total uint64, pct float64, ok bool) {
	for _, d := range disks {
		used, total = addUint64Saturating(used, d.Used), addUint64Saturating(total, d.Total)
	}
	if total == 0 {
		return 0, 0, 0, false
	}
	return used, total, scIf(used >= total, 100.0, min(max(float64(used)/float64(total)*100, 0), 100)), true
}
func turnstileConfigured(a, b string) bool { return scTrim(a) != "" && scTrim(b) != "" }
func verifyTurnstileToken(ctx context.Context, sec, tok, ip string) error {
	if sec, tok, ip = scTrim(sec), scTrim(tok), scTrim(ip); sec == "" || tok == "" {
		return scErrIf(sec != "", "请先完成人机验证")
	}
	form := url.Values{"secret": {sec}, "response": {tok}}
	scWhen(ip != "", func() { form.Set("remoteip", ip) })
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://challenges.cloudflare.com/turnstile/v0/siteverify", strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("Turnstile 校验请求创建失败")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := turnstileHTTPClient.Do(req)
	if err != nil {
		return errors.New("Turnstile 校验失败，请稍后重试")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Turnstile 校验失败：%s", resp.Status)
	}
	var p struct {
		Success    bool     `json:"success"`
		ErrorCodes []string `json:"error-codes"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&p) != nil {
		return errors.New("Turnstile 校验响应无效")
	}
	return scWhenE(!p.Success, func() error {
		return fmt.Errorf("Turnstile 校验未通过%s", scIf(len(p.ErrorCodes) > 0, "："+strings.Join(p.ErrorCodes, ", "), ""))
	})
}
func scNatKey(s string) (parts scNaturalKey) {
	for i := 0; i < len(s); {
		if s[i] >= '0' && s[i] <= '9' {
			start := i
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
			for start < i-1 && s[start] == '0' {
				start++
			}
			d := s[start:i]
			n, _ := strconv.ParseUint(scIf(len(d) <= 19, d, "0"), 10, 64)
			parts = append(parts, scIf(len(d) <= 19, scNatSeg{isNum: true, num: n}, scNatSeg{isNum: true, raw: d}))
			continue
		}
		var b strings.Builder
		for i < len(s) && (s[i] < '0' || s[i] > '9') {
			r, sz := utf8.DecodeRuneInString(s[i:])
			b.WriteRune(unicode.ToLower(r))
			i += sz
		}
		parts = append(parts, scNatSeg{raw: b.String()})
	}
	return parts
}
func scNatCmp(a, b scNaturalKey) int {
	for i := range min(len(a), len(b)) {
		ap, bp := a[i], b[i]
		switch {
		case ap.isNum && bp.isNum:
			if c := scIf(ap.raw == "" && bp.raw == "", cmp.Compare(ap.num, bp.num), cmp.Or(cmp.Compare(len(ap.raw), len(bp.raw)), strings.Compare(ap.raw, bp.raw))); c != 0 {
				return c
			}
		case ap.isNum != bp.isNum:
			return scIf((ap.isNum && bp.raw[0] < '0') || (!ap.isNum && ap.raw[0] >= '0'), 1, -1)
		case ap.raw == bp.raw:
		case strings.HasPrefix(ap.raw, bp.raw) && i+1 < len(b) && ap.raw[len(bp.raw)] < '0':
			return -1
		case strings.HasPrefix(bp.raw, ap.raw) && i+1 < len(a) && bp.raw[len(ap.raw)] < '0':
			return 1
		default:
			return strings.Compare(ap.raw, bp.raw)
		}
	}
	return cmp.Compare(len(a), len(b))
}
func (w adminLogCaptureWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(string(p), "\n") {
		runtimeAdminLogs.AppendLine(w.source, line)
	}
	return len(p), nil
}
func (w sanitizingLogWriter) Write(p []byte) (int, error) {
	if w.dst != nil && len(p) > 0 {
		if _, err := io.WriteString(w.dst, sanitizeLogSecrets(string(p))); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}
func sanitizeLogSecrets(text string) string {
	for _, re := range scLogSecretPatterns {
		scWhen(text != "", func() { text = re.ReplaceAllString(text, `${1}[REDACTED]`) })
	}
	if strings.Contains(text, "初始管理员密码") {
		text = scLegacyPassLogPattern.ReplaceAllStringFunc(text, func(m string) string {
			if sub := scLegacyPassLogPattern.FindStringSubmatch(m); len(sub) == 3 && !strings.HasPrefix(sub[2], "已设置") && !strings.HasPrefix(sub[2], "已自动生成") && sub[2] != "[REDACTED]" {
				return sub[1] + "[REDACTED]"
			}
			return m
		})
	}
	return text
}
func normalizeAdminLogLimit(n int) int { return scIf(n <= 0, defaultAdminLogLimit, min(n, 1000)) }
func scAdminLogLevel(l string) string  { return cmp.Or(scAdminLogLevels[scLow(l)], adminLogLevelAll) }
func (b *adminLogBuffer) Reset()       { scLock(&b.mu, func() { b.nextID, b.entries = 0, nil }) }
func (b *adminLogBuffer) AppendLine(source, raw string) {
	line := scTrim(raw)
	if line == "" {
		return
	}
	ts := time.Now()
	if len(line) > 20 {
		if parsed, err := time.ParseInLocation("2006/01/02 15:04:05", line[:19], time.Local); err == nil {
			ts, line = parsed, scTrim(line[20:])
		}
	}
	if line = sanitizeLogSecrets(line); line == "" {
		return
	}
	lower, has := strings.ToLower(line), func(s string, subs ...string) bool {
		return slices.ContainsFunc(subs, func(sub string) bool { return strings.Contains(s, sub) })
	}
	level := scIf(strings.Contains(lower, "[debug]") || strings.Contains(line, "调试"), "debug",
		scIf(has(lower, "fatal", "error") || has(line, "错误", "失败", "拒绝"), "error",
			scIf(strings.Contains(lower, "warn") || has(line, "警告", "不可用", "回退", "跳过"), "warning", "info")))
	b.append(adminLogEntry{Timestamp: ts.Unix(), Time: ts.Format(time.RFC3339), Level: level, Source: scIf(scTrim(source) == "report", "report", "server"), Message: line})
}
func (b *adminLogBuffer) SeedFile(path, source string) {
	file, err := os.Open(scTrim(path))
	if err != nil {
		return
	}
	defer file.Close()
	ring, idx, count, sc := make([]string, maxAdminLogLimit), 0, 0, bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		ring[idx], idx, count = sc.Text(), (idx+1)%maxAdminLogLimit, min(count+1, maxAdminLogLimit)
	}
	for i, start := 0, scIf(count == maxAdminLogLimit, idx, 0); i < count; i++ {
		b.AppendLine(source, ring[(start+i)%maxAdminLogLimit])
	}
}
func (b *adminLogBuffer) Snapshot(level string, limit int) []adminLogEntry {
	if level = scAdminLogLevel(level); level == "silent" {
		return []adminLogEntry{}
	}
	entries := scRLock(&b.mu, func() []adminLogEntry {
		return scFilterMap(b.entries, func(e adminLogEntry) (adminLogEntry, bool) { return e, level == adminLogLevelAll || e.Level == level })
	})
	slices.SortStableFunc(entries, func(a, b adminLogEntry) int {
		return cmp.Or(cmp.Compare(a.Timestamp, b.Timestamp), cmp.Compare(a.ID, b.ID))
	})
	return entries[max(len(entries)-normalizeAdminLogLimit(limit), 0):]
}
func (b *adminLogBuffer) append(entry adminLogEntry) {
	scLock(&b.mu, func() {
		b.nextID++
		entry.ID, b.max = b.nextID, scIf(b.max <= 0, maxAdminLogLimit, b.max)
		if b.entries = append(b.entries, entry); len(b.entries) > b.max {
			copy(b.entries, b.entries[len(b.entries)-b.max:])
			b.entries = b.entries[:b.max]
		}
	})
}
func newSystemStatusMonitor() *systemStatusMonitor { return &systemStatusMonitor{} }
func (m *systemStatusMonitor) start(ctx context.Context) {
	if m == nil {
		return
	}
	m.sample()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.sample()
			}
		}
	}()
}
func (m *systemStatusMonitor) sample() {
	scLock(&m.sampleMu, func() {
		scWhen(m.selfProc == nil, func() { m.selfProc, _ = process.NewProcess(int32(os.Getpid())) })
		scWhen(m.selfProc != nil, func() {
			p, err := m.selfProc.Percent(0)
			scWhen(err == nil && p >= 0, func() { m.processCPUBits.Store(math.Float64bits(p)) })
		})
	})
	p, err := cpu.Percent(0, false)
	scWhen(err == nil && len(p) > 0 && p[0] >= 0, func() { m.hostCPUBits.Store(math.Float64bits(p[0])) })
}
func (s *Store) scForEachFiringLocked(skipQuota bool, initFn func(AlertRule), hit func(ruleID, nodeID string)) {
	enabled := make(map[string]AlertRule, len(s.settings.AlertRules))
	for _, r := range s.settings.AlertRules {
		scWhen(initFn != nil, func() { initFn(r) })
		scWhen(r.Enabled && (!skipQuota || (r.Metric != alertMetricOffline && r.Metric != alertMetricExpiry && r.Metric != alertMetricTrafficQuota)), func() { enabled[r.ID] = r })
	}
	fire := func(rid, nid string, r AlertRule) {
		p := s.profiles[nid]
		scWhen(isAlertEnabled(p) && ruleScopeMatches(r.Scope, nid, p), func() { hit(rid, nid) })
	}
	for key, st := range s.alertStates {
		if nid, rid, ok := parseRuleStateKey(key); st.State == ruleStateFiring && ok {
			if r, en := enabled[rid]; en {
				fire(rid, nid, r)
			}
		}
	}
	off, ok := enabled[offlineAlertRuleID]
	if skipQuota {
		off = s.offlineAlertRuleLocked()
		ok = off.Enabled
	}
	if ok && s.settings.AlertOfflineSec > 0 {
		for id, st := range s.alerted {
			scWhen(!st.RecoveryPending, func() { fire(offlineAlertRuleID, id, off) })
		}
	}
}
func (s *Store) alertStatusCounts() SystemStatusAlerts {
	return scG(s, func(s *Store) (c SystemStatusAlerts) {
		nodes := map[string]struct{}{}
		s.mu.RLock()
		s.scForEachFiringLocked(true, nil, func(_, id string) {
			c.Firing++
			nodes[id] = struct{}{}
		})
		s.mu.RUnlock()
		c.Nodes = len(nodes)
		return c
	})
}
func (m *systemUpdateManager) CheckLatest(ctx context.Context) (updater.ReleaseInfo, error) {
	return m.refresh(ctx, true)
}
func (m *systemUpdateManager) View(ctx context.Context, force bool) SystemUpdateView {
	m.mu.Lock()
	need := force || m.lastAttemptAt.IsZero() || time.Since(m.lastAttemptAt) > systemUpdateRefreshWindow
	m.mu.Unlock()
	scWhen(need, func() { _, _ = m.refresh(ctx, force) })
	m.mu.Lock()
	defer m.mu.Unlock()
	u0 := func(t time.Time) int64 { return scIf(t.IsZero(), int64(0), t.Unix()) }
	return SystemUpdateView{
		cmp.Or(scTrim(m.client.CurrentVersion), "dev"), scTrim(m.lastInfo.LatestVersion),
		m.lastInfo.HasUpdate, m.updating, updater.CanCurrentDeployUpdate(), updater.DetectUpdateMode(),
		cmp.Or(scTrim(m.message), scIf(!m.updating, scTrim(m.lastCheckError), ""), updater.DefaultUnsupportedUpdateMessage()),
		scTrim(m.lastInfo.HTMLURL), scTrim(m.lastInfo.PublishedAt), u0(m.lastCheckedAt), u0(m.lastStartedAt), u0(m.lastEnd),
	}
}
func (m *systemUpdateManager) ReserveStart() (*systemUpdateStartReservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.updating || m.starting {
		return nil, errSystemUpdateInProgress
	}
	m.starting = true
	return &systemUpdateStartReservation{m, true}, nil
}
func (r *systemUpdateStartReservation) Cancel() {
	if r != nil && r.manager != nil {
		scLock(&r.manager.mu, func() { scWhen(r.active, func() { r.manager.starting, r.active = false, false }) })
	}
}
func scRunWithPanicRecover(label string, fn func() error) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("%s panic 已恢复: %v", label, rec)
		}
	}()
	return fn()
}
func (r *systemUpdateStartReservation) Start(info updater.ReleaseInfo, dockerManaged bool, apply func() error) error {
	if r == nil || r.manager == nil {
		return errSystemUpdateInProgress
	}
	m := r.manager
	m.mu.Lock()
	if !r.active || m.updating || !m.starting {
		r.active = false
		m.mu.Unlock()
		return errSystemUpdateInProgress
	}
	r.active, m.starting, m.updating, m.lastInfo, m.lastStartedAt = false, false, true, info, time.Now()
	m.message = scIf(dockerManaged, "正在拉取新镜像并准备重建服务端容器", "正在下载并替换服务端二进制")
	m.mu.Unlock()
	go func() {
		err := scRunWithPanicRecover("更新执行", apply)
		scLock(&m.mu, func() {
			m.lastEnd, m.updating = time.Now(), false
			m.message = scIf(err != nil, fmt.Sprint(err), scIf(dockerManaged, "Docker 更新 helper 已启动，服务端容器重建由 Docker 接管", "更新包已写入，服务正在重启"))
		})
	}()
	return nil
}
func (m *systemUpdateManager) refresh(ctx context.Context, force bool) (updater.ReleaseInfo, error) {
	m.mu.Lock()
	if m.refreshing {
		res, done := m.refreshRes, m.refreshDone
		m.mu.Unlock()
		select {
		case <-done:
			return scIf(res.err != nil, updater.ReleaseInfo{}, res.info), res.err
		case <-ctx.Done():
			return updater.ReleaseInfo{}, ctx.Err()
		}
	}
	if !force && !m.lastAttemptAt.IsZero() && time.Since(m.lastAttemptAt) <= systemUpdateRefreshWindow {
		info, errMsg := m.lastInfo, scTrim(m.lastCheckError)
		m.mu.Unlock()
		return scIf(errMsg != "", updater.ReleaseInfo{}, info), scErrIf(errMsg != "", errMsg)
	}
	done, res := make(chan struct{}), &scRefreshRes{}
	m.refreshing, m.refreshDone, m.refreshRes = true, done, res
	m.mu.Unlock()
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), systemUpdateCheckTimeout)
	defer cancel()
	var info updater.ReleaseInfo
	err := scRunWithPanicRecover("检查更新", func() (e error) {
		info, e = m.client.CheckLatest(checkCtx)
		return e
	})
	checkedAt := time.Now()
	m.mu.Lock()
	defer func() {
		res.info, res.err, m.refreshing = info, err, false
		scWhen(m.refreshDone == done, func() { m.refreshDone, m.refreshRes = nil, nil })
		close(done)
		m.mu.Unlock()
	}()
	m.lastAttemptAt = checkedAt
	scSetIf(!m.updating, &m.message, "")
	if err != nil {
		m.lastCheckError = err.Error()
		return updater.ReleaseInfo{}, err
	}
	m.lastInfo, m.lastCheckError, m.lastCheckedAt = info, "", checkedAt
	return info, nil
}
func releaseUpdateAssetError(c *updater.Client, dockerManaged bool, missingMsg string, info updater.ReleaseInfo) string {
	if msg := cmp.Or(scIf(scTrim(info.LatestVersion) == "", "Release 缺少目标版本", ""), scIf(dockerManaged, "", cmp.Or(scIf(scTrim(info.DownloadURL) == "", missingMsg, ""), scIf(scTrim(info.ChecksumURL) == "", "Release 缺少 SHA256SUMS 校验文件", "")))); msg != "" || dockerManaged {
		return msg
	}
	if err := c.ValidateReleaseAssetURLs(info.LatestVersion, info.DownloadURL, info.ChecksumURL); err != nil {
		return err.Error()
	}
	return ""
}
func agentUpdateReleaseAssetError(stats metrics.NodeStats, info updater.ReleaseInfo) string {
	c := updater.NewClient(updater.DefaultRepo, updater.KindAgent, "")
	c.GOOS, c.GOARCH = resolveAgentPlatform(stats)
	return releaseUpdateAssetError(c, resolveAgentUpdateMode(stats) == "docker-managed" && scTrim(info.DownloadURL) == "", "未找到当前节点平台对应的 Agent 安装包", info)
}
func buildAgentUpdateView(stats metrics.NodeStats, info updater.ReleaseInfo, msg string) AgentUpdateView {
	return AgentUpdateView{scTrim(stats.AgentVersion), scTrim(info.LatestVersion), info.HasUpdate, resolveAgentUpdateSupported(stats), resolveAgentUpdateMode(stats), scTrim(msg), scTrim(info.HTMLURL), scTrim(info.PublishedAt)}
}
func (e *agentAPIError) Error() string {
	if e == nil {
		return ""
	}
	return e.message
}
func newAgentAPI(s *Store, h *Hub) *agentAPI          { return &agentAPI{s, h} }
func scAgentErr(code int, msg string) *agentAPIError  { return &agentAPIError{code, msg} }
func agentServiceUnavailable(m string) *agentAPIError { return scAgentErr(503, m) }
func agentRateLimitError() *agentAPIError             { return scAgentErr(429, "rate limit exceeded") }
func normalizeAgentNodeID(id string) (string, *agentAPIError) {
	id, err := history.NormalizeNodeID(id)
	if err == nil {
		id = strings.Map(func(r rune) rune { return scIf(r < 0x20 || r == 0x7f, -1, r) }, scTrim(id))
		scWhen(len(id) > 128, func() { id = strings.ToValidUTF8(id[:128], "") })
	}
	if err != nil || id == "" || id == "." || id == ".." {
		return "", scAgentErr(400, "invalid node id")
	}
	return id, nil
}
func scCleanSlice[T any](s *[]T, lim int, id, lbl string, fn func(*T)) {
	if len(*s) > lim {
		log.Printf("节点 %s 上报%s条目过多，已截断: %d -> %d", id, lbl, len(*s), lim)
		*s = (*s)[:lim]
	}
	for i := range *s {
		fn(&(*s)[i])
	}
}
func normalizeStatsPayload(p metrics.NodeStats) (metrics.NodeStats, *agentAPIError) {
	id, apiErr := normalizeAgentNodeID(cmp.Or(p.NodeID, p.NodeName, p.Hostname))
	if apiErr != nil {
		return metrics.NodeStats{}, apiErr
	}
	p.NodeID = id
	for _, f := range []struct {
		s *string
		n int
	}{
		{&p.NodeName, 128}, {&p.NodeAlias, 128}, {&p.NodeGroup, 128}, {&p.Hostname, 253}, {&p.OS, 128}, {&p.Arch, 64},
		{&p.Virtualization, 64}, {&p.DiskType, 64}, {&p.AgentVersion, 64}, {&p.DeployMode, 32}, {&p.PublicIPv4, 64}, {&p.PublicIPv6, 64}, {&p.CPU.Model, 256},
	} {
		*f.s = cleanAgentText(*f.s, f.n)
	}
	scCleanSlice(&p.Disk, 128, id, "磁盘", func(d *metrics.DiskPartition) {
		d.Device, d.Mountpoint, d.Fstype = cleanAgentText(d.Device, 128), cleanAgentText(d.Mountpoint, 128), cleanAgentText(d.Fstype, 64)
	})
	scCleanSlice(&p.DiskDetails, 128, id, "硬盘详情", func(d *metrics.DiskDevice) {
		d.Name, d.Model, d.Type = cleanAgentText(d.Name, 64), cleanAgentText(d.Model, 160), cleanAgentText(d.Type, 32)
	})
	scCleanSlice(&p.GPU, 64, id, " GPU ", func(g *metrics.GPUInfo) {
		g.ID, g.Name, g.Vendor, g.DriverVersion, g.DriverDate, g.DirectXVersion = cleanAgentText(g.ID, 128), cleanAgentText(g.Name, 256), cleanAgentText(g.Vendor, 128), cleanAgentText(g.DriverVersion, 64), cleanAgentText(g.DriverDate, 32), cleanAgentText(g.DirectXVersion, 64)
	})
	p.NodeName = cmp.Or(p.NodeName, id)
	metrics.SanitizeNodeStats(&p)
	items := p.NetworkTests[:min(len(p.NetworkTests), maxNetworkTestsPerNode)]
	out := make([]metrics.NetworkTestResult, 0, len(items))
	for _, it := range items {
		name, host, kind := cleanAgentText(it.Name, 120), cleanAgentText(it.Host, 253), scLow(it.Type)
		scSetIf(kind != "tcp" && kind != "icmp", &kind, scIf(it.Port > 0, "tcp", "icmp"))
		port := scIf(kind == "icmp", 0, it.Port)
		if (name == "" && host == "") || (kind == "tcp" && (port < 0 || port > 65535)) {
			continue
		}
		st := cleanAgentText(scLow(it.Status), 32)
		it.Name, it.Host, it.Type, it.Port, it.Status, it.Error = cmp.Or(name, host), host, kind, port, scIf(st == "ok" || st == "error" || st == "timeout", st, "error"), ""
		it.PacketLoss = scIf(it.PacketLoss > 100 || math.IsNaN(it.PacketLoss) || math.IsInf(it.PacketLoss, 0), 100, max(it.PacketLoss, 0))
		scSetIf(it.LatencyMs != nil && (math.IsNaN(*it.LatencyMs) || math.IsInf(*it.LatencyMs, 0) || *it.LatencyMs < 0), &it.LatencyMs, nil)
		out = append(out, it)
	}
	p.NetworkTests = scIf(len(out) == 0, nil, out)
	return p, nil
}
func cleanAgentText(v string, maxLen int) string {
	if v == "" {
		return ""
	}
	if (maxLen <= 0 || len(v) <= maxLen) && v[0] != ' ' && v[len(v)-1] != ' ' {
		clean := true
		for i, prev := 0, false; i < len(v) && clean; i++ {
			c := v[i]
			clean, prev = !(c < 0x20 || c >= 0x7f || c == '<' || c == '>' || c == '"' || c == '\'' || c == '`' || (c == ' ' && prev)), c == ' '
		}
		if clean {
			return v
		}
	}
	if v = scTrim(v); v == "" {
		return ""
	}
	v = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		return scIf(r == '\r' || r == '\n' || r == '\t', ' ', scIf(r < 32 || r == '<' || r == '>' || r == '"' || r == '\'' || r == '`', -1, r))
	}, v)), " ")
	if r := []rune(v); maxLen > 0 && len(r) > maxLen {
		v = string(r[:maxLen])
	}
	return scTrim(v)
}
func (a *agentAPI) scAuthNode(nodeID, token, bucket string, lim int, write bool) (string, func(), *agentAPIError) {
	id, apiErr := normalizeAgentNodeID(nodeID)
	if apiErr != nil {
		return "", nil, apiErr
	}
	unlock := a.store.scLockAgentNode(id, write)
	tok := scTrim(token)
	exp := scRLock(&a.store.mu, func() string {
		if p := a.store.profiles[id]; p != nil {
			return scTrim(p.AgentAuthToken)
		}
		return ""
	})
	if tok == "" || exp == "" || subtle.ConstantTimeCompare([]byte(exp), []byte(tok)) != 1 {
		unlock()
		return "", nil, scAgentErr(401, "invalid agent token")
	}
	if !a.store.allowAgentRate(bucket+":"+id, agentIngestWindow, lim, time.Now(), true) {
		unlock()
		return "", nil, agentRateLimitError()
	}
	return id, unlock, nil
}
func (a *agentAPI) ingest(payload metrics.NodeStats, token string) (bool, *agentAPIError) {
	payload, apiErr := normalizeStatsPayload(payload)
	if apiErr != nil {
		return false, apiErr
	}
	id, unlock, apiErr := a.scAuthNode(payload.NodeID, token, "ingest", defaultAgentIngestLimit, false)
	if apiErr != nil {
		return false, apiErr
	}
	reconciled, rec, err := a.store.updateNodeStats(payload)
	refresh := err == nil && a.store.HasPendingAgentConfigRefresh(id)
	unlock()
	if err != nil {
		log.Printf("节点 %s 数据写入失败: %v", id, err)
		return false, agentServiceUnavailable("节点数据写入失败")
	}
	scWhen(rec != nil, func() { a.store.completeOfflineRecovery(*rec) })
	scWhen(reconciled, func() { broadcastStoreSnapshot(a.hub, a.store) })
	return refresh, nil
}
func (a *agentAPI) config(nodeID, token string, cap bool) (AgentConfig, *agentAPIError) {
	id, unlock, apiErr := a.scAuthNode(nodeID, token, "config", defaultAgentIngestLimit, false)
	if apiErr != nil {
		return AgentConfig{}, apiErr
	}
	cfg, leased := a.store.DeliverAgentConfig(id, cap)
	unlock()
	a.store.scPersistIf(leased)
	return cfg, nil
}
func agentRemoteUpdateCapable(c []string) bool {
	return slices.ContainsFunc(c, func(s string) bool { return scTrim(s) == agentrpc.AgentCapabilityRemoteUpdate })
}
func (a *agentAPI) register(nodeID, bt string) (string, *agentAPIError) {
	_, tok, err := a.registerNormalized(nodeID, bt)
	return tok, err
}
func (a *agentAPI) registerNormalized(nodeID, bt string) (string, string, *agentAPIError) {
	id, apiErr := normalizeAgentNodeID(nodeID)
	if apiErr != nil {
		return "", "", apiErr
	}
	defer a.store.lockAgentNodeMutation(id)()
	tok, apiErr := a.store.registerAgentAuthToken(id, bt, time.Now())
	return scIf(apiErr == nil, id, ""), scIf(apiErr == nil, tok, ""), apiErr
}
func (a *agentAPI) reportUpdate(nodeID, token string, rep AgentUpdateReport) *agentAPIError {
	if _, ok := normalizeAgentUpdateReportState(rep.State); !ok {
		return scAgentErr(400, "invalid agent update state")
	}
	rep.ID, rep.Version, rep.Message = cleanAgentText(rep.ID, 128), cleanAgentText(rep.Version, 64), cleanAgentText(rep.Message, 240)
	id, unlock, apiErr := a.scAuthNode(nodeID, token, "update-report", 10, true)
	if apiErr != nil {
		return apiErr
	}
	_, applied, err := a.store.applyAgentUpdateReportNodeLocked(id, rep)
	unlock()
	if err != nil {
		return agentServiceUnavailable("persist failed, retry later")
	}
	if !applied {
		return scAgentErr(409, "agent update report does not match pending instruction")
	}
	broadcastStoreSnapshot(a.hub, a.store)
	return nil
}
func scWaitTimeout(ch <-chan struct{}, d time.Duration) bool {
	if ch == nil {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ch:
		return true
	case <-t.C:
		return false
	}
}
func wrapPublicHandler(httpH http.Handler, grpcSrv *grpc.Server) http.Handler {
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scIf(grpcSrv != nil && isAgentGRPCRequest(r), http.Handler(grpcSrv), httpH).ServeHTTP(w, r)
	})
	return http.MaxBytesHandler(mux, maxPublicRequestBodySize)
}
func isAgentGRPCRequest(r *http.Request) bool {
	if r == nil || r.ProtoMajor != 2 {
		return false
	}
	mt, _, _ := strings.Cut(scLow(r.Header.Get("Content-Type")), ";")
	mt = scTrim(mt)
	return mt == "application/grpc" || strings.HasPrefix(mt, "application/grpc+")
}
func scRPC[Req, Resp any](req *Req, fn func(*Req) (*Resp, *agentAPIError)) (*Resp, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request required")
	}
	resp, err := fn(req)
	if err != nil {
		code, ok := scAgentGRPCCodes[err.statusCode]
		return nil, status.Error(scIf(ok, code, codes.Internal), err.message)
	}
	return resp, nil
}
func (s *agentRPCServer) Register(_ context.Context, req *agentrpc.RegisterRequest) (*agentrpc.RegisterResponse, error) {
	return scRPC(req, func(r *agentrpc.RegisterRequest) (*agentrpc.RegisterResponse, *agentAPIError) {
		id, tok, err := s.api.registerNormalized(r.NodeID, r.BootstrapToken)
		return &agentrpc.RegisterResponse{NodeID: id, AgentToken: tok}, err
	})
}
func (s *agentRPCServer) GetConfig(_ context.Context, req *agentrpc.ConfigRequest) (*agentrpc.ConfigResponse, error) {
	return scRPC(req, func(r *agentrpc.ConfigRequest) (*agentrpc.ConfigResponse, *agentAPIError) {
		cfg, err := s.api.config(r.NodeID, r.AgentToken, agentRemoteUpdateCapable(r.Capabilities))
		var upd *agentrpc.UpdateInstruction
		if u := cfg.Update; u != nil {
			upd = &agentrpc.UpdateInstruction{ID: u.ID, Version: u.Version, DownloadURL: u.DownloadURL, ChecksumURL: u.ChecksumURL, RequestedAt: u.RequestedAt}
		}
		return &agentrpc.ConfigResponse{Alias: cfg.Alias, Group: cfg.Group, AgentToken: cfg.AgentToken, Tests: cfg.Tests, TestIntervalSec: cfg.TestIntervalSec, DiskCheckIntervalSec: cfg.DiskCheckIntervalSec, Update: upd}, err
	})
}
func (s *agentRPCServer) ReportStats(_ context.Context, req *agentrpc.ReportStatsRequest) (*agentrpc.ReportStatsResponse, error) {
	return scRPC(req, func(r *agentrpc.ReportStatsRequest) (*agentrpc.ReportStatsResponse, *agentAPIError) {
		refresh, err := s.api.ingest(r.Stats, r.AgentToken)
		return &agentrpc.ReportStatsResponse{Status: "ok", RefreshConfig: refresh}, err
	})
}
func (s *agentRPCServer) ReportUpdate(_ context.Context, req *agentrpc.ReportUpdateRequest) (*agentrpc.ReportUpdateResponse, error) {
	return scRPC(req, func(r *agentrpc.ReportUpdateRequest) (*agentrpc.ReportUpdateResponse, *agentAPIError) {
		return &agentrpc.ReportUpdateResponse{Status: "ok"}, s.api.reportUpdate(r.NodeID, r.AgentToken, AgentUpdateReport{r.State, r.UpdateID, r.Version, r.Message})
	})
}
func (e scHTTPErr) Error() string              { return e.msg }
func scErr(code int, msg string) error         { return scHTTPErr{code, msg} }
func scCheck(c bool, code int, m string) error { return scIf(c, error(scHTTPErr{code, m}), nil) }
func scWrap(err error, code int, msg string) error {
	if err == nil {
		return nil
	}
	return scHTTPErr{code, cmp.Or(msg, err.Error())}
}
func scWriteErr(w http.ResponseWriter, c int, m string) {
	writeJSON(w, c, map[string]string{"error": m})
}
func scDecodeErr(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodySize)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return scCheck(dec.Decode(dst) != nil || dec.Decode(&struct{}{}) != io.EOF, http.StatusBadRequest, "invalid json")
}
func scAPI(method string, fn func(http.ResponseWriter, *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if method != "" && r.Method != method {
			scWriteErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		res, err := fn(w, r)
		var he scHTTPErr
		var ae *agentAPIError
		switch {
		case errors.As(err, &he):
			scWriteErr(w, he.code, he.msg)
		case errors.As(err, &ae):
			scWriteErr(w, ae.statusCode, ae.message)
		case err != nil:
			scWriteErr(w, http.StatusBadRequest, err.Error())
		default:
			if sj, ok := res.(scStatusJSON); ok {
				writeJSON(w, sj.code, sj.body)
			} else if res != nil {
				writeJSON(w, http.StatusOK, res)
			}
		}
	}
}
func scJSON[Req any](method string, fn func(http.ResponseWriter, *http.Request, Req) (any, error)) http.HandlerFunc {
	return scAPI(method, func(w http.ResponseWriter, r *http.Request) (any, error) {
		var req Req
		if err := scDecodeErr(w, r, &req); err != nil {
			return nil, err
		}
		return fn(w, r, req)
	})
}
func scHandleAIProvider(store *Store, run func(context.Context, AISettings, string, *AIProviderConfig) (any, error)) http.HandlerFunc {
	type reqT struct {
		Provider string            `json:"provider"`
		Config   *AIProviderConfig `json:"config"`
	}
	return scJSON(http.MethodPost, func(_ http.ResponseWriter, r *http.Request, req reqT) (any, error) {
		err := scCheck(scTrim(req.Provider) == "", http.StatusBadRequest, "provider required")
		st := scDo(&err, func() (AISettings, error) {
			s, e := store.AISettings()
			return s, scWrap(e, http.StatusServiceUnavailable, "")
		})
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
		defer cancel()
		return run(ctx, st, req.Provider, req.Config)
	})
}
func newRouteMuxes(deps routeDeps) (publicMux *http.ServeMux, adminMux *http.ServeMux, err error) {
	cfg, store, hub, api, sysUpd, sysStat := deps.cfg, deps.store, deps.hub, deps.agentAPI, deps.systemUpdater, deps.systemStatusMonitor
	splitMode, trusted, webRoot := deps.splitMode, deps.trustedProxyHeaders, deps.webRoot
	scWhen(sysStat == nil, func() { sysStat = newSystemStatusMonitor() })
	var wsQuotaMu sync.Mutex
	wsQuotaPerIP, wsQuotaTotal := map[string]int{}, 0
	publicMux = http.NewServeMux()
	adminMux = scIf(splitMode, http.NewServeMux(), publicMux)
	regAdmin := func(p string, h http.HandlerFunc) {
		adminMux.HandleFunc(p, requireAdminJWT(store, cfg.JWTSecret, trusted, h))
	}
	regBoth := func(p string, h http.HandlerFunc) {
		publicMux.HandleFunc(p, h)
		scWhen(splitMode, func() { adminMux.HandleFunc(p, h) })
	}
	pubRead := func(fn func(http.ResponseWriter, *http.Request) (any, error)) http.HandlerFunc {
		return withPublicCORS(scAPI("", func(w http.ResponseWriter, r *http.Request) (any, error) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				return nil, scErr(http.StatusMethodNotAllowed, "method not allowed")
			}
			w.Header().Set("Cache-Control", "no-store")
			return fn(w, r)
		}))
	}
	fillEndpoint := func(r *http.Request, v *SettingsView) {
		if v == nil || scTrim(v.AgentEndpoint) != "" {
			return
		}
		scheme, host := scIf(requestIsSecure(r, trusted), "https", "http"), requestExternalHost(r, trusted)
		if splitMode {
			if h, port, err := net.SplitHostPort(scTrim(cfg.PublicAddr)); err == nil && scTrim(port) != "" {
				if h = scTrim(h); slices.Contains([]string{"", "*", "0.0.0.0", "::"}, strings.Trim(h, "[]")) {
					rh, _, err := net.SplitHostPort(host)
					h = strings.Trim(scIf(err == nil, rh, host), "[]")
				}
				host = scIf(h == "" || !validExternalHost(h), "", net.JoinHostPort(h, port))
			}
		}
		cand := scheme + "://" + host
		v.AgentEndpointSuggestion = scIf(host != "" && validateAgentEndpoint(cand) == nil, cand, "")
	}
	finishSave := func(w http.ResponseWriter, r *http.Request, view SettingsView, err error, logPrefix string, wrap bool) (any, error) {
		refreshSessionCookie := func() {
			scLogErr(logPrefix+"刷新会话 cookie 失败: %v", func() error {
				creds := store.Credentials()
				if w == nil || scTrim(cfg.JWTSecret) == "" || scTrim(creds.AdminUser) == "" || scTrim(creds.TokenSalt) == "" {
					return nil
				}
				tok, exp, err := generateToken(cfg.JWTSecret, creds.AdminUser, creds.TokenSalt)
				scWhen(err == nil, func() { setAdminSessionCookie(w, r, tok, exp, trusted) })
				return err
			}())
		}
		if err != nil {
			if errors.Is(err, errPersistFailed) {
				refreshSessionCookie()
				broadcastStoreSnapshot(hub, store)
				return nil, scErr(http.StatusInternalServerError, "保存已生效但落盘失败，请检查服务端磁盘")
			}
			return nil, err
		}
		fillEndpoint(r, &view)
		refreshSessionCookie()
		broadcastStoreSnapshot(hub, store)
		return scIf(wrap, any(map[string]any{"settings": view}), any(view)), nil
	}
	writeHTML := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "private, no-cache")
		_, _ = io.WriteString(w, body)
	}
	writeSnap := func(w http.ResponseWriter, r *http.Request, admin bool) (any, error) {
		buf, _ := store.scSnapshotBuf(time.Now(), admin)
		defer buf.release()
		scWriteSnapshotBuf(w, r, buf)
		return nil, nil
	}
	adminMux.HandleFunc("/api/v1/login", scAPI(http.MethodPost, func(w http.ResponseWriter, r *http.Request) (any, error) {
		if !isSameOrigin(r, trusted) {
			return nil, scErr(http.StatusForbidden, "cross-origin login request rejected")
		}
		mt, _, mtErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mtErr != nil || !strings.EqualFold(mt, "application/json") {
			return nil, scErr(http.StatusUnsupportedMediaType, "content-type must be application/json")
		}
		var req struct {
			Username       string `json:"username"`
			Password       string `json:"password"`
			TurnstileToken string `json:"turnstile_token"`
		}
		if err := scDecodeErr(w, r, &req); err != nil {
			return nil, err
		}
		req.Username = scTrim(req.Username)
		now, creds := time.Now(), store.Credentials()
		if err := cmp.Or(scCheck(len(req.Username) > maxLoginUsernameLen, http.StatusBadRequest, "invalid username"), scCheck(!normalizeAdminAuthSettings(creds.AdminAuth).PasswordLoginEnabled, http.StatusUnauthorized, "password login disabled")); err != nil {
			return nil, err
		}
		clientIP := clientIPFromRequest(r, trusted)
		attemptKey := "ip|" + scDefaultedTrim(clientIP, "unknown")
		rateLim := func(d time.Duration) (any, error) {
			sec := max(int(math.Ceil(d.Seconds())), 1)
			w.Header().Set("Retry-After", strconv.Itoa(sec))
			return scStatusJSON{http.StatusTooManyRequests, map[string]string{"error": fmt.Sprintf("尝试次数过多，请在 %d 秒后重试", sec)}}, nil
		}
		ok, retry, finishAttempt := store.scAcquireLoginAttempt(attemptKey, now)
		if !ok {
			return rateLim(retry)
		}
		defer finishAttempt(0)
		fail := func(msg string) (any, error) {
			if locked, retry := finishAttempt(1); locked {
				return rateLim(retry)
			}
			return nil, scErr(http.StatusUnauthorized, msg)
		}
		if turnstileConfigured(creds.TurnstileSiteKey, creds.TurnstileSecretKey) {
			if err := verifyTurnstileToken(r.Context(), creds.TurnstileSecretKey, req.TurnstileToken, clientIP); err != nil {
				return fail(err.Error())
			}
		}
		if !store.allowAgentRate("login-global", 10*time.Second, loginGlobalAttemptLimit, now, false) {
			return rateLim(10 * time.Second)
		}
		if req.Username != creds.AdminUser || !store.VerifyAdminPassword(req.Password) {
			scWhen(req.Username != creds.AdminUser, func() {
				_ = verifyPassword(req.Password, "$2a$10$N9qo8uLOickgx2ZMRZoMye.IjPeGqBQVLf1F5zq1CzU9xUvOzX8fO")
			})
			return fail("invalid credentials")
		}
		if locked, retry := finishAttempt(2); locked {
			return rateLim(retry)
		}
		exp, err := issueAdminSession(w, r, cfg.JWTSecret, store, trusted)
		scWhen(err == nil, func() { log.Printf("管理员登录: %s (%s)", req.Username, clientIP) })
		return map[string]any{"expires_at": exp}, scWrap(err, http.StatusInternalServerError, "token error")
	}))
	adminMux.HandleFunc("/api/v1/login/oauth/start", handleAdminOAuthStart(store, cfg.JWTSecret, trusted))
	adminMux.HandleFunc("/api/v1/login/oauth/callback", handleAdminOAuthCallback(store, cfg.JWTSecret, trusted))
	adminMux.HandleFunc("/api/v1/logout", scAPI(http.MethodPost, func(w http.ResponseWriter, r *http.Request) (any, error) {
		if extractExplicitToken(r) == "" && !isSameOriginStrict(r, trusted) {
			return nil, scErr(http.StatusForbidden, "cross-origin logout request rejected")
		}
		if extractToken(r) != "" && validateAdminJWT(store, cfg.JWTSecret, r) == nil {
			if store.RotateAdminTokenSalt() != nil {
				return nil, scErr(http.StatusInternalServerError, "session revoke failed")
			}
			hub.CloseAdminClients()
		}
		scSetAdminCookie(w, r, "", -1, time.Unix(0, 0), trusted)
		return scOK, nil
	}))
	adminMux.HandleFunc("/api/v1/login/config", scAPI(http.MethodGet, func(_ http.ResponseWriter, _ *http.Request) (any, error) {
		st := store.Credentials()
		enabled := turnstileConfigured(st.TurnstileSiteKey, st.TurnstileSecretKey)
		payload := map[string]any{"turnstile_enabled": enabled}
		maps.Copy(payload, buildAdminLoginConfig(store))
		scWhen(enabled, func() { payload["turnstile_site_key"] = scTrim(st.TurnstileSiteKey) })
		return payload, nil
	}))
	adminMux.HandleFunc("/api/v1/admin/session", scAPI(http.MethodGet, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return map[string]bool{"authenticated": validateAdminJWT(store, cfg.JWTSecret, r) == nil}, nil
	}))
	regBoth("/api/v1/health", withPublicCORS(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, scOK) }))
	regBoth("/api/v1/public/snapshot", pubRead(func(w http.ResponseWriter, r *http.Request) (any, error) { return writeSnap(w, r, false) }))
	publicHistorySem := make(chan struct{}, 4)
	publicMux.HandleFunc("/api/v1/public/nodes/", pubRead(func(w http.ResponseWriter, r *http.Request) (any, error) {
		parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.EscapedPath(), "/api/v1/public/nodes/"), "/"), "/")
		if len(parts) != 2 || parts[1] != "history" {
			http.NotFound(w, r)
			return nil, nil
		}
		nodeID, err := url.PathUnescape(parts[0])
		nodeID = scTrim(nodeID)
		scWhen(err == nil && nodeID != "", func() { nodeID, err = history.NormalizeNodeID(nodeID) })
		rangeKey, from, to, rErr := parsePublicHistoryRange(r.URL.Query().Get("range"), time.Now())
		if err = cmp.Or(scCheck(err != nil, http.StatusBadRequest, "invalid node id"), scCheck(nodeID == "", http.StatusBadRequest, "node id required"), rErr, scCheck(!store.HasNode(nodeID), http.StatusNotFound, "node not found")); err != nil {
			return nil, err
		}
		qCtx, cancel := context.WithTimeout(r.Context(), publicHistoryQueryTimeout)
		defer cancel()
		select {
		case publicHistorySem <- struct{}{}:
		case <-qCtx.Done():
			return nil, scCheck(r.Context().Err() == nil, http.StatusServiceUnavailable, "history query busy, please retry")
		}
		defer func() { <-publicHistorySem }()
		tests, err := store.QueryPublicNodeHistory(qCtx, nodeID, from, to)
		return PublicNodeHistoryResponse{nodeID, rangeKey, from.Unix(), to.Unix(), tests}, scWrap(err, http.StatusInternalServerError, "query public node history failed")
	}))
	publicMux.HandleFunc("/api/v1/ingest", scJSON(http.MethodPost, func(_ http.ResponseWriter, r *http.Request, p metrics.NodeStats) (any, error) {
		refresh, apiErr := api.ingest(p, r.Header.Get("X-AGENT-TOKEN"))
		return map[string]any{"status": "ok", "refresh_config": refresh}, scIf(apiErr != nil, error(apiErr), nil)
	}))
	publicMux.HandleFunc("/api/v1/agent/config", scAPI(http.MethodGet, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		cfg, err := api.config(r.URL.Query().Get("node_id"), r.Header.Get("X-AGENT-TOKEN"), agentRemoteUpdateCapable(strings.Split(r.Header.Get(agentrpc.AgentCapabilitiesHeader), ",")))
		return cfg, scIf(err != nil, error(err), nil)
	}))
	publicMux.HandleFunc("/api/v1/agent/register", scAPI(http.MethodPost, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		nodeID, token, apiErr := api.registerNormalized(r.URL.Query().Get("node_id"), r.Header.Get("X-AGENT-TOKEN"))
		return map[string]string{"node_id": nodeID, "agent_token": token}, scIf(apiErr != nil, error(apiErr), nil)
	}))
	type updateRepReq struct {
		NodeID   string `json:"node_id"`
		UpdateID string `json:"update_id"`
		State    string `json:"state"`
		Version  string `json:"version,omitempty"`
		Message  string `json:"message,omitempty"`
	}
	publicMux.HandleFunc("/api/v1/agent/update/report", scJSON(http.MethodPost, func(_ http.ResponseWriter, r *http.Request, req updateRepReq) (any, error) {
		err := api.reportUpdate(req.NodeID, r.Header.Get("X-AGENT-TOKEN"), AgentUpdateReport{req.State, req.UpdateID, req.Version, req.Message})
		return scOK, scIf(err != nil, error(err), nil)
	}))
	regAdmin("/api/v1/admin/nodes", scAPI("", func(w http.ResponseWriter, r *http.Request) (any, error) {
		switch r.Method {
		case http.MethodGet:
			return writeSnap(w, r, true)
		case http.MethodDelete:
			scFinishNodePurge(w, store, hub, "cleared", "clear_failed", "清空节点", store.ClearNodes())
			return nil, nil
		}
		return nil, scErr(http.StatusMethodNotAllowed, "method not allowed")
	}))
	regAdmin("/api/v1/admin/nodes/", scAPI("", func(w http.ResponseWriter, r *http.Request) (any, error) {
		rel := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v1/admin/nodes/")
		isAgentUpd := strings.HasSuffix(rel, "/agent/update")
		if isAgentUpd && r.Method != http.MethodGet && r.Method != http.MethodPost {
			return nil, scErr(http.StatusMethodNotAllowed, "method not allowed")
		}
		nodeID, ok := adminNodeIDFromPath(w, scIf(isAgentUpd, strings.TrimSuffix(rel, "/agent/update"), rel))
		if !ok {
			return nil, nil
		}
		if isAgentUpd {
			store.mu.RLock()
			node, exists := store.nodes[nodeID]
			store.mu.RUnlock()
			if !exists {
				return nil, scErr(http.StatusNotFound, "node not found")
			}
			stats := node.Stats
			if msg := cmp.Or(resolveAgentUpdateUnsupportedReason(stats), scIf(scTrim(stats.AgentVersion) == "", "当前节点还没有上报 Agent 版本", "")); msg != "" {
				return scIf(r.Method == http.MethodGet, any(buildAgentUpdateView(stats, updater.ReleaseInfo{}, msg)), nil), scCheck(r.Method != http.MethodGet, http.StatusBadRequest, msg)
			}
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			ver, goos, goarch := scTrim(stats.AgentVersion), "", ""
			goos, goarch = resolveAgentPlatform(stats)
			key, now, hit, info, err := ver+"\x00"+goos+"\x00"+goarch, time.Now(), false, updater.ReleaseInfo{}, error(nil)
			scLock(&scAgentReleaseCache, func() {
				if e, ok := scAgentReleaseCache.entries[key]; ok && now.Before(e.expiresAt) {
					hit, info, err = true, e.info, e.err
				} else if len(scAgentReleaseCache.entries) > 32 {
					maps.DeleteFunc(scAgentReleaseCache.entries, func(_ string, e scAgentReleaseCacheEntry) bool { return now.After(e.expiresAt) })
					scSetIf(len(scAgentReleaseCache.entries) > 32, &scAgentReleaseCache.entries, map[string]scAgentReleaseCacheEntry{})
				}
			})
			if !hit {
				c := updater.NewClient(updater.DefaultRepo, updater.KindAgent, ver)
				c.GOOS, c.GOARCH = goos, goarch
				info, err = c.CheckLatest(ctx)
				scWhen(!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded), func() {
					scLock(&scAgentReleaseCache, func() { scAgentReleaseCache.entries[key] = scAgentReleaseCacheEntry{info, err, now.Add(time.Minute)} })
				})
			}
			cancel()
			if err != nil {
				return nil, scErr(http.StatusBadGateway, err.Error())
			}
			if r.Method == http.MethodGet || handleReleaseUpdateGate(w, info) {
				return scIf(r.Method == http.MethodGet, any(buildAgentUpdateView(stats, info, "")), nil), nil
			}
			if msg := agentUpdateReleaseAssetError(stats, info); msg != "" {
				return nil, scErr(http.StatusBadGateway, msg)
			}
			qp, qs, qErr := store.QueueAgentUpdate(nodeID, AgentUpdateInstruction{Version: info.LatestVersion, DownloadURL: info.DownloadURL, ChecksumURL: info.ChecksumURL})
			if err := cmp.Or(scWrap(qErr, http.StatusInternalServerError, ""), scCheck(qs == agentUpdateQueueNotFound, http.StatusNotFound, "node not found")); err != nil {
				return nil, err
			}
			scWhen(qs == agentUpdateQueueQueued, func() { broadcastStoreSnapshot(hub, store) })
			return scStatusJSON{http.StatusAccepted, map[string]string{"status": scIf(qs == agentUpdateQueueQueued, "queued", "in_progress"), "target_version": scIf(qs == agentUpdateQueueQueued, info.LatestVersion, cmp.Or(scTrim(qp.AgentUpdateTargetVersion), info.LatestVersion))}}, nil
		}
		switch r.Method {
		case http.MethodPut, http.MethodPatch:
			var u NodeProfileUpdate
			if err := scDecodeErr(w, r, &u); err != nil {
				return nil, err
			}
			if err := cmp.Or(
				scCheck(u.Region != nil && scTrim(*u.Region) != "" && scFirst(normalizeRegionCode(*u.Region)) == "", http.StatusBadRequest, "region 必须是两位地区代码（如 SG/JP/HK）"),
				scCheck(u.TrafficLimitType != nil && !slices.Contains([]string{"", "sum", "max", "up", "down"}, scTrim(*u.TrafficLimitType)), http.StatusBadRequest, "traffic_limit_type 仅支持 sum、max、up、down"),
				scCheck(u.TrafficResetDay != nil && *u.TrafficResetDay != 0 && (*u.TrafficResetDay < 1 || *u.TrafficResetDay > 31), http.StatusBadRequest, "traffic_reset_day 需在 1 - 31 之间"),
			); err != nil {
				return nil, err
			}
			_, found, err := store.UpdateProfile(nodeID, u)
			if err := cmp.Or(scWrap(err, http.StatusInternalServerError, "保存失败，落盘异常，请检查磁盘后重试"), scCheck(!found, http.StatusNotFound, "node not found")); err != nil {
				return nil, err
			}
			broadcastStoreSnapshot(hub, store)
			return scOK, nil
		case http.MethodDelete:
			deleted, err := store.DeleteNode(nodeID)
			if err == nil && !deleted {
				return nil, scErr(http.StatusNotFound, "node not found")
			}
			scFinishNodePurge(w, store, hub, "deleted", "delete_failed", "删除节点", err)
			return nil, nil
		}
		return nil, scErr(http.StatusMethodNotAllowed, "method not allowed")
	}))
	regAdmin("/api/v1/admin/logs", scAPI(http.MethodGet, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		n, err := strconv.Atoi(scTrim(r.URL.Query().Get("limit")))
		limit := normalizeAdminLogLimit(scIf(err == nil, n, defaultAdminLogLimit))
		return map[string]any{"entries": runtimeAdminLogs.Snapshot(scAdminLogLevel(r.URL.Query().Get("level")), limit), "levels": []string{adminLogLevelAll, "info", "warning", "error", "debug", "silent"}, "limit": limit}, nil
	}))
	regAdmin("/api/v1/admin/settings", scAPI("", func(w http.ResponseWriter, r *http.Request) (any, error) {
		switch r.Method {
		case http.MethodGet:
			view := store.SettingsView()
			fillEndpoint(r, &view)
			return view, nil
		case http.MethodPatch, http.MethodPut:
			var u SettingsUpdate
			if err := scDecodeErr(w, r, &u); err != nil {
				return nil, err
			}
			view, err := store.UpdateSettings(u)
			return finishSave(w, r, view, err, "更新设置后", false)
		}
		return nil, scErr(http.StatusMethodNotAllowed, "method not allowed")
	}))
	regAdmin("/api/v1/admin/system/update", scAPI("", func(w http.ResponseWriter, r *http.Request) (any, error) {
		if r.Method == http.MethodGet {
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			return sysUpd.View(ctx, r.URL.Query().Get("force") == "1"), nil
		}
		if err := cmp.Or(scCheck(r.Method != http.MethodPost, http.StatusMethodNotAllowed, "method not allowed"), scCheck(!updater.CanCurrentDeployUpdate(), http.StatusBadRequest, cmp.Or(scTrim(updater.DefaultUnsupportedUpdateMessage()), "当前平台暂不支持服务端自更新"))); err != nil {
			return nil, err
		}
		mapErr := func(e error) error {
			return scIf(errors.Is(e, errSystemUpdateInProgress), scErr(http.StatusConflict, "当前已有服务端更新任务正在执行"), scWrap(e, http.StatusInternalServerError, ""))
		}
		res, err := sysUpd.ReserveStart()
		if err != nil {
			return nil, mapErr(err)
		}
		started := false
		defer func() { scWhen(!started, res.Cancel) }()
		checkCtx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		info, err := sysUpd.CheckLatest(checkCtx)
		cancel()
		if err != nil || handleReleaseUpdateGate(w, info) {
			return nil, scWrap(err, http.StatusBadGateway, "")
		}
		dockerManaged := updater.CanDockerManagedUpdate()
		if msg := releaseUpdateAssetError(updater.NewClient(updater.DefaultRepo, updater.KindServer, ""), dockerManaged, "未找到当前平台对应的服务端安装包", info); msg != "" {
			return nil, scErr(http.StatusBadGateway, msg)
		}
		if err := res.Start(info, dockerManaged, func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			if dockerManaged {
				du, err := updater.NewDockerManagedUpdaterContext(ctx)
				if err != nil {
					return err
				}
				defer du.Close()
				img, err := updater.ResolveDockerTargetImage(du.CurrentImage(), info.LatestVersion)
				if err != nil {
					return fmt.Errorf("解析 Docker 目标镜像失败: %w", err)
				}
				return du.LaunchSelfContainerUpdate(ctx, img, "")
			}
			if err := sysUpd.client.ApplyReleaseAsset(ctx, info.LatestVersion, info.DownloadURL, info.ChecksumURL); err != nil {
				return err
			}
			time.Sleep(700 * time.Millisecond)
			if fn := scG(store, func(x *Store) func() { return scRLock(&x.mu, func() func() { return x.restartHook }) }); fn != nil {
				fn()
				return nil
			}
			return restartServerSelfWithRollback()
		}); err != nil {
			return nil, mapErr(err)
		}
		started = true
		return scStatusJSON{http.StatusAccepted, map[string]string{"status": "started", "target_version": info.LatestVersion}}, nil
	}))
	regAdmin("/api/v1/admin/system/status", scAPI(http.MethodGet, func(_ http.ResponseWriter, _ *http.Request) (any, error) {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		now, st := time.Now(), SystemStatus{GoVersion: runtime.Version(), Goroutines: runtime.NumGoroutine(), Mem: SystemStatusMem{ms.Alloc, ms.Sys, ms.HeapInuse}}
		if store != nil {
			st.Version, st.Commit, st.Alerts = store.BuildVersion(), store.BuildCommit(), store.alertStatusCounts()
			s0 := store.StartedAt()
			scWhen(!s0.IsZero(), func() { st.StartedAt, st.UptimeSec = s0.Unix(), max(int64(now.Sub(s0).Seconds()), 0) })
			if sp := store.StateFilePath(); sp != "" {
				info, err := os.Stat(sp)
				scWhen(err == nil && !info.IsDir(), func() { st.DataDir.StateBytes = info.Size() })
				dir, root := filepath.Dir(sp), history.HistoryRootDir(filepath.Dir(sp))
				if root != "" {
					var total int64
					hit := false
					scLock(&sysStat.dirSizeMu, func() {
						if sysStat.dirSizeRoot == root && !sysStat.dirSizeAt.IsZero() && now.Sub(sysStat.dirSizeAt) < 30*time.Second {
							hit, total = true, sysStat.dirSizeBytes
						}
					})
					if !hit {
						_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
							if err == nil && d != nil && !d.IsDir() {
								if di, err := d.Info(); err == nil {
									total += di.Size()
								}
							}
							return nil
						})
						scLock(&sysStat.dirSizeMu, func() { sysStat.dirSizeRoot, sysStat.dirSizeBytes, sysStat.dirSizeAt = root, total, now })
					}
					st.DataDir.TSDBBytes = total
				}
				u, err := disk.Usage(dir)
				scWhen(err == nil && u != nil, func() { st.DataDir.FreeBytes = int64(min(u.Free, uint64(math.MaxInt64))) })
			}
		}
		st.Process.CPUPercent, st.Host.CPUPercent = math.Float64frombits(sysStat.processCPUBits.Load()), math.Float64frombits(sysStat.hostCPUBits.Load())
		if proc, err := process.NewProcess(int32(os.Getpid())); err == nil {
			info, err := proc.MemoryInfo()
			scWhen(err == nil && info != nil, func() { st.Process.RSS = info.RSS })
		}
		la, err1 := gopsutilLoad.Avg()
		scWhen(err1 == nil && la != nil && la.Load1 >= 0, func() { st.Host.Load1 = la.Load1 })
		vm, err2 := gopsutilMem.VirtualMemory()
		scWhen(err2 == nil && vm != nil && vm.UsedPercent >= 0, func() { st.Host.MemUsedPercent = vm.UsedPercent })
		scWhen(hub != nil, func() { st.WSClients.Admin, st.WSClients.Public = hub.ClientCounts() })
		return st, nil
	}))
	regAdmin("/api/v1/admin/probes/overview", handleAdminProbesOverview(store, make(chan struct{}, probesOverviewConcurrency)))
	regAdmin("/api/v1/admin/config/export", scAPI(http.MethodGet, func(w http.ResponseWriter, _ *http.Request) (any, error) {
		data, err := json.MarshalIndent(store.ExportConfig(), "", "  ")
		scWhen(err == nil, func() {
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fmt.Sprintf("cybermonitor-config-%s.json", time.Now().Format("20060102-150405"))))
			scWriteRawJSON(w, http.StatusOK, data)
		})
		return nil, scWrap(err, http.StatusInternalServerError, "export failed")
	}))
	regAdmin("/api/v1/admin/config/import", scJSON(http.MethodPost, func(w http.ResponseWriter, r *http.Request, p ConfigTransferData) (any, error) {
		view, err := store.ImportConfig(p)
		return finishSave(w, r, view, err, "导入配置后", true)
	}))
	type alertTestReq struct {
		Webhook         string         `json:"webhook"`
		TelegramToken   string         `json:"telegram_token"`
		TelegramUserIDs []int64        `json:"telegram_user_ids"`
		TelegramUserID  int64          `json:"telegram_user_id"`
		Channel         *NotifyChannel `json:"channel"`
	}
	regAdmin("/api/v1/admin/alerts/test", scJSON(http.MethodPost, func(_ http.ResponseWriter, r *http.Request, req alertTestReq) (any, error) {
		siteTitle := store.SiteTitle()
		if req.Channel != nil {
			draft := cloneNotifyChannel(*req.Channel)
			if stored := store.NotifyChannelByID(draft.ID); stored != nil {
				draft = mergeNotifyChannelSecrets([]NotifyChannel{draft}, []NotifyChannel{*stored})[0]
			}
			ctx, cancel := context.WithTimeout(r.Context(), notifySendTimeout)
			defer cancel()
			started := time.Now()
			err := sendChannelTestMessage(ctx, draft, siteTitle)
			res := ChannelTestResult{At: time.Now().Unix(), Ok: err == nil, LatencyMs: time.Since(started).Milliseconds()}
			resp := map[string]any{"ok": res.Ok, "latency_ms": res.LatencyMs}
			scWhen(err != nil, func() { res.Error, resp["error"] = err.Error(), err.Error() })
			store.RecordChannelTest(draft.ID, res)
			return resp, nil
		}
		webhook, tgToken, tgIDs := cmp.Or(scTrim(req.Webhook), store.AlertWebhook()), scTrim(req.TelegramToken), normalizeTelegramUserIDs(req.TelegramUserIDs)
		scWhen(len(tgIDs) == 0 && req.TelegramUserID > 0, func() { tgIDs = []int64{req.TelegramUserID} })
		scWhen(tgToken == "" || len(tgIDs) == 0, func() {
			cfgTok, cfgIDs := store.TelegramSettings()
			tgToken, tgIDs = cmp.Or(tgToken, cfgTok), scIf(len(tgIDs) == 0, cfgIDs, tgIDs)
		})
		if webhook == "" && (tgToken == "" || len(tgIDs) == 0) {
			return nil, scErr(http.StatusBadRequest, "请先配置飞书或 Telegram 告警")
		}
		var errs []string
		scWhen(webhook != "", func() {
			n, err := newNotifier(NotifyChannel{ID: legacyFeishuChannelID, Type: notifyChannelTypeFeishu, Enabled: true, Secrets: map[string]string{"webhook": webhook}})
			scWhen(err == nil, func() {
				ctx, cancel := context.WithTimeout(context.Background(), notifySendTimeout)
				err = n.Send(ctx, NotifyMessage{Text: fmt.Sprintf("【%s】告警测试 %s", normalizeSiteTitle(siteTitle), time.Now().Format("2006-01-02 15:04:05"))})
				cancel()
			})
			scWhen(err != nil, func() { errs = append(errs, err.Error()) })
		})
		scWhen(tgToken != "" && len(tgIDs) > 0, func() { errs = append(errs, sendTelegramTest(tgToken, tgIDs, siteTitle)...) })
		return scOK, scCheck(len(errs) > 0, http.StatusBadRequest, strings.Join(errs, "; "))
	}))
	regAdmin("/api/v1/admin/alerts/rules/preview", scJSON(http.MethodPost, func(_ http.ResponseWriter, _ *http.Request, rule AlertRule) (any, error) {
		results, err := store.PreviewAlertRule(rule, time.Now())
		return map[string]any{"results": results}, err
	}))
	regAdmin("/api/v1/admin/ai/test", scHandleAIProvider(store, func(ctx context.Context, st AISettings, p string, c *AIProviderConfig) (any, error) {
		sel, err := resolveAIProviderSelection(st, p, c)
		if err != nil {
			return nil, err
		}
		return scOK, testAIProvider(ctx, sel.Provider, sel.Config)
	}))
	regAdmin("/api/v1/admin/ai/models", scHandleAIProvider(store, func(ctx context.Context, st AISettings, p string, c *AIProviderConfig) (any, error) {
		sel, err := resolveAIProviderSelectionForModels(st, p, c)
		if err != nil {
			return nil, err
		}
		models, err := listAIModels(ctx, sel.Provider, sel.Config)
		return map[string]any{"models": models}, err
	}))
	wsHandler := func(mode int) http.HandlerFunc {
		return scAPI("", func(w http.ResponseWriter, r *http.Request) (any, error) {
			isAdmin, adminSalt, adminExp := false, "", time.Time{}
			scope := scLow(scTrim(r.URL.Query().Get("scope")))
			if mode == 0 && scope == "admin" {
				return nil, scErr(http.StatusUnauthorized, "unauthorized")
			}
			strictAdmin := mode == 1 || (mode == 2 && scope == "admin")
			if mode == 1 || (mode == 2 && scope != "public") {
				explicit := extractExplicitToken(r)
				hasTok, sameOrig := extractToken(r) != "", explicit != "" || isSameOriginStrict(r, trusted)
				if strictAdmin && (!hasTok || !sameOrig) {
					return nil, scErr(http.StatusUnauthorized, "unauthorized")
				}
				if hasTok && sameOrig {
					claims, err := validateAdminJWTClaims(store, cfg.JWTSecret, r)
					if err != nil && (strictAdmin || explicit != "") {
						return nil, scErr(http.StatusUnauthorized, "unauthorized")
					}
					if err == nil {
						isAdmin = true
						scWhen(claims != nil, func() {
							adminSalt = claims.ID
							scWhen(claims.ExpiresAt != nil, func() { adminExp = claims.ExpiresAt.Time })
						})
					}
				}
			}
			releaseQuota := func() {}
			if !isAdmin {
				ip, ok := scDefaultedTrim(clientIPFromRequest(r, trusted), "unknown"), false
				scLock(&wsQuotaMu, func() {
					if wsQuotaTotal < publicWSGlobalLimit && wsQuotaPerIP[ip] < publicWSPerIPLimit {
						wsQuotaTotal++
						wsQuotaPerIP[ip]++
						ok = true
					}
				})
				if !ok {
					return nil, scErr(http.StatusServiceUnavailable, "too many connections")
				}
				releaseQuota = sync.OnceFunc(func() {
					scLock(&wsQuotaMu, func() {
						wsQuotaTotal = max(wsQuotaTotal-1, 0)
						wsQuotaPerIP[ip]--
						scDelIf(wsQuotaPerIP[ip] <= 0, wsQuotaPerIP, ip)
					})
				})
			}
			conn, err := (&websocket.Upgrader{EnableCompression: true, CheckOrigin: func(req *http.Request) bool {
				return !(isAdmin && extractExplicitToken(req) == "") || isSameOriginStrict(req, trusted)
			}}).Upgrade(w, r, nil)
			if err != nil {
				releaseQuota()
				return nil, nil
			}
			conn.SetReadLimit(wsMaxClientMessageBytes)
			_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
			conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(wsPongWait)) })
			buf, snapSalt, snapSeq := store.scSnapshotBufSeq(time.Now(), isAdmin)
			if isAdmin && scTrim(adminSalt) != scTrim(snapSalt) {
				buf.release()
				releaseQuota()
				_ = conn.Close()
				return nil, nil
			}
			client, err := hub.scAddBufWithOnClose(conn, scIf(isAdmin, adminVariant, publicVariantBalanced), adminSalt, adminExp, nil, buf, snapSeq, releaseQuota)
			buf.release()
			if err != nil {
				log.Printf("WebSocket 初始入队失败: %v", err)
				releaseQuota()
				_ = conn.Close()
				return nil, nil
			}
			client.onResume = func(target *hubClient, needSnap bool) bool {
				if isAdmin && !target.adminExpiresAt.IsZero() && !time.Now().Before(target.adminExpiresAt) {
					return true
				}
				if !needSnap {
					if isAdmin && scTrim(target.adminTokenSalt) != scTrim(store.Credentials().TokenSalt) {
						return true
					}
					target.enqueueNonBlocking(marshalWSControlMessage("pong", time.Now()))
					return false
				}
				b, curSalt, seq := store.scSnapshotBufSeq(time.Now(), isAdmin)
				defer b.release()
				if isAdmin && scTrim(target.adminTokenSalt) != scTrim(curSalt) {
					return true
				}
				if b != nil && seq >= target.lastSnapSeq {
					target.lastSnapSeq = seq
					if !target.scEnqueue(b.data, b, nil, true) {
						return true
					}
				}
				return false
			}
			go writeLoop(client, hub)
			go readLoop(client, hub)
			return nil, nil
		})
	}
	publicMux.HandleFunc("/ws", wsHandler(scIf(splitMode, 0, 2)))
	scWhen(splitMode, func() { adminMux.HandleFunc("/ws", wsHandler(1)) })
	publicStaticRoot, err1 := fs.Sub(webRoot, "public/assets")
	publicDistRoot, err2 := fs.Sub(webRoot, "dist/public/assets")
	adminDistRoot, err3 := fs.Sub(webRoot, "dist/admin")
	if err = cmp.Or(err1, err2, err3); err != nil {
		return publicMux, adminMux, err
	}
	publicCC := func(rel string) string {
		ext := strings.ToLower(path.Ext(rel))
		return scIf(ext == ".woff2" || ext == ".woff", "public, max-age=31536000, immutable", "public, max-age=0, must-revalidate")
	}
	publicAssets := map[string]*scEmbeddedAsset{}
	scLoadEmbeddedAssets(publicStaticRoot, publicCC, publicAssets)
	scLoadEmbeddedAssets(publicDistRoot, publicCC, publicAssets)
	adminCC := func(rel string) string {
		ext := strings.ToLower(path.Ext(rel))
		return scIf(scHashedAdminAsset.MatchString(rel) || ext == ".woff2" || ext == ".woff", "public, max-age=31536000, immutable", "public, max-age=0, must-revalidate")
	}
	adminAssets := map[string]*scEmbeddedAsset{}
	scLoadEmbeddedAssets(adminDistRoot, adminCC, adminAssets)
	for _, font := range scSharedFontAssets {
		if entry, ok := publicAssets[font]; ok {
			adminAssets["assets/"+font] = entry
		}
	}
	for _, lic := range scSharedLicenseAssets {
		if entry, ok := publicAssets[lic]; ok {
			adminAssets[lic] = entry
		}
	}
	assetsHandler := http.StripPrefix("/assets/", scServeEmbeddedAssets(publicAssets, publicStaticRoot, nil))
	adminDistFS := scServeEmbeddedAssets(adminAssets, adminDistRoot, http.FileServer(http.FS(adminDistRoot)))
	regBoth("/assets/", assetsHandler.ServeHTTP)
	scWhen(!splitMode, func() {
		publicMux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/dashboard" {
				http.NotFound(w, r)
				return
			}
			http.Redirect(w, r, forwardedPrefixedPath(r, "/", trusted), http.StatusFound)
		})
	})
	injectTag := func(doc, marker, tag string, after bool) string {
		return scIf(strings.Contains(doc, marker), strings.Replace(doc, marker, scIf(after, marker+tag, tag+marker), 1), tag+doc)
	}
	handleAdmin := func(w http.ResponseWriter, r *http.Request) bool {
		adminPath := store.AdminPath()
		adminPrefix := adminPath + "/"
		if r.URL.Path == adminPath {
			http.Redirect(w, r, forwardedPrefixedPath(r, adminPrefix, trusted), http.StatusFound)
			return true
		}
		if r.URL.Path == adminPrefix {
			doc, err := scAdminIndexHTML()
			if err != nil {
				scWriteErr(w, http.StatusInternalServerError, "admin app not found")
				return true
			}
			doc = strings.Replace(doc, "<title>CyberMonitor 管理后台</title>", "<title>"+html.EscapeString(normalizeSiteTitle(store.SiteTitle())+" 管理后台")+"</title>", 1)
			ps, bm := store.PublicSettings(), map[string]string{}
			for _, kv := range [][2]string{{"site_title", ps.SiteTitle}, {"site_icon", ps.SiteIcon}, {"site_background_image", ps.SiteBackgroundImage}, {"home_title", ps.HomeTitle}, {"home_subtitle", ps.HomeSubtitle}, {"locale", ps.Locale}, {"version", store.buildVersion}, {"commit", store.buildCommit}} {
				scWhen(kv[1] != "", func() { bm[kv[0]] = kv[1] })
			}
			bp := map[string]any{"settings": bm}
			if pfx := forwardedPrefix(r, trusted); pfx != "" {
				bp["base_path"] = pfx
			}
			if data, err := json.Marshal(bp); err == nil {
				doc = injectTag(doc, "</head>", `<meta name="cm-admin-boot" content="`+base64.StdEncoding.EncodeToString(data)+`" />`, false)
			}
			writeHTML(w, doc)
			return true
		}
		if !strings.HasPrefix(r.URL.Path, adminPrefix) {
			return false
		}
		next := r.Clone(r.Context())
		next.URL.Path = "/" + strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, adminPrefix), "/")
		scSetIf(r.URL.RawPath != "", &next.URL.RawPath, "/"+strings.TrimPrefix(strings.TrimPrefix(r.URL.RawPath, adminPrefix), "/"))
		adminDistFS.ServeHTTP(w, next)
		return true
	}
	if splitMode {
		adminMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			scWhen(!handleAdmin(w, r), func() { http.NotFound(w, r) })
		})
	}
	publicMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !splitMode && handleAdmin(w, r) {
			return
		}
		if r.URL.Path != "/" && !(splitMode && r.URL.Path == "/dashboard") {
			http.NotFound(w, r)
			return
		}
		doc, err := scPublicIndexHTML()
		if err != nil {
			scWriteErr(w, http.StatusInternalServerError, "index not found")
			return
		}
		if prefix := forwardedPrefix(r, trusted); prefix != "" {
			doc = injectTag(doc, "<head>", `<base href="`+html.EscapeString(prefix+"/")+`" />`, true)
		}
		writeHTML(w, doc)
	})
	return publicMux, adminMux, nil
}
type scEmbeddedAsset struct {
	data, gzipData           []byte
	contentType, etag, cache string
}

func scEmbeddedAssetContentType(rel string) string {
	ext := strings.ToLower(path.Ext(rel))
	switch ext {
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".txt":
		return "text/plain; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".ico":
		return "image/x-icon"
	case ".png":
		return "image/png"
	case ".webp":
		return "image/webp"
	default:
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}

func scIsCompressibleAssetType(ct string) bool {
	base, _, _ := strings.Cut(ct, ";")
	return slices.Contains([]string{"text/css", "text/javascript", "application/javascript", "application/json", "image/svg+xml", "text/plain"}, scLow(base))
}

func scPrecompressedGzip(sum [32]byte, data []byte) []byte {
	if v, ok := scGzipAssetCache.Load(sum); ok {
		return v.([]byte)
	}
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err == nil {
		_, err = gz.Write(data)
		if closeErr := gz.Close(); err == nil {
			err = closeErr
		}
	}
	var out []byte
	if err == nil && buf.Len() > 0 && buf.Len() < len(data) {
		out = buf.Bytes()
	}
	actual, _ := scGzipAssetCache.LoadOrStore(sum, out)
	return actual.([]byte)
}

func scEnsureVary(h http.Header, token string) {
	for _, v := range h.Values("Vary") {
		for v != "" {
			var part string
			part, v, _ = strings.Cut(v, ",")
			if strings.EqualFold(scTrim(part), token) {
				return
			}
		}
	}
	h.Add("Vary", token)
}

func scLoadEmbeddedAssets(root fs.FS, ccFor func(string) string, dst map[string]*scEmbeddedAsset) {
	if root == nil {
		return
	}
	_ = fs.WalkDir(root, ".", func(rel string, d fs.DirEntry, err error) error {
		if cleaned := strings.TrimPrefix(path.Clean("/"+rel), "/"); err == nil && !d.IsDir() && cleaned != "" && !strings.EqualFold(path.Ext(cleaned), ".html") {
			if data, err := fs.ReadFile(root, rel); err == nil {
				sum := sha256.Sum256(data)
				ct := scEmbeddedAssetContentType(cleaned)
				var gz []byte
				if len(data) >= 1024 && scIsCompressibleAssetType(ct) {
					gz = scPrecompressedGzip(sum, data)
				}
				dst[cleaned] = &scEmbeddedAsset{
					data:        data,
					gzipData:    gz,
					contentType: ct,
					etag:        fmt.Sprintf(`W/"%x"`, sum[:8]),
					cache:       ccFor(cleaned),
				}
			}
		}
		return nil
	})
}

func scServeEmbeddedAssets(assets map[string]*scEmbeddedAsset, fallbackRoot fs.FS, fallback http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		entry, ok := assets[rel]
		if !ok {
			w.Header().Set("Cache-Control", "no-store")
			if fallback == nil || rel == "" {
				http.NotFound(w, r)
				return
			}
			if fallbackRoot != nil {
				info, err := fs.Stat(fallbackRoot, rel)
				if err != nil || info.IsDir() {
					http.NotFound(w, r)
					return
				}
			}
			fallback.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		hdr := w.Header()
		hdr.Set("Cache-Control", entry.cache)
		hdr.Set("ETag", entry.etag)
		if len(entry.gzipData) > 0 {
			scEnsureVary(hdr, "Accept-Encoding")
		}
		if inm, target := scTrim(r.Header.Get("If-None-Match")), strings.TrimPrefix(scTrim(entry.etag), "W/"); r.Header.Get("Range") == "" && inm != "" && target != "" &&
			slices.ContainsFunc(strings.Split(inm, ","), func(p string) bool {
				c := scTrim(p)
				return c == "*" || (c != "" && strings.TrimPrefix(c, "W/") == target)
			}) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		hdr.Set("Content-Type", entry.contentType)
		if r.Header.Get("Range") != "" {
			http.ServeContent(w, r, path.Base(rel), time.Time{}, bytes.NewReader(entry.data))
			return
		}
		body := entry.data
		if len(entry.gzipData) > 0 && acceptsGzip(r) {
			hdr.Set("Content-Encoding", "gzip")
			body = entry.gzipData
		}
		hdr.Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	})
}
func scIf[T any](cond bool, a, b T) T {
	if cond {
		return a
	}
	return b
}
func scErrIf(cond bool, msg string) error {
	if cond {
		return errors.New(msg)
	}
	return nil
}
func scLogErr(format string, err error) { scWhen(err != nil, func() { log.Printf(format, err) }) }
func scDo[T any](err *error, fn func() (T, error)) (v T) {
	scWhen(*err == nil, func() { v, *err = fn() })
	return v
}
func scDoE(err *error, fn func() error) { scWhen(*err == nil, func() { *err = fn() }) }
func scClonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
func scCloneMap[K comparable, V any](m map[K]V) map[K]V {
	if len(m) == 0 {
		return nil
	}
	return maps.Clone(m)
}
func scCloneMapNonNil[K comparable, V any](m map[K]V, fn func(V) V) map[K]V {
	out := make(map[K]V, len(m))
	for k, v := range m {
		scWhen(fn != nil, func() { v = fn(v) })
		out[k] = v
	}
	return out
}
func scOnce[K comparable](seen map[K]struct{}, k K) bool {
	_, ok := seen[k]
	seen[k] = struct{}{}
	return !ok
}
func scInitMap[K comparable, V any](m *map[K]V) { scWhen(*m == nil, func() { *m = map[K]V{} }) }
func scPut[K comparable, V any](m *map[K]V, k K, v V) {
	scInitMap(m)
	(*m)[k] = v
}
func scLock(mu sync.Locker, fn func()) {
	mu.Lock()
	defer mu.Unlock()
	fn()
}
func scIndexBy[T any, K comparable](items []T, key func(T) K) map[K]T {
	out := make(map[K]T, len(items))
	for _, it := range items {
		out[key(it)] = it
	}
	return out
}
func scIndexStr[T any](items []T, key func(T) string) map[string]T {
	out := make(map[string]T, len(items))
	for _, it := range items {
		if k := scTrim(key(it)); k != "" {
			out[k] = it
		}
	}
	return out
}
func scJSONCopyMap[A, B any](src map[string]*A, post func(*B)) map[string]*B {
	out := make(map[string]*B, len(src))
	for id, v := range src {
		dst := new(B)
		if v != nil {
			if raw, err := json.Marshal(v); err == nil {
				_ = json.Unmarshal(raw, dst)
			}
			post(dst)
		}
		out[id] = dst
	}
	return out
}
func scUnescapePath(cur string, maxRounds int, reject func(string) bool) (string, bool) {
	for i := range maxRounds {
		next, err := url.PathUnescape(cur)
		if err != nil {
			return "", false
		}
		if next == cur {
			return cur, true
		}
		if reject != nil && (i == maxRounds-1 || reject(next)) {
			return "", false
		}
		cur = next
	}
	return cur, true
}
func scDefaultedTrim(v, fb string) string { return cmp.Or(strings.TrimSpace(v), fb) }
func scHasCtrl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
func normalizeResourceHistoryDays(d int) int {
	return scIf(history.ValidResourceRetentionDays(d), d, 7)
}
func (s *AlertedState) UnmarshalJSON(data []byte) error {
	type alias AlertedState
	var a alias
	var legacy struct {
		DeliveredFeishu   bool `json:"delivered_feishu,omitempty"`
		DeliveredTelegram bool `json:"delivered_telegram,omitempty"`
	}
	if err := cmp.Or(json.Unmarshal(data, &a), json.Unmarshal(data, &legacy)); err != nil {
		return err
	}
	*s = AlertedState(a)
	scWhen(legacy.DeliveredFeishu, func() { scPut(&s.Delivered, legacyFeishuChannelID, true) })
	scWhen(legacy.DeliveredTelegram, func() { scPut(&s.Delivered, legacyTelegramChannelID, true) })
	return nil
}
func (r *AlertRule) UnmarshalJSON(data []byte) error {
	type alias AlertRule
	p := struct {
		*alias
		NotifyRecover *bool `json:"notify_recover"`
	}{alias: (*alias)(r)}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	err := dec.Decode(&p)
	scWhen(err == nil, func() { r.NotifyRecover = p.NotifyRecover == nil || *p.NotifyRecover })
	return err
}
func ResetAdminPassword(dataDir string) (ResetResult, error) {
	if scTrim(dataDir) == "" {
		return ResetResult{}, errors.New("data dir required")
	}
	lockFile, err := tryLockFile(filepath.Join(dataDir, "server.lock"))
	if err != nil {
		return ResetResult{}, err
	}
	defer lockFile.Close()
	dataPath := filepath.Join(dataDir, "state.json")
	payload, loaded, err := loadPersistedData(dataPath)
	scWhen(err == nil && !loaded, func() {
		payload.Settings = scDo(&err, func() (Settings, error) { return initSettings(Config{}) })
		payload = applyPersistedDataDefaults(payload)
	})
	newPass := scDo(&err, func() (string, error) { return randomToken(adminTokenLength) })
	tokenSalt := scDo(&err, func() (string, error) { return randomToken(adminTokenLength) })
	newHash := scDo(&err, func() (string, error) { return hashPassword(newPass) })
	scDoE(&err, func() error {
		payload.Settings.AdminPass, payload.Settings.TokenSalt, payload.Settings.AdminAuth.PasswordLoginEnabled = newHash, tokenSalt, true
		return savePersistedData(dataPath, payload)
	})
	return scIf(err == nil, ResetResult{payload.Settings.AdminUser, newPass, payload.Settings.AdminPath}, ResetResult{}), err
}
func strictUnmarshalJSON(data []byte, target any) error {
	trailing, err := history.DecodeFirstJSONValue(data, target)
	return cmp.Or(err, scErrIf(trailing, "extra content after JSON value"))
}
func loadPersistedData(path string) (PersistedData, bool, error) {
	p, ok, err := readPersistedDataFile(path)
	if ok {
		return p, true, nil
	}
	bak, ok2, err2 := readPersistedDataFile(path + ".bak")
	if !ok2 {
		return p, false, errors.Join(scWhenE(err != nil, func() error { return fmt.Errorf("读取 %s 失败: %w", path, err) }), scWhenE(err2 != nil, func() error { return fmt.Errorf("读取备份 %s 失败: %w", path+".bak", err2) }))
	}
	if err != nil {
		log.Printf("读取 %s 失败（%v），从备份 %s 恢复", path, err, path+".bak")
		if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			log.Printf("移除损坏的主文件 %s 失败（%v）", path, rmErr)
		}
	} else {
		log.Printf("主文件 %s 缺失，已从备份 %s 恢复数据，下次持久化将写回主文件", path, path+".bak")
	}
	return bak, true, nil
}
func readPersistedDataFile(path string) (PersistedData, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PersistedData{}, false, scIf(errors.Is(err, os.ErrNotExist), nil, err)
	}
	var payload PersistedData
	var probe struct {
		Profiles map[string]json.RawMessage `json:"profiles"`
		Settings struct {
			AISettings json.RawMessage `json:"ai_settings"`
		} `json:"settings"`
	}
	scDoE(&err, func() error { return strictUnmarshalJSON(data, &payload) })
	scDoE(&err, func() error { return strictUnmarshalJSON(data, &probe) })
	scDoE(&err, func() error { return migrateLegacyProfileTests(probe.Profiles, &payload) })
	scDoE(&err, func() error {
		if len(probe.Settings.AISettings) == 0 {
			return nil
		}
		var legacy struct {
			DefaultProvider  string           `json:"default_provider"`
			OpenAICompatible AIProviderConfig `json:"openai_compatible"`
		}
		if err := strictUnmarshalJSON(probe.Settings.AISettings, &legacy); err != nil {
			return err
		}
		const compatID = "legacy-openai-compatible"
		c := legacy.OpenAICompatible
		hasCompat := scTrim(c.APIKey) != "" || scTrim(c.BaseURL) != "" || scTrim(c.Model) != ""
		scAppendIf(hasCompat && !slices.ContainsFunc(payload.Settings.AISettings.OpenAICompatibles, func(it AIProviderProfile) bool { return scTrim(it.ID) == compatID }), &payload.Settings.AISettings.OpenAICompatibles, AIProviderProfile{ID: compatID, Name: "OpenAI 兼容", AIProviderConfig: c})
		if p := normalizeAIProviderName(legacy.DefaultProvider); scTrim(payload.Settings.AISettings.CommandProvider) == "" && p != "" {
			payload.Settings.AISettings.CommandProvider = scIf(p == aiProviderOpenAICompatible && hasCompat, aiProviderOpenAICompatible+":"+compatID, p)
		}
		return nil
	})
	if err != nil {
		return PersistedData{}, false, err
	}
	payload.Nodes = normalizeNodeIDMap("nodes", payload.Nodes)
	for id, node := range payload.Nodes {
		node.Stats.NodeID = id
		payload.Nodes[id] = node
	}
	payload.OfflineSessions, payload.Alerted, payload.AlertStates = normalizeNodeIDMap("offline_sessions", payload.OfflineSessions), normalizeNodeIDMap("alerted", payload.Alerted), normalizeAlertStates(payload.AlertStates)
	if len(payload.Settings.GroupTree) == 0 && len(payload.Settings.Groups) > 0 {
		payload.Settings.GroupTree = buildGroupTree(payload.Settings.Groups)
		payload.Settings.Groups = flattenGroupTree(payload.Settings.GroupTree)
	} else if len(payload.Settings.GroupTree) > 0 {
		payload.Settings.GroupTree = normalizeGroupTree(payload.Settings.GroupTree)
		payload.Settings.Groups = flattenGroupTree(payload.Settings.GroupTree)
	}
	if payload.Profiles, err = (&Store{settings: cloneSettings(payload.Settings), nodes: payload.Nodes}).normalizeProfilesForImportLocked(normalizeNodeIDMap("profiles", payload.Profiles), nil); err != nil {
		return PersistedData{}, false, err
	}
	if payload.PendingHistoryClear || len(payload.PendingHistoryDeletes) == 0 {
		payload.PendingHistoryDeletes = nil
		return payload, true, nil
	}
	seen := map[string]struct{}{}
	out := scFilterMap(payload.PendingHistoryDeletes, func(raw string) (string, bool) {
		id, err := history.NormalizeNodeID(raw)
		scWhen(err != nil || id == "", func() { log.Printf("忽略 pending_history_deletes 中非法的节点 ID: %q", raw) })
		return id, err == nil && id != "" && scOnce(seen, id)
	})
	sort.Strings(out)
	payload.PendingHistoryDeletes = out
	return payload, true, nil
}
func savePersistedData(path string, payload PersistedData) error {
	newPath, err := path+".new", error(nil)
	data := scDo(&err, func() ([]byte, error) { return json.Marshal(payload) })
	scDoE(&err, func() error { return history.WriteFileAtomic(newPath, append(data, '\n')) })
	if err != nil {
		return err
	}
	if err := os.Rename(path, path+".bak"); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("轮转备份 %s 失败（%v），继续写入主文件", path+".bak", err)
	}
	if err := os.Rename(newPath, path); err != nil {
		_ = os.Remove(newPath)
		return err
	}
	if f, err := os.Open(filepath.Dir(path)); err == nil {
		if err := f.Sync(); err != nil && runtime.GOOS != "windows" {
			log.Printf("同步目录 %s 失败（%v），掉电后最近的持久化可能回退", filepath.Dir(path), err)
		}
		_ = f.Close()
	}
	return nil
}
func applyPersistedDataDefaults(p PersistedData) PersistedData {
	scInitMap(&p.Profiles)
	scInitMap(&p.Nodes)
	scInitMap(&p.OfflineSessions)
	scInitMap(&p.Alerted)
	scInitMap(&p.AlertStates)
	return p
}
func normalizeNodeIDMap[V any](prefix string, items map[string]V) map[string]V {
	out, pending := make(map[string]V, len(items)), make([]string, 0, len(items))
	for raw, item := range items {
		if id, err := history.NormalizeNodeID(raw); err != nil || id == "" {
			log.Printf("忽略 %s 中非法的节点 ID: %q", prefix, raw)
		} else if raw == id {
			out[id] = item
		} else {
			pending = append(pending, raw)
		}
	}
	sort.Strings(pending)
	for _, raw := range pending {
		if id, _ := history.NormalizeNodeID(raw); scHas(out, id) {
			log.Printf("忽略 %s 中的节点 ID %q：规范化为 %q 后与既有条目冲突", prefix, raw, id)
		} else {
			out[id] = items[raw]
		}
	}
	return out
}
func migrateLegacyProfileTests(rawProfiles map[string]json.RawMessage, payload *PersistedData) error {
	if payload == nil || len(payload.Profiles) == 0 {
		return nil
	}
	payload.Settings.TestCatalog = slices.Clip(payload.Settings.TestCatalog[:min(len(payload.Settings.TestCatalog), maxTestCatalogItems)])
	scSetIf(payload.Settings.TestCatalog == nil, &payload.Settings.TestCatalog, []TestCatalogItem{})
	catKey := func(name, typ, host string, port int) string {
		k := scLow(typ)
		return scIf(scTrim(host) == "", "", strings.ToLower(fmt.Sprintf("%s|%s|%s|%d", scTrim(name), k, scTrim(host), scIf(k == "icmp", 0, port))))
	}
	catIdx := map[string]TestCatalogItem{}
	for _, it := range payload.Settings.TestCatalog {
		if k := catKey(it.Name, it.Type, it.Host, it.Port); k != "" && !scHas(catIdx, k) {
			catIdx[k] = it
		}
	}
	for nodeID, raw := range rawProfiles {
		var p struct {
			Tests []metrics.NetworkTestConfig `json:"tests,omitempty"`
		}
		if err := strictUnmarshalJSON(raw, &p); err != nil {
			return err
		}
		profile := payload.Profiles[nodeID]
		if len(p.Tests) == 0 || profile == nil {
			continue
		}
		if len(profile.TestSelections) > 0 {
			if profile.TestSelections = normalizeTestSelections(payload.Settings.TestCatalog, profile.TestSelections); len(profile.TestSelections) > 0 {
				continue
			}
		}
		sels, seen := make([]TestSelection, 0, len(p.Tests)), map[string]struct{}{}
		for _, t := range p.Tests {
			cand := TestCatalogItem{Name: scTrim(t.Name), Type: scLow(t.Type), Host: scTrim(t.Host), Port: t.Port, IntervalSec: t.IntervalSec}
			if cand.Host == "" {
				continue
			}
			scSetIf(cand.Type != "icmp" && cand.Type != "tcp", &cand.Type, scIf(cand.Port > 0, "tcp", "icmp"))
			cand.Port, cand.Name = scIf(cand.Type == "icmp", 0, cand.Port), cmp.Or(cand.Name, cand.Host)
			item, ok := catIdx[catKey(cand.Name, cand.Type, cand.Host, cand.Port)]
			if !ok {
				norm, err := normalizeTestCatalog([]TestCatalogItem{cand})
				if err != nil || len(norm) == 0 || len(payload.Settings.TestCatalog) >= maxTestCatalogItems {
					continue
				}
				id, err := randomToken(10)
				if err != nil {
					return err
				}
				item, item.ID = norm[0], id
				payload.Settings.TestCatalog = append(payload.Settings.TestCatalog, item)
				catIdx[catKey(item.Name, item.Type, item.Host, item.Port)] = item
			}
			scAppendIf(item.ID != "" && scOnce(seen, item.ID), &sels, TestSelection{item.ID, t.IntervalSec})
		}
		scWhen(len(sels) > 0, func() { profile.TestSelections = normalizeTestSelections(payload.Settings.TestCatalog, sels) })
	}
	return nil
}
func cloneProfiles(profiles map[string]*NodeProfile) map[string]*NodeProfile {
	out := make(map[string]*NodeProfile, len(profiles))
	for id, p := range profiles {
		scWhen(p != nil, func() { out[id] = scPtr(cloneNodeProfileValue(p)) })
	}
	return out
}
func cloneNodeProfileValue(p *NodeProfile) NodeProfile {
	if p == nil {
		return NodeProfile{}
	}
	cp := *p
	cp.Tags, cp.Groups, cp.TestSelections = slices.Clone(p.Tags), slices.Clone(p.Groups), slices.Clone(p.TestSelections)
	cp.AgentUpdate, cp.TrafficCounter, cp.AlertEnabled = scClonePtr(p.AgentUpdate), scClonePtr(p.TrafficCounter), scClonePtr(p.AlertEnabled)
	return cp
}
func cloneFloat64Ptr(raw *float64) *float64                { return scClonePtr(raw) }
func cloneNotifyBoolMap(m map[string]bool) map[string]bool { return scCloneMap(m) }
func initSettings(cfg Config) (Settings, error) {
	p, user, pass, salt := scTrim(cfg.AdminPath), scTrim(cfg.AdminUser), scTrim(cfg.AdminPass), ""
	norm, nErr := normalizeAdminPath(p)
	p, genPass := scIf(p != "" && nErr == nil, norm, ""), pass == ""
	var err error
	for _, d := range []*string{&p, &user, &pass, &salt} {
		scWhen(*d == "", func() { *d = scDo(&err, func() (string, error) { return randomToken(adminTokenLength) }) })
	}
	scWhen(err == nil && p[0] != '/', func() { p = "/" + p })
	passHash := scDo(&err, func() (string, error) {
		h, e := hashPassword(pass)
		return h, scWhenE(e != nil, func() error { return fmt.Errorf("hash admin password: %w", e) })
	})
	if err != nil {
		return Settings{}, err
	}
	st := Settings{
		AdminPath: p, AdminUser: user, AdminPass: passHash, AdminPassPlain: scIf(genPass, pass, ""), TokenSalt: salt,
		AuthToken: cfg.JWTSecret, AgentToken: cfg.AgentToken, SiteTitle: defaultSiteTitle, HomeTitle: defaultHomeTitle,
		HomeSubtitle: defaultHomeSub, Locale: defaultLocale, AlertOfflineSec: defaultAlertOfflineSec, AlertTelegramUserIDs: []int64{},
		LoginFailLimit: defaultLoginFailLimit, LoginFailWindowSec: defaultLoginFailWindow, LoginLockSec: defaultLoginLockSec,
		AdminAuth: defaultAdminAuthSettings(), AISettings: defaultAISettings(), Groups: []string{}, GroupTree: []GroupNode{},
		TestCatalog: []TestCatalogItem{}, ResourceHistoryDays: 7,
	}
	ensureOfflineAlertRule(&st)
	return st, nil
}
func mergeSettings(ex, fb Settings) (Settings, error) {
	if ex.AgentToken == "" && ex.AuthToken != "" {
		ex.AgentToken, ex.AuthToken = ex.AuthToken, scIf(fb.AuthToken != "" && fb.AuthToken != ex.AuthToken, fb.AuthToken, ex.AuthToken)
	}
	for _, p := range [][2]*string{
		{&ex.AdminPath, &fb.AdminPath}, {&ex.AdminUser, &fb.AdminUser}, {&ex.AdminPass, &fb.AdminPass}, {&ex.TokenSalt, &fb.TokenSalt},
		{&ex.AuthToken, &fb.AuthToken}, {&ex.AgentToken, &fb.AgentToken}, {&ex.Locale, &fb.Locale},
	} {
		*p[0] = scDefaultedTrim(*p[0], scTrim(*p[1]))
	}
	for _, p := range [][2]*string{
		{&ex.AgentEndpoint, &fb.AgentEndpoint}, {&ex.SiteTitle, &fb.SiteTitle},
		{&ex.HomeTitle, &fb.HomeTitle}, {&ex.HomeSubtitle, &fb.HomeSubtitle}, {&ex.SiteIcon, &fb.SiteIcon}, {&ex.AlertTelegramToken, &fb.AlertTelegramToken},
	} {
		*p[0] = cmp.Or(*p[0], *p[1])
	}
	for _, p := range [][2]*int64{{&ex.AlertOfflineSec, &fb.AlertOfflineSec}, {&ex.LoginFailWindowSec, &fb.LoginFailWindowSec}, {&ex.LoginLockSec, &fb.LoginLockSec}} {
		*p[0] = min(scIf(*p[0] <= 0, *p[1], *p[0]), int64(maxDurationSettingSec))
	}
	ex.Locale, ex.LoginFailLimit, ex.AdminAuth = normalizeLocale(ex.Locale), cmp.Or(ex.LoginFailLimit, fb.LoginFailLimit), mergeAdminAuthSettings(ex.AdminAuth, fb.AdminAuth)
	scWhen(len(ex.AlertTelegramUserIDs) == 0 && ex.AlertTelegramUserID > 0, func() { ex.AlertTelegramUserIDs = []int64{ex.AlertTelegramUserID} })
	ex.AlertTelegramUserID = 0
	scWhen(len(ex.AlertTelegramUserIDs) > 0, func() { ex.AlertTelegramUserIDs = normalizeTelegramUserIDs(ex.AlertTelegramUserIDs) })
	scWhen(scTrim(ex.AlertTelegramToken) == "" || len(ex.AlertTelegramUserIDs) == 0, func() { ex.AlertTelegramToken, ex.AlertTelegramUserIDs = "", []int64{} })
	var err error
	if ex.AISettings, err = mergeAISettings(ex.AISettings, fb.AISettings); err != nil {
		return Settings{}, err
	}
	ex.Groups = scIf(ex.Groups == nil, fb.Groups, ex.Groups)
	scWhen(len(ex.GroupTree) == 0, func() { ex.GroupTree = buildGroupTree(ex.Groups) })
	ex.Groups, ex.ResourceHistoryDays, ex.TestCatalog = flattenGroupTree(ex.GroupTree), normalizeResourceHistoryDays(ex.ResourceHistoryDays), scIf(ex.TestCatalog == nil, fb.TestCatalog, ex.TestCatalog)
	migrateLegacyNotifyChannels(&ex)
	syncLegacyAlertFieldsFromChannels(&ex)
	ensureOfflineAlertRule(&ex)
	return ex, nil
}
func migrateLegacyNotifyChannels(st *Settings) {
	if len(st.NotifyChannels) > 0 {
		return
	}
	w, tok := scTrim(st.AlertWebhook), scTrim(st.AlertTelegramToken)
	scAppendIf(w != "", &st.NotifyChannels, NotifyChannel{ID: legacyFeishuChannelID, Type: notifyChannelTypeFeishu, Name: "飞书", Enabled: true, Secrets: map[string]string{"webhook": w}})
	scAppendIf(tok != "" && len(st.AlertTelegramUserIDs) > 0, &st.NotifyChannels, NotifyChannel{ID: legacyTelegramChannelID, Type: notifyChannelTypeTelegram, Name: "Telegram", Enabled: true, Config: map[string]string{"chat_ids": joinTelegramChatIDs(st.AlertTelegramUserIDs)}, Secrets: map[string]string{"bot_token": tok}})
}
func syncLegacyAlertFieldsFromChannels(st *Settings) {
	st.AlertWebhook, st.AlertTelegramToken, st.AlertTelegramUserIDs = "", "", nil
	for _, ch := range st.NotifyChannels {
		if ch.Enabled && ch.Type == notifyChannelTypeFeishu && st.AlertWebhook == "" {
			st.AlertWebhook = scTrim(ch.Secrets["webhook"])
		} else if ch.Enabled && ch.Type == notifyChannelTypeTelegram && st.AlertTelegramToken == "" {
			if tok, ids := scTrim(ch.Secrets["bot_token"]), normalizeTelegramUserIDs(parseNotifyChatIDs(ch.Config["chat_ids"])); tok != "" && len(ids) > 0 {
				st.AlertTelegramToken, st.AlertTelegramUserIDs = tok, ids
			}
		}
	}
}
func scSetNotifyMap(m *map[string]string, k, v string) {
	if v = scTrim(v); v == "" {
		delete(*m, k)
	} else {
		scPut(m, k, v)
	}
}
func scUpsertLegacyChannel(st *Settings, id, chType, name string, active bool, cfg, secrets map[string]string) {
	if i := slices.IndexFunc(st.NotifyChannels, func(ch NotifyChannel) bool { return ch.ID == id }); i >= 0 {
		if !active {
			st.NotifyChannels = slices.Delete(st.NotifyChannels, i, i+1)
			return
		}
		ch := &st.NotifyChannels[i]
		ch.Type, ch.Enabled = chType, true
		for k, v := range cfg {
			scSetNotifyMap(&ch.Config, k, v)
		}
		for k, v := range secrets {
			scSetNotifyMap(&ch.Secrets, k, v)
		}
		return
	}
	scAppendIf(active, &st.NotifyChannels, NotifyChannel{ID: id, Type: chType, Name: name, Enabled: true, Config: cfg, Secrets: secrets})
}
func normalizeNotifyChannelType(raw string) string {
	return scIf(scHas(scNotifyTypes, scLow(raw)), scLow(raw), "")
}
func scUniqueTokenID(seen map[string]struct{}, id, prefix string) (string, error) {
	for {
		if id != "" && scOnce(seen, id) {
			return id, nil
		}
		tok, err := randomToken(10)
		if err != nil {
			return "", err
		}
		id = prefix + tok
	}
}
func normalizeNotifyChannels(channels []NotifyChannel) ([]NotifyChannel, error) {
	if len(channels) == 0 {
		return nil, nil
	}
	trimMap := func(raw map[string]string) map[string]string {
		out := make(map[string]string, len(raw))
		for _, k := range slices.Sorted(maps.Keys(raw)) {
			if tk, v := scTrim(k), scTrim(raw[k]); tk != "" && v != "" {
				out[tk] = v
			}
		}
		return scIf(len(out) == 0, nil, out)
	}
	seen, out := make(map[string]struct{}, len(channels)), make([]NotifyChannel, 0, len(channels))
	for _, ch := range channels {
		chType := normalizeNotifyChannelType(ch.Type)
		if chType == "" {
			return nil, fmt.Errorf("不支持的通知渠道类型: %q", scTrim(ch.Type))
		}
		id, err := scUniqueTokenID(seen, scTrim(ch.ID), "c_")
		if err != nil {
			return nil, err
		}
		out = append(out, NotifyChannel{ID: id, Type: chType, Name: cmp.Or(scTrim(ch.Name), chType), Enabled: ch.Enabled, Config: trimMap(ch.Config), Secrets: trimMap(ch.Secrets), LastTest: ch.LastTest})
	}
	return out, nil
}
func cloneNotifyChannel(ch NotifyChannel) NotifyChannel {
	ch.Config, ch.Secrets, ch.SecretsSet, ch.LastTest = scCloneMap(ch.Config), scCloneMap(ch.Secrets), scCloneMap(ch.SecretsSet), scClonePtr(ch.LastTest)
	return ch
}
func scMergeNotifyChannels(incoming, existing []NotifyChannel, honorClear, preserveRecipients bool) []NotifyChannel {
	if len(incoming) == 0 {
		return nil
	}
	normPort := func(raw string) string {
		t := scTrim(raw)
		p, err := strconv.Atoi(t)
		return scIf(t == "", strconv.Itoa(defaultEmailPort), scIf(err == nil && p >= 1 && p <= 65535, strconv.Itoa(p), t))
	}
	sameEP := func(in, st NotifyChannel) bool {
		t := normalizeNotifyChannelType(in.Type)
		if t == "" || t != normalizeNotifyChannelType(st.Type) {
			return false
		}
		switch t {
		case notifyChannelTypeTelegram:
			return sameAIBaseURL(scDefaultedTrim(in.Config["api_endpoint"], defaultTelegramAPIEndpoint), scDefaultedTrim(st.Config["api_endpoint"], defaultTelegramAPIEndpoint))
		case notifyChannelTypeBark:
			return sameAIBaseURL(scDefaultedTrim(in.Config["server_url"], defaultBarkServerURL), scDefaultedTrim(st.Config["server_url"], defaultBarkServerURL))
		case notifyChannelTypeEmail:
			return strings.EqualFold(scTrim(in.Config["host"]), scTrim(st.Config["host"])) && normPort(in.Config["port"]) == normPort(st.Config["port"])
		}
		inW, stW := scTrim(in.Secrets["webhook"]), scTrim(st.Secrets["webhook"])
		return inW == "" || stW == "" || inW == stW
	}
	byID := scIndexBy(existing, func(ch NotifyChannel) string { return ch.ID })
	return scCloneSliceFn(incoming, func(it *NotifyChannel) {
		*it = cloneNotifyChannel(*it)
		cleared := map[string]struct{}{}
		scWhen(honorClear, func() {
			for _, k := range it.SecretsClear {
				if k = scTrim(k); k != "" {
					cleared[k] = struct{}{}
					delete(it.Secrets, k)
				}
			}
		})
		stored, ok := byID[it.ID]
		if !ok {
			return
		}
		scWhen(sameEP(*it, stored), func() {
			for k, v := range stored.Secrets {
				scWhen(!scHas(cleared, k) && scTrim(it.Secrets[k]) == "" && scTrim(v) != "", func() { scSetNotifyMap(&it.Secrets, k, v) })
			}
		})
		scWhen(preserveRecipients && normalizeNotifyChannelType(it.Type) == normalizeNotifyChannelType(stored.Type), func() {
			for _, k := range []string{"chat_ids", "to"} {
				scWhen(scTrim(it.Config[k]) == "" && scTrim(stored.Config[k]) != "", func() { scSetNotifyMap(&it.Config, k, stored.Config[k]) })
			}
		})
	})
}
func mergeNotifyChannelSecrets(a, b []NotifyChannel) []NotifyChannel {
	return scMergeNotifyChannels(a, b, true, false)
}
func preserveRedactedNotifyChannels(a, b []NotifyChannel) []NotifyChannel {
	return scMergeNotifyChannels(a, b, false, true)
}
func enabledNotifyChannels(st Settings) []NotifyChannel {
	migrateLegacyNotifyChannels(&st)
	out := scFilterMap(st.NotifyChannels, func(ch NotifyChannel) (NotifyChannel, bool) {
		return scIf(ch.Enabled, cloneNotifyChannel(ch), NotifyChannel{}), ch.Enabled
	})
	return scIf(len(out) == 0, nil, out)
}
func joinTelegramChatIDs(ids []int64) string {
	return strings.Join(scFilterMap(normalizeTelegramUserIDs(ids), func(id int64) (string, bool) { return strconv.FormatInt(id, 10), true }), ",")
}
func parseNotifyChatIDs(raw string) []int64 {
	seen := map[int64]struct{}{}
	out := scFilterMap(strings.Split(raw, ","), func(p string) (int64, bool) {
		v, err := strconv.ParseInt(scTrim(p), 10, 64)
		return v, err == nil && v != 0 && scOnce(seen, v)
	})
	return scIf(len(out) == 0, nil, out)
}
func normalizeAdminPath(path string) (string, error) {
	t := scTrim(path)
	parsed, err := url.Parse(t)
	dec, ok := scUnescapePath(t, 3, nil)
	rawSegs := strings.Split(dec, "/")
	bad := t == "" || strings.HasPrefix(t, "//") || strings.ContainsAny(t, "?#") || scHasCtrl(t) || (err == nil && parsed.Scheme != "") || !ok || strings.ContainsAny(dec, "?#") || scHasCtrl(dec) ||
		slices.ContainsFunc(rawSegs, func(s string) bool { return s == "." || s == ".." || strings.ContainsAny(s, ":\\") || scHasCtrl(s) })
	segs := scFilterMap(rawSegs, func(s string) (string, bool) { return s, s != "" })
	if bad || len(segs) == 0 {
		return "", errors.New("admin path invalid")
	}
	t = "/" + strings.Join(segs, "/")
	for _, p := range []string{"/api", "/assets", "/ws", "/dashboard"} {
		if t == p || strings.HasPrefix(t, p+"/") {
			return "", fmt.Errorf("admin path conflicts with %s", p)
		}
	}
	return t, nil
}
func randomToken(length int) (string, error) {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	limit, out, buf := byte(256-256%len(alpha)), make([]byte, 0, max(length, 0)), make([]byte, max(length, 0))
	for len(out) < length {
		if _, err := io.ReadFull(secureRandomReader, buf); err != nil {
			return "", fmt.Errorf("crypto random failed: %w", err)
		}
		for _, b := range buf {
			scAppendIf(b < limit && len(out) < length, &out, alpha[int(b)%len(alpha)])
		}
	}
	return string(out), nil
}
func normalizeUniqueStrings(values []string, skip func(string) bool) []string {
	seen := map[string]struct{}{}
	return scFilterMap(values, func(raw string) (string, bool) {
		v := scTrim(raw)
		return v, v != "" && (skip == nil || !skip(v)) && scOnce(seen, v)
	})
}
func isReservedGroupName(v string) bool {
	return scHas(scReservedGroups, strings.ToUpper(scTrim(v)))
}
func normalizeGroups(g []string) []string {
	return normalizeUniqueStrings(g, isReservedGroupName)
}
func normalizeGroupName(v string) string {
	t := scTrim(v)
	return scIf(isReservedGroupName(t), "", t)
}
func canonicalGroupSelection(group, tag string) string { return scIf(tag == "", group, group+":"+tag) }
func parseGroupSelection(value string) (string, string) {
	raw := scTrim(value)
	if raw == "" || isReservedGroupName(raw) {
		return "", ""
	}
	hasColon, hasSlash := strings.Contains(raw, ":"), strings.Contains(raw, "/")
	if hasColon && hasSlash {
		return "", ""
	}
	sep := ""
	if hasColon {
		sep = ":"
	} else if hasSlash {
		sep = "/"
	}
	if sep == "" {
		return normalizeGroupName(raw), ""
	}
	g, t, _ := strings.Cut(raw, sep)
	if strings.Contains(t, sep) {
		return "", ""
	}
	g = normalizeGroupName(g)
	if g == "" {
		return "", ""
	}
	t = scTrim(t)
	if t == "" {
		return g, ""
	}
	t = normalizeGroupName(t)
	if t == "" {
		return "", ""
	}
	return g, t
}
func groupSelectionSets(settings Settings) (map[string]struct{}, map[string]struct{}, bool) {
	groups, tags := map[string]struct{}{}, map[string]struct{}{}
	for _, n := range settings.GroupTree {
		groups[n.Name] = struct{}{}
		for _, c := range n.Children {
			tags[n.Name+"\x00"+c.Name] = struct{}{}
		}
	}
	for _, name := range settings.Groups {
		groups[name] = struct{}{}
	}
	return groups, tags, len(settings.GroupTree) > 0
}
func filterGroupSelections(sels []string, groupNames, tagKeys map[string]struct{}, treeMode bool) []string {
	return scFilterMap(sels, func(sel string) (string, bool) {
		g, t := parseGroupSelection(sel)
		return sel, g != "" && scHas(groupNames, g) && (t == "" || !treeMode || scHas(tagKeys, g+"\x00"+t))
	})
}
func normalizeGroupSelections(sels []string) []string {
	if len(sels) == 0 {
		return nil
	}
	seen, hasTagged := map[string]struct{}{}, map[string]bool{}
	entries := scFilterMap(sels, func(raw string) ([2]string, bool) {
		g, t := parseGroupSelection(raw)
		ok := g != "" && scOnce(seen, canonicalGroupSelection(g, t))
		scWhen(ok && t != "", func() { hasTagged[g] = true })
		return [2]string{g, t}, ok
	})
	return scFilterMap(entries, func(e [2]string) (string, bool) {
		return canonicalGroupSelection(e[0], e[1]), e[1] != "" || !hasTagged[e[0]]
	})
}
func selectionsFromGroupTags(group string, tags []string) []string {
	if group = normalizeGroupName(group); group == "" {
		return nil
	}
	if norm := normalizeUniqueStrings(tags, nil); len(norm) > 0 {
		return scFilterMap(norm, func(t string) (string, bool) { return canonicalGroupSelection(group, t), true })
	}
	return []string{group}
}
func primaryGroupTagsFromNormalizedSelections(sels []string) (string, []string, bool) {
	if len(sels) == 0 {
		return "", nil, true
	}
	seen, standalone, tagsByGroup, primary := make(map[string]struct{}, len(sels)), make(map[string]bool, len(sels)), map[string][]string{}, ""
	for _, v := range sels {
		g, t := parseGroupSelection(v)
		if v == "" || g == "" || v != canonicalGroupSelection(g, t) || !scOnce(seen, v) || (t == "" && len(tagsByGroup[g]) > 0) || (t != "" && standalone[g]) {
			return "", nil, false
		}
		primary = cmp.Or(primary, g)
		if t == "" {
			standalone[g] = true
		} else {
			tagsByGroup[g] = append(tagsByGroup[g], t)
		}
	}
	return primary, tagsByGroup[primary], true
}
func primaryGroupTagsFromSelections(sels []string) (string, []string) {
	if g, t, ok := primaryGroupTagsFromNormalizedSelections(sels); ok {
		return g, t
	}
	g, t, _ := primaryGroupTagsFromNormalizedSelections(normalizeGroupSelections(sels))
	return g, t
}
func normalizeGroupTree(nodes []GroupNode) []GroupNode {
	idxByName := map[string]int{}
	tagSeenByRoot := map[string]map[string]struct{}{}
	out := make([]GroupNode, 0, len(nodes))
	for _, n := range nodes {
		name := normalizeGroupName(n.Name)
		if name == "" || strings.ContainsAny(name, ":/") {
			continue
		}
		idx, ok := idxByName[name]
		if !ok {
			idx, idxByName[name] = len(out), len(out)
			tagSeenByRoot[name] = map[string]struct{}{}
			out = append(out, GroupNode{Name: name})
		}
		tagSeen := tagSeenByRoot[name]
		var walk func([]GroupNode)
		walk = func(items []GroupNode) {
			for _, it := range items {
				tn := normalizeGroupName(it.Name)
				scAppendIf(tn != "" && !strings.ContainsAny(tn, ":/") && scOnce(tagSeen, tn), &out[idx].Children, GroupNode{Name: tn})
				walk(it.Children)
			}
		}
		walk(n.Children)
	}
	return out
}
func flattenGroupTree(nodes []GroupNode) []string {
	seen := map[string]struct{}{}
	out := scFilterMap(nodes, func(it GroupNode) (string, bool) {
		name := normalizeGroupName(it.Name)
		return name, name != "" && scOnce(seen, name)
	})
	return scIf(len(out) == 0, nil, out)
}
func buildGroupTree(groups []string) []GroupNode {
	return normalizeGroupTree(scFilterMap(groups, func(g string) (GroupNode, bool) {
		name, tag := parseGroupSelection(g)
		if name == "" || strings.ContainsAny(name, ":/") {
			return GroupNode{}, false
		}
		node := GroupNode{Name: name}
		scAppendIf(tag != "" && !strings.ContainsAny(tag, ":/"), &node.Children, GroupNode{Name: tag})
		return node, true
	}))
}
func parseSeededNodeGroup(raw string) (string, string, bool) {
	g, t := parseGroupSelection(cleanAgentText(raw, 120))
	if g == "" || strings.ContainsAny(g, ":/") {
		return "", "", false
	}
	if t != "" {
		t = normalizeGroupName(t)
		if t == "" || strings.ContainsAny(t, ":/") {
			return "", "", false
		}
	}
	return g, t, true
}
func (s *Store) ensureSeededGroupInSettingsLocked(group, tag string) {
	idx := slices.IndexFunc(s.settings.GroupTree, func(n GroupNode) bool { return normalizeGroupName(n.Name) == group })
	changed := false
	if idx < 0 {
		node := GroupNode{Name: group}
		scAppendIf(tag != "", &node.Children, GroupNode{Name: tag})
		s.settings.GroupTree, changed = append(s.settings.GroupTree, node), true
	} else if tag != "" && !slices.ContainsFunc(s.settings.GroupTree[idx].Children, func(c GroupNode) bool { return normalizeGroupName(c.Name) == tag }) {
		s.settings.GroupTree[idx].Children, changed = append(s.settings.GroupTree[idx].Children, GroupNode{Name: tag}), true
	}
	if changed || !slices.Contains(s.settings.Groups, group) {
		s.settings.Groups = flattenGroupTree(s.settings.GroupTree)
	}
}
func normalizeTestCatalog(items []TestCatalogItem) ([]TestCatalogItem, error) {
	if len(items) > maxTestCatalogItems {
		return nil, fmt.Errorf("测试节点数量不能超过 %d 个", maxTestCatalogItems)
	}
	validHost := func(h string) bool {
		return len(h) <= 253 && !slices.ContainsFunc(strings.Split(h, "."), func(l string) bool {
			return l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.ContainsFunc(l, func(r rune) bool {
				return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-')
			})
		})
	}
	seen, out := map[string]struct{}{}, make([]TestCatalogItem, 0, len(items))
	for _, it := range items {
		host, name, kind := scTrim(it.Host), scTrim(it.Name), scLow(it.Type)
		scSetIf(kind != "icmp" && kind != "tcp", &kind, scIf(it.Port > 0, "tcp", "icmp"))
		port := scIf(kind == "icmp", 0, it.Port)
		err := cmp.Or(
			scErrIf(host == "", "测试节点地址不能为空"), scErrIf(strings.ContainsAny(host, "<>\"'`"), "测试节点地址包含非法字符"),
			scErrIf(strings.Contains(host, "://") || strings.ContainsAny(host, "/ ") || isAmbiguousIPv4LiteralHost(host) || (net.ParseIP(host) == nil && !validHost(host)), "测试节点地址格式不正确"),
			scErrIf(name == "", "测试节点名称不能为空"), scErrIf(strings.ContainsAny(name, "<>\"'`"), "测试节点名称包含非法字符"),
			scErrIf(kind == "tcp" && (port <= 0 || port > 65535), "TCP 端口需为 1-65535"),
		)
		id := scDo(&err, func() (string, error) { return scUniqueTokenID(seen, scTrim(it.ID), "") })
		var scope *AlertScope
		scWhen(it.Scope != nil && scTrim(it.Scope.Mode) != "", func() {
			ns := scDo(&err, func() (AlertScope, error) { return normalizeAlertScope(*it.Scope) })
			scope = &ns
		})
		if err != nil {
			return nil, err
		}
		out = append(out, TestCatalogItem{id, name, kind, host, port, min(max(it.IntervalSec, 0), 3600), scope})
	}
	return out, nil
}
func isAmbiguousIPv4LiteralHost(host string) bool {
	v := strings.TrimRight(strings.Trim(strings.ToLower(host), "[]"), ".")
	parts := strings.Split(v, ".")
	if v == "" || strings.Contains(v, ":") || len(parts) > 4 || slices.ContainsFunc(parts, func(p string) bool {
		isHex := strings.HasPrefix(p, "0x") && len(p) > 2 && !strings.ContainsFunc(p[2:], func(r rune) bool { return !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) })
		return !isHex && (p == "" || strings.ContainsFunc(p, func(r rune) bool { return r < '0' || r > '9' }))
	}) {
		return false
	}
	return len(parts) != 4 || slices.ContainsFunc(parts, func(p string) bool {
		n, err := strconv.Atoi(p)
		return (len(p) > 1 && p[0] == '0') || err != nil || n < 0 || n > 255 || strconv.Itoa(n) != p
	})
}
