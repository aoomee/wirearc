package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"wirearc/internal/logger"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	gormlogger "gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

// Never expand bound values (keys, credentials, subscription links) in
// SQL traces. Sensitive writes additionally silence driver error details.
var sqlLogger = gormlogger.New(log.New(os.Stderr, "", log.LstdFlags), gormlogger.Config{
	SlowThreshold: 200 * time.Millisecond, LogLevel: gormlogger.Warn, ParameterizedQueries: true,
})

// DB 全局数据库实例
var DB *gorm.DB

// dbMu 保护数据库切换操作的互斥锁
var dbMu sync.RWMutex

// ------------------- [数据库配置] -------------------

// DBConfig 数据库连接配置 (存储在 data/dbconfig.json)
type DBConfig struct {
	Type     string `json:"type"`               // "sqlite" 或 "postgres"
	Host     string `json:"host,omitempty"`     // PostgreSQL 主机地址
	Port     int    `json:"port,omitempty"`     // PostgreSQL 端口
	User     string `json:"user,omitempty"`     // PostgreSQL 用户名
	Password string `json:"password,omitempty"` // PostgreSQL 密码
	DBName   string `json:"dbname,omitempty"`   // PostgreSQL 数据库名
	SSLMode  string `json:"sslmode,omitempty"`  // PostgreSQL SSL 模式 (disable/require/verify-full)
	WebPort  int    `json:"web_port,omitempty"` // Web 服务监听端口 (默认 8080，Docker 环境始终使用 8080)
}

// DBStatus 数据库状态信息
type DBStatus struct {
	Type      string `json:"type"`       // 当前数据库类型
	SizeBytes int64  `json:"size_bytes"` // 数据库大小 (bytes)
	SizeHuman string `json:"size_human"` // 人类可读大小
	Healthy   bool   `json:"healthy"`    // 健康状态
	HealthMsg string `json:"health_msg"` // 健康信息
	// PostgreSQL 连接参数 (密码脱敏)
	Host       string           `json:"host,omitempty"`
	Port       int              `json:"port,omitempty"`
	User       string           `json:"user,omitempty"`
	DBName     string           `json:"dbname,omitempty"`
	SSLMode    string           `json:"sslmode,omitempty"`
	TableCount int              `json:"table_count"` // 表数量
	RecordInfo map[string]int64 `json:"record_info"` // 各表记录数
}

var (
	dbConfigPath           = "data/dbconfig.json"
	pgStartupRetryDeadline = 30 * time.Second
	pgStartupRetryInitial  = 1 * time.Second
	pgStartupRetryMax      = 5 * time.Second
	pgRetrySleep           = time.Sleep
	openPostgresFn         = openPostgres
	openSQLiteFn           = openSQLite
	migrateBeforeInsert    func(tableName string, batchIndex int) error
)

// LoadDBConfigStrict 严格加载数据库配置：
//   - 配置文件不存在（首次安装）：返回默认 SQLite 配置和 nil
//   - 配置文件不可读、JSON 损坏或 type 非法：返回明确错误，严禁静默回退 SQLite
func LoadDBConfigStrict() (DBConfig, error) {
	return loadDBConfigStrictFrom(dbConfigPath)
}

// A dangling symlink is an existing configuration whose backing file is
// unavailable. Only an absent directory entry denotes a first installation.
func readConfigFile(path string) ([]byte, bool, error) {
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, true, nil
		}
		return nil, false, err
	}
	data, err := os.ReadFile(path)
	return data, false, err
}

func loadDBConfigStrictFrom(path string) (DBConfig, error) {
	data, missing, err := readConfigFile(path)
	if err != nil {
		return DBConfig{}, fmt.Errorf("读取数据库配置文件 %s 失败: %w", path, err)
	}
	if missing {
		return DBConfig{Type: "sqlite"}, nil
	}
	return parseDBConfig(path, data)
}

func parseDBConfig(path string, data []byte) (DBConfig, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return DBConfig{}, fmt.Errorf("数据库配置文件 %s 已损坏或不是有效的 JSON 对象", path)
	}
	var cfg DBConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return DBConfig{}, fmt.Errorf("数据库配置文件 %s 已损坏或格式无效: %w", path, err)
	}
	cfg.Type = strings.ToLower(strings.TrimSpace(cfg.Type))
	if cfg.Type == "" {
		return DBConfig{}, fmt.Errorf("数据库配置文件 %s 缺少有效的 type 数据库引擎字段", path)
	}
	if cfg.Type != "sqlite" && cfg.Type != "postgres" {
		return DBConfig{}, fmt.Errorf("数据库配置文件 %s 包含不支持的数据库类型 %q", path, cfg.Type)
	}
	return cfg, nil
}

// LoadDBConfig 从文件加载数据库配置（用于只读展示场景；启动路径必须使用 LoadDBConfigStrict）
func LoadDBConfig() DBConfig {
	cfg, err := LoadDBConfigStrict()
	if err != nil {
		if logger.Log != nil {
			logger.Log.Warn("加载数据库配置失败", "err", err)
		}
		return DBConfig{Type: "sqlite"}
	}
	return cfg
}

// SaveDBConfig 原子保存数据库配置到文件（写临时文件 + fsync + rename）
func SaveDBConfig(cfg DBConfig) error {
	_, err := saveDBConfig(cfg)
	return err
}

// Return the exact bytes we own so a failed handoff can detect external edits.
func saveDBConfig(cfg DBConfig) ([]byte, error) {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("序列化配置失败: %w", err)
	}
	return data, saveDBConfigBytes(data)
}

// Renaming over a symlink would disconnect the external configuration.
func checkDBConfigDestination() error {
	info, err := os.Lstat(dbConfigPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("数据库配置文件为软链接，请在配置源修改，未覆盖链接")
	}
	return nil
}

func saveDBConfigBytes(data []byte) error {
	dir := filepath.Dir(dbConfigPath)
	if dir == "" || dir == "." {
		dir = "data"
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("创建配置目录失败: %w", err)
	}
	_ = os.Chmod(dir, 0700)
	tmp, err := os.CreateTemp(dir, ".dbconfig-*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时配置文件失败: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0600); err != nil {
		cleanup()
		return fmt.Errorf("设置配置文件权限失败: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("写入临时配置文件失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("刷盘临时配置文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("关闭临时配置文件失败: %w", err)
	}
	if err := checkDBConfigDestination(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dbConfigPath); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("原子替换配置文件失败: %w", err)
	}
	return nil
}

// ------------------- [模型定义区] -------------------

// NodePool 节点池表
type NodePool struct {
	UUID                          string            `gorm:"primaryKey;column:uuid;type:varchar(36)" json:"uuid"`
	InstallID                     string            `gorm:"column:install_id;type:varchar(12);uniqueIndex" json:"install_id"`
	Name                          string            `gorm:"column:name" json:"name"`
	OfflineNotifyEnabled          bool              `gorm:"column:offline_notify_enabled;default:false" json:"offline_notify_enabled"`
	OfflineNotifyGraceSec         int               `gorm:"column:offline_notify_grace_sec;default:180" json:"offline_notify_grace_sec"`
	OfflineLastNotifyAt           *time.Time        `gorm:"column:offline_last_notify_at" json:"offline_last_notify_at"`
	RoutingType                   int               `gorm:"column:routing_type;default:1" json:"routing_type"` //路由类型
	IsBlocked                     bool              `gorm:"column:is_blocked;default:false" json:"is_blocked"` // 是否屏蔽
	Links                         map[string]string `gorm:"column:links;serializer:json" json:"links"`
	LinkIPModes                   map[string]int    `gorm:"column:link_ip_modes;serializer:json" json:"link_ip_modes"` //协议级别的IP生成模式
	LinkPorts                     map[string]int    `gorm:"column:link_ports;serializer:json" json:"link_ports"`       // 协议级别的个性化端口设置（创建时从SysConfig导入默认值）
	DisabledLinks                 []string          `gorm:"column:disabled_links;serializer:json" json:"disabled_links"`
	IPV4                          string            `gorm:"column:ipv4;type:varchar(15)" json:"ipv4"`
	IPV6                          string            `gorm:"column:ipv6;type:varchar(45)" json:"ipv6"`
	Region                        string            `gorm:"column:region" json:"region"`                                                                   //存储国家信息
	RegionManual                  bool              `gorm:"column:region_manual;default:false" json:"region_manual"`                                       // 是否手动指定地区旗帜（避免被 GeoIP 覆盖）
	IPMode                        int               `gorm:"column:ip_mode;default:0" json:"ip_mode"`                                                       // 0: 跟随系统, 1: 仅IPv4, 2: 仅IPv6, 3: 双栈
	SortIndex                     int               `gorm:"column:sort_index;default:0" json:"sort_index"`                                                 //排序
	Remark                        string            `gorm:"column:remark" json:"remark"`                                                                   //备注
	TrafficUp                     int64             `gorm:"column:traffic_up;default:0" json:"traffic_up"`                                                 // 本周期上传流量 (Bytes)
	TrafficDown                   int64             `gorm:"column:traffic_down;default:0" json:"traffic_down"`                                             // 本周期下载流量 (Bytes)
	TrafficLimit                  int64             `gorm:"column:traffic_limit;default:0" json:"traffic_limit"`                                           // 总流量限额 (Bytes, 0表示不限制)
	TrafficLimitType              string            `gorm:"column:traffic_limit_type;type:varchar(16);default:'total'" json:"traffic_limit_type"`          // 限额计算方式: total|max|min|up|down
	TrafficThresholdEnabled       bool              `gorm:"column:traffic_threshold_enabled;default:false" json:"traffic_threshold_enabled"`               // 是否启用阈值停机
	TrafficThresholdPercent       int               `gorm:"column:traffic_threshold_percent;default:0" json:"traffic_threshold_percent"`                   // 阈值百分比(0-100, 0表示不限制)
	TrafficThresholdReached       bool              `gorm:"column:traffic_threshold_reached;default:false" json:"traffic_threshold_reached"`               // 是否已触发阈值停机(持久化超限事实)
	TrafficThresholdActionPending bool              `gorm:"column:traffic_threshold_action_pending;default:false" json:"traffic_threshold_action_pending"` // 远端阻断/重置是否仍待执行
	ThresholdCommandID            string            `gorm:"column:threshold_command_id" json:"-"`
	ThresholdRetryAt              int64             `gorm:"column:threshold_retry_at;default:0" json:"-"`
	ResetDay                      int               `gorm:"column:reset_day;default:0" json:"reset_day"`                                        // 每月重置日 (1-31, 0表示不重置)
	TrafficResetMode              string            `gorm:"column:traffic_reset_mode;type:varchar(24);default:'off'" json:"traffic_reset_mode"` // 重置方式: off|fixed_day|calendar_month|interval_days
	TrafficResetIntervalDays      int               `gorm:"column:traffic_reset_interval_days;default:30" json:"traffic_reset_interval_days"`   // 按天数重置周期(天)
	TrafficResetAnchorAt          *time.Time        `gorm:"column:traffic_reset_anchor_at" json:"traffic_reset_anchor_at"`                      // 按天数重置起算时间
	TrafficResetAt                *time.Time        `gorm:"column:traffic_reset_at" json:"traffic_reset_at"`                                    // 上次周期重置时间
	TrafficUpdateAt               *time.Time        `gorm:"column:traffic_update_at" json:"traffic_update_at"`                                  // 流量更新时间
	TrafficCounterBootID          string            `gorm:"column:traffic_counter_boot_id;type:varchar(128);default:''" json:"-"`               // 上次持久化时的内核 boot_id
	TrafficCounterRX              int64             `gorm:"column:traffic_counter_rx;default:0" json:"-"`                                       // 上次持久化时的网卡累计下载基线
	TrafficCounterTX              int64             `gorm:"column:traffic_counter_tx;default:0" json:"-"`                                       // 上次持久化时的网卡累计上传基线
	AgentVersion                  string            `gorm:"column:agent_version;type:varchar(32);default:''" json:"agent_version"`              // Agent 版本号
	TrafficHistoryCount           *int64            `gorm:"column:traffic_history_count" json:"traffic_history_count"`                          // 历史流量记录条数（写入计数，NULL表示未初始化需查库）
	TrafficCycle                  int64             `gorm:"column:traffic_cycle;not null;default:0" json:"-"`                                   // 只在实际清零时递增，修改重置规则不改变周期
	TrafficHistoryBaseCycle       int64             `gorm:"column:traffic_history_base_cycle;not null;default:0" json:"-"`
	TrafficHistoryBaseUp          *int64            `gorm:"column:traffic_history_base_up" json:"-"`                                // 最早保留样本之前的上传累计值
	TrafficHistoryBaseDown        *int64            `gorm:"column:traffic_history_base_down" json:"-"`                              // 最早保留样本之前的下载累计值
	TunnelEnabled                 bool              `gorm:"column:tunnel_enabled;default:false" json:"tunnel_enabled"`              // 是否启用 tunnel 加速
	TunnelID                      string            `gorm:"column:tunnel_id;type:varchar(64);default:''" json:"tunnel_id"`          // 节点绑定的 Tunnel ID
	TunnelToken                   string            `gorm:"column:tunnel_token;type:text;default:''" json:"-"`                      // 节点专属 Tunnel Token（仅服务端保留，严禁序列化下发）
	TunnelName                    string            `gorm:"column:tunnel_name;type:varchar(128);default:''" json:"tunnel_name"`     // 节点 Tunnel 名称
	TunnelDomain                  string            `gorm:"column:tunnel_domain;type:varchar(255);default:''" json:"tunnel_domain"` // tunnel 加速域名
	CreatedAt                     time.Time         `gorm:"column:created_at" json:"created_at"`
	UpdatedAt                     time.Time         `gorm:"column:updated_at" json:"updated_at"`
}

func (NodePool) TableName() string {
	return "node_pool"
}

// NodeTrafficStat 节点流量历史原始记录表（仅存储上报原始值）
type NodeTrafficStat struct {
	TrafficCycle int64     `gorm:"column:traffic_cycle;not null;default:0" json:"-"`
	ID           uint64    `gorm:"primaryKey;autoIncrement" json:"id"`
	NodeUUID     string    `gorm:"column:node_uuid;type:varchar(36);not null;index:idx_nts_node_hour,priority:1;index:idx_nts_node_time,priority:1" json:"node_uuid"`
	ReportedAt   time.Time `gorm:"column:reported_at;not null;index:idx_nts_node_time,priority:2" json:"reported_at"`
	HourKey      int       `gorm:"column:hour_key;not null;index:idx_nts_node_hour,priority:2" json:"hour_key"` // 时间字典: YYYYMMDDHH
	TwoHourKey   int       `gorm:"column:two_hour_key;not null;index:idx_nts_two_hour_key" json:"two_hour_key"` // 时间字典: YYYYMMDDHH(偶数小时)
	DayKey       int       `gorm:"column:day_key;not null;index:idx_nts_day_key" json:"day_key"`                // 时间字典: YYYYMMDD
	TXBytes      int64     `gorm:"column:tx_bytes;default:0" json:"tx_bytes"`                                   // 节点原始上报上传值
	RXBytes      int64     `gorm:"column:rx_bytes;default:0" json:"rx_bytes"`                                   // 节点原始上报下载值
	CreatedAt    time.Time `gorm:"column:created_at" json:"created_at"`

	Node NodePool `gorm:"foreignKey:NodeUUID;references:UUID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;" json:"-"`
}

func (NodeTrafficStat) TableName() string {
	return "node_traffic_stats"
}

func (n *NodePool) BeforeCreate(tx *gorm.DB) (err error) {
	if n.UUID == "" {
		n.UUID = uuid.New().String()
	}
	if n.InstallID == "" {
		n.InstallID = generateSecureRandomID(12)
	}

	// 从 SysConfig 读取所有协议的默认端口，写入 LinkPorts 作为该节点的初始端口配置
	if n.LinkPorts == nil || len(n.LinkPorts) == 0 {
		n.LinkPorts = loadDefaultPortsFromSysConfig(tx)
	}

	return
}

// loadDefaultPortsFromSysConfig 从 SysConfig 中读取所有 proxy_port_* 配置，
// 将协议名映射为端口号返回。用于节点创建时填充默认端口。
func loadDefaultPortsFromSysConfig(tx *gorm.DB) map[string]int {
	// 协议名 -> SysConfig Key 的映射
	protoToKey := map[string]string{
		"ss":         "proxy_port_ss",
		"hy2":        "proxy_port_hy2",
		"tuic":       "proxy_port_tuic",
		"reality":    "proxy_port_reality",
		"socks5":     "proxy_port_socks5",
		"trojan":     "proxy_port_trojan",
		"anytls":     "proxy_port_anytls",
		"vmess_tcp":  "proxy_port_vmess_tcp",
		"vmess_ws":   "proxy_port_vmess_ws",
		"vmess_http": "proxy_port_vmess_http",
		"vmess_quic": "proxy_port_vmess_quic",
		"vmess_wst":  "proxy_port_vmess_wst",
		"vmess_hut":  "proxy_port_vmess_hut",
		"vless_wst":  "proxy_port_vless_wst",
		"vless_hut":  "proxy_port_vless_hut",
		"trojan_wst": "proxy_port_trojan_wst",
		"trojan_hut": "proxy_port_trojan_hut",
	}

	// 收集所有需要查询的 Key
	keys := make([]string, 0, len(protoToKey))
	for _, key := range protoToKey {
		keys = append(keys, key)
	}

	// 使用干净的会话查询 SysConfig，避免 BeforeCreate 事务上下文中
	// 携带的 Model/Where 等子句污染查询，导致结果不全。
	cleanDB := tx.Session(&gorm.Session{NewDB: true})
	var cfgs []SysConfig
	if err := cleanDB.Where("key IN ?", keys).Find(&cfgs).Error; err != nil {
		if logger.Log != nil {
			logger.Log.Warn("读取默认协议端口配置失败，回退内置默认端口", "error", err)
		}
		return map[string]int{}
	}

	// 构建 Key -> Value 映射
	valueByKey := make(map[string]string, len(cfgs))
	for _, c := range cfgs {
		valueByKey[c.Key] = strings.TrimSpace(c.Value)
	}

	// 构建结果 map
	ports := make(map[string]int, len(protoToKey))
	for proto, key := range protoToKey {
		if valStr, ok := valueByKey[key]; ok && valStr != "" {
			if port, err := strconv.Atoi(valStr); err == nil && port > 0 {
				ports[proto] = port
			}
		}
	}

	return ports
}

func generateSecureRandomID(length int) string {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		panic("failed to generate secure random id: " + err.Error())
	}
	for i := range b {
		b[i] = charset[int(b[i])%len(charset)]
	}
	return string(b)
}

// SysConfig 系统全局配置表 (Key-Value 设计)
type SysConfig struct {
	Key         string    `gorm:"primaryKey;column:key;type:varchar(64)" json:"key"`
	Value       string    `gorm:"column:value;type:text" json:"value"`
	Description string    `gorm:"column:description;type:varchar(255)" json:"description"`
	UpdatedAt   time.Time `gorm:"column:updated_at" json:"updated_at"`
}

func (SysConfig) TableName() string {
	return "sys_config"
}

// ------------------- 机场订阅相关模型] -------------------

// AirportSub 机场订阅源表
type AirportSub struct {
	ID        string    `gorm:"primaryKey;type:varchar(36)" json:"id"`
	Name      string    `gorm:"type:varchar(64)" json:"name"` // 机场名称
	URL       string    `gorm:"type:text" json:"url"`         // 订阅链接
	Upload    int64     `gorm:"default:0" json:"upload"`      // 已用上行 (Bytes)
	Download  int64     `gorm:"default:0" json:"download"`    // 已用下行 (Bytes)
	Total     int64     `gorm:"default:0" json:"total"`       // 总流量 (Bytes)
	Expire    int64     `gorm:"default:0" json:"expire"`      // 到期时间戳
	Version   int64     `gorm:"not null;default:0" json:"version"`
	UpdatedAt time.Time `gorm:"column:updated_at" json:"updated_at"`
}

func (AirportSub) TableName() string {
	return "airport_subs"
}

func (s *AirportSub) BeforeCreate(tx *gorm.DB) (err error) {
	if s.ID == "" {
		s.ID = uuid.New().String()
	}
	return
}

// AirportNode 机场节点表 (关联 AirportSub)
type AirportNode struct {
	ID            string      `gorm:"primaryKey;type:varchar(36)" json:"id"`
	SubID         string      `gorm:"index;type:varchar(36)" json:"sub_id"` // 外键关联 AirportSub
	Name          string      `gorm:"index" json:"name"`                    // 节点名称
	Protocol      string      `gorm:"type:varchar(32)" json:"protocol"`     // 协议类型 (新增)
	Link          string      `gorm:"type:text" json:"link"`                // 原始链接 (vmess://, ss:// 等)
	RoutingType   int         `gorm:"default:0" json:"routing_type"`        // 0=不启用, 1=直连, 2=落地
	OriginalIndex int         `gorm:"default:0" json:"original_index"`      // 原始排序索引
	Sub           *AirportSub `gorm:"foreignKey:SubID;references:ID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;" json:"-"`
}

func (AirportNode) TableName() string {
	return "airport_nodes"
}

func (n *AirportNode) BeforeCreate(tx *gorm.DB) (err error) {
	if n.ID == "" {
		n.ID = uuid.New().String()
	}
	return
}

// AirportSpeedTestHistory 机场测速历史任务（仅记录每次整组测试的概要）
type AirportSpeedTestHistory struct {
	ID          string     `gorm:"primaryKey;type:varchar(36)" json:"id"`
	SubID       string     `gorm:"index;type:varchar(36);not null" json:"sub_id"`
	SubName     string     `gorm:"type:varchar(128)" json:"sub_name"`
	TaskKey     string     `gorm:"index;type:varchar(64);not null" json:"task_key"`
	Status      string     `gorm:"index;type:varchar(32)" json:"status"` // running | completed | stopped | failed
	TotalCount  int        `gorm:"default:0" json:"total_count"`
	ResultCount int        `gorm:"default:0" json:"result_count"`
	ErrorCount  int        `gorm:"default:0" json:"error_count"`
	StartedAt   time.Time  `gorm:"column:started_at" json:"started_at"`
	FinishedAt  *time.Time `gorm:"column:finished_at" json:"finished_at,omitempty"`
	CreatedAt   time.Time  `gorm:"column:created_at" json:"created_at"`
	UpdatedAt   time.Time  `gorm:"column:updated_at" json:"updated_at"`

	Sub     AirportSub               `gorm:"foreignKey:SubID;references:ID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;" json:"-"`
	Results []AirportSpeedTestResult `gorm:"foreignKey:HistoryID;references:ID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;" json:"-"`
}

func (AirportSpeedTestHistory) TableName() string {
	return "airport_speed_test_histories"
}

func (h *AirportSpeedTestHistory) BeforeCreate(tx *gorm.DB) (err error) {
	if h.ID == "" {
		h.ID = uuid.New().String()
	}
	if strings.TrimSpace(h.TaskKey) == "" {
		h.TaskKey = time.Now().Format("200601021504")
	}
	return
}

// AirportSpeedTestResult 机场测速详细结果（每个节点一条记录，按历史任务外键关联）
type AirportSpeedTestResult struct {
	ID         string    `gorm:"primaryKey;type:varchar(36)" json:"id"`
	HistoryID  string    `gorm:"index;type:varchar(36);not null" json:"history_id"`
	TaskKey    string    `gorm:"index;type:varchar(64);not null" json:"task_key"`
	SubID      string    `gorm:"index;type:varchar(36);not null" json:"sub_id"`
	NodeID     string    `gorm:"index;type:varchar(36);not null" json:"node_id"`
	NodeName   string    `gorm:"type:text" json:"node_name"`
	ResultType string    `gorm:"column:result_type;index;type:varchar(32)" json:"result_type"` // ping | tcp | speed | error
	ResultText string    `gorm:"column:result_text;type:text" json:"result_text"`
	CreatedAt  time.Time `gorm:"column:created_at" json:"created_at"`
	UpdatedAt  time.Time `gorm:"column:updated_at" json:"updated_at"`

	History AirportSpeedTestHistory `gorm:"foreignKey:HistoryID;references:ID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;" json:"-"`
}

func (AirportSpeedTestResult) TableName() string {
	return "airport_speed_test_results"
}

func (r *AirportSpeedTestResult) BeforeCreate(tx *gorm.DB) (err error) {
	if r.ID == "" {
		r.ID = uuid.New().String()
	}
	return
}

// ------------------- 自定义节点 -------------------

// CustomNode 自定义协议链接节点表
type CustomNode struct {
	ID          string    `gorm:"primaryKey;type:varchar(36)" json:"id"`
	Link        string    `gorm:"type:text" json:"link"`            // 原始协议链接 (vmess://, vless://, ss:// 等)
	Name        string    `gorm:"type:varchar(255)" json:"name"`    // 从链接中解析出的节点名称
	Protocol    string    `gorm:"type:varchar(32)" json:"protocol"` // 协议类型
	RoutingType int       `gorm:"default:1" json:"routing_type"`    // 1=直连, 2=落地, 0=屏蔽
	CreatedAt   time.Time `gorm:"column:created_at" json:"created_at"`
	UpdatedAt   time.Time `gorm:"column:updated_at" json:"updated_at"`
}

func (CustomNode) TableName() string {
	return "custom_nodes"
}

func (n *CustomNode) BeforeCreate(tx *gorm.DB) (err error) {
	if n.ID == "" {
		n.ID = uuid.New().String()
	}
	return
}

// ------------------- 数据库初始化 -------------------

// openSQLite 打开 SQLite 数据库连接
func openSQLite() (*gorm.DB, error) {
	dbPath := filepath.Join("data", "wirearc.db")
	// 通过 DSN 绑定 PRAGMA，确保连接池重建连接后外键、WAL 与锁超时设置不丢失。
	dsn := dbPath + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-16000)"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: sqlLogger,
	})
	if err != nil {
		return nil, fmt.Errorf("连接 SQLite 失败: %w", err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("获取底层 sql.DB 失败: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	sqlDB.SetConnMaxLifetime(time.Hour)

	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if info, statErr := os.Lstat(p); statErr == nil && info.Mode().IsRegular() {
			_ = os.Chmod(p, 0600)
		}
	}

	return db, nil
}

// buildPostgresDSN 构建 PostgreSQL DSN 连接字符串
func buildPostgresDSN(cfg DBConfig) string {
	if cfg.Port == 0 {
		cfg.Port = 5432
	}
	sslMode := strings.ToLower(strings.TrimSpace(cfg.SSLMode))
	if sslMode == "" {
		sslMode = "disable"
	}
	// Quote each pgx keyword value independently, including empty passwords.
	quote := func(value string) string {
		return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(value) + "'"
	}
	return fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s TimeZone=Asia/Shanghai connect_timeout=10",
		quote(cfg.Host), cfg.Port, quote(cfg.User), quote(cfg.Password), quote(cfg.DBName), quote(sslMode))
}

// openPostgres 打开 PostgreSQL 数据库连接
func openPostgres(cfg DBConfig) (*gorm.DB, error) {
	dsn := buildPostgresDSN(cfg)
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		Logger: sqlLogger,
	})
	if err != nil {
		return nil, fmt.Errorf("连接 PostgreSQL 失败: %w", err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("获取底层 sql.DB 失败: %w", err)
	}
	sqlDB.SetMaxOpenConns(25)
	sqlDB.SetMaxIdleConns(5)
	sqlDB.SetConnMaxLifetime(time.Hour)

	return db, nil
}

// Older databases allowed nodes to outlive their subscription. Keep those rows
// recoverable without publishing them or inventing a replacement subscription.
func migrateAirportNodeForeignKey(db *gorm.DB) error {
	m := db.Migrator()
	if !m.HasTable(&AirportNode{}) || !m.HasTable(&AirportSub{}) || m.HasConstraint(&AirportNode{}, "Sub") {
		return nil
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if tx.Dialector.Name() == "postgres" {
			if err := tx.Exec("LOCK TABLE airport_subs, airport_nodes IN SHARE ROW EXCLUSIVE MODE").Error; err != nil {
				return err
			}
		}
		if tx.Migrator().HasConstraint(&AirportNode{}, "Sub") {
			return nil
		}
		const orphans = " FROM airport_nodes WHERE NOT EXISTS (SELECT 1 FROM airport_subs WHERE airport_subs.id = airport_nodes.sub_id)"
		var found bool
		if err := tx.Raw("SELECT EXISTS (SELECT 1" + orphans + ")").Scan(&found).Error; err != nil {
			return err
		}
		if found {
			if tx.Migrator().HasTable("airport_node_orphans") {
				if err := tx.Exec("INSERT INTO airport_node_orphans SELECT *" + orphans).Error; err != nil {
					return err
				}
			} else {
				if err := tx.Exec("CREATE TABLE airport_node_orphans AS SELECT *" + orphans).Error; err != nil {
					return err
				}
			}
			if err := tx.Exec("DELETE" + orphans).Error; err != nil {
				return err
			}
		}
		return tx.Migrator().CreateConstraint(&AirportNode{}, "Sub")
	})
}

// autoMigrateAll 自动迁移所有表结构
func autoMigrateAll(db *gorm.DB) error {
	if err := migrateAirportNodeForeignKey(db); err != nil {
		return fmt.Errorf("迁移机场节点外键失败: %w", err)
	}
	if err := db.AutoMigrate(
		&NodePool{},
		&AgentIdentity{},
		&WGPair{},
		&WGPairNode{},
		&DNSProvider{},
		&ForwardGroup{},
		&PortForward{},
		&NodeTrafficStat{},
		&SysConfig{},
		&AirportSub{},
		&AirportNode{},
		&AirportSpeedTestHistory{},
		&AirportSpeedTestResult{},
		&CustomNode{},
	); err != nil {
		return err
	}
	// Older single-protocol updates stored raw strings in a JSON column.
	// Repair only exact known names, leaving valid arrays and other data alone.
	var legacy []string
	if err := db.Model(&NodePool{}).Distinct("disabled_links").Where("disabled_links IN ?", SupportedProtocols).Pluck("disabled_links", &legacy).Error; err != nil {
		return err
	}
	for _, proto := range legacy {
		encoded, err := json.Marshal([]string{proto})
		if err != nil {
			return err
		}
		if err := db.Model(&NodePool{}).Where("disabled_links = ?", proto).UpdateColumn("disabled_links", string(encoded)).Error; err != nil {
			return err
		}
	}
	return nil
}

func openPostgresWithRetry(cfg DBConfig, deadline time.Duration) (*gorm.DB, error) {
	if deadline <= 0 {
		deadline = time.Second
	}
	start := time.Now()
	backoff := pgStartupRetryInitial
	if backoff <= 0 {
		backoff = 100 * time.Millisecond
	}
	maxBackoff := pgStartupRetryMax
	if maxBackoff < backoff {
		maxBackoff = backoff
	}
	attempt := 0
	var lastErr error
	for {
		attempt++
		db, err := openPostgresFn(cfg)
		if err == nil {
			sqlDB, dbErr := db.DB()
			if dbErr == nil {
				if pingErr := sqlDB.Ping(); pingErr == nil {
					return db, nil
				} else {
					err = fmt.Errorf("PostgreSQL Ping 失败: %w", pingErr)
					_ = sqlDB.Close()
				}
			} else {
				err = dbErr
			}
		}
		lastErr = err
		elapsed := time.Since(start)
		remaining := deadline - elapsed
		if remaining <= 0 {
			break
		}
		wait := backoff
		if wait > remaining {
			wait = remaining
		}
		if logger.Log != nil {
			logger.Log.Warn("PostgreSQL 暂未就绪，等待退避重试（不会回退 SQLite）",
				"attempt", attempt, "wait", wait.Round(time.Millisecond).String(), "host", cfg.Host, "dbname", cfg.DBName, "err", err.Error())
		}
		pgRetrySleep(wait)
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
	return nil, fmt.Errorf("PostgreSQL 在启动等待期 (%v) 内仍无法连接（已保留原数据库配置，未回退 SQLite）: %w", deadline, lastErr)
}

// InitDBWithError 初始化数据库连接并同步表结构；任何配置损坏或所选数据库不可用均返回明确错误，绝不回退或覆写配置。
func InitDBWithError() error {
	dataDir := filepath.Dir(dbConfigPath)
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return fmt.Errorf("创建 data 目录失败: %w", err)
	}
	if dataDir == "data" {
		_ = os.Chmod(dataDir, 0700)
	}

	cfg, err := LoadDBConfigStrict()
	if err != nil {
		return err
	}

	var db *gorm.DB
	switch cfg.Type {
	case "postgres":
		db, err = openPostgresWithRetry(cfg, pgStartupRetryDeadline)
		if err != nil {
			return err
		}
		if logger.ConsoleAndLog != nil {
			logger.ConsoleAndLog.Info("数据库引擎已启动", "type", "PostgreSQL", "host", cfg.Host, "dbname", cfg.DBName)
		}
	default:
		db, err = openSQLiteFn()
		if err != nil {
			return fmt.Errorf("连接 SQLite 失败: %w", err)
		}
		if logger.ConsoleAndLog != nil {
			logger.ConsoleAndLog.Info("数据库引擎已启动", "type", "SQLite")
		}
	}

	// 自动迁移所有的表
	if err := autoMigrateAll(db); err != nil {
		if sqlDB, dbErr := db.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
		return fmt.Errorf("自动同步表结构失败: %w", err)
	}

	// No partially initialized handle may escape to the background workers.
	if err := initAuthSettingsWithDB(db); err != nil {
		closeHandle(db)
		return fmt.Errorf("初始化数据库认证配置失败: %w", err)
	}
	if err := prepareNonAuthDefaults(db); err != nil {
		closeHandle(db)
		return err
	}
	DB = db
	return nil
}

// InitDB 初始化数据库连接并同步表结构；失败时明确报错退出，交由容器或服务管理器按策略重启。
func InitDB() {
	if err := InitDBWithError(); err != nil {
		if logger.ConsoleAndLog != nil {
			logger.ConsoleAndLog.Error("数据库初始化失败，服务将退出（不会自动切换数据库引擎）", "error", err.Error())
		} else if logger.Log != nil {
			logger.Log.Error("数据库初始化失败，服务将退出", "error", err.Error())
		}
		os.Exit(1)
	}
}

// ------------------- 数据库管理功能 -------------------

// Managed tables in child-before-parent deletion order.
var managedTables = []string{
	"airport_speed_test_results",
	"airport_speed_test_histories",
	"airport_nodes",
	"airport_subs",
	"node_traffic_stats",
	"wg_pair_nodes",
	"port_forwards",
	"forward_groups",
	"dns_providers",
	"wg_pairs",
	"agent_identities",
	"node_pool",
	"custom_nodes",
	"sys_config",
}

// GetDBStatus 获取当前数据库的状态信息
func GetDBStatus() (DBStatus, DBConfig, error) {
	if !dbMu.TryRLock() {
		return DBStatus{}, DBConfig{}, fmt.Errorf("数据库切换中")
	}
	defer dbMu.RUnlock()
	cfg, err := LoadDBConfigStrict()
	if err != nil {
		return DBStatus{}, DBConfig{}, err
	}
	if DB == nil || DB.Dialector.Name() != cfg.Type {
		return DBStatus{}, DBConfig{}, fmt.Errorf("运行中的数据库与配置不一致")
	}
	cfg.Password = ""
	status := DBStatus{
		Type:       cfg.Type,
		Host:       cfg.Host,
		Port:       cfg.Port,
		User:       cfg.User,
		DBName:     cfg.DBName,
		SSLMode:    cfg.SSLMode,
		RecordInfo: make(map[string]int64),
	}

	// 健康检查
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db := DB.WithContext(ctx)
	sqlDB, err := db.DB()
	if err != nil {
		status.Healthy = false
		status.HealthMsg = "无法获取数据库连接: " + err.Error()
		return status, cfg, nil
	}
	if err := sqlDB.PingContext(ctx); err != nil {
		status.Healthy = false
		status.HealthMsg = "数据库连接异常: " + err.Error()
		return status, cfg, nil
	}
	status.Healthy = true
	status.HealthMsg = "运行正常"

	// 获取数据库大小
	if cfg.Type == "postgres" {
		var size int64
		row := sqlDB.QueryRowContext(ctx, "SELECT pg_database_size(current_database())")
		if err := row.Scan(&size); err == nil {
			status.SizeBytes = size
			status.SizeHuman = formatBytesHuman(size)
		}
	} else {
		dbPath := filepath.Join("data", "wirearc.db")
		if info, err := os.Stat(dbPath); err == nil {
			status.SizeBytes = info.Size()
			status.SizeHuman = formatBytesHuman(info.Size())
		}
	}

	// 不将统计失败或缺表误报为健康的空表。
	for _, name := range managedTables {
		var count int64
		if err := db.Table(name).Count(&count).Error; err != nil {
			status.Healthy = false
			status.HealthMsg = "无法读取数据表 " + name
			return status, cfg, nil
		}
		status.RecordInfo[name] = count
	}
	status.TableCount = len(status.RecordInfo)
	return status, cfg, nil
}

// TestPostgresConnection 测试 PostgreSQL 连接是否可用
func TestPostgresConnection(cfg DBConfig) (string, error) {
	if err := validatePostgresConfig(cfg); err != nil {
		return "", err
	}
	dsn := buildPostgresDSN(cfg)
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		Logger: gormlogger.Default.LogMode(gormlogger.Silent),
	})
	if err != nil {
		return "", fmt.Errorf("连接失败: %w", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		return "", fmt.Errorf("获取连接失败: %w", err)
	}
	defer sqlDB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(ctx); err != nil {
		return "", fmt.Errorf("Ping 失败: %w", err)
	}

	// 获取版本信息
	var version string
	row := sqlDB.QueryRowContext(ctx, "SELECT version()")
	if err := row.Scan(&version); err != nil {
		return "", fmt.Errorf("读取 PostgreSQL 版本失败: %w", err)
	}
	return version, nil
}

// migrateSQLiteToTarget 从一致的 SQLite 只读快照读取全部表，并在目标数据库的单个事务内
// 按外键依赖顺序清理、写入、核对行数与关联完整性、并同步自增序列。
func migrateSQLiteToTarget(srcDB, dstDB *gorm.DB, batchSize int) error {
	if batchSize <= 0 {
		batchSize = 500
	}

	// 在 SQLite 侧开启只读快照事务，确保多表及分页读取处于同一时间点快照。
	srcTx := srcDB.Begin(&sql.TxOptions{ReadOnly: true})
	if srcTx.Error != nil {
		return fmt.Errorf("开启 SQLite 快照事务失败: %w", srcTx.Error)
	}
	defer func() { _ = srcTx.Rollback() }()

	return copySnapshot(srcTx, dstDB, batchSize, false)
}

func copySnapshot(srcTx, dstDB *gorm.DB, batchSize int, initialize bool) error {
	// 目标库所有清理、写入、校验与序列同步在单一事务中原子完成。
	return dstDB.Transaction(func(dstTx *gorm.DB) error {
		// 1. 按子表 → 父表外键依赖顺序清空全部目标表（即使源表为空也必须清空目标表）。
		for _, table := range managedTables {
			if err := dstTx.Exec("DELETE FROM " + table).Error; err != nil {
				return fmt.Errorf("清空目标表 %s 失败: %w", table, err)
			}
		}

		expectedCounts := make(map[string]int64, len(managedTables))

		// 2. 按父表 → 子表外键依赖顺序写入全部表。
		var n int64
		var err error

		if n, err = migrateTableTx[SysConfig](srcTx, dstTx, "sys_config", true); err != nil {
			return fmt.Errorf("迁移 sys_config 失败: %w", err)
		}
		expectedCounts["sys_config"] = n

		if n, err = migrateTableTx[NodePool](srcTx, dstTx, "node_pool", true); err != nil {
			return fmt.Errorf("迁移 node_pool 失败: %w", err)
		}
		expectedCounts["node_pool"] = n

		if n, err = migrateAgentIdentitiesTx(srcTx, dstTx); err != nil {
			return fmt.Errorf("迁移 agent_identities 失败: %w", err)
		}
		expectedCounts["agent_identities"] = n

		if n, err = migrateWGPairsTx(srcTx, dstTx); err != nil {
			return fmt.Errorf("迁移 wg_pairs 失败: %w", err)
		}
		expectedCounts["wg_pairs"] = n

		if n, err = migrateTableTx[WGPairNode](srcTx, dstTx, "wg_pair_nodes", false); err != nil {
			return fmt.Errorf("迁移 wg_pair_nodes 失败: %w", err)
		}
		expectedCounts["wg_pair_nodes"] = n
		if n, err = migrateTableTx[DNSProvider](srcTx, dstTx, "dns_providers", false); err != nil {
			return err
		}
		expectedCounts["dns_providers"] = n
		if n, err = migrateTableTx[ForwardGroup](srcTx, dstTx, "forward_groups", false); err != nil {
			return err
		}
		expectedCounts["forward_groups"] = n
		if n, err = migrateTableTx[PortForward](srcTx, dstTx, "port_forwards", false); err != nil {
			return err
		}
		expectedCounts["port_forwards"] = n

		if n, err = migrateTrafficStatsKeysetTx(srcTx, dstTx, batchSize); err != nil {
			return fmt.Errorf("迁移 node_traffic_stats 失败: %w", err)
		}
		expectedCounts["node_traffic_stats"] = n

		if n, err = migrateTableTx[AirportSub](srcTx, dstTx, "airport_subs", false); err != nil {
			return fmt.Errorf("迁移 airport_subs 失败: %w", err)
		}
		expectedCounts["airport_subs"] = n

		if n, err = migrateTableTx[AirportNode](srcTx, dstTx, "airport_nodes", false); err != nil {
			return fmt.Errorf("迁移 airport_nodes 失败: %w", err)
		}
		expectedCounts["airport_nodes"] = n

		if n, err = migrateTableTx[AirportSpeedTestHistory](srcTx, dstTx, "airport_speed_test_histories", false); err != nil {
			return fmt.Errorf("迁移 airport_speed_test_histories 失败: %w", err)
		}
		expectedCounts["airport_speed_test_histories"] = n

		if n, err = migrateTableTx[AirportSpeedTestResult](srcTx, dstTx, "airport_speed_test_results", false); err != nil {
			return fmt.Errorf("迁移 airport_speed_test_results 失败: %w", err)
		}
		expectedCounts["airport_speed_test_results"] = n

		if n, err = migrateTableTx[CustomNode](srcTx, dstTx, "custom_nodes", false); err != nil {
			return fmt.Errorf("迁移 custom_nodes 失败: %w", err)
		}
		expectedCounts["custom_nodes"] = n

		// 3. 提交前核对各表行数与关键外键关联完整性。
		if err := verifyMigratedDataTx(dstTx, expectedCounts); err != nil {
			return err
		}

		if initialize {
			return prepareSwitchDefaults(dstTx)
		}

		// 4. 在同一事务内修正 PostgreSQL 自增序列，确保迁移后第一条新增记录正常写入。
		if dstTx.Dialector != nil && dstTx.Dialector.Name() == "postgres" {
			if err := syncNodeTrafficStatSequenceForDB(dstTx); err != nil {
				return fmt.Errorf("同步 node_traffic_stats 序列失败: %w", err)
			}
		}

		return nil
	})
}

func verifyMigratedDataTx(dstTx *gorm.DB, expected map[string]int64) error {
	for table, want := range expected {
		var got int64
		if err := dstTx.Table(table).Count(&got).Error; err != nil {
			return fmt.Errorf("核对目标表 %s 行数失败: %w", table, err)
		}
		if got != want {
			return fmt.Errorf("目标表 %s 行数不一致: expected=%d got=%d", table, want, got)
		}
	}

	checks := []struct {
		name string
		sql  string
	}{
		{
			name: "agent_identities -> node_pool",
			sql:  "SELECT COUNT(*) FROM agent_identities ai WHERE NOT EXISTS (SELECT 1 FROM node_pool np WHERE np.uuid = ai.node_uuid)",
		},
		{
			name: "wg_pairs -> node_pool",
			sql:  "SELECT COUNT(*) FROM wg_pairs wp WHERE NOT EXISTS (SELECT 1 FROM node_pool np WHERE np.uuid = wp.entry_uuid) OR NOT EXISTS (SELECT 1 FROM node_pool np WHERE np.uuid = wp.peer_uuid)",
		},
		{
			name: "wg_pair_nodes -> wg_pairs/node_pool",
			sql:  "SELECT COUNT(*) FROM wg_pair_nodes wpn WHERE NOT EXISTS (SELECT 1 FROM wg_pairs wp WHERE wp.id = wpn.pair_id) OR NOT EXISTS (SELECT 1 FROM node_pool np WHERE np.uuid = wpn.node_uuid)",
		},
		{
			name: "node_traffic_stats -> node_pool",
			sql:  "SELECT COUNT(*) FROM node_traffic_stats nts WHERE NOT EXISTS (SELECT 1 FROM node_pool np WHERE np.uuid = nts.node_uuid)",
		},
	}
	for _, chk := range checks {
		var orphans int64
		if err := dstTx.Raw(chk.sql).Scan(&orphans).Error; err != nil {
			return fmt.Errorf("核对关联完整性 (%s) 失败: %w", chk.name, err)
		}
		if orphans > 0 {
			return fmt.Errorf("迁移后关联完整性校验失败 (%s): 发现 %d 条孤儿记录", chk.name, orphans)
		}
	}
	return nil
}

// SyncNodeTrafficStatSequence 同步 node_traffic_stats.id 的 PostgreSQL 序列到当前最大 ID。
// 典型场景：从 SQLite 迁移后已写入显式 ID，但序列仍停留在较小值，导致后续插入报 23505。
func SyncNodeTrafficStatSequence() error {
	if DB == nil {
		return nil
	}
	return syncNodeTrafficStatSequenceForDB(DB)
}

func syncNodeTrafficStatSequenceForDB(db *gorm.DB) error {
	if db == nil {
		return nil
	}

	// nextval 将返回 max(id)+1（当表为空时返回 1）
	return db.Exec(`
		SELECT setval(
			pg_get_serial_sequence('node_traffic_stats', 'id'),
			COALESCE((SELECT MAX(id) FROM node_traffic_stats), 0) + 1,
			false
		)
	`).Error
}

// migrateTableTx 在指定源/目标事务中全量迁移表（目标表已在事务开头清空）。
func migrateTableTx[T any](srcTx, dstTx *gorm.DB, tableName string, required bool) (int64, error) {
	if !srcTx.Migrator().HasTable(tableName) {
		if required {
			return 0, fmt.Errorf("源表 %s 不存在", tableName)
		}
		return 0, nil
	}
	var records []T
	if err := srcTx.Find(&records).Error; err != nil {
		return 0, fmt.Errorf("读取源表 %s 失败: %w", tableName, err)
	}
	if len(records) == 0 {
		if logger.Log != nil {
			logger.Log.Info("迁移空表（已清空目标表）", "table", tableName)
		}
		return 0, nil
	}
	if migrateBeforeInsert != nil {
		if err := migrateBeforeInsert(tableName, 0); err != nil {
			return 0, err
		}
	}
	// GORM CreateInBatches both omits Go zero values (e.g. false / 0) for columns tagged with
	// non-zero `default:...` AND mutates the in-memory slice in-place with those defaults.
	// Capture all zero-valued defaulted columns BEFORE CreateInBatches and explicitly write
	// them back afterwards so migrated state (e.g. Switchback=false, Enabled=false) is exact.
	type rowZeroFix struct {
		pkCols  []string
		pkVals  []interface{}
		updates map[string]interface{}
	}
	var zeroFixes []rowZeroFix
	ctx := context.Background()
	if dstTx.Statement != nil && dstTx.Statement.Context != nil {
		ctx = dstTx.Statement.Context
	}
	stmt := &gorm.Statement{DB: dstTx}
	if err := stmt.Parse(&records[0]); err != nil {
		return 0, fmt.Errorf("解析目标表 %s 结构失败: %w", tableName, err)
	}
	// SQLite accepts oversized values. Reject the whole migration instead of
	// silently modifying a domain, reference or other configuration value.
	if stmt.Schema != nil && dstTx.Dialector.Name() == "postgres" {
		for _, f := range stmt.Schema.Fields {
			if f.DBName == "" || f.FieldType.Kind() != reflect.String {
				continue
			}
			limit := f.Size
			if typ := strings.ToLower(string(f.DataType)); strings.HasPrefix(typ, "varchar(") && strings.HasSuffix(typ, ")") {
				limit, _ = strconv.Atoi(typ[len("varchar(") : len(typ)-1])
			} else if f.DataType != schema.String {
				continue
			}
			if limit <= 0 {
				continue
			}
			for i := range records {
				val, _ := f.ValueOf(ctx, reflect.ValueOf(&records[i]).Elem())
				if s, ok := val.(string); ok && len(s) > limit && utf8.RuneCountInString(s) > limit {
					return 0, fmt.Errorf("迁移失败，%s.%s 第 %d 条记录超过 %d 个字符，请修正源数据后重试", tableName, f.DBName, i+1, limit)
				}
			}
		}
	}
	if stmt.Schema != nil && len(stmt.Schema.PrimaryFields) > 0 {
		var defaultedFields []*schema.Field
		for _, f := range stmt.Schema.Fields {
			if f.DBName == "" || f.PrimaryKey || !f.HasDefaultValue {
				continue
			}
			dv := strings.TrimSpace(strings.ToLower(f.DefaultValue))
			if dv == "" || dv == "''" || dv == "0" || dv == "false" || dv == "null" {
				continue
			}
			defaultedFields = append(defaultedFields, f)
		}
		if len(defaultedFields) > 0 {
			for i := range records {
				rv := reflect.ValueOf(&records[i]).Elem()
				updates := make(map[string]interface{})
				for _, f := range defaultedFields {
					if val, isZero := f.ValueOf(ctx, rv); isZero {
						updates[f.DBName] = val
					}
				}
				if len(updates) == 0 {
					continue
				}
				fix := rowZeroFix{
					pkCols:  make([]string, 0, len(stmt.Schema.PrimaryFields)),
					pkVals:  make([]interface{}, 0, len(stmt.Schema.PrimaryFields)),
					updates: updates,
				}
				for _, pk := range stmt.Schema.PrimaryFields {
					pkVal, _ := pk.ValueOf(ctx, rv)
					fix.pkCols = append(fix.pkCols, pk.DBName)
					fix.pkVals = append(fix.pkVals, pkVal)
				}
				zeroFixes = append(zeroFixes, fix)
			}
		}
	}
	if err := dstTx.Session(&gorm.Session{SkipHooks: true}).CreateInBatches(records, 100).Error; err != nil {
		return 0, fmt.Errorf("写入目标表 %s 失败: %w", tableName, err)
	}
	for _, fix := range zeroFixes {
		q := dstTx.Session(&gorm.Session{SkipHooks: true}).Table(tableName)
		for idx, col := range fix.pkCols {
			q = q.Where(clause.Eq{Column: clause.Column{Name: col}, Value: fix.pkVals[idx]})
		}
		if err := q.Updates(fix.updates).Error; err != nil {
			return 0, fmt.Errorf("同步目标表 %s 零值字段失败: %w", tableName, err)
		}
	}
	if logger.Log != nil {
		logger.Log.Info("表迁移成功", "table", tableName, "records", len(records))
	}
	return int64(len(records)), nil
}

// migrateTrafficStatsKeysetTx 使用稳定主键 (id) 游标分页迁移 node_traffic_stats，避免 OFFSET 漂移或重复。
func migrateTrafficStatsKeysetTx(srcTx, dstTx *gorm.DB, batchSize int) (int64, error) {
	const tableName = "node_traffic_stats"
	if !srcTx.Migrator().HasTable(tableName) {
		return 0, nil
	}
	var total int64
	if err := srcTx.Model(&NodeTrafficStat{}).Count(&total).Error; err != nil {
		return 0, fmt.Errorf("统计源表 %s 行数失败: %w", tableName, err)
	}
	if total == 0 {
		if logger.Log != nil {
			logger.Log.Info("迁移空表（已清空目标表）", "table", tableName)
		}
		return 0, nil
	}

	var lastID uint64
	var migrated int64
	batchIdx := 0
	for {
		var batch []NodeTrafficStat
		query := srcTx.Order("id ASC").Limit(batchSize)
		if batchIdx > 0 {
			query = query.Where("id > ?", lastID)
		}
		if err := query.Find(&batch).Error; err != nil {
			return 0, fmt.Errorf("读取源表 %s (after_id=%d) 失败: %w", tableName, lastID, err)
		}
		if len(batch) == 0 {
			break
		}
		if migrateBeforeInsert != nil {
			if err := migrateBeforeInsert(tableName, batchIdx); err != nil {
				return 0, err
			}
		}
		if err := dstTx.Session(&gorm.Session{SkipHooks: true}).CreateInBatches(batch, batchSize).Error; err != nil {
			return 0, fmt.Errorf("写入目标表 %s (batch=%d) 失败: %w", tableName, batchIdx, err)
		}
		lastID = batch[len(batch)-1].ID
		migrated += int64(len(batch))
		batchIdx++
		if logger.Log != nil {
			logger.Log.Debug("批量迁移进度", "table", tableName, "migrated", migrated, "total", total)
		}
	}
	if migrated != total {
		return 0, fmt.Errorf("源表 %s 快照计数不一致: count=%d migrated=%d", tableName, total, migrated)
	}
	if logger.Log != nil {
		logger.Log.Info("大表迁移成功", "table", tableName, "records", migrated)
	}
	return migrated, nil
}

// ------------------- 节点流量数据批量删除 -------------------

// DeleteNodeTrafficStatsBatched 分批删除指定节点的流量统计数据。
// 每批删除 batchSize 条记录，每批使用独立事务，大幅降低长事务锁持有时间，
// 避免在流量数据量巨大时一次性 DELETE 导致数据库锁表、WAL 膨胀或连接池耗尽。
// 返回总删除条数和首次遇到的错误（如果有）。
func DeleteNodeTrafficStatsBatched(nodeUUID string, batchSize int) (int64, error) {
	return ClearTrafficStatsWithBaseline(nodeUUID, batchSize, 0, 0)
}

// ClearTrafficStatsWithBaseline includes pending samples not yet flushed to node_pool.
// The caller serializes cycle resets and new history writes.
func ClearTrafficStatsWithBaseline(nodeUUID string, batchSize int, up, down int64) (int64, error) {
	if batchSize <= 0 {
		batchSize = 1000
	}

	var totalDeleted int64
	for {
		// Commit the count with each bounded batch. A later failure leaves
		// the count consistent with the rows that were actually removed.
		var deleted int64
		err := DB.Transaction(func(tx *gorm.DB) error {
			subQuery := tx.Model(&NodeTrafficStat{}).Select("id").Where("node_uuid = ?", nodeUUID).Order("id").Limit(batchSize)
			result := tx.Where("id IN (?)", subQuery).Delete(&NodeTrafficStat{})
			if result.Error != nil {
				return result.Error
			}
			deleted = result.RowsAffected
			var count any = int64(0)
			if deleted == int64(batchSize) {
				count = gorm.Expr("CASE WHEN traffic_history_count IS NULL THEN NULL WHEN traffic_history_count > ? THEN traffic_history_count - ? ELSE 0 END", deleted, deleted)
			}
			values := map[string]any{"traffic_history_count": count}
			if deleted < int64(batchSize) {
				// The first post-clear increment starts at the persisted counters.
				// No synthetic sample, no change to billing totals or timestamps.
				var remaining int64
				if err := tx.Model(&NodeTrafficStat{}).Where("node_uuid = ?", nodeUUID).Count(&remaining).Error; err != nil {
					return err
				}
				if remaining != 0 {
					return errors.New("traffic history deletion incomplete")
				}
				values["traffic_history_base_cycle"] = gorm.Expr("traffic_cycle")
				values["traffic_history_base_up"] = gorm.Expr("CASE WHEN traffic_up > ? THEN traffic_up ELSE ? END", up, up)
				values["traffic_history_base_down"] = gorm.Expr("CASE WHEN traffic_down > ? THEN traffic_down ELSE ? END", down, down)
			}
			update := tx.Model(&NodePool{}).Where("uuid = ?", nodeUUID).UpdateColumns(values)
			if update.Error != nil {
				return update.Error
			}
			if update.RowsAffected != 1 {
				return gorm.ErrRecordNotFound
			}
			return nil
		})
		if err != nil {
			return totalDeleted, err
		}
		totalDeleted += deleted
		if deleted < int64(batchSize) {
			break
		}
	}
	return totalDeleted, nil
}

// ------------------- PostgreSQL VACUUM -------------------

// migrateAgentIdentitiesTx 迁移仍在 node_pool 中存在关联节点的 Agent 身份记录，
// 自动跳过历史版本删除节点时残留的孤儿记录，避免阻断 SQLite → PostgreSQL 迁移。
func migrateAgentIdentitiesTx(srcTx, dstTx *gorm.DB) (int64, error) {
	const tableName = "agent_identities"
	if !srcTx.Migrator().HasTable(tableName) {
		return 0, nil
	}
	var records []AgentIdentity
	if err := srcTx.Where("EXISTS (SELECT 1 FROM node_pool np WHERE np.uuid = agent_identities.node_uuid)").Find(&records).Error; err != nil {
		return 0, fmt.Errorf("读取源表 %s 失败: %w", tableName, err)
	}
	var total int64
	if err := srcTx.Model(&AgentIdentity{}).Count(&total).Error; err == nil && total > int64(len(records)) && logger.Log != nil {
		logger.Log.Warn("迁移时已跳过孤儿 agent_identities 记录", "skipped", total-int64(len(records)))
	}
	if len(records) == 0 {
		return 0, nil
	}
	if migrateBeforeInsert != nil {
		if err := migrateBeforeInsert(tableName, 0); err != nil {
			return 0, err
		}
	}
	if err := dstTx.Session(&gorm.Session{SkipHooks: true}).CreateInBatches(records, 100).Error; err != nil {
		return 0, fmt.Errorf("写入目标表 %s 失败: %w", tableName, err)
	}
	return int64(len(records)), nil
}

func migrateWGPairsTx(srcTx, dstTx *gorm.DB) (int64, error) {
	const tableName = "wg_pairs"
	if !srcTx.Migrator().HasTable(tableName) {
		return 0, nil
	}
	var all []WGPair
	if err := srcTx.Find(&all).Error; err != nil {
		return 0, fmt.Errorf("读取源表 %s 失败: %w", tableName, err)
	}
	if len(all) == 0 {
		return 0, nil
	}
	var existingUUIDs []string
	if err := srcTx.Model(&NodePool{}).Pluck("uuid", &existingUUIDs).Error; err != nil {
		return 0, fmt.Errorf("读取节点索引失败: %w", err)
	}
	nodeSet := make(map[string]struct{}, len(existingUUIDs))
	for _, u := range existingUUIDs {
		nodeSet[u] = struct{}{}
	}
	records := make([]WGPair, 0, len(all))
	skipped := 0
	for _, p := range all {
		_, hasEntry := nodeSet[p.EntryUUID]
		_, hasPeer := nodeSet[p.PeerUUID]
		if (!hasEntry || !hasPeer) && p.Status == "disabled" {
			skipped++
			continue
		}
		records = append(records, p)
	}
	if skipped > 0 && logger.Log != nil {
		logger.Log.Warn("迁移时已跳过已停用孤儿 wg_pairs 记录", "skipped", skipped)
	}
	if len(records) == 0 {
		return 0, nil
	}
	if migrateBeforeInsert != nil {
		if err := migrateBeforeInsert(tableName, 0); err != nil {
			return 0, err
		}
	}
	if err := dstTx.Session(&gorm.Session{SkipHooks: true}).CreateInBatches(records, 100).Error; err != nil {
		return 0, fmt.Errorf("写入目标表 %s 失败: %w", tableName, err)
	}
	return int64(len(records)), nil
}

// VacuumDatabase 对 PostgreSQL 执行 VACUUM（回收已删除行占用的磁盘空间）。
// PostgreSQL 使用 MVCC 机制，DELETE 只是标记行为"死元组"，磁盘空间不会立即释放，
// 必须通过 VACUUM 回收。普通 VACUUM 回收空间供表复用，VACUUM FULL 会彻底压缩表文件
// 但需要排他锁。此函数执行普通 VACUUM（非阻塞），适合在线运行。
func VacuumDatabase() error {
	dbMu.RLock()
	defer dbMu.RUnlock()
	if DB == nil || DB.Dialector == nil || DB.Dialector.Name() != "postgres" {
		return fmt.Errorf("VACUUM 仅适用于 PostgreSQL 数据库")
	}
	sqlDB, err := DB.DB()
	if err != nil {
		return fmt.Errorf("获取底层连接失败: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// VACUUM 不能在事务中执行，直接使用底层 sql.DB
	_, err = sqlDB.ExecContext(ctx, "VACUUM")
	if err != nil {
		return fmt.Errorf("执行 VACUUM 失败: %w", err)
	}
	return nil
}

// VacuumTable 对 PostgreSQL 指定表执行 VACUUM。
func VacuumTable(tableName string) error {
	dbMu.RLock()
	defer dbMu.RUnlock()
	if DB == nil || DB.Dialector == nil || DB.Dialector.Name() != "postgres" {
		return fmt.Errorf("VACUUM 仅适用于 PostgreSQL 数据库")
	}
	// 表名白名单，防止 SQL 注入（覆盖全部托管表）
	allowed := map[string]bool{
		"node_pool":                    true,
		"agent_identities":             true,
		"wg_pairs":                     true,
		"wg_pair_nodes":                true,
		"dns_providers":                true,
		"forward_groups":               true,
		"port_forwards":                true,
		"node_traffic_stats":           true,
		"sys_config":                   true,
		"airport_subs":                 true,
		"airport_nodes":                true,
		"airport_speed_test_histories": true,
		"airport_speed_test_results":   true,
		"custom_nodes":                 true,
	}
	if !allowed[tableName] {
		return fmt.Errorf("不允许对表 %s 执行 VACUUM", tableName)
	}
	sqlDB, err := DB.DB()
	if err != nil {
		return fmt.Errorf("获取底层连接失败: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	_, err = sqlDB.ExecContext(ctx, "VACUUM "+tableName)
	if err != nil {
		return fmt.Errorf("执行 VACUUM %s 失败: %w", tableName, err)
	}
	return nil
}

// CloseDB 关闭当前数据库连接池（确保 SQLite 完成 WAL checkpoint，PostgreSQL 优雅释放连接）。
func CloseDB() error {
	dbMu.Lock()
	defer dbMu.Unlock()
	if DB == nil {
		return nil
	}
	sqlDB, err := DB.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// ------------------- 辅助函数 -------------------

// formatBytesHuman 格式化字节数为人类可读形式
func formatBytesHuman(bytes int64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)
	switch {
	case bytes >= GB:
		return fmt.Sprintf("%.2f GB", float64(bytes)/float64(GB))
	case bytes >= MB:
		return fmt.Sprintf("%.2f MB", float64(bytes)/float64(MB))
	case bytes >= KB:
		return fmt.Sprintf("%.2f KB", float64(bytes)/float64(KB))
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}

// GetUnderlyingDB 获取底层 sql.DB 实例 (用于外部模块的 Ping、Stats 等)
func GetUnderlyingDB() (*sql.DB, error) {
	return DB.DB()
}

// ------------------- Web 端口管理 -------------------

// DefaultWebPort Web 服务默认监听端口
const DefaultWebPort = 8080

// isRunningInDocker 检测当前是否运行在 Docker 容器内
// 通过检查 /.dockerenv 文件或 /proc/1/cgroup 中是否包含 docker/containerd 关键字判断，
// 不需要任何额外的环境依赖。
func isRunningInDocker() bool {
	// 方法 1: 检查 /.dockerenv 文件（Docker 运行时自动创建）
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	// 方法 2: 检查 /proc/1/cgroup 中是否包含 docker 或 containerd 关键字
	data, err := os.ReadFile("/proc/1/cgroup")
	if err == nil {
		content := strings.ToLower(string(data))
		if strings.Contains(content, "docker") || strings.Contains(content, "containerd") {
			return true
		}
	}
	return false
}

// GetWebPort 获取 Web 服务监听端口。
// 规则：
//  1. Docker 环境始终返回 8080（避免用户在容器内误改端口导致服务不可达）
//  2. 非 Docker 环境：优先读取 data/dbconfig.json 中的 web_port 字段
//  3. 若未配置或值无效（<1 或 >65535），返回默认端口 8080
func GetWebPort() int {
	if isRunningInDocker() {
		return DefaultWebPort
	}
	cfg := LoadDBConfig()
	if cfg.WebPort >= 1 && cfg.WebPort <= 65535 {
		return cfg.WebPort
	}
	return DefaultWebPort
}

// GetWebPortStr 返回 Web 端口的字符串形式，格式如 ":8080"，可直接用于 http.Server.Addr
func GetWebPortStr() string {
	return fmt.Sprintf(":%d", GetWebPort())
}
