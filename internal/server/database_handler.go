package server

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/google/uuid"

	"wirearc/internal/database"
	"wirearc/internal/logger"
	"wirearc/internal/service"
)

// ------------------- [数据库管理 API] -------------------

var panelBootID = uuid.NewString()

// apiGetDBStatus 获取当前数据库的状态信息
func apiGetDBStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	status, cfg, err := database.GetDBStatus()
	if err != nil {
		sendJSON(w, "error", err.Error())
		return
	}

	sendJSON(w, "success", map[string]interface{}{
		"boot_id": panelBootID,
		"data":    status,
		"config":  cfg,
	})
}

// apiTestDBConnection 测试 PostgreSQL 数据库连接
func apiTestDBConnection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		User     string `json:"user"`
		Password string `json:"password"`
		DBName   string `json:"dbname"`
		SSLMode  string `json:"sslmode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendJSON(w, "error", "请求数据格式错误")
		return
	}

	if req.Host == "" || req.User == "" || req.DBName == "" {
		sendJSON(w, "error", "主机地址、用户名和数据库名不能为空")
		return
	}

	cfg := database.DBConfig{
		Type:     "postgres",
		Host:     req.Host,
		Port:     req.Port,
		User:     req.User,
		Password: req.Password,
		DBName:   req.DBName,
		SSLMode:  req.SSLMode,
	}

	version, err := database.TestPostgresConnection(cfg)
	if err != nil {
		logger.Log.Warn("PostgreSQL 连接测试失败", "host", req.Host, "error", err)
		sendJSON(w, "error", "连接失败: "+err.Error())
		return
	}

	logger.Log.Info("PostgreSQL 连接测试成功", "host", req.Host, "version", version)
	sendJSON(w, "success", map[string]interface{}{
		"message": "连接成功",
		"version": version,
	})
}

// apiSwitchDatabase 切换数据库引擎
func apiSwitchDatabase(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		RestartPanel bool   `json:"restart_panel"`
		Type         string `json:"type"`
		Host         string `json:"host"`
		Port         int    `json:"port"`
		User         string `json:"user"`
		Password     string `json:"password"`
		DBName       string `json:"dbname"`
		SSLMode      string `json:"sslmode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendJSON(w, "error", "请求数据格式错误")
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))

	if !req.RestartPanel {
		sendJSON(w, "error", "切换数据库需要重启面板，请刷新页面后确认")
		return
	}

	if req.Type != "sqlite" && req.Type != "postgres" {
		sendJSON(w, "error", "不支持的数据库类型")
		return
	}

	cfg := database.DBConfig{
		Type:     req.Type,
		Host:     req.Host,
		Port:     req.Port,
		User:     req.User,
		Password: req.Password,
		DBName:   req.DBName,
		SSLMode:  req.SSLMode,
	}

	// 如果切换到 postgres，先验证连接参数
	if req.Type == "postgres" {
		if req.Host == "" || req.User == "" || req.DBName == "" {
			sendJSON(w, "error", "PostgreSQL 连接参数不完整")
			return
		}
		if _, err := database.TestPostgresConnection(cfg); err != nil {
			sendJSON(w, "error", "PostgreSQL 连接验证失败: "+err.Error())
			return
		}
	}

	handleDBSwitch(w, cfg, false)
}

// Activation is a panel-only restart. All workers, sessions and caches must
// initialize against the new database; never swap the global handle in place.
func handleDBSwitch(w http.ResponseWriter, cfg database.DBConfig, migrate bool) {
	exe, err := os.Executable()
	if err != nil || runtime.GOOS == "windows" {
		sendJSON(w, "error", "当前环境不支持自动重启面板，未切换数据库")
		return
	}
	if runtime.GOOS == "linux" {
		exe = "/proc/self/exe"
	}
	if info, err := os.Stat(exe); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		sendJSON(w, "error", "无法确认面板可执行文件，未切换数据库")
		return
	}
	// exec replaces the panel without running deferred cleanup. Keep the
	// admission gate closed across the cutover, including streamed tests
	// and background tests still creating their history records.
	release := panelSpeedWorkers.reserveIdle()
	if release == nil {
		sendJSON(w, "error", "请等待测速任务完成后再切换数据库")
		return
	}
	defer release()
	notified := false
	err = service.SwitchPanelDatabase(cfg, migrate, func() {
		notified = true
		sendPanelRestartNotice(w)
		// Allow local/proxy/cloudflared buffers a brief window to flush the 202 body before stopping tunnel or exec.
		time.Sleep(100 * time.Millisecond)
	}, func() error { return syscall.Exec(exe, os.Args, os.Environ()) })
	if err != nil {
		logger.Log.Error("切换数据库失败", "type", cfg.Type, "error", err)
		if !notified {
			sendJSON(w, "error", "切换失败: "+err.Error())
		}
	}
}

func sendPanelRestartNotice(w http.ResponseWriter) {
	// Finish the body before exec closes the listener, including on HTTP/1.1.
	body, _ := json.Marshal(map[string]any{"status": "success", "restarting": true, "boot_id": panelBootID})
	w.Header().Set("Content-Type", "application/json")
	// Do not leave a gzip stream unfinished when exec closes open sockets.
	w.Header().Set("Content-Encoding", "identity")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write(body)
	_ = http.NewResponseController(w).Flush()
}

// apiVacuumDatabase 对 PostgreSQL 执行 VACUUM 回收死元组占用的磁盘空间
func apiVacuumDatabase(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Table string `json:"table"` // 可选，指定表名；为空则 VACUUM 整个数据库
	}
	// 允许空 body
	_ = json.NewDecoder(r.Body).Decode(&req)

	var err error
	if req.Table != "" {
		err = database.VacuumTable(req.Table)
	} else {
		err = database.VacuumDatabase()
	}

	if err != nil {
		logger.Log.Warn("VACUUM 执行失败", "table", req.Table, "error", err)
		sendJSON(w, "error", err.Error())
		return
	}

	msg := "VACUUM 执行成功，已回收可用空间"
	if req.Table != "" {
		msg = "VACUUM " + req.Table + " 执行成功"
	}
	logger.Log.Info("VACUUM 执行成功", "table", req.Table)
	sendJSON(w, "success", msg)
}

// apiMigrateDatabase 从 SQLite 迁移数据到 PostgreSQL
func apiMigrateDatabase(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		SwitchAfterMigration bool   `json:"switch_after_migration"`
		Host                 string `json:"host"`
		Port                 int    `json:"port"`
		User                 string `json:"user"`
		Password             string `json:"password"`
		DBName               string `json:"dbname"`
		SSLMode              string `json:"sslmode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendJSON(w, "error", "请求数据格式错误")
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))

	if req.Host == "" || req.User == "" || req.DBName == "" {
		sendJSON(w, "error", "PostgreSQL 连接参数不完整")
		return
	}

	pgCfg := database.DBConfig{
		Type:     "postgres",
		Host:     req.Host,
		Port:     req.Port,
		User:     req.User,
		Password: req.Password,
		DBName:   req.DBName,
		SSLMode:  req.SSLMode,
	}

	// 先测试连接
	if _, err := database.TestPostgresConnection(pgCfg); err != nil {
		sendJSON(w, "error", "PostgreSQL 连接失败: "+err.Error())
		return
	}

	if req.SwitchAfterMigration {
		handleDBSwitch(w, pgCfg, true)
		return
	}
	// 保留旧版仅复制接口：迁移前先将内存中尚未落库的实时流量刷盘
	if err := service.FlushTrafficSnapshot(); err != nil {
		logger.Log.Warn("迁移前刷盘实时流量失败，继续执行迁移", "error", err)
	}
	if err := database.MigrateToPostgres(pgCfg); err != nil {
		logger.Log.Error("数据迁移失败", "error", err)
		sendJSON(w, "error", "迁移失败: "+err.Error())
		return
	}

	logger.Log.Info("数据迁移成功: SQLite → PostgreSQL")
	sendJSON(w, "success", "数据迁移成功！所有数据已从 SQLite 复制到 PostgreSQL。")
}
