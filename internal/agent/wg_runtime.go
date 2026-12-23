package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"path/filepath"
	"strings"
	"time"

	"wirearc/internal/agent/singbox"
	"wirearc/internal/agent/wgrelay"
)

func (rt *Runtime) ensureWGManager() error {
	if rt.wgManager != nil {
		return nil
	}
	configPath := filepath.Join(singbox.ResolveWorkDir(), "singbox-config.json")
	if rt.cfg != nil && rt.cfg.Singbox != nil && rt.cfg.Singbox.ConfigPath != "" {
		configPath = rt.cfg.Singbox.ConfigPath
	}
	manager, err := wgrelay.New(filepath.Join(filepath.Dir(configPath), "wg-relay"))
	if err != nil {
		return err
	}
	rt.wgManager = manager
	return nil
}

func wgV2FailureMessage(err error) string {
	switch {
	case errors.Is(err, wgrelay.ErrUnsupported):
		return "WG 初始化失败：需 Linux/systemd、root 权限及 ip/wg 工具"
	case errors.Is(err, singbox.ErrWGRouteStale):
		return "WG 路由状态冲突（节点存在未释放的旧配对或过期修订），请检查节点路由状态后重试"
	case errors.Is(err, singbox.ErrWGConfigCheck):
		return "WG sing-box 配置校验失败，请检查节点 sing-box 版本与协议配置"
	default:
		return "WG REALITY→SS 操作失败；保持阻断，请检查阶段状态及双端配置"
	}
}

// Called under commandMu. WG operations never enter the ordinary sing-box
// configuration path or stop its existing listeners.
func (rt *Runtime) executeWGCommand(cmd ServerCommand, reply func(CommandResult)) {
	fail := func(message string) { reply(CommandResult{Type: "result", Status: "error", Message: message}) }
	if rt.cfg == nil || strings.TrimSpace(rt.cfg.InstallID) == "" || validateAgentTransport(rt.cfg) != nil {
		fail("WG 中转要求已完成独立身份绑定，并通过可信 HTTPS/WSS 连接到面板")
		return
	}
	probeFailure := func(err error) bool {
		if !errors.Is(err, wgrelay.ErrProbeTimeout) {
			return false
		}
		reply(CommandResult{Type: "result", Status: "error", ErrorCode: wgrelay.ProbeTimeoutCode, Message: "WG 探活超时"})
		return true
	}
	ctx := rt.commandCtx
	if ctx == nil {
		ctx = context.Background()
	}
	cmdTimeout := 75 * time.Second
	switch cmd.Action {
	case "wg-v2-status", "wg-v2-ss", "wg-verify", "wg-status":
		// Keep periodic health probes bounded well below the 90s local WG route lease
		// so a stuck probe can never hold commandMu past lease expiry.
		cmdTimeout = 18 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()

	forward := strings.HasPrefix(cmd.Action, "wg-forward-")
	if forward {
		action := strings.TrimPrefix(cmd.Action, "wg-forward-")
		if action == "inspect" || action == "retire" {
			mgr, ok := rt.wgManager.(*wgrelay.Manager)
			if rt.wgManager != nil && !ok {
				fail("WG 管理器不支持残留检查")
				return
			}
			data, err := wgrelay.RecoverForward(ctx, mgr, rt.wgRelayStateDir(), action, cmd.Payload)
			if err != nil {
				fail("WG 转发记录已变化或无法读取，请重新检查")
				return
			}
			reply(CommandResult{Type: "result", Status: "ok", Data: data})
			return
		}
		if action == "public" || action == "stop" {
			probeCtx, done := context.WithTimeout(ctx, 4*time.Second)
			defer done()
			status, err := rt.publicForwards.Apply(probeCtx, cmd.Payload, action == "stop")
			if err != nil {
				fail(err.Error())
				return
			}
			data, _ := json.Marshal(status)
			reply(CommandResult{Type: "result", Status: "ok", Data: data})
			return
		}
		switch action {
		case "prepare", "configure", "verify", "activate", "remove":
			cmd.Action = "wg-" + action
		default:
			fail("未知端口转发命令")
			return
		}
	}
	if strings.HasPrefix(cmd.Action, "wg-v2-") {
		data, err := rt.executeWGV2(ctx, cmd)
		if err != nil {
			log.Printf("[Agent] WG v2 命令失败 (action=%s): %v", cmd.Action, err)
			if cmd.Action == "wg-v2-status" && probeFailure(err) {
				return
			}
			if cmd.Action == "wg-v2-status" && errors.Is(err, wgrelay.ErrLeaseInvalid) {
				reply(CommandResult{Type: "result", Status: "error", ErrorCode: wgrelay.LeaseInvalidCode, Message: "WG 本地租约已过期或未初始化，需重新建链"})
				return
			}
			if cmd.Action == "wg-v2-ss" && errors.Is(err, wgrelay.ErrProbeTimeout) {
				reply(CommandResult{Type: "result", Status: "error", ErrorCode: wgrelay.QueueBusyCode, Message: "SS 运行时正在重启，请稍后重试"})
				return
			}
			fail(wgV2FailureMessage(err))
			return
		}
		reply(CommandResult{Type: "result", Status: "ok", Data: data})
		return
	}
	switch cmd.Action {
	case "wg-prepare", "wg-configure", "wg-verify", "wg-activate", "wg-remove", "wg-status":
	default:
		fail("不支持的 WG 操作")
		return
	}
	if err := rt.ensureWGManager(); err != nil {
		log.Printf("[Agent] WG 管理器初始化失败 (action=%s): %v", cmd.Action, err)
		fail("WG 初始化失败：需 Linux/systemd、root 权限、ip/wg 工具及独占的安全状态目录")
		return
	}
	reply(CommandResult{Type: "accepted", Status: "ok", Stage: "正在执行受管 WG 操作"})
	data, err := rt.wgManager.Execute(ctx, cmd.Action, cmd.Payload)
	if err != nil {
		log.Printf("[Agent] WG 命令失败 (action=%s): %v", cmd.Action, err)
		if forward && (errors.Is(err, wgrelay.ErrRevisionConflict) || errors.Is(err, wgrelay.ErrStaleRevision) || errors.Is(err, wgrelay.ErrNewerPrepare)) {
			reply(CommandResult{Type: "result", Status: "error", ErrorCode: wgrelay.ForwardRevisionCode, Message: "转发配置版本冲突"})
			return
		}
		if cmd.Action == "wg-verify" && probeFailure(err) {
			return
		}
		fail("WG 操作失败；请检查权限、端口/路由冲突及双端连接，等待面板完成清理后重试")
		return
	}
	reply(CommandResult{Type: "result", Status: "ok", Data: data})
}
