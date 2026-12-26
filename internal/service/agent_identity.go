package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"nhooyr.io/websocket"
	"wirearc/internal/agent/wgrelay"
	"wirearc/internal/database"
	"wirearc/internal/logger"
	"wirearc/internal/requestmeta"
)

const WGRelayCapability = "wg-relay-v1"
const WGRelayV2Capability = "wg-reality-ss-v2"
const AgentCapabilityHeader = "X-WireArc-Capabilities"
const AgentInstallIDHeader = "X-WireArc-Install-ID"

var ErrForwardRotation = errors.New("请先移除该节点绑定的转发线路并等待清理完成，再换绑 Agent")
var ErrAgentIdentity = errors.New("invalid or revoked agent credentials")

// Serializes credential changes with connection replacement in this process.
var agentIdentityMu sync.Mutex

func agentSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func agentHash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// IssueAgentEnrollment replaces any outstanding token. Rotation revokes the old
// secret immediately; a durable Bound tombstone is retained until re-enrollment.
func IssueAgentEnrollment(nodeUUID string, rotate bool) (string, time.Time, error) {
	// Serialize with CreateForward so rotation cannot slip between reading
	// the endpoint credentials and committing a new route.
	unlock := WGAcquireNodeLocks(nodeUUID)
	defer unlock()
	agentIdentityMu.Lock()
	defer agentIdentityMu.Unlock()
	token, err := agentSecret()
	if err != nil {
		return "", time.Time{}, err
	}
	expires := time.Now().UTC().Add(10 * time.Minute)
	var node database.NodePool
	err = database.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("uuid = ?", nodeUUID).First(&node).Error; err != nil {
			return err
		}
		row := database.AgentIdentity{NodeUUID: node.UUID, InstallID: node.InstallID}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
			return err
		}
		updates := map[string]interface{}{"enrollment_hash": agentHash(token), "enrollment_expires_at": expires}
		var current database.AgentIdentity
		if err := tx.Where("node_uuid = ? AND install_id = ?", node.UUID, node.InstallID).First(&current).Error; err != nil {
			return err
		}
		if !rotate && current.Bound {
			return errors.New("agent already bound; explicit rotation required")
		}
		if rotate {
			// A revoked agent must still be able to enroll for explicit cleanup.
			// Public forwarding binds only the entry, WG binds both endpoints.
			if current.Bound && current.SecretHash != "" {
				var count int64
				if err := tx.Model(&database.PortForward{}).
					Where("entry_uuid = ? OR (mode = ? AND peer_uuid = ?)", node.UUID, "wireguard", node.UUID).
					Count(&count).Error; err != nil {
					return err
				}
				if count > 0 {
					return ErrForwardRotation
				}
			}
			updates["secret_hash"] = ""
			updates["bound"] = true
		}
		return requireSingleWrite(tx.Model(&database.AgentIdentity{}).Where("node_uuid = ? AND install_id = ?", node.UUID, node.InstallID).Updates(updates))
	})
	if err != nil {
		return "", time.Time{}, err
	}
	if rotate {
		GetTrafficHub().disconnectAgent(node.InstallID)
	}
	return token, expires, nil
}

func RedeemAgentEnrollment(installID, token string) (string, error) {
	if installID == "" || len(token) != 64 {
		return "", ErrAgentIdentity
	}
	agentIdentityMu.Lock()
	defer agentIdentityMu.Unlock()
	secret, err := agentSecret()
	if err != nil {
		return "", err
	}
	err = database.DB.Transaction(func(tx *gorm.DB) error {
		var node database.NodePool
		if err := tx.Where("install_id = ?", installID).First(&node).Error; err != nil {
			return ErrAgentIdentity
		}
		// Compare parsed instants too: SQLite stores timestamps as text and
		// timestamps written with different timezone offsets sort incorrectly.
		var identity database.AgentIdentity
		if err := tx.Where("node_uuid = ? AND install_id = ? AND enrollment_hash = ?", node.UUID, installID, agentHash(token)).First(&identity).Error; err != nil || !identity.EnrollmentExpiresAt.After(time.Now()) {
			return ErrAgentIdentity
		}
		result := tx.Model(&database.AgentIdentity{}).Where("node_uuid = ? AND install_id = ? AND enrollment_hash = ? AND enrollment_expires_at > ?", node.UUID, installID, agentHash(token), time.Now().UTC()).Updates(map[string]interface{}{"bound": true, "secret_hash": agentHash(secret), "enrollment_hash": "", "enrollment_expires_at": time.Time{}})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrAgentIdentity
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	GetTrafficHub().disconnectAgent(installID)
	return secret, nil
}

func RevokeAgentIdentity(nodeUUID string) error {
	agentIdentityMu.Lock()
	defer agentIdentityMu.Unlock()
	var node database.NodePool
	if err := database.DB.Where("uuid = ?", nodeUUID).First(&node).Error; err != nil {
		return err
	}
	row := database.AgentIdentity{NodeUUID: node.UUID, InstallID: node.InstallID, Bound: true}
	err := database.DB.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "node_uuid"}}, DoUpdates: clause.Assignments(map[string]interface{}{"bound": true, "secret_hash": "", "enrollment_hash": "", "enrollment_expires_at": time.Time{}})}).Create(&row).Error
	if err == nil {
		GetTrafficHub().disconnectAgent(node.InstallID)
	}
	return err
}

type agentSession struct {
	installID, secretHash               string
	authenticated, wg, wgV2, forwarding bool
}
type commandOwner struct {
	activation *tunnelActivation
	stop       *trafficThresholdRuntimeConfig
	installID  string
	conn       *websocket.Conn
	wg         bool
}

func validAgentSession(installID string, session agentSession) bool {
	return validAgentSessionWithDB(database.DB, installID, session)
}

func validAgentSessionWithDB(db *gorm.DB, installID string, session agentSession) bool {
	if db == nil {
		db = database.DB
	}
	if db == nil {
		return false
	}
	var node database.NodePool
	if db.Select("uuid", "install_id").Where("install_id = ?", installID).First(&node).Error != nil {
		return false
	}
	var id database.AgentIdentity
	err := db.Where("install_id = ?", installID).First(&id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return !session.authenticated
	}
	if err != nil || id.NodeUUID != node.UUID {
		return false
	}
	if !id.Bound {
		return !session.authenticated
	}
	return session.authenticated && session.installID == installID && id.SecretHash != "" && id.SecretHash == session.secretHash
}

// validBoundWGAgentSessionWithDB enforces independent per-node bound credentials
// for all WireGuard control operations (readiness, command dispatch, and result
// acceptance). Ordinary telemetry continues to use validAgentSessionWithDB.
func validBoundWGAgentSessionWithDB(db *gorm.DB, installID string, session agentSession) bool {
	if db == nil {
		db = database.DB
	}
	if db == nil || !session.authenticated || installID == "" || session.installID != installID || session.secretHash == "" {
		return false
	}
	var node database.NodePool
	if db.Select("uuid", "install_id").Where("install_id = ?", installID).First(&node).Error != nil {
		return false
	}
	var id database.AgentIdentity
	if err := db.Where("node_uuid = ? AND install_id = ?", node.UUID, installID).First(&id).Error; err != nil {
		return false
	}
	return id.Bound && id.SecretHash != "" && id.SecretHash == session.secretHash
}

// AgentBindingStatusWithDB returns "bound", "revoked", or "unbound" for a node.
func AgentBindingStatusWithDB(db *gorm.DB, nodeUUID, installID string) string {
	if db == nil {
		db = database.DB
	}
	if db == nil || strings.TrimSpace(installID) == "" {
		return "unbound"
	}
	var id database.AgentIdentity
	query := db.Where("install_id = ?", installID)
	if strings.TrimSpace(nodeUUID) != "" {
		query = query.Where("node_uuid = ?", nodeUUID)
	}
	err := query.First(&id).Error
	if err != nil {
		return "unbound"
	}
	if !id.Bound {
		return "unbound"
	}
	if id.SecretHash == "" {
		return "revoked"
	}
	return "bound"
}

// Credentials (when supplied) require HTTPS, directly or through an explicitly
// trusted proxy. Direct Agent connections declare capabilities via headers and
// are validated against NodePool + optional AgentIdentity state.
func authenticateAgentRequest(r *http.Request) (agentSession, error) {
	auth := r.Header.Get("Authorization")
	id := strings.TrimSpace(r.Header.Get(AgentInstallIDHeader))
	s := agentSession{installID: id}
	for _, cap := range strings.Split(r.Header.Get(AgentCapabilityHeader), ",") {
		switch strings.TrimSpace(cap) {
		case "vless-forward-v1":
			s.forwarding = true
		case WGRelayV2Capability:
			s.wgV2 = true
			s.wg = true
		case WGRelayCapability:
			s.wg = true
		}
	}
	if auth != "" {
		parts := strings.Fields(auth)
		if !requestmeta.IsSecure(r) || len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || len(parts[1]) != 64 || id == "" {
			return s, ErrAgentIdentity
		}
		s.authenticated = true
		s.secretHash = agentHash(parts[1])
	}
	if id != "" && !validAgentSession(id, s) {
		return s, ErrAgentIdentity
	}
	return s, nil
}

func (h *TrafficHub) disconnectAgent(installID string) {
	h.agentMu.Lock()
	conn := h.agentConns[installID]
	delete(h.agentConns, installID)
	delete(h.agentSessions, conn)
	h.agentMu.Unlock()
	if conn != nil {
		h.failAgentCommands(conn)
		_ = conn.CloseNow()
	}
}
func (h *TrafficHub) failAgentCommands(conn *websocket.Conn) {
	var interrupted []string
	h.cmdMu.Lock()
	for id, owner := range h.cmdOwners {
		if owner.conn == conn {
			if ch := h.cmdResults[id]; ch != nil {
				select {
				case ch <- AgentCommandResult{Type: "result", CommandID: id, Status: "error", disconnected: true, Message: "agent disconnected"}:
				default:
				}
			}
			if !owner.wg {
				interrupted = append(interrupted, id)
			}
			delete(h.cmdResults, id)
			delete(h.cmdOwners, id)
		}
	}
	h.cmdMu.Unlock()
	for _, id := range interrupted {
		h.appendCommandLog(AgentCommandResult{Type: "result", CommandID: id, Status: "error", Message: "节点已断开，无法确认命令执行结果，请重新连接后检查"})
	}
}

func forwardAgentReady(installID, identity string) bool {
	agentIdentityMu.Lock()
	defer agentIdentityMu.Unlock()
	h := GetTrafficHub()
	h.agentMu.RLock()
	defer h.agentMu.RUnlock()
	c := h.agentConns[installID]
	s := h.agentSessions[c]
	return c != nil && s.forwarding && wgHash(s.secretHash) == identity && validBoundWGAgentSessionWithDB(database.DB, installID, s)
}

func WGAgentReady(installID string) bool {
	return WGAgentReadyWithDB(database.DB, installID)
}

func WGAgentReadyWithDB(db *gorm.DB, installID string) bool {
	agentIdentityMu.Lock()
	defer agentIdentityMu.Unlock()
	h := GetTrafficHub()
	h.agentMu.RLock()
	defer h.agentMu.RUnlock()
	c := h.agentConns[installID]
	s := h.agentSessions[c]
	return c != nil && s.wg && validBoundWGAgentSessionWithDB(db, installID, s)
}

func WGAgentV2Ready(installID string) bool {
	return WGAgentV2StatusWithDB(database.DB, installID) == "ready"
}

func WGAgentV2ReadyWithDB(db *gorm.DB, installID string) bool {
	return WGAgentV2StatusWithDB(db, installID) == "ready"
}

// A snapshot of the current control connection, not a claim that remote tools,
// UDP reachability or the tunnel have passed deployment checks.
func WGAgentV2Status(installID string) string {
	return WGAgentV2StatusWithDB(database.DB, installID)
}

func WGAgentV2StatusWithDB(db *gorm.DB, installID string) string {
	agentIdentityMu.Lock()
	defer agentIdentityMu.Unlock()
	h := GetTrafficHub()
	h.agentMu.RLock()
	defer h.agentMu.RUnlock()
	c := h.agentConns[installID]
	s := h.agentSessions[c]
	binding := AgentBindingStatusWithDB(db, "", installID)
	if c == nil {
		if binding == "unbound" {
			return "unbound"
		}
		if binding == "revoked" {
			return "unauthenticated"
		}
		return "offline"
	}
	if !validBoundWGAgentSessionWithDB(db, installID, s) {
		if binding == "unbound" {
			return "unbound"
		}
		return "unauthenticated"
	}
	if !s.wgV2 {
		return "unsupported"
	}
	return "ready"
}

func SendWGCommand(ctx context.Context, installID, action string, payload interface{}) (json.RawMessage, error) {
	return sendBoundCommand(ctx, installID, "", action, payload)
}

func sendBoundCommand(ctx context.Context, installID, identity, action string, payload interface{}) (json.RawMessage, error) {
	switch action {
	case "wg-forward-inspect", "wg-forward-retire":
		if identity == "" {
			return nil, ErrAgentIdentity
		}
	case "wg-forward-public", "wg-forward-stop", "wg-forward-prepare", "wg-forward-configure", "wg-forward-verify", "wg-forward-activate", "wg-forward-remove", "wg-prepare", "wg-configure", "wg-verify", "wg-activate", "wg-remove", "wg-status", "wg-v2-guard", "wg-v2-block", "wg-v2-direct", "wg-v2-ss", "wg-v2-route", "wg-v2-status":
	default:
		return nil, errors.New("invalid WireGuard action")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h := GetTrafficHub()
	agentIdentityMu.Lock()
	h.agentMu.RLock()
	conn := h.agentConns[installID]
	session := h.agentSessions[conn]
	if conn == nil {
		h.agentMu.RUnlock()
		agentIdentityMu.Unlock()
		if AgentBindingStatusWithDB(database.DB, "", installID) != "bound" {
			return nil, ErrAgentIdentity
		}
		return nil, errWGTransient
	}
	if (identity != "" && wgHash(session.secretHash) != identity) || !session.wg || (strings.HasPrefix(action, "wg-forward-") && !session.forwarding) || (strings.HasPrefix(action, "wg-v2-") && !session.wgV2) || !validBoundWGAgentSessionWithDB(database.DB, installID, session) {
		h.agentMu.RUnlock()
		agentIdentityMu.Unlock()
		return nil, errors.New("WireGuard agent unavailable")
	}
	nonce, err := agentSecret()
	if err != nil {
		h.agentMu.RUnlock()
		agentIdentityMu.Unlock()
		return nil, err
	}
	id := "wg-" + nonce
	ch := make(chan AgentCommandResult, 8)
	h.cmdMu.Lock()
	if h.cmdOwners == nil {
		h.cmdOwners = make(map[string]commandOwner)
	}
	h.cmdResults[id] = ch
	h.cmdOwners[id] = commandOwner{installID: installID, conn: conn, wg: true}
	h.cmdMu.Unlock()
	h.agentMu.RUnlock()
	agentIdentityMu.Unlock()
	defer func() { h.cmdMu.Lock(); delete(h.cmdResults, id); delete(h.cmdOwners, id); h.cmdMu.Unlock() }()
	data, err := json.Marshal(AgentCommand{Type: "command", CommandID: id, Action: action, Payload: payload})
	if err != nil {
		return nil, err
	}
	writeCtx, writeCancel := context.WithTimeout(ctx, 5*time.Second)
	err = conn.Write(writeCtx, websocket.MessageText, data)
	writeCancel()
	if err != nil {
		return nil, errWGTransient
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-ch:
			if result.Type != "result" {
				continue
			}
			if result.Status != "ok" {
				if result.retryableWGFailure(action) {
					return nil, errWGTransient
				}
				if strings.HasPrefix(action, "wg-forward-") && result.ErrorCode == wgrelay.ForwardRevisionCode {
					return nil, wgrelay.ErrRevisionConflict
				}
				// Public forwarding reports the exact error text for both start and stop.
				if action == "wg-forward-public" || action == "wg-forward-stop" {
					switch result.Message {
					case wgrelay.ErrStaleRevision.Error():
						return nil, wgrelay.ErrStaleRevision
					case wgrelay.ErrRevisionConflict.Error():
						return nil, wgrelay.ErrRevisionConflict
					}
				}
				if result.ErrorCode == wgrelay.LeaseInvalidCode && action == "wg-v2-status" {
					return nil, errWGReprovisionRequired
				}
				if logger.Log != nil {
					logger.Log.Warn("WG Agent 命令返回失败", "install_id", installID, "action", action, "message", result.Message)
				}
				return nil, errors.New("WireGuard command failed")
			}
			return result.Data, nil
		}
	}
}

// Older agents omit error_code. An unclassified remote rejection must fail closed.
func (r AgentCommandResult) retryableWGFailure(action string) bool {
	if r.disconnected {
		return true
	}
	switch r.ErrorCode {
	case wgrelay.ProbeTimeoutCode:
		return action == "wg-verify" || action == "wg-v2-status"
	case wgrelay.QueueBusyCode:
		return action == "wg-v2-ss" || action == "wg-verify" || action == "wg-v2-status"
	default:
		return false
	}
}

// A result belongs to the current connection and command owner, not merely to
// an attacker-supplied command_id. WG final data is never copied into SSE logs.
func (h *TrafficHub) acceptAgentResult(conn *websocket.Conn, installID string, result AgentCommandResult) bool {
	// Finish the database write after releasing connection and identity locks.
	var stop *trafficThresholdRuntimeConfig
	var activation *tunnelActivation
	defer func() {
		if activation != nil {
			h.finishTunnelActivation(activation, installID, result)
		}
		if stop != nil {
			stop.finishCommand(result)
		}
	}()
	if result.Type != "result" && result.Type != "accepted" && result.Type != "progress" {
		return false
	}
	agentIdentityMu.Lock()
	defer agentIdentityMu.Unlock()
	h.agentMu.RLock()
	defer h.agentMu.RUnlock()
	if installID == "" || h.agentConns[installID] != conn {
		return false
	}
	h.cmdMu.Lock()
	owner, ok := h.cmdOwners[result.CommandID]
	if !ok || owner.installID != installID || owner.conn != conn {
		h.cmdMu.Unlock()
		return false
	}
	if owner.wg {
		session := h.agentSessions[conn]
		if !session.wg || !validBoundWGAgentSessionWithDB(database.DB, installID, session) {
			h.cmdMu.Unlock()
			return false
		}
	}
	if ch := h.cmdResults[result.CommandID]; ch != nil && result.Type == "result" {
		select {
		case ch <- result:
		default:
		}
	}
	if result.Type == "result" {
		stop = owner.stop
		activation = owner.activation
		delete(h.cmdResults, result.CommandID)
		if activation == nil {
			delete(h.cmdOwners, result.CommandID)
		}
	}
	h.cmdMu.Unlock()
	if !owner.wg && activation == nil {
		h.appendCommandLog(result)
	}
	return true
}
