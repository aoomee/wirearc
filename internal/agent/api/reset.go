package api

import (
	"fmt"
	"slices"

	"wirearc/internal/agent/singbox"
)

// ResetCredentials edits a private candidate only. The caller decides when
// to publish it, and whether rollback is allowed for this operation.
func ResetCredentials(pc *singbox.ProtocolConfig, protocols []string) ([]string, error) {
	// The panel also keeps disabled protocols and drafts. Only the Agent
	// knows which of the requested protocols are actually deployed.
	var active []string
	for _, proto := range protocols {
		if !singbox.ValidateProtocolName(proto) {
			return nil, fmt.Errorf("不支持的协议: %s", proto)
		}
		if pc.IsEnabled(proto) && !slices.Contains(active, proto) {
			active = append(active, proto)
		}
	}
	if len(active) == 0 {
		return nil, fmt.Errorf("没有可重置的已启用协议")
	}
	for _, proto := range active {
		if err := regenerateCredentials(pc, proto); err != nil {
			return nil, fmt.Errorf("重新生成 %s 凭据失败: %w", proto, err)
		}
	}
	return active, nil
}

func regenerateCredentials(pc *singbox.ProtocolConfig, protocol string) error {
	switch protocol {
	case singbox.ProtoSS:
		password, err := singbox.GenerateSSPassword(pc.SS.Method)
		if err != nil {
			return err
		}
		pc.SS.Password = password

	case singbox.ProtoHY2:
		password, err := singbox.GeneratePassword(16)
		if err != nil {
			return err
		}
		pc.HY2.Password = password

	case singbox.ProtoTUIC:
		uuid, err := singbox.GenerateUUID()
		if err != nil {
			return err
		}
		password, err := singbox.GeneratePassword(16)
		if err != nil {
			return err
		}
		pc.TUIC.UUID = uuid
		pc.TUIC.Password = password

	case singbox.ProtoReality:
		uuid, err := singbox.GenerateUUID()
		if err != nil {
			return err
		}
		keyPair, err := singbox.GenerateRealityKeyPair()
		if err != nil {
			return err
		}
		shortID, err := singbox.GenerateShortID()
		if err != nil {
			return err
		}
		pc.Reality.UUID = uuid
		pc.Reality.PrivateKey = keyPair.PrivateKey
		pc.Reality.PublicKey = keyPair.PublicKey
		pc.Reality.ShortID = shortID

	case singbox.ProtoSocks5:
		username, err := singbox.GeneratePassword(12)
		if err != nil {
			return err
		}
		password, err := singbox.GeneratePassword(16)
		if err != nil {
			return err
		}
		pc.Socks5.Username = username
		pc.Socks5.Password = password

	case singbox.ProtoTrojan:
		password, err := singbox.GeneratePassword(16)
		if err != nil {
			return err
		}
		pc.Trojan.Password = password

	case singbox.ProtoAnyTLS:
		uuid, err := singbox.GenerateUUID()
		if err != nil {
			return err
		}
		pc.AnyTLS.Password = uuid

	// VMess 族：重置共用 UUID
	case singbox.ProtoVmessTCP, singbox.ProtoVmessWS, singbox.ProtoVmessHTTP,
		singbox.ProtoVmessQUIC, singbox.ProtoVmessWST, singbox.ProtoVmessHUT:
		uuid, err := singbox.GenerateUUID()
		if err != nil {
			return err
		}
		pc.VMess.UUID = uuid

	// VLESS-TLS 族：重置共用 UUID
	case singbox.ProtoVlessWST, singbox.ProtoVlessHUT:
		uuid, err := singbox.GenerateUUID()
		if err != nil {
			return err
		}
		pc.VlessTLS.UUID = uuid

	// Trojan-TLS 族：重置共用密码
	case singbox.ProtoTrojanWST, singbox.ProtoTrojanHUT:
		password, err := singbox.GeneratePassword(16)
		if err != nil {
			return err
		}
		pc.TrojanTLS.Password = password

	default:
		return fmt.Errorf("不支持重置的协议: %s", protocol)
	}

	return nil
}
