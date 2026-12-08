// 路径: internal/agent/links/ss.go
// Shadowsocks 协议链接生成
package links

import (
	"wirearc/internal/agent/singbox"
	"wirearc/internal/sharelink"
)

// generateSS 生成 Shadowsocks 链接
func (g *Generator) generateSS() []Link {
	cfg := g.config.SS
	if cfg.Port <= 0 || cfg.Password == "" {
		return nil
	}

	name := g.nodeName(singbox.ProtoSS)
	uri := sharelink.Shadowsocks(cfg.Method, cfg.Password, g.rawHost(), cfg.Port, name)

	return []Link{
		{Protocol: singbox.ProtoSS, Name: name, URI: uri},
	}
}
