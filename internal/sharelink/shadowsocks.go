// Package sharelink formats proxy links shared by the panel and the agent.
package sharelink

import (
	"encoding/base64"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Shadowsocks formats a SIP002 URI. AEAD-2022 keys use plain, escaped userinfo.
func Shadowsocks(method, password, host string, port int, name string) string {
	var auth string
	if strings.HasPrefix(method, "2022-") {
		auth = strings.ReplaceAll(url.QueryEscape(method)+":"+url.QueryEscape(password), "+", "%20")
	} else {
		auth = base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
	}
	addr := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
	return "ss://" + auth + "@" + addr + "#" + url.PathEscape(name)
}
