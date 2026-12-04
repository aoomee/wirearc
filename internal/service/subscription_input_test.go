package service

import (
	"encoding/base64"
	"slices"
	"testing"

	"wirearc/internal/database"
)

func TestSubscriptionIPFamily(t *testing.T) {
	const v4 = "192.0.2.7"
	const v6 = "2001:db8::7"
	v4Only := []IPOption{{IP: v4}}
	v6Only := []IPOption{{IP: v6, Suffix: "-V6"}}
	for _, tc := range []struct {
		name, strategy       string
		nodeMode, protoMode  int
		v4, v6, originalHost string
		want                 []IPOption
	}{
		{"system v4 only", "ipv4_only", 0, 3, "", v6, "", nil},
		{"system v6 only", "ipv6_only", 0, 3, v4, "", "", nil},
		{"node overrides system", "ipv4_only", 2, 3, v4, v6, "", v6Only},
		{"node and protocol conflict", "dual_stack", 2, 1, v4, v6, "", nil},
		{"protocol v6 only", "ipv4_prefer", 0, 2, v4, "", "", nil},
		{"protocol v4 only", "ipv6_prefer", 0, 1, "", v6, "", nil},
		{"dual", "dual_stack", 0, 3, v4, v6, "", []IPOption{{IP: v4}, {IP: v6, Suffix: "-V6"}}},
		{"prefer v6", "ipv6_prefer", 0, 3, v4, v6, "", v6Only},
		{"prefer v4 fallback", "ipv4_prefer", 0, 3, "", v6, "", v6Only},
		{"prefer v6 fallback", "ipv6_prefer", 0, 3, v4, "", "", v4Only},
		{"original v4 allowed", "ipv4_only", 0, 3, "", "", v4, []IPOption{{}}},
		{"original v6 allowed", "dual_stack", 0, 2, "", "", "[" + v6 + "]", []IPOption{{Suffix: "-V6"}}},
		{"original wrong family", "ipv6_only", 0, 3, "", "", v4, nil},
		{"original unknown family", "dual_stack", 0, 1, "", "", "example.org", nil},
		{"original unrestricted", "ipv4_prefer", 0, 3, "", "", "example.org", []IPOption{{}}},
		{"mislabeled address", "ipv4_only", 0, 3, v6, "", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := database.NodePool{IPV4: tc.v4, IPV6: tc.v6, IPMode: tc.nodeMode}
			link := "vless://test@" + tc.originalHost + ":443#node"
			if got := determineIPs(node, tc.strategy, tc.protoMode, link); !slices.Equal(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestAirportBase64LineBreaks(t *testing.T) {
	const link = "vless://test@192.0.2.1:443#test-节点"
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		body := enc.EncodeToString([]byte(link))
		for _, wrapped := range []string{body, body + "\n", body + "\r\n", body[:13] + "\r\n" + body[13:] + "\n"} {
			if nodes := parseBase64Sub(wrapped); len(nodes) != 1 || nodes[0].Link != link {
				t.Fatalf("failed to decode %q: %+v", wrapped, nodes)
			}
		}
	}
	if nodes := parseBase64Sub("broken!\r\n"); len(nodes) != 0 {
		t.Fatalf("malformed body yielded %+v", nodes)
	}
}
