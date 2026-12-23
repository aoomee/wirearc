mixed-port: 7890
redir-port: 7891
tproxy-port: 1536
ipv6: true
mode: Rule
allow-lan: true
disable-keep-alive: true
geodata-mode: true
geo-auto-update: true
geo-update-interval: 24
geox-url:
  asn: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb"
experimental:
  http-headers:
    request:
      - name: "User-Agent"
        value: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Mobile Safari/537.36"
      - name: "Accept-Language"
        value: "en-US,en;q=0.9"
unified-delay: true
tcp-concurrent: true
log-level: silent
find-process-mode: always
global-client-fingerprint: chrome

# -------------------- 订阅提供商 --------------------
proxy-providers:
{{range .ForwardGroups}}
  forward-{{.Key}}:
    type: http
    url: {{yamlq (printf "%s/sub/forwards?group=%s&token=%s" $.BaseURL .Key $.Token)}}
    path: ./proxy_providers/forward-{{cacheKey .Key}}.yaml
    interval: 60
    health-check:
      enable: true
      lazy: false
      url: https://www.gstatic.com/generate_204
      interval: 30
{{end}}
  中转机场:
    type: http
    interval: {{.ProxiesInterval}}
    url: {{yamlq .RelaySubURL}}
    path: ./proxy_providers/clash-node.yaml
    health-check:
      enable: true
      url: https://www.gstatic.com/generate_204
      interval: 300
  落地机场:
    type: http
    interval: {{.ProxiesInterval}}
    url: {{yamlq .ExitSubURL}}
    path: ./proxy_providers/exit.yaml
    health-check:
      enable: true
      url: https://www.gstatic.com/generate_204
      interval: 300
    override:
      dialer-proxy: '💠 中转选择'
      skip-proxy: false

profile:
  store-selected: true
  store-fake-ip: true

# -------------------- 嗅探与网卡模块 --------------------
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
    TLS:
      ports: [443, 5228, 8443]
    QUIC:
      ports: [443, 8443]
  force-domain:
    - "+.v2ex.com"
  skip-domain:
    - "Mijia Cloud"

tun:
  enable: false
  device: Meta
  stack: mixed
  dns-hijack:
    - any:53
    - tcp://any:53
  udp-timeout: 300
  auto-route: true
  strict-route: true
  auto-redirect: false
  auto-detect-interface: true

dns:
  enable: true
  ipv6: true
  listen: 0.0.0.0:1053
  enhanced-mode: fake-ip
  fake-ip-range: 172.20.0.1/16
  fake-ip-filter:
    - "RULE-SET:CN_域"
    - "RULE-SET:Private_域"
{{- if .HasGoogleFCM}}
    - "RULE-SET:GoogleFCM_域"
{{- end}}
    - "+.3gppnetwork.org"
    - "+.xtracloud.net"
  direct-nameserver:
    - https://doh.pub/dns-query#🇨🇳 大陆&h3=false
    - https://dns.alidns.com/dns-query#🇨🇳 大陆&h3=true
  proxy-server-nameserver:
    - https://doh.pub/dns-query#🇨🇳 大陆&h3=false
    - https://dns.alidns.com/dns-query#🇨🇳 大陆&h3=true
  nameserver-policy:
    "RULE-SET:{{.NameserverPolicyRuleSet}}":
       - https://doh.pub/dns-query#🇨🇳 大陆&h3=false
       - https://dns.alidns.com/dns-query#🇨🇳 大陆&h3=true
  nameserver:
    - https://dns.google/dns-query#DNS连接&h3=true
    - https://cloudflare-dns.com/dns-query#DNS连接&h3=true

proxies:
    - {name: 🇨🇳 大陆, type: direct, udp: true}
    - {name: ⛔️ 拒绝连接, type: reject}
    - {name: 🌐 DNS_Hijack, type: dns}

# -------------------- 策略组锚点定义 --------------------
proxy_groups: &proxy_groups
  type: select
  proxies:
    - 总模式
    - 🇨🇳 大陆
    - ⛔️ 拒绝连接
{{range .ForwardGroups}}
    - {{printf "%q" .Name}}
{{end}}
  use:
    - 中转机场
    - 落地机场

# -------------------- 策略组自动生成 --------------------
proxy-groups:
{{range .ForwardGroups}}
  - name: {{printf "%q" .Name}}
    type: {{if .GroupType}}{{.GroupType}}{{else}}fallback{{end}}
    url: https://www.gstatic.com/generate_204
    interval: 30
    lazy: false
    use: [forward-{{.Key}}]
{{end}}
  - name: 总模式
    icon: "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/icon/All.svg"
    type: select
    proxies:
      - 🇨🇳 大陆
{{range .ForwardGroups}}
      - {{printf "%q" .Name}}
{{end}}
    use:
      - 中转机场
      - 落地机场

  - name: '💠 中转选择'
    type: select
    use:
      - 中转机场

  - name: 订阅更新
    icon: "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/icon/Update.svg"
    type: select
    proxies:
      - 🇨🇳 大陆
      - 总模式

{{range .ActiveModules}}
  {{if ne .Type "reject"}}
  - name: {{yamlq .Name}}
    {{if .Icon}}icon: {{yamlq .Icon}}{{end}}
    <<: *proxy_groups
  {{end}}
{{end}}

  - name: DNS连接
    icon: "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/icon/DNS.svg"
    <<: *proxy_groups

  - name: 漏网之鱼
    icon: "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/icon/HBASE-copy.svg"
    <<: *proxy_groups

{{range .CustomProxies}}
  - name: {{yamlq .Name}}
    icon: {{if .Icon}}{{yamlq .Icon}}{{else}}"https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/icon/User.svg"{{end}}
    <<: *proxy_groups
{{end}}

# -------------------- 规则集行为锚点 --------------------
rule-anchor:
  Local: &Local
    {type: file, behavior: classical, format: text}
  Classical: &Classical
    {type: http, behavior: classical, format: text, interval: {{.PublicRulesInterval}}}
  IPCIDR: &IPCIDR
    {type: http, behavior: ipcidr, format: mrs, interval: {{.PublicRulesInterval}}}
  Domain: &Domain
    {type: http, behavior: domain, format: mrs, interval: {{.PublicRulesInterval}}}

# -------------------- 规则集自动挂载 --------------------
rule-providers:
  我的直连规则:
    <<: *Classical
    interval: {{.RulesInterval}}
    url: {{yamlq (printf "%s/sub/rules/direct?token=%s" .BaseURL .Token)}}
    path: ./rules/direct.list

{{range .CustomProxies}}
  {{yamlq (printf "%s_自定义分流" .Name)}}:
    <<: *Classical
    interval: {{$.RulesInterval}}
    url: {{yamlq (printf "%s/sub/rules/proxy/%s?token=%s" $.BaseURL .ID $.Token)}}
    path: ./rules/{{cacheKey (or .ID .Name)}}_Custom.list
{{end}}

  WebRTC_端/域:
    <<: *Classical
    path: ./rules/WebRTC.list
    url: "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/rules/WebRTC.list"

  CN_IP:
    <<: *IPCIDR
    path: ./rules/CN_IP.mrs
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"
  CN_域:
    <<: *Domain
    path: ./rules/CN_域.mrs
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs"

  Private_域:
    <<: *Domain
    path: ./rules/LAN.mrs
    url: "https://cdn.jsdelivr.net/gh/GitMetaio/rule@master/rule/Clash/Lan/Lan_OCD_Domain.mrs"
  Private_IP:
    <<: *IPCIDR
    path: ./rules/Private_IP.mrs
    url: "https://cdn.jsdelivr.net/gh/GitMetaio/rule@master/rule/Clash/Lan/Lan_OCD_IP.mrs"

{{range .ActiveModules}}
  {{if .DomainURL}}
  {{yamlq (printf "%s_域" .Name)}}:
    <<: *Domain
    path: ./rules/{{cacheKey .Name}}_Domain.mrs
    url: {{yamlq .DomainURL}}
  {{end}}
  {{if .IPURL}}
  {{yamlq (printf "%s_IP" .Name)}}:
    <<: *IPCIDR
    path: ./rules/{{cacheKey .Name}}_IP.mrs
    url: {{yamlq .IPURL}}
  {{end}}
  {{if .URL}}
  {{yamlq (printf "%s_用户自定义" .Name)}}:
    <<: *Classical
    interval: {{$.RulesInterval}}
    path: ./rules/{{cacheKey .Name}}_User_Custom.yaml
    url: {{yamlq .URL}}
  {{end}}
{{end}}

# -------------------- 路由规则分发 --------------------
rules:
  - RULE-SET,我的直连规则,🇨🇳 大陆
  - RULE-SET,WebRTC_端/域,⛔️ 拒绝连接
{{range .ActiveModules}}
  {{if eq .Type "reject"}}
  {{$target := "⛔️ 拒绝连接"}}
  {{range .ExtraRules}}
  - {{yamlq (printf "%s,%s" (cleanRule .) $target)}}
  {{end}}
  {{if .DomainURL}}
  - {{yamlq (printf "RULE-SET,%s_域,%s" (cleanRule .Name) $target)}}
  {{end}}
  {{if .IPURL}}
  - {{yamlq (printf "RULE-SET,%s_IP,%s" (cleanRule .Name) $target)}}
  {{end}}
  {{if .URL}}
  - {{yamlq (printf "RULE-SET,%s_用户自定义,%s" (cleanRule .Name) $target)}}
  {{end}}
  {{end}}
{{end}}
{{range .CustomProxies}}
  - {{yamlq (printf "RULE-SET,%s_自定义分流,%s" (cleanRule .Name) (cleanRule .Name))}}
{{end}}
  - DST-PORT,53,🌐 DNS_Hijack
  - DST-PORT,853,DNS连接

{{range .ActiveModules}}
  {{if ne .Type "reject"}}
  {{$target := cleanRule .Name}}
  {{range .ExtraRules}}
  - {{yamlq (printf "%s,%s" (cleanRule .) $target)}}
  {{end}}
  {{if .DomainURL}}
  - {{yamlq (printf "RULE-SET,%s_域,%s" $target $target)}}
  {{end}}
  {{if .IPURL}}
  - {{yamlq (printf "RULE-SET,%s_IP,%s" $target $target)}}
  {{end}}
  {{if .URL}}
  - {{yamlq (printf "RULE-SET,%s_用户自定义,%s" $target $target)}}
  {{end}}
  {{end}}
{{end}}

  - DOMAIN,browserleaks.com,漏网之鱼
  - RULE-SET,CN_域,🇨🇳 大陆
  - RULE-SET,CN_IP,🇨🇳 大陆
  - RULE-SET,Private_域,🇨🇳 大陆
  - RULE-SET,Private_IP,🇨🇳 大陆
  - MATCH,漏网之鱼