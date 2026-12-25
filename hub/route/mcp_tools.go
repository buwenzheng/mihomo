package route

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/common/utils"
	mihomoHttp "github.com/metacubex/mihomo/component/http"
	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/miekg/dns"
)

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	handler     func(ctx context.Context, args json.RawMessage) (any, error)
}

func mcpToolList() []mcpTool {
	out := make([]mcpTool, len(mcpToolRegistry))
	copy(out, mcpToolRegistry)
	return out
}

func findMCPTool(name string) *mcpTool {
	for i := range mcpToolRegistry {
		if mcpToolRegistry[i].Name == name {
			return &mcpToolRegistry[i]
		}
	}
	return nil
}

func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, v)
}

func mcpProp(typ, desc string) map[string]any {
	return map[string]any{"type": typ, "description": desc}
}

func mcpObject(props map[string]any, required ...string) map[string]any {
	out := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

var mcpToolRegistry = []mcpTool{
	{
		Name:        "mihomo_status",
		Description: "Get mihomo version, routing mode, memory usage and traffic counters.",
		InputSchema: mcpObject(map[string]any{}),
		handler:     mcpToolStatus,
	},
	{
		Name:        "get_config",
		Description: "Get a summary of the running general config: mode, listener ports, log level, ipv6, allow-lan.",
		InputSchema: mcpObject(map[string]any{}),
		handler:     mcpToolGetConfig,
	},
	{
		Name:        "list_proxies",
		Description: "List proxy groups with their current selection. Pass group to list that group's members and last delays.",
		InputSchema: mcpObject(map[string]any{
			"group": mcpProp("string", "Proxy group name; omit to list groups only"),
		}),
		handler: mcpToolListProxies,
	},
	{
		Name:        "get_proxy",
		Description: "Get one proxy or group by name, including recent delay history and (for groups) members.",
		InputSchema: mcpObject(map[string]any{
			"name": mcpProp("string", "Proxy or group name"),
		}, "name"),
		handler: mcpToolGetProxy,
	},
	{
		Name:        "test_delay",
		Description: "Run a URL delay test against one proxy (blocking, default timeout 5s).",
		InputSchema: mcpObject(map[string]any{
			"name":       mcpProp("string", "Proxy name"),
			"url":        mcpProp("string", "Test URL, default https://www.gstatic.com/generate_204"),
			"timeout_ms": mcpProp("integer", "Timeout in milliseconds, default 5000"),
			"expected":   mcpProp("string", "Expected HTTP status ranges, default 200/204"),
		}, "name"),
		handler: mcpToolTestDelay,
	},
	{
		Name:        "select_proxy",
		Description: "Switch the selected node of a selector/url-test/fallback group and persist the choice.",
		InputSchema: mcpObject(map[string]any{
			"group": mcpProp("string", "Proxy group name"),
			"name":  mcpProp("string", "Member proxy name to select"),
		}, "group", "name"),
		handler: mcpToolSelectProxy,
	},
	{
		Name:        "set_mode",
		Description: "Set routing mode: rule, global or direct.",
		InputSchema: mcpObject(map[string]any{
			"mode": mcpProp("string", "Routing mode: rule|global|direct"),
		}, "mode"),
		handler: mcpToolSetMode,
	},
	{
		Name:        "list_rules",
		Description: "List routing rules with optional filters. Supports paging.",
		InputSchema: mcpObject(map[string]any{
			"type":             mcpProp("string", "Rule type filter, e.g. DomainSuffix, GEOIP, Match"),
			"payload_contains": mcpProp("string", "Case-insensitive substring of rule payload"),
			"proxy":            mcpProp("string", "Target proxy/group name filter"),
			"limit":            mcpProp("integer", "Max rules to return, default 50"),
			"offset":           mcpProp("integer", "Pagination offset, default 0"),
		}),
		handler: mcpToolListRules,
	},
	{
		Name:        "toggle_rule",
		Description: "Enable or disable a rule by its index (see list_rules).",
		InputSchema: mcpObject(map[string]any{
			"index":    mcpProp("integer", "Rule index"),
			"disabled": mcpProp("boolean", "true to disable, false to enable"),
		}, "index", "disabled"),
		handler: mcpToolToggleRule,
	},
	{
		Name:        "list_connections",
		Description: "List active connections with host, destination, chains, rule and bytes. Supports host filter and limit.",
		InputSchema: mcpObject(map[string]any{
			"host_contains": mcpProp("string", "Case-insensitive substring of destination host"),
			"limit":         mcpProp("integer", "Max connections to return, default 50"),
		}),
		handler: mcpToolListConnections,
	},
	{
		Name:        "close_connection",
		Description: "Close one active connection by id.",
		InputSchema: mcpObject(map[string]any{
			"id": mcpProp("string", "Connection id from list_connections"),
		}, "id"),
		handler: mcpToolCloseConnection,
	},
	{
		Name:        "close_all_connections",
		Description: "Close all active connections.",
		InputSchema: mcpObject(map[string]any{}),
		handler:     mcpToolCloseAllConnections,
	},
	{
		Name:        "get_traffic",
		Description: "Get current upload/download rates in bytes per second plus totals and memory.",
		InputSchema: mcpObject(map[string]any{}),
		handler:     mcpToolGetTraffic,
	},
	{
		Name:        "list_providers",
		Description: "List proxy providers and rule providers with vehicle type and entry count.",
		InputSchema: mcpObject(map[string]any{}),
		handler:     mcpToolListProviders,
	},
	{
		Name:        "update_provider",
		Description: "Refresh one proxy provider or rule provider from its source.",
		InputSchema: mcpObject(map[string]any{
			"kind": mcpProp("string", "proxy or rule"),
			"name": mcpProp("string", "Provider name"),
		}, "kind", "name"),
		handler: mcpToolUpdateProvider,
	},
	{
		Name:        "dns_query",
		Description: "Resolve a domain through mihomo's DNS resolver.",
		InputSchema: mcpObject(map[string]any{
			"name": mcpProp("string", "Domain name"),
			"type": mcpProp("string", "Record type, default A"),
		}, "name"),
		handler: mcpToolDNSQuery,
	},
	{
		Name:        "reload_config",
		Description: "Reload the current config.yaml (or a given absolute path) and apply it without restarting.",
		InputSchema: mcpObject(map[string]any{
			"path": mcpProp("string", "Optional absolute config path; default is the active config file"),
		}),
		handler: mcpToolReloadConfig,
	},
	{
		Name:        "update_config",
		Description: "Apply a new config: exactly one of url (download), path (existing local file) or payload (YAML text). Validates, backs up the current config (keeps last 5) and hot-reloads.",
		InputSchema: mcpObject(map[string]any{
			"url":     mcpProp("string", "Subscription/config URL to download"),
			"path":    mcpProp("string", "Absolute path to an existing config file"),
			"payload": mcpProp("string", "Raw YAML config content"),
		}),
		handler: mcpToolUpdateConfig,
	},
	{
		Name:        "update_subscription",
		Description: "Download the saved subscription URL (config-dir subscription.url) as new config, back up the old one and hot-reload. Optional url overrides the saved one.",
		InputSchema: mcpObject(map[string]any{
			"url": mcpProp("string", "Optional subscription URL; defaults to the saved subscription.url file"),
		}),
		handler: mcpToolUpdateSubscription,
	},
}

func mcpProxySummary(p C.Proxy) map[string]any {
	var delay uint16
	history := p.DelayHistory()
	if len(history) > 0 {
		delay = history[len(history)-1].Delay
	}
	return map[string]any{
		"name":  p.Name(),
		"type":  p.Type().String(),
		"alive": delay > 0,
		"delay": delay,
	}
}

func mcpToolStatus(_ context.Context, _ json.RawMessage) (any, error) {
	upNow, downNow := statistic.DefaultManager.Now()
	upTotal, downTotal := statistic.DefaultManager.Total()
	return map[string]any{
		"version": C.Version,
		"mode":    tunnel.Mode().String(),
		"memory":  statistic.DefaultManager.Memory(),
		"traffic": map[string]any{"up": upNow, "down": downNow, "upTotal": upTotal, "downTotal": downTotal},
	}, nil
}

func mcpToolGetConfig(_ context.Context, _ json.RawMessage) (any, error) {
	g := executor.GetGeneral()
	if g == nil {
		return nil, fmt.Errorf("general config is not available")
	}
	ports := listener.GetPorts()
	return map[string]any{
		"mode":     g.Mode.String(),
		"logLevel": g.LogLevel.String(),
		"ipv6":     g.IPv6,
		"allowLan": g.AllowLan,
		"ports": map[string]any{
			"port":       ports.Port,
			"socksPort":  ports.SocksPort,
			"mixedPort":  ports.MixedPort,
			"redirPort":  ports.RedirPort,
			"tproxyPort": ports.TProxyPort,
		},
	}, nil
}

func mcpToolListProxies(_ context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Group string `json:"group"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	proxies := tunnel.Proxies()
	if a.Group == "" {
		groups := make([]map[string]any, 0, 8)
		for _, p := range proxies {
			g, ok := p.Adapter().(outboundgroup.ProxyGroup)
			if !ok || g.Hidden() {
				continue
			}
			members := make([]string, 0, len(g.Proxies()))
			for _, m := range g.Proxies() {
				members = append(members, m.Name())
			}
			groups = append(groups, map[string]any{
				"name": p.Name(),
				"type": p.Type().String(),
				"now":  g.Now(),
				"all":  members,
			})
		}
		sort.Slice(groups, func(i, j int) bool {
			return groups[i]["name"].(string) < groups[j]["name"].(string)
		})
		return map[string]any{"groups": groups}, nil
	}
	p, ok := proxies[a.Group]
	if !ok {
		return nil, fmt.Errorf("proxy group not found: %s", a.Group)
	}
	g, ok := p.Adapter().(outboundgroup.ProxyGroup)
	if !ok {
		return nil, fmt.Errorf("%s is not a proxy group", a.Group)
	}
	members := make([]map[string]any, 0, len(g.Proxies()))
	for _, m := range g.Proxies() {
		members = append(members, mcpProxySummary(m))
	}
	return map[string]any{"group": p.Name(), "type": p.Type().String(), "now": g.Now(), "members": members}, nil
}

func mcpToolGetProxy(_ context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Name string `json:"name"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Name == "" {
		return nil, fmt.Errorf("name is required")
	}
	p, ok := tunnel.Proxies()[a.Name]
	if !ok {
		return nil, fmt.Errorf("proxy not found: %s", a.Name)
	}
	out := mcpProxySummary(p)
	history := p.DelayHistory()
	if n := len(history); n > 5 {
		history = history[n-5:]
	}
	out["delayHistory"] = history
	if g, ok := p.Adapter().(outboundgroup.ProxyGroup); ok {
		out["now"] = g.Now()
		all := make([]string, 0, len(g.Proxies()))
		for _, m := range g.Proxies() {
			all = append(all, m.Name())
		}
		out["all"] = all
	}
	return out, nil
}

func mcpToolTestDelay(ctx context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Name      string `json:"name"`
		URL       string `json:"url"`
		TimeoutMs int    `json:"timeout_ms"`
		Expected  string `json:"expected"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Name == "" {
		return nil, fmt.Errorf("name is required")
	}
	if a.URL == "" {
		a.URL = "https://www.gstatic.com/generate_204"
	}
	if a.TimeoutMs <= 0 {
		a.TimeoutMs = 5000
	}
	if a.Expected == "" {
		a.Expected = "200/204"
	}
	expected, err := utils.NewUnsignedRanges[uint16](a.Expected)
	if err != nil {
		return nil, fmt.Errorf("invalid expected: %w", err)
	}
	p, ok := tunnel.Proxies()[a.Name]
	if !ok {
		return nil, fmt.Errorf("proxy not found: %s", a.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.TimeoutMs)*time.Millisecond)
	defer cancel()
	delay, err := p.URLTest(ctx, a.URL, expected)
	if err != nil {
		return nil, err
	}
	if delay == 0 {
		return nil, fmt.Errorf("delay test failed for %s", a.Name)
	}
	return map[string]any{"name": a.Name, "delay": delay}, nil
}

func mcpToolSelectProxy(_ context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Group string `json:"group"`
		Name  string `json:"name"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Group == "" || a.Name == "" {
		return nil, fmt.Errorf("group and name are required")
	}
	p, ok := tunnel.Proxies()[a.Group]
	if !ok {
		return nil, fmt.Errorf("proxy group not found: %s", a.Group)
	}
	sel, ok := p.Adapter().(outboundgroup.SelectAble)
	if !ok {
		return nil, fmt.Errorf("%s is not selectable", a.Group)
	}
	if err := sel.Set(a.Name); err != nil {
		return nil, err
	}
	cachefile.Cache().SetSelected(a.Group, a.Name)
	if SwitchProxiesCallback != nil {
		go SwitchProxiesCallback(a.Group, a.Name)
	}
	out := map[string]any{"ok": true, "group": a.Group, "name": a.Name}
	if g, ok := p.Adapter().(outboundgroup.ProxyGroup); ok {
		out["now"] = g.Now()
	}
	return out, nil
}

func mcpToolSetMode(_ context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Mode string `json:"mode"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Mode == "" {
		return nil, fmt.Errorf("mode is required")
	}
	var m tunnel.TunnelMode
	if err := m.UnmarshalText([]byte(a.Mode)); err != nil {
		return nil, err
	}
	tunnel.SetMode(m)
	return map[string]any{"ok": true, "mode": tunnel.Mode().String()}, nil
}

func mcpToolListRules(_ context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Type            string `json:"type"`
		PayloadContains string `json:"payload_contains"`
		Proxy           string `json:"proxy"`
		Limit           int    `json:"limit"`
		Offset          int    `json:"offset"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Limit <= 0 {
		a.Limit = 50
	}
	if a.Limit > 500 {
		a.Limit = 500
	}
	if a.Offset < 0 {
		a.Offset = 0
	}
	type ruleOut struct {
		Index    int     `json:"index"`
		Type     string  `json:"type"`
		Payload  string  `json:"payload"`
		Proxy    string  `json:"proxy"`
		Disabled *bool   `json:"disabled,omitempty"`
		HitCount *uint64 `json:"hitCount,omitempty"`
	}
	rawRules := tunnel.Rules()
	out := make([]ruleOut, 0, a.Limit)
	total := 0
	for idx, rule := range rawRules {
		r := ruleOut{Index: idx, Type: rule.RuleType().String(), Payload: rule.Payload(), Proxy: rule.Adapter()}
		if w, ok := rule.(C.RuleWrapper); ok {
			d := w.IsDisabled()
			h := w.HitCount()
			r.Disabled = &d
			r.HitCount = &h
		}
		if a.Type != "" && !strings.EqualFold(r.Type, a.Type) {
			continue
		}
		if a.PayloadContains != "" && !strings.Contains(strings.ToLower(r.Payload), strings.ToLower(a.PayloadContains)) {
			continue
		}
		if a.Proxy != "" && !strings.EqualFold(r.Proxy, a.Proxy) {
			continue
		}
		total++
		if total <= a.Offset {
			continue
		}
		if len(out) < a.Limit {
			out = append(out, r)
		}
	}
	return map[string]any{"total": total, "count": len(out), "offset": a.Offset, "rules": out}, nil
}

func mcpToolToggleRule(_ context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Index    int  `json:"index"`
		Disabled bool `json:"disabled"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	rules := tunnel.Rules()
	if a.Index < 0 || a.Index >= len(rules) {
		return nil, fmt.Errorf("rule index out of range: %d (total %d)", a.Index, len(rules))
	}
	w, ok := rules[a.Index].(C.RuleWrapper)
	if !ok {
		return nil, fmt.Errorf("rule %d does not support toggle", a.Index)
	}
	w.SetDisabled(a.Disabled)
	return map[string]any{"ok": true, "index": a.Index, "disabled": a.Disabled}, nil
}

func mcpToolListConnections(_ context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		HostContains string `json:"host_contains"`
		Limit        int    `json:"limit"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Limit <= 0 {
		a.Limit = 50
	}
	if a.Limit > 500 {
		a.Limit = 500
	}
	snapshot := statistic.DefaultManager.Snapshot()
	conns := make([]map[string]any, 0, a.Limit)
	for _, c := range snapshot.Connections {
		host, dstIP, process, network, typ := "", "", "", "", ""
		if c.Metadata != nil {
			host = c.Metadata.Host
			dstIP = c.Metadata.DstIP.String()
			process = c.Metadata.Process
			network = c.Metadata.NetWork.String()
			typ = c.Metadata.Type.String()
		}
		if a.HostContains != "" && !strings.Contains(strings.ToLower(host), strings.ToLower(a.HostContains)) {
			continue
		}
		if len(conns) >= a.Limit {
			break
		}
		conns = append(conns, map[string]any{
			"id":            c.UUID.String(),
			"host":          host,
			"destinationIP": dstIP,
			"network":       network,
			"type":          typ,
			"rule":          c.Rule,
			"rulePayload":   c.RulePayload,
			"chains":        []string(c.Chain),
			"upload":        c.UploadTotal.Load(),
			"download":      c.DownloadTotal.Load(),
			"start":         c.Start,
			"process":       process,
		})
	}
	return map[string]any{
		"count":         len(conns),
		"total":         len(snapshot.Connections),
		"uploadTotal":   snapshot.UploadTotal,
		"downloadTotal": snapshot.DownloadTotal,
		"connections":   conns,
	}, nil
}

func mcpToolCloseConnection(_ context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.ID == "" {
		return nil, fmt.Errorf("id is required")
	}
	if c := statistic.DefaultManager.Get(a.ID); c != nil {
		_ = c.Close()
	}
	return map[string]any{"ok": true, "id": a.ID}, nil
}

func mcpToolCloseAllConnections(_ context.Context, _ json.RawMessage) (any, error) {
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		_ = c.Close()
		return true
	})
	return map[string]any{"ok": true}, nil
}

func mcpToolGetTraffic(_ context.Context, _ json.RawMessage) (any, error) {
	upNow, downNow := statistic.DefaultManager.Now()
	upTotal, downTotal := statistic.DefaultManager.Total()
	return map[string]any{
		"up":        upNow,
		"down":      downNow,
		"upTotal":   upTotal,
		"downTotal": downTotal,
		"memory":    statistic.DefaultManager.Memory(),
	}, nil
}

func mcpToolListProviders(_ context.Context, _ json.RawMessage) (any, error) {
	proxyProviders := make([]map[string]any, 0)
	for name, p := range tunnel.Providers() {
		proxyProviders = append(proxyProviders, map[string]any{
			"name":        name,
			"vehicleType": p.VehicleType().String(),
			"count":       p.Count(),
		})
	}
	sort.Slice(proxyProviders, func(i, j int) bool {
		return proxyProviders[i]["name"].(string) < proxyProviders[j]["name"].(string)
	})
	ruleProviders := make([]map[string]any, 0)
	for name, p := range tunnel.RuleProviders() {
		ruleProviders = append(ruleProviders, map[string]any{
			"name":        name,
			"vehicleType": p.VehicleType().String(),
			"behavior":    p.Behavior().String(),
			"count":       p.Count(),
		})
	}
	sort.Slice(ruleProviders, func(i, j int) bool {
		return ruleProviders[i]["name"].(string) < ruleProviders[j]["name"].(string)
	})
	return map[string]any{"proxyProviders": proxyProviders, "ruleProviders": ruleProviders}, nil
}

func mcpToolUpdateProvider(_ context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	kind := strings.ToLower(strings.TrimSpace(a.Kind))
	if a.Name == "" || kind == "" {
		return nil, fmt.Errorf("kind and name are required")
	}
	switch kind {
	case "proxy":
		p, ok := tunnel.Providers()[a.Name]
		if !ok {
			return nil, fmt.Errorf("proxy provider not found: %s", a.Name)
		}
		if err := p.Update(); err != nil {
			return nil, err
		}
	case "rule":
		p, ok := tunnel.RuleProviders()[a.Name]
		if !ok {
			return nil, fmt.Errorf("rule provider not found: %s", a.Name)
		}
		if err := p.Update(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("kind must be proxy or rule")
	}
	return map[string]any{"ok": true, "kind": kind, "name": a.Name}, nil
}

func mcpToolDNSQuery(ctx context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Name == "" {
		return nil, fmt.Errorf("name is required")
	}
	qTypeStr := strings.ToUpper(strings.TrimSpace(a.Type))
	if qTypeStr == "" {
		qTypeStr = "A"
	}
	qType, ok := dns.StringToType[qTypeStr]
	if !ok {
		return nil, fmt.Errorf("invalid query type: %s", qTypeStr)
	}
	if resolver.DefaultResolver == nil {
		return nil, fmt.Errorf("DNS section is disabled")
	}
	qctx, cancel := context.WithTimeout(ctx, resolver.DefaultDNSTimeout)
	defer cancel()
	msg := dns.Msg{}
	msg.SetQuestion(dns.Fqdn(a.Name), qType)
	resp, err := resolver.DefaultResolver.ExchangeContext(qctx, &msg)
	if err != nil {
		return nil, err
	}
	answers := make([]map[string]any, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		h := rr.Header()
		answers = append(answers, map[string]any{
			"name": h.Name,
			"type": dns.TypeToString[h.Rrtype],
			"ttl":  h.Ttl,
			"data": strings.TrimPrefix(rr.String(), h.String()),
		})
	}
	return map[string]any{"status": resp.Rcode, "answers": answers}, nil
}

func mcpToolReloadConfig(_ context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Path string `json:"path"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	path := a.Path
	if path == "" {
		path = C.Path.Config()
	}
	cfg, err := executor.ParseWithPath(path)
	if err != nil {
		return nil, err
	}
	executor.ApplyConfig(cfg, true)
	return map[string]any{"applied": true, "path": path}, nil
}

func mcpToolUpdateConfig(ctx context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		URL     string `json:"url"`
		Path    string `json:"path"`
		Payload string `json:"payload"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	n := 0
	if a.URL != "" {
		n++
	}
	if a.Path != "" {
		n++
	}
	if a.Payload != "" {
		n++
	}
	if n != 1 {
		return nil, fmt.Errorf("exactly one of url, path, payload is required")
	}
	if a.Path != "" {
		cfg, err := executor.ParseWithPath(a.Path)
		if err != nil {
			return nil, err
		}
		executor.ApplyConfig(cfg, true)
		return map[string]any{"applied": true, "path": a.Path}, nil
	}
	content := []byte(a.Payload)
	if a.URL != "" {
		b, err := mcpDownloadConfig(ctx, a.URL)
		if err != nil {
			return nil, err
		}
		content = b
	}
	backup, err := mcpApplyConfigContent(content)
	if err != nil {
		return nil, err
	}
	return map[string]any{"applied": true, "bytes": len(content), "backup": backup}, nil
}

func mcpToolUpdateSubscription(ctx context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		URL string `json:"url"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	subURL := strings.TrimSpace(a.URL)
	if subURL == "" {
		subFile := filepath.Join(filepath.Dir(C.Path.Config()), "subscription.url")
		b, err := os.ReadFile(subFile)
		if err != nil {
			return nil, fmt.Errorf("read subscription url file %s: %w", subFile, err)
		}
		subURL = strings.TrimSpace(string(b))
		if subURL == "" {
			return nil, fmt.Errorf("subscription url file is empty: %s", subFile)
		}
	}
	u, err := neturl.Parse(subURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid subscription url")
	}
	content, err := mcpDownloadConfig(ctx, subURL)
	if err != nil {
		return nil, err
	}
	backup, err := mcpApplyConfigContent(content)
	if err != nil {
		return nil, err
	}
	return map[string]any{"applied": true, "bytes": len(content), "backup": backup, "host": u.Host}, nil
}

func mcpDownloadConfig(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	// Use mihomo's own HTTP client: stdlib net/http would go through
	// net.DefaultResolver, which mihomo deliberately turns into a fatal error.
	resp, err := mihomoHttp.HttpRequest(ctx, url, "GET", nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("download failed: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("download failed: empty response")
	}
	return b, nil
}

var (
	mcpPortLineRe      = regexp.MustCompile(`(?m)^port:.*$`)
	mcpSocksPortLineRe = regexp.MustCompile(`(?m)^socks-port:.*$`)
)

// mcpNormalizeConfig pins the inbound ports to the ones mapped by the NAS
// compose file (7890 http / 7891 socks), so subscription updates that ship
// different port numbers cannot silently break the port mapping.
func mcpNormalizeConfig(content []byte) []byte {
	if mcpPortLineRe.Match(content) {
		content = mcpPortLineRe.ReplaceAll(content, []byte("port: 7890"))
	} else {
		if len(content) > 0 && content[len(content)-1] != '\n' {
			content = append(content, '\n')
		}
		content = append(content, []byte("port: 7890\n")...)
	}
	if mcpSocksPortLineRe.Match(content) {
		content = mcpSocksPortLineRe.ReplaceAll(content, []byte("socks-port: 7891"))
	} else {
		if len(content) > 0 && content[len(content)-1] != '\n' {
			content = append(content, '\n')
		}
		content = append(content, []byte("socks-port: 7891\n")...)
	}
	return content
}

// mcpApplyConfigContent validates content, backs up the current config file,
// writes the new content atomically and hot-applies it.
func mcpApplyConfigContent(content []byte) (string, error) {
	content = mcpNormalizeConfig(content)
	if !bytes.Contains(content, []byte("proxies:")) && !bytes.Contains(content, []byte("proxy-providers:")) {
		return "", fmt.Errorf("invalid config: missing proxies: or proxy-providers: section")
	}
	if _, err := executor.ParseWithBytes(content); err != nil {
		return "", fmt.Errorf("invalid config: %w", err)
	}
	target := C.Path.Config()
	backup, err := mcpWriteConfigAtomically(target, content)
	if err != nil {
		return backup, err
	}
	cfg, err := executor.ParseWithPath(target)
	if err != nil {
		return backup, err
	}
	executor.ApplyConfig(cfg, true)
	return backup, nil
}

func mcpWriteConfigAtomically(target string, content []byte) (string, error) {
	var backup string
	if old, err := os.ReadFile(target); err == nil {
		backup = target + ".bak_" + time.Now().Format("20060102_150405")
		_ = os.WriteFile(backup, old, 0o600)
		mcpPruneBackups(target, 5)
	}
	tmp := target + ".mcp.tmp"
	if err := os.WriteFile(tmp, content, 0o644); err != nil {
		return backup, err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return backup, err
	}
	return backup, nil
}

func mcpPruneBackups(target string, keep int) {
	matches, _ := filepath.Glob(target + ".bak_*")
	if len(matches) <= keep {
		return
	}
	sort.Strings(matches)
	for _, f := range matches[:len(matches)-keep] {
		_ = os.Remove(f)
	}
}
