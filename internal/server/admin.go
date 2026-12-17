package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"tidegate/internal/rules"
)

// ClassifyResult 说明一个目标会被怎样处理，用于排查规则。
type ClassifyResult struct {
	Host         string  `json:"host"`
	Class        string  `json:"class"`
	Policy       string  `json:"policy"`
	Priority     int     `json:"priority,omitempty"`
	Site         string  `json:"site"`
	Bucket       float64 `json:"bucket"`
	ResiFraction float64 `json:"resi_fraction"`
	Exit         string  `json:"exit"`
	// ShedAt 是这个站点开始被卸载到备线的压力值；固定类为 -1。
	ShedAt float64 `json:"shed_at"`
	// ConnLimited 表示按分类和压力值本该走主线，只是此刻连接数到了上限，新连接改走备线。
	ConnLimited bool `json:"conn_limited,omitempty"`
}

// Explain 返回目标在当前压力值下的分类和出口。spec 的写法见 ParseTarget。
func (s *Server) Explain(spec string, proto rules.Proto) (ClassifyResult, error) {
	cf := s.cls.Load()
	r, err := ExplainWith(cf, spec, proto, s.Pressure(), s.resi.Name, s.dc.Name)
	if err != nil || r.Exit != s.resi.Name {
		return r, err
	}
	// 和 route() 同样的判断：连接数到了这一类的阈值，新连接就不再走主线。
	t, _ := ParseTarget(spec)
	t.Proto = proto
	cl, _ := cf.LookupTarget(t)
	if limited := t.Net != rules.UDP || s.conn.countUDP; limited {
		if th := s.connThreshold(cl); th > 0 && s.connOver(th) {
			r.Exit, r.ConnLimited = s.dc.Name, true
		}
	}
	return r, nil
}

// ParseTarget 解析命令行和管理接口里的目标写法：
//
//	example.com          只有域名或 IP：端口规则不参与匹配
//	example.com:443      带端口，TCP 和 UDP 的端口规则都算
//	8.8.8.8:53/udp       带端口和传输层协议（/tcp 或 /udp）
//	[2001:db8::1]:443    IPv6 带端口时加方括号
func ParseTarget(spec string) (rules.Target, error) {
	var t rules.Target
	host := strings.TrimSpace(spec)
	if h, n, ok := strings.Cut(host, "/"); ok {
		switch strings.ToLower(n) {
		case "tcp":
			t.Net = rules.TCP
		case "udp":
			t.Net = rules.UDP
		default:
			return t, fmt.Errorf("目标 %q：斜杠后面只能是 tcp 或 udp", spec)
		}
		host = h
	}
	if _, err := netip.ParseAddr(host); err != nil {
		if h, p, err := net.SplitHostPort(host); err == nil {
			port, perr := strconv.ParseUint(p, 10, 16)
			if perr != nil || port == 0 {
				return t, fmt.Errorf("目标 %q 的端口无效", spec)
			}
			host, t.Port = h, uint16(port)
		}
	}
	if host == "" {
		return t, fmt.Errorf("目标 %q 缺少域名或 IP", spec)
	}
	if t.Net != 0 && t.Port == 0 {
		return t, fmt.Errorf("目标 %q 写了 /%s 但没有端口", spec, t.Net)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		t.IP = a.Unmap()
	} else {
		t.Domain = rules.NormalizeDomain(host)
	}
	return t, nil
}

// ExplainWith 不依赖运行中的服务，供 classify 子命令使用。
func ExplainWith(cf *rules.Classifier, spec string, proto rules.Proto, pressure float64, resiName, dcName string) (ClassifyResult, error) {
	t, err := ParseTarget(spec)
	if err != nil {
		return ClassifyResult{}, err
	}
	t.Proto = proto
	cl, site := cf.LookupTarget(t)
	r := ClassifyResult{
		Host: spec, Class: cl.Name, Policy: cl.Policy.String(), Priority: cl.Priority, Site: site,
		Bucket: rules.Bucket(site), ResiFraction: cl.Fraction(pressure), ShedAt: -1,
	}
	switch cl.Policy {
	case rules.Pinned:
		r.Exit = resiName
	case rules.Datacenter:
		r.Exit, r.ShedAt = dcName, 0
	case rules.Reject:
		r.Exit = "reject"
	default:
		r.Exit = dcName
		if r.Bucket < r.ResiFraction {
			r.Exit = resiName
		}
		// Bucket < 1 - (p-start)/(end-start)  <=>  p < start + (1-Bucket)*(end-start)
		r.ShedAt = cl.ShedStart + (1-r.Bucket)*(cl.ShedEnd-cl.ShedStart)
	}
	return r, nil
}

// ServeAdmin 启动管理接口。reload 用于重新加载规则。
func (s *Server) ServeAdmin(ctx context.Context, reload func() error) error {
	if s.cfg.Admin == "" {
		return nil
	}
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(v)
	}

	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		ev := s.Events()
		if len(ev) > 20 {
			ev = ev[len(ev)-20:]
		}
		writeJSON(w, map[string]any{"status": s.Snapshot(), "recent_events": ev, "top_flows": s.TopFlows(10)})
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.Events()) })
	// 这个实例自己在主线出口上的连接数。同一台主线机器上的其他实例用它来合计（connections.peers）。
	mux.HandleFunc("GET /conns", func(w http.ResponseWriter, r *http.Request) {
		tcp, udp := s.reg.ResiConns()
		writeJSON(w, connsReply{TCP: tcp + s.conn.dialing.Load(), UDP: udp})
	})
	mux.HandleFunc("GET /flows", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 || n > 1000 {
			n = 50
		}
		writeJSON(w, s.TopFlows(n))
	})
	mux.HandleFunc("GET /classify", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		host := q.Get("host")
		if host == "" {
			http.Error(w, "用法：/classify?host=example.com ，带端口写 host=8.8.8.8:53/udp ，按协议写 &protocol=stun", http.StatusBadRequest)
			return
		}
		var proto rules.Proto
		if p := q.Get("protocol"); p != "" {
			var ok bool
			if proto, ok = rules.ParseProto(p); !ok {
				http.Error(w, "不认识的协议 "+strconv.Quote(p), http.StatusBadRequest)
				return
			}
		}
		res, err := s.Explain(host, proto)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, res)
	})
	mux.HandleFunc("POST /override", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("clear") != "" {
			s.SetOverride(-1, 0)
			writeJSON(w, map[string]any{"ok": true, "override": nil})
			return
		}
		p, err := strconv.ParseFloat(q.Get("pressure"), 64)
		if err != nil || p < 0 || p > 1 {
			http.Error(w, "用法：/override?pressure=0.5&ttl=30m ，或 /override?clear=1", http.StatusBadRequest)
			return
		}
		ttl := 30 * time.Minute
		if t := q.Get("ttl"); t != "" {
			if ttl, err = time.ParseDuration(t); err != nil || ttl <= 0 {
				http.Error(w, "ttl 需要是 10m、1h 这样的时长", http.StatusBadRequest)
				return
			}
		}
		s.SetOverride(p, ttl)
		writeJSON(w, map[string]any{"ok": true, "override": p, "ttl": ttl.String()})
	})
	mux.HandleFunc("POST /reload", func(w http.ResponseWriter, r *http.Request) {
		if reload == nil {
			http.Error(w, "reload 不可用", http.StatusNotImplemented)
			return
		}
		if err := reload(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /metrics", s.metrics)

	ln, err := net.Listen("tcp", s.cfg.Admin)
	if err != nil {
		return fmt.Errorf("监听管理端口 %s 失败：%w", s.cfg.Admin, err)
	}
	var handler http.Handler = mux
	if token := s.cfg.AdminToken; token != "" {
		want := []byte("Bearer " + token)
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got := []byte(r.Header.Get("Authorization"))
			// 比较用时与内容无关，不让人靠响应时间一位一位试出令牌。
			if subtle.ConstantTimeCompare(got, want) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="tidegate"`)
				http.Error(w, "需要 Authorization: Bearer <admin_token>", http.StatusUnauthorized)
				return
			}
			mux.ServeHTTP(w, r)
		})
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	go srv.Serve(ln)
	s.log.Info("admin listening", "addr", ln.Addr().String(), "token_required", s.cfg.AdminToken != "")
	return nil
}

// metrics 输出 Prometheus 文本格式的指标。
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	st := s.Snapshot()
	var b strings.Builder
	g := func(name, help string, v float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, v)
	}
	c := func(name, help string, v int64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, v)
	}
	b2f := func(x bool) float64 {
		if x {
			return 1
		}
		return 0
	}
	g("tidegate_pressure", "Effective pressure used by the data plane (0-1).", st.Pressure)
	g("tidegate_controller_pressure", "Pressure computed by the controller (0-1).", st.ControllerPressure)
	g("tidegate_residential_down", "1 if the residential link is considered down.", b2f(st.Probe.Down))
	g("tidegate_probe_rtt_ms", "Median probe RTT through the residential exit.", st.Probe.RTTMs)
	g("tidegate_probe_baseline_ms", "Baseline probe RTT.", st.Probe.BaselineMs)
	g("tidegate_probe_inflation_ms", "Probe RTT above baseline.", st.Probe.InflMs)
	g("tidegate_probe_loss_ratio", "Probe failure ratio in the window.", st.Probe.Loss)
	g("tidegate_residential_mbps", "Traffic on the residential exit.", st.ResiMbps)
	g("tidegate_datacenter_mbps", "Traffic relayed via the datacenter exit.", st.DCMbps)
	g("tidegate_active_flows", "Active TCP connections and UDP flows.", float64(st.ActiveFlows))
	g("tidegate_ceiling_mbps", "Learned capacity ceiling of the residential link.", st.Controller.CeilingMbps)
	c("tidegate_accepted_total", "Accepted SOCKS5 connections.", st.Counters.Accepted)
	c("tidegate_rejected_total", "Connections rejected by policy.", st.Counters.Rejected)
	c("tidegate_forbidden_total", "Requests to loopback, private or reserved addresses that were refused.", st.Counters.Forbidden)
	c("tidegate_over_limit_total", "Connections refused because max_conns was reached.", st.Counters.OverLimit)
	c("tidegate_dial_errors_total", "Upstream dial failures.", st.Counters.DialErrors)
	c("tidegate_fallbacks_total", "Elastic connections retried via datacenter after a residential dial failure.", st.Counters.Fallbacks)
	c("tidegate_evicted_total", "Flows moved off the residential exit by eviction.", st.Counters.Evicted)
	c("tidegate_sniff_hit_total", "Connections whose domain was recovered by sniffing.", st.Counters.SniffHit)
	c("tidegate_sniff_miss_total", "Connections where sniffing found no domain.", st.Counters.SniffMiss)
	c("tidegate_quic_drops_total", "QUIC flows without a domain that were dropped.", st.Counters.QUICDrops)
	c("tidegate_route_refused_total", "Connections not attempted because the route check failed.", st.Counters.RouteRefused)
	c("tidegate_udp_reroutes_total", "UDP flows moved to the residential exit because a new session on them required it.", st.Counters.UDPReroutes)
	g("tidegate_conns", "Connections counted against connections.limit: this instance plus its peers.", float64(st.Conns.Total))
	g("tidegate_conns_own_tcp", "TCP connections of this instance on the residential exit, including those being dialed.", float64(st.Conns.TCP))
	g("tidegate_conns_own_udp", "UDP flows of this instance on the residential exit.", float64(st.Conns.UDP))
	g("tidegate_conns_peers", "Connections reported by peer instances.", float64(st.Conns.Peers))
	g("tidegate_conn_limit", "Configured connections.limit (0 when not set).", float64(st.Conns.Limit))
	c("tidegate_conn_shed_total", "Elastic connections sent to the datacenter exit because the connection count reached shed_all.", st.Counters.ConnShed)
	c("tidegate_conn_overflow_total", "Pinned connections with overflow enabled sent to the datacenter exit because the connection count reached overflow.", st.Counters.ConnOverflow)

	fmt.Fprintf(&b, "# HELP tidegate_exit_route_ok 1 if traffic of the exit leaves through its expect_interface (always 1 when not configured).\n# TYPE tidegate_exit_route_ok gauge\n")
	for _, rt := range st.Routes {
		fmt.Fprintf(&b, "tidegate_exit_route_ok{exit=%q} %g\n", rt.Exit, b2f(rt.OK))
	}

	fmt.Fprintf(&b, "# HELP tidegate_class_resi_fraction Share of a class kept on the residential exit.\n# TYPE tidegate_class_resi_fraction gauge\n")
	for _, cl := range st.Classes {
		fmt.Fprintf(&b, "tidegate_class_resi_fraction{class=%q} %g\n", cl.Name, cl.ResiFraction)
	}
	fmt.Fprintf(&b, "# HELP tidegate_class_mbps Traffic per class and exit.\n# TYPE tidegate_class_mbps gauge\n")
	for _, cl := range st.Classes {
		fmt.Fprintf(&b, "tidegate_class_mbps{class=%q,exit=\"residential\"} %g\n", cl.Name, cl.ResiMbps)
		fmt.Fprintf(&b, "tidegate_class_mbps{class=%q,exit=\"datacenter\"} %g\n", cl.Name, cl.DCMbps)
	}
	fmt.Fprintf(&b, "# HELP tidegate_class_conns_total Connections routed per class and exit.\n# TYPE tidegate_class_conns_total counter\n")
	for _, cl := range st.Classes {
		fmt.Fprintf(&b, "tidegate_class_conns_total{class=%q,exit=\"residential\"} %d\n", cl.Name, cl.ConnsResi)
		fmt.Fprintf(&b, "tidegate_class_conns_total{class=%q,exit=\"datacenter\"} %d\n", cl.Name, cl.ConnsDC)
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Write([]byte(b.String()))
}
