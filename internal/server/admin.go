package server

import (
	"context"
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
}

// Explain 返回目标在当前压力值下的分类和出口。
func (s *Server) Explain(host string) ClassifyResult {
	return ExplainWith(s.cls.Load(), host, s.Pressure(), s.resi.Name, s.dc.Name)
}

// ExplainWith 不依赖运行中的服务，供 classify 子命令使用。
func ExplainWith(cf *rules.Classifier, host string, pressure float64, resiName, dcName string) ClassifyResult {
	var ip netip.Addr
	domain := rules.NormalizeDomain(host)
	if a, err := netip.ParseAddr(host); err == nil {
		ip, domain = a.Unmap(), ""
	}
	cl, site := cf.Lookup(domain, ip)
	r := ClassifyResult{
		Host: host, Class: cl.Name, Policy: cl.Policy.String(), Priority: cl.Priority, Site: site,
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
	return r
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
	mux.HandleFunc("GET /flows", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 || n > 1000 {
			n = 50
		}
		writeJSON(w, s.TopFlows(n))
	})
	mux.HandleFunc("GET /classify", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if host == "" {
			http.Error(w, "用法：/classify?host=example.com", http.StatusBadRequest)
			return
		}
		writeJSON(w, s.Explain(host))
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
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	go srv.Serve(ln)
	s.log.Info("admin listening", "addr", ln.Addr().String())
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
