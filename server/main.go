package main

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"bandwise/common"
)

//go:embed web/index.html
var web embed.FS

type Dev struct {
	common.Report
	LastSeen time.Time `json:"lastSeen"`
	Online   bool      `json:"online"`
}
type Event struct {
	Time time.Time `json:"time"`
	Msg  string    `json:"msg"`
}
type ActivityRecord struct {
	Time     time.Time `json:"time"`
	DeviceID string    `json:"deviceId"`
	Hostname string    `json:"hostname"`
	User     string    `json:"user"`
	Process  string    `json:"process"`
	Host     string    `json:"host"`
}

const (
	activityRetention = 30 * 24 * time.Hour
	activityInterval  = 5 * time.Minute
	maxActivity       = 5000
)

type Server struct {
	mu           sync.Mutex
	dev          map[string]*Dev
	pol          common.Policy
	ev           []Event
	activity     []ActivityRecord
	lastHost     map[string]time.Time
	activityPath string
	cool         map[string]time.Time
	adminPW      string
	agentTok     string
}

func defaultPolicy() common.Policy {
	c := map[string]string{}
	for _, n := range []string{"teams.exe", "ms-teams.exe", "slack.exe", "zoom.exe", "code.exe", "outlook.exe", "git.exe"} {
		c[n] = "productive"
	}
	for _, n := range []string{"steam.exe", "epicgameslauncher.exe", "spotify.exe", "tiktok.exe", "youtube", "netflix", "facebook", "tiktok.com"} {
		c[n] = "distracting"
	}
	return common.Policy{Revision: 1, Categories: c, Rules: []common.Rule{
		{ID: "r1", Name: "Throttle distracting apps in work hours", Category: "distracting", From: "09:00", To: "17:00", Action: "throttle", LimitMbps: 1, Enabled: true},
		{ID: "r2", Name: "Alert on heavy distracting use", Category: "distracting", From: "09:00", To: "17:00", Action: "alert", LimitMbps: 10, Enabled: true},
	}}
}

func (s *Server) save() { // call with s.mu held
	s.pol.Revision++
	b, _ := json.MarshalIndent(s.pol, "", "  ")
	os.WriteFile("policy.json", b, 0o600)
}

func (s *Server) logEv(m string) {
	s.ev = append([]Event{{time.Now(), m}}, s.ev...)
	if len(s.ev) > 100 {
		s.ev = s.ev[:100]
	}
}

func (s *Server) saveActivity() {
	b, err := json.MarshalIndent(s.activity, "", "  ")
	if err != nil {
		log.Printf("encode activity log: %v", err)
		return
	}
	path := s.activityPath
	if path == "" {
		path = "activity.json"
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		log.Printf("save activity log: %v", err)
	}
}

func (s *Server) rebuildHostIndex() {
	s.lastHost = make(map[string]time.Time, len(s.activity))
	for _, a := range s.activity {
		key := strings.ToLower(a.DeviceID) + "\x00" + strings.ToLower(a.Process) + "\x00" + a.Host
		if a.Time.After(s.lastHost[key]) {
			s.lastHost[key] = a.Time
		}
	}
}

func (s *Server) pruneActivity(now time.Time) bool {
	cutoff := now.Add(-activityRetention)
	kept := s.activity[:0]
	changed := false
	for _, a := range s.activity {
		if a.Time.Before(cutoff) {
			changed = true
			continue
		}
		kept = append(kept, a)
	}
	s.activity = kept
	if len(s.activity) > maxActivity {
		s.activity = s.activity[:maxActivity]
		changed = true
	}
	if changed {
		s.rebuildHostIndex()
	}
	for key, t := range s.lastHost {
		if t.Before(cutoff) {
			delete(s.lastHost, key)
		}
	}
	return changed
}

func (s *Server) recordActivity(rep common.Report, now time.Time) {
	changed := s.pruneActivity(now)
	recorded := 0
	for _, p := range rep.Procs {
		for _, rawHost := range p.Hosts {
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawHost), "."))
			if host == "" || len(host) > 253 || strings.ContainsAny(host, "/?#@ \t\r\n") || net.ParseIP(host) != nil {
				continue
			}
			key := strings.ToLower(rep.DeviceID) + "\x00" + strings.ToLower(p.Name) + "\x00" + host
			if last := s.lastHost[key]; now.Sub(last) < activityInterval {
				continue
			}
			s.lastHost[key] = now
			s.activity = append([]ActivityRecord{{Time: now, DeviceID: rep.DeviceID, Hostname: rep.Hostname, User: rep.User, Process: p.Name, Host: host}}, s.activity...)
			changed = true
			recorded++
			if recorded >= 200 {
				break
			}
		}
		if recorded >= 200 {
			break
		}
	}
	if len(s.activity) > maxActivity {
		s.activity = s.activity[:maxActivity]
		changed = true
		s.rebuildHostIndex()
	}
	if changed {
		s.saveActivity()
	}
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || !same(u, "admin") || !same(p, s.adminPW) {
			w.Header().Set("WWW-Authenticate", `Basic realm="Bandwise"`)
			http.Error(w, "unauthorized", 401)
			return
		}
		h(w, r)
	}
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	if !same(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), s.agentTok) {
		http.Error(w, "unauthorized", 401)
		return
	}
	var rep common.Report
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&rep); err != nil ||
		rep.DeviceID == "" || len(rep.DeviceID) > 128 || len(rep.Hostname) > 256 || len(rep.User) > 256 || len(rep.Procs) > 100 {
		http.Error(w, "bad report", 400)
		return
	}
	for _, p := range rep.Procs {
		if len(p.Name) > 128 || len(p.Hosts) > 16 {
			http.Error(w, "bad report", 400)
			return
		}
		for _, host := range p.Hosts {
			if len(host) > 512 {
				http.Error(w, "bad report", 400)
				return
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dev[rep.DeviceID] = &Dev{Report: rep, LastSeen: time.Now()}
	now := time.Now()
	s.recordActivity(rep, now)
	for _, ru := range s.pol.Rules {
		if !ru.Enabled || !ru.AppliesTo(rep.DeviceID) || ru.Action != "alert" || !ru.MatchesSchedule(now) {
			continue
		}
		var sum float64
		for _, p := range rep.Procs {
			if ru.AppliesAt(p.Name, now) {
				if c, _ := common.CategoryFor(p, s.pol.Categories); c == ru.Category {
					sum += p.Mbps
				}
			}
		}
		k := rep.DeviceID + ru.ID
		if sum > ru.LimitMbps && now.Sub(s.cool[k]) > 5*time.Minute {
			s.cool[k] = now
			s.logEv(fmt.Sprintf("Alert: %s used %.1f Mbps on %s apps (%s)", rep.Hostname, sum, ru.Category, ru.Name))
		}
	}
	json.NewEncoder(w).Encode(s.pol)
}

func (s *Server) state(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pruneActivity(time.Now()) {
		s.saveActivity()
	}
	ds := []*Dev{}
	for _, d := range s.dev {
		c := *d
		c.Online = time.Since(d.LastSeen) < 20*time.Second
		ds = append(ds, &c)
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].Hostname < ds[j].Hostname })
	json.NewEncoder(w).Encode(map[string]any{"devices": ds, "policy": s.pol, "events": s.ev, "activity": s.activity})
}

func (s *Server) rules(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Method {
	case http.MethodPost:
		var ru common.Rule
		if json.NewDecoder(r.Body).Decode(&ru) != nil || strings.TrimSpace(ru.Name) == "" || ru.LimitMbps < 0 ||
			!strings.Contains("|throttle|block|alert|", "|"+ru.Action+"|") ||
			!strings.Contains("|productive|neutral|distracting|", "|"+ru.Category+"|") ||
			len(ru.Name) > 120 || len(ru.ProcessName) > 128 ||
			strings.ContainsAny(ru.ProcessName, "\r\n\x00") || (ru.Action == "throttle" && ru.LimitMbps == 0) ||
			!common.ValidRuleSchedule(ru.From, ru.To, ru.Days) {
			http.Error(w, "invalid rule", 400)
			return
		}
		ru.ID, ru.Enabled = fmt.Sprint(time.Now().UnixNano()), true
		s.pol.Rules = append(s.pol.Rules, ru)
		s.logEv("Rule added: " + ru.Name)
	case http.MethodDelete:
		id, out := r.URL.Query().Get("id"), []common.Rule{}
		for _, ru := range s.pol.Rules {
			if ru.ID != id {
				out = append(out, ru)
			}
		}
		s.pol.Rules = out
	case http.MethodPatch: // toggle
		id := r.URL.Query().Get("id")
		for i := range s.pol.Rules {
			if s.pol.Rules[i].ID == id {
				s.pol.Rules[i].Enabled = !s.pol.Rules[i].Enabled
			}
		}
	}
	s.save()
	w.WriteHeader(204)
}

func (s *Server) category(w http.ResponseWriter, r *http.Request) {
	var b struct{ Key, Category string }
	if json.NewDecoder(r.Body).Decode(&b) != nil || b.Key == "" {
		http.Error(w, "bad request", 400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := strings.ToLower(strings.TrimSpace(b.Key))
	if b.Category == "" {
		delete(s.pol.Categories, k)
	} else {
		s.pol.Categories[k] = b.Category
	}
	s.save()
	w.WriteHeader(204)
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	s := &Server{dev: map[string]*Dev{}, cool: map[string]time.Time{}, pol: defaultPolicy(), activityPath: "activity.json",
		adminPW: os.Getenv("ADMIN_PASSWORD"), agentTok: os.Getenv("AGENT_TOKEN")}
	if s.adminPW == "" || s.agentTok == "" {
		log.Fatal("set ADMIN_PASSWORD and AGENT_TOKEN")
	}
	if b, err := os.ReadFile("policy.json"); err == nil {
		json.Unmarshal(b, &s.pol)
	}
	s.lastHost = map[string]time.Time{}
	if b, err := os.ReadFile("activity.json"); err == nil {
		if err := json.Unmarshal(b, &s.activity); err != nil {
			log.Printf("load activity log: %v", err)
			s.activity = nil
		}
		for _, a := range s.activity {
			key := strings.ToLower(a.DeviceID) + "\x00" + strings.ToLower(a.Process) + "\x00" + a.Host
			if a.Time.After(s.lastHost[key]) {
				s.lastHost[key] = a.Time
			}
		}
	} else if !os.IsNotExist(err) {
		log.Printf("load activity log: %v", err)
	}
	if s.pruneActivity(time.Now()) {
		s.saveActivity()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/agent/report", s.report)
	mux.HandleFunc("/api/admin/state", s.admin(s.state))
	mux.HandleFunc("/api/admin/rules", s.admin(s.rules))
	mux.HandleFunc("/api/admin/category", s.admin(s.category))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := web.ReadFile("web/index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(b)
	})
	addr := env("ADDR", ":8080")
	log.Println("Bandwise server on", addr, "(put it behind HTTPS in production)")
	log.Fatal(http.ListenAndServe(addr, mux))
}
