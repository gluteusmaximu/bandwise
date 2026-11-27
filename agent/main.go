// Bandwise agent: measures network use on this PC, reports it to the server,
// and applies the rules the admin has set. Disclose it to employees.
package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"bandwise/common"

	gnet "github.com/shirou/gopsutil/v3/net"
	"github.com/shirou/gopsutil/v3/process"
)

var (
	prevBytes      uint64
	prevTime       time.Time
	dnsCache       = map[string]string{}
	known          = map[string]string{} // every process name seen -> exe path
	runtimeMu      sync.RWMutex
	currentRuntime workerRuntime
)

type workerRuntime struct {
	DeviceID     string
	Hostname     string
	Username     string
	Connected    bool
	LastContact  time.Time
	TotalMbps    float64
	ProcessCount int
	Rules        []common.Rule
	Processes    []common.Proc
}

func cloneRules(rules []common.Rule) []common.Rule {
	out := make([]common.Rule, len(rules))
	for i, r := range rules {
		out[i] = r
		out[i].Days = append([]int(nil), r.Days...)
		out[i].Targets = append([]string(nil), r.Targets...)
	}
	return out
}

func cloneProcesses(processes []common.Proc) []common.Proc {
	out := make([]common.Proc, len(processes))
	for i, p := range processes {
		out[i] = p
		out[i].Hosts = append([]string(nil), p.Hosts...)
	}
	return out
}

func updateRuntime(update func(*workerRuntime)) {
	runtimeMu.Lock()
	defer runtimeMu.Unlock()
	update(&currentRuntime)
}

func runtimeSnapshot() workerRuntime {
	runtimeMu.RLock()
	defer runtimeMu.RUnlock()
	snapshot := currentRuntime
	snapshot.Rules = cloneRules(currentRuntime.Rules)
	snapshot.Processes = cloneProcesses(currentRuntime.Processes)
	return snapshot
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func hostOf(ip string) string {
	if h, ok := dnsCache[ip]; ok {
		return h
	}
	h := ip
	if n, err := net.LookupAddr(ip); err == nil && len(n) > 0 {
		h = strings.TrimSuffix(n[0], ".")
	}
	dnsCache[ip] = h
	return h
}

func collect() (float64, []common.Proc) {
	var mbps float64
	if io, err := gnet.IOCounters(false); err == nil && len(io) > 0 {
		total := io[0].BytesSent + io[0].BytesRecv
		if !prevTime.IsZero() && total >= prevBytes {
			mbps = float64(total-prevBytes) * 8 / 1e6 / time.Since(prevTime).Seconds()
		}
		prevBytes, prevTime = total, time.Now()
	}
	conns, _ := gnet.Connections("inet")
	byName := map[string]*common.Proc{}
	totalConns := 0
	for _, c := range conns {
		ip := c.Raddr.IP
		if c.Status != "ESTABLISHED" || c.Pid == 0 || ip == "127.0.0.1" || ip == "::1" {
			continue
		}
		p, err := process.NewProcess(c.Pid)
		if err != nil {
			continue
		}
		name, _ := p.Name()
		exe, _ := p.Exe()
		key := strings.ToLower(name)
		known[key] = exe
		e := byName[key]
		if e == nil {
			e = &common.Proc{Name: name, Path: exe}
			byName[key] = e
		}
		e.Conns++
		totalConns++
		if len(e.Hosts) < 8 {
			e.Hosts = append(e.Hosts, hostOf(ip))
		}
	}
	out := []common.Proc{}
	for _, p := range byName {
		p.Mbps = mbps * float64(p.Conns) / float64(totalConns)
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mbps > out[j].Mbps })
	if len(out) > 25 {
		out = out[:25]
	}
	return mbps, out
}

func main() {
	stop := make(chan struct{})
	agentDone := make(chan struct{})
	var stopOnce sync.Once
	runTray(func() {
		defer close(agentDone)
		runAgent(stop)
	}, func() { stopOnce.Do(func() { close(stop) }) })
	<-agentDone
}

func runAgent(stop <-chan struct{}) {
	server, tok := env("SERVER_URL", "http://localhost:8080"), os.Getenv("AGENT_TOKEN")
	host, _ := os.Hostname()
	id := env("DEVICE_ID", host)
	user := env("USERNAME", env("USER", "unknown"))
	log.Println("Bandwise agent started. Network usage is reported to", server)
	updateRuntime(func(s *workerRuntime) {
		s.DeviceID, s.Hostname, s.Username = id, host, user
	})
	client := &http.Client{Timeout: 10 * time.Second}
	defer enforce(common.Policy{}, id)
	var pol common.Policy
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			total, procs := collect()
			updateRuntime(func(s *workerRuntime) {
				s.TotalMbps, s.ProcessCount = total, len(procs)
				s.Processes = cloneProcesses(procs)
			})
			body, _ := json.Marshal(common.Report{DeviceID: id, Hostname: host, User: user, OS: runtime.GOOS, Time: time.Now(), TotalMbps: total, Procs: procs})
			req, _ := http.NewRequest("POST", server+"/api/agent/report", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := client.Do(req)
			if err != nil {
				log.Println("server unreachable, keeping last policy:", err)
				updateRuntime(func(s *workerRuntime) { s.Connected = false })
			} else {
				if resp.StatusCode == 200 {
					if err := json.NewDecoder(resp.Body).Decode(&pol); err != nil {
						log.Println("invalid policy response:", err)
						updateRuntime(func(s *workerRuntime) { s.Connected = false })
					} else {
						updateRuntime(func(s *workerRuntime) {
							s.Connected, s.LastContact, s.Rules = true, time.Now(), cloneRules(pol.Rules)
						})
					}
				} else {
					log.Printf("server returned HTTP %d", resp.StatusCode)
					updateRuntime(func(s *workerRuntime) { s.Connected = false })
				}
				resp.Body.Close()
			}
			enforce(pol, id)
		}
	}
}
