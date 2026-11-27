// Package common holds the types shared by the server and the agent.
package common

import (
	"strings"
	"time"
)

type Proc struct {
	Name  string   `json:"name"`
	Path  string   `json:"path"`
	Conns int      `json:"conns"`
	Hosts []string `json:"hosts"`
	Mbps  float64  `json:"mbps"` // estimate: total throughput split by connection count
}

type Report struct {
	DeviceID  string    `json:"deviceId"`
	Hostname  string    `json:"hostname"`
	User      string    `json:"user"`
	OS        string    `json:"os"`
	Time      time.Time `json:"time"`
	TotalMbps float64   `json:"totalMbps"` // measured from the network interfaces
	Procs     []Proc    `json:"procs"`
}

type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"` // productive | neutral | distracting
	ProcessName string   `json:"processName,omitempty"`
	From        string   `json:"from"` // HH:MM
	To          string   `json:"to"`
	Days        []int    `json:"days,omitempty"` // 0=Sunday; empty = every day
	Action      string   `json:"action"`         // throttle | block | alert
	LimitMbps   float64  `json:"limitMbps"`
	Enabled     bool     `json:"enabled"`
	Targets     []string `json:"targets"` // device IDs this rule applies to; empty = every machine
}

func (r Rule) AppliesTo(deviceID string) bool {
	if len(r.Targets) == 0 {
		return true
	}
	for _, t := range r.Targets {
		if strings.EqualFold(t, deviceID) {
			return true
		}
	}
	return false
}

func (r Rule) AppliesAt(processName string, t time.Time) bool {
	if r.ProcessName != "" && !strings.EqualFold(strings.TrimSpace(r.ProcessName), strings.TrimSpace(processName)) {
		return false
	}
	return r.MatchesSchedule(t)
}

func (r Rule) MatchesSchedule(t time.Time) bool {
	if !InWindow(r.From, r.To, t) {
		return false
	}
	if len(r.Days) == 0 {
		return true
	}
	day := int(t.Weekday())
	start, err := time.Parse("15:04", r.From)
	if err != nil {
		return false
	}
	end, err := time.Parse("15:04", r.To)
	if err != nil {
		return false
	}
	nowMinutes := t.Hour()*60 + t.Minute()
	if start.Hour()*60+start.Minute() > end.Hour()*60+end.Minute() && nowMinutes <= end.Hour()*60+end.Minute() {
		day = (day + 6) % 7
	}
	for _, d := range r.Days {
		if d == day {
			return true
		}
	}
	return false
}

func ValidRuleSchedule(from, to string, days []int) bool {
	start, err := time.Parse("15:04", from)
	if err != nil || start.Format("15:04") != from {
		return false
	}
	end, err := time.Parse("15:04", to)
	if err != nil || end.Format("15:04") != to {
		return false
	}
	seen := map[int]bool{}
	for _, d := range days {
		if d < 0 || d > 6 || seen[d] {
			return false
		}
		seen[d] = true
	}
	return true
}

type Policy struct {
	Revision   int64             `json:"revision"`
	Rules      []Rule            `json:"rules"`
	Categories map[string]string `json:"categories"` // "teams.exe" or a site keyword like "youtube"
}

func InWindow(from, to string, t time.Time) bool {
	start, err := time.Parse("15:04", from)
	if err != nil {
		return false
	}
	end, err := time.Parse("15:04", to)
	if err != nil {
		return false
	}
	m, a, b := t.Hour()*60+t.Minute(), start.Hour()*60+start.Minute(), end.Hour()*60+end.Minute()
	if a <= b {
		return m >= a && m <= b
	}
	return m >= a || m <= b
}

// CategoryFor matches by process name first, then by site keyword in the hosts
// the process talks to. bySite is true for the second case (reporting only:
// the agent never throttles a whole browser because of one site).
func CategoryFor(p Proc, cats map[string]string) (cat string, bySite bool) {
	if c, ok := cats[strings.ToLower(p.Name)]; ok {
		return c, false
	}
	for _, h := range p.Hosts {
		h = strings.ToLower(h)
		for k, c := range cats {
			if !strings.HasSuffix(k, ".exe") && strings.Contains(h, k) {
				return c, true
			}
		}
	}
	return "neutral", false
}
