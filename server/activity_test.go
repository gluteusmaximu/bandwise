package main

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"bandwise/common"
)

func TestRecordActivityStoresOnlyObservedHostsAndDeduplicates(t *testing.T) {
	s := &Server{
		lastHost:     map[string]time.Time{},
		activityPath: filepath.Join(t.TempDir(), "activity.json"),
	}
	report := common.Report{
		DeviceID: "device-1",
		Hostname: "workstation",
		User:     "employee",
		Procs: []common.Proc{{
			Name:  "chrome.exe",
			Hosts: []string{"Example.COM.", "https://private.example/path", "192.0.2.1"},
		}},
	}
	start := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	s.recordActivity(report, start)
	s.recordActivity(report, start.Add(time.Minute))
	if len(s.activity) != 1 || s.activity[0].Host != "example.com" {
		t.Fatalf("activity after duplicate reports = %#v", s.activity)
	}
	s.recordActivity(report, start.Add(activityInterval+time.Minute))
	if len(s.activity) != 2 {
		t.Fatalf("activity after deduplication interval = %d, want 2", len(s.activity))
	}
}

func TestPruneActivityEnforcesRetention(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	s := &Server{
		activity: []ActivityRecord{
			{Time: now.Add(-activityRetention - time.Second), Host: "expired.example"},
			{Time: now.Add(-activityRetention + time.Second), Host: "retained.example"},
		},
		lastHost: map[string]time.Time{"expired": now.Add(-activityRetention - time.Second)},
	}
	if !s.pruneActivity(now) {
		t.Fatal("pruneActivity() did not report removing expired data")
	}
	if len(s.activity) != 1 || s.activity[0].Host != "retained.example" {
		t.Fatalf("activity after pruning = %#v", s.activity)
	}
	if _, ok := s.lastHost["expired"]; ok {
		t.Fatal("expired deduplication marker was retained")
	}
}

func TestActivityCapacityBoundsDeduplicationIndex(t *testing.T) {
	now := time.Now()
	s := &Server{
		activityPath: filepath.Join(t.TempDir(), "activity.json"),
		lastHost:     map[string]time.Time{},
		activity:     make([]ActivityRecord, maxActivity),
	}
	for i := range s.activity {
		s.activity[i] = ActivityRecord{Time: now, DeviceID: "device", Process: "browser", Host: fmt.Sprintf("host-%d.example", i)}
	}
	s.rebuildHostIndex()
	s.recordActivity(common.Report{
		DeviceID: "device",
		Procs:    []common.Proc{{Name: "browser", Hosts: []string{"new.example"}}},
	}, now)
	if len(s.activity) != maxActivity || len(s.lastHost) > maxActivity {
		t.Fatalf("activity/index sizes = %d/%d, want at most %d", len(s.activity), len(s.lastHost), maxActivity)
	}
}
