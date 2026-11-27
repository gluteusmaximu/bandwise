package common

import (
	"testing"
	"time"
)

func TestRuleAppliesAt(t *testing.T) {
	tests := []struct {
		name    string
		rule    Rule
		process string
		when    time.Time
		want    bool
	}{
		{"matching weekday and process", Rule{ProcessName: "chrome.exe", From: "09:00", To: "17:00", Days: []int{1}}, "CHROME.EXE", time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC), true},
		{"wrong process", Rule{ProcessName: "chrome.exe", From: "09:00", To: "17:00"}, "firefox.exe", time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC), false},
		{"wrong day", Rule{From: "09:00", To: "17:00", Days: []int{2}}, "chrome.exe", time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC), false},
		{"overnight window", Rule{From: "22:00", To: "06:00"}, "chrome.exe", time.Date(2026, 11, 16, 23, 0, 0, 0, time.UTC), true},
		{"overnight schedule follows start day", Rule{From: "22:00", To: "06:00", Days: []int{1}}, "chrome.exe", time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC), true},
		{"overnight excluded from next day schedule", Rule{From: "22:00", To: "06:00", Days: []int{2}}, "chrome.exe", time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.rule.AppliesAt(tt.process, tt.when); got != tt.want {
				t.Fatalf("AppliesAt() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestValidRuleSchedule(t *testing.T) {
	if !ValidRuleSchedule("22:00", "06:00", []int{0, 6}) {
		t.Fatal("expected valid overnight schedule")
	}
	for _, tt := range []struct {
		from, to string
		days     []int
	}{
		{"9:00", "17:00", nil},
		{"12:60", "17:00", nil},
		{"09:00", "17:00", []int{7}},
		{"09:00", "17:00", []int{1, 1}},
	} {
		if ValidRuleSchedule(tt.from, tt.to, tt.days) {
			t.Fatalf("ValidRuleSchedule(%q, %q, %v) = true", tt.from, tt.to, tt.days)
		}
	}
}
