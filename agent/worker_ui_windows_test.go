//go:build windows

package main

import (
	"strings"
	"testing"

	"bandwise/common"
)

func TestWorkerRuleLinesOnlyShowsThisDevicesRules(t *testing.T) {
	status := workerRuntime{
		DeviceID: "device-a",
		Rules: []common.Rule{
			{Name: "All devices", Enabled: true},
			{Name: "This device", Enabled: true, Targets: []string{"device-a"}},
			{Name: "Other device", Enabled: true, Targets: []string{"device-b"}},
		},
	}
	lines := workerRuleLines(status)
	if !strings.Contains(lines, "All devices") || !strings.Contains(lines, "This device") {
		t.Fatalf("applicable rules missing: %q", lines)
	}
	if strings.Contains(lines, "Other device") {
		t.Fatalf("other device rule leaked into worker UI: %q", lines)
	}
}

func TestWorkerProcessLinesLimitsDisplayedApps(t *testing.T) {
	status := workerRuntime{Processes: make([]common.Proc, 7)}
	for i := range status.Processes {
		status.Processes[i].Name = "app"
	}
	lines := workerProcessLines(status)
	if strings.Count(lines, "app  ·") != 5 || !strings.Contains(lines, "…and 2 more apps") {
		t.Fatalf("process summary did not cap display: %q", lines)
	}
}
