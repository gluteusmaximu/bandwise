//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

var safe = regexp.MustCompile(`^[A-Za-z0-9._ -]+$`)

func ps(script string) error {
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func q(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// Needs administrator rights: run the agent as a service under LocalSystem.
func osApply(kind, name, path string, mbps float64) error {
	if !safe.MatchString(name) {
		return fmt.Errorf("unsafe process name")
	}
	switch kind {
	case "block":
		return ps("New-NetFirewallRule -DisplayName " + q("bandwise-block-"+name) + " -Program " + q(path) + " -Direction Outbound -Action Block | Out-Null")
	case "throttle":
		bps := int64(mbps * 1e6)
		if bps < 8000 {
			bps = 8000
		}
		return ps(fmt.Sprintf("New-NetQosPolicy -Name %s -AppPathNameMatchCondition %s -ThrottleRateActionBitsPerSecond %d | Out-Null", q("bandwise-"+name), q(name), bps))
	}
	return nil
}

func osClear(kind, name string) error {
	if kind == "block" {
		return ps("Remove-NetFirewallRule -DisplayName " + q("bandwise-block-"+name) + " -ErrorAction SilentlyContinue")
	}
	return ps("Remove-NetQosPolicy -Name " + q("bandwise-"+name) + " -Confirm:$false -ErrorAction SilentlyContinue")
}
