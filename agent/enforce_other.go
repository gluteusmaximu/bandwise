//go:build !windows

package main

import "log"

// Enforcement is implemented for Windows only. Elsewhere the agent just reports.
func osApply(kind, name, path string, mbps float64) error {
	log.Printf("[dry run] would %s %s (%.1f Mbps)", kind, name, mbps)
	return nil
}
func osClear(kind, name string) error { return nil }
