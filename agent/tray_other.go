//go:build !windows

package main

func runTray(start, _ func()) {
	start()
}
