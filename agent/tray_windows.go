//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"log"
	"sync"

	"github.com/getlantern/systray"
	"golang.org/x/sys/windows"
)

func runTray(start, stop func()) {
	var stopOnce sync.Once
	stopAgent := func() { stopOnce.Do(stop) }
	var openDashboard, stopDashboard func()
	systray.Run(func() {
		systray.SetIcon(trayIcon())
		systray.SetTitle("Bandwise")
		systray.SetTooltip("Bandwise agent is running; server connection status may vary.")
		status := systray.AddMenuItem("Bandwise agent is running", "Server connection status may vary")
		status.Disable()
		systray.AddSeparator()
		openDashboard, stopDashboard = startWorkerUI()
		open := systray.AddMenuItem("Open Bandwise status", "Open your device status and network rules")
		details := systray.AddMenuItem("What is monitored?", "View the monitoring disclosure")
		quit := systray.AddMenuItem("Exit Bandwise", "Stop reporting and clear active Bandwise rules")

		go start()
		go func() {
			for {
				select {
				case <-open.ClickedCh:
					openDashboard()
				case <-details.ClickedCh:
					showMonitoringDisclosure()
				case <-quit.ClickedCh:
					stopAgent()
					systray.Quit()
					return
				}
			}
		}()
	}, func() {
		stopAgent()
		if stopDashboard != nil {
			stopDashboard()
		}
	})
}

func showMonitoringDisclosure() {
	text, err := windows.UTF16PtrFromString("Bandwise is running on this device.\n\nIt reports device and user names, running app names, network totals, and hostnames or IP addresses observed on active network connections to your organization's Bandwise server. The admin activity view retains hostnames for up to 30 days.\n\nIt does not read browser history, page paths, search terms, or full URLs. Your administrator may apply app-based bandwidth, block, or alert rules.\n\nFor questions about your organization's monitoring notice, contact your administrator.")
	if err != nil {
		log.Printf("prepare monitoring disclosure: %v", err)
		return
	}
	title, err := windows.UTF16PtrFromString("Bandwise monitoring disclosure")
	if err != nil {
		log.Printf("prepare disclosure title: %v", err)
		return
	}
	if _, err := windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONINFORMATION); err != nil {
		log.Printf("show monitoring disclosure: %v", err)
	}
}

func trayIcon() []byte {
	const size = 16
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	draw.Draw(img, img.Bounds(), &image.Uniform{C: color.RGBA{A: 0}}, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(2, 2, 14, 14), &image.Uniform{C: color.RGBA{R: 255, G: 138, B: 36, A: 255}}, image.Point{}, draw.Src)
	glyph := []string{"110", "101", "110", "101", "110"}
	ink := color.RGBA{R: 24, G: 15, B: 8, A: 255}
	for y, row := range glyph {
		for x, bit := range row {
			if bit == '1' {
				draw.Draw(img, image.Rect(5+x*2, 3+y*2, 7+x*2, 5+y*2), &image.Uniform{C: ink}, image.Point{}, draw.Src)
			}
		}
	}
	var pngData bytes.Buffer
	if err := png.Encode(&pngData, img); err != nil {
		log.Printf("encode tray icon: %v", err)
		return nil
	}
	data := pngData.Bytes()
	var ico bytes.Buffer
	_ = binary.Write(&ico, binary.LittleEndian, uint16(0))
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1))
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1))
	ico.Write([]byte{size, size, 0, 0})
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1))
	_ = binary.Write(&ico, binary.LittleEndian, uint16(32))
	_ = binary.Write(&ico, binary.LittleEndian, uint32(len(data)))
	_ = binary.Write(&ico, binary.LittleEndian, uint32(22))
	ico.Write(data)
	return ico.Bytes()
}
