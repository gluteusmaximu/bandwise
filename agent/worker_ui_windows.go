//go:build windows

package main

import (
	"fmt"
	"log"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wsCaption        = 0x00C00000
	wsSysMenu        = 0x00080000
	wsMinimizeBox    = 0x00020000
	wsChild          = 0x40000000
	wsVisible        = 0x10000000
	ssLeft           = 0x00000000
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmSetFont        = 0x0030
	wmTimer          = 0x0113
	wmCTLCOLORSTATIC = 0x0138
	wmAppClose       = 0x8001
	transparent      = 1
	swHide           = 0
	swShow           = 5
	windowWidth      = 820
	windowHeight     = 770
)

const (
	uiTitle = iota
	uiConnection
	uiDevice
	uiNetwork
	uiAppsHeading
	uiApps
	uiRulesHeading
	uiRules
	uiNoticeHeading
	uiNotice
	uiFooter
	uiControlCount
)

type nativePoint struct {
	X int32
	Y int32
}

type nativeMessage struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Point   nativePoint
}

type nativeWindowClass struct {
	Size        uint32
	Style       uint32
	WindowProc  uintptr
	ClassExtra  int32
	WindowExtra int32
	Instance    uintptr
	Icon        uintptr
	Cursor      uintptr
	Background  uintptr
	MenuName    *uint16
	ClassName   *uint16
	SmallIcon   uintptr
}

var (
	user32                = windows.NewLazySystemDLL("user32.dll")
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	gdi32                 = windows.NewLazySystemDLL("gdi32.dll")
	procRegisterClassEx   = user32.NewProc("RegisterClassExW")
	procCreateWindowEx    = user32.NewProc("CreateWindowExW")
	procDefWindowProc     = user32.NewProc("DefWindowProcW")
	procShowWindow        = user32.NewProc("ShowWindow")
	procUpdateWindow      = user32.NewProc("UpdateWindow")
	procSetWindowText     = user32.NewProc("SetWindowTextW")
	procSetForeground     = user32.NewProc("SetForegroundWindow")
	procGetMessage        = user32.NewProc("GetMessageW")
	procTranslateMessage  = user32.NewProc("TranslateMessage")
	procDispatchMessage   = user32.NewProc("DispatchMessageW")
	procPostQuitMessage   = user32.NewProc("PostQuitMessage")
	procPostMessage       = user32.NewProc("PostMessageW")
	procDestroyWindow     = user32.NewProc("DestroyWindow")
	procSetTimer          = user32.NewProc("SetTimer")
	procKillTimer         = user32.NewProc("KillTimer")
	procLoadCursor        = user32.NewProc("LoadCursorW")
	procSetTextColor      = gdi32.NewProc("SetTextColor")
	procSetBackgroundMode = gdi32.NewProc("SetBkMode")
	procCreateSolidBrush  = gdi32.NewProc("CreateSolidBrush")
	procDeleteObject      = gdi32.NewProc("DeleteObject")
	procSendMessage       = user32.NewProc("SendMessageW")
	procGetModuleHandle   = kernel32.NewProc("GetModuleHandleW")
	nativeControls        [uiControlCount]uintptr
	nativeBrush           uintptr
	nativeWindowProc      = windows.NewCallback(workerWindowProc)
)

type nativeUIReady struct {
	handle uintptr
	err    error
}

func startWorkerUI() (func(), func()) {
	ready := make(chan nativeUIReady, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		runNativeWorkerWindow(ready)
	}()
	result := <-ready
	if result.err != nil {
		log.Printf("start worker window: %v", result.err)
		return func() {}, func() { <-done }
	}

	open := func() {
		procShowWindow.Call(result.handle, swShow)
		procSetForeground.Call(result.handle)
	}
	stop := func() {
		select {
		case <-done:
			return
		default:
		}
		if r, _, err := procPostMessage.Call(result.handle, wmAppClose, 0, 0); r == 0 {
			log.Printf("%v", nativeCallFailure("close worker window", err))
		}
		<-done
	}
	return open, stop
}

func runNativeWorkerWindow(ready chan<- nativeUIReady) {
	module, _, callErr := procGetModuleHandle.Call(0)
	if module == 0 {
		ready <- nativeUIReady{err: nativeCallFailure("get module handle", callErr)}
		return
	}
	className, err := windows.UTF16PtrFromString("BandwiseWorkerStatusWindow")
	if err != nil {
		ready <- nativeUIReady{err: err}
		return
	}
	windowName, err := windows.UTF16PtrFromString("Bandwise — Device status")
	if err != nil {
		ready <- nativeUIReady{err: err}
		return
	}
	cursor, _, _ := procLoadCursor.Call(0, 32512)
	brush, _, callErr := procCreateSolidBrush.Call(rgb(8, 8, 7))
	if brush == 0 {
		ready <- nativeUIReady{err: nativeCallFailure("create window background brush", callErr)}
		return
	}
	nativeBrush = brush
	class := nativeWindowClass{
		Size:       uint32(unsafe.Sizeof(nativeWindowClass{})),
		Style:      0x0003,
		WindowProc: nativeWindowProc,
		Instance:   module,
		Cursor:     cursor,
		Background: brush,
		ClassName:  className,
	}
	if atom, _, callErr := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&class))); atom == 0 {
		procDeleteObject.Call(brush)
		nativeBrush = 0
		ready <- nativeUIReady{err: nativeCallFailure("register worker window class", callErr)}
		return
	}

	window, _, callErr := procCreateWindowEx.Call(
		0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(windowName)),
		wsCaption|wsSysMenu|wsMinimizeBox, 100, 80, windowWidth, windowHeight,
		0, 0, module, 0,
	)
	if window == 0 {
		procDeleteObject.Call(brush)
		nativeBrush = 0
		ready <- nativeUIReady{err: nativeCallFailure("create worker window", callErr)}
		return
	}
	if err := createWorkerControls(window, module); err != nil {
		procDestroyWindow.Call(window)
		procDeleteObject.Call(brush)
		nativeBrush = 0
		ready <- nativeUIReady{err: err}
		return
	}
	refreshWorkerWindow()
	if timer, _, callErr := procSetTimer.Call(window, 1, 3000, 0); timer == 0 {
		log.Printf("%v", nativeCallFailure("start worker window refresh timer", callErr))
	}
	procShowWindow.Call(window, swShow)
	procUpdateWindow.Call(window)
	ready <- nativeUIReady{handle: window}

	var message nativeMessage
	for {
		result, _, callErr := procGetMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if int32(result) == -1 {
			log.Printf("read worker window message: %v", callErr)
			break
		}
		if result == 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&message)))
		procDispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
	}
	procKillTimer.Call(window, 1)
	procDeleteObject.Call(brush)
	nativeBrush = 0
}

func createWorkerControls(parent, module uintptr) error {
	labels := []struct {
		id          int
		text        string
		x, y, width int
		height      int
	}{
		{uiTitle, "BANDWISE  /  EMPLOYEE STATUS", 32, 24, 720, 34},
		{uiConnection, "Connecting to your organization…", 32, 68, 720, 24},
		{uiDevice, "DEVICE  —     USER  —", 32, 102, 720, 22},
		{uiNetwork, "NETWORK  0.0 Mbps     APPS  0     LAST REPORT  —", 32, 130, 720, 22},
		{uiAppsHeading, "CURRENT APPS AND CONNECTION HOSTS", 32, 172, 720, 22},
		{uiApps, "Waiting for the first report…", 32, 198, 740, 164},
		{uiRulesHeading, "NETWORK RULES FOR THIS DEVICE", 32, 378, 720, 22},
		{uiRules, "Waiting for policy…", 32, 404, 740, 116},
		{uiNoticeHeading, "WHAT IS SHARED", 32, 536, 720, 22},
		{uiNotice, "Device and user names, running app names, network totals, and hostnames or IP addresses on active network connections are reported to your organization. The activity view retains hostnames for up to 30 days.\r\n\r\nBrowser history files, page paths, search terms, and full URLs are not collected. Contact your administrator with questions about your organization's monitoring notice.", 32, 562, 740, 104},
		{uiFooter, "Close this window to keep Bandwise in the tray. Reopen it from the Bandwise tray menu.", 32, 690, 740, 28},
	}
	className, err := windows.UTF16PtrFromString("STATIC")
	if err != nil {
		return err
	}
	for _, label := range labels {
		text, err := windows.UTF16PtrFromString(label.text)
		if err != nil {
			return fmt.Errorf("prepare worker window text: %w", err)
		}
		control, _, callErr := procCreateWindowEx.Call(
			0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(text)),
			wsChild|wsVisible|ssLeft, uintptr(label.x), uintptr(label.y), uintptr(label.width), uintptr(label.height),
			parent, uintptr(label.id+1), module, 0,
		)
		if control == 0 {
			return nativeCallFailure(fmt.Sprintf("create worker window control %d", label.id), callErr)
		}
		nativeControls[label.id] = control
	}
	return nil
}

func workerWindowProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch uint32(message) {
	case wmCTLCOLORSTATIC:
		procSetBackgroundMode.Call(wParam, transparent)
		color := rgb(236, 232, 224)
		switch lParam {
		case nativeControls[uiTitle], nativeControls[uiAppsHeading], nativeControls[uiRulesHeading], nativeControls[uiNoticeHeading]:
			color = rgb(255, 145, 44)
		case nativeControls[uiConnection]:
			if runtimeSnapshot().Connected {
				color = rgb(82, 214, 160)
			} else {
				color = rgb(255, 181, 92)
			}
		case nativeControls[uiFooter]:
			color = rgb(157, 148, 137)
		}
		procSetTextColor.Call(wParam, color)
		return nativeBrush
	case wmTimer:
		refreshWorkerWindow()
		return 0
	case wmClose:
		procShowWindow.Call(hwnd, swHide)
		return 0
	case wmAppClose:
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	default:
		result, _, _ := procDefWindowProc.Call(hwnd, message, wParam, lParam)
		return result
	}
}

func refreshWorkerWindow() {
	s := runtimeSnapshot()
	connection := "Waiting for the first report to reach the server"
	lastReport := "—"
	if s.Connected {
		connection = "CONNECTED  ·  Reporting to your organization"
	}
	if !s.LastContact.IsZero() {
		lastReport = s.LastContact.Local().Format("3:04 PM")
	}
	setWorkerControlText(uiConnection, connection)
	setWorkerControlText(uiDevice, fmt.Sprintf("DEVICE  %s     ·     USER  %s", displayOrDash(s.Hostname), displayOrDash(s.Username)))
	setWorkerControlText(uiNetwork, fmt.Sprintf("NETWORK  %.1f Mbps     ·     APPS WITH CONNECTIONS  %d     ·     LAST REPORT  %s", s.TotalMbps, s.ProcessCount, lastReport))
	setWorkerControlText(uiApps, workerProcessLines(s))
	setWorkerControlText(uiRules, workerRuleLines(s))
}

func workerProcessLines(s workerRuntime) string {
	if len(s.Processes) == 0 {
		return "No active network app details in the latest report."
	}
	var lines []string
	limit := len(s.Processes)
	if limit > 5 {
		limit = 5
	}
	for _, process := range s.Processes[:limit] {
		lines = append(lines, fmt.Sprintf("%s  ·  %.1f Mbps", displayOrDash(process.Name), process.Mbps))
		hosts := "No hostnames or addresses included"
		if len(process.Hosts) != 0 {
			hosts = "Hosts: " + strings.Join(process.Hosts, ", ")
		}
		lines = append(lines, "    "+hosts)
	}
	if len(s.Processes) > limit {
		lines = append(lines, fmt.Sprintf("…and %d more apps in the report", len(s.Processes)-limit))
	}
	return strings.Join(lines, "\r\n")
}

func workerRuleLines(s workerRuntime) string {
	var lines []string
	for _, rule := range s.Rules {
		if !rule.AppliesTo(s.DeviceID) {
			continue
		}
		state := "ON"
		if !rule.Enabled {
			state = "OFF"
		}
		app := "all apps"
		if rule.ProcessName != "" {
			app = rule.ProcessName
		}
		limit := ""
		if rule.Action != "block" {
			limit = fmt.Sprintf(" · %.1f Mbps", rule.LimitMbps)
		}
		days := "every day"
		if len(rule.Days) > 0 {
			names := []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
			var selected []string
			for _, day := range rule.Days {
				if day >= 0 && day < len(names) {
					selected = append(selected, names[day])
				}
			}
			if len(selected) > 0 {
				days = strings.Join(selected, ", ")
			}
		}
		lines = append(lines, fmt.Sprintf("%s  ·  %s  ·  %s %s%s  ·  %s  ·  %s–%s  ·  %s",
			state, displayOrDash(rule.Name), rule.Action, rule.Category, limit, app, rule.From, rule.To, days))
	}
	if len(lines) == 0 {
		return "No network rules are currently configured for this device."
	}
	if len(lines) > 4 {
		lines = append(lines[:4], fmt.Sprintf("…and %d more rules", len(lines)-4))
	}
	return strings.Join(lines, "\r\n")
}

func setWorkerControlText(id int, text string) {
	handle := nativeControls[id]
	if handle == 0 {
		return
	}
	text = strings.ReplaceAll(text, "\x00", "�")
	value, err := windows.UTF16PtrFromString(text)
	if err != nil {
		log.Printf("prepare worker status text: %v", err)
		return
	}
	if result, _, callErr := procSetWindowText.Call(handle, uintptr(unsafe.Pointer(value))); result == 0 {
		log.Printf("%v", nativeCallFailure("update worker status text", callErr))
	}
}

func nativeCallFailure(operation string, err error) error {
	if err == nil || err == windows.ERROR_SUCCESS {
		return fmt.Errorf("%s failed", operation)
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func displayOrDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "—"
	}
	return value
}

func rgb(r, g, b uintptr) uintptr {
	return r | g<<8 | b<<16
}
