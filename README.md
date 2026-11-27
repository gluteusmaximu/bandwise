# Bandwise

Go bandwidth monitor: `server` (admin website + API) and `agent` (Windows .exe).

## Run the server
    export ADMIN_PASSWORD='choose-a-long-one' AGENT_TOKEN='random-secret'
    go mod tidy
    go run ./server              # open http://localhost:8080  (user: admin)

## Build the agent .exe (from any OS)
    GOOS=windows GOARCH=amd64 go build -ldflags "-s -w -H=windowsgui" -o bandwise-agent.exe ./agent

The Windows agent opens a native device-status window when launched, then continues running in the notification area (system tray). The window shows the reporting connection, this device's current network summary, observed apps/hosts, and rules scoped to this device. Closing the window hides it to the tray; reopen it from the tray menu.

## Run on a managed Windows PC
    setx /M SERVER_URL "https://monitor.yourcompany.com"
    setx /M AGENT_TOKEN "random-secret"
Run `bandwise-agent.exe` from an elevated interactive user session. Network enforcement needs administrator rights, and the tray interface must run in that user's session; do not install this tray build as a Windows service. To start it at sign-in, create a Task Scheduler task configured for the user's interactive sign-in, with **Run with highest privileges** enabled.

The admin activity view stores observed network hostnames, process names, device, and user—not browser-history files, page paths, search terms, or full URLs. Current reports may include remote IP addresses when a hostname is unavailable; the activity log stores hostnames only. Host activity is deduplicated and retained for at most 30 days. Tell employees what is collected and why before deploying the agent.

Rules can be scoped to devices, a category, an optional exact process name, weekdays, and a time window (including overnight windows).

## Build the server for Linux
    GOOS=linux GOARCH=amd64 go build -o bandwise-server ./server
