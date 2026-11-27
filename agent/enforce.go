package main

import (
	"log"
	"strings"
	"time"

	"bandwise/common"
)

type want struct {
	kind string
	mbps float64
	path string
}

var applied = map[string]want{} // "kind:process" -> what is currently enforced

// enforce works from every process seen so far (not only the live ones), so a
// blocked app does not get unblocked just because it stopped connecting.
func enforce(pol common.Policy, deviceID string) {
	now := time.Now()
	wanted := map[string]want{}
	for name, path := range known {
		cat, bySite := common.CategoryFor(common.Proc{Name: name}, pol.Categories)
		if bySite || path == "" {
			continue
		}
		for _, r := range pol.Rules {
			if !r.Enabled || !r.AppliesTo(deviceID) || r.Category != cat || !r.AppliesAt(name, now) {
				continue
			}
			switch r.Action {
			case "block":
				wanted["block:"+name] = want{"block", 0, path}
				delete(wanted, "throttle:"+name)
			case "throttle":
				if _, blocked := wanted["block:"+name]; !blocked {
					wanted["throttle:"+name] = want{"throttle", r.LimitMbps, path}
				}
			}
		}
	}
	for k, w := range wanted {
		if applied[k] == w {
			continue
		}
		name := strings.SplitN(k, ":", 2)[1]
		if err := osApply(w.kind, name, w.path, w.mbps); err != nil {
			log.Println("enforce failed:", k, err)
			continue
		}
		applied[k] = w
	}
	for k := range applied {
		if _, ok := wanted[k]; !ok {
			p := strings.SplitN(k, ":", 2)
			if osClear(p[0], p[1]) == nil {
				delete(applied, k)
			}
		}
	}
}
