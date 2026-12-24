// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/alerts"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/plain"
)

// "vgw alerts status|test" (D375).

// alertsText is the alerts this gateway sent, the newest first.
func alertsText(recs []alerts.Record, loc *time.Location) string {
	if len(recs) == 0 {
		return "This gateway sent no alert yet.\n"
	}
	var b strings.Builder
	b.WriteString("Alerts that this gateway sent, the newest first:\n")
	for _, r := range recs {
		var res []string
		for _, x := range r.Results {
			switch {
			case x.Error == "":
				res = append(res, x.Channel+" sent")
			case x.Channel == "":
				res = append(res, "not sent: "+x.Error)
			default:
				res = append(res, x.Channel+" failed after "+strconv.Itoa(x.Tries)+" tries: "+x.Error)
			}
		}
		if len(res) == 0 {
			res = []string{"being sent"}
		}
		fmt.Fprintf(&b, "  %s  %s %s %s: %s\n", r.Time.In(loc).Format("2006-01-02 15:04"), r.Event, r.Object, r.State, strings.Join(res, "; "))
		fmt.Fprintf(&b, "                    %s\n", r.Text)
	}
	return plain.Text(b.String())
}

// testResultsText is what each way did with a test alert.
func testResultsText(res []alerts.Result) string {
	var b strings.Builder
	for _, r := range res {
		name := r.Channel
		if name == "" {
			name = "alerts"
		}
		if r.Error != "" {
			fmt.Fprintf(&b, "%-8s not sent: %s\n", name+":", r.Error)
		} else {
			fmt.Fprintf(&b, "%-8s sent\n", name+":")
		}
	}
	return plain.Text(b.String())
}

// alertsCmd answers "vgw alerts status" and "vgw alerts test".
func alertsCmd(sub string) int {
	resp, rc := call(control.Request{Op: control.OpAlerts, Sub: sub}, 2*time.Minute)
	if resp == nil {
		return rc
	}
	switch sub {
	case "status":
		if resp.Error != "" {
			return finish(resp, "")
		}
		var recs []alerts.Record
		if err := json.Unmarshal([]byte(resp.Text), &recs); err != nil {
			fmt.Fprintln(os.Stderr, "vgw:", err)
			return 1
		}
		fmt.Print(alertsText(recs, time.Local))
		return 0
	}
	var res []alerts.Result
	if json.Unmarshal([]byte(resp.Text), &res) == nil && len(res) > 0 {
		fmt.Print(testResultsText(res))
		if resp.OK {
			return 0
		}
		return 1
	}
	return finish(resp, "The gateway sent the test alert.")
}
