// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

// Troubleshooting (D261). The tools are the operating system's own, run
// inside the routing instance the admin names; what they write is shown
// as it is. Everything asked is checked here before a tool sees it.

// diagState is what troubleshooting keeps between requests: the note on
// the one capture file, and who may run now.
type diagState struct {
	mu      sync.Mutex
	capture *control.DiagCaptureNote
	// capturing is held for as long as a capture runs: one at a time.
	capturing sync.Mutex
	// running bounds the tools that run at once.
	running chan struct{}
}

var diag = &diagState{running: make(chan struct{}, 4)}

// captureFilter is what a capture filter may be written with: the words,
// numbers, addresses and signs of a tcpdump expression.
var captureFilter = regexp.MustCompile(`^[A-Za-z0-9 .:/()\[\]!=<>&|*+-]{0,200}$`)

// diagNames resolves what the admin names to what the system has.
type diagNames struct {
	c      *config.Config
	e      *Engine
	device map[string]string // label to device
	label  map[string]string // device to label
}

func (e *Engine) diagNames(c *config.Config, st *localstate.State) *diagNames {
	n := &diagNames{c: c, e: e, device: map[string]string{}, label: map[string]string{}}
	add := func(label, device string) {
		if label != "" && device != "" {
			n.device[label], n.label[device] = device, label
		}
	}
	for label, a := range st.Labels {
		add(label, a.Device)
	}
	for _, t := range c.TunnelInterfaces {
		add(t.Label(), e.P.TunnelDevice(t.ID))
	}
	for _, l := range c.Loopbacks {
		add(l.Label(), e.P.LoopbackDevice(l.ID))
	}
	return n
}

// errManagement: what a management interface carries is the admins' logins at
// RADIUS and TACACS+ servers, which a shared secret alone hides (D363).
var errManagement = fmt.Errorf("only a superuser can do a packet capture on a management interface, because it contains the logins of other admins")

// management reports whether a device is a management interface, or the port
// one is a VLAN of, which carries what it carries.
func (n *diagNames) management(device string) bool {
	for label, d := range n.device {
		if config.ManagementLabel(label) && (d == device || strings.HasPrefix(d, device+".")) {
			return true
		}
	}
	return false
}

// instances lists the routing instances by the names the pages use.
func (n *diagNames) instances() []string {
	out := []string{control.DiagManagement}
	for _, v := range n.c.VirtualRouters {
		out = append(out, v.Name)
	}
	var outs []string
	for _, in := range n.c.Interfaces {
		if _, ok := config.OutsideNumber(in.Label); ok {
			outs = append(outs, in.Label)
		}
	}
	sort.Strings(outs)
	return append(out, outs...)
}

// vrf gives the system's name for a routing instance; "" is the default one.
func (n *diagNames) vrf(name string) (string, error) {
	if name == control.DiagManagement {
		return "", nil
	}
	if v := n.c.VR(name); v != nil {
		if num, ok := config.VRNumber(v.Name); ok {
			return n.e.P.InstanceName(platform.Instance{Kind: platform.VPN, Number: num}), nil
		}
	}
	if num, ok := config.OutsideNumber(name); ok && n.c.Interface(name) != nil {
		return n.e.P.InstanceName(platform.Instance{Kind: platform.Outside, Number: num}), nil
	}
	if name == "" {
		return "", fmt.Errorf("select a Virtual Router, an Outside interface or %s", control.DiagManagement)
	}
	return "", fmt.Errorf("there is no Virtual Router or Outside interface %q", name)
}

// shown turns the system's name of a routing instance into the pages' one.
func (n *diagNames) shown(master string) string {
	if master == "" {
		return control.DiagManagement
	}
	for _, in := range n.instances()[1:] {
		if v, err := n.vrf(in); err == nil && v == master {
			return in
		}
	}
	return ""
}

func diagAddr(s, what string, must bool) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if s == "" && !must {
		return netip.Addr{}, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%s must be an IPv4 or IPv6 address", what)
	}
	return a, nil
}

// hostName is what a host name may be: labels of letters, digits and
// hyphens with dots between them, as DNS has them.
var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$`)

// diagTarget reads a destination: an address, or a host name, which is
// looked up here, with the gateway's own name servers (they are reached
// through Management, whatever routing instance the tool then runs in).
// The tool is only ever given the address. name is set when one was looked up.
func (e *Engine) diagTarget(ctx context.Context, s string, source netip.Addr) (addr netip.Addr, name string, err error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return netip.Addr{}, "", fmt.Errorf("the destination must be an address without an interface, or a host name")
		}
		return a, "", nil
	}
	if s == "" || len(s) > 253 || !hostName.MatchString(s) {
		return netip.Addr{}, "", fmt.Errorf("the destination must be an IPv4 or IPv6 address, or a host name")
	}
	lookup := e.DiagLookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	found, err := lookup(ctx, s)
	if err != nil || len(found) == 0 {
		return netip.Addr{}, "", fmt.Errorf("the name servers of the gateway did not find the name %s", s)
	}
	// With a source address, an address of its family; otherwise IPv4 first.
	want4 := !source.IsValid() || source.Is4()
	for _, a := range found {
		if a = a.Unmap(); a.Is4() == want4 {
			return a.WithZone(""), s, nil
		}
	}
	if source.IsValid() {
		return netip.Addr{}, "", fmt.Errorf("the name %s has no address of the same family as the source address", s)
	}
	return found[0].Unmap().WithZone(""), s, nil
}

func between(v, def, min, max int, what string) (int, error) {
	if v == 0 {
		return def, nil
	}
	if v < min || v > max {
		return 0, fmt.Errorf("%s must be %d to %d", what, min, max)
	}
	return v, nil
}

// link is one interface of the kernel's list.
type diagLink struct {
	Name     string `json:"ifname"`
	Master   string `json:"master"`
	State    string `json:"operstate"`
	MTU      int    `json:"mtu"`
	LinkType string `json:"link_type"`
	Stats    struct {
		Rx, Tx struct {
			Bytes, Packets, Errors, Dropped uint64
		}
	} `json:"stats64"`
}

func (n *diagNames) links(ctx context.Context) ([]diagLink, error) {
	text, err := n.e.P.LinkCounters(ctx)
	if err != nil {
		return nil, err
	}
	var links []diagLink
	if text != "" {
		if err := json.Unmarshal([]byte(text), &links); err != nil {
			return nil, fmt.Errorf("the interface list could not be read: %v", err)
		}
	}
	return links, nil
}

// Diag runs one troubleshooting tool. It holds none of the daemon's
// locks: a tool may take a minute.
func (e *Engine) Diag(ctx context.Context, c *config.Config, st *localstate.State, q *control.DiagRequest) (*control.Diag, []byte, error) {
	if q == nil {
		return nil, nil, fmt.Errorf("no tool was named")
	}
	n := e.diagNames(c, st)
	out := &control.Diag{}
	switch q.Tool {
	case control.DiagChoices:
		out.Instances, out.Interfaces, out.VPNs = n.instances(), []control.DiagInterface{}, []string{}
		links, err := n.links(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, l := range links {
			if label := n.label[l.Name]; label != "" && (q.Superuser || !n.management(l.Name)) {
				out.Interfaces = append(out.Interfaces, control.DiagInterface{Label: label, Device: l.Name, Instance: n.shown(l.Master)})
			}
		}
		sort.Slice(out.Interfaces, func(i, j int) bool { return out.Interfaces[i].Label < out.Interfaces[j].Label })
		for _, v := range c.VPNConnections {
			out.VPNs = append(out.VPNs, v.Name)
		}
		sort.Strings(out.VPNs)
		return out, nil, nil

	case control.DiagPing, control.DiagTraceroute, control.DiagRoute:
		vrf, err := n.vrf(q.Instance)
		if err != nil {
			return nil, nil, err
		}
		source, err := diagAddr(q.Source, "The source address", false)
		if err != nil {
			return nil, nil, err
		}
		target, name, err := e.diagTarget(ctx, q.Target, source)
		if err != nil {
			return nil, nil, err
		}
		if source.IsValid() && source.Is4() != target.Is4() {
			return nil, nil, fmt.Errorf("the source address and the destination must both be IPv4 or both IPv6")
		}
		// A name was looked up: the page says which address it gave.
		if name != "" {
			out.Resolved = name + " is " + target.String()
		}
		switch q.Tool {
		case control.DiagRoute:
			text, err := e.P.RouteGet(ctx, vrf, target, source)
			r := &control.DiagRouteAnswer{Instance: q.Instance, Destination: target.String()}
			out.Route = r
			if err != nil {
				// No route is an answer too.
				out.Output = err.Error()
				return out, nil, nil
			}
			var got []struct {
				Type    string `json:"type"`
				Gateway string `json:"gateway"`
				Dev     string `json:"dev"`
				Src     string `json:"prefsrc"`
			}
			if err := json.Unmarshal([]byte(text), &got); err != nil || len(got) == 0 {
				return nil, nil, fmt.Errorf("the kernel's answer could not be read")
			}
			r.Type, r.Gateway, r.Device, r.Source = got[0].Type, got[0].Gateway, got[0].Dev, got[0].Src
			r.Label = n.label[r.Device]
			return out, nil, nil
		case control.DiagPing:
			count, err := between(q.Count, 5, 1, control.DiagMaxCount, "The count")
			if err != nil {
				return nil, nil, err
			}
			size, err := between(q.Size, 56, 1, control.DiagMaxSize, "The size")
			if err != nil {
				return nil, nil, err
			}
			free, err := diag.enter()
			if err != nil {
				return nil, nil, err
			}
			defer free()
			ctx, cancel := context.WithTimeout(ctx, time.Duration(count*3+10)*time.Second)
			defer cancel()
			out.Command, out.Output, err = e.P.Ping(ctx, vrf, target, source, count, size, q.NoFragment)
			return out, nil, err
		default:
			free, err := diag.enter()
			if err != nil {
				return nil, nil, err
			}
			defer free()
			ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
			defer cancel()
			out.Command, out.Output, err = e.P.Traceroute(ctx, vrf, target, source, q.ICMP)
			return out, nil, err
		}

	case control.DiagNeighbors:
		out.Neighbors = []control.DiagNeighbor{}
		text, err := e.P.NeighborTable(ctx)
		if err != nil {
			return nil, nil, err
		}
		var got []struct {
			Dst    string   `json:"dst"`
			Dev    string   `json:"dev"`
			LLAddr string   `json:"lladdr"`
			State  []string `json:"state"`
		}
		if text != "" {
			if err := json.Unmarshal([]byte(text), &got); err != nil {
				return nil, nil, fmt.Errorf("the neighbor table could not be read: %v", err)
			}
		}
		master := map[string]string{}
		if links, err := n.links(ctx); err == nil {
			for _, l := range links {
				master[l.Name] = l.Master
			}
		}
		for _, g := range got {
			a, err := netip.ParseAddr(g.Dst)
			if err != nil {
				continue
			}
			out.Neighbors = append(out.Neighbors, control.DiagNeighbor{Address: a.String(), IPv6: a.Is6(), MAC: g.LLAddr, State: strings.ToLower(strings.Join(g.State, ", ")),
				Device: g.Dev, Label: n.label[g.Dev], Instance: n.shown(master[g.Dev])})
		}
		sort.SliceStable(out.Neighbors, func(i, j int) bool {
			a, b := out.Neighbors[i], out.Neighbors[j]
			if a.Device != b.Device {
				return a.Device < b.Device
			}
			x, _ := netip.ParseAddr(a.Address)
			y, _ := netip.ParseAddr(b.Address)
			return x.Less(y)
		})
		return out, nil, nil

	case control.DiagCounters:
		out.Counters = []control.DiagCounter{}
		links, err := n.links(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, l := range links {
			label := n.label[l.Name]
			// The interfaces the product knows by a label; the system's
			// own (the local loopback, the routing instances) are left out.
			if label == "" {
				continue
			}
			out.Counters = append(out.Counters, control.DiagCounter{Device: l.Name, Label: label, Instance: n.shown(l.Master), State: l.State, MTU: l.MTU,
				RxPackets: l.Stats.Rx.Packets, RxBytes: l.Stats.Rx.Bytes, RxErrors: l.Stats.Rx.Errors, RxDropped: l.Stats.Rx.Dropped,
				TxPackets: l.Stats.Tx.Packets, TxBytes: l.Stats.Tx.Bytes, TxErrors: l.Stats.Tx.Errors, TxDropped: l.Stats.Tx.Dropped})
		}
		sort.Slice(out.Counters, func(i, j int) bool { return out.Counters[i].Label < out.Counters[j].Label })
		return out, nil, nil

	case control.DiagAuditLog, control.DiagSystemLog:
		lines, err := between(q.Lines, 200, 1, control.DiagMaxLines, "The number of lines")
		if err != nil {
			return nil, nil, err
		}
		if len(q.Contains) > 100 {
			return nil, nil, fmt.Errorf("the search text is too long")
		}
		units := []string{"roswell-vgwd.service"}
		if q.Tool == control.DiagSystemLog {
			units = append(units, "roswell-watchdog.service", "frr.service", "keepalived.service",
				// The watchdog's unit before D341, for the lines of before an upgrade.
				"roswell-watch.service")
		}
		text, err := e.P.Journal(ctx, units, control.DiagMaxLines*5)
		if err != nil {
			return nil, nil, err
		}
		want := strings.ToLower(q.Contains)
		var keep []string
		for _, ln := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
			at, what, isAudit := auditOf(ln)
			switch {
			case ln == "":
				continue
			case q.Tool == control.DiagAuditLog && !isAudit:
				continue
			case q.Tool == control.DiagAuditLog:
				ln = at + "  " + what
			case isAudit:
				continue
			}
			if want == "" || strings.Contains(strings.ToLower(ln), want) {
				keep = append(keep, ln)
			}
		}
		if len(keep) > lines {
			keep = keep[len(keep)-lines:]
		}
		out.Command = "the audit record"
		if q.Tool == control.DiagSystemLog {
			out.Command = "the log of " + strings.Join(units, ", ")
		}
		out.Output = strings.Join(keep, "\n")
		return out, nil, nil

	case control.DiagIKELog:
		if q.VPN == "" && q.Interface != "" {
			// The whole log of an Outside interface's IKE daemon (D319).
			num, ok := config.OutsideNumber(q.Interface)
			if !ok {
				return nil, nil, fmt.Errorf("%q is not an Outside interface", q.Interface)
			}
			q.VPN, q.All = "", true
			return e.ikeLog(ctx, out, q, num, q.Interface, "")
		}
		var vpn *config.VPNConnection
		for i := range c.VPNConnections {
			if c.VPNConnections[i].Name == q.VPN {
				vpn = &c.VPNConnections[i]
			}
		}
		if vpn == nil {
			return nil, nil, fmt.Errorf("there is no VPN Connection %q", q.VPN)
		}
		num, ok := config.OutsideNumber(vpn.OutsideInterface)
		if !ok {
			return nil, nil, fmt.Errorf("VPN Connection %s has no Outside interface on this gateway", vpn.Name)
		}
		return e.ikeLog(ctx, out, q, num, vpn.OutsideInterface, vpn.Name)

	case control.DiagCapture:
		device := n.device[q.Interface]
		if device == "" {
			return nil, nil, fmt.Errorf("there is no interface %q on this gateway", q.Interface)
		}
		mgmt := n.management(device)
		if mgmt && !q.Superuser {
			return nil, nil, errManagement
		}
		filter := strings.TrimSpace(q.Filter)
		if !captureFilter.MatchString(filter) {
			return nil, nil, fmt.Errorf("the filter can have only letters, numbers, spaces and . : / ( ) [ ] ! = < > & | * + - (up to 200 characters)")
		}
		packets, err := between(q.Packets, 100, 1, control.DiagMaxPackets, "The number of packets")
		if err != nil {
			return nil, nil, err
		}
		seconds, err := between(q.Seconds, 10, 1, control.DiagMaxSeconds, "The time")
		if err != nil {
			return nil, nil, err
		}
		if !diag.capturing.TryLock() {
			return nil, nil, fmt.Errorf("a packet capture is running. Wait until it stops")
		}
		defer diag.capturing.Unlock()
		ctx, cancel := context.WithTimeout(ctx, time.Duration(seconds+20)*time.Second)
		defer cancel()
		said, err := e.P.Capture(ctx, device, filter, packets, seconds)
		if err != nil {
			return nil, nil, err
		}
		note := &control.DiagCaptureNote{Interface: q.Interface, Device: device, Filter: filter, When: time.Now().Format(time.RFC3339), Said: captureSaid(said), Management: mgmt}
		diag.mu.Lock()
		diag.capture = note
		diag.mu.Unlock()
		fallthrough

	case control.DiagCaptureLast, control.DiagCaptureFile:
		diag.mu.Lock()
		note := diag.capture
		diag.mu.Unlock()
		if note == nil {
			if q.Tool == control.DiagCaptureFile {
				return nil, nil, fmt.Errorf("there is no packet capture")
			}
			return out, nil, nil
		}
		if note.Management && !q.Superuser {
			if q.Tool == control.DiagCaptureLast {
				return out, nil, nil
			}
			return nil, nil, errManagement
		}
		data, err := e.P.CaptureData()
		if err != nil {
			return nil, nil, fmt.Errorf("the packet capture does not exist now")
		}
		got := *note
		got.Bytes = len(data)
		out.Capture = &got
		if q.Tool == control.DiagCaptureFile {
			return out, data, nil
		}
		// One more than is shown, to know whether there are more.
		text, err := e.P.CaptureText(ctx, control.DiagTextShown+1)
		if err != nil {
			return nil, nil, err
		}
		lines := strings.Split(text, "\n")
		if text == "" {
			lines = nil
		}
		if len(lines) > control.DiagTextShown {
			lines, got.More = lines[:control.DiagTextShown], true
		}
		got.Text = strings.Join(lines, "\n")
		return out, nil, nil

	case control.DiagCaptureDelete:
		if !diag.capturing.TryLock() {
			return nil, nil, fmt.Errorf("a packet capture is running. Wait until it stops")
		}
		defer diag.capturing.Unlock()
		diag.mu.Lock()
		if diag.capture != nil && diag.capture.Management && !q.Superuser {
			diag.mu.Unlock()
			return nil, nil, errManagement
		}
		diag.capture = nil
		diag.mu.Unlock()
		return out, nil, e.P.CaptureDelete()
	}
	return nil, nil, fmt.Errorf("there is no troubleshooting tool %q", q.Tool)
}

// ikeMark is how the IKE daemon marks a line: <name|number> once it knows
// which VPN Connection an exchange belongs to, <number> before that.
var ikeMark = regexp.MustCompile(`\] <(?:([^|>]+)\|)?(\d+)> `)

// ikeLinesOf keeps the lines of one VPN Connection: those the daemon
// marked with its name, and those of the same exchange (the same number)
// written before the daemon knew the name.
func ikeLinesOf(lines []string, name string) []string {
	marks := make([][]string, len(lines))
	mine := map[string]bool{}
	for i, ln := range lines {
		if m := ikeMark.FindStringSubmatch(ln); m != nil {
			marks[i] = m
			if m[1] == name {
				mine[m[2]] = true
			}
		}
	}
	var keep []string
	for i, ln := range lines {
		if m := marks[i]; m != nil && (m[1] == name || (m[1] == "" && mine[m[2]])) {
			keep = append(keep, ln)
		}
	}
	return keep
}

// DropCapture removes a capture file left by an earlier run of the daemon.
func (e *Engine) DropCapture() { _ = e.P.CaptureDelete() }

// enter lets a tool run when fewer than the limit do.
func (d *diagState) enter() (func(), error) {
	select {
	case d.running <- struct{}{}:
		return func() { <-d.running }, nil
	default:
		return nil, fmt.Errorf("too many troubleshooting tools are running. Wait until one stops")
	}
}

// captureSaid keeps the counts tcpdump reports at its end.
func captureSaid(text string) string {
	var keep []string
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.Contains(ln, "packets captured") || strings.Contains(ln, "received by filter") || strings.Contains(ln, "dropped by kernel") {
			keep = append(keep, ln)
		}
	}
	return strings.Join(keep, ", ")
}

// ikeLog is the IKE log tool: the lines of one VPN Connection (vpn), or the
// whole log of the IKE daemon of an Outside interface (q.All).
func (e *Engine) ikeLog(ctx context.Context, out *control.Diag, q *control.DiagRequest, num int, outside, vpn string) (*control.Diag, []byte, error) {
	lines, err := between(q.Lines, 200, 1, control.DiagMaxLines, "The number of lines")
	if err != nil {
		return nil, nil, err
	}
	if len(q.Contains) > 100 {
		return nil, nil, fmt.Errorf("the search text is too long")
	}
	// With a text to look for, more of the log is read, so that the
	// lines asked for are lines that have it.
	read := lines
	if q.Contains != "" || !q.All {
		read = control.DiagMaxLines * 5
	}
	text, err := e.P.IKELog(ctx, platform.Instance{Kind: platform.Outside, Number: num}, read)
	if err != nil {
		return nil, nil, err
	}
	all := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if !q.All {
		all = ikeLinesOf(all, vpn)
	}
	var keep []string
	want := strings.ToLower(q.Contains)
	for _, ln := range all {
		if ln != "" && (want == "" || strings.Contains(strings.ToLower(ln), want)) {
			keep = append(keep, ln)
		}
	}
	if len(keep) > lines {
		keep = keep[len(keep)-lines:]
	}
	out.Command = "the IKE daemon of " + outside
	if !q.All {
		out.Command = "VPN Connection " + vpn + ", from the IKE daemon of " + outside
	}
	out.Output = strings.Join(keep, "\n")
	return out, nil, nil
}

// auditOf reads a line of the system journal ("<time> <host> <name>[pid]:
// <message>") as one of the audit record (D319): written by vgwd itself
// ("vgwd: audit: ") or by its API server ("vgwd: vgw-api: audit: "), and
// by nothing else. It returns the time and what follows "audit: ".
func auditOf(ln string) (at, what string, ok bool) {
	at, rest, found := strings.Cut(ln, " ")
	if !found {
		return "", "", false
	}
	_, msg, found := strings.Cut(rest, "]: ")
	if !found {
		return "", "", false
	}
	for _, p := range []string{"vgwd: audit: ", "vgwd: vgw-api: audit: "} {
		if what, ok := strings.CutPrefix(msg, p); ok {
			return at, what, true
		}
	}
	return "", "", false
}
