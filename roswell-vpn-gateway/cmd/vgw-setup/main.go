// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// vgw-setup is the setup wizard (D305, SPEC §3.1): it introduces the
// Roswell VPN Gateway, asks for the few settings only the admin knows,
// says what it does by itself, does it through the steps vgw-init runs
// (internal/initflow), and leads the admin to the web interface. Installed
// from the ISO it runs on the first console at every boot until the
// gateway is converted (--console); the piped install command starts it in
// its terminal, where the management port is kept as Debian has it (D8).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"roswell-vpn-gateway/internal/complete"
	"roswell-vpn-gateway/internal/confirm"
	"roswell-vpn-gateway/internal/initflow"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/preflight"
	"roswell-vpn-gateway/internal/setup"
	"roswell-vpn-gateway/internal/sshkey"
	"roswell-vpn-gateway/internal/tui"
)

var version = "dev"

// The screens, in order. Welcome has no number.
const (
	sWelcome = iota
	sCheck
	sPort
	sAddress
	sName
	sTime
	sAdmin
	sSummary
	sApply
	sReady
	sDone
)

const steps = 9

// Results of a screen.
const (
	goNext  = "next"
	goBack  = "back"
	goLeave = "leave"
	goOff   = "off"
	// goDone: setup was finished on another console.
	goDone = "done"
)

type wizard struct {
	ctx       context.Context
	t         *tui.Terminal
	lx        *platform.Linux
	onConsole bool
	holder    string
	a         setup.Answers

	report  *preflight.Report
	carrier map[string]bool
	// keep: the management port is set up already and is kept (not on
	// the console: the admin is connected through it).
	keep bool

	// console is the terminal this wizard runs on, as "tty1", "ttyS0" or
	// "pts/0"; release frees the lock of setup when this one has it (D308).
	console string
	release func()

	password string
	keys     []sshkey.Key // of admin, for SSH; none when it was left empty
	zones    []string
	clockAt  time.Time // the time typed, when it was changed
	setClock bool
	noCable  string // the port warned of, so that Next again goes on

	conv     *initflow.Conversion
	synced   bool
	answered int // the default gateway: 0 not asked, 1 answers, -1 does not
	failed   error
	bye      string
}

func main() {
	console := flag.Bool("console", false, "run on the first console at boot, as the setup service does")
	showVersion := flag.Bool("version", false, "print the version")
	complete.Flags(flag.CommandLine) // the shell's completion (D337)
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	lx := platform.NewLinux()
	if !lx.IsRoot() {
		fmt.Fprintln(os.Stderr, "vgw-setup must run as root.")
		os.Exit(1)
	}
	// Set up already: converted to the end and confirmed. A conversion
	// that failed half way is set up again (D306).
	if _, err := localstate.Load(lx.StateDir); err == nil {
		_, pending, _ := confirm.Pending(lx.StateDir)
		switch {
		case pending && lx.EnabledAtBoot():
			fmt.Println("The setup of this gateway is not confirmed yet. To confirm it, log in to the web interface or run vgw-init confirm.")
			return
		case !pending && lx.EnabledAtBoot():
			fmt.Println("This gateway is set up already. Use the web interface to change its settings.")
			return
		}
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw-setup must run in a terminal:", err)
		os.Exit(1)
	}
	t, err := tui.Open(tty)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw-setup:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	go func() {
		<-ctx.Done()
		t.Close()
		// Stopped or hung up after setup was finished, here or on
		// another console, is not a failure (D355: the wizard on the
		// serial console, finishing as setup ended on the screen, was
		// left as a failed unit).
		if initflow.Done(lx) {
			os.Exit(0)
		}
		os.Exit(1)
	}()
	w := &wizard{ctx: ctx, t: t, lx: lx, onConsole: *console}
	w.a, _ = setup.Load(lx.StateDir)
	// The console's own name, from standard input or output: /dev/tty
	// names whichever terminal the process has, not which one it is.
	for fd := 0; fd <= 2; fd++ {
		name, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		if err == nil && strings.HasPrefix(name, "/dev/") && name != "/dev/tty" && name != "/dev/null" {
			w.console = strings.TrimPrefix(name, "/dev/")
			break
		}
	}
	w.run()
	if w.release != nil {
		w.release()
	}
	t.Close()
	if w.bye != "" {
		fmt.Fprint(tty, w.bye+"\n")
	}
}

func (w *wizard) run() {
	screen := sWelcome
	for screen != sDone {
		var r string
		switch screen {
		case sWelcome:
			r = w.welcome()
		case sCheck:
			r = w.check()
		case sPort:
			r = w.port()
		case sAddress:
			r = w.address()
		case sName:
			r = w.name()
		case sTime:
			r = w.clock()
		case sAdmin:
			r = w.admin()
		case sSummary:
			r = w.summary()
		case sApply:
			r = w.apply()
		case sReady:
			r = w.ready()
		}
		switch r {
		case goNext:
			screen++
		case goBack:
			if screen > sWelcome {
				screen--
			}
			if screen == sApply {
				screen = sSummary
			}
		case goOff:
			w.t.Close()
			_ = w.lx.PowerOff(w.ctx)
			os.Exit(0)
		case goDone:
			w.bye = "Setup was completed on " + where(w.holder) + ". Use the web browser to manage the gateway."
			return
		case goLeave:
			if w.onConsole {
				w.bye = "You left setup. Setup starts again at the next boot.\n" +
					"To set up the gateway now, log in as admin and run this command: sudo vgw-setup"
			} else {
				w.bye = "You left setup. Nothing was changed. When you are ready, run vgw-setup again."
			}
			return
		}
	}
}

// show draws the form until an action is accepted. handle checks an
// action and returns false to stay on the screen; tick is called once a
// second when it is set, and ends the screen with "" when it returns true.
func (w *wizard) show(f *tui.Form, handle func(string) bool, tick func() bool) string {
	for {
		wd, h := w.t.Size()
		w.t.Draw(f.Render(wd, h))
		k, ok := <-w.t.Keys()
		if !ok {
			return goLeave
		}
		for k.Kind == tui.KeyTick && tick == nil {
			if k, ok = <-w.t.Keys(); !ok {
				return goLeave
			}
		}
		if k.Kind == tui.KeyTick {
			if tick() {
				return ""
			}
			continue
		}
		act := f.Key(k)
		if act == "" {
			continue
		}
		if handle == nil || handle(act) {
			return act
		}
	}
}

// busy draws a form with a message while work is done.
func (w *wizard) busy(f *tui.Form, msg string) {
	f.Message, f.Alert = msg, false
	wd, h := w.t.Size()
	w.t.Draw(f.Render(wd, h))
}

func stepOf(n int) string { return fmt.Sprintf("Step %d of %d", n, steps) }

func para(text string) *tui.Para           { return &tui.Para{Text: text} }
func bold(text string) *tui.Para           { return &tui.Para{Text: text, Style: tui.Bold} }
func blank() *tui.Para                     { return &tui.Para{} }
func buttons(names ...string) *tui.Buttons { return &tui.Buttons{Names: names, Sel: len(names) - 1} }

// nav maps the usual buttons and Esc to the screen's results.
func nav(act string) string {
	switch act {
	case "Back", tui.Esc:
		return goBack
	case "Leave setup":
		return goLeave
	case "Power off":
		return goOff
	}
	return goNext
}

// serial reports whether the wizard runs on a serial console, where only
// plain ASCII is sure to show (D308): the picture is left out there.
func serial(console string) bool {
	return strings.HasPrefix(console, "hvc") ||
		(strings.HasPrefix(console, "tty") && len(console) > 3 && (console[3] < '0' || console[3] > '9'))
}

func (w *wizard) welcome() string {
	f := &tui.Form{Title: "Welcome", Step: "version " + version, Widgets: []tui.Widget{
		&tui.Picture{Art: ufoArt, Hide: tui.Hide{Hidden: serial(w.console)}},
		blank(),
		bold("Welcome to the Roswell VPN Gateway."),
		blank(),
		para("This machine will become a site-to-site VPN gateway. The gateway connects your networks to other sites " +
			"through encrypted IPsec tunnels. It keeps each network in a separate Virtual Router. It routes with BGP " +
			"and OSPF. Two gateways can make a cluster and share their configuration. You use a web browser to " +
			"manage the gateway."),
		blank(),
		para("Setup takes a few minutes. It asks only for the data that it cannot find: how to reach this gateway " +
			"on your network, the name of the gateway, the time, and the password of the administrator. Then setup " +
			"does all other tasks automatically and shows you what it did."),
		blank(),
		bold("Setup changes nothing before you select Apply."),
		blank(),
	}}
	// On a console where nobody can log in yet (an install from the ISO:
	// root is locked and admin is made by setup, D311), leaving would leave
	// nothing to do: the choice is to start or to switch off.
	trapped := w.onConsole && !w.lx.HasLogin(setup.LoginAdmin)
	if trapped {
		f.Widgets = append(f.Widgets, buttons("Power off", "Start"))
		f.Footer = "Left/Right: select a button   Enter: push it"
	} else {
		f.Widgets = append(f.Widgets, buttons("Leave setup", "Start"))
		f.Footer = "Left/Right: select a button   Enter: push it   Esc: leave setup"
	}
	for {
		// Setup finished on another console ends this one.
		act := w.show(f, nil, func() bool { return initflow.Done(w.lx) })
		if act == "" {
			return goDone
		}
		if act == "Power off" {
			return goOff
		}
		if act != "Start" {
			if trapped {
				continue
			}
			return goLeave
		}
		if w.release != nil {
			return goNext
		}
		release, holder, err := w.lx.SetupLock(w.console)
		switch {
		case err != nil:
			f.Message, f.Alert = "Setup cannot start: "+err.Error(), true
		case release != nil:
			w.release = release
			return goNext
		default:
			w.holder = holder
			if r := w.waiting(); r != "" {
				return r
			}
		}
	}
}

// where says which console holds setup, in words.
func where(console string) string {
	switch {
	case console == "":
		return "another console"
	case strings.HasPrefix(console, "tty") && len(console) > 3 && console[3] >= '0' && console[3] <= '9':
		return "the screen (" + console + ")"
	case strings.HasPrefix(console, "pts/"):
		return "an SSH session or a terminal program (" + console + ")"
	case strings.HasPrefix(console, "tty") || strings.HasPrefix(console, "hvc"):
		return "the serial console (" + console + ")"
	}
	return console
}

// waiting is shown while setup runs on another console. It returns goDone
// when that one finished, goLeave when the admin leaves, and "" when the
// other let setup go, to start here.
func (w *wizard) waiting() string {
	f := &tui.Form{Title: "Setup is in use", Widgets: []tui.Widget{
		bold("Setup runs on " + where(w.holder) + " now."),
		blank(),
		para("Only one console at a time can set up the gateway. This screen waits. When setup is complete on " +
			"the other console, this screen closes. If the admin there leaves setup, you can start setup here."),
		blank(), buttons("Leave setup"),
	}, Footer: "Enter: leave setup"}
	result := ""
	w.show(f, nil, func() bool {
		if initflow.Done(w.lx) {
			result = goDone
			return true
		}
		if release, _, err := w.lx.SetupLock(w.console); err == nil && release != nil {
			release()
			result = "free"
			return true
		}
		return false
	})
	switch result {
	case goDone:
		return goDone
	case "free":
		return ""
	}
	return goLeave
}

func (w *wizard) check() string {
	f := &tui.Form{Title: "Examine this machine", Step: stepOf(1)}
	w.busy(f, "Setup examines this machine. Please wait.")
	rep, err := preflight.Run(w.ctx, w.lx, w.lx)
	if err != nil {
		f.Widgets = []tui.Widget{bold("Setup cannot examine this machine: " + err.Error()), blank(), buttons("Power off", "Leave setup")}
		return nav(w.show(f, nil, nil))
	}
	w.report = rep
	f.Message = ""
	// Off the console, the management port is the one the admin came in
	// through, and is kept (D8).
	w.keep = !w.onConsole && rep.Management != nil
	if w.keep {
		w.a.Port = rep.Management.Name
	}
	ok := rep.MachineOK()
	if !w.onConsole {
		ok = rep.OK()
	}
	f.Widgets = append(f.Widgets, para("First, setup examines this machine to make sure that it can be a gateway."), blank())
	for _, x := range rep.Findings {
		if x.Network && w.onConsole {
			continue
		}
		mark := "[ ok ]"
		switch {
		case !x.OK:
			mark = "[FAIL]"
		case x.Warn:
			mark = "[warn]"
		}
		f.Widgets = append(f.Widgets, &tui.Field{Label: mark + " " + x.Check, Value: x.Detail, ReadOnly: true})
	}
	f.Widgets = append(f.Widgets, blank())
	if ok {
		f.Widgets = append(f.Widgets, para("This machine has all that is necessary."), blank(), buttons("Back", "Next"))
	} else {
		f.Widgets = append(f.Widgets, bold("This machine cannot become a gateway without changes. Correct each item with the mark FAIL. Then start setup again."),
			blank(), buttons("Power off", "Leave setup"))
	}
	return nav(w.show(f, nil, nil))
}

func (w *wizard) port() string {
	f := &tui.Form{Title: "Management port", Step: stepOf(2)}
	if w.keep {
		m := w.report.Management
		var addrs []string
		for _, a := range w.lx.ManagementAddrs(w.ctx, m.Name) {
			addrs = append(addrs, a.String())
		}
		f.Widgets = []tui.Widget{
			para(fmt.Sprintf("You are connected to this machine through %s (%s), with %s.", m.Name, m.MAC, strings.Join(addrs, ", "))),
			blank(),
			para("Setup does not change this port or its settings, so that your connection stays open. This port " +
				"becomes the management port. You can change its settings later in the web interface."),
			blank(), buttons("Back", "Next"),
		}
		return nav(w.show(f, nil, nil))
	}
	ports := w.report.Ports
	if len(ports) == 0 {
		return goBack
	}
	if w.carrier == nil {
		w.busy(f, "Setup looks for cables. Please wait.")
		w.carrier = w.lx.ProbeCarrier(w.ctx, ports)
		f.Message = ""
	}
	choice := &tui.Choice{Label: "Port"}
	fill := func() {
		choice.Options = nil
		for i, p := range ports {
			cable := "no cable"
			if w.carrier[p.Name] {
				cable = "cable connected"
			}
			choice.Options = append(choice.Options, fmt.Sprintf("%-9s %s  %-13s %s", p.Name, p.MAC, p.Driver, cable))
			if p.Name == w.a.Port {
				choice.Sel = i
			}
		}
	}
	if w.a.Port == "" {
		for _, p := range ports {
			if w.carrier[p.Name] {
				w.a.Port = p.Name
				break
			}
		}
	}
	fill()
	bt := &tui.Buttons{Names: []string{"Back", "Look again", "Blink", "Next"}, Sel: 3}
	f.Widgets = []tui.Widget{
		para("Select the port that you use to manage this gateway. Connect a cable to it. The other ports are for " +
			"your outside and inside networks. You set up these networks later in the web browser."),
		blank(), choice, blank(),
		para("Blink makes the light of the selected port flash for 10 seconds, if the port can do this. Use it to " +
			"find the port on the machine. Look again examines the cables one more time."),
		blank(), bt,
	}
	f.FocusOn(choice)
	return nav(w.show(f, func(act string) bool {
		p := ports[choice.Sel]
		switch act {
		case "Look again":
			w.busy(f, "Setup looks for cables. Please wait.")
			w.carrier = w.lx.ProbeCarrier(w.ctx, ports)
			w.a.Port = p.Name
			fill()
			f.Message = ""
			return false
		case "Blink":
			w.busy(f, "The light of "+p.Name+" flashes for 10 seconds...")
			if err := w.lx.Blink(w.ctx, p.Name, 10*time.Second); err != nil {
				f.Message, f.Alert = err.Error(), true
			} else {
				f.Message, f.Alert = "", false
			}
			return false
		case "Next":
			if !w.carrier[p.Name] && w.noCable != p.Name {
				w.noCable = p.Name
				f.Message, f.Alert = "There is no cable on "+p.Name+". Connect one, then select Look again. Or select Next again to use the port.", true
				return false
			}
			w.a.Port = p.Name
		}
		return true
	}, nil))
}

func (w *wizard) address() string {
	f := &tui.Form{Title: "Management address", Step: stepOf(3)}
	if w.keep {
		now, _ := w.lx.ManagementNow(w.ctx, w.a.Port)
		var gws, dns []string
		for _, g := range now.Gateways {
			gws = append(gws, g.String())
		}
		for _, d := range now.DNS {
			dns = append(dns, d.String())
		}
		var addrs []string
		for _, a := range w.lx.ManagementAddrs(w.ctx, w.a.Port) {
			addrs = append(addrs, a.String())
		}
		f.Widgets = []tui.Widget{
			para("The management port keeps the settings that it has now:"), blank(),
			&tui.Field{Label: "Addresses", Value: strings.Join(addrs, ", "), ReadOnly: true},
			&tui.Field{Label: "Default gateway", Value: strings.Join(gws, ", "), ReadOnly: true},
			&tui.Field{Label: "DNS servers", Value: strings.Join(dns, ", "), ReadOnly: true},
			blank(), buttons("Back", "Next"),
		}
		return nav(w.show(f, nil, nil))
	}
	masks, prefixes := setup.Masks()
	how := &tui.Choice{Label: "Address", Options: []string{"Use a fixed address (recommended)", "Get an address automatically (DHCP)"}}
	if w.a.DHCP {
		how.Sel = 1
	}
	ip := &tui.Field{Label: "IP address", Value: w.a.Address, Width: 15, Max: 15}
	mask := &tui.Spin{Label: "Subnet mask", Options: masks, Hint: "Left/Right to change"}
	mask.Sel = 16 // 255.255.255.0
	for i, p := range prefixes {
		if p == w.a.Prefix {
			mask.Sel = i
		}
	}
	gw := &tui.Field{Label: "Default gateway", Value: w.a.Gateway, Width: 15, Max: 15, Hint: "empty if there is no route out of this subnet"}
	dns := []*tui.Field{
		{Label: "Primary DNS server", Width: 39, Max: 45},
		{Label: "Secondary DNS server", Width: 39, Max: 45},
		{Label: "Third DNS server", Width: 39, Max: 45},
	}
	for i := range dns {
		if i < len(w.a.DNS) {
			dns[i].Value = w.a.DNS[i]
		}
	}
	v6 := &tui.Choice{Label: "IPv6", Options: []string{"Off", "Automatic, from the network's router", "Fixed address"}}
	switch w.a.V6 {
	case setup.V6Auto:
		v6.Sel = 1
	case setup.V6Static:
		v6.Sel = 2
	}
	pre6 := "64"
	if w.a.Prefix6 > 0 {
		pre6 = fmt.Sprint(w.a.Prefix6)
	}
	ip6 := &tui.Field{Label: "IPv6 address", Value: w.a.Address6, Width: 39, Max: 45}
	len6 := &tui.Field{Label: "Prefix length", Value: pre6, Width: 3, Max: 3, Hint: "usually 64"}
	gw6 := &tui.Field{Label: "IPv6 gateway", Value: w.a.Gateway6, Width: 39, Max: 45, Hint: "empty if none"}
	// The text says what the choice does: a fixed address, or DHCP's
	// (D355: it spoke of a fixed address with DHCP chosen).
	intro := para("")
	sync := func() {
		fixed := how.Sel == 0
		ip.Hidden, mask.Hidden, gw.Hidden = !fixed, !fixed, !fixed
		ip6.Hidden, len6.Hidden, gw6.Hidden = v6.Sel != 2, v6.Sel != 2, v6.Sel != 2
		intro.Text = addressIntro(w.a.Port, fixed)
	}
	how.Changed, v6.Changed = sync, sync
	sync()
	f.Widgets = []tui.Widget{
		intro,
		blank(), how, ip, mask, gw, blank(), dns[0], dns[1], dns[2], blank(), v6, ip6, len6, gw6,
		blank(), buttons("Back", "Next"),
	}
	return nav(w.show(f, func(act string) bool {
		if nav(act) != goNext {
			return true
		}
		var first tui.Widget
		fail := func(fd *tui.Field, err error) {
			fd.Err = err.Error()
			if first == nil {
				first = fd
			}
		}
		a := w.a
		a.DHCP, a.Prefix = how.Sel == 1, prefixes[mask.Sel]
		a.Address, a.Gateway = strings.TrimSpace(ip.Value), strings.TrimSpace(gw.Value)
		var port netip.Prefix
		if !a.DHCP {
			var err error
			if port, err = setup.Address(a.Address, a.Prefix); err != nil {
				fail(ip, err)
			}
			if _, err := setup.Gateway(a.Gateway, port); err != nil {
				fail(gw, err)
			}
		}
		a.DNS = nil
		for _, d := range dns {
			v := strings.TrimSpace(d.Value)
			if _, err := setup.Server(v); err != nil {
				fail(d, err)
			}
			if v != "" {
				a.DNS = append(a.DNS, v)
			}
		}
		a.V6 = []string{setup.V6Off, setup.V6Auto, setup.V6Static}[v6.Sel]
		a.Address6, a.Gateway6 = strings.TrimSpace(ip6.Value), strings.TrimSpace(gw6.Value)
		if a.V6 == setup.V6Static {
			n := 0
			if _, err := fmt.Sscan(strings.TrimSpace(len6.Value), &n); err != nil {
				n = -1
			}
			a.Prefix6 = n
			p6, err := setup.Address6(a.Address6, n)
			if err != nil {
				if n < 1 || n > 128 {
					fail(len6, err)
				} else {
					fail(ip6, err)
				}
			}
			if _, err := setup.Gateway6(a.Gateway6, p6); err != nil {
				fail(gw6, err)
			}
		}
		if first != nil {
			f.FocusOn(first)
			f.Message, f.Alert = "Some values are not correct. Look at the values with the mark !", true
			return false
		}
		w.a = a
		return true
	}, nil))
}

// addressIntro is the text above the management address's settings, for
// a fixed address or one from DHCP.
func addressIntro(port string, fixed bool) string {
	if fixed {
		return "Set how to reach this gateway on " + port + ". Give it a fixed address on your network, as for a " +
			"server. If the gateway cannot reach a DNS server, keep the DNS server fields empty."
	}
	return "Set how to reach this gateway on " + port + ". With DHCP, the gateway gets its address, default gateway " +
		"and DNS servers from the DHCP server of your network. On that DHCP server, reserve an address for the " +
		"gateway. Then the address of the gateway does not change. If you type DNS servers here, the gateway uses " +
		"them and not the DNS servers from DHCP."
}

// nameIntro is the text of the name screen. The domain goes into the
// gateway's full name; it is also the domain names are looked up in,
// except where DHCP gives the DNS servers, and with them the domain
// (D325, D355). The web interface changes both later (D376).
func nameIntro(a setup.Answers, keep bool) string {
	text := "The web interface shows the name of the gateway, and the certificates of the gateway contain it. " +
		"The name and the domain together make the full name (for example, vpn1.example.com). "
	switch {
	case keep:
		text += "The DNS settings of the machine are kept."
	case a.DHCP && len(a.DNS) == 0:
		text += "The DNS servers come from DHCP. The domain for names without a domain also comes from DHCP."
	default:
		text += "A name without a domain is looked up in this one."
	}
	return text + " To change the name or the domain later, use Management, Host Name and DNS in the web interface."
}

func (w *wizard) name() string {
	host := w.a.Host
	if host == "" {
		host, _ = os.Hostname()
	}
	hf := &tui.Field{Label: "Host name", Value: host, Width: 30, Max: 63, Hint: "for example, vpn1"}
	df := &tui.Field{Label: "Domain", Value: w.a.Domain, Width: 30, Hint: "optional, for example, example.com"}
	f := &tui.Form{Title: "Gateway name", Step: stepOf(4), Widgets: []tui.Widget{
		para(nameIntro(w.a, w.keep)),
		blank(), hf, df, blank(), buttons("Back", "Next"),
	}}
	f.FocusOn(hf)
	return nav(w.show(f, func(act string) bool {
		if nav(act) != goNext {
			return true
		}
		h, herr := setup.Host(hf.Value)
		d, derr := setup.Domain(df.Value)
		if herr != nil {
			hf.Err = herr.Error()
		}
		if derr != nil {
			df.Err = derr.Error()
		}
		if herr != nil || derr != nil {
			f.Message, f.Alert = "Some values are not correct. Look at the values with the mark !", true
			return false
		}
		w.a.Host, w.a.Domain = h, d
		return true
	}, nil))
}

func (w *wizard) clock() string {
	if w.zones == nil {
		w.zones = w.lx.TimeZones(w.ctx)
	}
	zone := w.a.TimeZone
	if zone == "" {
		zone = w.lx.TimeZone()
	}
	list := &tui.List{Label: "Time zone", Options: w.zones, Rows: 5}
	for i, z := range w.zones {
		if z == zone {
			list.Sel = i
		}
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		loc = time.UTC
	}
	now := time.Now().In(loc)
	dateWas, timeWas := now.Format("2006-01-02"), now.Format("15:04")
	if w.setClock {
		dateWas, timeWas = w.clockAt.In(loc).Format("2006-01-02"), w.clockAt.In(loc).Format("15:04")
	}
	// The time servers (D372): ntp.org by default, those typed in place
	// of it, or none.
	how := &tui.Choice{Label: "Time servers", Options: []string{"ntp.org (pool.ntp.org)", "These time servers", "Off"}}
	switch t := w.a.Time(); {
	case t.Off:
		how.Sel = 2
	case len(t.Servers) > 0:
		how.Sel = 1
	}
	servers := []*tui.Field{
		{Label: "Primary time server", Width: 39, Max: 253},
		{Label: "Secondary time server", Width: 39, Max: 253, Hint: "optional"},
		{Label: "Third time server", Width: 39, Max: 253, Hint: "optional"},
	}
	for i := range servers {
		if i < len(w.a.Servers) {
			servers[i].Value = w.a.Servers[i]
		}
	}
	about := para("")
	sync := func() {
		for _, s := range servers {
			s.Hidden = how.Sel != 1
		}
		about.Text = timeIntro(how.Sel)
	}
	how.Changed = sync
	sync()
	df := &tui.Field{Label: "Date", Value: dateWas, Width: 10, Max: 10, Hint: "year-month-day"}
	tf := &tui.Field{Label: "Time", Value: timeWas, Width: 5, Max: 5, Hint: "hours:minutes, 24-hour clock"}
	f := &tui.Form{Title: "Date and time", Step: stepOf(5), Widgets: []tui.Widget{
		para("The gateway uses its clock to put dates on its certificates. Thus, the clock must be correct. Select " +
			"the time zone. To find a time zone, type a part of the name of a city."),
		blank(), list, blank(), how, servers[0], servers[1], servers[2], blank(), about,
		blank(),
		para("If the date and time below are not correct, correct them. If a time server answers, the gateway uses the time from the time server and not these values."),
		df, tf, blank(), buttons("Back", "Next"),
	}}
	f.FocusOn(list)
	return nav(w.show(f, func(act string) bool {
		if nav(act) != goNext {
			return true
		}
		bad := false
		var typed []string
		for _, s := range servers {
			s.Err = ""
			if how.Sel != 1 {
				continue
			}
			v, err := setup.TimeServer(s.Value)
			if err != nil {
				s.Err, bad = err.Error(), true
			} else if v != "" {
				typed = append(typed, v)
			}
		}
		if how.Sel == 1 && len(typed) == 0 && !bad {
			servers[0].Err, bad = "type at least one time server, or select ntp.org or Off", true
		}
		zone := w.zones[list.Sel]
		loc, err := time.LoadLocation(zone)
		if err != nil {
			loc = time.UTC
		}
		changed := strings.TrimSpace(df.Value) != dateWas || strings.TrimSpace(tf.Value) != timeWas
		var at time.Time
		if changed {
			if at, err = setup.When(df.Value, tf.Value, loc); err != nil {
				df.Err, bad = err.Error(), true
			}
		}
		if bad {
			f.Message, f.Alert = "Some values are not correct. Look at the values with the mark !", true
			return false
		}
		w.a.TimeZone = zone
		w.a.TimeMode = []string{setup.TimeDefault, setup.TimeServers, setup.TimeOff}[how.Sel]
		if how.Sel == 1 {
			w.a.Servers = typed
		}
		if changed {
			w.setClock, w.clockAt = true, at
		}
		return true
	}, nil))
}

// timeIntro says what a choice of time servers does (D372): 0 ntp.org,
// 1 the servers typed, 2 off.
func timeIntro(sel int) string {
	switch sel {
	case 1:
		return "The gateway uses only the time servers that you type, and not ntp.org. Type an address or a full name " +
			"(for example, ntp.example.com). For a name, the gateway must have a DNS server."
	case 2:
		return "The gateway uses no time server. The clock can then become incorrect. You can set time servers later " +
			"in the web interface, on the Management page."
	}
	return "The gateway uses the public time servers of the NTP Pool Project, pool.ntp.org. The gateway must have " +
		"access to the internet. You can change the time servers later in the web interface."
}

// timeSummary is the line of the summary for the time servers (D372).
func timeSummary(a setup.Answers) string {
	t := a.Time()
	switch {
	case t.Off:
		return "off. The gateway uses no time server"
	case len(t.Servers) > 0:
		return strings.Join(t.Servers, ", ")
	}
	return "ntp.org (pool.ntp.org)"
}

func (w *wizard) admin() string {
	p1 := &tui.Field{Label: "Password", Secret: true, Width: 30, Max: 1024, Value: w.password}
	p2 := &tui.Field{Label: "Repeat password", Secret: true, Width: 30, Max: 1024, Value: w.password}
	key := &tui.Field{Label: "SSH public key", Width: 50, Max: sshkey.MaxLine, Value: w.a.SSHKey, Hint: "can be empty"}
	f := &tui.Form{Title: "Administrator", Step: stepOf(6), Widgets: []tui.Widget{
		para("Type a password for the administrator, admin. Use this password to log in to the web interface and " +
			"to this console. On the console, admin uses sudo for system tasks. Root cannot log in. " +
			"The password must have at least 12 characters. Some words with spaces between them are easy to " +
			"remember and difficult to guess."),
		blank(),
		para("At the first login in the web interface, you also set up a second factor. This is an app on your " +
			"phone that shows a new code every 30 seconds."),
		blank(), p1, p2, blank(),
		para(sshIntro(w.keep)),
		blank(), key, blank(), buttons("Back", "Next"),
	}}
	f.FocusOn(p1)
	return nav(w.show(f, func(act string) bool {
		if nav(act) != goNext {
			return true
		}
		if err := setup.Password(p1.Value, p2.Value); err != nil {
			p1.Err = err.Error()
			p1.Value, p2.Value = "", ""
			f.FocusOn(p1)
			f.Message, f.Alert = "The password is not acceptable. Type it again.", true
			return false
		}
		key.Err = ""
		keys, err := setup.SSHKey(key.Value)
		if err != nil {
			key.Err = err.Error()
			f.FocusOn(key)
			f.Message, f.Alert = "The SSH key is not correct. You can also keep the field empty.", true
			return false
		}
		w.a.SSHKey, w.keys = strings.TrimSpace(key.Value), keys
		w.password = p1.Value
		return true
	}, nil))
}

func (w *wizard) summary() string {
	a := w.a
	line := func(label, value string) tui.Widget {
		return &tui.Field{Label: label, Value: value, ReadOnly: true}
	}
	var entered []tui.Widget
	var warn []tui.Widget
	if w.keep {
		entered = append(entered, line("Management port", a.Port+", kept as it is"))
	} else {
		mac := ""
		for _, p := range w.report.Ports {
			if p.Name == a.Port {
				mac = " (" + p.MAC + ")"
			}
		}
		entered = append(entered, line("Management port", a.Port+mac))
		if a.DHCP {
			entered = append(entered, line("Address", "from DHCP"))
		} else {
			masks, prefixes := setup.Masks()
			m := ""
			for i, p := range prefixes {
				if p == a.Prefix {
					m = strings.Fields(masks[i])[0]
				}
			}
			entered = append(entered, line("IP address", a.Address+", subnet mask "+m))
			gw := a.Gateway
			if gw == "" {
				gw = "none"
				port, _ := setup.Address(a.Address, a.Prefix)
				warn = append(warn, bold(fmt.Sprintf("Without a default gateway, the gateway can be reached only from %s. "+
					"The DNS servers, time servers and log servers of the gateway must also be in that network.", port.Masked())))
			}
			entered = append(entered, line("Default gateway", gw))
		}
		dns := strings.Join(a.DNS, ", ")
		if dns == "" {
			dns = "none"
			if a.DHCP {
				dns = "from DHCP"
			}
		}
		entered = append(entered, line("DNS servers", dns))
		v6 := map[string]string{setup.V6Off: "off", setup.V6Auto: "automatic", setup.V6Static: fmt.Sprintf("%s/%d", a.Address6, a.Prefix6)}[a.V6]
		if a.V6 == setup.V6Static && a.Gateway6 != "" {
			v6 += ", gateway " + a.Gateway6
		}
		if v6 == "" {
			v6 = "off"
		}
		entered = append(entered, line("IPv6", v6))
	}
	name := a.Host
	if a.Domain != "" {
		name += "." + a.Domain
	}
	entered = append(entered, line("Gateway name", name), line("Time zone", a.TimeZone))
	entered = append(entered, line("Time servers", timeSummary(a)))
	if w.setClock {
		entered = append(entered, line("Clock", "set to "+w.clockAt.In(locOf(a.TimeZone)).Format("2006-01-02 15:04")))
	}
	entered = append(entered, line("Administrator", "admin, with the password that you typed, in the web interface and on the console (with sudo)"),
		line("SSH", sshSummary(w.keys)))

	var others []string
	for _, p := range w.report.Ports {
		if p.Name != a.Port {
			others = append(others, p.Name)
		}
	}
	does := []string{
		"It keeps the management port as you set it. Only the web interface and SSH use this port.",
		"It makes an empty outside instance, VR-OUT-0001, for your first internet connection.",
		"It does not use the other ports (" + strings.Join(others, ", ") + ") until you configure them. They have no network.",
		"It makes the first Virtual Router, VR-01, which is empty.",
		"It gives the gateway its identity: a unique ID, its own certificate authority (ClusterCA), its gateway certificate and its web certificate.",
		"It encrypts the swap space with a new key at each start.",
		"It hardens the system: no core dumps, no debugging of other processes, services in a sandbox, and AppArmor profiles.",
		"It locks root. Root cannot log in on a console or over SSH. The admin account uses sudo.",
		"It sets SSH to accept only a key file, never a password.",
		"It starts the services of the gateway now and at each start.",
	}
	f := &tui.Form{Title: "Summary", Step: stepOf(7)}
	f.Widgets = append(f.Widgets, bold("What you entered"), blank())
	f.Widgets = append(f.Widgets, entered...)
	if len(warn) > 0 {
		f.Widgets = append(f.Widgets, blank())
		f.Widgets = append(f.Widgets, warn...)
	}
	f.Widgets = append(f.Widgets, blank(), bold("What setup does by itself"), blank())
	for _, d := range does {
		f.Widgets = append(f.Widgets, &tui.Para{Text: "- " + d, Hang: 2})
	}
	f.Widgets = append(f.Widgets, blank(), bold("What you do after setup, in the web browser"), blank(),
		para("Connect the first internet port. Add VPN Connections. Set up routing. If you have two gateways, "+
			"make a cluster."),
		blank(), buttons("Back", "Apply"))
	f.Footer = "PgUp/PgDn: scroll   Left/Right: select a button   Enter: push it   Esc: back"
	act := w.show(f, nil, nil)
	if act == "Apply" {
		return goNext
	}
	return goBack
}

// sshIntro says what the SSH key is, to somebody who may never have used
// one (D362). connected: setup runs in a session of its own, mostly SSH.
func sshIntro(connected bool) string {
	s := "From another computer, SSH gives you a command line on this gateway. SSH lets you log in with a key file, and never with " +
		"a password. If you use SSH, paste your public key here. The public key is the one line in the file with " +
		"a name that ends in .pub. If you do not use SSH, keep this field empty. The web interface and the " +
		"console always work. You can add a key later in the web interface."
	if connected {
		s += " If you are connected over SSH with a password now, you must use the key at your next SSH login."
	}
	return s
}

// sshSummary says who gets in over SSH.
func sshSummary(keys []sshkey.Key) string {
	if len(keys) == 0 {
		return "no key yet, thus no SSH login. You can add a key later in the web interface"
	}
	k := keys[0]
	if k.Comment == "" {
		return "admin, with the key that you pasted (" + k.What + ")"
	}
	return "admin, with the key " + k.Comment + " (" + k.What + ")"
}

func locOf(zone string) *time.Location {
	if loc, err := time.LoadLocation(zone); err == nil {
		return loc
	}
	return time.UTC
}

// step is one line of the screen "Apply the settings".
type step struct {
	name  string
	run   func(context.Context) ([]string, error)
	state int // 0 waiting, 1 running, 2 done, 3 failed
}

type progress struct {
	i     int
	state int
	err   error
}

// nameServers writes resolv.conf with the name servers and domain the
// admin entered. With DHCP and none entered, the DHCP client writes
// resolv.conf from its lease, and it is left alone (D325).
func nameServers(lx *platform.Linux, a setup.Answers) ([]string, error) {
	if a.DHCP && len(a.DNS) == 0 {
		return []string{"The DNS servers come from DHCP."}, nil
	}
	m := a.Management()
	return lx.SetNameServers(m.DNS, m.Search)
}

func (w *wizard) apply() string {
	var list []*step
	if !w.keep {
		list = append(list, &step{name: "Set up the management port", run: func(ctx context.Context) ([]string, error) {
			m, err := w.a.Setup()
			if err != nil {
				return nil, err
			}
			return w.lx.SetUpManagementPort(ctx, w.a.Port, m)
		}})
	}
	list = append(list,
		&step{name: "Set the name and the DNS servers of the gateway", run: func(ctx context.Context) ([]string, error) {
			if err := w.lx.SetHostName(ctx, w.a.Host, w.a.Domain); err != nil {
				return nil, err
			}
			// Off the console the name servers were not asked: they stay.
			if w.keep {
				return []string{"host name set"}, nil
			}
			return nameServers(w.lx, w.a)
		}},
		&step{name: "Set the time", run: func(ctx context.Context) ([]string, error) {
			if err := w.lx.SetTimeZone(ctx, w.a.TimeZone); err != nil {
				return nil, err
			}
			if w.setClock {
				if err := w.lx.SetClock(ctx, w.clockAt); err != nil {
					return nil, err
				}
			}
			synced, notes, err := w.lx.UseTime(ctx, w.a.Time(), 20*time.Second)
			w.synced = synced
			return notes, err
		}},
		&step{name: "Examine this machine and plan the ports", run: func(ctx context.Context) ([]string, error) {
			c, err := initflow.Prepare(ctx, w.lx)
			if errors.Is(err, initflow.ErrChecks) && c != nil {
				var why []string
				for _, x := range c.Report.Findings {
					if !x.OK {
						why = append(why, x.Check+": "+x.Detail)
					}
				}
				return nil, errors.New(strings.Join(why, "; "))
			}
			if err != nil {
				return nil, err
			}
			w.conv = c
			return c.Changes, nil
		}},
		&step{name: "Create the administrator, admin", run: func(ctx context.Context) ([]string, error) {
			if err := setup.CreateAdmin(ctx, w.lx, w.password, w.keys...); err != nil {
				return nil, err
			}
			if err := w.lx.SetLoginAdmin(ctx, setup.LoginAdmin, w.password); err != nil {
				return nil, err
			}
			return []string{"admin is made for the web interface and the system"}, nil
		}},
		&step{name: "Lock root, so that root cannot log in on a console or over SSH", run: func(ctx context.Context) ([]string, error) {
			return w.lx.LockRoot(ctx)
		}},
	)
	first := len(list)
	for _, s := range (&initflow.Conversion{}).Steps() {
		list = append(list, &step{name: s.Name})
	}

	f := &tui.Form{Title: "Apply the settings", Step: stepOf(8), Footer: "Please wait until setup is complete"}
	lines := make([]*tui.Para, len(list))
	errLine := &tui.Para{Style: tui.Bold}
	bt := &tui.Buttons{Names: []string{"Leave setup", "Back to the summary"}, Sel: 1, Hide: tui.Hide{Hidden: true}}
	f.Widgets = append(f.Widgets, para("Setup now does the tasks in the summary. This takes up to two minutes."), blank())
	for i := range list {
		lines[i] = &tui.Para{}
		f.Widgets = append(f.Widgets, lines[i])
	}
	f.Widgets = append(f.Widgets, blank(), errLine, blank(), bt)
	mark := []string{"[    ]", "[ .. ]", "[ ok ]", "[FAIL]"}
	draw := func() {
		for i, s := range list {
			lines[i].Text = mark[s.state] + " " + s.name
			lines[i].Style = map[bool]tui.Style{true: tui.Bold, false: tui.Plain}[s.state == 3 || s.state == 1]
		}
		wd, h := w.t.Size()
		w.t.Draw(f.Render(wd, h))
	}

	_ = setup.Save(w.lx.StateDir, w.a)
	updates := make(chan progress, len(list)*2)
	go func() {
		for i := 0; i < len(list); i++ {
			// The conversion's own steps exist once the plan is made.
			if i == first && w.conv != nil {
				for j, s := range w.conv.Steps() {
					list[first+j].run = s.Run
				}
			}
			updates <- progress{i: i, state: 1}
			if list[i].run == nil {
				updates <- progress{i: i, state: 3, err: errors.New("the plan is not ready")}
				return
			}
			if _, err := list[i].run(w.ctx); err != nil {
				updates <- progress{i: i, state: 3, err: err}
				return
			}
			updates <- progress{i: i, state: 2}
		}
		close(updates)
	}()
	draw()
	for {
		select {
		case u, ok := <-updates:
			if !ok {
				draw()
				time.Sleep(time.Second)
				return goNext
			}
			list[u.i].state = u.state
			if u.err != nil {
				w.failed = u.err
				errLine.Text = "! " + list[u.i].name + " failed: " + u.err.Error()
				bt.Hidden = false
				f.FocusOn(bt)
				f.Footer = "Left/Right: select a button   Enter: push it"
				draw()
				act := w.show(f, nil, nil)
				if act == "Leave setup" {
					return goLeave
				}
				return goBack
			}
			draw()
		case k := <-w.t.Keys():
			if k.Kind == tui.KeyRedraw {
				draw()
			}
		}
	}
}

func (w *wizard) ready() string {
	port := w.a.Port
	addrs := w.lx.ManagementAddrs(w.ctx, port)
	url := "https://" + port + "/"
	if len(addrs) > 0 {
		url = "https://" + addrs[0].Addr().String() + "/"
		if addrs[0].Addr().Is6() {
			url = "https://[" + addrs[0].Addr().String() + "]/"
		}
	}
	fp := ""
	if w.conv != nil && w.conv.Identity != nil {
		fp = w.conv.Identity.WebFingerprint()
		// Two even halves of 16 bytes, as they are read out and compared.
		if len(fp) > 48 {
			fp = fp[:48] + "\n" + fp[48:]
		}
	}
	if gw, err := netip.ParseAddr(w.a.Gateway); err == nil && !w.keep && !w.a.DHCP {
		if w.lx.Answers(w.ctx, gw) {
			w.answered = 1
		} else {
			w.answered = -1
		}
	}
	f := &tui.Form{Title: "Ready", Step: stepOf(9)}
	status := &tui.Para{Style: tui.Bold}
	how := "log in to the web interface one time. "
	if len(w.keys) > 0 {
		how = "log in to the web interface one time. Or connect with SSH as admin with your key, and run this " +
			"command: sudo vgw-init confirm. "
	}
	explain := para("Before this time ends, " + how +
		"This proves that you can reach the gateway. If you do not do this, setup undoes its changes and the machine " +
		"restarts. Then setup starts again, with your answers filled in.")
	done := &tui.Buttons{Names: []string{"Finish"}, Hide: tui.Hide{Hidden: true}}
	f.Widgets = []tui.Widget{
		bold("Your gateway is ready."), blank(),
		para("On another computer on the same network, open this address in a web browser:"),
		&tui.Para{Text: url, Style: tui.Bold, Indent: 4}, blank(),
		para("Log in as admin with the password that you typed. Your browser shows a warning because it does not " +
			"know the certificate of the gateway. Make sure that the browser shows this fingerprint (SHA-256):"),
		&tui.Para{Text: fp, Indent: 4}, blank(),
	}
	switch w.answered {
	case 1:
		f.Widgets = append(f.Widgets, para("The default gateway "+w.a.Gateway+" answers."))
	case -1:
		f.Widgets = append(f.Widgets, para("The default gateway "+w.a.Gateway+" does not answer a ping. It is possible that it does not "+
			"answer pings. If it usually answers pings, examine the cable and the address."))
	}
	if !w.a.Time().Off {
		if w.synced {
			f.Widgets = append(f.Widgets, para("The clock was set from a time server."))
		} else {
			f.Widgets = append(f.Widgets, para("No time server answered yet. The clock is not changed. The gateway continues to ask."))
		}
	}
	f.Widgets = append(f.Widgets, blank(), status, explain, blank(), done)
	f.Footer = "The gateway waits for the confirmation"
	confirmed := false
	tick := func() bool {
		deadline, pending, err := confirm.Pending(w.lx.StateDir)
		switch {
		case !pending:
			confirmed = true
			status.Text = "Confirmed. The setup stays."
			explain.Text = "From now on, use the web browser to manage the gateway. In the web interface, connect " +
				"the first internet port and add your VPN Connections."
			done.Hidden = false
			f.FocusOn(done)
			f.Footer = "Enter: finish"
		case err != nil || !time.Now().Before(deadline):
			status.Text = "The setup was not confirmed in time. Setup undoes its changes, and the machine restarts."
		default:
			left := time.Until(deadline).Round(time.Second)
			status.Text = fmt.Sprintf("Time left for the confirmation: %d:%02d.", int(left.Minutes()), int(left.Seconds())%60)
		}
		return false
	}
	tick()
	for {
		act := w.show(f, func(act string) bool { return confirmed && act == "Finish" }, tick)
		if act == "Finish" {
			w.bye = "Setup is complete. Manage the gateway at " + url
			return goNext
		}
	}
}
