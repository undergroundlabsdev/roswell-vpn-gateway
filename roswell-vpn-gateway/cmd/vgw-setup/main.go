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
			fmt.Println("This gateway waits for its setup to be confirmed: log in to the web interface, or run vgw-init confirm.")
			return
		case !pending && lx.EnabledAtBoot():
			fmt.Println("This gateway is set up already. Its settings are changed in the web interface.")
			return
		}
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw-setup needs a terminal:", err)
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
			w.bye = "Setup was finished on " + where(w.holder) + ". Manage the gateway in the web browser."
			return
		case goLeave:
			if w.onConsole {
				w.bye = "Setup was left. It starts again at the next boot.\n" +
					"To set up the gateway now, log in as admin and run: sudo vgw-setup"
			} else {
				w.bye = "Setup was left; nothing was changed. Run vgw-setup again when you are ready."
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
		para("This machine is about to become a site-to-site VPN gateway: it connects your networks to other sites " +
			"through encrypted IPsec tunnels, keeps each network in a Virtual Router of its own, routes with BGP and " +
			"OSPF, and can work as a pair with a second gateway that shares its configuration. You manage it from a " +
			"web browser."),
		blank(),
		para("Setup takes a few minutes. It asks only what it cannot know: how this gateway is reached on your " +
			"network, its name, the time, and the administrator's password. Then it does the rest by itself and " +
			"shows you what it did."),
		blank(),
		bold("Nothing is changed until you choose Apply."),
		blank(),
	}}
	// On a console where nobody can log in yet (an install from the ISO:
	// root is locked and admin is made by setup, D311), leaving would leave
	// nothing to do: the choice is to start or to switch off.
	trapped := w.onConsole && !w.lx.HasLogin(setup.LoginAdmin)
	if trapped {
		f.Widgets = append(f.Widgets, buttons("Power off", "Start"))
		f.Footer = "Left/Right: choose a button   Enter: press it"
	} else {
		f.Widgets = append(f.Widgets, buttons("Leave setup", "Start"))
		f.Footer = "Left/Right: choose a button   Enter: press it   Esc: leave setup"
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
		return "an SSH or terminal session (" + console + ")"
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
		bold("Setup is being run on " + where(w.holder) + "."),
		blank(),
		para("Only one console sets the gateway up at a time. This screen waits: when setup is finished there, " +
			"it closes, and when it is left there, you can start it here."),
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
	f := &tui.Form{Title: "Checking this machine", Step: stepOf(1)}
	w.busy(f, "Checking...")
	rep, err := preflight.Run(w.ctx, w.lx, w.lx)
	if err != nil {
		f.Widgets = []tui.Widget{bold("The machine could not be examined: " + err.Error()), blank(), buttons("Power off", "Leave setup")}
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
	f.Widgets = append(f.Widgets, para("Setup first checks that this machine can be a gateway."), blank())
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
		f.Widgets = append(f.Widgets, para("Everything that is needed is here."), blank(), buttons("Back", "Next"))
	} else {
		f.Widgets = append(f.Widgets, bold("This machine cannot become a gateway as it is. Fix what is marked FAIL, then start setup again."),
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
			para("Setup keeps this port and its settings as they are, so that your connection stays. It becomes the " +
				"management port. Its settings can be changed later in the web interface."),
			blank(), buttons("Back", "Next"),
		}
		return nav(w.show(f, nil, nil))
	}
	ports := w.report.Ports
	if len(ports) == 0 {
		return goBack
	}
	if w.carrier == nil {
		w.busy(f, "Looking for cables...")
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
		para("Which port do you use to manage this gateway? Plug a cable into it. The other ports are kept for " +
			"your outside and inside networks, which you set up later in the web browser."),
		blank(), choice, blank(),
		para("Blink makes the chosen port's light flash for 10 seconds, where the card can, so that you find it " +
			"on the machine. Look again checks the cables once more."),
		blank(), bt,
	}
	f.FocusOn(choice)
	return nav(w.show(f, func(act string) bool {
		p := ports[choice.Sel]
		switch act {
		case "Look again":
			w.busy(f, "Looking for cables...")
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
				f.Message, f.Alert = "No cable is seen on "+p.Name+". Plug it in and choose Look again, or choose Next again to use it anyway.", true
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
			para("The management port keeps the settings it has:"), blank(),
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
	gw := &tui.Field{Label: "Default gateway", Value: w.a.Gateway, Width: 15, Max: 15, Hint: "empty if nothing leads out"}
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
	len6 := &tui.Field{Label: "Prefix length", Value: pre6, Width: 3, Max: 3, Hint: "mostly 64"}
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
			f.Message, f.Alert = "Some values need a look: they are marked with !", true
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
		return "How is this gateway reached on " + port + "? Give it a fixed address of your network, as you would a " +
			"server's. The DNS servers may be left empty where there are none to reach."
	}
	return "How is this gateway reached on " + port + "? With DHCP it takes its address, default gateway and DNS " +
		"servers from your network's DHCP server; reserve an address for it there, so that it keeps the one you " +
		"reach it at. DNS servers entered here are used instead of DHCP's."
}

// nameIntro is the text of the name screen. The domain goes into the
// gateway's full name; it is also the domain names are looked up in,
// except where DHCP gives the DNS servers, and with them the domain
// (D325, D355).
func nameIntro(a setup.Answers, keep bool) string {
	text := "The gateway's name is shown in the web interface and written into its certificates, with the domain " +
		"as its full name (like vpn1.example.com). "
	switch {
	case keep:
		text += "The DNS settings the machine has are kept."
	case a.DHCP && len(a.DNS) == 0:
		text += "The DNS servers, and the domain that names without one are looked up in, come from DHCP."
	default:
		text += "Names that are looked up without a domain are looked up in this one."
	}
	return text
}

func (w *wizard) name() string {
	host := w.a.Host
	if host == "" {
		host, _ = os.Hostname()
	}
	hf := &tui.Field{Label: "Host name", Value: host, Width: 30, Max: 63, Hint: "like vpn1"}
	df := &tui.Field{Label: "Domain", Value: w.a.Domain, Width: 30, Hint: "optional, like example.com"}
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
			f.Message, f.Alert = "Some values need a look: they are marked with !", true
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
	s1 := &tui.Field{Label: "Primary time server", Width: 30, Hint: "optional"}
	s2 := &tui.Field{Label: "Secondary time server", Width: 30, Hint: "optional"}
	if len(w.a.Servers) > 0 {
		s1.Value = w.a.Servers[0]
	}
	if len(w.a.Servers) > 1 {
		s2.Value = w.a.Servers[1]
	}
	df := &tui.Field{Label: "Date", Value: dateWas, Width: 10, Max: 10, Hint: "year-month-day"}
	tf := &tui.Field{Label: "Time", Value: timeWas, Width: 5, Max: 5, Hint: "hours:minutes, 24-hour clock"}
	f := &tui.Form{Title: "Date and time", Step: stepOf(5), Widgets: []tui.Widget{
		para("The gateway's certificates are dated from its clock, so it must be right. Choose the time zone (type " +
			"part of a city's name to find it). A time server, where one can be reached, keeps the clock right."),
		blank(), list, blank(), s1, s2, blank(),
		para("If the date and time below are wrong, correct them. When a time server answers, it sets the clock instead."),
		df, tf, blank(), buttons("Back", "Next"),
	}}
	f.FocusOn(list)
	return nav(w.show(f, func(act string) bool {
		if nav(act) != goNext {
			return true
		}
		bad := false
		var servers []string
		for _, s := range []*tui.Field{s1, s2} {
			v, err := setup.TimeServer(s.Value)
			if err != nil {
				s.Err, bad = err.Error(), true
			} else if v != "" {
				servers = append(servers, v)
			}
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
			f.Message, f.Alert = "Some values need a look: they are marked with !", true
			return false
		}
		w.a.TimeZone, w.a.Servers = zone, servers
		if changed {
			w.setClock, w.clockAt = true, at
		}
		return true
	}, nil))
}

func (w *wizard) admin() string {
	p1 := &tui.Field{Label: "Password", Secret: true, Width: 30, Max: 1024, Value: w.password}
	p2 := &tui.Field{Label: "Repeat password", Secret: true, Width: 30, Max: 1024, Value: w.password}
	key := &tui.Field{Label: "SSH public key", Width: 50, Max: sshkey.MaxLine, Value: w.a.SSHKey, Hint: "may be empty"}
	f := &tui.Form{Title: "Administrator", Step: stepOf(6), Widgets: []tui.Widget{
		para("Choose the password for the administrator, admin. You log in with it in the web browser, and on " +
			"this console, where admin does the system's own tasks with sudo; root cannot log in. " +
			"It needs at least 12 characters; a few words with spaces between them are easy to remember and hard " +
			"to guess."),
		blank(),
		para("At the first login in the browser you also set up a second factor: an app on your phone that shows " +
			"a new code every 30 seconds."),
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
			f.Message, f.Alert = "The password needs a look.", true
			return false
		}
		key.Err = ""
		keys, err := setup.SSHKey(key.Value)
		if err != nil {
			key.Err = err.Error()
			f.FocusOn(key)
			f.Message, f.Alert = "The SSH key needs a look. It may be left empty.", true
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
				warn = append(warn, bold(fmt.Sprintf("With no default gateway, the gateway can be reached only from %s, "+
					"and the name, time and log servers it uses must be there too.", port.Masked())))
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
	servers := strings.Join(a.Servers, ", ")
	if servers == "" {
		servers = "none"
	}
	entered = append(entered, line("Time servers", servers))
	if w.setClock {
		entered = append(entered, line("Clock", "set to "+w.clockAt.In(locOf(a.TimeZone)).Format("2006-01-02 15:04")))
	}
	entered = append(entered, line("Administrator", "admin, with the password you chose, in the browser and on the console (with sudo)"),
		line("SSH", sshSummary(w.keys)))

	var others []string
	for _, p := range w.report.Ports {
		if p.Name != a.Port {
			others = append(others, p.Name)
		}
	}
	does := []string{
		"keeps the management port as you set it, for the web interface and SSH alone;",
		"makes an empty outside instance, VR-OUT-0001, for your first internet connection;",
		"sets every other port (" + strings.Join(others, ", ") + ") aside, with no network, until you configure it;",
		"makes the first Virtual Router, VR-01, empty;",
		"gives the gateway its identity: a unique ID, its own certificate authority (ClusterCA), its gateway certificate and its web certificate;",
		"encrypts the swap space with a new key at every start;",
		"hardens the system: no core dumps, no debugging of other processes, sandboxed services and AppArmor profiles;",
		"locks root: root cannot log in on a console or over SSH; admin uses sudo;",
		"lets SSH take a key file only, never a password;",
		"starts the gateway's services now and at every start.",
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
	f.Widgets = append(f.Widgets, blank(), bold("What you do afterwards, in the web browser"), blank(),
		para("Connect the first internet port, add VPN Connections, set up routing, and, if you have two gateways, "+
			"form a cluster."),
		blank(), buttons("Back", "Apply"))
	f.Footer = "PgUp/PgDn: scroll   Left/Right: choose a button   Enter: press it   Esc: back"
	act := w.show(f, nil, nil)
	if act == "Apply" {
		return goNext
	}
	return goBack
}

// sshIntro says what the SSH key is, to somebody who may never have used
// one (D362). connected: setup runs in a session of its own, mostly SSH.
func sshIntro(connected bool) string {
	s := "SSH, a command line from another computer, lets you in with a key file and never with a password. If you " +
		"use SSH, paste your public key here: the one line in the file whose name ends in .pub. Otherwise leave it " +
		"empty: the web interface and the gateway's own console always work, and a key can be added in the web " +
		"interface later."
	if connected {
		s += " If you are connected over SSH with a password now, the next time it takes the key."
	}
	return s
}

// sshSummary says who gets in over SSH.
func sshSummary(keys []sshkey.Key) string {
	if len(keys) == 0 {
		return "no key yet, so no login; one can be added in the web interface"
	}
	k := keys[0]
	if k.Comment == "" {
		return "admin, with the key you pasted (" + k.What + ")"
	}
	return "admin, with the key " + k.Comment + " (" + k.What + ")"
}

func locOf(zone string) *time.Location {
	if loc, err := time.LoadLocation(zone); err == nil {
		return loc
	}
	return time.UTC
}

// step is one line of the Applying screen.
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
		return []string{"name servers from DHCP"}, nil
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
		&step{name: "Set the gateway's name and name servers", run: func(ctx context.Context) ([]string, error) {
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
			synced, notes, err := w.lx.UseTimeServers(ctx, w.a.Servers, 20*time.Second)
			w.synced = synced
			return notes, err
		}},
		&step{name: "Check this machine and plan the ports", run: func(ctx context.Context) ([]string, error) {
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
			return []string{"admin made for the web interface and the system"}, nil
		}},
		&step{name: "Lock root: no root login on a console or over SSH", run: func(ctx context.Context) ([]string, error) {
			return w.lx.LockRoot(ctx)
		}},
	)
	first := len(list)
	for _, s := range (&initflow.Conversion{}).Steps() {
		list = append(list, &step{name: s.Name})
	}

	f := &tui.Form{Title: "Applying", Step: stepOf(8), Footer: "Please wait: setup is working"}
	lines := make([]*tui.Para, len(list))
	errLine := &tui.Para{Style: tui.Bold}
	bt := &tui.Buttons{Names: []string{"Leave setup", "Back to the summary"}, Sel: 1, Hide: tui.Hide{Hidden: true}}
	f.Widgets = append(f.Widgets, para("Setup now does what the summary said. This takes a minute or two."), blank())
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
				updates <- progress{i: i, state: 3, err: errors.New("not prepared")}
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
				f.Footer = "Left/Right: choose a button   Enter: press it"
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
	how := "log in once in the browser. "
	if len(w.keys) > 0 {
		how = "log in once in the browser, or connect with SSH, as admin with your key, and run: sudo vgw-init confirm. "
	}
	explain := para("Within this time, " + how +
		"This proves that the gateway can be reached. If neither happens, setup is undone, the machine restarts, " +
		"and setup comes back with your answers filled in.")
	done := &tui.Buttons{Names: []string{"Finish"}, Hide: tui.Hide{Hidden: true}}
	f.Widgets = []tui.Widget{
		bold("Your gateway is ready."), blank(),
		para("From another computer on the same network, open:"),
		&tui.Para{Text: url, Style: tui.Bold, Indent: 4}, blank(),
		para("Log in as admin with the password you chose. Your browser warns that it does not know the gateway's " +
			"certificate: check that it shows this fingerprint (SHA-256):"),
		&tui.Para{Text: fp, Indent: 4}, blank(),
	}
	switch w.answered {
	case 1:
		f.Widgets = append(f.Widgets, para("The default gateway "+w.a.Gateway+" answers."))
	case -1:
		f.Widgets = append(f.Widgets, para("The default gateway "+w.a.Gateway+" does not answer a ping. It may not "+
			"answer pings at all; otherwise check the cable and the address."))
	}
	if len(w.a.Servers) > 0 {
		if w.synced {
			f.Widgets = append(f.Widgets, para("The clock was set from a time server."))
		} else {
			f.Widgets = append(f.Widgets, para("No time server answered yet; the clock stays as it was, and the gateway keeps asking."))
		}
	}
	f.Widgets = append(f.Widgets, blank(), status, explain, blank(), done)
	f.Footer = "Waiting for the confirmation"
	confirmed := false
	tick := func() bool {
		deadline, pending, err := confirm.Pending(w.lx.StateDir)
		switch {
		case !pending:
			confirmed = true
			status.Text = "Confirmed. The setup stays."
			explain.Text = "Manage the gateway in the web browser from now on. In the web interface, connect the " +
				"first internet port and add your VPN Connections."
			done.Hidden = false
			f.FocusOn(done)
			f.Footer = "Enter: finish"
		case err != nil || !time.Now().Before(deadline):
			status.Text = "Not confirmed in time: setup is being undone, and the machine restarts."
		default:
			left := time.Until(deadline).Round(time.Second)
			status.Text = fmt.Sprintf("Waiting for the confirmation: %d:%02d left.", int(left.Minutes()), int(left.Seconds())%60)
		}
		return false
	}
	tick()
	for {
		act := w.show(f, func(act string) bool { return confirmed && act == "Finish" }, tick)
		if act == "Finish" {
			w.bye = "Setup is finished. Manage the gateway at " + url
			return goNext
		}
	}
}
