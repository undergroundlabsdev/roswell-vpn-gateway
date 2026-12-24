// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/platform"
)

// stringConsts returns the string constants of a package whose names
// begin with prefix, by name, read from its source.
func stringConsts(t *testing.T, dir, prefix string) map[string]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				vs := s.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if !strings.HasPrefix(n.Name, prefix) || i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						v, _ := strconv.Unquote(lit.Value)
						out[n.Name] = v
					}
				}
			}
		}
	}
	return out
}

// Every operation of the control protocol is answered by vgwd: in
// handle, before the lock, or by a method of lockedOps (S1, D296). A new
// operation that no table names fails here, not on a gateway.
func TestEveryOperationIsAnswered(t *testing.T) {
	ops := stringConsts(t, "../control", "Op")
	if len(ops) < 20 {
		t.Fatalf("only %d operations read from package control", len(ops))
	}
	// Answered in handle without the lock.
	early := map[string]bool{control.OpAccounts: true, control.OpDiag: true, control.OpPing: true, control.OpWatch: true, control.OpBackup: true, control.OpAlerts: true, control.OpUpdates: true, control.OpPower: true}
	var missing []string
	for name, op := range ops {
		if lockedOps[op] == nil && !early[op] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("operations vgwd does not answer: %v", missing)
	}
}

// Every question package cluster's process asks has one answer: at any
// time, or only in a cluster; never both.
func TestEveryAskIsAnsweredOnce(t *testing.T) {
	asks := stringConsts(t, "../cluster", "Ask")
	if len(asks) < 20 {
		t.Fatalf("only %d questions read from package cluster", len(asks))
	}
	for name, a := range asks {
		always, clustered := askAlways[a] != nil, askClustered[a] != nil
		switch {
		case always && clustered:
			t.Errorf("%s is answered both at any time and only in a cluster", name)
		case !always && !clustered:
			t.Errorf("%s is not answered", name)
		}
	}
	for a := range askAlways {
		if !contains(asks, a) {
			t.Errorf("askAlways answers %q, which package cluster does not ask", a)
		}
	}
	for a := range askClustered {
		if !contains(asks, a) {
			t.Errorf("askClustered answers %q, which package cluster does not ask", a)
		}
	}
}

func contains(m map[string]string, v string) bool {
	for _, x := range m {
		if x == v {
			return true
		}
	}
	return false
}

func testCluster(t *testing.T) (*clusterCtl, string) {
	dir := t.TempDir()
	d := &daemon{lx: &platform.Linux{StateDir: dir}}
	c := &clusterCtl{d: d}
	d.cluster = c
	return c, dir
}

// The cluster channel's socket answers its own questions and nothing
// else; what only a member may be asked is refused to a gateway that is
// in no cluster.
func TestTheClusterSocketAnswersOnlyItsQuestions(t *testing.T) {
	c, _ := testCluster(t)
	if r := c.fromProcess(control.Request{Op: control.OpCommit}); r.OK || !strings.Contains(r.Error, "cluster channel only") {
		t.Errorf("a commit on the cluster socket: %+v", r)
	}
	if r := c.fromProcess(control.Request{Op: control.OpCluster, Sub: "rm -rf"}); r.OK || !strings.Contains(r.Error, "is not a request that the cluster channel can make") {
		t.Errorf("an unknown question: %+v", r)
	}
	for a := range askClustered {
		if r := c.fromProcess(control.Request{Op: control.OpCluster, Sub: a}); r.OK || r.Error != "this gateway is not in a cluster" {
			t.Errorf("%s asked of a gateway in no cluster: %+v", a, r)
		}
	}
}

// The ClusterCA's key is given to the new member only in the hour after
// it joined (M8, D293), and only by the established gateway.
func TestTheCAKeyOnlyInTheHourAfterAJoin(t *testing.T) {
	c, dir := testCluster(t)
	if _, err := identity.Ensure(dir, identity.Host{Name: "gw1"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ask := func() control.Response {
		return c.fromProcess(control.Request{Op: control.OpCluster, Sub: cluster.AskCAKey})
	}
	save := func(st cluster.State) {
		if err := cluster.SaveState(dir, &st); err != nil {
			t.Fatal(err)
		}
	}
	save(cluster.State{Mode: cluster.ModeClustered, Established: false, CAKeyUntil: time.Now().Add(time.Hour).Unix()})
	if r := ask(); r.OK {
		t.Error("the member that joined gave out the CA key")
	}
	save(cluster.State{Mode: cluster.ModeClustered, Established: true, CAKeyUntil: time.Now().Add(-time.Second).Unix()})
	if r := ask(); r.OK || !strings.Contains(r.Error, "only in the first hour after it joined") {
		t.Errorf("after the hour: %+v", r)
	}
	save(cluster.State{Mode: cluster.ModeClustered, Established: true, CAKeyUntil: time.Now().Add(time.Hour).Unix()})
	if r := ask(); !r.OK || len(r.Text) == 0 {
		t.Errorf("in the hour: %+v", r)
	}
}

// vgw restart ike is root's (D340): the API server, which asks for every
// role of the web interface, is refused, and nothing is restarted.
func TestRestartIKEIsRootsOnly(t *testing.T) {
	d := &daemon{lx: &platform.Linux{StateDir: t.TempDir()}}
	r := d.opRestart(control.Request{Op: control.OpRestart, Sub: control.RestartIKE, By: "alice"}, nil)
	if r.OK || !strings.Contains(r.Error, "only root on the gateway") {
		t.Errorf("by vgw-api: %+v", r)
	}
	r = d.opRestart(control.Request{Op: control.OpRestart, Sub: "routing", Root: true}, nil)
	if r.OK || !strings.Contains(r.Error, "nothing to restart") {
		t.Errorf("%+v", r)
	}
	if lockedOps[control.OpRestart] == nil {
		t.Error("not an operation of vgwd")
	}
}

// A bundle by its file on the gateway is root's on the console: vgw-api
// cannot name a file for root to read or write (M7, D293).
func TestABundleByItsFileIsRootsOnly(t *testing.T) {
	d := &daemon{lx: &platform.Linux{StateDir: t.TempDir()}}
	for _, sub := range []string{"export", "import", "show"} {
		r := d.opBundle(control.Request{Op: control.OpBundle, Sub: sub, Name: "/etc/shadow", Text: "passphrase"}, nil)
		if r.OK || !strings.Contains(r.Error, "only root on the console can use a bundle from its file on the gateway") {
			t.Errorf("%s by vgw-api: %+v", sub, r)
		}
	}
}
