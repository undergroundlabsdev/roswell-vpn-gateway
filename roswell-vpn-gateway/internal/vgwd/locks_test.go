// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"
)

// vgwd answers one operation at a time under d.mu, and whatever runs then
// must not take d.mu again: "vgw cluster leave" did, and vgwd answered
// nobody any more (D365). Its test called the function behind the operation
// and not the operation. This reads vgwd's source instead and follows every
// call that is made while a lock is held, through the tables of operations
// too: no lock is taken twice, and no two are taken in both orders.
func TestNoLockIsTakenTwice(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for name, f := range pkgs["vgwd"].Files {
		if !strings.HasSuffix(name, "_test.go") {
			files = append(files, f)
		}
	}
	found, seen := lockFaults(fset, files)
	for _, f := range found {
		t.Error(f)
	}
	// That it sees anything at all.
	for _, want := range []string{fmt.Sprintf("lockedOps: %d", len(lockedOps)), fmt.Sprintf("askAlways: %d", len(askAlways)), fmt.Sprintf("askClustered: %d", len(askClustered)),
		"daemon.mu > clusterCtl.mu", "daemon.mu > accountsSync.mu", "backupMu > daemon.mu"} {
		if !slices.Contains(seen, want) {
			t.Errorf("%s is not among what was found: %v", want, seen)
		}
	}
}

// And it finds each of the faults it is there for.
func TestTheLockFaultsAreFound(t *testing.T) {
	const head = `package p
import ("sync"; "time")
type d struct { mu sync.Mutex; c *c }
type c struct { mu sync.Mutex; d *d }
var ops = map[string]func(*d){"a": (*d).op}
func (x *d) locked(n string) { x.mu.Lock(); defer x.mu.Unlock(); if f := ops[n]; f != nil { f(x) } }
`
	for name, body := range map[string]string{
		"": `func (x *d) op() { go x.c.back(); time.AfterFunc(1, func() { x.c.back() }); x.c.one() }
func (x *c) back() { x.d.mu.Lock(); x.d.mu.Unlock(); x.one() }
func (x *c) one() { x.mu.Lock(); if x.d == nil { x.mu.Unlock(); return }; x.mu.Unlock(); x.mu.Lock(); x.mu.Unlock() }`,
		"d.mu is taken again": `func (x *d) op() { x.c.one() }
func (x *c) one() { x.d.mu.Lock(); x.d.mu.Unlock() }`,
		"c.mu is taken again": `func (x *d) op() { x.c.mu.Lock(); if x.c.d == nil { x.c.mu.Unlock(); return }; func() { x.c.one() }() }
func (x *c) one() { x.mu.Lock(); x.mu.Unlock() }`,
		"both orders": `func (x *d) op() { x.c.mu.Lock(); x.c.mu.Unlock() }
func (x *c) one() { x.mu.Lock(); defer x.mu.Unlock(); x.d.locked("a") }`,
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "p.go", head+body, 0)
		if err != nil {
			t.Fatal(err)
		}
		found, _ := lockFaults(fset, []*ast.File{f})
		if all := strings.Join(found, "\n"); (name == "") != (all == "") || !strings.Contains(all, name) {
			t.Errorf("%q: found %q", name, all)
		}
	}
}

// withTheLock are called by other packages with d.mu held: the engine and
// the keeper of the host names ask them during an apply.
var withTheLock = []string{"from", "creds", "certKey", "trustedCA", "runningWants", "namesChanged"}

// nothing stands for the packages a source imports: the locks and the
// functions of the package itself are all that is looked at.
type nothing struct{}

func (nothing) Import(p string) (*types.Package, error) {
	pkg := types.NewPackage(p, path.Base(p))
	pkg.MarkComplete()
	return pkg, nil
}

type lockWalk struct {
	info   *types.Info
	fset   *token.FileSet
	bodies map[types.Object]*ast.BlockStmt
	tables map[types.Object][]types.Object // functions kept in a package variable
	owner  map[types.Object]string         // the type a field belongs to
	takes  map[types.Object]map[types.Object]bool
	edges  map[[2]types.Object]string
	found  []string
}

// lockFaults returns the faults, and what it saw: the locks, those taken
// while another is held, and how many functions each table holds.
func lockFaults(fset *token.FileSet, files []*ast.File) (found, seen []string) {
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: nothing{}, Error: func(error) {}}
	pkg, _ := conf.Check("p", fset, files, info)
	w := &lockWalk{info: info, fset: fset, bodies: map[types.Object]*ast.BlockStmt{}, tables: map[types.Object][]types.Object{},
		owner: map[types.Object]string{}, takes: map[types.Object]map[types.Object]bool{}, edges: map[[2]types.Object]string{}}
	for _, n := range pkg.Scope().Names() {
		if tn, ok := pkg.Scope().Lookup(n).(*types.TypeName); ok {
			if st, ok := tn.Type().Underlying().(*types.Struct); ok {
				for i := range st.NumFields() {
					w.owner[st.Field(i)] = n
				}
			}
		}
	}
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				w.bodies[info.Defs[d.Name]] = d.Body
			case *ast.GenDecl:
				for _, s := range d.Specs {
					vs, ok := s.(*ast.ValueSpec)
					for i := 0; ok && i < len(vs.Values); i++ {
						ast.Inspect(vs.Values[i], func(n ast.Node) bool {
							if fn := methodOf(pkg, n); fn != nil {
								w.tables[info.Defs[vs.Names[i]]] = append(w.tables[info.Defs[vs.Names[i]]], fn)
							}
							return true
						})
					}
				}
			}
		}
	}
	// What each function takes, itself or by what it calls, until nothing
	// is added; then once more for what is taken while something is held.
	for more := true; more; {
		more = false
		for fn, body := range w.bodies {
			got := map[types.Object]bool{}
			w.stmts(body, map[types.Object]bool{}, got, false)
			if len(got) > len(w.takes[fn]) {
				w.takes[fn], more = got, true
			}
		}
	}
	for fn, body := range w.bodies {
		held := map[types.Object]bool{}
		if slices.Contains(withTheLock, fn.Name()) {
			for f, o := range w.owner {
				if o == "daemon" && f.Name() == "mu" {
					held[f] = true
				}
			}
		}
		w.stmts(body, held, map[types.Object]bool{}, true)
	}
	for e, at := range w.edges {
		seen = append(seen, w.name(e[0]), w.name(e[1]), w.name(e[0])+" > "+w.name(e[1]))
		if back, ok := w.edges[[2]types.Object{e[1], e[0]}]; ok && w.name(e[0]) < w.name(e[1]) {
			w.found = append(w.found, w.name(e[0])+" and "+w.name(e[1])+" are taken in both orders: "+at+", "+back)
		}
	}
	for tab, fns := range w.tables {
		seen = append(seen, fmt.Sprintf("%s: %d", tab.Name(), len(fns)))
	}
	slices.Sort(w.found)
	return slices.Compact(w.found), seen
}

// methodOf is the function that a method expression names, (*daemon).opShow:
// the checker, to which the types of other packages are unknown, does not
// say.
func methodOf(pkg *types.Package, n ast.Node) types.Object {
	sel, ok := n.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	par, ok := sel.X.(*ast.ParenExpr)
	if !ok {
		return nil
	}
	star, ok := par.X.(*ast.StarExpr)
	if !ok {
		return nil
	}
	id, ok := star.X.(*ast.Ident)
	if !ok || pkg.Scope().Lookup(id.Name) == nil {
		return nil
	}
	fn, _, _ := types.LookupFieldOrMethod(types.NewPointer(pkg.Scope().Lookup(id.Name).Type()), true, pkg, sel.Sel.Name)
	return fn
}

func (w *lockWalk) name(l types.Object) string {
	if o := w.owner[l]; o != "" {
		return o + "." + l.Name()
	}
	return l.Name()
}

// lock is the lock that a call takes or lets go.
func (w *lockWalk) lock(call *ast.CallExpr) (l types.Object, what string) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !slices.Contains([]string{"Lock", "RLock", "TryLock", "Unlock", "RUnlock"}, sel.Sel.Name) {
		return nil, ""
	}
	switch x := sel.X.(type) {
	case *ast.Ident:
		l = w.info.Uses[x]
	case *ast.SelectorExpr:
		l = w.info.Uses[x.Sel]
	}
	return l, strings.TrimPrefix(sel.Sel.Name, "R")
}

// stmts walks through code in its order. A branch begins with what is held
// before it, and what follows goes on with that: a branch that lets a lock
// go returns, or takes it again.
func (w *lockWalk) stmts(n ast.Node, held, got map[types.Object]bool, say bool) {
	take := func(l types.Object, at token.Pos, by string) {
		got[l] = true
		for h := range held {
			where := w.fset.Position(at).String()
			switch {
			case !say:
			case h == l:
				w.found = append(w.found, where+": "+w.name(l)+" is taken again by whom holds it"+by)
			default:
				w.edges[[2]types.Object{h, l}] = where
			}
		}
	}
	ast.Inspect(n, func(x ast.Node) bool {
		switch x := x.(type) {
		case *ast.GoStmt:
			w.stmts(x.Call.Fun, map[types.Object]bool{}, map[types.Object]bool{}, say)
			return false
		case *ast.DeferStmt:
			if l, _ := w.lock(x.Call); l != nil {
				return false // until the end
			}
		case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause:
			if x != n {
				w.stmts(x, maps.Clone(held), got, say)
				return false
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "AfterFunc" {
				w.stmts(x.Args[1], map[types.Object]bool{}, map[types.Object]bool{}, say)
				return false
			}
			if l, what := w.lock(x); l != nil {
				switch what {
				case "Lock", "TryLock":
					take(l, x.Pos(), "")
					held[l] = true
				case "Unlock":
					delete(held, l)
				}
				return false
			}
		case *ast.Ident:
			// A function that is named is taken as called: directly, or by
			// who is given it. One of a table as well, where the table is
			// looked into.
			o := w.info.Uses[x]
			for _, fn := range append([]types.Object{o}, w.tables[o]...) {
				for l := range w.takes[fn] {
					take(l, x.Pos(), ", through "+fn.Name())
				}
			}
		}
		return true
	})
}
