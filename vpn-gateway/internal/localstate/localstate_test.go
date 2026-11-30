// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package localstate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "roswell")
	if _, err := Load(dir); !errors.Is(err, ErrNotConverted) {
		t.Fatalf("err = %v, want ErrNotConverted", err)
	}
	s := &State{Labels: map[string]Assignment{MgmtLabel: {Device: "enX0", MAC: "02:00:00:00:00:00"}}}
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := got.Management(); !ok || m.Device != "enX0" || m.MAC != "02:00:00:00:00:00" {
		t.Fatalf("management = %+v %v", m, ok)
	}
	fi, _ := os.Stat(filepath.Join(dir, FileName))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
	di, _ := os.Stat(dir)
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode = %v, want 0700", di.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}

func TestRejectsOtherVersion(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(`{"version": 99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("a file of another format version was accepted")
	}
}

// The two members of a cluster come to carry the same labels on
// interfaces of the same name (D197).
func TestTakeLabels(t *testing.T) {
	ports := []PortName{{"enX1", "02:00:00:00:00:01"}, {"enX2", "02:00:00:00:00:02"}, {"enX3", "02:00:00:00:00:03"}}
	s := &State{Labels: map[string]Assignment{"Mgmt": {Device: "enX0"}, "OUT-0001": {Device: "enX1", MAC: "02:00:00:00:00:01"}}}
	used := map[string]bool{}
	inUse := func(l string) bool { return used[l] }
	// A label from before records were kept is told with the oldest time.
	if got := s.SharedLabels(); len(got) != 1 || got["OUT-0001"].Device != "enX1" || got["OUT-0001"].At != 1 {
		t.Fatalf("%+v", got)
	}
	peer := map[string]LabelRec{
		"OUT-0001": {Device: "enX1", At: 1},   // the same on both: nothing to do
		"IN-0001":  {Device: "enX2", At: 100}, // given there: given here
		"IN-0002":  {Device: "enX9", At: 100}, // no such interface here
		"IN-0003":  {Device: "enX1", At: 100}, // the interface carries another label here
		"Mgmt-02":  {Device: "enX3", At: 100}, // a management label is each member's own
	}
	did, _ := s.TakeLabels(peer, ports, inUse)
	if len(did) != 1 || s.Labels["IN-0001"].Device != "enX2" || s.Labels["IN-0001"].MAC != "02:00:00:00:00:02" || len(s.Labels) != 3 {
		t.Fatalf("%v %+v", did, s.Labels)
	}
	// The labels with no free interface of that name here wait for an
	// admin: the member knows them, whatever its interfaces are called.
	if len(s.Waiting) != 2 || s.Waiting["IN-0002"] != "enX9" || s.Waiting["IN-0003"] != "enX1" {
		t.Fatalf("waiting: %v", s.Waiting)
	}
	if again, save := s.TakeLabels(peer, ports, inUse); len(again) != 0 || save {
		t.Fatalf("done twice: %v %v", again, save)
	}
	// What is told back is what the other member said: nothing bounces.
	if got := s.SharedLabels()["IN-0001"]; got != peer["IN-0001"] {
		t.Fatalf("%+v", got)
	}
	// Cleared there: cleared here, once the running configuration no longer uses it.
	peer["IN-0001"] = LabelRec{At: 200, Gone: true}
	used["IN-0001"] = true
	if did, _ := s.TakeLabels(peer, ports, inUse); len(did) != 0 || s.Labels["IN-0001"].Device != "enX2" {
		t.Fatalf("a label in use was cleared: %v", did)
	}
	used["IN-0001"] = false
	if did, _ := s.TakeLabels(peer, ports, inUse); len(did) != 1 || s.Labels["IN-0001"].Device != "" {
		t.Fatalf("%v %+v", did, s.Labels)
	}
	// What was done here later than there stays.
	s.NoteLabel("IN-0001", "enX3", 300)
	s.Labels["IN-0001"] = Assignment{Device: "enX3"}
	if did, _ := s.TakeLabels(peer, ports, inUse); len(did) != 0 || s.Labels["IN-0001"].Device != "enX3" {
		t.Fatalf("an older clearing undid a newer label: %v", did)
	}
	// A label that is on another interface here is not moved.
	peer["OUT-0001"] = LabelRec{Device: "enX2", At: 400}
	if did, _ := s.TakeLabels(peer, ports, inUse); len(did) != 0 || s.Labels["OUT-0001"].Device != "enX1" {
		t.Fatalf("a label was moved: %v", did)
	}
}

// A VLAN made or deleted on one cluster member is made or deleted on the
// other: on the Ethernet interface that carries the same label, or of the
// same name when it has no label (D199).
func TestTakeVLANs(t *testing.T) {
	s := &State{Labels: map[string]Assignment{"IN-0001": {Device: "eth5"}}}
	var made, removed []string
	mk := func(parent string, id int) (string, error) {
		made = append(made, fmt.Sprintf("%s.%d", parent, id))
		return fmt.Sprintf("%s.%d", parent, id), nil
	}
	rm := func(device string) error { removed = append(removed, device); return nil }
	parents := []string{"eth5", "enX2"}
	peer := map[string]VLANRec{
		"enX9/2011": {Parent: "enX9", Label: "IN-0001", ID: 2011, At: 10}, // by the label: this member's eth5
		"enX2/100":  {Parent: "enX2", ID: 100, At: 10},                    // no label: by the name
		"eth7/200":  {Parent: "eth7", ID: 200, At: 10},                    // no label, no such name: it waits
		"enX4/300":  {Parent: "enX4", Label: "OUT-0009", ID: 300, At: 10}, // a label this member does not have: it waits
	}
	did, save := s.TakeVLANs(peer, parents, nil, mk, rm)
	if len(did) != 2 || !save || len(s.VLANs) != 2 || strings.Join(made, " ") != "enX2.100 eth5.2011" || len(s.WaitingVLANs) != 2 {
		t.Fatalf("%v made %v waiting %+v", did, made, s.WaitingVLANs)
	}
	if did, save := s.TakeVLANs(peer, parents, nil, mk, rm); len(did) != 0 || save || len(made) != 2 {
		t.Fatalf("done twice: %v", did)
	}
	// What this member tells back names its own interface and the same
	// label: the other member finds its own VLAN by it and makes nothing.
	if got := s.SharedVLANs()["eth5/2011"]; got.Label != "IN-0001" || got.ID != 2011 {
		t.Fatalf("%+v", got)
	}
	back := &State{Labels: map[string]Assignment{"IN-0001": {Device: "enX9"}}, VLANs: []VLAN{{Parent: "enX9", ID: 2011, Device: "enX9.2011"}}}
	if did, _ := back.TakeVLANs(s.SharedVLANs(), []string{"enX9", "enX2"}, nil, mk, rm); len(did) != 1 || len(made) != 3 || made[2] != "enX2.100" || len(back.VLANs) != 2 {
		t.Fatalf("the other member made the same VLAN again, or not the one it lacked: %v %v", did, made)
	}
	// Deleted there: deleted here once no label is on it.
	peer["enX9/2011"] = VLANRec{Parent: "enX9", Label: "IN-0001", ID: 2011, At: 20, Gone: true}
	s.Labels["IN-0005"] = Assignment{Device: "eth5.2011"}
	if did, _ := s.TakeVLANs(peer, parents, nil, mk, rm); len(did) != 0 || len(s.VLANs) != 2 {
		t.Fatalf("a VLAN that carries a label was deleted: %v", did)
	}
	delete(s.Labels, "IN-0005")
	if did, _ := s.TakeVLANs(peer, parents, nil, mk, rm); len(did) != 1 || len(s.VLANs) != 1 || len(removed) != 1 || removed[0] != "eth5.2011" {
		t.Fatalf("%v %+v %v", did, s.VLANs, removed)
	}
	// Deleted together with the label of its interface: the label is gone
	// here by the time the VLAN is looked for, and it is still found.
	both := &State{Labels: map[string]Assignment{}, VLANs: []VLAN{{Parent: "eth5", ID: 300, Device: "eth5.300"}}}
	gone := map[string]VLANRec{"enX9/300": {Parent: "enX9", Label: "IN-0001", ID: 300, At: 50, Gone: true}}
	if did, _ := both.TakeVLANs(gone, parents, map[string]string{"IN-0001": "eth5"}, mk, rm); len(did) != 1 || len(both.VLANs) != 0 {
		t.Fatalf("a VLAN deleted with its interface's label was left: %v", did)
	}
	// A VLAN of that number made here by hand on another interface is
	// taken to be the one that waited.
	s.VLANs = append(s.VLANs, VLAN{Parent: "enX2", ID: 200, Device: "enX2.200"})
	if _, _ = s.TakeVLANs(peer, parents, nil, mk, rm); len(s.WaitingVLANs) != 1 || s.WaitingVLANs[0].ID != 300 {
		t.Fatalf("waiting: %+v", s.WaitingVLANs)
	}
}
