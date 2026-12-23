// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package localstate holds what belongs to this one machine and is never
// synchronised or carried to other hardware: which device is the management
// interface and which device carries each interface label (SPEC §4, D38).
package localstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"roswell-vpn-gateway/internal/label"
	"roswell-vpn-gateway/internal/platform"
)

// FileName is the state file inside the platform's state directory.
const FileName = "local.json"

// Version of the file format.
const Version = 1

// MgmtLabel is the label of the management interface (D39).
const MgmtLabel = "Mgmt"

// Assignment ties a label to a device on this machine. The MAC address is
// recorded so that a swapped card is noticed (D68).
type Assignment struct {
	Device string `json:"device"`
	MAC    string `json:"mac"`
}

// VLAN is a VLAN sub-interface: the Ethernet device it is on, its number,
// and the name of the device it is.
type VLAN struct {
	Parent string `json:"parent"`
	ID     int    `json:"id"`
	Device string `json:"device"`
}

// State is the content of the file.
type State struct {
	Version int                   `json:"version"`
	Labels  map[string]Assignment `json:"labels"`
	// VLANs are the VLAN sub-interfaces made on this machine's Ethernet
	// interfaces (D189). Each is a device of its own that takes a label.
	VLANs []VLAN `json:"vlans,omitempty"`
	// ClearAfter are labels to clear as soon as the running configuration
	// no longer uses them: an interface was deleted, and the commit that
	// puts the deletion in force also frees its label (D194).
	ClearAfter []string `json:"clear_after,omitempty"`
	// LabelLog records when each Outside or Inside label was last given
	// or cleared on either cluster member, so that the two members come to
	// carry the same labels on interfaces of the same name (D197).
	LabelLog map[string]LabelRec `json:"label_log,omitempty"`
	// Waiting are labels the other member has given that this member has
	// no interface of the same name for: label to the other member's
	// device. Each waits for an admin to give it to an interface here.
	Waiting map[string]string `json:"waiting,omitempty"`
	// VLANLog records when each VLAN was last made or deleted on either
	// cluster member, by the name of its Ethernet interface and its number
	// (D199). WaitingVLANs are VLANs the other member has for which this
	// one has no Ethernet interface of the same name.
	VLANLog      map[string]VLANRec `json:"vlan_log,omitempty"`
	WaitingVLANs []VLAN             `json:"waiting_vlans,omitempty"`
	// Swap lists the swap areas the product encrypts at every start (D98).
	Swap []platform.SwapRecord `json:"swap,omitempty"`
}

// ErrNotConverted means the machine has no state file yet.
var ErrNotConverted = errors.New("this machine is not converted to a gateway (there is no local state)")

// Management returns the management interface assignment.
func (s *State) Management() (Assignment, bool) {
	a, ok := s.Labels[MgmtLabel]
	return a, ok && a.Device != ""
}

// Further management interfaces carry the labels Mgmt-02, Mgmt-03, …
// (D177): ports the admin put into the management routing instance beside
// the first one, which keeps the label Mgmt and cannot be taken out.
var reMgmtMore = regexp.MustCompile(`^Mgmt-(0[2-9]|[1-9][0-9])$`)

// IsMgmtMore reports whether the label is that of a further management interface.
func IsMgmtMore(label string) bool { return reMgmtMore.MatchString(label) }

// ManagementMore returns the further management interfaces, by label.
func (s *State) ManagementMore() (labels []string, devices []string) {
	for l := range s.Labels {
		if IsMgmtMore(l) && s.Labels[l].Device != "" {
			labels = append(labels, l)
		}
	}
	sort.Strings(labels)
	for _, l := range labels {
		devices = append(devices, s.Labels[l].Device)
	}
	return labels, devices
}

// NextMgmtLabel returns the first label for a further management
// interface that is not in use.
func (s *State) NextMgmtLabel() string {
	for n := 2; n < 100; n++ {
		l := fmt.Sprintf("Mgmt-%02d", n)
		if _, used := s.Labels[l]; !used {
			return l
		}
	}
	return ""
}

// Load reads the state from dir.
func Load(dir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotConverted
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	if s.Version != Version {
		return nil, fmt.Errorf("%s: the format version is %d, but this program reads version %d", FileName, s.Version, Version)
	}
	if s.Labels == nil {
		s.Labels = map[string]Assignment{}
	}
	s.canon()
	return &s, nil
}

// Save writes the state to dir, replacing the file in one step.
func Save(dir string, s *State) error {
	s.Version = Version
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, FileName+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, FileName))
}

// LabelRec is the last thing done to a label: given to a device, or
// cleared (Gone), and when, in nanoseconds since 1970.
type LabelRec struct {
	Device string `json:"device,omitempty"`
	At     int64  `json:"at"`
	Gone   bool   `json:"gone,omitempty"`
}

var reShared = regexp.MustCompile(`^(OUT|IN)-[0-9]{4}$`)

// canon writes the labels of the form of before D202 (OUT-01) the way
// they are written now (OUT-0001), wherever the state names one.
func (s *State) canon() {
	for l, a := range s.Labels {
		if c := label.Canon(l); c != l {
			delete(s.Labels, l)
			s.Labels[c] = a
		}
	}
	for l, r := range s.LabelLog {
		if c := label.Canon(l); c != l {
			delete(s.LabelLog, l)
			s.LabelLog[c] = r
		}
	}
	for l, d := range s.Waiting {
		if c := label.Canon(l); c != l {
			delete(s.Waiting, l)
			s.Waiting[c] = d
		}
	}
	for i, l := range s.ClearAfter {
		s.ClearAfter[i] = label.Canon(l)
	}
	for k, r := range s.VLANLog {
		r.Label = label.Canon(r.Label)
		s.VLANLog[k] = r
	}
}

// SharedLabel reports whether a label is one the two cluster members keep
// in step: an Outside or Inside label. Management labels are each
// member's own.
func SharedLabel(label string) bool { return reShared.MatchString(label) }

// NoteLabel records that a label was given to a device, or cleared when
// the device is empty.
func (s *State) NoteLabel(label, device string, at int64) {
	if !SharedLabel(label) {
		return
	}
	if s.LabelLog == nil {
		s.LabelLog = map[string]LabelRec{}
	}
	s.LabelLog[label] = LabelRec{Device: device, At: at, Gone: device == ""}
}

// SharedLabels is what this member tells the other about its labels: the
// record of each, and for a label that was given before records were kept,
// a record older than any other.
func (s *State) SharedLabels() map[string]LabelRec {
	out := map[string]LabelRec{}
	for l, r := range s.LabelLog {
		if SharedLabel(l) {
			out[l] = r
		}
	}
	for l, a := range s.Labels {
		if _, has := out[l]; !has && SharedLabel(l) && a.Device != "" {
			out[l] = LabelRec{Device: a.Device, At: 1}
		}
	}
	return out
}

// PortName is an interface of this machine, for TakeLabels.
type PortName struct{ Name, MAC string }

// TakeLabels brings this member's labels up to the other member's (D197).
// A label the other member gave to an interface more recently than
// anything recorded here is given to the interface of the same name, when
// this machine has one that carries no label. A label it cleared more
// recently is cleared here, unless inUse says the running configuration
// still uses it; that is tried again at the next visit. A label that is on
// another interface here, or whose interface this machine does not have,
// is left alone. A label that could not be given, because this machine has
// no free interface of that name, is kept as waiting: the member knows it
// and an admin gives it to an interface (two machines whose interfaces are
// named differently). It returns what was done, in words, and whether
// anything is to be saved.
func (s *State) TakeLabels(peer map[string]LabelRec, ports []PortName, inUse func(label string) bool) ([]string, bool) {
	var did []string
	before := fmt.Sprint(s.Waiting)
	wait := map[string]string{}
	mine := s.SharedLabels()
	labelOf := map[string]string{}
	for l, a := range s.Labels {
		labelOf[a.Device] = l
	}
	names := make([]string, 0, len(peer))
	for l := range peer {
		names = append(names, l)
	}
	sort.Strings(names)
	for _, label := range names {
		theirs := peer[label]
		if !SharedLabel(label) {
			continue // a member of a release before D202 tells labels this one does not have
		}
		if ours, ok := mine[label]; ok && ours.At >= theirs.At {
			continue
		}
		have, has := s.Labels[label]
		has = has && have.Device != ""
		switch {
		case theirs.Gone:
			if has {
				if inUse(label) {
					continue
				}
				delete(s.Labels, label)
				did = append(did, fmt.Sprintf("label %s cleared: the other member cleared it", label))
			}
		case has && have.Device == theirs.Device:
			// The same here already.
		case has:
			continue // on another interface here: an admin's to settle
		default:
			var port *PortName
			for i := range ports {
				if ports[i].Name == theirs.Device {
					port = &ports[i]
				}
			}
			if port == nil || labelOf[port.Name] != "" {
				wait[label] = theirs.Device
				continue
			}
			s.Labels[label] = Assignment{Device: port.Name, MAC: port.MAC}
			labelOf[port.Name] = label
			did = append(did, fmt.Sprintf("label %s given to %s: the other member gave it to its %s", label, port.Name, theirs.Device))
		}
		if s.LabelLog == nil {
			s.LabelLog = map[string]LabelRec{}
		}
		s.LabelLog[label] = theirs
	}
	s.Waiting = nil
	if len(wait) > 0 {
		s.Waiting = wait
	}
	return did, len(did) > 0 || fmt.Sprint(s.Waiting) != before
}

// VLANRec is the last thing done to a VLAN: made, or deleted (Gone), and
// when. Parent is the Ethernet interface as the member that tells it names
// it; Label is the label that interface carries there, if it has one. The
// other member finds its own interface by the label, which is the same on
// both, and by the name only when there is no label (D199).
type VLANRec struct {
	Parent string `json:"parent"`
	Label  string `json:"label,omitempty"`
	ID     int    `json:"id"`
	At     int64  `json:"at"`
	Gone   bool   `json:"gone,omitempty"`
}

func vlanKey(parent string, id int) string { return fmt.Sprintf("%s/%d", parent, id) }

// labelOn is the Outside or Inside label a device carries, or "".
func (s *State) labelOn(device string) string {
	for l, a := range s.Labels {
		if a.Device == device && SharedLabel(l) {
			return l
		}
	}
	return ""
}

// NoteVLAN records that a VLAN was made or deleted here.
func (s *State) NoteVLAN(parent string, id int, gone bool, at int64) {
	if s.VLANLog == nil {
		s.VLANLog = map[string]VLANRec{}
	}
	s.VLANLog[vlanKey(parent, id)] = VLANRec{Parent: parent, Label: s.labelOn(parent), ID: id, At: at, Gone: gone}
}

// SharedVLANs is what this member tells the other about its VLANs: the
// record of each, with the label its Ethernet interface carries now.
func (s *State) SharedVLANs() map[string]VLANRec {
	out := map[string]VLANRec{}
	for k, r := range s.VLANLog {
		out[k] = r
	}
	for _, v := range s.VLANs {
		k := vlanKey(v.Parent, v.ID)
		r, has := out[k]
		if !has {
			r = VLANRec{Parent: v.Parent, ID: v.ID, At: 1}
		}
		r.Label = s.labelOn(v.Parent)
		out[k] = r
	}
	return out
}

// TakeVLANs brings this member's VLANs up to the other member's (D199). A
// VLAN the other member made more recently than anything recorded here is
// made on this member's Ethernet interface that carries the same label,
// or, when the other member's has no label, on the one of the same name;
// parents are the interfaces a VLAN may be made on. When there is none, it
// waits for an admin to make it. A VLAN the other member deleted more
// recently is deleted here, unless a label is on it; that is tried again
// at the next visit. make and remove do the work on the machine. It
// returns what was done and whether anything is to be saved.
//
// was is where each label was before the labels of this visit were taken:
// a VLAN deleted together with the label of its interface is still found.
func (s *State) TakeVLANs(peer map[string]VLANRec, parents []string, was map[string]string, make func(parent string, id int) (string, error), remove func(device string) error) ([]string, bool) {
	var did []string
	before := fmt.Sprint(s.WaitingVLANs)
	mine := s.SharedVLANs()
	isParent := map[string]bool{}
	for _, p := range parents {
		isParent[p] = true
	}
	var wait []VLAN
	keys := []string{}
	for k := range peer {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		theirs := peer[k]
		if theirs.ID < 1 || theirs.ID > 4094 || k != vlanKey(theirs.Parent, theirs.ID) {
			continue
		}
		if ours, ok := mine[k]; ok && ours.At >= theirs.At {
			continue
		}
		// This member's interface for it: by the label, else by the name.
		parent := ""
		if theirs.Label != "" {
			if a, ok := s.Labels[theirs.Label]; ok && isParent[a.Device] {
				parent = a.Device
			} else if d := was[theirs.Label]; isParent[d] {
				parent = d
			}
		} else if isParent[theirs.Parent] {
			parent = theirs.Parent
		}
		at, anywhere := -1, false
		for i, v := range s.VLANs {
			if v.ID == theirs.ID {
				anywhere = true
				if v.Parent == parent {
					at = i
				}
			}
		}
		switch {
		case theirs.Gone && at >= 0:
			device, labelled := s.VLANs[at].Device, false
			for _, a := range s.Labels {
				labelled = labelled || a.Device == device
			}
			if labelled {
				continue
			}
			if err := remove(device); err != nil {
				continue
			}
			s.VLANs = append(s.VLANs[:at], s.VLANs[at+1:]...)
			did = append(did, fmt.Sprintf("VLAN %d on %s deleted: the other member deleted it", theirs.ID, parent))
		case theirs.Gone, at >= 0:
			// Nothing to do here; the record is taken over.
		case parent == "":
			// No interface to make it on. A VLAN of that number that an
			// admin made here on another interface is taken to be it.
			if !anywhere {
				wait = append(wait, VLAN{Parent: theirs.Parent, ID: theirs.ID, Device: theirs.Label})
			}
			continue
		default:
			device, err := make(parent, theirs.ID)
			if err != nil {
				wait = append(wait, VLAN{Parent: theirs.Parent, ID: theirs.ID, Device: theirs.Label})
				continue
			}
			s.VLANs = append(s.VLANs, VLAN{Parent: parent, ID: theirs.ID, Device: device})
			did = append(did, fmt.Sprintf("VLAN %d made on %s: the other member made it", theirs.ID, parent))
		}
		if s.VLANLog == nil {
			s.VLANLog = map[string]VLANRec{}
		}
		s.VLANLog[k] = theirs
	}
	s.WaitingVLANs = wait
	return did, len(did) > 0 || fmt.Sprint(s.WaitingVLANs) != before
}
