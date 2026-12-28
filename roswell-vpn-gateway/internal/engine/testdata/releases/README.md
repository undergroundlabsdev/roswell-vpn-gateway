# Configurations of earlier releases (D273)

`TestReleasesGiveTheSameOutput` reads each directory here. A directory is one
release:

- `shared.yaml`: a configuration file as that release wrote it. Every secret
  in it is replaced by a made-up value.
- `local-<gateway>.json`: which interface carries which label on each gateway.
- `peers.json`: the address in use for each peer that is configured by name.
- `expected-<gateway>.txt`: everything a commit gives the operating system on
  that gateway: addresses, routes, the routing daemon's configuration, each
  IKE daemon's, the packet filter, failover, LLDP, SNMP.
- `expected-time-<gateway>.txt`: the time servers that a commit gives chrony
  on that gateway (D372). Only from 1.12.3: before, a commit gave chrony
  nothing. The test compares it where the file exists.

The test fails when this program cannot read a `shared.yaml`, refuses it, or
gives the operating system anything else than `expected-<gateway>.txt`. Such a
difference is what an upgrade would change on a running gateway.

## At each release

Add a directory named after the release, with a configuration that uses what
the release added, and record it:

    ROSWELL_RECORD=<release> go test ./internal/engine -run TestReleases

## When a difference is wanted

It is a decision: an entry in `DECISIONS.md` that says what an upgrade does to
a running gateway (which daemons restart, which tunnels or sessions are
negotiated again). Record the release's directory again in the same commit.

## What is here

- `1.14.0`: the configuration of `1.13.2` with the keys that 1.13.2 and
  1.14.0 added: a time zone on each gateway (`time_zone`, D389; the
  expected time file has it), OSPF on gw1 that is passive by default with
  one interface that is not (`passive: false`, D389) and that redistributes
  the kernel's routes (D389), and a route map rule with
  `set_large_communities_mode: add` (D390), which gives the routing daemon
  what `set_large_communities_additive: true` gave it. The output differs
  from that of `1.13.2` only in gw1's OSPF, as the configuration does. 1.14.0
  changes pages, commands and words (D390 to D393), and nothing that a
  commit gives the operating system: the directories before are as they
  were.
- `1.13.2`: the configuration of `1.13.1`, and its output is 1.13.1's to
  the letter. 1.13.2 has fixes (D388: an update removes the old kernels
  and empties the package cache; D389: the faults of function that the
  structure review found); no IKE daemon and no routing daemon restarts at
  the upgrade. The configuration does not use the keys that D389 added
  (`time_zone`, `passive: false`): the next release's does.
- `1.13.1`: the configuration of `1.13.0`, and its output is 1.13.0's to
  the letter. 1.13.1 has only fixes (D386); no IKE daemon and no routing
  daemon restarts at the upgrade.
- `1.13.0`: the configuration of `1.12.3`, and its output is 1.12.3's to
  the letter. The updates, alerts and domain of 1.13.0 (D374 to D376) are
  not in the configuration that the engine writes out.
- `1.12.3`: the configuration of `1.12.2`, with time servers on
  `roswell-gw1` (`time_servers`, D372); `roswell-gw2` has none set and
  gets the ntp.org pool. `expected-roswell-gw*.txt` is 1.12.2's to the
  letter. The time servers are in `expected-time-<gateway>.txt`, new with
  this release. 1.12.3 gives chrony the gateway's time servers at each
  commit, and at the start after the upgrade: a gateway with none set
  changes from Debian's pool and the time servers of DHCP to the ntp.org
  pool. No IKE daemon and no routing daemon restarts.
- `1.12.0`: the configuration of `1.11.3` again, and its output is 1.11.3's
  to the letter. 1.12.0 carries D361 to D365 (the rest of the security
  scan's fixes and what two reviews found in them) and D366: logins, SSH by
  key, the PKI, the cluster's CA, backups and what is shown. None of it is
  part of what a commit gives the operating system, so an upgrade restarts
  no IKE daemon and no routing daemon.
- `1.11.3`: the configuration of `1.11.2` again, and its output is 1.11.2's
  to the letter. 1.11.3 carries D359 (the first round of the security
  scan's fixes): what it refuses, an address with a zone or an import over
  a trusted CA, is in no configuration that worked; and D360 (the setup
  wizard's DHCP client outlives the wizard).
- `1.11.2`: the configuration of `1.11.1` again, and its output is 1.11.1's
  to the letter. 1.11.2 carries D357 (the install disc's BIOS boot menu and
  the setup wizard's list of default gateways) and D358 (`vgw show` alone),
  none of which is part of what a commit gives the operating system.
- `1.11.1`: the configuration of `1.11.0` again. 1.11.1 changes what every
  VPN Connection that starts by itself gives its IKE daemon:
  `close_action = trap` where it was `close_action = start` (D355): the
  daemon no longer starts such a tunnel again by itself when the peer
  closes it; vgwd does, when the tunnel is gone, and also after a peer
  refused it, and closes a second IKE SA. Every directory's expected files
  were recorded again for it, that line alone. At the upgrade each such
  VPN Connection's CHILD SA is closed and negotiated again once, as the
  daemon is given the changed child (its IKE SA stays). Nothing else
  changes: the web certificate's names (D355) and the masked `vgw show`
  are not part of what a commit gives the operating system.
- `1.11.0`: the configuration of `1.10.0` again, and its output is
  1.10.0's (so 1.9.2's) to the letter. 1.11.0 carries D347: it requires the
  project's FRR 10.7.1 and retires the workarounds of D338 (the start order
  in FRR's daemons file, which this test does not render) and D343 (a
  removed Virtual Router's device is deleted again, which happens only when
  an instance leaves the configuration, not in what one configuration
  gives); neither changes what a configuration gives the IKE daemons, FRR
  or the packet filter. The watchdog's fix (D348) and the notes of D346
  and D349 give nothing here either. First recorded on a branch made from
  1.9.2;
  recorded again from 1.10.0's configuration (the same as 1.9.2's) at the
  merge: unchanged, and the same as 1.10.0's expected files byte for byte.
- `1.10.0`: the configuration of `1.9.2` again, and its output is 1.9.2's
  to the letter. 1.10.0 carries 1.9.3's package fix (D344) and adds ML-DSA
  to the PKI (D345, D346): the key of a CA or certificate, and an IKE daemon
  given an ML-DSA certificate takes larger messages (`max_packet` in its
  strongswan.conf, which this test does not render; a daemon with none
  keeps its settings of before). A configuration names certificates by
  name, so what it gives is the same. The peer constraint of D346
  (`auth = mldsa...-identity` in the remote section) is rendered only for
  a VPN Connection whose own certificate is ML-DSA, which the lab's
  configuration has none of (and this test gives the renderer no keys);
  the web interface's certificates (`web_certificates` in a gateway's
  section) are not part of what a commit gives the operating system here.
  Recorded again after D346: unchanged. Not published: folded into
  1.11.0.
- `1.9.3`: the configuration of `1.9.2` again, and its output is 1.9.2's
  to the letter. 1.9.3 changes only the package's scripts: dpkg forgets
  the conffile 1.9.2 no longer has, the old watchdog's AppArmor profile
  (D344). Not published: folded into 1.10.0.
- `1.9.2`: the configuration of `1.9.1` again, and its output is 1.9.1's
  to the letter. 1.9.2 carries D334 to D343: vtysh without a history file
  (D334), the watchdog's restart timing (D335), /usr/sbin in every login
  shell's PATH (D336), bash completion (D337), FRR's start order in its
  daemons file (D338), six small fixes (D339; the IKE daemons' one syslog
  logger is in their strongswan.conf, which this test does not render),
  the dpkg trigger and `vgw restart ike` (D340), the watchdog renamed
  (D341), own CAs' CRLs signed again (D342) and a removed Virtual Router's
  device kept until the next boot (D343). None changes what a
  configuration gives the IKE daemons, FRR or the packet filter.
- `1.9.1`: the configuration of `1.9.0` again; 1.9.1 carries D331 to D333
  (a commit closes the tunnels it ends before the packet filter, vgwd
  starts without a name server, the built-in profiles revised); the lab's
  configuration names the built-ins by their old names, and its output is
  the same as `1.9.0`'s to the letter. `before-1.2.0` was recorded again for
  the one wanted difference of D333: its enabled `p1-lab-pq` uses
  `p2-NSA-CNSA2-GCM-256`, which now requires ML-KEM-1024
  (`esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024`).
- `1.9.0`: the configuration of `1.8.0` again; 1.9.0 ships and requires the
  project's strongSwan 6.2.0 (D330), which changes nothing a configuration
  gives.
- `1.8.0`: the lab's configuration without the IKEv1 VPN Connection
  `p1-site2-v1` and its profiles, as the lab had it when IKEv1 was refused
  at a commit (D328). Earlier releases' configurations still have IKEv1:
  the test lets them have that one problem, as vgwd applies a running
  configuration at start without validating it.
- `1.7.2`: the configuration of `1.7.1` again; 1.7.2 has systemd open the
  encrypted swap at boot (D327), which changes nothing a configuration
  gives.
- `1.7.1`: the configuration of `1.7.0` again; 1.7.1 keeps the name servers
  of DHCP in the setup wizard (D325), which changes nothing a configuration
  gives.
- `1.7.0`: the configuration of `1.6.1` again; 1.7.0 adds the signing of a
  peer's certificate request and revocation (D323), which changes nothing a
  configuration gives.
- `1.6.1`: the configuration of `1.6.0` again; 1.6.1 lets superusers alone
  log in over SSH and fixes the package's script (D322), none of which
  changes what a configuration gives.
- `1.6.0`: the configuration of `1.5.1` again; 1.6.0 adds the history, the
  logs, remote syslog, scheduled backups and SSH with the gateway's
  accounts (D317 to D321), and what the lab's configuration gives is the
  same to the letter.
- `1.5.1`: the configuration of `1.5.0` again; 1.5.1 fixes only the order in
  which the watch and vgwd start and two gaps in vgwd's AppArmor profile
  (D316), none of which changes what a configuration gives.
- `1.5.0`: the lab cluster's configuration of 2026-11-29 (TACACS+ for admins,
  D299, which gives the operating system nothing), with three things the
  lab does not use added: a
  cluster address on `OUT-0003` (VRRP, D298), LLDP sent on `IN-0001` and
  `IN-0002`, and SNMP with one made-up user. Version 1.4.0 was never made.
- `1.3.0`: the lab cluster's configuration at revision 81, with LDAP, RADIUS
  and SAML authentication for admins (D279 to D282), which give the operating
  system nothing: the expected files differ from those of `1.2.0` only where
  the lab's configuration does.
- `1.2.0`: the lab cluster's configuration at revision 75. The routing
  daemon's configuration in the expected files is the same, to the letter, as
  `/etc/frr/frr.conf` on both lab gateways under 1.2.0.
- `before-1.2.0`: a revision the lab cluster stored on 2026-11-15, written by
  an earlier build. Its expected files were recorded with 1.2.0, because the
  check did not exist before: it shows that the old file is still read, and
  guards it from here on.
