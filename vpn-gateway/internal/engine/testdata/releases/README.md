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
