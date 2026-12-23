#!/bin/sh
# Roswell VPN Gateway: after the package is installed or upgraded.
#
# On a gateway that is already converted, an upgrade must put the new
# programs to work: vgwd is restarted, and with it vgw-api, vgw-web and
# vgw-cluster. The IKE daemons and the routing daemon are services of their
# own (D267): they keep running, and the tunnels stay up, unless the new
# version writes their settings differently (D273).
#
# On a first install nothing runs yet: the setup wizard, vgw-setup, starts
# it. The wizard takes every console at the next boot of a machine that is
# not converted (D305, D308).
set -e

UNIT=roswell-vgwd.service

# The IKE daemons whose program or libraries an upgrade changed (their
# content on disk is not what runs: strongSwan, OpenSSL) are restarted by
# vgwd, which loads their VPN Connections again (D340): "vgw restart ike
# --replaced" restarts those and no other. Only where vgwd runs: not in the installer's chroot, not on a
# machine not converted yet. A failure is said, and never fails the
# package: the watchdog restarts them then.
restart_replaced_ike() {
    command -v vgw >/dev/null 2>&1 || return 0
    systemctl is-active --quiet "$UNIT" 2>/dev/null || return 0
    if ! timeout 300 vgw restart ike --replaced --yes; then
        echo "Roswell VPN Gateway: the IKE daemons that run replaced files could not be restarted now; the watchdog restarts them, or run: vgw restart ike" >&2
    fi
    return 0
}

# dpkg's file trigger (D340, the package's "triggers"): the IKE daemon's
# program, strongSwan's libraries or plugins, or OpenSSL's libraries were
# installed, upgraded or downgraded. dpkg runs this once, at the end of its
# run, with the packages this one depends on configured, so the program
# and its libraries match.
if [ "$1" = "triggered" ]; then
    restart_replaced_ike
    exit 0
fi

# The operating system's strongSwan comes with a service of its own, which
# would run an IKE daemon in the default routing instance, on the
# management interface. A gateway runs one daemon per Outside interface
# instead, as services vgwd writes (D267): the distribution's is stopped
# and kept from starting. Also in the installer's chroot, where systemd
# does not run (an install from the ISO): its daemon held UDP 500 and 4500
# at the first boot, and no VPN Connection could start (D322).
if [ "$1" = "configure" ]; then
    LIVE=; [ -d /run/systemd/system ] && LIVE=--now
    systemctl disable $LIVE strongswan.service >/dev/null 2>&1 || true
    systemctl mask strongswan.service >/dev/null 2>&1 || true
fi
# swanctl is confined to /etc/swanctl and one control socket. The gateway's
# daemons each have a directory and a socket of their own.
AA=/etc/apparmor.d/usr.sbin.swanctl
if [ "$1" = "configure" ] && [ -f "$AA" ] && [ -d /etc/apparmor.d/local ]; then
    if ! grep -qs roswell /etc/apparmor.d/local/usr.sbin.swanctl; then
        {
            echo "# Roswell VPN Gateway: one IKE daemon per Outside interface."
            echo "/etc/roswell/ike/** r,"
            echo "/run/roswell/ike/*/charon.vici rw,"
        } >> /etc/apparmor.d/local/usr.sbin.swanctl
    fi
    # The watchdog ends a swanctl that gets no answer from an IKE daemon (D315).
    # Its profile's name before D341 (roswell-vgw-watch) becomes the new one.
    if grep -qs 'peer=roswell-vgw-watch,' /etc/apparmor.d/local/usr.sbin.swanctl; then
        sed -i -e 's/peer=roswell-vgw-watch,/peer=roswell-vgw-watchdog,/' \
            -e 's/the watch ends a probe/the watchdog ends a probe/' /etc/apparmor.d/local/usr.sbin.swanctl
    fi
    if ! grep -qs 'peer=roswell-vgw-watchdog,' /etc/apparmor.d/local/usr.sbin.swanctl; then
        {
            echo "# Roswell VPN Gateway: the watchdog ends a probe that gets no answer."
            echo "signal (receive) set=(term kill) peer=roswell-vgw-watchdog,"
            echo "signal (receive) set=(term kill) peer=roswell-vgwd,"
        } >> /etc/apparmor.d/local/usr.sbin.swanctl
    fi
    if command -v apparmor_parser >/dev/null 2>&1; then
        apparmor_parser -r "$AA" >/dev/null 2>&1 || true
    fi
fi
# tcpdump, a troubleshooting tool vgwd runs (D261), is stopped by vgwd when
# its time is up; vgwd has a profile of its own (D297).
AA=/etc/apparmor.d/usr.bin.tcpdump
if [ "$1" = "configure" ] && [ -f "$AA" ] && [ -d /etc/apparmor.d/local ]; then
    if ! grep -qs roswell-vgwd /etc/apparmor.d/local/usr.bin.tcpdump; then
        {
            echo "# Roswell VPN Gateway: vgwd stops a capture when its time is up."
            echo "signal (receive) peer=roswell-vgwd,"
        } >> /etc/apparmor.d/local/usr.bin.tcpdump
    fi
    if command -v apparmor_parser >/dev/null 2>&1; then
        apparmor_parser -r "$AA" >/dev/null 2>&1 || true
    fi
fi

# The product's AppArmor profiles (SPEC §10, D297), loaded before the
# processes they confine start again. A machine without AppArmor runs
# them in the sandbox they put themselves in, which is the baseline.
if [ "$1" = "configure" ] && command -v apparmor_parser >/dev/null 2>&1 && \
    [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = "Y" ]; then
    for p in roswell-ike roswell-vgw-api roswell-vgw-web roswell-vgw-cluster roswell-vgw-watchdog roswell-vgw-auth roswell-vgwd; do
        if ! apparmor_parser -r -W "/etc/apparmor.d/$p"; then
            echo "Roswell VPN Gateway: the AppArmor profile $p could not be loaded." >&2
        fi
    done
fi

# The setup wizard is started by its generator, on every console, at the
# next boot of a machine that is not converted (D308). The single service
# of an earlier version is taken away.
rm -f /etc/systemd/system/getty.target.wants/roswell-setup.service
if [ "$1" = "configure" ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

# The groups of the Linux accounts vgwd makes for SSH (D321) and of all
# whose SSH keys are the gateway's (D362), before vgwd's restart below:
# vgwd uses them as soon as it runs (found at the upgrade of gw1 and gw2 to
# 1.6.1, D322).
if [ "$1" = "configure" ]; then
    for g in roswell-admins roswell-logins; do
        getent group "$g" >/dev/null 2>&1 || groupadd --system "$g"
    done
fi

# --- chrony (D372) ---
# chrony uses the gateway's time servers and no others: the drop-in of the
# package starts chronyd with /etc/chrony/roswell.conf, which reads its
# sources from /etc/chrony/roswell.d. vgwd writes them there from the
# configuration. Until vgwd does (a first install, and the upgrade from a
# release before D372), the sources are the default, the ntp.org pool, the
# same text that vgwd writes for it. A file that is there is kept. chrony
# starts again with the drop-in, also in the installer's chroot at the
# first boot.
if [ "$1" = "configure" ]; then
    mkdir -p "$DPKG_ROOT/etc/chrony/roswell.d"
    if [ ! -e "$DPKG_ROOT/etc/chrony/roswell.d/gateway.sources" ]; then
        cat > "$DPKG_ROOT/etc/chrony/roswell.d/gateway.sources" <<'SOURCES'
# Written by the Roswell VPN Gateway (vgwd) from the configuration: Management, Time Servers.
# Do not change this file. vgwd writes it again at each commit (D372).
pool pool.ntp.org iburst
SOURCES
    fi
    if [ -d "$DPKG_ROOT/run/systemd/system" ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl try-restart chrony.service >/dev/null 2>&1 || true
    fi
fi
# --- end of chrony ---
# "configure" with a second argument is an upgrade; without one, a first install.
if [ "$1" = "configure" ] && [ -n "$2" ] && [ -d /run/systemd/system ]; then
    # vgwd's service as this release writes it (D297), before the restart
    # that puts it to work; and SSH by key alone (D362), on a converted
    # gateway only: a machine that is not one yet keeps the SSH it has. What
    # fails there is said, and SSH then works as before the upgrade (D364).
    /usr/sbin/vgw-init unit || true
    if systemctl is-active --quiet "$UNIT"; then
        if systemctl restart "$UNIT"; then
            echo "Roswell VPN Gateway: restarted, now running the new version."
        else
            echo "Roswell VPN Gateway: the new version is installed but could not be started." >&2
            echo "  Look at: journalctl -u $UNIT" >&2
            echo "  The package stays installed; start it with: systemctl restart $UNIT" >&2
        fi
    fi
fi
# The minor daemons and the services vgwd starts (D315). The SNMP and LLDP
# daemons come with the package, and the distribution starts them with its
# own settings: on a gateway the watchdog runs them, with the gateway's
# settings, only when they are configured, so the distribution's services
# are masked. The routing daemon and the daemon of the cluster addresses
# are started by vgwd when it needs them and are never enabled: the
# distribution enables them, so they are disabled here. This runs as root
# outside vgwd's AppArmor profile, so systemctl may update the old init
# scripts' links as it does; and it works in the installer's chroot too,
# where nothing runs, which "systemctl disable" and "mask" do without
# systemd (an install from the ISO, D311).
if [ "$1" = "configure" ]; then
    LIVE=; [ -d /run/systemd/system ] && LIVE=--now
    for u in snmpd.service lldpd.service rsyslog.service; do
        systemctl disable $LIVE "$u" >/dev/null 2>&1 || true
        systemctl mask "$u" >/dev/null 2>&1 || true
    done
    for u in keepalived.service frr.service; do
        systemctl disable "$u" >/dev/null 2>&1 || true
    done
    # The SNMP daemon's settings of the releases before 1.5.0, when it ran
    # through the distribution's service.
    rm -f /etc/systemd/system/snmpd.service.d/roswell.conf
    rmdir /etc/systemd/system/snmpd.service.d 2>/dev/null || true
    if [ -n "$LIVE" ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
fi
# sudo with the gateway's accounts (D321): the password of the gateway
# first, the system's own then (the console's admin, D311). The console's
# login is left as it is: the way in when the API server cannot answer. Each
# file as it was is kept for the removal. SSH is set by the conversion, and
# at an upgrade by "vgw-init unit" above (D362).
if [ "$1" = "configure" ]; then
    for f in sudo sudo-i; do
        if [ -f "/etc/pam.d/$f" ] && ! grep -qs pam_roswell "/etc/pam.d/$f"; then
            cp -p "/etc/pam.d/$f" "/etc/pam.d/$f.roswell-orig"
            sed -i 's|^@include common-auth$|# Roswell VPN Gateway (D321): the password of the gateway first.\nauth sufficient pam_roswell.so\n@include common-auth|' "/etc/pam.d/$f"
        fi
    done
fi
# The conffiles of earlier versions that this one no longer has (D344): the
# preinst moved them aside, so that dpkg forgot them; they are deleted here,
# or kept as .dpkg-bak where an admin changed them. As in the preinst.
dpkg-maintscript-helper rm_conffile /etc/apparmor.d/roswell-vgw-watch 1.9.3-1~ roswell-vpn-gateway -- "$@"

# The watchdog under its name before D341: the service roswell-watch.service
# (written by vgw-init, running /usr/sbin/vgw-watch, which dpkg has removed
# by now) and the AppArmor profile roswell-vgw-watch (a conffile, which the
# preinst moved aside since 1.9.3 and which 1.9.2 deleted here, leaving dpkg
# to keep it as obsolete, D344). vgw-init unit (above) wrote and enabled
# roswell-watchdog.service. The old service is stopped and taken away
# before the new one starts below, so that two watchdogs never run at once.
OLD_WATCH=/etc/systemd/system/roswell-watch.service
if [ "$1" = "configure" ] && [ -f "$OLD_WATCH" ]; then
    LIVE=; [ -d /run/systemd/system ] && LIVE=--now
    systemctl disable $LIVE roswell-watch.service >/dev/null 2>&1 || true
    # Only the unit the product wrote; one an admin wrote is left (disabled).
    if grep -qs '^# Roswell VPN Gateway. Written by vgw-init' "$OLD_WATCH"; then
        rm -f "$OLD_WATCH"
    fi
    if [ -n "$LIVE" ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl reset-failed roswell-watch.service >/dev/null 2>&1 || true
    fi
fi
if [ "$1" = "configure" ]; then
    if [ -f /etc/apparmor.d/roswell-vgw-watch ]; then
        if command -v apparmor_parser >/dev/null 2>&1; then
            apparmor_parser -R /etc/apparmor.d/roswell-vgw-watch >/dev/null 2>&1 || true
        fi
        rm -f /etc/apparmor.d/roswell-vgw-watch
    elif grep -qs '^roswell-vgw-watch ' /sys/kernel/security/apparmor/profiles; then
        printf '%s' roswell-vgw-watch > /sys/kernel/security/apparmor/.remove 2>/dev/null || true
    fi
    # Site additions follow the profile to its new name.
    if [ -f /etc/apparmor.d/local/roswell-vgw-watch ] && [ ! -e /etc/apparmor.d/local/roswell-vgw-watchdog ]; then
        mv /etc/apparmor.d/local/roswell-vgw-watch /etc/apparmor.d/local/roswell-vgw-watchdog
        if command -v apparmor_parser >/dev/null 2>&1 && \
            [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = "Y" ]; then
            apparmor_parser -r -W /etc/apparmor.d/roswell-vgw-watchdog >/dev/null 2>&1 || true
        fi
    fi
fi
# The watchdog as this release has it, after vgwd's restart above wrote its
# service again (vgw-init unit); it is started with the machine once the
# machine is converted.
if [ "$1" = "configure" ] && [ -n "$2" ] && [ -d /run/systemd/system ]; then
    if systemctl is-enabled --quiet roswell-watchdog.service 2>/dev/null; then
        systemctl restart roswell-watchdog.service || \
            echo "Roswell VPN Gateway: the watchdog could not be started. Look at: journalctl -u roswell-watchdog.service" >&2
    fi
fi
# An upgrade of this package in the same dpkg run as strongSwan's or
# OpenSSL's: dpkg may then run this configure in place of the trigger
# above, whose work it is to do (D340). Nothing is restarted when no IKE
# daemon runs a replaced file, and the second of the two finds none.
if [ "$1" = "configure" ] && [ -n "$2" ]; then
    restart_replaced_ike
fi
# Last, so that it is what the admin sees: who has no SSH key, and what to
# do (D362). vgwd takes over the keys of the accounts' home directories
# first, which takes a few seconds; the command waits for it. Not when the
# step that has SSH take keys failed: SSH is as it was then, which vgw-init
# said (D364).
if [ "$1" = "configure" ] && [ -n "$2" ] && systemctl is-active --quiet "$UNIT" 2>/dev/null && \
    grep -qs '^Match Group roswell-logins' /etc/ssh/sshd_config.d/roswell-auth.conf; then
    if dpkg --compare-versions "$2" lt "1.12.0~"; then
        echo "Roswell VPN Gateway: SSH takes a public key from this version on, and no password any more."
    fi
    timeout 90 vgw admin key check || true
fi
exit 0
