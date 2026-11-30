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
    # The watch ends a swanctl that gets no answer from an IKE daemon (D315).
    if ! grep -qs roswell-vgw-watch /etc/apparmor.d/local/usr.sbin.swanctl; then
        {
            echo "# Roswell VPN Gateway: the watch ends a probe that gets no answer."
            echo "signal (receive) set=(term kill) peer=roswell-vgw-watch,"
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
    for p in roswell-ike roswell-vgw-api roswell-vgw-web roswell-vgw-cluster roswell-vgw-watch roswell-vgw-auth roswell-vgwd; do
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

# The group of the Linux accounts vgwd makes for SSH (D321), before vgwd's
# restart below: vgwd makes them as soon as it runs (found at the upgrade
# of gw1 and gw2 to 1.6.1, D322).
if [ "$1" = "configure" ]; then
    getent group roswell-admins >/dev/null 2>&1 || groupadd --system roswell-admins
fi

# "configure" with a second argument is an upgrade; without one, a first install.
if [ "$1" = "configure" ] && [ -n "$2" ] && [ -d /run/systemd/system ]; then
    # vgwd's service as this release writes it (D297), before the restart
    # that puts it to work.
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
# own settings: on a gateway the watch runs them, with the gateway's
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
# SSH and sudo with the gateway's accounts (D321). The group sudo lets do
# root's work is made above; sshd asks the gateway alone (password, then code), sudo the
# gateway first and the system's own passwords then (the console's admin,
# D311). The console's login is left as it is: the way in when the API
# server cannot answer. Each file as it was is kept for the removal.
if [ "$1" = "configure" ]; then
    # sshd: the gateway first; a name it has no account for, or a machine
    # not converted yet, is left to the system's own passwords (the module
    # says "ignore"). The form of the first builds of 1.6.0 is replaced.
    if [ -f /etc/pam.d/sshd ]; then
        if grep -qs '^auth \[success=done default=die\] pam_roswell.so code$' /etc/pam.d/sshd; then
            sed -i 's|^auth \[success=done default=die\] pam_roswell.so code$|auth [success=done ignore=ignore default=die] pam_roswell.so code\n@include common-auth|' /etc/pam.d/sshd
        elif ! grep -qs pam_roswell /etc/pam.d/sshd; then
            cp -p /etc/pam.d/sshd /etc/pam.d/sshd.roswell-orig
            sed -i 's|^@include common-auth$|# Roswell VPN Gateway (D321): the gateway checks the password and code of its own accounts.\nauth [success=done ignore=ignore default=die] pam_roswell.so code\n@include common-auth|' /etc/pam.d/sshd
        fi
    fi
    # sudo and sudo -i: the password of the gateway first, the system's then.
    for f in sudo sudo-i; do
        if [ -f "/etc/pam.d/$f" ] && ! grep -qs pam_roswell "/etc/pam.d/$f"; then
            cp -p "/etc/pam.d/$f" "/etc/pam.d/$f.roswell-orig"
            sed -i 's|^@include common-auth$|# Roswell VPN Gateway (D321): the password of the gateway first.\nauth sufficient pam_roswell.so\n@include common-auth|' "/etc/pam.d/$f"
        fi
    done
    mkdir -p /etc/ssh/sshd_config.d
    cat > /etc/ssh/sshd_config.d/roswell-auth.conf <<'EOC'
# Roswell VPN Gateway (D321): a password and then the 6-digit code, both
# asked through PAM. Written by the package; do not edit.
KbdInteractiveAuthentication yes
PasswordAuthentication no
UsePAM yes
# The gateway's accounts log in with password and code alone: a key in
# a home directory would pass by both, the role and the audit record.
Match Group roswell-admins
    AuthenticationMethods keyboard-interactive
    AuthorizedKeysFile none
EOC
    if [ -d /run/systemd/system ]; then
        systemctl reload ssh.service >/dev/null 2>&1 || true
    fi
fi
# The watch as this release has it, after vgwd's restart above wrote its
# service again (vgw-init unit); it is started with the machine once the
# machine is converted.
if [ "$1" = "configure" ] && [ -n "$2" ] && [ -d /run/systemd/system ]; then
    if systemctl is-enabled --quiet roswell-watch.service 2>/dev/null; then
        systemctl restart roswell-watch.service || \
            echo "Roswell VPN Gateway: the watch could not be started. Look at: journalctl -u roswell-watch.service" >&2
    fi
fi
exit 0
