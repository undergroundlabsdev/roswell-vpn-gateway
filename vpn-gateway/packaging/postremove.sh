#!/bin/sh
# Roswell VPN Gateway: after the package is removed. Its AppArmor profiles
# are unloaded; on a purge dpkg removes their files.
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    rm -f /etc/systemd/system/getty.target.wants/roswell-setup.service
    # The distribution's SNMP and LLDP services are its own again (D315).
    systemctl unmask snmpd.service lldpd.service rsyslog.service >/dev/null 2>&1 || true
    # sshd and sudo ask the system's passwords again (D321).
    for f in sshd sudo sudo-i; do
        [ -f "/etc/pam.d/$f.roswell-orig" ] && mv -f "/etc/pam.d/$f.roswell-orig" "/etc/pam.d/$f"
    done
    rm -f /etc/ssh/sshd_config.d/roswell-auth.conf
    systemctl reload ssh.service >/dev/null 2>&1 || true
    if command -v apparmor_parser >/dev/null 2>&1; then
        for p in roswell-ike roswell-vgw-api roswell-vgw-web roswell-vgw-cluster roswell-vgw-watch roswell-vgw-auth roswell-vgwd; do
            [ -f "/etc/apparmor.d/$p" ] && apparmor_parser -R "/etc/apparmor.d/$p" >/dev/null 2>&1 || true
        done
    fi
fi
exit 0
