#!/bin/sh
# Roswell VPN Gateway: after the package is removed. Its AppArmor profiles
# are unloaded; on a purge dpkg removes their files.
set -e
# The conffiles of earlier versions that this one no longer has (D344): put
# back when an upgrade is undone, their leftovers deleted at a purge. As in
# the preinst.
dpkg-maintscript-helper rm_conffile /etc/apparmor.d/roswell-vgw-watch 1.9.3-1~ roswell-vpn-gateway -- "$@"

# sshd as it was before the product (D362): at a removal, and when a version
# before 1.12 is put back, whose PAM module does not know the line and whose
# own settings its postinst writes.
ssh_as_before() {
    [ -f /etc/pam.d/sshd.roswell-orig ] && mv -f /etc/pam.d/sshd.roswell-orig /etc/pam.d/sshd
    rm -f /etc/ssh/sshd_config.d/roswell-auth.conf
    systemctl reload ssh.service >/dev/null 2>&1 || true
    return 0
}
if [ "$1" = "upgrade" ] && [ -n "$2" ] && dpkg --compare-versions "$2" lt "1.12.0~"; then
    ssh_as_before
fi

# --- chrony (D372) ---
# chrony is Debian's again: dpkg has removed the drop-in, so chronyd starts
# with Debian's chrony.conf. The gateway's sources, which vgwd wrote, go.
# /etc/chrony/roswell.conf is a conffile: dpkg removes it at the purge.
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    rm -f "$DPKG_ROOT/etc/chrony/roswell.d/gateway.sources" "$DPKG_ROOT"/etc/chrony/roswell.d/.gateway.sources.tmp-*
    rmdir "$DPKG_ROOT/etc/chrony/roswell.d" 2>/dev/null || true
    if [ -d "$DPKG_ROOT/run/systemd/system" ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl try-restart chrony.service >/dev/null 2>&1 || true
    fi
fi
# --- end of chrony ---

if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    rm -f /etc/systemd/system/getty.target.wants/roswell-setup.service
    # The distribution's SNMP and LLDP services are its own again (D315).
    systemctl unmask snmpd.service lldpd.service rsyslog.service >/dev/null 2>&1 || true
    # SSH is the machine's own again, sudo asks the system's passwords (D321).
    ssh_as_before
    rm -rf /etc/ssh/roswell-keys
    for f in sudo sudo-i; do
        [ -f "/etc/pam.d/$f.roswell-orig" ] && mv -f "/etc/pam.d/$f.roswell-orig" "/etc/pam.d/$f"
    done
    if command -v apparmor_parser >/dev/null 2>&1; then
        for p in roswell-ike roswell-vgw-api roswell-vgw-web roswell-vgw-cluster roswell-vgw-watchdog roswell-vgw-auth roswell-vgwd; do
            [ -f "/etc/apparmor.d/$p" ] && apparmor_parser -R "/etc/apparmor.d/$p" >/dev/null 2>&1 || true
        done
    fi
fi
exit 0
