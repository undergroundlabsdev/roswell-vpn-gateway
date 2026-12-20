#!/bin/sh
# Roswell VPN Gateway: before the package is unpacked.
#
# The conffiles an earlier version had and this one does not (D344), taken
# away the Debian way: dpkg-maintscript-helper moves the file aside before
# dpkg unpacks this version, so dpkg forgets it instead of keeping it as an
# obsolete conffile of the package; the postinst then deletes it (or keeps
# it as .dpkg-bak where an admin changed it), and the postrm puts it back
# if the upgrade is undone. The same lines are in all three scripts.
#
# The version given is the one that brought the line, with "~" (as
# dpkg-maintscript-helper(1) asks of a cleanup added late): an upgrade from
# any version before it is cleaned up, 1.9.2 included, whose postinst
# deleted the file without telling dpkg. A first install does nothing.
set -e

# The watchdog's AppArmor profile under its name before D341.
dpkg-maintscript-helper rm_conffile /etc/apparmor.d/roswell-vgw-watch 1.9.3-1~ roswell-vpn-gateway -- "$@"

exit 0
