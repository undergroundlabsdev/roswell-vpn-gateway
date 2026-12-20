# Roswell VPN Gateway (D336): the gateway's commands, vgw among them, are
# in /usr/sbin, which Debian's /etc/profile leaves out of the PATH of every
# account but root's. Add the sbin directories for every login shell, once.
for d in /usr/local/sbin /usr/sbin /sbin; do
	case ":$PATH:" in
	*":$d:"*) ;;
	*) PATH="$PATH:$d" ;;
	esac
done
unset d
export PATH
