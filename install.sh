#!/bin/sh
# Installs rootgate from one commit, built as root. The owner runs it once:
#     sudo ./install.sh <commit>
# The commit is archived into a root-owned temp dir (under /var/tmp, mode 700), built there with
# /usr/bin/go in a closed environment (no network, no owner-controlled files, its own cache), and
# the binaries, the desk script, the unit and the seed policy are installed from that dir only.
# The temp dir is deleted on exit. Nothing from the owner's working tree is used. It does not edit
# the i3 config or ~/.claude. Agents never run it.
set -eu

if [ "$(id -u)" -ne 0 ]; then
	echo "install.sh: run with sudo" >&2
	exit 1
fi
if [ -z "${1:-}" ]; then
	echo "install.sh: usage: sudo ./install.sh <commit>" >&2
	exit 1
fi
REPO=$(cd "$(dirname "$0")" && pwd)
HASH=$(git -c safe.directory="$REPO" -C "$REPO" rev-parse --verify "$1^{commit}") || {
	echo "install.sh: $1 is not a commit in this repository" >&2
	exit 1
}

WORK=$(mktemp -d /var/tmp/rootgate-build.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/src" "$WORK/bin"
git -c safe.directory="$REPO" -C "$REPO" archive "$HASH" | tar -x -C "$WORK/src"

env -i PATH=/usr/bin:/bin HOME="$WORK" GOENV=off GOFLAGS=-mod=vendor GOPROXY=off \
	GOTOOLCHAIN=local GOCACHE="$WORK/cache" GOMODCACHE="$WORK/mod" CGO_ENABLED=0 \
	sh -c 'cd "$1" && /usr/bin/go build -trimpath -o "$2/bin/rootgated" ./cmd/rootgated &&
		/usr/bin/go build -trimpath -o "$2/bin/rootgate" ./cmd/rootgate' sh "$WORK/src" "$WORK"

install -m 0755 "$WORK/bin/rootgated" /usr/local/sbin/rootgated
install -m 0755 "$WORK/bin/rootgate" /usr/local/bin/rootgate
install -m 0755 "$WORK/src/desk/rootgate-desk" /usr/local/bin/rootgate-desk

mkdir -p /etc/rootgate
if [ ! -e /etc/rootgate/policy.toml ]; then
	install -m 0644 "$WORK/src/policy.seed.toml" /etc/rootgate/policy.toml
	echo "install.sh: installed the seed policy /etc/rootgate/policy.toml"
else
	echo "install.sh: kept the existing /etc/rootgate/policy.toml"
fi

install -m 0644 "$WORK/src/packaging/rootgated.service" /etc/systemd/system/rootgated.service
systemctl daemon-reload
systemctl enable --now rootgated
# enable --now does not restart a running daemon, so an upgrade would keep the old binary.
systemctl restart rootgated

echo "install.sh: installed commit $HASH"
sha256sum /usr/local/sbin/rootgated /usr/local/bin/rootgate /usr/local/bin/rootgate-desk
cat <<MSG

Add this line to ~/.config/i3/config yourself, then reload i3:
    exec --no-startup-id rootgate-desk
Start the desk dialog now without waiting for i3 (after an upgrade, restart it first):
    pkill -f rootgate-desk; rootgate-desk &
Check the setup:
    rootgate doctor
MSG
