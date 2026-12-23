# Roswell VPN Gateway. Built on the build VM with Go 1.27 from Debian's
# backports (D284). vgw-api is built with cgo and uses the operating system's
# SQLite (D290): the build needs gcc, libsqlite3-dev and
# golang-github-mattn-go-sqlite3-dev; the PAM module (D321) libpam0g-dev.
PKG_VERSION ?= 1.12.1
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo $(PKG_VERSION))
# vgwd keeps its version in its own package (D296).
LDFLAGS := -s -w -X main.version=$(VERSION) -X roswell-vpn-gateway/internal/vgwd.version=$(VERSION)
CMDS    := vgwd vgw-init vgw-setup vgw vgw-api vgw-web vgw-cluster vgw-watchdog vgw-auth
# The programs that are built with cgo: those that open the account store.
CGO_CMDS := vgw-api vgw-setup vgw-init
# Debian's package of the SQLite binding carries no SQLite of its own: the
# tag makes it use the operating system's.
export GOFLAGS := $(GOFLAGS) -tags=libsqlite3

.PHONY: build test vet test-completion clean package repo lab-strongswan vulncheck iso

# Packaging (nfpm, on the build VM). STAGE is the install tree of the lab's
# own strongSwan (lab-strongswan below).
NFPM               ?= /build/tools/nfpm
STAGE              ?= /build/stage2
STRONGSWAN_VERSION ?= 6.1.0
STRONGSWAN_RELEASE ?= 1
GOARCH             ?= $(shell go env GOARCH)

build:
	@for c in $(CMDS); do \
		cgo=0; case " $(CGO_CMDS) " in *" $$c "*) cgo=1;; esac; \
		CGO_ENABLED=$$cgo go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$$c ./cmd/$$c || exit 1; \
	done
	@# The PAM module of SSH and sudo with the gateway's accounts (D321).
	gcc -std=c11 -D_GNU_SOURCE -O2 -fPIC -shared -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
		-Wl,-z,relro,-z,now -o bin/pam_roswell.so pam/pam_roswell.c -lpam

test:
	go test -race ./...

vet:
	go vet ./...

# The bash completion of every program (D337), driven as bash-completion
# drives it; needs bash-completion.
test-completion: build
	bash packaging/test-completion.sh bin $(CMDS)

# Known vulnerabilities in what the product is built from (D284): the Go
# standard library and the modules of go.mod. VULNCHECK=report prints them
# and does not fail.
GOVULNCHECK ?= /build/tools/govulncheck
vulncheck:
	@python3 packaging/vulncheck.py $(GOVULNCHECK)

# A release is packaged only with its configuration recorded for the upgrade
# safety check (D273), and with nothing known to be vulnerable in it (D284).
package: build vulncheck
	@test -d internal/engine/testdata/releases/$(PKG_VERSION) || { echo "no internal/engine/testdata/releases/$(PKG_VERSION): record this release's configuration first (see the README there)"; exit 1; }
	@mkdir -p dist
	GOARCH=$(GOARCH) PKG_VERSION=$(PKG_VERSION) $(NFPM) package -f packaging/roswell-vpn-gateway.yaml -p deb -t dist/

# Not part of the product (D268): the lab's own strongSwan build, to test
# what the distribution's does not have yet. Kept out of dist/, so it does
# not reach the repository.
lab-strongswan:
	@mkdir -p dist-lab
	@# nfpm does not expand variables in file paths, so STAGE is filled in here.
	@sed 's|$${STAGE}|$(STAGE)|g' packaging/roswell-strongswan.yaml > dist-lab/.roswell-strongswan.yaml
	GOARCH=$(GOARCH) STRONGSWAN_VERSION=$(STRONGSWAN_VERSION) STRONGSWAN_RELEASE=$(STRONGSWAN_RELEASE) \
		$(NFPM) package -f dist-lab/.roswell-strongswan.yaml -p deb -t dist-lab/
	@rm -f dist-lab/.roswell-strongswan.yaml

# The signed apt repository; needs the signing key on this machine (D123).
# REPO is laid out as the project's directory on the web server (D292):
# install.sh and debian/ beside it; publish by copying the directory.
REPO   ?= /build/site/roswell-vpn-gateway
KEYDIR ?= /build/signing/gnupg
# Where gateways will fetch the repository from; anything but HTTPS gives a lab build.
REPO_URL ?= https://downloads.undergroundlabs.dev/roswell-vpn-gateway/debian
# The project's strongSwan packages (D329, D330), which the product requires:
# built once from packaging/strongswan/ and kept here outside the source
# tree, byte for byte, as they were tested and published; a change of the
# recipe is a new build in a directory of its own (+N).
STRONGSWAN_DEBS ?= /build/strongswan/6.2.0-0~~roswell13+1
# The project's FRR packages (D347), which the product requires: built
# once from packaging/frr/ and kept the same way.
FRR_DEBS ?= /build/frr/10.7.1-0~~roswell13+3
repo: package
	REPO_URL=$(REPO_URL) packaging/make-repo.sh dist $(REPO) $(KEYDIR) $(STRONGSWAN_DEBS) $(FRR_DEBS)

# The install ISO (D302, D303): simple-cdd on the build VM, with the
# product's package from dist/ and the strongSwan and FRR packages from
# STRONGSWAN_DEBS (D330) and FRR_DEBS (D347); the mirror it makes is kept
# in ISO_WORK, so that a second build fetches only what changed. Needs the
# signing key, for SHA256SUMS.asc beside the image.
ISO_WORK ?= /build/iso-work
iso: package
	iso/make-iso.sh dist $(ISO_WORK) $(KEYDIR) $(PKG_VERSION) $(REPO_URL) $(STRONGSWAN_DEBS) $(FRR_DEBS)

clean:
	rm -rf bin dist dist-lab
