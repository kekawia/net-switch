#!/usr/bin/env bash
# Invoked only on a disposable systemd runner/guest. $2 contains both package versions.
set -euo pipefail
family=${1:?deb, rpm or arch}; files=$(realpath "${2:?package artifacts}")
[[ $(id -u) == 0 && ${NETSWITCH_PACKAGE_SMOKE:-} == disposable ]]
[[ ! -e /var/lib/netswitch && ! -e /usr/lib/netswitch && ! -e /usr/libexec/netswitch ]]
pkgarch=$(uname -m); case $pkgarch in x86_64) arch=amd64;; aarch64) arch=arm64;; *) exit 2;; esac
case $family in rpm) programs=/usr/libexec/netswitch;; *) programs=/usr/lib/netswitch;; esac
ctl=$programs/netswitchctl
data=/var/lib/netswitch
socket=netswitch.socket
unit=netswitch.service
owner=nspackageuser
useradd --create-home "$owner"
trap 'loginctl disable-linger "$owner" || :; userdel -r "$owner" || :' EXIT
loginctl enable-linger "$owner"
install_command() {
    case $family in
      deb) echo "apt-get -y install $files/netswitch-$1-$arch.deb" ;;
      rpm) echo "dnf -y --refresh install netswitch-$1-1" ;;
      arch) echo "pacman --noconfirm -U $files/netswitch-bin-$1-1-$pkgarch.pkg.tar.zst" ;;
      *) return 2 ;;
    esac
}
install_version() { $(install_command "$1"); }
remove_package() {
    case $family in
      deb) dpkg --purge netswitch ;;
      rpm) dnf -y remove netswitch ;;
      arch) pacman --noconfirm -R netswitch-bin ;;
    esac
}
# Upgrades to version $1 while the test program sends real requests through Net
# Switch. $2 says that the version to replace can't route here.
live_upgrade() {
    install -m755 "$files/package-$arch.test" /usr/local/bin/ns-package-proof
    env GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted NETSWITCH_LIFECYCLE_CI=1 \
      NETSWITCH_TEST_UPGRADE="$(install_command "$1")" NETSWITCH_TEST_BLOCKED="${2:+1}" \
      /usr/local/bin/ns-package-proof -test.v -test.run='^TestInstalledPackageUpgradeWithLiveRouting$' -test.timeout=5m | tee /tmp/ns-package-proof.log
    grep -F 'PACKAGE_TRAFFIC routed=true app_recognized=true' /tmp/ns-package-proof.log
}
# What SELinux refused our programs since $1. The engine starts its child
# through /proc/self/exe, so the kernel calls that one "exe".
refused() {
    journalctl --sync
    journalctl --quiet --output=cat --since="@$1" _TRANSPORT=audit | grep -E 'avc: +denied.* comm="(netswitch|exe")' || :
}
if [[ "$family" == rpm ]]; then
    [[ $(getenforce) == Enforcing ]]
    pkg="$files/repo/netswitch-99.0.1-$arch.rpm"
    # Require an actual signature failure before importing the test repo key.
    reject_signature() {
        if rpmkeys --define '_pkgverify_level signature' --checksig --verbose "$1" > /tmp/ns-signature.log 2>&1; then
            cat /tmp/ns-signature.log; echo 'Accepted an untrusted package' >&2; exit 1
        fi
        cat /tmp/ns-signature.log
    }
    reject_signature "$pkg"
    cp "$pkg" /tmp/ns-unsigned.rpm
    rpmsign --delsign /tmp/ns-unsigned.rpm
    reject_signature /tmp/ns-unsigned.rpm
    rpmkeys --import "$files/repo/netswitch.asc"
    rpmkeys --define '_pkgverify_level signature' --checksig --verbose "$pkg"
    cat > /etc/yum.repos.d/netswitch-test.repo <<EOF
[netswitch-test]
name=Net Switch disposable repo
baseurl=file://$files/repo
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file://$files/repo/netswitch.asc
EOF
    dnf -y --refresh --repo=netswitch-test makecache
    xml="$files/repo/repodata/repomd.xml"
    cp "$xml" "$xml.original"
    printf '\n<!-- damaged metadata -->\n' >> "$xml"
    if dnf -y --refresh --repo=netswitch-test --setopt=netswitch-test.skip_if_unavailable=False makecache > /tmp/ns-repo-check.log 2>&1; then
        cat /tmp/ns-repo-check.log
        echo 'DNF accepted changed repository metadata' >&2; exit 1
    fi
    cat /tmp/ns-repo-check.log
    grep -Ei 'signature|OpenPGP|GPG' /tmp/ns-repo-check.log
    mv "$xml.original" "$xml"
    dnf -y --refresh --repo=netswitch-test makecache

    # Up to 1.2.4 the programs were where Fedora keeps libraries, and SELinux
    # didn't let them route. The upgrade ends that by itself. Going back still
    # works, with the owner and the settings kept.
    semodule -DB # Report also what the rules refuse without a word.
    published=$files/netswitch-1.2.4-$arch.rpm
    since=$(date +%s.%6N)
    dnf -y install "$published"
    live_upgrade 99.0.1 blocked
    refused "$since" | grep netlink_tcpdiag_socket # The check at the end can see a refusal.
    /usr/lib/netswitch/netswitch-desktop --version | grep -F '99.0.1' # Named by 1.2.4's sign-in entries.
    kept=$(sha256sum "$data/owner.json" "$data/settings.json")
    dnf -y install "$published"
    netswitchctl version | grep -F '1.2.4'
    systemctl start "$unit"
    netswitchctl status
    test "$(sha256sum "$data/owner.json" "$data/settings.json")" = "$kept"
    remove_package
    rm -r "$data"
    since=$(date +%s.%6N)
fi
if [[ "$family" == deb ]]; then
    apt-get update -qq
fi
install_version 99.0.1
test "$(stat -c '%a:%u' "$data")" = '700:0'
systemctl is-active --quiet "$socket"
test ! -e "$data/owner.json"
if "$ctl" uninstall; then
    echo 'Manual uninstall was allowed on a package-owned installation' >&2; exit 1
fi
systemctl is-active --quiet "$socket"
if [[ "$family" == rpm ]]; then
    # What Fedora runs at boot to give every file its label again.
    fixfiles -F -T 0 restore > /tmp/ns-relabel.log 2>&1 || { tail -50 /tmp/ns-relabel.log; exit 1; }
    ls -Z "$programs"
fi
live_upgrade 99.0.2
remove_package
install_version 99.0.1
"$ctl" enroll --owner "$owner"
systemctl start "$unit"
"$ctl" package upgrade "$family"
test -s "$data/package-maintenance"
systemctl start "$socket"
if systemctl is-active --quiet "$socket"; then echo 'Bypassed the interrupted upgrade' >&2; exit 1; fi
"$ctl" package abort "$family"
systemctl is-active --quiet "$socket"
systemctl is-active --quiet "$unit"
before=$(systemctl show -p MainPID --value "$unit")
test "$before" -gt 1
test "$(systemctl show -p FragmentPath --value "$unit")" = "/usr/lib/systemd/system/$unit" || test "$(realpath "$(systemctl show -p FragmentPath --value "$unit")")" = "/usr/lib/systemd/system/$unit"
systemctl show -p ExecStopPost netswitch-engine.service | grep -F 'cleanup --engine'
ownerhash=$(sha256sum "$data/owner.json")
if [[ "$family" == arch ]]; then
    # A pre-upgrade .install script alone cannot veto a pacman transaction.
    printf 'incomplete record\n' > "$data/package-maintenance"
    if install_version 99.0.2; then
        echo 'Arch replaced the programs after preparation failed' >&2; exit 1
    fi
    "$ctl" version | grep -F '99.0.1'
    rm -- "$data/package-maintenance"
    test "$(systemctl show -p MainPID --value "$unit")" = "$before"
fi
install -d /etc/systemd/system/netswitch.service.d
printf '[Service]\nEnvironment=NETSWITCH_PACKAGE_TEST=yes\n' > /etc/systemd/system/netswitch.service.d/smoke.conf
install_version 99.0.2
after=$(systemctl show -p MainPID --value "$unit")
test "$after" -gt 1
test "$before" != "$after"
"$ctl" version | grep -F '99.0.2'
test "$(sha256sum "$data/owner.json")" = "$ownerhash"
test -f /etc/systemd/system/netswitch.service.d/smoke.conf
test ! -e "$data/package-maintenance"
"$ctl" status
remove_package
test ! -e /usr/lib/netswitch
test ! -e /usr/libexec/netswitch
test -f "$data/owner.json"
test "$(sha256sum "$data/owner.json")" = "$ownerhash"
if systemctl is-active --quiet "$unit" || systemctl is-active --quiet "$socket"; then
    echo 'Package removal left a unit active' >&2; exit 1
fi
test -f /etc/systemd/system/netswitch.service.d/smoke.conf
install_version 99.0.1
systemctl disable --now "$socket"
install_version 99.0.2
if systemctl is-active --quiet "$socket" || systemctl is-enabled --quiet "$socket"; then
    echo 'Upgrade reactivated a disabled socket' >&2; exit 1
fi
remove_package
if [[ "$family" == rpm && -n "$(refused "$since")" ]]; then
    refused "$since"
    echo 'SELinux refused our programs something' >&2; exit 1
fi
echo "PACKAGE_SMOKE family=$family arch=$arch routing=pass install=pass upgrade=pass owner=retained dropin=retained removal=pass"
