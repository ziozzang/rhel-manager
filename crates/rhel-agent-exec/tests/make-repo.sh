#!/bin/bash
# Disposable Rocky 9 container only. Needs rpm-build, rpm-sign, gnupg2, createrepo_c.
set -euo pipefail
out=${1:?empty fixture directory required}
mkdir -m 755 "$out" "$out-unsigned"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GNUPGHOME="$tmp/keys"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --passphrase '' --quick-gen-key 'DNF executor fixture' rsa2048 sign 0
gpg --armor --export 'DNF executor fixture' > "$out/test-key.asc"
for version in 1 2; do
cat > "$tmp/probe.spec" <<SPEC
Name: rhm-exec-probe
Version: $version
Release: 1
Summary: Package transaction fixture
License: MIT
BuildArch: noarch
%description
One file identifying the installed test version.
%install
mkdir -p %{buildroot}/usr/share/rhm-exec-probe
echo $version > %{buildroot}/usr/share/rhm-exec-probe/version
%pre
if [ -f /run/rhm-exec-fixture-delay ]; then
    touch /run/rhm-exec-fixture-entered
    sleep 30
fi
%files
/usr/share/rhm-exec-probe/version
SPEC
rpmbuild --define "_topdir $tmp/build" -bb "$tmp/probe.spec"
pkg="$tmp/build/RPMS/noarch/rhm-exec-probe-$version-1.noarch.rpm"
cp "$pkg" "$out-unsigned/"
rpmsign --define "_gpg_name DNF executor fixture" --define "_gpg_path $GNUPGHOME" --define "__gpg /usr/bin/gpg" --addsign "$pkg"
cp "$pkg" "$out/"
done
createrepo_c "$out"
createrepo_c "$out-unsigned"
