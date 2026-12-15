#!/bin/bash
# End-to-end 100% OFFLINE verification of the NAS mirror inside a UBI 9 container
# with `--network=none` and all upstream repos disabled (`--disablerepo=*`).
# Verifies RHEL 9 BaseOS/AppStream/CRB, EPEL 9, Kubernetes, PostgreSQL, DOCA-OFED,
# NVIDIA Container Toolkit, CUDA 13, Docker CE, Temurin JDK, and NodeSource.
set -euo pipefail
M=/mnt/smb_storage/rhel-mirror

docker run --rm --network=none -v "$M:$M:ro" registry.access.redhat.com/ubi9/ubi:latest bash -c '
set -u
M=/mnt/smb_storage/rhel-mirror
rm -f /etc/yum.repos.d/*.repo
for r in \
  rhel-9-baseos-x86_64 \
  rhel-9-appstream-x86_64 \
  rhel-9-codeready-builder-x86_64 \
  epel-9-x86_64 \
  docker-ce-el9-x86_64 \
  cuda-rhel9-x86_64-cuda13-latest \
  doca-3.6-lts-rhel9-x86_64 \
  k8s-1.37-el9-x86_64 \
  nvidia-container-toolkit-el9-x86_64 \
  pgdg-17-el9-x86_64 \
  pgdg-18-el9-x86_64 \
  temurin-el9-x86_64 \
  nodesource-node22-el9-x86_64; do
  cp "$M/client/$r.repo" /etc/yum.repos.d/
done

# Import all mirrored vendor GPG keys cleanly for offline gpgcheck=1 verification.
for k in "$M"/keys/*.gpg; do
  rpm --import "$k" >/dev/null 2>&1 || true
done

echo "== Offline (--network=none) repository summary =="
dnf -y -q makecache >/dev/null 2>&1
dnf repolist --enabled -v 2>/dev/null | awk "/Repo-id|Repo-pkgs|Repo-size/" | paste - - -

fail=0
check() {
  local label="$1"; shift
  local out
  out=$(dnf install --assumeno "$@" 2>&1 || true)
  if echo "$out" | grep -qE "^(Error|Problem)|No match for argument|nothing provides"; then
    echo "FAIL  [$label] $*"
    echo "$out" | grep -E "Error|Problem|nothing provides|No match" | head -6
    fail=1
  else
    local n
    n=$(echo "$out" | grep -oE "^Install +[0-9]+ Package" | grep -oE "[0-9]+" | head -1)
    echo "OK    [$label] $*  (offline install ${n:-?} packages)"
  fi
}

echo "== Offline dependency resolution (ZERO internet) =="
check "RHEL 9"      httpd gcc kernel-devel
check "EPEL 9"      dkms htop jq
check "K8s 1.37"    kubelet kubeadm kubectl
check "NCT"         nvidia-container-toolkit
check "PGSQL 17"    postgresql17-server
check "PGSQL 18"    postgresql18-server
check "DOCA-OFED"   doca-ofed-userspace infiniband-diags ucx
check "CUDA 13"     cuda-toolkit nvidia-open nvidia-fabricmanager nvidia-imex datacenter-gpu-manager-4-cuda13
check "Docker CE"   docker-ce docker-ce-cli containerd.io docker-compose-plugin
check "Temurin"     temurin-8-jdk temurin-21-jdk
check "Node.js"     nodejs

echo "== Real offline install with gpgcheck=1 (--network=none) =="
if dnf -y install jq kubectl postgresql18-server infiniband-diags nvidia-container-toolkit docker-ce-cli temurin-21-jre >/tmp/offline-inst.log 2>&1; then
  echo "OK    offline installed & GPG-verified:"
  rpm -q jq kubectl postgresql18-server infiniband-diags nvidia-container-toolkit docker-ce-cli temurin-21-jre | sed "s/^/        /"
else
  echo "FAIL  offline install"; tail -20 /tmp/offline-inst.log; fail=1
fi
exit $fail
'
