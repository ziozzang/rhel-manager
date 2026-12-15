#!/bin/bash
# Checks the NAS mirror from a Rocky Linux 9 container (a RHEL 9 rebuild).
# Base OS packages come from Rocky's own online repositories (plus EPEL for
# dkms); Docker CE and CUDA come only from the mirror (file:// on the NAS).
set -u
M=/mnt/smb_storage/rhel-mirror
docker run --rm -v $M:$M:ro quay.io/rockylinux/rockylinux:9 bash -c '
set -u
M=/mnt/smb_storage/rhel-mirror
cp $M/client/*.repo /etc/yum.repos.d/
dnf -y -q install epel-release >/dev/null 2>&1 && echo "epel ready"
dnf -q makecache >/dev/null 2>&1
echo "== repositories"
dnf repolist --enabled -v 2>/dev/null | grep -E "Repo-id|Repo-pkgs|Repo-size" | grep -A2 -E "docker|cuda|temurin|nodesource" | grep -v "^--"
fail=0
check() {
  out=$(dnf install --assumeno "$@" 2>&1)
  if echo "$out" | grep -qE "^(Error|Problem)|No match for argument|nothing provides"; then
    echo "FAIL  $*"; echo "$out" | grep -E "Error|Problem|nothing provides|No match" | head -5; fail=1
  else
    n=$(echo "$out" | grep -oE "^Install +[0-9]+ Package" | grep -oE "[0-9]+")
    m=$(echo "$out" | grep -cE "(docker-ce-el9|cuda-rhel9|temurin-el9|nodesource-node[0-9]+-el9)-x86_64")
    echo "OK    $*  (install ${n:-?} packages, ${m} from the mirror)"
  fi
}
echo "== dependency resolution (nothing installed)"
check docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
check cuda-toolkit
check cuda
check cuda-drivers
check nvidia-open
check libcudnn9-cuda-13 libcudnn9-devel-cuda-13
check libnccl libnccl-devel
check tensorrt
check datacenter-gpu-manager-4-cuda13
check nvidia-container-toolkit
check temurin-8-jdk
check temurin-21-jdk temurin-25-jre
check nodejs
echo "== real install with package signature checks (gpgcheck=1)"
if dnf -y install docker-ce-cli nvidia-container-toolkit temurin-21-jre nodejs >/tmp/inst.log 2>&1; then
  echo "OK    installed: $(rpm -q docker-ce-cli nvidia-container-toolkit temurin-21-jre nodejs | tr "\n" " ")"
  grep -iE "Importing GPG key|imported successfully" /tmp/inst.log | sort -u | head -4
else
  echo "FAIL  install"; tail -15 /tmp/inst.log; fail=1
fi
exit $fail
'
