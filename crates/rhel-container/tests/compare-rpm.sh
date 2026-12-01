#!/usr/bin/env bash
# Run on the Docker host. Build the oracle test executable in UBI 9 first.
# Usage: RHM_TEST_BIN=/absolute/oracle tests/compare-rpm.sh IMAGE FORMAT INPUT [FULL_IMAGE_ID]
set -euo pipefail
image=${1:?image required}
format=${2:?oci, docker, overlay2 or containers-storage required}
input=$(realpath "${3:?input file or store root required}")
runner=$(realpath "${RHM_TEST_BIN:?set to the UBI 9 oracle test executable}")
scan_image=${RHM_SCAN_IMAGE:-registry.access.redhat.com/ubi9/ubi}
id=${4:-}
caps=(--cap-drop ALL --cap-add DAC_READ_SEARCH)
case "$format" in
    overlay2|containers-storage) : "${id:?native storage requires a full local image ID}"; caps+=(--cap-add SYS_ADMIN);;
    oci|docker) ;;
    *) exit 2;;
esac
volume=$(docker volume create)
trap 'docker volume rm "$volume" >/dev/null' EXIT
qf='%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n'
docker run --rm --network none --read-only --tmpfs /tmp "${caps[@]}" \
    --mount "type=bind,src=$input,dst=/input,readonly" --mount "type=bind,src=$runner,dst=/oracle,readonly" \
    -v "$volume:/stage" -e RHM_INPUT=/input -e "RHM_FORMAT=$format" -e "RHM_ID=${id#sha256:}" \
    -e RHM_OUTPUT=/stage/db --entrypoint /oracle "$scan_image" --ignored --exact extract_for_rpm_oracle
# The reference and the extracted database use the image's own RPM version.
docker run --rm --network none -v "$volume:/stage" -e "RHM_QF=$qf" --entrypoint bash "$image" -ec '
    set -o pipefail
    export LC_ALL=C
    rpm -qa --qf "$RHM_QF" | sort > /stage/expected
    rpm --dbpath /stage/db -qa --qf "$RHM_QF" | sort > /stage/actual
'
docker run --rm --network none --read-only -v "$volume:/stage:ro" --entrypoint python3 "$scan_image" -c '
from pathlib import Path
import sys
expected = Path("/stage/expected").read_bytes()
actual = Path("/stage/actual").read_bytes()
if not expected or expected != actual:
    sys.exit("RPM inventory differs or the reference image is empty")
print(f"{sys.argv[1]} {sys.argv[2]}: {len(expected.splitlines())} identical RPM records")
' "$image" "$format"
