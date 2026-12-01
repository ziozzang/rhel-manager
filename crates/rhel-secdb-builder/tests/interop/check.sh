#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
exec cargo test --locked -p rhel-secdb-builder --lib core_revisions::
