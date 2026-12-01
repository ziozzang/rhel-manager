"""Recreate the three public fixtures. Run with --check to verify without writing."""
import argparse
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def fixture(name, key, data, message):
    signature = key.sign(message)
    key.public_key().verify(signature, message)
    envelope = dict(schema_version=1, **data, signature=signature.hex())
    for suffix, contents in [("json", encode(envelope)), ("hex", message.hex().encode() + b"\n")]:
        path = Path(__file__).with_name(f"{name}.{suffix}")
        if options.check:
            if path.read_bytes() != contents:
                raise ValueError(f"{path.name} differs from the OpenSSL fixture")
        else:
            path.write_bytes(contents)
    return envelope


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--check", action="store_true")
options = parser.parse_args()
root, plan, bundle = (Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n in (1, 2, 3))
policy = dict(generation=1, validity=dict(created_at=10, expires_at=100),
              active=dict(sorted([(public(plan), "plan"), (public(bundle), "bundle")])), revoked=[])
cert = fixture("policy", root, dict(policy=policy), encode(["rhel-manager/key-policy/v1", policy]))
package = dict(name="zlib", epoch=0, version="1.2.11", release="1.el9", arch="x86_64")
digest = hashlib.sha256(b"upgrade\tzlib-0:1.2.11-1.el9.x86_64\n").hexdigest()
action = dict(host_id="host-1", dnf_preflight_hash=digest, operation=dict(upgrade=[package]),
              changes=[dict(kind="upgrade", package=package)], restart="report_only",
              services=["example.service"], dry_run=False)
validity = dict(created_at=15, expires_at=90)
for name, domain, key, payload in [
    ("plan", "patch-plan", plan, dict(plan_id="plan-1", snapshot_id="snap-1", validity=validity, action=action)),
    ("bundle", "bundle-manifest", bundle, dict(snapshot_id="snap-1", sequence_number=1, validity=validity,
                                              blobs={hashlib.sha256(b"blob").hexdigest(): 4})),
]:
    fixture(name, key, dict(policy=cert, key_id=public(key), payload=payload),
            encode([f"rhel-manager/{domain}/v1", public(key), cert, payload]))
