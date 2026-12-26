"""Offline Ed25519 Audit Checkpoint Verifier for BANK-SHIELD XDR.

Usage:
    python scripts/verify_checkpoint.py <checkpoint_bundle.json> [--pubkey <pub.pem>]
"""

import argparse
import base64
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def verify_bundle(bundle: dict, public_key_pem: str | None = None) -> tuple[bool, str]:
    alg = bundle.get("signature_algorithm")
    if alg != "Ed25519":
        return False, f"Unsupported or legacy symmetric algorithm: {alg}"
    manifest = bundle.get("manifest")
    sig_b64 = bundle.get("signature_b64")
    pub_pem = public_key_pem or bundle.get("public_key_pem")
    if not isinstance(manifest, dict) or not sig_b64 or not pub_pem:
        return False, "Missing manifest, signature_b64, or public_key_pem."

    raw_manifest = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        pub = serialization.load_pem_public_key(str(pub_pem).encode("ascii"))
        if not isinstance(pub, ed25519.Ed25519PublicKey):
            return False, "Provided public key is not Ed25519."
        pub.verify(base64.b64decode(sig_b64), raw_manifest)
        return (
            True,
            f"VERIFIED Ed25519 checkpoint={manifest.get('checkpoint_code')} "
            f"merkle_root={manifest.get('merkle_root_sha256')}",
        )
    except (InvalidSignature, ValueError) as exc:
        return False, f"VERIFICATION FAILED: {exc}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify exported BANK-SHIELD XDR audit checkpoint.")
    parser.add_argument("bundle", type=Path, help="Path to exported checkpoint JSON bundle")
    parser.add_argument("--pubkey", type=Path, default=None, help="Optional trusted public PEM")
    args = parser.parse_args()

    bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    pub_pem = args.pubkey.read_text(encoding="utf-8") if args.pubkey else None
    ok, msg = verify_bundle(bundle, pub_pem)
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
