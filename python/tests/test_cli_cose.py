"""CLI round-trip for version 0.2 COSE manifests.

The command surface must not grow a flag for this: the envelope follows the
manifest version on the way out and the CBOR tag on the way in, so a user
signs and verifies the same way regardless of which envelope applies.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import cbor2
import pytest
from click.testing import CliRunner

from agent_manifest._signing import ed25519_from_private_bytes
from agent_manifest.cli import cli

SEED = bytes(range(32))
KP = ed25519_from_private_bytes(SEED)
NOW = datetime.now(timezone.utc)
FUTURE = (NOW + timedelta(days=90)).isoformat().replace("+00:00", "Z")
SHA = "sha256:" + "a" * 64
SHA_B = "sha256:" + "b" * 64


def manifest(version="0.2", **overrides):
    m = {
        "manifest_id": "018f4a3b-2c1d-7e5f-a8b9-0d1e2f3a4b5c",
        "agent_id": "spiffe://trust.example/agent/kyc/prod",
        "version": version,
        "issued_at": NOW.isoformat().replace("+00:00", "Z"),
        "expires_at": FUTURE,
        "issuer": "spiffe://trust.example/signing-authority",
        "crypto_profile": "standard",
        # Full-binding manifests require system_prompt, policy_bundle and
        # model_identity (GHSA-6hjj-gh3c-r6wv).
        "artifacts": {
            "system_prompt": {"hash": SHA},
            "policy_bundle": {"hash": SHA_B},
            "model_identity": {"version": "example-model-3", "deployment_type": "api"},
        },
    }
    m.update(overrides)
    return m


@pytest.fixture
def workspace(tmp_path):
    (tmp_path / "key.hex").write_text(SEED.hex())
    (tmp_path / "pub.hex").write_text(KP.public_bytes.hex())
    return tmp_path


def run(*args):
    return CliRunner().invoke(cli, [str(a) for a in args])


def test_signing_a_v02_manifest_produces_a_cose_envelope(workspace):
    draft = workspace / "draft.json"
    draft.write_text(json.dumps(manifest()))
    signed = workspace / "signed.cose"

    result = run("sign", draft, "--key", workspace / "key.hex", "-o", signed)
    assert result.exit_code == 0, result.output
    assert "COSE_Sign1" in result.output

    tagged = cbor2.loads(signed.read_bytes())
    assert tagged.tag == 18
    assert json.loads(tagged.value[2].decode())["manifest_id"] == (
        manifest()["manifest_id"]
    )


def test_signing_a_v01_manifest_is_unchanged(workspace):
    draft = workspace / "draft.json"
    draft.write_text(json.dumps(manifest(version="0.1")))
    signed = workspace / "signed.json"

    result = run("sign", draft, "--key", workspace / "key.hex", "-o", signed)
    assert result.exit_code == 0, result.output
    data = json.loads(signed.read_text())
    assert data["signature"]["algorithm"] == "Ed25519"


def test_cli_sign_preserves_signers_signed_at_byte_for_byte(workspace, monkeypatch):
    """The CLI must not re-stamp signed_at after Ed25519Signer.sign() has
    already set it (regression: #165 format invariant, second regression
    beyond MlDsa65Signer/HybridSigner/Ed25519Signer unit coverage - the CLI
    command has its own code path and was overwriting the correctly
    formatted value with a differently formatted one).

    _signed_at_now() is frozen to a fixed sentinel so this asserts the
    value the CLI writes is *identical* to what the signer produced -
    not merely a value that happens to match the same format. A wall-clock
    comparison could pass even with a stray overwrite line (both calls
    landing in the same second, both happening to be reformatted the same
    way) or fail on an unrelated second-boundary race; freezing the clock
    removes both failure modes.
    """
    sentinel = "2026-01-01T00:00:00Z"
    monkeypatch.setattr("agent_manifest._signing._signed_at_now", lambda: sentinel)

    draft = workspace / "draft.json"
    draft.write_text(json.dumps(manifest(version="0.1")))
    signed = workspace / "signed.json"

    result = run("sign", draft, "--key", workspace / "key.hex", "-o", signed)
    assert result.exit_code == 0, result.output

    data = json.loads(signed.read_text())
    assert data["signature"]["signed_at"] == sentinel


def test_a_cose_envelope_is_not_written_to_the_terminal(workspace):
    """Binary CBOR down stdout would corrupt it; refuse instead."""
    draft = workspace / "draft.json"
    draft.write_text(json.dumps(manifest()))
    result = run("sign", draft, "--key", workspace / "key.hex")
    assert result.exit_code != 0
    assert "--output" in result.output


def test_verify_detects_the_envelope_from_the_cbor_tag(workspace):
    draft = workspace / "draft.json"
    draft.write_text(json.dumps(manifest()))
    signed = workspace / "signed.cose"
    run("sign", draft, "--key", workspace / "key.hex", "-o", signed)

    out = workspace / "result.json"
    result = run(
        "verify", signed, "--public-key", workspace / "pub.hex", "--authorized-issuer", "spiffe://trust.example/signing-authority", "--signature-only", "-o", out
    )
    assert result.exit_code == 0, result.output
    assert json.loads(out.read_text())["result"] == "VALID"


def test_verify_reports_a_tampered_envelope(workspace):
    draft = workspace / "draft.json"
    draft.write_text(json.dumps(manifest()))
    signed = workspace / "signed.cose"
    run("sign", draft, "--key", workspace / "key.hex", "-o", signed)

    corrupted = bytearray(signed.read_bytes())
    corrupted[-1] ^= 0x01
    signed.write_bytes(bytes(corrupted))

    out = workspace / "result.json"
    result = run(
        "verify", signed, "--public-key", workspace / "pub.hex", "--authorized-issuer", "spiffe://trust.example/signing-authority", "-o", out
    )
    assert result.exit_code == 1
    assert json.loads(out.read_text())["result"] == "MISMATCH"


def test_verify_without_a_key_is_unverifiable_never_valid(workspace):
    draft = workspace / "draft.json"
    draft.write_text(json.dumps(manifest()))
    signed = workspace / "signed.cose"
    run("sign", draft, "--key", workspace / "key.hex", "-o", signed)

    out = workspace / "result.json"
    result = run("verify", signed, "-o", out)
    assert result.exit_code == 1
    assert json.loads(out.read_text())["result"] == "UNVERIFIABLE"


def test_a_file_that_is_neither_json_nor_cose_is_refused(workspace):
    junk = workspace / "junk.bin"
    junk.write_bytes(b"\x00\x01\x02 not a manifest")
    result = run("verify", junk)
    assert result.exit_code != 0
    assert "neither JSON nor a COSE envelope" in result.output


def test_the_round_trip_is_reproducible(workspace):
    """Ed25519 is deterministic, so signing twice gives identical bytes."""
    draft = workspace / "draft.json"
    draft.write_text(json.dumps(manifest()))
    first, second = workspace / "a.cose", workspace / "b.cose"
    run("sign", draft, "--key", workspace / "key.hex", "-o", first)
    run("sign", draft, "--key", workspace / "key.hex", "-o", second)
    assert first.read_bytes() == second.read_bytes()


# Issue #592: more than one --public-key, so a hybrid COSE_Sign can be verified.
ISSUER = "spiffe://trust.example/signing-authority"


@pytest.fixture
def hybrid(workspace):
    """A hybrid COSE_Sign envelope, and the public keys that signed it as hex files."""
    from agent_manifest._cose import sign_cose_sign_hybrid
    from agent_manifest._signing import (
        AlgorithmUnavailableError,
        HybridKeyPair,
        generate_ml_dsa65,
    )

    try:
        pq = generate_ml_dsa65()
    except AlgorithmUnavailableError:
        pytest.skip("ML-DSA-65 backend unavailable")
    pair = HybridKeyPair(ed25519=KP, ml_dsa65=pq)
    envelope = sign_cose_sign_hybrid(manifest(crypto_profile="post-quantum"), pair)
    (workspace / "hybrid.cose").write_bytes(envelope)
    (workspace / "pq.hex").write_text(pq.public_key_bytes.hex())
    (workspace / "combined.hex").write_text(
        (KP.public_bytes + pq.public_key_bytes).hex()
    )
    return SimpleNamespace(dir=workspace, pair=pair)


def verify_with_keys(subject, *key_files):
    out = subject.parent / "result.json"
    args = ["verify", subject, "--authorized-issuer", ISSUER, "--signature-only", "-o", out]
    for key_file in key_files:
        args += ["--public-key", key_file]
    result = run(*args)
    payload = json.loads(out.read_text()) if out.exists() else None
    out.unlink(missing_ok=True)
    return result, payload


def test_verify_accepts_the_two_keys_of_a_hybrid_cose_sign(hybrid):
    result, payload = verify_with_keys(
        hybrid.dir / "hybrid.cose", hybrid.dir / "pub.hex", hybrid.dir / "pq.hex"
    )
    assert result.exit_code == 0, result.output
    assert payload["result"] == "VALID"
    assert payload["signature_verified"] is True


def test_a_combined_hybrid_key_file_does_not_verify_a_cose_sign_on_its_own(hybrid):
    """A hybrid COSE_Sign names its two component keys, and a combined file is
    trusted only as the combined key, so it is not enough for this envelope."""
    result, payload = verify_with_keys(
        hybrid.dir / "hybrid.cose", hybrid.dir / "combined.hex"
    )
    assert result.exit_code == 1
    assert payload["result"] != "VALID"
    assert payload["signature_verified"] is False


def test_a_combined_hybrid_key_file_does_not_verify_a_classical_signature(hybrid):
    """The Ed25519 half of a combined key is not trusted by itself, so an
    Ed25519-only manifest cannot pass as hybrid. The SDK refuses it the same way."""
    draft = hybrid.dir / "draft.json"
    draft.write_text(json.dumps(manifest()))
    classical = hybrid.dir / "classical.cose"
    assert run("sign", draft, "--key", hybrid.dir / "key.hex", "-o", classical).exit_code == 0

    alone, alone_payload = verify_with_keys(classical, hybrid.dir / "pub.hex")
    assert (alone.exit_code, alone_payload["result"]) == (0, "VALID")

    result, payload = verify_with_keys(classical, hybrid.dir / "combined.hex")
    assert result.exit_code == 1
    assert payload["result"] != "VALID"
    assert payload["signature_verified"] is False


@pytest.mark.parametrize("key_file", ["pub.hex", "pq.hex"])
def test_one_component_key_alone_does_not_verify_a_hybrid_cose_sign(hybrid, key_file):
    result, payload = verify_with_keys(hybrid.dir / "hybrid.cose", hybrid.dir / key_file)
    assert result.exit_code == 1
    assert payload["result"] == "MISMATCH"
    assert payload["signature_verified"] is False


def test_a_v01_hybrid_manifest_needs_the_combined_key(hybrid):
    """Separate keys are not paired on the caller's behalf, so a v0.1 hybrid
    signature, which names one combined key, verifies only against that key."""
    from agent_manifest._signing import HybridSigner

    signed = manifest("0.1", crypto_profile="post-quantum")
    signed["signature"] = HybridSigner(hybrid.pair).sign(signed)
    path = hybrid.dir / "hybrid_v01.json"
    path.write_text(json.dumps(signed))

    result, payload = verify_with_keys(path, hybrid.dir / "combined.hex")
    assert result.exit_code == 0, result.output
    assert payload["result"] == "VALID"

    result, payload = verify_with_keys(path, hybrid.dir / "pub.hex", hybrid.dir / "pq.hex")
    assert result.exit_code == 1
    assert payload["result"] != "VALID"


def test_a_public_key_given_twice_is_refused(hybrid):
    result, _ = verify_with_keys(
        hybrid.dir / "hybrid.cose", hybrid.dir / "pub.hex", hybrid.dir / "pub.hex"
    )
    assert result.exit_code != 0
    assert "--public-key given more than once" in result.output


def test_a_missing_public_key_file_is_refused(hybrid):
    result, _ = verify_with_keys(hybrid.dir / "hybrid.cose", hybrid.dir / "missing.hex")
    assert result.exit_code != 0
    assert "Public key file not found" in result.output


def test_a_public_key_of_the_wrong_length_is_refused(hybrid):
    wrong = hybrid.dir / "wrong_length.hex"
    wrong.write_text("aa" * 48)
    result, _ = verify_with_keys(hybrid.dir / "hybrid.cose", wrong)
    assert result.exit_code != 0
    assert (
        "Public key must be 32 (Ed25519), 1952 (ML-DSA-65), or 1984 (hybrid) "
        "bytes, got 48 bytes." in result.output
    )


@pytest.mark.parametrize(
    ("flags", "label"),
    [
        (lambda key: ["--public-key", key], "Public key"),
        (lambda key: ["--approver-key", f"approver={key}"], "Approver key"),
    ],
    ids=["public-key", "approver-key"],
)
def test_an_unreadable_key_file_is_a_clean_error(workspace, monkeypatch, flags, label):
    draft = workspace / "draft.json"
    draft.write_text(json.dumps(manifest()))
    signed = workspace / "signed.cose"
    run("sign", draft, "--key", workspace / "key.hex", "-o", signed)

    real_read_text = Path.read_text

    def deny(self, *args, **kwargs):
        if self.name == "pub.hex":
            raise PermissionError(13, "Permission denied")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", deny)
    result = run("verify", signed, *flags(workspace / "pub.hex"))
    assert result.exit_code != 0
    assert f"{label} file could not be read: Permission denied" in result.output
    assert "Traceback" not in result.output
