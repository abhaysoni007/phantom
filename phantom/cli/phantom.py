"""
PHANTOM v3 command-line interface (generation-binding protocol).

Keys are generation-bound: each secret scalar is derived from an entropy
commitment and a public beacon round, and the public key is recomputable from
that evidence. This CLI uses a deterministic offline FixtureBeacon so it runs
without network; production deployments pin a real drand chain (see
phantom.core.provenance.drand.VerifyingBeacon).
"""
import json
import os

import click

from phantom.core.crypto.keys import PhantomKeyPair, generate_keypair, KeyDecryptionError
from phantom.core.protocol.envelope import encrypt_file, decrypt_file
from phantom.core.provenance.beacon import FixtureBeacon
from phantom.core.provenance.transcript import verify_transcript, TranscriptRejected

# Fixed offline beacon so keygen/encrypt/decrypt share one chain in this CLI.
_CHAIN = b"phantom-cli"


def _beacon():
    return FixtureBeacon(chain_id=_CHAIN)


@click.group()
def cli():
    """PHANTOM v3 — generation-binding file encryption."""


@cli.command()
@click.option("--out", required=True, help="Output .phantom-key file path")
@click.option("--passphrase", required=True, help="Encrypt key file (Argon2id+AES-256-GCM), min 8 chars")
@click.option("--r-c", "r_c", default=10, show_default=True, help="Commit beacon round")
@click.option("--r-d", "r_d", default=12, show_default=True, help="Derive beacon round (> r_c, within window)")
def keygen(out, passphrase, r_c, r_d):
    """Generate a generation-bound keypair."""
    kp = generate_keypair(_beacon(), r_c, r_d)
    with open(out, "wb") as f:
        f.write(kp.serialize(passphrase=passphrase))
    click.echo(f"Keypair written to {out} [encrypted]")
    click.echo(f"pk_sig (identity, share this): {kp.pk_sig.hex()}")
    click.echo(f"pk_enc: {kp.pk_enc.hex()}")


@cli.command()
@click.argument("file")
@click.option("--key", required=True, help="Recipient .phantom-key file")
@click.option("--key-pass", required=True, help="Recipient key passphrase")
@click.option("--sender-key", required=True, help="Sender .phantom-key file")
@click.option("--sender-pass", required=True, help="Sender key passphrase")
@click.option("--out", help="Output file (default: <file>.phantom)")
def encrypt(file, key, key_pass, sender_key, sender_pass, out):
    """Encrypt a file to .phantom format."""
    with open(file, "rb") as f:
        plaintext = f.read()
    recipient = PhantomKeyPair.deserialize(open(key, "rb").read(), passphrase=key_pass)
    sender = PhantomKeyPair.deserialize(open(sender_key, "rb").read(), passphrase=sender_pass)
    blob = encrypt_file(plaintext, recipient, sender, _beacon(), original_filename=os.path.basename(file))
    out_path = out or file + ".phantom"
    with open(out_path, "wb") as f:
        f.write(blob)
    click.echo(f"Encrypted -> {out_path} ({len(blob)} bytes)")


@cli.command()
@click.argument("file")
@click.option("--key", required=True, help="Recipient .phantom-key file")
@click.option("--key-pass", required=True, help="Recipient key passphrase")
@click.option("--sender-pub", required=True, help="Sender pk_sig (identity key hex)")
@click.option("--out", help="Output file (default: recovered original filename)")
def decrypt(file, key, key_pass, sender_pub, out):
    """Decrypt a .phantom file."""
    data = open(file, "rb").read()
    recipient = PhantomKeyPair.deserialize(open(key, "rb").read(), passphrase=key_pass)
    plaintext, original_filename = decrypt_file(
        data, recipient, bytes.fromhex(sender_pub), _beacon()
    )
    out_path = out or (
        os.path.join(os.path.dirname(file), original_filename)
        if original_filename else file.replace(".phantom", ".dec")
    )
    with open(out_path, "wb") as f:
        f.write(plaintext)
    click.echo(f"Decrypted -> {out_path} ({len(plaintext)} bytes)")


@cli.command()
@click.argument("keyfile")
@click.option("--key-pass", required=True, help="Key passphrase")
def inspect(keyfile, key_pass):
    """Show the generation-binding transcript of a key file."""
    kp = PhantomKeyPair.deserialize(open(keyfile, "rb").read(), passphrase=key_pass)
    t = kp.transcript
    click.echo(json.dumps({
        "suite_id": t.suite_id.decode(),
        "chain_id": t.chain_id.decode(errors="replace"),
        "r_c": t.r_c,
        "r_d": t.r_d,
        "commit": t.commit.hex(),
        "pk_enc": t.pk_enc.hex(),
        "pk_sig": t.pk_sig.hex(),
        "transcript_hash": kp.transcript_hash.hex(),
    }, indent=2))


@cli.command("verify-key")
@click.argument("keyfile")
@click.option("--key-pass", required=True, help="Key passphrase")
def verify_key(keyfile, key_pass):
    """Verify a key file's transcript (recomputes pk from the beacon)."""
    kp = PhantomKeyPair.deserialize(open(keyfile, "rb").read(), passphrase=key_pass)
    try:
        verify_transcript(kp.transcript, _beacon())
        click.echo("PASS - transcript verifies (public keys recomputed from beacon)")
    except TranscriptRejected as e:
        click.echo(f"FAIL — {e}", err=True)
        raise SystemExit(1)


if __name__ == "__main__":
    cli()
