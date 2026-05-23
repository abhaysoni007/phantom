import click
import os
import json
import hashlib
from phantom.core.crypto.keys import generate_keypair, PhantomKeyPair
from phantom.core.protocol.envelope import encrypt_file, decrypt_file
from phantom.core.protocol.verify import verify_biography, BiographyRejected
from phantom.core.nist.attestation import attest_entropy


@click.group()
def cli():
    pass


@cli.command()
@click.option("--bits", default=128, help="Biography prime bit length")
@click.option("--out", required=True, help="Output .phantom-key file path")
@click.option("--passphrase", default=None, help="Encrypt key file with Argon2id (omit for plaintext)")
def keygen(bits, out, passphrase):
    """Generate a PHANTOM keypair with prime biography."""
    click.echo(f"Generating keypair ({bits}-bit biography prime)...")
    kp = generate_keypair(bits)
    with open(out, "wb") as f:
        f.write(kp.serialize(passphrase=passphrase))
    protected = "encrypted (Argon2id+AES-256-GCM)" if passphrase else "plaintext (no passphrase)"
    click.echo(f"Keypair written to {out} [{protected}]")
    click.echo(f"Ed25519 public: {kp.ed25519_public_bytes.hex()}")
    click.echo(f"Biography NIST score: {kp.biography.entropy_nist_score:.4f}")


@cli.command()
@click.argument("file")
@click.option("--key", required=True, help="Recipient .phantom-key file")
@click.option("--sender-key", required=True, help="Sender .phantom-key file")
@click.option("--out", help="Output file (default: <file>.phantom)")
def encrypt(file, key, sender_key, out):
    """Encrypt a file to .phantom format."""
    with open(file, "rb") as f:
        plaintext = f.read()
    with open(key, "rb") as f:
        recipient = PhantomKeyPair.deserialize(f.read())
    with open(sender_key, "rb") as f:
        sender = PhantomKeyPair.deserialize(f.read())
    ciphertext = encrypt_file(plaintext, recipient, sender, original_filename=os.path.basename(file))
    out_path = out or file + ".phantom"
    with open(out_path, "wb") as f:
        f.write(ciphertext)
    click.echo(f"Encrypted -> {out_path} ({len(ciphertext)} bytes)")


@cli.command()
@click.argument("file")
@click.option("--key", required=True, help="Recipient .phantom-key file")
@click.option("--sender-pub", required=True, help="Sender Ed25519 public key hex")
@click.option("--out", help="Output file (default: <file>.dec)")
def decrypt(file, key, sender_pub, out):
    """Decrypt a .phantom file."""
    with open(file, "rb") as f:
        data = f.read()
    with open(key, "rb") as f:
        recipient = PhantomKeyPair.deserialize(f.read())
    sender_pubkey = bytes.fromhex(sender_pub)
    plaintext, original_filename = decrypt_file(data, recipient, sender_pubkey)
    if out:
        out_path = out
    elif original_filename:
        out_path = os.path.join(os.path.dirname(file), original_filename)
    else:
        out_path = file.replace(".phantom", ".dec")
    with open(out_path, "wb") as f:
        f.write(plaintext)
    click.echo(f"Decrypted -> {out_path} ({len(plaintext)} bytes)")


@cli.command()
@click.argument("file")
@click.option("--key", required=True, help=".phantom-key file to inspect")
def inspect(file, key):
    """Inspect biography of a .phantom-key or .phantom file."""
    with open(key, "rb") as f:
        kp = PhantomKeyPair.deserialize(f.read())
    bio = kp.biography
    click.echo(json.dumps({
        "candidates_rejected": bio.candidates_rejected,
        "entropy_source": bio.entropy_source,
        "entropy_nist_score": bio.entropy_nist_score,
        "hamming_weight": bio.hamming_weight,
        "is_safe_prime": bio.is_safe_prime,
        "lucas_passed": bio.lucas_passed,
        "aks_passed": bio.aks_passed,
        "fermat_passed": bio.fermat_passed,
        "generation_time_ms": bio.generation_time_ms,
        "commitment": bio.commitment.hex(),
        "commitment_valid": bio.verify_commitment(),
    }, indent=2))


@cli.command("verify-key")
@click.argument("keyfile")
def verify_key(keyfile):
    """Verify biography of a .phantom-key file."""
    with open(keyfile, "rb") as f:
        kp = PhantomKeyPair.deserialize(f.read())
    try:
        score = verify_biography(kp.biography, strict=False)
        click.echo(f"PASS biography score={score:.4f}")
    except BiographyRejected as e:
        click.echo(f"FAIL {e}", err=True)
        raise SystemExit(1)


if __name__ == "__main__":
    cli()
