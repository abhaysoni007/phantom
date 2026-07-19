import asyncio
import base64
import json
import os
import struct
import threading
import time
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Query, Form, UploadFile, File
from fastapi.responses import StreamingResponse, Response, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from phantom.core.primes.biography import generate_prime_with_biography
from phantom.core.primes import generator as _gen_module
from phantom.core.primes import biography as _bio_module
from phantom.core.protocol.verify import verify_biography, BiographyRejected
from phantom.core.crypto.keys import PhantomKeyPair, generate_keypair, KeyDecryptionError

app = FastAPI(title="AXIOM Prime Engine API", version="0.1.0")

# ---------------------------------------------------------------------------
# In-memory analytics store
# ---------------------------------------------------------------------------
_sessions: list[dict] = []
_session_counter = 0


def _record_session(bio, bit_length: int, safe: bool) -> None:
    global _session_counter
    _session_counter += 1
    _sessions.append({
        "id": _session_counter,
        "timestamp": time.time(),
        "bit_length": bit_length,
        "safe": safe,
        "candidates_rejected": bio.candidates_rejected,
        "generation_time_ms": bio.generation_time_ms,
        "nist_score": bio.entropy_nist_score,
        "hamming_weight": bio.hamming_weight,
        "hamming_ratio": bio.hamming_weight / bit_length if bit_length else 0,
        "lucas_passed": bio.lucas_passed,
        "aks_passed": bio.aks_passed,
        "fermat_passed": bio.fermat_passed,
        "commitment_hex": bio.commitment.hex(),
    })

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------

class GenerateRequest(BaseModel):
    bit_length: int = Field(default=512, ge=64, le=2048)
    safe: bool = Field(default=True)


class BiographyOut(BaseModel):
    candidates_rejected: int
    entropy_source: str
    entropy_nist_score: float
    hamming_weight: int
    is_safe_prime: bool
    miller_rabin_witnesses: list[int]
    lucas_passed: bool
    aks_passed: bool
    fermat_passed: bool
    generation_time_ms: float
    commitment: str
    commitment_valid: bool


class GenerateResponse(BaseModel):
    prime_hex: str
    prime_decimal: str
    bit_length: int
    biography: BiographyOut
    biography_verified: bool
    biography_rejection_reason: str | None


class KeypairRequest(BaseModel):
    bit_length: int = Field(default=128, ge=64, le=1024)
    passphrase: str = Field(default="")


class KeypairResponse(BaseModel):
    x25519_public: str
    ed25519_public: str
    biography: BiographyOut
    biography_verified: bool
    key_file_b64: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _bio_to_out(bio) -> BiographyOut:
    return BiographyOut(
        candidates_rejected=bio.candidates_rejected,
        entropy_source=bio.entropy_source,
        entropy_nist_score=bio.entropy_nist_score,
        hamming_weight=bio.hamming_weight,
        is_safe_prime=bio.is_safe_prime,
        miller_rabin_witnesses=bio.miller_rabin_witnesses,
        lucas_passed=bio.lucas_passed,
        aks_passed=bio.aks_passed,
        fermat_passed=bio.fermat_passed,
        generation_time_ms=bio.generation_time_ms,
        commitment=bio.commitment.hex(),
        commitment_valid=bio.verify_commitment(),
    )


def _build_response(prime: int, bio) -> GenerateResponse:
    rejection = None
    verified = True
    try:
        verify_biography(bio, strict=False)
    except BiographyRejected as e:
        verified = False
        rejection = str(e)
    return GenerateResponse(
        prime_hex=hex(prime),
        prime_decimal=str(prime),
        bit_length=prime.bit_length(),
        biography=_bio_to_out(bio),
        biography_verified=verified,
        biography_rejection_reason=rejection,
    )


# ---------------------------------------------------------------------------
# POST /api/generate
# ---------------------------------------------------------------------------

@app.post("/api/generate", response_model=GenerateResponse)
async def generate_prime(req: GenerateRequest):
    try:
        loop = asyncio.get_event_loop()
        prime, bio = await loop.run_in_executor(
            None,
            lambda: generate_prime_with_biography(req.bit_length, safe=req.safe),
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    _record_session(bio, req.bit_length, req.safe)
    return _build_response(prime, bio)


# ---------------------------------------------------------------------------
# GET /api/generate/stream  (SSE)
# ---------------------------------------------------------------------------

def _generate_with_progress(bit_length, safe, progress_queue, loop):
    counter = [0]
    original = _gen_module.is_probable_prime

    def _counted(n):
        result = original(n)
        counter[0] += 1
        if counter[0] % 50 == 0:
            asyncio.run_coroutine_threadsafe(
                progress_queue.put(("candidate_tested", {"candidates_tested": counter[0]})),
                loop,
            )
        return result

    _gen_module.is_probable_prime = _counted
    _bio_module.is_probable_prime = _counted  # biography.py uses a local import reference
    try:
        prime, bio = generate_prime_with_biography(bit_length, safe=safe)
    finally:
        _gen_module.is_probable_prime = original
        _bio_module.is_probable_prime = original
    return prime, bio


async def _sse_stream(bit_length: int, safe: bool) -> AsyncIterator[str]:
    loop = asyncio.get_event_loop()
    queue: asyncio.Queue = asyncio.Queue()

    def _run():
        try:
            prime, bio = _generate_with_progress(bit_length, safe, queue, loop)
            asyncio.run_coroutine_threadsafe(queue.put(("done", (prime, bio))), loop)
        except Exception as e:
            asyncio.run_coroutine_threadsafe(queue.put(("error", str(e))), loop)

    threading.Thread(target=_run, daemon=True).start()

    while True:
        event_name, data = await queue.get()
        if event_name == "candidate_tested":
            yield f"event: candidate_tested\ndata: {json.dumps(data)}\n\n"
        elif event_name == "done":
            prime, bio = data
            _record_session(bio, bit_length, safe)
            resp = _build_response(prime, bio)
            yield f"event: done\ndata: {resp.model_dump_json()}\n\n"
            break
        elif event_name == "error":
            yield f"event: error\ndata: {json.dumps({'detail': data})}\n\n"
            break


@app.get("/api/generate/stream")
async def generate_stream(
    bit_length: int = Query(default=512, ge=64, le=2048),
    safe: bool = Query(default=True),
):
    return StreamingResponse(
        _sse_stream(bit_length, safe),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ---------------------------------------------------------------------------
# POST /api/keypair
# ---------------------------------------------------------------------------

@app.post("/api/keypair", response_model=KeypairResponse)
async def create_keypair(req: KeypairRequest):
    if not req.passphrase or len(req.passphrase) < 8:
        raise HTTPException(
            status_code=400,
            detail="Passphrase is required and must be at least 8 characters. "
                   "Unencrypted key storage is not permitted."
        )
    try:
        loop = asyncio.get_event_loop()
        kp = await loop.run_in_executor(
            None, lambda: generate_keypair(req.bit_length)
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    rejection = None
    verified = True
    try:
        verify_biography(kp.biography, strict=False)
    except BiographyRejected as e:
        verified = False
        rejection = str(e)

    key_bytes = kp.serialize(passphrase=req.passphrase)
    return KeypairResponse(
        x25519_public=kp.x25519_public_bytes.hex(),
        ed25519_public=kp.ed25519_public_bytes.hex(),
        biography=_bio_to_out(kp.biography),
        biography_verified=verified,
        key_file_b64=base64.b64encode(key_bytes).decode(),
    )


# ---------------------------------------------------------------------------
# POST /api/encrypt
# ---------------------------------------------------------------------------

@app.post("/api/encrypt")
async def encrypt_file_endpoint(
    file: UploadFile = File(...),
    sender_key: UploadFile = File(...),
    recipient_pubkey: str = Form(...),
    biography_commitment: str = Form(...),
    passphrase: str = Form(default=""),
):
    from phantom.core.protocol.envelope import encrypt_file
    from phantom.core.primes.biography import PrimeBiography
    import msgpack

    try:
        plaintext = await file.read()
        sender_key_bytes = await sender_key.read()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"File read error: {e}")

    try:
        pp = passphrase if passphrase else None
        sender_kp = PhantomKeyPair.deserialize(sender_key_bytes, passphrase=pp)
    except KeyDecryptionError as e:
        raise HTTPException(status_code=401, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid sender key file: {e}")

    try:
        rec_pub_bytes = bytes.fromhex(recipient_pubkey.strip())
        bio_commit_bytes = bytes.fromhex(biography_commitment.strip())
        if len(rec_pub_bytes) != 32:
            raise ValueError("X25519 public key must be 32 bytes")
        if len(bio_commit_bytes) != 32:
            raise ValueError("Biography commitment must be 32 bytes")
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    # Minimal recipient object — encrypt_file only reads .x25519_public_bytes
    # and .biography.commitment; sender's biography is embedded in the file.
    class _RecipientPublicKey:
        class _Commit:
            __slots__ = ('commitment',)
            def __init__(self, c): self.commitment = c
        def __init__(self, pub, commit):
            self.x25519_public_bytes = pub
            self.biography = self._Commit(commit)

    recipient_pub = _RecipientPublicKey(rec_pub_bytes, bio_commit_bytes)

    try:
        loop = asyncio.get_event_loop()
        ciphertext = await loop.run_in_executor(
            None, lambda: encrypt_file(plaintext, recipient_pub, sender_kp)
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Encryption failed: {e}")

    out_name = (file.filename or "file") + ".axiom"
    return Response(
        content=ciphertext,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
    )


# ---------------------------------------------------------------------------
# POST /api/encrypt/multi
# ---------------------------------------------------------------------------

@app.post("/api/encrypt/multi")
async def encrypt_multi_endpoint(
    file: UploadFile = File(...),
    recipients_json: str = Form(...),
    sender_key: UploadFile = File(...),
    passphrase: str = Form(default=""),
):
    """recipients_json: JSON array of {pubkey_x25519: hex, biography_commitment: hex}"""
    import json as _json
    from phantom.core.protocol.multirecipient import encrypt_multi as _encrypt_multi

    try:
        plaintext = await file.read()
        sender_key_bytes = await sender_key.read()
    except Exception as e:
        raise HTTPException(400, f"File read error: {e}")

    try:
        pp = passphrase if passphrase else None
        sender_kp = PhantomKeyPair.deserialize(sender_key_bytes, passphrase=pp)
    except KeyDecryptionError as e:
        raise HTTPException(401, str(e))
    except Exception as e:
        raise HTTPException(400, f"Invalid sender key: {e}")

    try:
        recs_raw = _json.loads(recipients_json)
        recipients = []
        for r in recs_raw:
            pub = bytes.fromhex(r["pubkey_x25519"])
            commit = bytes.fromhex(r["biography_commitment"])
            if len(pub) != 32:
                raise ValueError("pubkey_x25519 must be 32 bytes")
            if len(commit) != 32:
                raise ValueError("biography_commitment must be 32 bytes")
            recipients.append((pub, commit))
    except Exception as e:
        raise HTTPException(400, f"Invalid recipients: {e}")

    if not recipients:
        raise HTTPException(400, "At least one recipient required")
    if len(recipients) > 100:
        raise HTTPException(400, "Maximum 100 recipients per envelope")

    try:
        loop = asyncio.get_event_loop()
        envelope = await loop.run_in_executor(
            None, lambda: _encrypt_multi(plaintext, recipients, sender_kp.ed25519_private)
        )
    except Exception as e:
        raise HTTPException(500, f"Encryption failed: {e}")

    out_name = (file.filename or "file") + ".phantom-multi"
    return Response(
        content=envelope,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
    )


# ---------------------------------------------------------------------------
# POST /api/decrypt
# ---------------------------------------------------------------------------

@app.post("/api/decrypt")
async def decrypt_file_endpoint(
    file: UploadFile = File(...),
    recipient_key: UploadFile = File(...),
    sender_pubkey: str = Form(...),
    passphrase: str = Form(default=""),
):
    from phantom.core.protocol.envelope import decrypt_file

    try:
        ciphertext = await file.read()
        recipient_key_bytes = await recipient_key.read()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"File read error: {e}")

    try:
        pp = passphrase if passphrase else None
        recipient_kp = PhantomKeyPair.deserialize(recipient_key_bytes, passphrase=pp)
    except KeyDecryptionError as e:
        raise HTTPException(status_code=401, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid recipient key file: {e}")

    try:
        sender_pub_bytes = bytes.fromhex(sender_pubkey.strip())
        if len(sender_pub_bytes) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    try:
        loop = asyncio.get_event_loop()
        plaintext, _orig_fn = await loop.run_in_executor(
            None, lambda: decrypt_file(ciphertext, recipient_kp, sender_pub_bytes)
        )
    except BiographyRejected as e:
        raise HTTPException(status_code=422, detail=f"Biography rejected: {e}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Decryption failed: {e}")

    orig_name = file.filename or "decrypted"
    if orig_name.endswith(".axiom"):
        orig_name = orig_name[:-6]
    return Response(
        content=plaintext,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{orig_name}"'},
    )


# ---------------------------------------------------------------------------
# POST /api/inspect  — parse .axiom header without decryption
# ---------------------------------------------------------------------------

@app.post("/api/inspect")
async def inspect_file(file: UploadFile = File(...)):
    data = await file.read()

    if len(data) < 96:
        raise HTTPException(status_code=400, detail="File too small to be a valid .axiom file")

    off = 0
    magic = data[off:off+4]; off += 4
    if magic != b"\x50\x48\x41\x4E":
        raise HTTPException(status_code=400, detail=f"Invalid magic bytes: {magic.hex()}")

    version, flags = struct.unpack(">HH", data[off:off+4]); off += 4
    ephemeral_pub = data[off:off+32]; off += 32
    bio_commitment = data[off:off+32]; off += 32
    nist_score_raw = data[off:off+4]
    nist_score, = struct.unpack(">f", nist_score_raw); off += 4
    nonce = data[off:off+12]; off += 12
    payload_len, = struct.unpack(">Q", data[off:off+8]); off += 8

    total_size = len(data)
    sig_offset = total_size - 64
    signature = data[sig_offset:].hex() if sig_offset > 0 else ""

    return {
        "magic": magic.hex().upper(),
        "magic_ascii": magic.decode("ascii", errors="replace"),
        "version": version,
        "flags": f"0x{flags:04X}",
        "ephemeral_pubkey": ephemeral_pub.hex(),
        "biography_commitment": bio_commitment.hex(),
        "nist_score": round(float(nist_score), 6),
        "nonce": nonce.hex(),
        "payload_len": payload_len,
        "total_size": total_size,
        "signature": signature,
        "header_valid": True,
    }


# ---------------------------------------------------------------------------
# Analytics
# ---------------------------------------------------------------------------

class AnalyticsRecordRequest(BaseModel):
    bit_length: int
    safe: bool
    candidates_rejected: int
    generation_time_ms: float
    nist_score: float
    hamming_weight: int
    hamming_ratio: float
    lucas_passed: bool
    aks_passed: bool
    fermat_passed: bool
    commitment_hex: str


@app.get("/api/analytics/sessions")
async def analytics_sessions():
    return _sessions


@app.post("/api/analytics/record", status_code=201)
async def analytics_record(req: AnalyticsRecordRequest):
    global _session_counter
    _session_counter += 1
    _sessions.append({
        "id": _session_counter,
        "timestamp": time.time(),
        "bit_length": req.bit_length,
        "safe": req.safe,
        "candidates_rejected": req.candidates_rejected,
        "generation_time_ms": req.generation_time_ms,
        "nist_score": req.nist_score,
        "hamming_weight": req.hamming_weight,
        "hamming_ratio": req.hamming_ratio,
        "lucas_passed": req.lucas_passed,
        "aks_passed": req.aks_passed,
        "fermat_passed": req.fermat_passed,
        "commitment_hex": req.commitment_hex,
    })
    return {"id": _session_counter}


@app.get("/api/analytics/entropy/test")
async def analytics_entropy_test():
    from phantom.core.nist.attestation import attest_entropy
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(None, lambda: attest_entropy(os.urandom(10000)))
    return result


@app.get("/api/analytics/benchmark")
async def analytics_benchmark():
    from phantom.core.protocol.envelope import encrypt_file, decrypt_file

    loop = asyncio.get_event_loop()

    def _run_benchmark():
        kp = generate_keypair(128)
        sizes = [1024, 10240, 102400, 1048576]
        labels = ["1 KB", "10 KB", "100 KB", "1 MB"]
        results = []
        for size, label in zip(sizes, labels):
            data = os.urandom(size)
            t0 = time.perf_counter()
            ct = encrypt_file(data, kp, kp)
            enc_ms = (time.perf_counter() - t0) * 1000
            t0 = time.perf_counter()
            pt, _ = decrypt_file(ct, kp, kp.ed25519_public_bytes)
            dec_ms = (time.perf_counter() - t0) * 1000
            overhead = ((enc_ms + dec_ms) / max(enc_ms, 0.001)) * 100 - 100
            results.append({
                "size_bytes": size,
                "size_label": label,
                "encrypt_ms": round(enc_ms, 2),
                "decrypt_ms": round(dec_ms, 2),
                "overhead_pct": round(overhead, 1),
            })
        return results

    try:
        results = await loop.run_in_executor(None, _run_benchmark)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    return results


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.post("/api/keypair/inspect")
async def inspect_keypair(file: UploadFile = File(...)):
    """Parse a .axiom-key file and return public fields (no private key exposure)."""
    data = await file.read()
    if len(data) < 4:
        raise HTTPException(400, "File too small")

    _MAGIC_PLAIN = b"\x50\x4B\x50\x4C"
    _MAGIC_ENC   = b"\x50\x4B\x45\x4E"
    magic = data[:4]
    is_encrypted = magic == _MAGIC_ENC
    is_plain = magic == _MAGIC_PLAIN

    if not (is_encrypted or is_plain):
        raise HTTPException(400, "Not a valid .axiom-key file")

    result: dict = {
        "file_name": file.filename,
        "file_size": len(data),
        "is_encrypted": is_encrypted,
        "magic_hex": magic.hex().upper(),
    }

    if is_plain:
        try:
            import msgpack as _mp
            payload = data[4:]
            p = _mp.unpackb(payload, raw=False)
            bio_bytes = p.get("biography")
            bio = None
            if bio_bytes:
                bp = _mp.unpackb(bio_bytes, raw=False)
                bio = bp
            x25519_pub = None
            ed25519_pub = None
            # Derive pubkeys from private key bytes
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            x_priv_bytes = p.get("x25519_private")
            ed_priv_bytes = p.get("ed25519_private")
            if x_priv_bytes:
                x_priv = X25519PrivateKey.from_private_bytes(x_priv_bytes)
                x25519_pub = x_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex().upper()
            if ed_priv_bytes:
                ed_priv = Ed25519PrivateKey.from_private_bytes(ed_priv_bytes)
                ed25519_pub = ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex().upper()
            result["x25519_public"] = x25519_pub
            result["ed25519_public"] = ed25519_pub
            if bio:
                commit = bio.get("commitment")
                result["biography"] = {
                    "candidates_rejected": bio.get("candidates_rejected"),
                    "entropy_source": bio.get("entropy_source"),
                    "entropy_nist_score": bio.get("entropy_nist_score"),
                    "hamming_weight": bio.get("hamming_weight"),
                    "is_safe_prime": bio.get("is_safe_prime"),
                    "lucas_passed": bio.get("lucas_passed"),
                    "aks_passed": bio.get("aks_passed"),
                    "fermat_passed": bio.get("fermat_passed"),
                    "generation_time_ms": bio.get("generation_time_ms"),
                    "commitment": commit.hex().upper() if isinstance(commit, (bytes, bytearray)) else str(commit),
                }
        except Exception as ex:
            result["parse_error"] = str(ex)

    if is_encrypted:
        result["argon2id_salt"] = data[4:20].hex().upper()

    return result


@app.get("/landing")
async def landing():
    return FileResponse("static/landing.html")


@app.get("/api/health")
async def health():
    return {"status": "ok", "engine": "axiom-prime-v0.1"}


# ---------------------------------------------------------------------------
# POST /api/verify  — detailed primality verification
# ---------------------------------------------------------------------------

def _sieve(limit: int) -> list[int]:
    sieve = bytearray([1]) * (limit + 1)
    sieve[0] = sieve[1] = 0
    for i in range(2, int(limit**0.5) + 1):
        if sieve[i]:
            sieve[i*i::i] = bytearray(len(sieve[i*i::i]))
    return [i for i, v in enumerate(sieve) if v]

_SMALL_PRIMES = _sieve(1583)  # 251 primes
_MR_WITNESSES = [2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71]


def _run_verify(n: int) -> dict:
    import math
    result: dict = {
        "input": str(n),
        "input_hex": hex(n),
        "bit_length": n.bit_length(),
        "decimal_digits": len(str(n)),
        "is_odd": bool(n % 2),
        "last_digit": n % 10,
        "steps": {},
    }
    is_prime = True

    # ── Trial division ──────────────────────────────────────────
    t0 = time.perf_counter()
    first_factor = None
    primes_checked = 0
    trial_passed = True
    for p in _SMALL_PRIMES:
        if p * p > n:
            primes_checked += 1
            break
        primes_checked += 1
        if n % p == 0 and n != p:
            first_factor = p
            trial_passed = False
            is_prime = False
            break
    trial_ms = (time.perf_counter() - t0) * 1000
    result["steps"]["trial_division"] = {
        "passed": trial_passed,
        "primes_tested": primes_checked,
        "first_factor_found": first_factor,
        "time_ms": round(trial_ms, 3),
    }

    # ── Miller-Rabin ────────────────────────────────────────────
    t0 = time.perf_counter()
    mr_passed = True
    witness_results = []
    if trial_passed:
        # decompose n-1 = 2^r * d
        nm1 = n - 1
        r, d = 0, nm1
        while d % 2 == 0:
            d //= 2
            r += 1
        for a in _MR_WITNESSES:
            if a >= n:
                witness_results.append({"witness": a, "passed": True, "skipped": True, "x": "1", "squarings": 0, "condition": "a>=n, trivially pass"})
                continue
            x = pow(a, d, n)
            squarings = 0
            passed_w = False
            condition = ""
            if x == 1:
                passed_w = True
                condition = "x = a^d ≡ 1 (mod n)"
            elif x == nm1:
                passed_w = True
                condition = "x = a^d ≡ n-1 (mod n)"
            else:
                for _ in range(r - 1):
                    x = pow(x, 2, n)
                    squarings += 1
                    if x == nm1:
                        passed_w = True
                        condition = f"x² ≡ n-1 found after {squarings} squaring(s)"
                        break
                if not passed_w:
                    condition = "composite witness — no n-1 found"
            witness_results.append({
                "witness": a,
                "passed": passed_w,
                "x": hex(pow(a, d, n)),
                "squarings": squarings,
                "condition": condition,
            })
            if not passed_w:
                mr_passed = False
                is_prime = False
    mr_ms = (time.perf_counter() - t0) * 1000
    det_bound = "3.317 × 10²⁴" if n < (3_317_044_064_679_887_385_961_981) else "probabilistic"
    result["steps"]["miller_rabin"] = {
        "passed": mr_passed if trial_passed else False,
        "r": r if trial_passed else None,
        "d_hex": hex(d) if trial_passed else None,
        "witnesses": _MR_WITNESSES,
        "witness_results": witness_results,
        "deterministic_bound": det_bound,
        "is_deterministic": n < 3_317_044_064_679_887_385_961_981,
        "time_ms": round(mr_ms, 3),
    }

    # ── Lucas ───────────────────────────────────────────────────
    t0 = time.perf_counter()
    lucas_passed = False
    lucas_detail: dict = {}
    if trial_passed and mr_passed:
        from phantom.core.primes.lucas import jacobi_symbol
        D_found, P_val, Q_val = None, None, None
        pos, neg = 5, 7
        for _ in range(50):
            for d_try in (pos, -neg):
                j = jacobi_symbol(d_try, n)
                if j == -1:
                    D_found = d_try
                    P_val = 1
                    Q_val = (1 - d_try) // 4
                    break
                if j == 0 and abs(d_try) % n != 0:
                    break
            if D_found is not None:
                break
            pos += 4
            neg += 4

        U_result = "N/A"
        condition_met = "N/A"
        if D_found is not None:
            delta = n + 1
            s2, d2 = 0, delta
            while d2 % 2 == 0:
                d2 //= 2
                s2 += 1
            inv2 = pow(2, n - 2, n)
            bits = bin(d2)[2:]
            U, V, Qk = 1, P_val, Q_val % n
            for bit in bits[1:]:
                U = U * V % n
                V = (V * V - 2 * Qk) % n
                Qk = Qk * Qk % n
                if bit == '1':
                    nu = (P_val * U + V) * inv2 % n
                    nv = (D_found * U + P_val * V) * inv2 % n
                    U, V, Qk = nu, nv, Qk * Q_val % n
            U_result = hex(U)
            if U == 0:
                lucas_passed = True
                condition_met = "U_d ≡ 0 (mod n)"
            else:
                for _ in range(s2 - 1):
                    if V == 0:
                        lucas_passed = True
                        condition_met = "V = 0 (strong Lucas secondary)"
                        break
                    V = (V * V - 2 * Qk) % n
                    Qk = Qk * Qk % n
                if not lucas_passed and V == 0:
                    lucas_passed = True
                    condition_met = "V = 0 (final)"
        lucas_detail = {
            "passed": lucas_passed,
            "D": D_found,
            "P": P_val,
            "Q": Q_val,
            "jacobi_symbol": -1 if D_found is not None else None,
            "U_result": U_result,
            "condition_met": condition_met,
        }
        if not lucas_passed:
            is_prime = False
    else:
        lucas_detail = {"passed": False, "skipped": True}
    lucas_ms = (time.perf_counter() - t0) * 1000
    lucas_detail["time_ms"] = round(lucas_ms, 3)
    result["steps"]["lucas"] = lucas_detail

    # ── Fermat base-2 ───────────────────────────────────────────
    t0 = time.perf_counter()
    fermat_passed = False
    fermat_result = "N/A"
    if trial_passed and n > 2:
        fr = pow(2, n - 1, n)
        fermat_result = str(fr)
        fermat_passed = (fr == 1)
        if not fermat_passed:
            is_prime = False
    fermat_ms = (time.perf_counter() - t0) * 1000
    result["steps"]["fermat"] = {
        "passed": fermat_passed,
        "base": 2,
        "result": fermat_result,
        "expected": "1",
        "time_ms": round(fermat_ms, 3),
    }

    # ── AKS fast path ───────────────────────────────────────────
    t0 = time.perf_counter()
    from phantom.core.primes.aks import aks_fast_path, is_perfect_power
    pp_check = is_perfect_power(n)
    aks_result = aks_fast_path(n)   # True=prime, False=composite, None=inconclusive
    aks_passed = aks_result         # None stays None (inconclusive)
    if aks_result is False:
        is_prime = False
        aks_reason = "Perfect power detected — composite" if pp_check else "Small factor found by AKS trial division — composite"
    elif aks_result is True:
        aks_reason = "n ≤ 10^6, not a perfect power, no small factors — confirmed prime"
    else:
        aks_reason = "Inconclusive for n > 10^6 — fast path only (full AKS impractical)"
    aks_ms = (time.perf_counter() - t0) * 1000
    result["steps"]["aks"] = {
        "passed": aks_passed,
        "reason": aks_reason,
        "perfect_power_check": pp_check,
        "time_ms": round(aks_ms, 3),
    }

    # ── Baillie-PSW verdict ─────────────────────────────────────
    bpsw_pass = trial_passed and mr_passed and lucas_passed
    result["steps"]["baillie_psw"] = {
        "passed": bpsw_pass,
        "verdict": "PRIME" if bpsw_pass else "COMPOSITE",
        "miller_rabin_passed": mr_passed,
        "lucas_passed": lucas_passed,
        "confidence": "No known composite passes Baillie-PSW",
        "conjecture": "No counterexample found below 10^10000",
    }

    result["is_prime"] = is_prime and bpsw_pass
    result["total_time_ms"] = round(sum(
        result["steps"][k].get("time_ms", 0) for k in result["steps"] if isinstance(result["steps"][k], dict)
    ), 3)
    return result


class VerifyRequest(BaseModel):
    number: str
    run_all: bool = True


@app.post("/api/verify")
async def verify_number(req: VerifyRequest):
    n_str = req.number.strip()
    try:
        n = int(n_str, 16) if (n_str.startswith("0x") or n_str.startswith("0X")) else int(n_str)
    except ValueError:
        raise HTTPException(400, "Invalid number — enter decimal or 0x hex")
    if n < 2:
        raise HTTPException(400, "Number must be ≥ 2")
    if n.bit_length() > 4096:
        raise HTTPException(400, "Number too large (max 4096 bits)")
    loop = asyncio.get_event_loop()
    try:
        result = await loop.run_in_executor(None, lambda: _run_verify(n))
    except Exception as e:
        raise HTTPException(500, str(e))
    return result


_VERIFY_EXPLANATIONS = {
    "trial_division": {
        "name": "Trial Division",
        "latex": r"n \bmod p = 0 \Rightarrow \text{composite}",
        "description": "Test divisibility by all primes p ≤ √n (or up to 1583). If any p divides n, n is composite. Eliminates ~90% of composites instantly.",
        "complexity": "O(√n) in worst case, O(1) in practice with small prime list",
        "deterministic": True,
    },
    "miller_rabin": {
        "name": "Miller-Rabin",
        "latex": r"n-1 = 2^r \cdot d,\quad a^d \equiv 1 \pmod{n} \text{ or } a^{2^j d} \equiv -1",
        "description": "Write n-1 = 2^r·d (d odd). For each witness a, test if a^d ≡ 1 or a^(2^j·d) ≡ -1 (mod n) for some j. With 20 specific witnesses, deterministic for n < 3.317×10²⁴.",
        "complexity": "O(k log²n) for k witnesses",
        "deterministic": True,
    },
    "lucas": {
        "name": "Strong Lucas",
        "latex": r"U_d \equiv 0 \pmod{n}, \quad \left(\frac{D}{n}\right) = -1",
        "description": "Selfridge method A: find D with Jacobi(D/n)=-1, set P=1, Q=(1-D)/4. Compute Lucas sequence U_d mod n. If U_d=0: prime. Catches Euler pseudoprimes that fool Miller-Rabin.",
        "complexity": "O(log n) Lucas sequence steps",
        "deterministic": False,
    },
    "fermat": {
        "name": "Fermat Base-2",
        "latex": r"2^{n-1} \equiv 1 \pmod{n}",
        "description": "Fermat's little theorem: if p is prime, a^(p-1) ≡ 1 (mod p). Fast sanity check. Insufficient alone — Carmichael numbers pass it.",
        "complexity": "O(log n) modular exponentiations",
        "deterministic": False,
    },
    "aks": {
        "name": "AKS",
        "latex": r"(x+a)^n \equiv x^n+a \pmod{n}",
        "description": "Agrawal-Kayal-Saxena (2002): first deterministic polynomial-time primality test. Fast path checks: (1) perfect power, (2) trial division for n≤10^6. Full AKS impractical for large n.",
        "complexity": "O(log^6 n) theoretical, fast path O(log²n)",
        "deterministic": True,
    },
    "baillie_psw": {
        "name": "Baillie-PSW",
        "latex": r"\text{MR}(n) \land \text{Lucas}(n) \Rightarrow \text{prime (conjectured)}",
        "description": "Combines Miller-Rabin (strong witnesses) + Strong Lucas. No composite known to pass both. Conjecture: none exists below 10^10000. Pomerance offers $620 for counterexample.",
        "complexity": "O(log²n)",
        "deterministic": False,
    },
}


@app.get("/api/verify/explain/{test_name}")
async def verify_explain(test_name: str):
    if test_name not in _VERIFY_EXPLANATIONS:
        raise HTTPException(404, f"Unknown test: {test_name}")
    return _VERIFY_EXPLANATIONS[test_name]


# ---------------------------------------------------------------------------
# Static (last)
# ---------------------------------------------------------------------------

import os as _os
if _os.path.isdir("static"):
    app.mount("/", StaticFiles(directory="static", html=True), name="static")
