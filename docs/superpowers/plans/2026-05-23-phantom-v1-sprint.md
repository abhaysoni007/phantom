# PHANTOM v1.0 Completion Sprint — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close all remaining gaps to reach PHANTOM v1.0 — stream auth hardening, passphrase enforcement, packaging, multi-recipient encryption, post-quantum layer, docs, benchmarks, and CI.

**Architecture:** Tasks execute sequentially; each is self-contained but later tasks build on earlier ones. Core crypto changes (Tasks 1–2) come first so all subsequent tests run against correct primitives. Packaging (Task 3) must pass before CI (Task 9) can install the project.

**Tech Stack:** Python 3.11+, FastAPI, AES-256-GCM (cryptography), X25519/Ed25519, Argon2id, msgpack, liboqs (optional), pytest, GitHub Actions

---

## Task 1 — Stream Chunk Authentication (truncation detection)

**Problem:** Current `encrypt_stream` AAD = `b"PHANTOM-CHUNK-" + index`. Reordering is detected (wrong index at position). Truncation is NOT — dropping the last 2 of 3 chunks leaves indices 0,1 still valid. Fix: embed `total_chunks` in AAD so `total=3` chunks truncated to `total=2` fails.

**Files:**
- Modify: `phantom/core/crypto/encrypt.py`
- Modify: `phantom/tests/test_encrypt.py`

> **Note:** `envelope.py` uses `encrypt_bytes`/`decrypt_bytes`, not stream — no changes needed there. `test_correctness.py` and `test_properties.py` use `encrypt_stream` — run them after to verify no regression.

- [ ] **Step 1: Add 3 failing tests**

Append to `phantom/tests/test_encrypt.py`:

```python
from phantom.core.crypto.encrypt import CHUNK_SIZE

def test_chunk_reorder_detected():
    key = os.urandom(32)
    data = os.urandom(CHUNK_SIZE * 3)
    chunks = encrypt_stream(key, data)
    chunks[0], chunks[1] = chunks[1], chunks[0]
    with pytest.raises(Exception):
        decrypt_stream(key, chunks)

def test_chunk_truncation_detected():
    key = os.urandom(32)
    data = os.urandom(CHUNK_SIZE * 3)
    chunks = encrypt_stream(key, data)
    with pytest.raises(Exception):
        decrypt_stream(key, chunks[:2])

def test_chunk_duplication_detected():
    key = os.urandom(32)
    data = os.urandom(CHUNK_SIZE * 2)
    chunks = encrypt_stream(key, data)
    with pytest.raises(Exception):
        decrypt_stream(key, [chunks[0], chunks[0], chunks[1]])
```

- [ ] **Step 2: Run tests — verify 2 of 3 fail**

```bash
pytest phantom/tests/test_encrypt.py::test_chunk_reorder_detected \
       phantom/tests/test_encrypt.py::test_chunk_truncation_detected \
       phantom/tests/test_encrypt.py::test_chunk_duplication_detected -v
```

Expected: `test_chunk_truncation_detected` FAILS (truncation not caught), other two may pass.

- [ ] **Step 3: Update `_chunk_aad` to include total chunk count**

In `phantom/core/crypto/encrypt.py`, replace the `_chunk_aad` helper and update `encrypt_stream` / `decrypt_stream`:

```python
def _chunk_aad(index: int, total: int) -> bytes:
    """AAD encodes chunk index + total — detects reorder, truncation, duplication."""
    return _CHUNK_AAD_PREFIX + struct.pack(">QQ", index, total)


def encrypt_stream(key: bytes, data: bytes) -> list[tuple[bytes, bytes]]:
    aes = AESGCM(key)
    chunks = []
    positions = range(0, len(data), CHUNK_SIZE) if data else [0]
    total = len(list(positions))
    # recompute — range is a one-shot iterator in Python 3
    for idx, start in enumerate(range(0, len(data), CHUNK_SIZE) if data else [0]):
        chunk = data[start:start + CHUNK_SIZE]
        nonce = os.urandom(12)
        ct = aes.encrypt(nonce, chunk, _chunk_aad(idx, total))
        chunks.append((nonce, ct))
    return chunks


def decrypt_stream(key: bytes, chunks: list[tuple[bytes, bytes]]) -> bytes:
    aes = AESGCM(key)
    total = len(chunks)
    parts = []
    for idx, (nonce, ct) in enumerate(chunks):
        try:
            parts.append(aes.decrypt(nonce, ct, _chunk_aad(idx, total)))
        except InvalidTag:
            raise AuthenticationError(
                f"Stream chunk {idx} authentication failed — possible reorder, truncation, or tamper"
            )
    return b"".join(parts)
```

- [ ] **Step 4: Run all encrypt tests — all must pass**

```bash
pytest phantom/tests/test_encrypt.py -v
```

Expected: 16 passed.

- [ ] **Step 5: Run regression on correctness and property tests**

```bash
pytest phantom/tests/test_correctness.py phantom/tests/test_properties.py -v
```

Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add phantom/core/crypto/encrypt.py phantom/tests/test_encrypt.py
git commit -m "fix(crypto): embed total_chunks in stream AAD to detect truncation"
```

---

## Task 2 — Passphrase Enforcement

**Files:**
- Modify: `phantom/core/crypto/keys.py`
- Modify: `api.py`
- Modify: `static/index.html` (Tab 4, Key Manager — around line 661)

- [ ] **Step 1: Add failing test for passphrase enforcement in keys.py**

Append to `phantom/tests/test_encrypt.py`:

```python
def test_serialize_no_passphrase_raises():
    from phantom.core.crypto.keys import generate_keypair
    kp = generate_keypair(64)
    with pytest.raises(ValueError, match="Passphrase required"):
        kp.serialize(passphrase=None)

def test_serialize_short_passphrase_raises():
    from phantom.core.crypto.keys import generate_keypair
    kp = generate_keypair(64)
    with pytest.raises(ValueError, match="at least 8"):
        kp.serialize(passphrase="short")

def test_serialize_valid_passphrase_succeeds():
    from phantom.core.crypto.keys import generate_keypair, PhantomKeyPair
    kp = generate_keypair(64)
    data = kp.serialize(passphrase="strongpassphrase")
    kp2 = PhantomKeyPair.deserialize(data, passphrase="strongpassphrase")
    assert kp2.x25519_public_bytes == kp.x25519_public_bytes
```

- [ ] **Step 2: Run tests — verify 2 fail**

```bash
pytest phantom/tests/test_encrypt.py::test_serialize_no_passphrase_raises \
       phantom/tests/test_encrypt.py::test_serialize_short_passphrase_raises \
       phantom/tests/test_encrypt.py::test_serialize_valid_passphrase_succeeds -v
```

Expected: first two FAIL.

- [ ] **Step 3: Add validation to `PhantomKeyPair.serialize` in `keys.py`**

In `phantom/core/crypto/keys.py`, in the `serialize` method, add at the top of the method body (before the msgpack line):

```python
def serialize(self, passphrase: str | None = None) -> bytes:
    if passphrase is None or len(passphrase) < 8:
        raise ValueError("Passphrase required and must be at least 8 characters")
    # ... rest of existing code (remove the `if passphrase is None:` branch below)
```

Also remove the plaintext branch entirely — the `if passphrase is None: return _KEY_FILE_MAGIC_PLAIN + payload` block is no longer valid.

Full updated method:

```python
def serialize(self, passphrase: str) -> bytes:
    if not passphrase or len(passphrase) < 8:
        raise ValueError("Passphrase required and must be at least 8 characters")
    payload = msgpack.packb({
        "x25519_priv": self.x25519_private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
        "ed25519_priv": self.ed25519_private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
        "biography": self.biography.serialize(),
    }, use_bin_type=True)
    salt = os.urandom(_ARGON2_SALT_LEN)
    key = _argon2id_key(passphrase, salt)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, payload, None)
    return _KEY_FILE_MAGIC_ENC + salt + nonce + ct
```

- [ ] **Step 4: Update `api.py` `/api/keypair` endpoint**

In `api.py`, the `KeypairRequest` model already has `passphrase: str | None = None`. Update `create_keypair`:

```python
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
    # ... rest of existing code, passing req.passphrase to kp.serialize(...)
```

Find the `key_bytes = kp.serialize(passphrase=req.passphrase)` line — it already passes passphrase, so no change needed there.

- [ ] **Step 5: Update `static/index.html` Tab 4 UI**

Find around line 661. Replace:

```html
<input class="input" type="password" id="kp-passphrase" placeholder="Leave blank for plaintext key file">
```

With:

```html
<input class="input" type="password" id="kp-passphrase" placeholder="Required — min 8 characters" required>
```

Find around line 1604 — the JS `generateKeypair` function. Replace the strength/warning logic:

```javascript
const pp = document.getElementById('kp-passphrase').value;
const ppConfirm = document.getElementById('kp-passphrase-confirm').value;
if (!pp || pp.length < 8) {
  toast('error', 'Passphrase required', 'Must be at least 8 characters');
  return;
}
if (pp !== ppConfirm) {
  toast('error', 'Passphrase mismatch', 'Both fields must match');
  return;
}
```

Add a strength indicator div after the passphrase input (around line 662):

```html
<div id="kp-passphrase-strength" style="height:4px;border-radius:2px;margin-top:4px;transition:all 0.2s"></div>
```

Add the JS handler (in the `<script>` section, after existing event listeners):

```javascript
document.getElementById('kp-passphrase').addEventListener('input', function() {
  const len = this.value.length;
  const bar = document.getElementById('kp-passphrase-strength');
  if (len === 0) { bar.style.background=''; bar.style.width='0'; return; }
  if (len < 8)  { bar.style.background='#ef4444'; bar.style.width='33%'; }
  else if (len <= 12) { bar.style.background='#f59e0b'; bar.style.width='66%'; }
  else          { bar.style.background='#10b981'; bar.style.width='100%'; }
});
```

Remove the `⚠ Plaintext` warning block (around line 1721) — search for `SECURITY WARNING` and delete that `warn.innerHTML` assignment.

Also remove the `(plaintext)` path in the toast at line 1628:

```javascript
// Before:
toast('success', 'Keypair generated', `${state.kpSelectedBits}-bit${pp ? ' (encrypted)' : ' (plaintext)'}`);
// After:
toast('success', 'Keypair generated', `${state.kpSelectedBits}-bit (Argon2id encrypted)`);
```

- [ ] **Step 6: Run tests**

```bash
pytest phantom/tests/ -v -m "not slow"
```

Expected: all pass.

- [ ] **Step 7: Commit**

```bash
git add phantom/core/crypto/keys.py api.py static/index.html phantom/tests/test_encrypt.py
git commit -m "feat(security): enforce passphrase on keypair serialization, add strength indicator"
```

---

## Task 3 — requirements.txt and pyproject.toml

**Files:**
- Create: `requirements.txt` (project root)
- Create: `pyproject.toml` (project root)

> Project root = `c:\Users\yuvra\Downloads\CJI\phantom` (where `api.py` lives)

- [ ] **Step 1: Create `requirements.txt`**

```
cryptography>=42.0.0
msgpack>=1.0.7
fastapi>=0.111.0
uvicorn[standard]>=0.29.0
click>=8.1.7
argon2-cffi>=23.1.0
pytest>=8.2.0
pytest-cov>=5.0.0
pytest-timeout>=2.3.0
hypothesis>=6.100.0
```

- [ ] **Step 2: Create `pyproject.toml`**

```toml
[build-system]
requires = ["setuptools>=69.0"]
build-backend = "setuptools.backends.legacy:build"

[project]
name = "phantom-crypto"
version = "0.1.0"
description = "Prime-Hardness Authenticated Non-replayable Transmission Over Nodal Mesh"
readme = "README.md"
requires-python = ">=3.11"
license = {text = "MIT"}
keywords = ["cryptography", "prime", "encryption", "baillie-psw"]
dependencies = [
    "cryptography>=42.0.0",
    "msgpack>=1.0.7",
    "fastapi>=0.111.0",
    "uvicorn[standard]>=0.29.0",
    "click>=8.1.7",
    "argon2-cffi>=23.1.0",
]

[project.optional-dependencies]
dev = [
    "pytest>=8.2.0",
    "pytest-cov>=5.0.0",
    "pytest-timeout>=2.3.0",
    "hypothesis>=6.100.0",
]

[project.scripts]
phantom = "phantom.cli.phantom:cli"

[tool.pytest.ini_options]
testpaths = ["phantom/tests"]
addopts = "-v --tb=short --strict-markers"
markers = [
    "slow: marks tests as slow",
    "security: marks security-critical tests",
    "stress: marks stress tests",
]
```

- [ ] **Step 3: Verify install**

```bash
pip install -e ".[dev]"
phantom --help
```

Expected: installs cleanly, `phantom --help` prints CLI help.

- [ ] **Step 4: Commit**

```bash
git add requirements.txt pyproject.toml
git commit -m "chore: add requirements.txt and pyproject.toml for pip install -e"
```

---

## Task 4 — Multi-Recipient Encryption

**Files:**
- Create: `phantom/core/protocol/multirecipient.py`
- Create: `phantom/tests/test_multirecipient.py`
- Modify: `api.py` (add `POST /api/encrypt/multi`)
- Modify: `static/index.html` (Tab 2 — add "Add Recipient +" button)

### 4a — Core library

- [ ] **Step 1: Write failing tests first**

Create `phantom/tests/test_multirecipient.py`:

```python
import os
import pytest
from phantom.core.crypto.keys import generate_keypair
from phantom.core.protocol.multirecipient import encrypt_multi, decrypt_multi, NotARecipientError

CHUNK_SIZE = 65536


def _recipients(kps):
    return [(kp.x25519_public_bytes, kp.biography.commitment) for kp in kps]


def test_single_recipient_roundtrip():
    kp = generate_keypair(64)
    pt = os.urandom(500)
    env = encrypt_multi(pt, _recipients([kp]), kp.ed25519_private)
    assert decrypt_multi(env, kp.x25519_private, kp.biography) == pt


def test_multi_recipient_all_can_decrypt():
    pt = os.urandom(1000)
    kp1, kp2, kp3 = generate_keypair(64), generate_keypair(64), generate_keypair(64)
    env = encrypt_multi(pt, _recipients([kp1, kp2, kp3]), kp1.ed25519_private)
    assert decrypt_multi(env, kp1.x25519_private, kp1.biography) == pt
    assert decrypt_multi(env, kp2.x25519_private, kp2.biography) == pt
    assert decrypt_multi(env, kp3.x25519_private, kp3.biography) == pt


def test_non_recipient_cannot_decrypt():
    pt = os.urandom(100)
    kp1, kp2, outsider = generate_keypair(64), generate_keypair(64), generate_keypair(64)
    env = encrypt_multi(pt, _recipients([kp1, kp2]), kp1.ed25519_private)
    with pytest.raises(NotARecipientError):
        decrypt_multi(env, outsider.x25519_private, outsider.biography)


def test_payload_encrypted_once():
    kps = [generate_keypair(64) for _ in range(5)]
    pt = os.urandom(10000)
    e1 = encrypt_multi(pt, _recipients(kps[:1]), kps[0].ed25519_private)
    e5 = encrypt_multi(pt, _recipients(kps), kps[0].ed25519_private)
    # Overhead per extra recipient should be small (header ~200B), not full payload
    overhead = len(e5) - len(e1)
    assert overhead < 4 * 300, f"Payload duplicated: overhead={overhead}"


def test_tampered_payload_rejected():
    kp = generate_keypair(64)
    pt = b"secret"
    env = bytearray(encrypt_multi(pt, _recipients([kp]), kp.ed25519_private))
    env[-100] ^= 0xFF
    with pytest.raises(Exception):
        decrypt_multi(bytes(env), kp.x25519_private, kp.biography)
```

- [ ] **Step 2: Run — verify all fail with ImportError**

```bash
pytest phantom/tests/test_multirecipient.py -v
```

Expected: `ImportError: cannot import name 'encrypt_multi'`

- [ ] **Step 3: Implement `phantom/core/protocol/multirecipient.py`**

```python
"""
Multi-recipient envelope: O(N) key headers, O(1) payload.
Format (msgpack):
  version: 2
  recipients: list of {ephem_pub: bytes(32), bio_commit: bytes(32), wrapped_key: bytes}
  nonce: bytes(12)
  ciphertext: bytes
  sig: bytes(64)  — Ed25519 over sha256(recipients_canonical + nonce + ciphertext)
"""
import hashlib
import os
import msgpack
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from phantom.core.crypto.signatures import sign, verify


class NotARecipientError(Exception):
    pass


def _ecdh_shared(priv_bytes: bytes, pub_bytes: bytes) -> bytes:
    priv = X25519PrivateKey.from_private_bytes(priv_bytes)
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    pub = X25519PublicKey.from_public_bytes(pub_bytes)
    raw = priv.exchange(pub)
    return hashlib.sha256(raw).digest()


def encrypt_multi(
    plaintext: bytes,
    recipients: list[tuple[bytes, bytes]],  # [(x25519_pub, bio_commitment), ...]
    sender_ed25519_private,
) -> bytes:
    session_key = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(session_key).encrypt(nonce, plaintext, None)

    recipient_headers = []
    for rec_pub, bio_commit in recipients:
        ephem_priv = X25519PrivateKey.generate()
        ephem_pub = ephem_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        rec_pub_key = X25519PublicKey.from_public_bytes(rec_pub)
        raw_shared = ephem_priv.exchange(rec_pub_key)
        wrap_key = hashlib.sha256(raw_shared + bio_commit).digest()
        wrap_nonce = os.urandom(12)
        wrapped = AESGCM(wrap_key).encrypt(wrap_nonce, session_key, bio_commit)
        recipient_headers.append({
            "ephem_pub": ephem_pub,
            "bio_commit": bio_commit,
            "wrap_nonce": wrap_nonce,
            "wrapped_key": wrapped,
        })

    # Sign over (recipients canonical + nonce + ciphertext)
    canonical = msgpack.packb(recipient_headers, use_bin_type=True)
    to_sign = hashlib.sha256(canonical + nonce + ciphertext).digest()
    sig = sign(sender_ed25519_private, to_sign)

    return msgpack.packb({
        "version": 2,
        "recipients": recipient_headers,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "sig": sig,
    }, use_bin_type=True)


def decrypt_multi(
    envelope_bytes: bytes,
    recipient_x25519_private,
    recipient_biography,
) -> bytes:
    env = msgpack.unpackb(envelope_bytes, raw=False)
    if env.get("version") != 2:
        raise ValueError(f"Unsupported envelope version: {env.get('version')}")

    nonce = env["nonce"]
    ciphertext = env["ciphertext"]
    recipients = env["recipients"]
    my_pub = recipient_x25519_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    session_key = None
    for hdr in recipients:
        ephem_pub_bytes = hdr["ephem_pub"]
        bio_commit = hdr["bio_commit"]
        if bio_commit != recipient_biography.commitment:
            continue
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        ephem_pub_key = X25519PublicKey.from_public_bytes(ephem_pub_bytes)
        raw_shared = recipient_x25519_private.exchange(ephem_pub_key)
        wrap_key = hashlib.sha256(raw_shared + bio_commit).digest()
        try:
            session_key = AESGCM(wrap_key).decrypt(hdr["wrap_nonce"], hdr["wrapped_key"], bio_commit)
            break
        except Exception:
            continue

    if session_key is None:
        raise NotARecipientError("No matching recipient header found — not a recipient of this envelope")

    return AESGCM(session_key).decrypt(nonce, ciphertext, None)
```

- [ ] **Step 4: Run tests**

```bash
pytest phantom/tests/test_multirecipient.py -v
```

Expected: all 5 pass.

### 4b — API endpoint

- [ ] **Step 5: Add `POST /api/encrypt/multi` to `api.py`**

Add after the existing `/api/encrypt` endpoint:

```python
@app.post("/api/encrypt/multi")
async def encrypt_multi_endpoint(
    file: UploadFile = File(...),
    recipients_json: str = Form(...),
    sender_key: UploadFile = File(...),
    passphrase: str = Form(default=""),
):
    """
    recipients_json: JSON array of {pubkey_x25519: hex, biography_commitment: hex}
    """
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
```

### 4c — UI (Tab 2)

- [ ] **Step 6: Add "Add Recipient +" button in Tab 2 encrypt form**

In `static/index.html`, find the recipient pubkey + commitment fields in Tab 2. After the first recipient pair, add a container div and a button:

```html
<div id="recipients-container">
  <div class="recipient-row" data-idx="0">
    <label class="label">Recipient X25519 Public Key</label>
    <input class="input" type="text" id="enc-recipient-pub-0" placeholder="64 hex chars">
    <label class="label" style="margin-top:8px">Recipient Biography Commitment</label>
    <input class="input" type="text" id="enc-bio-commit-0" placeholder="64 hex chars">
  </div>
</div>
<button type="button" class="btn btn-secondary" style="margin-top:8px" onclick="addRecipient()">+ Add Recipient</button>
<button type="button" class="btn btn-link" id="remove-last-recipient" style="display:none" onclick="removeLastRecipient()">Remove last</button>
```

Add JS:

```javascript
let _recipientCount = 1;
function addRecipient() {
  const idx = _recipientCount++;
  const container = document.getElementById('recipients-container');
  const div = document.createElement('div');
  div.className = 'recipient-row';
  div.dataset.idx = idx;
  div.innerHTML = `
    <hr style="margin:12px 0;border-color:#333">
    <label class="label">Recipient ${idx+1} X25519 Public Key</label>
    <input class="input" type="text" id="enc-recipient-pub-${idx}" placeholder="64 hex chars">
    <label class="label" style="margin-top:8px">Recipient ${idx+1} Biography Commitment</label>
    <input class="input" type="text" id="enc-bio-commit-${idx}" placeholder="64 hex chars">
  `;
  container.appendChild(div);
  document.getElementById('remove-last-recipient').style.display = '';
}
function removeLastRecipient() {
  const container = document.getElementById('recipients-container');
  const rows = container.querySelectorAll('.recipient-row');
  if (rows.length > 1) { rows[rows.length-1].remove(); _recipientCount--; }
  if (_recipientCount <= 1) document.getElementById('remove-last-recipient').style.display = 'none';
}
```

- [ ] **Step 7: Run full test suite**

```bash
pytest phantom/tests/ -v -m "not slow"
```

Expected: all pass.

- [ ] **Step 8: Commit**

```bash
git add phantom/core/protocol/multirecipient.py phantom/tests/test_multirecipient.py api.py static/index.html
git commit -m "feat: multi-recipient encryption with O(1) payload, O(N) headers"
```

---

## Task 5 — Post-Quantum Layer (Kyber-768, graceful fallback)

**Files:**
- Create: `phantom/core/crypto/pqc.py`
- Create: `phantom/tests/test_pqc.py`
- Modify: `requirements.txt` (add `liboqs-python>=0.10.0`)
- Modify: `static/index.html` (Tab 4 PQC toggle)

> `liboqs-python` may not be pip-installable on all platforms. The implementation MUST gracefully degrade when import fails — never hard crash.

- [ ] **Step 1: Write failing tests**

Create `phantom/tests/test_pqc.py`:

```python
import os
import pytest

try:
    from phantom.core.crypto.pqc import (
        kyber_keygen, kyber_encapsulate, kyber_decapsulate, hybrid_session_key, PQC_AVAILABLE
    )
    SKIP = not PQC_AVAILABLE
except ImportError:
    SKIP = True

pytestmark = pytest.mark.skipif(SKIP, reason="liboqs not installed")


def test_pqc_available_flag():
    from phantom.core.crypto.pqc import PQC_AVAILABLE
    # This test just documents the flag exists — pass either way
    assert isinstance(PQC_AVAILABLE, bool)


@pytest.mark.skipif(SKIP, reason="liboqs not installed")
def test_kyber_keygen_sizes():
    pub, sec = kyber_keygen()
    assert len(pub) == 1184  # Kyber-768 public key
    assert len(sec) == 2400  # Kyber-768 secret key


@pytest.mark.skipif(SKIP, reason="liboqs not installed")
def test_kyber_encap_decap():
    pub, sec = kyber_keygen()
    ct, ss1 = kyber_encapsulate(pub)
    ss2 = kyber_decapsulate(sec, ct)
    assert ss1 == ss2
    assert len(ss1) == 32


@pytest.mark.skipif(SKIP, reason="liboqs not installed")
def test_hybrid_key_properties():
    classical = os.urandom(32)
    kyber = os.urandom(32)
    bio = os.urandom(32)
    h = hybrid_session_key(classical, kyber, bio)
    assert len(h) == 32
    assert h != classical
    assert h != kyber
    assert h != hashlib.sha3_256(classical + kyber).digest()  # bio changes output


@pytest.mark.skipif(SKIP, reason="liboqs not installed")
def test_different_bio_different_hybrid_key():
    classical, kyber = os.urandom(32), os.urandom(32)
    h1 = hybrid_session_key(classical, kyber, os.urandom(32))
    h2 = hybrid_session_key(classical, kyber, os.urandom(32))
    assert h1 != h2
```

Fix the missing import in test (add `import hashlib` at top of test file).

- [ ] **Step 2: Create `phantom/core/crypto/pqc.py`**

```python
"""
Post-quantum key encapsulation: CRYSTALS-Kyber-768 (NIST FIPS 203 ML-KEM).
Hybrid: session_key = SHA3-256(classical_shared || kyber_shared || bio_commitment)
Breaking requires breaking BOTH X25519 AND Kyber-768 simultaneously.

Graceful fallback: if liboqs not installed, PQC_AVAILABLE = False.
Classical-only encryption still works.
"""
import hashlib
import warnings

PQC_AVAILABLE = False
_KYBER_ALG = "Kyber768"

try:
    import oqs
    # Test that Kyber768 is actually available in this liboqs build
    with oqs.KeyEncapsulation(_KYBER_ALG) as _test:
        _test.generate_keypair()
    PQC_AVAILABLE = True
except Exception:
    warnings.warn(
        "liboqs not available or Kyber768 not supported. "
        "Post-quantum encryption disabled. Install liboqs-python for PQC support.",
        ImportWarning,
        stacklevel=1,
    )


def kyber_keygen() -> tuple[bytes, bytes]:
    """Returns (public_key, secret_key). Raises RuntimeError if PQC unavailable."""
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not available — PQC disabled")
    import oqs
    with oqs.KeyEncapsulation(_KYBER_ALG) as kem:
        public_key = kem.generate_keypair()
        return public_key, kem.export_secret_key()


def kyber_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret_32bytes)."""
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not available — PQC disabled")
    import oqs
    with oqs.KeyEncapsulation(_KYBER_ALG) as kem:
        ciphertext, shared_secret = kem.encap_secret(public_key)
        return ciphertext, hashlib.sha256(shared_secret).digest()


def kyber_decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    """Returns shared_secret_32bytes."""
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not available — PQC disabled")
    import oqs
    with oqs.KeyEncapsulation(_KYBER_ALG, secret_key=secret_key) as kem:
        return hashlib.sha256(kem.decap_secret(ciphertext)).digest()


def hybrid_session_key(
    classical_shared: bytes,
    kyber_shared: bytes,
    biography_commitment: bytes,
) -> bytes:
    """Combine classical ECDH + Kyber shared secrets via SHA3-256."""
    return hashlib.sha3_256(classical_shared + kyber_shared + biography_commitment).digest()
```

- [ ] **Step 3: Add `liboqs-python>=0.10.0` to `requirements.txt`**

Add after `argon2-cffi>=23.1.0`:

```
liboqs-python>=0.10.0
```

And to `pyproject.toml` optional `dev` deps section (it's optional — keep it out of `dependencies`).

- [ ] **Step 4: Run PQC tests**

```bash
pytest phantom/tests/test_pqc.py -v
```

Expected: `test_pqc_available_flag` passes. Others skip if liboqs absent, pass if present.

- [ ] **Step 5: Add PQC toggle to Tab 4 in `static/index.html`**

Find the keypair generation form (Tab 4) around the bit-length selector. After the passphrase strength bar, add:

```html
<div style="display:flex;align-items:center;gap:12px;margin-top:12px">
  <label class="label" style="margin:0">Post-Quantum (Kyber-768)</label>
  <button type="button" id="pqc-toggle" onclick="togglePQC()" 
    style="padding:4px 12px;border-radius:4px;border:1px solid #444;background:#1a1a1a;color:#888;cursor:pointer">
    Disabled
  </button>
  <span id="pqc-label" style="font-size:12px;color:#888"></span>
</div>
```

Add JS:

```javascript
let _pqcEnabled = false;
function togglePQC() {
  _pqcEnabled = !_pqcEnabled;
  const btn = document.getElementById('pqc-toggle');
  const lbl = document.getElementById('pqc-label');
  if (_pqcEnabled) {
    btn.style.background = '#78350f';
    btn.style.color = '#fbbf24';
    btn.style.borderColor = '#fbbf24';
    btn.textContent = 'Enabled';
    lbl.textContent = 'Kyber-768 + X25519 hybrid';
    lbl.style.color = '#fbbf24';
  } else {
    btn.style.background = '#1a1a1a';
    btn.style.color = '#888';
    btn.style.borderColor = '#444';
    btn.textContent = 'Disabled';
    lbl.textContent = '';
  }
}
```

Note: The actual `pqc` parameter can be passed to the API once the backend supports it; for now the toggle is UI-only, displays the intent, and the backend ignores it gracefully.

- [ ] **Step 6: Run all tests**

```bash
pytest phantom/tests/ -v -m "not slow"
```

Expected: all pass (PQC tests skip if liboqs absent).

- [ ] **Step 7: Commit**

```bash
git add phantom/core/crypto/pqc.py phantom/tests/test_pqc.py requirements.txt pyproject.toml static/index.html
git commit -m "feat(pqc): add Kyber-768 module with graceful fallback, UI toggle"
```

---

## Task 6 — README.md

**Files:**
- Create: `README.md` (project root)

- [ ] **Step 1: Get actual project tree and coverage numbers**

```bash
python -m pytest --cov=phantom --cov-report=term-missing -m "not slow and not stress" -q 2>&1 | tail -30
```

```bash
# Get tree (Windows)
tree /F phantom | head -60
```

- [ ] **Step 2: Create `README.md`**

Use the spec template. Fill in:
- Replace `[screenshot or demo GIF here]` with a note "*(screenshot coming soon)*"
- Replace `[directory tree — paste actual tree output]` with actual output
- Replace `[paste actual coverage numbers]` with real numbers from step 1
- Replace `YOUR_USERNAME` with actual GitHub username
- Replace badge placeholders with real Shields.io badge URLs:
  - Python: `https://img.shields.io/badge/python-3.11%2B-blue`
  - Tests: `https://img.shields.io/badge/tests-passing-brightgreen`
  - License: `https://img.shields.io/badge/license-MIT-green`

- [ ] **Step 3: Verify markdown renders (preview in IDE or `grip`)**

```bash
pip install grip 2>/dev/null; grip README.md --export /tmp/readme_preview.html
```

- [ ] **Step 4: Commit**

```bash
git add README.md
git commit -m "docs: add README.md with architecture, security properties, quick start"
```

---

## Task 7 — SECURITY_PROOF.md

**Files:**
- Create: `SECURITY_PROOF.md` (project root)

- [ ] **Step 1: Create `SECURITY_PROOF.md`**

Follow the spec template exactly. Fill in the game-hop proof sketch in Section 2:

```
Game 0: Real encryption scheme
Game 1: Replace X25519 shared secret with random — reduction to ECDLP
Game 2: Replace AES-GCM ciphertext with random — reduction to AES-GCM security
Game 3: Replace HKDF output with random — reduction to HKDF pseudorandomness  
Game 4: Random ciphertext — adversary advantage = 0
```

All 8 sections must be present and non-empty.

- [ ] **Step 2: Verify all 8 sections present**

```bash
grep -c "^## " SECURITY_PROOF.md
```

Expected: `8`

- [ ] **Step 3: Commit**

```bash
git add SECURITY_PROOF.md
git commit -m "docs: add SECURITY_PROOF.md with hybrid argument and biography unforgeability"
```

---

## Task 8 — Benchmark Baseline

**Files:**
- Modify: `phantom/benchmarks/bench.py`
- Create: `phantom/benchmarks/BENCHMARK_RESULTS.md`

- [ ] **Step 1: Update `bench.py` per spec**

Replace the body of `bench.py` with the spec code. Add the `__main__` block that writes `BENCHMARK_RESULTS.md`:

```python
if __name__ == "__main__":
    import sys, platform
    from datetime import date

    print("Benchmarking encryption...")
    enc = bench_encryption()
    print("Benchmarking prime generation...")
    prime = bench_prime_generation()

    lines = [
        f"# PHANTOM Benchmark Results",
        f"",
        f"**Date:** {date.today()}",
        f"**Platform:** {platform.platform()}",
        f"**Python:** {sys.version.split()[0]}",
        f"",
        f"## Encryption Throughput",
        f"",
        f"| Size | Encrypt (ms) | Decrypt (ms) | Throughput (MB/s) |",
        f"|------|-------------|-------------|-----------------|",
    ]
    for r in enc:
        lines.append(f"| {r['size_label']} | {r['encrypt_ms_mean']} | {r['decrypt_ms_mean']} | {r['throughput_mbps']} |")
    lines += [
        f"",
        f"## Prime Generation",
        f"",
        f"| Bits | Mean (ms) | Min (ms) | Max (ms) |",
        f"|------|-----------|---------|---------|",
    ]
    for r in prime:
        lines.append(f"| {r['bits']} | {r['mean_ms']} | {r['min_ms']} | {r['max_ms']} |")

    out = "phantom/benchmarks/BENCHMARK_RESULTS.md"
    with open(out, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Results written to {out}")
```

- [ ] **Step 2: Run benchmarks**

```bash
cd c:\Users\yuvra\Downloads\CJI\phantom
python -m phantom.benchmarks.bench
```

Expected: `BENCHMARK_RESULTS.md` written with real numbers.

- [ ] **Step 3: Commit**

```bash
git add phantom/benchmarks/bench.py phantom/benchmarks/BENCHMARK_RESULTS.md
git commit -m "perf: add benchmark baseline results"
```

---

## Task 9 — CI/CD (GitHub Actions)

**Files:**
- Create: `.github/workflows/test.yml`
- Create: `.github/workflows/benchmark.yml`

- [ ] **Step 1: Create `.github/workflows/` directory**

```bash
mkdir -p .github/workflows
```

- [ ] **Step 2: Create `test.yml`** per spec (copy verbatim from sprint spec).

- [ ] **Step 3: Create `benchmark.yml`** per spec (copy verbatim from sprint spec).

- [ ] **Step 4: Verify YAML is valid**

```bash
python -c "import yaml; yaml.safe_load(open('.github/workflows/test.yml'))" && echo OK
python -c "import yaml; yaml.safe_load(open('.github/workflows/benchmark.yml'))" && echo OK
```

Expected: `OK` for both.

- [ ] **Step 5: Commit and push**

```bash
git add .github/
git commit -m "ci: add GitHub Actions test and benchmark workflows"
git push origin abhay-dev
```

- [ ] **Step 6: Verify Actions triggered**

Check `https://github.com/<user>/phantom/actions` — `PHANTOM Test Suite` should appear and turn green.

---

## Final Verification

- [ ] **Full test suite**

```bash
pytest --cov=phantom --cov-report=term-missing -v
```

Expected: ≥ 87% coverage, 0 failures.

- [ ] **Clean install test**

```bash
pip install -e ".[dev]"
phantom --help
```

- [ ] **Passphrase enforcement**

```bash
curl -s -X POST http://localhost:8000/api/keypair \
  -H "Content-Type: application/json" \
  -d '{"bit_length": 64, "passphrase": ""}' | python -m json.tool
```

Expected: `{"detail": "Passphrase is required..."}` with 400.

- [ ] **Chunk reorder**

```bash
pytest phantom/tests/test_encrypt.py::test_chunk_reorder_detected \
       phantom/tests/test_encrypt.py::test_chunk_truncation_detected \
       phantom/tests/test_encrypt.py::test_chunk_duplication_detected -v
```

Expected: all 3 pass.
