// All values below are real outputs from the PHANTOM v3 test/eval suite and a
// live keygen against the drand default chain (fixtures rounds 1000-1002).

export const TRANSCRIPT = {
  suite: "PHANTOM-v3-ed25519",
  chain: "drand-default (League of Entropy)",
  r_c: 1000,
  r_d: 1002,
  E_enc: "6c58c4e76adedee2a6212a2a1803b5cdddab275a0d49937a137bc20b9eda1af1",
  b_rd: "f41302eb73e8a1daeaf9e507a42244547432fe591eaf2ce5784b6a62c76b228a",
  pk_enc: "a5576c682d703c868e14df602b95d7f4a963b3978b3fec65aec49036c1f7f0f1",
  pk_sig: "ef025ba476367bcfb5b68bfb8b442a2994d5175ef060284a9760e57378604386",
  commit: "3ffcde1bc275766374d02a39ceb6481b669e0e9b57248f6395b2f11d79e9d7ff",
  transcript_hash:
    "d131e2363887cdb1877b6c181c9881fb10fecca632eb27970002754c73967f22",
  drand_pk:
    "868f005eb8e6e4ca0a47c8a77ceaa5309a47978a7c71bc5cce96366b5d7a569937c529eeda66c7293784a9402801af31",
};

export const STATS = [
  { value: "217", label: "tests passing", sub: "2 skipped (Kyber)" },
  { value: "0", label: "false rejects", sub: "1,000 honest keygens" },
  { value: "500/500", label: "klepto keys attributable", sub: "re-derived from public data" },
  { value: "2", label: "curve instances", sub: "ed25519 + P-256" },
];

export const PROPERTIES = [
  {
    id: "soundness",
    icon: "ShieldCheck",
    title: "Derivation soundness",
    strength: "Perfect",
    body: "The public key is recomputed from the transcript and beacon. Acceptance is definitional equality — no computational assumption. An accepted key cannot be anything other than its recomputation.",
  },
  {
    id: "steering",
    icon: "Crosshair",
    title: "Anti-steering",
    strength: "N·|S|/|K| + Adv_beacon",
    body: "The grinding budget is the number N of registered commitments, not the round window. A per-identity cap N_MAX=4 bounds targeted grinding; every attempt is a public, append-only log entry — bounded, or auditable, never invisible.",
  },
  {
    id: "secrecy",
    icon: "KeyRound",
    title: "Key secrecy & forward secrecy",
    strength: "ECDLP",
    body: "The derived scalar is uniform over the prime-order subgroup; confidentiality reduces to CDH/ECDLP. Per-file ephemeral keys give forward secrecy — compromise of a long-term key does not expose past files.",
  },
  {
    id: "attributable",
    icon: "Fingerprint",
    title: "Attributability of klepto",
    strength: "Honest boundary",
    body: "A generator seeded by a hidden PRF passes verification — this is provably undetectable (Young–Yung). But given the escrowed key, the secret scalar is re-derived from public data. Subversion is attributable, not trusted away.",
  },
];

export const NBOUND = [
  { n: 1, measured: 0.062, predicted: 0.062 },
  { n: 2, measured: 0.128, predicted: 0.121 },
  { n: 4, measured: 0.225, predicted: 0.228 },
  { n: 8, measured: 0.403, predicted: 0.403 },
];

export const INSTANCES = [
  {
    name: "Ed25519Group",
    form: "Twisted Edwards",
    field: "2²⁵⁵ − 19",
    cofactor: "8",
    check: "RFC 8032 basepoint + standard Ed25519 verifier",
  },
  {
    name: "P256Group",
    form: "Short Weierstrass",
    field: "secp256r1 prime",
    cofactor: "1",
    check: "base-point mul vs. the cryptography library",
  },
];

export const LAYERS = [
  {
    group: "provenance",
    icon: "Boxes",
    items: [
      ["transform", "GenBind[Group] — group-generic derivation"],
      ["groups", "Ed25519 + P-256 instances"],
      ["drand", "verifiable BLS12-381 beacon"],
      ["reglog", "append-only registration log"],
      ["transcript", "public derivation record"],
    ],
  },
  {
    group: "protocol",
    icon: "Network",
    items: [
      ["envelope", ".phantom v3 format"],
      ["handshake", "ephemeral Edwards ECDH"],
      ["verify", "recomputation gate"],
    ],
  },
  {
    group: "crypto",
    icon: "Lock",
    items: [
      ["encrypt", "AES-256-GCM, 64 KiB chunks"],
      ["kdf", "HKDF-SHA256 (salt = transcript hash)"],
      ["keys", "generation-bound keypair"],
    ],
  },
  {
    group: "eval",
    icon: "FlaskConical",
    items: [
      ["subversion", "3-attacker harness (Figure 1)"],
      ["honest baseline", "0 false rejects / 1000"],
      ["attributability", "500/500 re-derived"],
    ],
  },
];

export const DEMO_LINES: { t: string; kind?: "ok" | "bad" | "dim" }[] = [
  { t: "$ python scripts/demo.py", kind: "dim" },
  { t: "drand default chain pinned: 868f005eb8e6e4ca…  (real League-of-Entropy)", kind: "dim" },
  { t: "" },
  { t: "1  A key with a verifiable birth certificate" },
  { t: "   pk_enc      = a5576c682d703c868e14df60…" },
  { t: "   recomputed  = a5576c682d703c868e14df60…" },
  { t: "   MATCH       = True   ← anyone can verify the key was honestly derived", kind: "ok" },
  { t: "" },
  { t: "2  A subverted (steering) generator" },
  { t: "   sender refuses to encrypt: TranscriptRejected", kind: "bad" },
  { t: "     reason: pk recomputation mismatch for tag 'enc'", kind: "bad" },
  { t: "" },
  { t: "3  A kleptographic generator — passes, but attributable" },
  { t: "   verify_transcript(klepto key) = True   ← honestly, it passes" },
  { t: "   secret scalar re-derived from public data: True", kind: "ok" },
];

export const CLI = `$ phantom keygen --out alice.phantom-key --passphrase ********
  pk_sig (identity): ef025ba476367bcfb5b68bfb8b442a29…

$ phantom encrypt report.pdf \\
    --key bob.phantom-key --sender-key alice.phantom-key
  Encrypted -> report.pdf.phantom

$ phantom decrypt report.pdf.phantom \\
    --key bob.phantom-key --sender-pub ef025ba4…
  Decrypted -> report.pdf`;

export const METRICS = {
  time: [
    ["Key generation", "5.2 ms"],
    ["Verify (recompute)", "3.4 ms"],
    ["Sign / verify", "2.4 / 4.7 ms"],
    ["Ephemeral ECDH", "2.7 ms"],
    ["Encrypt + decrypt · 1 MB", "17.7 ms"],
    ["AES-256-GCM throughput", "1.6 GB/s"],
    ["Beacon BLS verify", "338 ms · cached / round"],
  ],
  space: [
    ["Public key", "32 B"],
    ["Transcript", "259 B"],
    ["KDF salt (transcript hash)", "32 B"],
    ["Proof", "0 B"],
    ["Envelope overhead", "468 B"],
    ["Key file", "482 B"],
    ["Peak working set", "~3 KB"],
  ],
  security: [
    ["Confidentiality", "AES-256-GCM", "256-bit"],
    ["Key agreement / signatures", "Curve25519 · ECDLP", "~128-bit"],
    ["Commitment & KDF salt", "SHA3-256", "256-bit preimage"],
    ["Beacon unforgeability", "BLS12-381", "~128-bit"],
    ["Derivation soundness", "recomputation", "perfect"],
  ],
  tradeoffs: [
    ["Zero proof bytes", "needs an algebraic recompute map — lattice KEMs bind only transitively"],
    ["Beacon verify 338 ms", "amortized: one round serves unlimited keys, cached after first check"],
    ["Pure-Python curve", "not constant-time; production routes DH via libsodium"],
    ["Single-operator log", "simple & auditable today; distributed / Merkle removes the trust"],
  ],
};

export const FAQ = [
  {
    q: "How is this different from a key-generation certificate?",
    a: "Prior schemes (Juels–Guajardo 2002, Goldberg et al. 2019) issue a certificate checked out of band. PHANTOM consumes the derivation transcript's hash as the HKDF salt of every encapsulation, and the sender refuses to encrypt to a key that fails verification. Provenance failure manifests inside the protocol — as refusal or decryption failure — not as an ignorable external check.",
  },
  {
    q: "Why is there no zero-knowledge proof?",
    a: "The derivation statement is made publicly recomputable by construction: pk = 8·(E + h·B). Verification is recomputation, so there are zero proof bytes — no SNARK, no sigma protocol, no trusted setup.",
  },
  {
    q: "What can it NOT do?",
    a: "It cannot prevent a generator that draws its secret with no entropy (e = PRF of a hidden key) — this is provably undetectable non-interactively (Young–Yung 1996). PHANTOM makes that case attributable instead: the key is re-derivable from public data plus the escrowed key. The honest claim is 'evident and attributable, and — for steering and post-hoc commitment — prevented,' never 'all subversion prevented.'",
  },
  {
    q: "Is the beacon real?",
    a: "Yes. The verifier checks real BLS12-381 signatures from the drand default chain (League of Entropy) against a pinned public key. Committed fixtures let CI verify genuine drand rounds offline; a live client fetches and verifies fresh rounds.",
  },
];
