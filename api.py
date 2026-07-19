"""
PHANTOM v3 API — minimal health surface.

The full v1 REST/UI (biography prime engine, NIST gating endpoints) has been
retired to legacy/api_v1.py during the v3 generation-binding rebuild. A thin
v3 demo API (keypair / encrypt / decrypt over the transcript protocol) will be
reintroduced after the protocol core and evaluation are finalized.
"""
from fastapi import FastAPI

app = FastAPI(title="PHANTOM v3 API", version="3.0.0-dev")


@app.get("/api/health")
def health():
    return {"status": "ok", "version": "3.0.0-dev", "protocol": "generation-binding"}
