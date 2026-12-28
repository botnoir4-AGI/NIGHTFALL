# Signed Evidence and Provenance

NIGHTFALL can sign an evidence manifest with Ed25519. The signature covers the
canonical manifest, including the SHA-256 hashes of the original trace and
findings report. Verification checks both the file hashes and the signature
against a separately supplied public key.

## Key custody

- Keep private keys outside Git and outside evidence bundles.
- Prefer an OS-protected or hardware-backed key store.
- Export only the public key to the independent verifier.
- Do not place private-key passwords in command arguments or repository files. For encrypted PEM keys, provide NIGHTFALL_SIGNING_KEY_PASSWORD through the process secret store.
- Rotate keys by publishing a new trusted public key and retaining old public
  keys for historical verification.
- A valid signature proves possession of the corresponding private key; it
  does not by itself prove that the signer was authorized or that the trace
  source was truthful. Bind key IDs to an independently maintained identity
  registry and capture source metadata at ingestion.

## CLI

```powershell
nightfall evidence create .\trace.jsonl --out .\evidence-run
nightfall evidence sign .\evidence-run --private-key C:\secure\nightfall-ed25519-private.pem
nightfall evidence verify .\evidence-run --public-key .\trusted\nightfall-ed25519-public.pem
```

The CLI accepts PEM key paths only. NIGHTFALL does not generate, export, or
persist signing keys. An unsigned bundle can still be hash-checked, but must
not be described as origin-authenticated.

## Residual trust boundary

A local administrator who can replace both the bundle and the verifier's
trusted public key can defeat local-only assurance. Preserve public-key
fingerprints independently and anchor signed audit checkpoints in a separately
administered append-only store. That remote anchor is not implemented by this
module.
