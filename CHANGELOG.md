# Changelog

All notable changes to this gem. It follows [Semantic Versioning](https://semver.org): before 1.0 a minor
version may break, but only with an entry here.

## Unreleased

### Changed

- **APIs using this version refuse AI agent tokens** (`AuthFI::Error#code` `token_dpop_proof_required`). Agent tokens
  are bound to a key. Any token carrying `cnf` or `authfi_mandate` is refused when presented as a Bearer token.

### Added

- Verification of ML-DSA-44 (FIPS 204) and composite ML-DSA-44-Ed25519 access tokens, with `algorithms:` naming your
  API's algorithms (RS256, ES256 and EdDSA by default). The token never chooses: once you name a post-quantum
  algorithm only the ones you name pass. Post-quantum keys come by `kid` from the post-quantum key set only
  (`authfi_pq_jwks_uri` in discovery, else `<issuer>/.well-known/jwks-pq.json`); a composite passes only when both
  halves verify; a key set that cannot be read refuses the token (`AuthFI::Error#code` is `keyset_unavailable`).
  Needs Ruby linked to OpenSSL 3.5 or later; naming a post-quantum algorithm without it raises `ArgumentError`.
  RS256, ES256 and EdDSA verify exactly as before.
- `accept_ml_dsa_87_agent_tokens:` (default `false`) turns on verification of ML-DSA-87 agent access tokens: pure
  ML-DSA-87 over the JWS signing input with the empty context, the key read by `kid` from the post-quantum key set,
  its algorithm equal to the token header's. Off, the algorithm is refused as before. A key-bound agent token is
  refused with this option on or off (see Changed). Needs OpenSSL 3.5 or later (`ArgumentError`
  otherwise).
- Verification of ES256 access tokens (ECDSA over P-256, raw 64-byte `r || s` signatures), beside RS256 and EdDSA.
  The published key's type decides the algorithm, and the token header must name the same one.

## 0.2.0

The first version published to RubyGems. Earlier versions were installed from git.

### Added

- Verification of EdDSA access tokens, which is how AuthFI signs an AI agent's token, beside RS256.
- Key discovery from the issuer: the key set is read from the `jwks_uri` in
  `<issuer>/.well-known/openid-configuration` (falling back to `oauth-authorization-server`), and the issuer in
  the document must match the one you configured.

### Changed

- **Verification is strict.** A token is accepted only when its `typ` is `at+jwt`, its `iss` matches exactly, its
  `aud` contains an audience you configured (with none configured, every token is refused) and `exp` is present.
  ID tokens and tokens minted for another API are refused. **Breaking** for code that relied on the earlier,
  looser checks.
- Keys with private members, `use=enc`, an `alg` that does not match the key, or an RSA modulus under 2048 bits
  are refused. An unknown `kid` refetches the key set at most once every 30 seconds.
- Verification uses the standard library's OpenSSL for RS256 and EdDSA, so the gem has no runtime dependencies.
  The `jwt` gem is a development dependency only.
- The client no longer prints its API key (`inspect`, `pp`, `Marshal`), and a refusal never carries the token.
- Ruby 3.1 or later is required.
