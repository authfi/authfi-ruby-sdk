# ES256 verification: guard mutants (authfi-ruby-sdk)

Each mutant is one guard broken in a throwaway copy; the suite (122 runs) is run against it. Baseline: 0 failures.

| # | Mutant | Result |
|---|--------|--------|
| 00 | ES256 64-byte length guard dropped | killed (1 failure) |
| 01 | DER signature accepted when not 64 bytes | killed (1 failure) |
| 02 | JWK `alg` vs header comparison skipped | killed (2 failures) |
| 03 | EC `kty` check skipped | killed (1 failure) |
| 04 | EC `crv` P-256 check skipped | killed (1 failure) |
| 05 | explicit on-curve check skipped | equivalent: `Point.new` already rejects an off-curve point, so the explicit check is defence in depth |
| 06 | private-member (d/p/q) skip removed | killed (3 failures) |
| 07 | `none` added to the allowed list | killed (1 failure) |
| 08 | `HS256` added to the allowed list | killed (1 failure) |
| 09 | `ES384` added to the allowed list | killed (1 failure) |
| 10 | x/y 32-byte length check dropped | killed (1 failure) |
| 11 | r and s swapped in the DER conversion | killed (3 errors) |
| 12 | RS256 branch accepts an EC key | killed (1 failure) |
| 13 | EdDSA branch ignores `kty` | killed (1 failure) |
| 14 | RSA 2048-bit floor removed | killed (1 failure) |

14 of 14 distinguishable mutants killed; 1 equivalent.
