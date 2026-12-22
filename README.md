# AuthFI Ruby SDK

Official Ruby SDK for [AuthFI](https://authfi.io) — the identity control plane.

It verifies the Bearer access tokens AuthFI issues, and checks
roles and permissions on the claims.

**An API built on this SDK refuses AI agent tokens** (`token_dpop_proof_required`): an agent token is bound to a key,
so it is not a Bearer token.

## Install

The SDK is installed from git. It is not published to RubyGems yet.

```ruby
# Gemfile — pin ref: to a commit so installs are reproducible
gem 'authfi', git: 'https://github.com/authfi/authfi-ruby-sdk.git', ref: '<commit>'
```

Requires Ruby 3.1 or later. It has no runtime dependencies.

## Quick Start (Rails)

```ruby
# config/initializers/authfi.rb
AUTH = AuthFI.new(
  tenant: 'acme',
  issuer: 'https://acme.authfi.io',  # your project's issuer
  audience: 'app_xxxxxxxx'           # the client id(s) your API accepts
)

# app/controllers/application_controller.rb
class ApplicationController < ActionController::API
  before_action :authenticate!

  private

  def authenticate!
    @current_user = AUTH.authenticate(request)
  rescue AuthFI::Error => e
    render json: { error: 'unauthorized' }, status: e.status
  end
end

# app/controllers/users_controller.rb
class UsersController < ApplicationController
  before_action -> { AUTH.require_permissions!(@current_user, 'read:users') }

  def index
    render json: User.all
  end
end
```

## Token verification

```ruby
claims = AUTH.verify_token(token)
# claims['sub'], claims['email'], claims['roles'], claims['permissions']
```

`verify_token` accepts a token only when all of these hold. Otherwise it raises
`AuthFI::Error` (status 401) with a fixed message that never contains the token.

- The signature verifies against the project's published keys. The keys are found by
  discovery: the SDK reads `<issuer>/.well-known/openid-configuration` and fetches the
  `jwks_uri` it names. RS256, ES256 and EdDSA are accepted: the algorithm is the one the published key
  implies (RSA, EC P-256 or Ed25519), and the token header must name the same one.
- The header `typ` is `at+jwt`. An ID token is refused.
- `iss` equals the issuer exactly.
- `aud` contains one of the configured audiences. With no `audience:` configured, every
  token is refused. The issuer itself, and anything under it such as `<issuer>/gateway/mcp`, is
  refused as an audience.
- `exp` is present and in the future, with `leeway:` seconds of clock skew (default 60).
- `sub` is present.
- The token is not bound to a key. One that carries `cnf` or `authfi_mandate` is not a Bearer token and is refused
  (`AuthFI::Error#code` `token_dpop_proof_required`).

Algorithms this SDK verifies: RS256, ES256, EdDSA, ML-DSA-44 and the composite ML-DSA-44-Ed25519. `algorithms:` names
the ones your API's tokens use (default RS256, ES256 and EdDSA); the token never chooses:

```ruby
AUTH = AuthFI.new(tenant: 'acme', audience: 'app_xxxxxxxx', algorithms: %w[ML-DSA-44-Ed25519 RS256])
```

Once you name a post-quantum algorithm only the ones you name pass, so name RS256 too while classical tokens still
arrive. ML-DSA-44 and the composite keys are read by `kid` from the post-quantum key set
(`authfi_pq_jwks_uri` in discovery, else `<issuer>/.well-known/jwks-pq.json`), never from the classical one; a
composite token passes only when both its ML-DSA-44 and Ed25519 halves verify, and one whose key set cannot be read
is refused (`AuthFI::Error#code` is `keyset_unavailable`; `alg_not_allowed` for an algorithm you did not name). They
need Ruby linked to OpenSSL 3.5 or later (`openssl version`); on an older OpenSSL naming one raises `ArgumentError`.

A key-bound agent token is refused (`token_dpop_proof_required`) whether this option is on or off.
ML-DSA-87 is verified only when you ask: `AuthFI.new(..., accept_ml_dsa_87_agent_tokens: true)`
(default `false`; off, an ML-DSA-87 token is refused as an unsupported algorithm and its keys are never read). On, the
token's `alg` must be `ML-DSA-87` and equal the published key's algorithm; the key is read by `kid` from the
post-quantum key set (an AKP key of 2,592 bytes), and the signature (4,627 bytes) is pure ML-DSA-87 over the JWS
signing input with the empty context. It needs OpenSSL 3.5 or later; on an older one the option raises `ArgumentError`.

A custom domain is set with `issuer:`. Without it the issuer is `https://<tenant>.authfi.io`.
The keys are cached for `jwks_ttl` seconds (default 300). A token naming an unknown key
refetches them at most once every 30 seconds.

## Roles and permissions

```ruby
AUTH.require_permissions!(claims, 'read:users')  # all of them, else 403
AUTH.require_role!(claims, 'admin', 'editor')    # any of them, else 403
```

Any Rack app can use `verify_token` with the `Authorization` header it already reads.

## Running tests

```bash
gem install jwt
gem install minitest -v '~> 5.0'
ruby test_authfi.rb
```

## License

Apache-2.0
