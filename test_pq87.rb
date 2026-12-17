require 'minitest/autorun'
require 'minitest/mock'
require_relative 'authfi'
require 'json'
require 'base64'
require 'openssl'

# ML-DSA-87 agent-token verification (opt-in `accept_ml_dsa_87_agent_tokens`), against the vectors shared with the
# kernel in testdata/pq (tokens-87.json, jwks-pq-87.json). Needs OpenSSL 3.5 or later; AUTHFI_REQUIRE_PQ=1 turns a
# skip into a failure.

PQ87_DIR = File.join(__dir__, 'testdata', 'pq')
P87_ISSUER = 'https://vectors.authfi.test'.freeze
P87_AUDIENCE = 'vectors-api'.freeze
P87_CLASSICAL_URI = "#{P87_ISSUER}/jwks".freeze
P87_PQ_URI = "#{P87_ISSUER}/.well-known/jwks-pq.json".freeze

def v87(name)
  JSON.parse(File.read(File.join(PQ87_DIR, name)))
end

P87_SUPPORTED = begin
  OpenSSL::PKey.generate_key('ML-DSA-87')
  true
rescue StandardError
  false
end

class Web87
  attr_reader :calls

  def initialize(routes)
    @routes = routes
    @calls = []
  end

  def call(url)
    @calls << url
    r = @routes[url]
    r ? [200, r.is_a?(String) ? r : r.to_json] : [404, 'not found']
  end
end

module P87
  def self.web(classical: v87('jwks-classical.json'), pq: v87('jwks-pq-87.json'))
    routes = {
      "#{P87_ISSUER}/.well-known/openid-configuration" => { 'issuer' => P87_ISSUER, 'jwks_uri' => P87_CLASSICAL_URI },
      P87_CLASSICAL_URI => classical
    }
    routes[P87_PQ_URI] = pq if pq
    Web87.new(routes)
  end

  def self.client(**opts)
    AuthFI.new(**{ tenant: 'vectors', issuer: P87_ISSUER, audience: P87_AUDIENCE,
                   algorithms: %w[ES256], accept_ml_dsa_87_agent_tokens: true }.merge(opts))
  end

  def self.verify(web, token, **opts)
    auth = client(**opts)
    auth.stub(:http_get, ->(url) { web.call(url) }) { auth.verify_token(token) }
  end

  def self.refusal(web, token, **opts)
    verify(web, token, **opts)
    nil
  rescue AuthFI::Error => e
    [e.code, e.message]
  end

  def self.token(name)
    v87('tokens-87.json')['tokens'].find { |t| t['name'] == name }['token']
  end

  def self.b64(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end

  # A token signed at run time by a freshly generated ML-DSA-87 key, over an empty context unless one is given.
  def self.signed(key, kid: 'rt-87', alg: 'ML-DSA-87', context: '')
    header = b64({ 'alg' => alg, 'kid' => kid, 'typ' => 'at+jwt' }.to_json)
    claims = { 'iss' => P87_ISSUER, 'aud' => P87_AUDIENCE, 'sub' => 'agent-1', 'exp' => 4_102_444_800, 'iat' => 1_700_000_000 }
    input = "#{header}.#{b64(claims.to_json)}"
    sig = key.sign(nil, input, { 'hexcontext-string' => context.unpack1('H*') })
    "#{input}.#{b64(sig)}"
  end

  def self.jwks_for(key, kid: 'rt-87', alg: 'ML-DSA-87')
    { 'keys' => [{ 'kty' => 'AKP', 'alg' => alg, 'kid' => kid, 'pub' => b64(key.public_to_der[-AuthFI::MLDSA87_PUBLIC_BYTES..]) }] }
  end
end

class P87Test < Minitest::Test
  def setup
    return if P87_SUPPORTED
    flunk 'AUTHFI_REQUIRE_PQ is set but this OpenSSL cannot verify ML-DSA' if ENV['AUTHFI_REQUIRE_PQ'] == '1'
    skip 'needs OpenSSL 3.5 or later'
  end
end

class TestSharedMLDSA87Vectors < P87Test
  MESSAGES = {
    'mldsa87_tampered_payload' => 'Invalid token signature',
    'mldsa87_tampered_signature' => 'Invalid token signature',
    'mldsa87_truncated_signature' => 'Invalid token signature',
    'mldsa87_extended_signature' => 'Invalid token signature',
    'mldsa87_empty_signature' => 'Invalid token',
    'mldsa87_expired' => 'Token expired',
    'mldsa87_wrong_key' => 'Invalid token signature',
    'mldsa87_kid_not_in_pq_jwks' => 'Unknown signing key',
    'mldsa87_alg_names_mldsa44_key' => 'Signing key does not match token algorithm',
    'mldsa87_header_with_mldsa44_signature' => 'Invalid token signature',
    'mldsa87_wrong_audience' => 'Invalid token audience',
    'mldsa87_no_kid' => 'Invalid token header',
    'alg_mldsa87_lowercase' => 'Unsupported token algorithm',
    'alg_mldsa87_ed25519_not_a_thing' => 'Unsupported token algorithm',
    'alg_mldsa87_trailing_space' => 'Unsupported token algorithm',
    'alg_none_signed_with_87' => 'Unsupported token algorithm',
    'alg_hs256_signed_with_87' => 'Unsupported token algorithm',
    'mldsa87_unknown_crit' => 'Unsupported token header'
  }.freeze

  def test_every_vector_with_the_opt_in
    tokens = v87('tokens-87.json')['tokens']
    assert_operator tokens.length, :>=, 20
    tokens.each do |t|
      web = t['jwks'] == 'classical' ? P87.web(pq: nil) : P87.web
      if t['valid']
        assert_equal 'user-1', P87.verify(web, t['token'])['sub'], t['name']
      else
        err = assert_raises(AuthFI::Error, t['name']) { P87.verify(web, t['token']) }
        assert_equal MESSAGES[t['name']], err.message, t['name'] if MESSAGES.key?(t['name'])
        assert_equal 'keyset_unavailable', err.code, t['name'] if t['name'] == 'mldsa87_only_in_classical_jwks'
        assert_equal 'alg_not_allowed', err.code, t['name'] if t['name'] == 'mldsa44_not_on_the_allow_list'
        refute_includes err.message, t['token'], t['name']
      end
    end
  end

  def test_the_vector_set_names_the_pin_it_is_checked_with
    assert_equal %w[ES256 ML-DSA-87], v87('tokens-87.json')['allowed_algs']
  end
end

class TestOptInOff < P87Test
  def test_off_by_default_an_87_token_is_unsupported_and_no_key_set_is_fetched
    web = P87.web
    auth = AuthFI.new(tenant: 'vectors', issuer: P87_ISSUER, audience: P87_AUDIENCE, algorithms: %w[ES256])
    err = auth.stub(:http_get, ->(u) { web.call(u) }) do
      assert_raises(AuthFI::Error) { auth.verify_token(P87.token('mldsa87_valid')) }
    end
    assert_equal 'Unsupported token algorithm', err.message
    assert_empty web.calls
  end

  def test_off_by_default_the_default_pin_and_the_algorithm_list_do_not_name_87
    assert_equal AuthFI::ALLOWED_ALGS, AuthFI.new(tenant: 'a', audience: 'x').instance_variable_get(:@algorithms)
    refute_includes AuthFI::KNOWN_ALGS, 'ML-DSA-87'
    assert_raises(ArgumentError) { AuthFI.new(tenant: 'a', audience: 'x', algorithms: %w[ML-DSA-87]) }
    refute_includes AuthFI.new(tenant: 'a', audience: 'x', accept_ml_dsa_87_agent_tokens: false).instance_variable_get(:@algorithms), 'ML-DSA-87'
  end

  def test_off_the_87_key_is_not_parsed_from_the_key_set
    auth = AuthFI.new(tenant: 'a', audience: 'x', algorithms: %w[ES256])
    jwk = v87('jwks-pq-87.json')['keys'].find { |k| k['kid'] == 'pq-87' }
    assert_nil auth.send(:pq_key_from_jwk, jwk, 'ML-DSA-87')
  end

  def test_the_opt_in_is_a_boolean
    ['true', 1, nil, :yes].each do |bad|
      assert_raises(ArgumentError, bad.inspect) { P87.client(accept_ml_dsa_87_agent_tokens: bad) }
    end
  end

  def test_on_openssl_without_87_the_opt_in_is_a_configuration_error
    auth = AuthFI.allocate
    auth.stub(:mldsa87_supported?, false) do
      err = assert_raises(ArgumentError) { auth.send(:validate_accept_mldsa87, true) }
      assert_match(/OpenSSL 3\.5/, err.message)
      assert_equal false, auth.send(:validate_accept_mldsa87, false)
    end
  end
end

class TestMLDSA87Rules < P87Test
  def key
    @key ||= OpenSSL::PKey.generate_key('ML-DSA-87')
  end

  def test_a_freshly_signed_token_with_the_empty_context_is_accepted
    web = P87.web(pq: P87.jwks_for(key))
    assert_equal 'agent-1', P87.verify(web, P87.signed(key))['sub']
  end

  def test_a_signature_over_a_non_empty_context_is_refused
    web = P87.web(pq: P87.jwks_for(key))
    assert_equal 'Invalid token signature', P87.refusal(web, P87.signed(key, context: 'ctx'))[1]
    assert_equal 'Invalid token signature', P87.refusal(web, P87.signed(key, context: 'x'))[1]
  end

  def test_the_header_must_equal_the_keys_algorithm_in_both_directions
    # An 87 key published under the kid of a token that names ML-DSA-44, and the reverse.
    web = P87.web(pq: P87.jwks_for(key))
    err = P87.refusal(web, P87.signed(key, alg: 'ML-DSA-44'), algorithms: %w[ES256 ML-DSA-44])
    assert_equal 'Signing key does not match token algorithm', err[1]
    pq44 = { 'keys' => [v87('jwks-pq-87.json')['keys'].find { |k| k['kid'] == 'pq-44' }.merge('kid' => 'rt-87')] }
    err = P87.refusal(P87.web(pq: pq44), P87.signed(key))
    assert_equal 'Signing key does not match token algorithm', err[1]
  end

  def test_a_wrong_length_key_is_unusable
    short = P87.jwks_for(key)
    short['keys'][0]['pub'] = P87.b64(key.public_to_der[-AuthFI::MLDSA87_PUBLIC_BYTES..][0, AuthFI::MLDSA87_PUBLIC_BYTES - 1])
    long = P87.jwks_for(key)
    long['keys'][0]['pub'] = P87.b64(key.public_to_der[-AuthFI::MLDSA87_PUBLIC_BYTES..] + "\x00".b)
    [short, long].each do |set|
      assert_equal 'Signing key does not match token algorithm', P87.refusal(P87.web(pq: set), P87.signed(key))[1]
    end
  end

  def test_a_key_published_under_another_algorithm_is_not_an_87_key_even_at_87_size
    relabelled = P87.jwks_for(key, alg: 'ML-DSA-44')
    assert_equal 'Signing key does not match token algorithm', P87.refusal(P87.web(pq: relabelled), P87.signed(key))[1]
  end

  # A stand-in key that says yes to anything, to show the SDK's own gates before OpenSSL is asked.
  YesKey = Struct.new(:calls) do
    def verify(*)
      self.calls += 1
      true
    end
  end

  def test_only_a_signature_of_exactly_4627_bytes_reaches_the_primitive
    auth = P87.client
    [0, 1, 4626, 4628, 2420].each do |n|
      k = YesKey.new(0)
      refute auth.send(:signature_valid?, 'ML-DSA-87', k, 'm', 'a'.b * n), n.to_s
      assert_equal 0, k.calls, n.to_s
    end
    k = YesKey.new(0)
    assert auth.send(:signature_valid?, 'ML-DSA-87', k, 'm', 'a'.b * 4627)
    assert_equal 1, k.calls
  end

  def test_with_the_opt_in_off_the_primitive_is_never_asked_for_87
    auth = AuthFI.new(tenant: 'a', audience: 'x')
    k = YesKey.new(0)
    refute auth.send(:signature_valid?, 'ML-DSA-87', k, 'm', 'a'.b * 4627)
    assert_equal 0, k.calls
  end

  def test_sizes_are_the_published_ones
    assert_equal 2592, AuthFI::MLDSA87_PUBLIC_BYTES
    assert_equal 4627, AuthFI::MLDSA87_SIGNATURE_BYTES
    sig = P87.signed(key).split('.')[2]
    assert_equal 6170, sig.length
  end

  def test_a_classical_key_under_the_same_kid_is_never_used
    classical = { 'keys' => v87('jwks-classical.json')['keys'].map { |k| k.merge('kid' => 'rt-87') } }
    web = P87.web(classical: classical, pq: { 'keys' => [] })
    assert_equal 'Unknown signing key', P87.refusal(web, P87.signed(key))[1]
  end

  def test_a_key_set_that_carries_a_private_member_is_refused
    leaky = P87.jwks_for(key)
    leaky['keys'][0]['priv'] = 'AAAA'
    assert_equal 'Unknown signing key', P87.refusal(P87.web(pq: leaky), P87.signed(key))[1]
  end

  def test_an_unreadable_key_set_refuses_with_the_stable_code
    assert_equal 'keyset_unavailable', P87.refusal(P87.web(pq: nil), P87.signed(key))[0]
  end

  def test_an_87_key_never_verifies_a_composite_token
    web = P87.web(pq: P87.jwks_for(key, alg: 'ML-DSA-44-Ed25519'))
    err = P87.refusal(web, P87.signed(key, alg: 'ML-DSA-44-Ed25519'), algorithms: %w[ES256 ML-DSA-44-Ed25519])
    refute_nil err
    assert_equal 'Signing key does not match token algorithm', err[1]
  end

  def test_the_existing_44_and_composite_tokens_still_verify_with_the_opt_in
    web = Web87.new(P87.web.instance_variable_get(:@routes).merge(P87_PQ_URI => v87('jwks-pq.json')))
    %w[mldsa44_valid composite_valid].each do |name|
      tok = v87('tokens.json')['tokens'].find { |t| t['name'] == name }['token']
      assert_equal 'user-1', P87.verify(web, tok, algorithms: %w[ES256 ML-DSA-44 ML-DSA-44-Ed25519])['sub'], name
    end
  end
end
