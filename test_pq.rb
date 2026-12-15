require 'minitest/autorun'
require 'minitest/mock'
require_relative 'authfi'
require 'json'
require 'base64'
require 'openssl'

# ML-DSA-44 and composite ML-DSA-44-Ed25519 verification against the shared vectors in testdata/pq.
# They need OpenSSL 3.5 or later. Where it is older the vector tests skip and the refusal tests run;
# AUTHFI_REQUIRE_PQ=1 (set by the OpenSSL 3.5 CI job) turns a skip into a failure.

PQ_DIR = File.join(__dir__, 'testdata', 'pq')
PQ_ISSUER = 'https://vectors.authfi.test'.freeze
PQ_AUDIENCE = 'vectors-api'.freeze
PQ_PIN = %w[ES256 ML-DSA-44 ML-DSA-44-Ed25519].freeze
CLASSICAL_URI = "#{PQ_ISSUER}/jwks".freeze
PQ_URI = "#{PQ_ISSUER}/.well-known/jwks-pq.json".freeze

def vector(name)
  JSON.parse(File.read(File.join(PQ_DIR, name)))
end

PQ_SUPPORTED = begin
  OpenSSL::PKey.generate_key('ML-DSA-44')
  true
rescue StandardError
  false
end

class FakeWeb
  attr_reader :calls

  def initialize(routes)
    @routes = routes
    @calls = []
  end

  def call(url)
    @calls << url
    r = @routes[url]
    r = r.call if r.respond_to?(:call)
    r ? [200, r.is_a?(String) ? r : r.to_json] : [404, 'not found']
  end
end

module PQ
  def self.web(classical: vector('jwks-classical.json'), pq: vector('jwks-pq.json'), discovery_extra: {}, extra_classical: [])
    classical = { 'keys' => classical['keys'] + extra_classical }
    routes = {
      "#{PQ_ISSUER}/.well-known/openid-configuration" => { 'issuer' => PQ_ISSUER, 'jwks_uri' => CLASSICAL_URI }.merge(discovery_extra),
      CLASSICAL_URI => classical
    }
    routes[PQ_URI] = pq if pq
    FakeWeb.new(routes)
  end

  def self.client(**opts)
    AuthFI.new(**{ tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: PQ_PIN }.merge(opts))
  end

  def self.verify(web, token, **opts)
    auth = client(**opts)
    auth.stub(:http_get, ->(url) { web.call(url) }) { auth.verify_token(token) }
  end

  def self.code_of(web, token, **opts)
    verify(web, token, **opts)
    nil
  rescue AuthFI::Error => e
    e.code || e.message
  end

  def self.token(name)
    vector('tokens.json')['tokens'].find { |t| t['name'] == name }['token']
  end
end

class PQTest < Minitest::Test
  def setup
    return if PQ_SUPPORTED
    flunk 'AUTHFI_REQUIRE_PQ is set but this OpenSSL cannot verify ML-DSA' if ENV['AUTHFI_REQUIRE_PQ'] == '1'
    skip 'needs OpenSSL 3.5 or later'
  end
end

class TestSharedTokenVectors < PQTest
  # The refusal each vector must produce where the rule is specific; the rest only have to be refused.
  CODES = {
    'mldsa44_only_in_classical_jwks' => 'keyset_unavailable',
    'composite_pq_jwks_unavailable' => 'keyset_unavailable'
  }.freeze
  MESSAGES = {
    'mldsa44_expired' => 'Token expired',
    'composite_expired' => 'Token expired',
    'mldsa44_kid_not_in_pq_jwks' => 'Unknown signing key',
    'composite_unknown_kid' => 'Unknown signing key',
    'composite_against_classical_only_key' => 'Unknown signing key',
    'mldsa44_alg_names_composite_key' => 'Signing key does not match token algorithm',
    'composite_alg_names_mldsa_key' => 'Signing key does not match token algorithm',
    'mldsa44_tampered_payload' => 'Invalid token signature',
    'mldsa44_tampered_signature' => 'Invalid token signature',
    'mldsa44_truncated_signature' => 'Invalid token signature',
    'mldsa44_wrong_key' => 'Invalid token signature',
    'composite_tampered_payload' => 'Invalid token signature',
    'composite_bad_mldsa_half' => 'Invalid token signature',
    'composite_bad_ed25519_half' => 'Invalid token signature',
    'composite_mldsa_half_only' => 'Invalid token signature',
    'composite_ed25519_half_only' => 'Invalid token signature',
    'composite_halves_swapped' => 'Invalid token signature',
    'composite_header_with_pure_signature' => 'Invalid token signature',
    'mldsa44_header_with_composite_signature' => 'Invalid token signature',
    'alg_none' => 'Invalid token',
    'alg_mldsa65_not_allowed' => 'Unsupported token algorithm',
    'alg_hs256' => 'Unsupported token algorithm',
    'alg_lowercase' => 'Unsupported token algorithm',
    'alg_composite_es256_not_allowed' => 'Unsupported token algorithm',
    'composite_unknown_crit' => 'Unsupported token header'
  }.freeze

  def test_every_vector
    tokens = vector('tokens.json')['tokens']
    assert_equal 30, tokens.length
    tokens.each do |t|
      web = t['jwks'] == 'classical' ? PQ.web(pq: nil) : PQ.web
      if t['valid']
        assert_equal 'user-1', PQ.verify(web, t['token'])['sub'], t['name']
      else
        err = assert_raises(AuthFI::Error, t['name']) { PQ.verify(web, t['token']) }
        assert_equal CODES[t['name']], err.code, t['name'] if CODES.key?(t['name'])
        assert_equal MESSAGES[t['name']], err.message, t['name'] if MESSAGES.key?(t['name'])
        refute_includes err.message, t['token'], t['name']
      end
    end
  end

  def test_the_vector_set_names_the_pin_it_is_checked_with
    assert_equal PQ_PIN, vector('tokens.json')['allowed_algs']
  end
end

class TestPinning < PQTest
  def test_per_app_pinning_and_the_downgrade_cases
    doc = vector('pinning.json')
    doc['cases'].each do |c|
      web = PQ.web(extra_classical: doc['extra_classical_keys'])
      opts = c['pin'].nil? ? { algorithms: nil } : { algorithms: c['pin'] }
      if c['valid']
        assert_equal 'user-1', PQ.verify(web, c['token'], **opts)['sub'], c['name']
      else
        assert_equal 'alg_not_allowed', PQ.code_of(web, c['token'], **opts), c['name']
      end
    end
  end

  def test_an_invalid_pin_is_a_configuration_error
    vector('pinning.json')['invalid_pins'].each do |c|
      assert_raises(ArgumentError, c['name']) { PQ.client(algorithms: c['pin']) }
    end
    assert_raises(ArgumentError) { PQ.client(algorithms: 'ML-DSA-44') }
  end

  def test_the_default_pin_refuses_a_post_quantum_token_before_any_fetch
    web = PQ.web
    assert_equal 'alg_not_allowed', PQ.code_of(web, PQ.token('composite_valid'), algorithms: nil)
    assert_empty web.calls
  end
end

class TestKeySets < PQTest
  def test_a_classical_token_never_fetches_the_post_quantum_set
    web = PQ.web
    assert_equal 'user-1', PQ.verify(web, PQ.token('es256_valid'))['sub']
    refute_includes web.calls, PQ_URI
  end

  def test_a_post_quantum_token_never_fetches_the_classical_set
    web = PQ.web
    PQ.verify(web, PQ.token('composite_valid'))
    assert_includes web.calls, PQ_URI
    refute_includes web.calls, CLASSICAL_URI
  end

  def test_discovery_names_the_post_quantum_key_set
    web = PQ.web(discovery_extra: { 'authfi_pq_jwks_uri' => "#{PQ_ISSUER}/keys/pq.json" })
    web.instance_variable_get(:@routes)["#{PQ_ISSUER}/keys/pq.json"] = vector('jwks-pq.json')
    web.instance_variable_get(:@routes).delete(PQ_URI)
    assert_equal 'user-1', PQ.verify(web, PQ.token('composite_valid'))['sub']
  end

  def test_a_bad_post_quantum_uri_refuses_only_post_quantum_tokens
    web = PQ.web(discovery_extra: { 'authfi_pq_jwks_uri' => 'http://evil.example/pq' })
    assert_equal 'keyset_unavailable', PQ.code_of(web, PQ.token('composite_valid'))
    assert_equal 'user-1', PQ.verify(web, PQ.token('es256_valid'))['sub']
  end

  def test_a_post_quantum_set_that_fails_is_refused_and_not_cached
    web = PQ.web(pq: nil)
    auth = PQ.client
    auth.stub(:http_get, ->(u) { web.call(u) }) do
      2.times { assert_equal 'keyset_unavailable', (begin; auth.verify_token(PQ.token('composite_valid')); rescue AuthFI::Error => e; e.code; end) }
    end
    assert_operator web.calls.count(PQ_URI), :>=, 2
  end

  def test_a_post_quantum_set_that_is_not_a_jwks_document_is_refused
    web = PQ.web(pq: { 'nope' => 1 })
    assert_equal 'keyset_unavailable', PQ.code_of(web, PQ.token('composite_valid'))
  end

  def test_an_unknown_kid_refetches_the_post_quantum_set_at_most_once_per_window
    web = PQ.web
    auth = PQ.client
    auth.stub(:http_get, ->(u) { web.call(u) }) do
      auth.verify_token(PQ.token('composite_valid'))
      6.times { assert_raises(AuthFI::Error) { auth.verify_token(PQ.token('composite_unknown_kid')) } }
    end
    assert_equal 1, web.calls.count(PQ_URI)
  end

  def test_a_post_quantum_key_that_carries_priv_is_refused
    leaky = { 'keys' => vector('jwks-pq.json')['keys'].map { |k| k.merge('priv' => 'AAAA') } }
    assert_equal 'Unknown signing key', (begin; PQ.verify(PQ.web(pq: leaky), PQ.token('composite_valid')); rescue AuthFI::Error => e; e.message; end)
  end

  def test_a_post_quantum_key_in_the_classical_set_is_ignored
    mixed = { 'keys' => vector('jwks-classical.json')['keys'] + vector('jwks-pq.json')['keys'] }
    web = PQ.web(classical: mixed, pq: nil)
    assert_equal 'user-1', PQ.verify(web, PQ.token('es256_valid'))['sub']
    assert_equal 'keyset_unavailable', PQ.code_of(web, PQ.token('composite_valid'))
  end

  def test_a_malformed_post_quantum_key_is_unusable
    [{ 'pub' => 'AAAA' }, { 'pub' => '!!!' }, { 'kty' => 'OKP' }, { 'use' => 'enc' }].each do |bad|
      pqset = { 'keys' => vector('jwks-pq.json')['keys'].map { |k| k.merge(bad) } }
      refute_nil PQ.code_of(PQ.web(pq: pqset), PQ.token('composite_valid')), bad.inspect
      refute_nil PQ.code_of(PQ.web(pq: pqset), PQ.token('mldsa44_valid')), bad.inspect
    end
  end
end

class TestKnownAnswers < PQTest
  def auth
    @auth ||= PQ.client
  end

  def mldsa_key(raw)
    OpenSSL::PKey.read(AuthFI::MLDSA44_SPKI_PREFIX + raw)
  end

  def test_rfc_10073_known_answer
    kat = vector('kat-rfc10073-mldsa44-ed25519.json')
    pk = Base64.strict_decode64(kat['pk'])
    jwk = { 'kty' => 'AKP', 'alg' => 'ML-DSA-44-Ed25519', 'pub' => Base64.urlsafe_encode64(pk, padding: false) }
    key = auth.send(:pq_key_from_jwk, jwk, 'ML-DSA-44-Ed25519')
    refute_nil key
    m = Base64.strict_decode64(kat['m'])
    # The JWS form signs with an empty context; the KAT's own message is not a JWS, so call the checker directly.
    assert auth.send(:composite_valid?, key, Base64.strict_decode64(kat['s']), m)
    refute auth.send(:composite_valid?, key, Base64.strict_decode64(kat['s']), "x#{m}")
    refute auth.send(:composite_valid?, key, Base64.strict_decode64(kat['sWithContext']), m)
  end

  def test_rfc_10073_each_half_alone_is_refused
    kat = vector('kat-rfc10073-mldsa44-ed25519.json')
    pk = Base64.strict_decode64(kat['pk'])
    key = auth.send(:pq_key_from_jwk, { 'kty' => 'AKP', 'alg' => 'ML-DSA-44-Ed25519', 'pub' => Base64.urlsafe_encode64(pk, padding: false) }, 'ML-DSA-44-Ed25519')
    m = Base64.strict_decode64(kat['m'])
    s = Base64.strict_decode64(kat['s'])
    [0, 2419, 2420, s.bytesize - 1].each do |i|
      bad = s.dup
      bad.setbyte(i, bad.getbyte(i) ^ 1)
      refute auth.send(:composite_valid?, key, bad, m), "byte #{i}"
    end
    refute auth.send(:composite_valid?, key, s.byteslice(0, 2420), m)
    refute auth.send(:composite_valid?, key, s.byteslice(2420, 64), m)
  end

  def test_wycheproof_ml_dsa_44_verify
    seen = 0
    vector('kat-wycheproof-mldsa44-verify.json')['groups'].each do |g|
      raw = [g['publicKey']].pack('H*')
      if raw.bytesize != AuthFI::MLDSA44_PUBLIC_BYTES
        assert(g['tests'].all? { |t| t['result'] == 'invalid' })
        seen += g['tests'].length
        next
      end
      key = mldsa_key(raw)
      g['tests'].each do |t|
        ok = auth.send(:mldsa44_valid?, key, [t['sig']].pack('H*'), [t['msg']].pack('H*'), [t['ctx']].pack('H*'))
        assert_equal t['result'] == 'valid', ok, "tcId #{t['tcId']}: #{t['comment']}"
        seen += 1
      end
    end
    assert_operator seen, :>=, 20
  end

  def test_acvp_key_generation_from_a_seed
    entries = vector('kat-acvp-mldsa-keygen.json')['vectors'].select { |v| v['alg'] == 'ML-DSA-44' }
    refute_empty entries
    entries.each do |e|
      der = ['3034020100300b0609608648016503040311042280' + '20' + e['seed'].downcase].pack('H*')
      key = OpenSSL::PKey.read(der)
      assert_equal [e['pk']].pack('H*'), key.public_to_der[-AuthFI::MLDSA44_PUBLIC_BYTES..], "tcId #{e['tcId']}"
    end
  end

  def test_kernel_generated_vectors
    doc = vector('kat-kernel-generated.json')
    plain = doc['mldsa44']
    key = mldsa_key([plain['public_key']].pack('H*'))
    msg = [plain['message']].pack('H*')
    assert auth.send(:mldsa44_valid?, key, [plain['signature']].pack('H*'), msg)
    assert auth.send(:mldsa44_valid?, key, [plain['ctx_signature']].pack('H*'), msg, [plain['ctx']].pack('H*'))
    refute auth.send(:mldsa44_valid?, key, [plain['ctx_signature']].pack('H*'), msg)
    comp = doc['composite']
    jwk = { 'kty' => 'AKP', 'alg' => 'ML-DSA-44-Ed25519', 'pub' => Base64.urlsafe_encode64([comp['public_key']].pack('H*'), padding: false) }
    ckey = auth.send(:pq_key_from_jwk, jwk, 'ML-DSA-44-Ed25519')
    assert auth.send(:composite_valid?, ckey, [comp['signature']].pack('H*'), [comp['message']].pack('H*'))
  end
end

class TestUnsupportedOpenSSL < Minitest::Test
  def test_naming_a_post_quantum_algorithm_without_openssl_support_is_a_configuration_error
    auth = AuthFI.allocate
    auth.stub(:pq_supported?, false) do
      err = assert_raises(ArgumentError) { auth.send(:validate_algorithms, ['ML-DSA-44-Ed25519']) }
      assert_match(/OpenSSL 3\.5/, err.message)
      assert_equal %w[RS256], auth.send(:validate_algorithms, %w[RS256])
    end
  end

  def test_classical_verification_is_unchanged_by_the_pin_default
    assert_equal AuthFI::ALLOWED_ALGS, AuthFI.new(tenant: 'a', audience: 'x').instance_variable_get(:@algorithms)
  end
end
