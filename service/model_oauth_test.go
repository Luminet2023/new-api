package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestModelOAuthAccessTokenAuthorization(t *testing.T) {
	user := setupAuthSessionTestDB(t)
	require.NoError(t, model.DB.AutoMigrate(&model.Token{}, &model.UserOAuthBinding{},
		&model.ModelOAuthBinding{}, &model.ModelOAuthLocalRevocation{}, &model.Option{}))
	require.NoError(t, model.DB.Model(user).Update("oidc_id", "subject-1").Error)

	addr := os.Getenv("TEST_MODEL_OAUTH_REDIS")
	if addr == "" {
		addr = miniredis.RunT(t).Addr()
	}
	redisA := redis.NewClient(&redis.Options{Addr: addr})
	redisB := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = redisA.Close(); _ = redisB.Close() })
	ctx := context.Background()
	require.NoError(t, redisA.Ping(ctx).Err())
	previousRDB := common.RDB
	common.RedisEnabled, common.RDB = true, redisA
	t.Cleanup(func() { common.RDB = previousRDB })

	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	secondPrivate, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	var discoveryRequests atomic.Int32
	var publishRotation atomic.Bool
	var issuer string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body any
		switch req.URL.Path {
		case "/realms/test/.well-known/openid-configuration":
			discoveryRequests.Add(1)
			body = map[string]string{"issuer": issuer, "jwks_uri": strings.TrimSuffix(issuer, "/realms/test") + "/custom-certs"}
		case "/custom-certs":
			keys := []map[string]string{modelOAuthTestECJWK("first", "ES384", "P-384", &private.PublicKey)}
			if publishRotation.Load() {
				keys = append(keys, modelOAuthTestECJWK("second", "ES384", "P-384", &secondPrivate.PublicKey))
			}
			body = map[string]any{"keys": keys}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		data, _ := common.Marshal(body)
		_, _ = w.Write(data)
	}))
	t.Cleanup(upstream.Close)
	issuer = upstream.URL + "/realms/test"
	previousHTTP := modelOAuthMetadataClient
	modelOAuthMetadataClient = upstream.Client()
	t.Cleanup(func() { modelOAuthMetadataClient = previousHTTP })
	config := model.ModelOAuthSettings{
		Enabled: true, Issuer: issuer, Audience: "model-gateway", ApprovedClientIDs: []string{"app", "other-app"},
		RevocationTTLSeconds: 330,
	}
	require.NoError(t, ValidateModelOAuthRuntime(ctx, config))
	discoveryRequests.Store(0)
	encodedConfig, err := common.Marshal(config)
	require.NoError(t, err)
	require.NoError(t, model.DB.Create(&model.Option{Key: model.ModelOAuthOptionKey, Value: string(encodedConfig)}).Error)
	common.OptionMapRWMutex.Lock()
	previousOptions := common.OptionMap
	common.OptionMap = map[string]string{model.ModelOAuthOptionKey: string(encodedConfig)}
	common.OptionMapRWMutex.Unlock()
	t.Cleanup(func() {
		common.OptionMapRWMutex.Lock()
		common.OptionMap = previousOptions
		common.OptionMapRWMutex.Unlock()
	})
	now := time.Now().Truncate(time.Second)
	claims := jwt.MapClaims{
		"iss": issuer, "sub": "subject-1", "aud": "model-gateway", "azp": "app",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"typ": "Bearer", "sid": "session-1", "scope": ModelOAuthReadScope,
	}
	signed := func(claims jwt.MapClaims, kid string, private *ecdsa.PrivateKey) string {
		t.Helper()
		value := jwt.NewWithClaims(jwt.SigningMethodES384, claims)
		value.Header["kid"] = kid
		raw, err := value.SignedString(private)
		require.NoError(t, err)
		return raw
	}
	webClaims := jwt.MapClaims{}
	for key, value := range claims {
		webClaims[key] = value
	}
	webClaims["aud"], webClaims["azp"], webClaims["scope"] = "website", "site-client", "openid"
	webToken := signed(webClaims, "first", private)
	proof, err := VerifyModelOAuthBinding(ctx, webToken, "subject-1", "site-client", 0)
	require.NoError(t, err)
	assert.Equal(t, model.ModelOAuthIdentity{Issuer: issuer, Subject: "subject-1"}, proof)
	_, err = VerifyModelOAuthBinding(ctx, webToken, "different-userinfo-subject", "site-client", 0)
	require.ErrorIs(t, err, model.ErrTokenInvalid)
	raw := signed(claims, "first", private)
	_, _, err = AuthenticateModelOAuth(ctx, config, raw, ModelOAuthReadScope)
	require.ErrorIs(t, err, model.ErrModelOAuthBindingRequired, "a stored sub alone does not prove the issuer")
	require.NoError(t, model.DB.Transaction(func(tx *gorm.DB) error {
		return model.ConfirmModelOAuthBindingWithTx(tx, user.Id, proof)
	}))

	token, _, err := AuthenticateModelOAuth(ctx, config, raw, ModelOAuthReadScope)
	require.NoError(t, err)
	assert.True(t, token.IsSystemOAuth())
	assert.Equal(t, user.Id, token.UserId)
	assert.Empty(t, token.Key)
	_, _, err = AuthenticateModelOAuth(ctx, config, raw, ModelOAuthRequestScope)
	require.ErrorIs(t, err, ErrModelOAuthScope)
	assert.EqualValues(t, 1, discoveryRequests.Load())

	for _, test := range []struct {
		name, claim string
		value       any
		expected    error
	}{
		{"audience array", "aud", []string{"other", config.Audience}, nil},
		{"wrong audience with approved client", "aud", []string{"other"}, model.ErrTokenInvalid},
		{"wrong issuer", "iss", "https://example.com/realms/test", model.ErrTokenInvalid},
		{"unapproved client", "azp", "unapproved", model.ErrTokenInvalid},
		{"ID token", "typ", "ID", model.ErrTokenInvalid},
		{"expired", "exp", now.Add(-time.Minute).Unix(), model.ErrTokenInvalid},
		{"expiration is strict", "exp", now.Unix(), model.ErrTokenInvalid},
		{"missing session", "sid", "", model.ErrTokenInvalid},
		{"unknown user", "sub", "no-account", model.ErrModelOAuthBindingRequired},
		{"no scope", "scope", "", ErrModelOAuthScope},
		{"request scope cannot list models", "scope", ModelOAuthRequestScope, ErrModelOAuthScope},
		{"wildcard scope", "scope", "model.*", ErrModelOAuthScope},
		{"future token", "iat", now.Add(2 * time.Minute).Unix(), model.ErrTokenInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := jwt.MapClaims{}
			for key, value := range claims {
				candidate[key] = value
			}
			candidate[test.claim] = test.value
			_, _, err := AuthenticateModelOAuth(ctx, config, signed(candidate, "first", private), ModelOAuthReadScope)
			if test.expected == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, test.expected)
			}
		})
	}

	_, _, err = AuthenticateModelOAuth(ctx, config, signed(claims, "first", secondPrivate), ModelOAuthReadScope)
	require.ErrorIs(t, err, model.ErrTokenInvalid)
	claims["scope"] = ModelOAuthReadScope + " " + ModelOAuthRequestScope
	claims["iat"] = now.Add(-2 * time.Second).Unix()
	publishRotation.Store(true)
	rotated := signed(claims, "second", secondPrivate)
	_, _, err = AuthenticateModelOAuth(ctx, config, rotated, ModelOAuthRequestScope)
	require.ErrorIs(t, err, model.ErrTokenInvalid, "unknown kid does not bypass the JWKS refresh cooldown")
	assert.EqualValues(t, 1, discoveryRequests.Load())
	modelOAuthKeys.mu.Lock()
	modelOAuthKeys.lastAttempt = now.Add(-time.Minute)
	modelOAuthKeys.mu.Unlock()
	_, verified, err := AuthenticateModelOAuth(ctx, config, rotated, ModelOAuthRequestScope)
	require.NoError(t, err)
	_, _, err = AuthenticateModelOAuth(ctx, config, raw, ModelOAuthReadScope)
	require.NoError(t, err, "rotation preserves the previously published key")
	assert.EqualValues(t, 2, discoveryRequests.Load())

	const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"
	logoutClaims := jwt.MapClaims{
		"iss": issuer, "sub": "subject-1", "sid": "session-1", "aud": "app",
		"iat": now.Add(-time.Second).Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": "event-1",
		"events": map[string]any{logoutEvent: map[string]any{}},
	}
	signLogout := func(payload jwt.MapClaims, typ string, key *ecdsa.PrivateKey) string {
		t.Helper()
		token := jwt.NewWithClaims(jwt.SigningMethodES384, payload)
		token.Header["kid"], token.Header["typ"] = "second", typ
		raw, err := token.SignedString(key)
		require.NoError(t, err)
		return raw
	}
	for _, test := range []struct {
		name, claim string
		value       any
	}{
		{"resource audience is not the client", "aud", config.Audience},
		{"extra audience", "aud", []string{"app", "unrelated"}},
		{"wrong issuer", "iss", "https://example.com/realms/test"},
		{"expired", "exp", now.Add(-time.Second).Unix()},
		{"missing iat", "iat", nil},
		{"missing jti", "jti", ""},
		{"future issuance", "iat", now.Add(time.Minute).Unix()},
		{"nonce is forbidden even when null", "nonce", nil},
		{"missing logout event", "events", map[string]any{}},
		{"event must be an object", "events", map[string]any{logoutEvent: true}},
		{"malformed session ID", "sid", "not/a/session"},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := maps.Clone(logoutClaims)
			payload[test.claim] = test.value
			require.ErrorIs(t, LogoutModelOAuthSession(ctx, config, signLogout(payload, "logout+jwt", secondPrivate)), model.ErrTokenInvalid)
		})
	}
	require.ErrorIs(t, LogoutModelOAuthSession(ctx, config, rotated), model.ErrTokenInvalid)
	require.ErrorIs(t, LogoutModelOAuthSession(ctx, config, signLogout(logoutClaims, "JWT", secondPrivate)), model.ErrTokenInvalid)
	require.ErrorIs(t, LogoutModelOAuthSession(ctx, config, signLogout(logoutClaims, "logout+jwt", private)), model.ErrTokenInvalid)
	missingTarget := maps.Clone(logoutClaims)
	delete(missingTarget, "sid")
	delete(missingTarget, "sub")
	require.ErrorIs(t, LogoutModelOAuthSession(ctx, config, signLogout(missingTarget, "logout+jwt", secondPrivate)), model.ErrTokenInvalid)
	_, _, err = AuthenticateModelOAuth(ctx, config, rotated, ModelOAuthRequestScope)
	require.NoError(t, err, "rejected logout tokens must not revoke an access token")

	logout := signLogout(logoutClaims, "logout+jwt", secondPrivate)
	_, _, err = AuthenticateModelOAuth(ctx, config, logout, ModelOAuthReadScope)
	require.ErrorIs(t, err, model.ErrTokenInvalid)
	require.NoError(t, LogoutModelOAuthSession(ctx, config, logout))
	// Independent Redis clients observe the same revocation immediately.
	common.RDB = redisB
	_, err = authorizeModelOAuthClaims(ctx, config, verified, ModelOAuthRequestScope)
	require.ErrorIs(t, err, model.ErrTokenInvalid)
	unbound := maps.Clone(claims)
	unbound["sub"] = "no-account"
	_, _, err = AuthenticateModelOAuth(ctx, config, signed(unbound, "second", secondPrivate), ModelOAuthRequestScope)
	require.ErrorIs(t, err, model.ErrTokenInvalid, "a revoked token never gets a binding prompt")

	claims["iat"] = logoutClaims["iat"]
	_, _, err = AuthenticateModelOAuth(ctx, config, signed(claims, "second", secondPrivate), ModelOAuthRequestScope)
	require.ErrorIs(t, err, model.ErrTokenInvalid, "a token issued in the logout second is revoked")

	claims["iat"] = now.Unix()
	reauthorized := signed(claims, "second", secondPrivate)
	require.NoError(t, LogoutModelOAuthSession(ctx, config, logout))
	_, _, err = AuthenticateModelOAuth(ctx, config, reauthorized, ModelOAuthRequestScope)
	require.NoError(t, err, "a token issued after logout may reuse the same sid")

	laterLogout := maps.Clone(logoutClaims)
	laterLogout["iat"], laterLogout["jti"] = now.Unix(), "later-event"
	require.NoError(t, LogoutModelOAuthSession(ctx, config, signLogout(laterLogout, "logout+jwt", secondPrivate)))
	require.NoError(t, LogoutModelOAuthSession(ctx, config, logout))
	_, _, err = AuthenticateModelOAuth(ctx, config, reauthorized, ModelOAuthRequestScope)
	require.ErrorIs(t, err, model.ErrTokenInvalid, "an older notification cannot roll back the cutoff")

	claims["azp"] = "other-app"
	_, _, err = AuthenticateModelOAuth(ctx, config, signed(claims, "second", secondPrivate), ModelOAuthRequestScope)
	require.NoError(t, err, "a logout for app must not revoke other-app")
	claims["azp"], claims["sid"] = "app", "another-session"
	_, _, err = AuthenticateModelOAuth(ctx, config, signed(claims, "second", secondPrivate), ModelOAuthRequestScope)
	require.NoError(t, err, "a session-specific logout must not revoke another session")

	// Without sid, only tokens issued by the cutoff are revoked for that client.
	delete(logoutClaims, "sid")
	logoutClaims["iat"], logoutClaims["jti"] = now.Add(-time.Second).Unix(), "event-2"
	subjectLogout := signLogout(logoutClaims, "logout+jwt", secondPrivate)
	require.NoError(t, LogoutModelOAuthSession(ctx, config, subjectLogout))
	require.NoError(t, LogoutModelOAuthSession(ctx, config, subjectLogout))
	_, _, err = AuthenticateModelOAuth(ctx, config, signed(claims, "second", secondPrivate), ModelOAuthRequestScope)
	require.NoError(t, err, "a retry cannot revoke a token issued after the logout")
	claims["iat"] = logoutClaims["iat"]
	_, _, err = AuthenticateModelOAuth(ctx, config, signed(claims, "second", secondPrivate), ModelOAuthRequestScope)
	require.ErrorIs(t, err, model.ErrTokenInvalid)
	common.RDB = nil
	require.ErrorIs(t, LogoutModelOAuthSession(ctx, config, logout), model.ErrModelOAuthRevocationUnavailable)
	_, _, err = AuthenticateModelOAuth(ctx, config, signed(claims, "second", secondPrivate), ModelOAuthRequestScope)
	require.ErrorIs(t, err, model.ErrModelOAuthRevocationUnavailable)
}

func modelOAuthTestECJWK(kid, alg, curve string, key *ecdsa.PublicKey) map[string]string {
	size := (key.Curve.Params().BitSize + 7) / 8
	return map[string]string{
		"kid": kid, "kty": "EC", "use": "sig", "alg": alg, "crv": curve,
		"x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, size))),
		"y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, size))),
	}
}

func TestModelOAuthJWTSigningAlgorithms(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	rsaKey, err := rsa.GenerateKey(rand.Reader, 4096)
	require.NoError(t, err)
	es256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	es384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	es512, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	ec384 := modelOAuthTestECJWK("es384", "ES384", "P-384", &es384.PublicKey)
	noAlgEC := maps.Clone(ec384)
	noAlgEC["kid"] = "es384-inferred"
	delete(noAlgEC, "alg")
	wrongCurve := maps.Clone(ec384)
	wrongCurve["kid"], wrongCurve["crv"] = "wrong-curve", "P-256"
	shortX := maps.Clone(ec384)
	shortX["kid"], shortX["x"] = "short-x", encode(make([]byte, 47))
	offCurve := maps.Clone(ec384)
	offCurve["kid"], offCurve["x"], offCurve["y"] = "off-curve", encode(make([]byte, 48)), encode(make([]byte, 48))
	keys := []map[string]string{
		ec384, noAlgEC, wrongCurve, shortX, offCurve,
		modelOAuthTestECJWK("es256", "ES256", "P-256", &es256.PublicKey),
		modelOAuthTestECJWK("es512", "ES512", "P-521", &es512.PublicKey),
		{"kid": "eddsa", "kty": "OKP", "alg": "EdDSA", "crv": "Ed25519", "x": encode(edPublic)},
	}
	rsaJWK := map[string]string{
		"kty": "RSA", "use": "sig", "n": encode(rsaKey.N.Bytes()), "e": encode(big.NewInt(int64(rsaKey.E)).Bytes()),
	}
	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES384"} {
		key := maps.Clone(rsaJWK)
		key["kid"], key["alg"] = alg, alg
		keys = append(keys, key)
	}
	rsaJWK["kid"] = "rsa-inferred"
	keys = append(keys, rsaJWK)
	body, err := common.Marshal(map[string]any{"keys": keys})
	require.NoError(t, err)
	var requests atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write(body)
	}))
	t.Cleanup(upstream.Close)
	previousHTTP := modelOAuthMetadataClient
	modelOAuthMetadataClient = upstream.Client()
	t.Cleanup(func() { modelOAuthMetadataClient = previousHTTP })
	config := model.ModelOAuthSettings{Issuer: upstream.URL + "/realms/test", JWKSURL: upstream.URL + "/certs"}
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": config.Issuer, "sub": "subject-1", "azp": "app", "typ": "Bearer",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	}
	shortSalt := *jwt.SigningMethodPS256
	shortSalt.Options = &rsa.PSSOptions{SaltLength: 16}
	for _, test := range []struct {
		name, kid string
		method    jwt.SigningMethod
		private   any
		valid     bool
	}{
		{"ES384 with P-384", "es384", jwt.SigningMethodES384, es384, true},
		{"ES384 without JWK alg", "es384-inferred", jwt.SigningMethodES384, es384, true},
		{"ES512 with P-521", "es512", jwt.SigningMethodES512, es512, true},
		{"ES256 with P-256", "es256", jwt.SigningMethodES256, es256, true},
		{"EdDSA with Ed25519", "eddsa", jwt.SigningMethodEdDSA, edPrivate, true},
		{"RSA-4096 RS256 in the same JWKS", "RS256", jwt.SigningMethodRS256, rsaKey, true},
		{"RSA without JWK alg defaults to RS256", "rsa-inferred", jwt.SigningMethodRS256, rsaKey, true},
		{"RS384", "RS384", jwt.SigningMethodRS384, rsaKey, true},
		{"RS512", "RS512", jwt.SigningMethodRS512, rsaKey, true},
		{"PS256", "PS256", jwt.SigningMethodPS256, rsaKey, true},
		{"PS384", "PS384", jwt.SigningMethodPS384, rsaKey, true},
		{"PS512", "PS512", jwt.SigningMethodPS512, rsaKey, true},
		{"PSS salt does not match hash size", "PS256", &shortSalt, rsaKey, false},
		{"JWT alg conflicts with JWK alg", "RS256", jwt.SigningMethodRS384, rsaKey, false},
		{"JWT alg cannot override inferred RSA alg", "rsa-inferred", jwt.SigningMethodPS256, rsaKey, false},
		{"EC algorithm on RSA key", "ES384", jwt.SigningMethodES384, es384, false},
		{"JWK alg conflicts with curve", "wrong-curve", jwt.SigningMethodES384, es384, false},
		{"short coordinate", "short-x", jwt.SigningMethodES384, es384, false},
		{"point not on curve", "off-curve", jwt.SigningMethodES384, es384, false},
		{"none", "es384", jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, false},
		{"HS256", "RS256", jwt.SigningMethodHS256, []byte("test-only HMAC key"), false},
		{"HS384", "RS256", jwt.SigningMethodHS384, []byte("test-only HMAC key"), false},
		{"HS512", "RS256", jwt.SigningMethodHS512, []byte("test-only HMAC key"), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			token := jwt.NewWithClaims(test.method, claims)
			token.Header["kid"] = test.kid
			raw, err := token.SignedString(test.private)
			require.NoError(t, err)
			_, err = verifyModelOAuthJWT(context.Background(), config, raw)
			if test.valid {
				require.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, model.ErrTokenInvalid)
			}
		})
	}
	assert.EqualValues(t, 1, requests.Load(), "invalid tokens do not cause repeated JWKS fetches")
}
