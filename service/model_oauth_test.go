package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"maps"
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

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	secondPublic, secondPrivate, err := ed25519.GenerateKey(rand.Reader)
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
			keys := []map[string]string{{
				"kid": "first", "kty": "OKP", "use": "sig", "alg": "EdDSA", "crv": "Ed25519",
				"x": base64.RawURLEncoding.EncodeToString(public),
			}}
			if publishRotation.Load() {
				keys = append(keys, map[string]string{
					"kid": "second", "kty": "OKP", "use": "sig", "alg": "EdDSA", "crv": "Ed25519",
					"x": base64.RawURLEncoding.EncodeToString(secondPublic),
				})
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
	signed := func(claims jwt.MapClaims, kid string, private ed25519.PrivateKey) string {
		t.Helper()
		value := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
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
	modelOAuthKeys.mu.Lock()
	modelOAuthKeys.lastAttempt = now.Add(-time.Minute)
	modelOAuthKeys.mu.Unlock()
	rotated := signed(claims, "second", secondPrivate)
	_, verified, err := AuthenticateModelOAuth(ctx, config, rotated, ModelOAuthRequestScope)
	require.NoError(t, err)
	assert.EqualValues(t, 2, discoveryRequests.Load())

	const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"
	logoutClaims := jwt.MapClaims{
		"iss": issuer, "sub": "subject-1", "sid": "session-1", "aud": "app",
		"iat": now.Add(-time.Second).Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": "event-1",
		"events": map[string]any{logoutEvent: map[string]any{}},
	}
	signLogout := func(payload jwt.MapClaims, typ string, key ed25519.PrivateKey) string {
		t.Helper()
		token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, payload)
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
