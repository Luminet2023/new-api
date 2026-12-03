package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

const (
	ModelOAuthReadScope    = "model.read"
	ModelOAuthRequestScope = "model.request"
	modelOAuthClockSkew    = model.ModelOAuthClockSkewSeconds * time.Second
	modelOAuthLogoutEvent  = "http://schemas.openid.net/event/backchannel-logout"
	maxModelOAuthJWTSize   = 16384
)

var (
	ErrModelOAuthScope       = errors.New("insufficient OAuth scope")
	ErrModelOAuthUnavailable = errors.New("OAuth model authentication is unavailable")
)

type ModelOAuthClaims struct {
	jwt.RegisteredClaims
	ClientID     string `json:"azp"`
	Type         string `json:"typ"`
	SessionID    string `json:"sid"`
	Scope        string `json:"scope"`
	Confirmation any    `json:"cnf"`
}

type oauthModelCredential struct {
	claims  *ModelOAuthClaims
	token   *model.Token
	jwksURL string
}

const modelOAuthContext = "model_oauth.credential"

func SetModelOAuthCredential(c *gin.Context, claims *ModelOAuthClaims, token *model.Token, jwksURL string) {
	c.Set(modelOAuthContext, oauthModelCredential{claims: claims, token: token, jwksURL: jwksURL})
}

func ModelOAuthContextToken(c *gin.Context) (*model.Token, bool) {
	credential, ok := c.Get(modelOAuthContext)
	if !ok {
		return nil, false
	}
	return credential.(oauthModelCredential).token, true
}

func RecheckModelOAuthOperation(c *gin.Context) error {
	value, ok := c.Get(modelOAuthContext)
	if !ok {
		return nil
	}
	credential := value.(oauthModelCredential)
	ctx := c.Request.Context()
	config, err := model.GetModelOAuthConfig(ctx)
	if err != nil {
		return ErrModelOAuthUnavailable
	}
	if credential.jwksURL != config.JWKSURL {
		return model.ErrTokenInvalid
	}
	token, err := authorizeModelOAuthClaims(ctx, config, credential.claims, ModelOAuthRequestScope)
	if err != nil {
		return err
	}
	if token.Id != credential.token.Id {
		return model.ErrTokenInvalid
	}
	// Realtime keeps the initial routing and restriction snapshot. Reconnect to
	// apply any policy changes instead of continuing on a now-ineligible channel.
	if token.ModelLimitsEnabled != credential.token.ModelLimitsEnabled ||
		token.ModelLimits != credential.token.ModelLimits ||
		token.Group != credential.token.Group ||
		token.OAuthAccountGroup != credential.token.OAuthAccountGroup ||
		token.UnlimitedQuota != credential.token.UnlimitedQuota ||
		token.AutoGroups != credential.token.AutoGroups ||
		token.CrossGroupRetry != credential.token.CrossGroupRetry ||
		!slices.Equal(token.GetIpLimits(), credential.token.GetIpLimits()) {
		return model.ErrTokenInvalid
	}
	return nil
}

func AuthenticateModelOAuth(ctx context.Context, config model.ModelOAuthSettings, raw, scope string) (*model.Token, *ModelOAuthClaims, error) {
	claims, err := verifyModelOAuthJWT(ctx, config, raw)
	if err != nil {
		return nil, nil, err
	}
	token, err := authorizeModelOAuthClaims(ctx, config, claims, scope)
	return token, claims, err
}

func authorizeModelOAuthClaims(ctx context.Context, config model.ModelOAuthSettings, claims *ModelOAuthClaims, scope string) (*model.Token, error) {
	now := time.Now()
	if !config.Enabled || claims.Issuer != config.Issuer || claims.SessionID == "" ||
		!claims.ExpiresAt.After(now) ||
		claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time) > time.Duration(config.RevocationTTLSeconds)*time.Second-modelOAuthClockSkew ||
		!slices.Contains(claims.Audience, config.Audience) || !slices.Contains(config.ApprovedClientIDs, claims.ClientID) {
		return nil, model.ErrTokenInvalid
	}
	if err := model.CheckModelOAuthRevocation(ctx, claims.Issuer, claims.ClientID, claims.Subject, claims.SessionID, claims.IssuedAt.Unix()); err != nil {
		return nil, err
	}
	token, err := model.GetModelOAuthToken(ctx, claims.Issuer, claims.Subject, claims.IssuedAt.Unix())
	if err != nil {
		return nil, err
	}
	if scope == "" || !slices.Contains(strings.Split(claims.Scope, " "), scope) {
		return nil, ErrModelOAuthScope
	}
	if token.Status != common.TokenStatusEnabled || scope == ModelOAuthRequestScope && !token.UnlimitedQuota && token.RemainQuota <= 0 {
		return nil, model.ErrTokenInvalid
	}
	return token, nil
}

// VerifyModelOAuthBinding accepts only the access token received by the site's
// existing OAuth callback, for that web client's azp and userinfo subject. Its
// token need not have the separate audience or scopes used by model clients.
func VerifyModelOAuthBinding(ctx context.Context, raw, subject, clientID string, providerID int) (model.ModelOAuthIdentity, error) {
	if !model.ModelOAuthConfigured() || strings.Count(raw, ".") != 2 || len(raw) > maxModelOAuthJWTSize {
		return model.ModelOAuthIdentity{}, nil
	}
	config, err := model.GetModelOAuthConfig(ctx)
	if err != nil || config.Issuer == "" {
		return model.ModelOAuthIdentity{}, err
	}
	var candidate ModelOAuthClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &candidate); err != nil || candidate.Issuer != config.Issuer {
		return model.ModelOAuthIdentity{}, nil
	}
	claims, err := verifyModelOAuthJWT(ctx, config, raw)
	if err != nil {
		return model.ModelOAuthIdentity{}, err
	}
	if claims.Subject != subject || claims.ClientID != clientID {
		return model.ModelOAuthIdentity{}, model.ErrTokenInvalid
	}
	return model.ModelOAuthIdentity{Issuer: claims.Issuer, Subject: subject, ProviderID: providerID}, nil
}

// Each JWK is pinned to one algorithm. When alg is omitted, infer that
// algorithm only from the key type and curve, never from the JWT header.
var modelOAuthAlgorithms = map[string]struct {
	kty, crv string
	curve    elliptic.Curve
	infer    bool
}{
	"RS256": {"RSA", "", nil, true},
	"RS384": {"RSA", "", nil, false},
	"RS512": {"RSA", "", nil, false},
	"PS256": {"RSA", "", nil, false},
	"PS384": {"RSA", "", nil, false},
	"PS512": {"RSA", "", nil, false},
	"ES256": {"EC", "P-256", elliptic.P256(), true},
	"ES384": {"EC", "P-384", elliptic.P384(), true},
	"ES512": {"EC", "P-521", elliptic.P521(), true},
	"EdDSA": {"OKP", "Ed25519", nil, true},
}

var modelOAuthJWTParser = jwt.NewParser(
	jwt.WithValidMethods(slices.Collect(maps.Keys(modelOAuthAlgorithms))),
	jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(modelOAuthClockSkew),
	jwt.WithStrictDecoding(),
)

func verifyModelOAuthJWT(ctx context.Context, config model.ModelOAuthSettings, raw string) (*ModelOAuthClaims, error) {
	if len(raw) > maxModelOAuthJWTSize {
		return nil, model.ErrTokenInvalid
	}
	var claims ModelOAuthClaims
	err := parseModelOAuthJWT(ctx, config, raw, &claims, "JWT", "at+jwt")
	if errors.Is(err, ErrModelOAuthUnavailable) {
		return nil, err
	}
	if err != nil || claims.Type != "Bearer" || claims.Confirmation != nil || claims.Issuer != config.Issuer ||
		!ValidModelOAuthID(claims.Subject) || !ValidModelOAuthID(claims.ClientID) ||
		claims.SessionID != "" && !ValidModelOAuthID(claims.SessionID) ||
		claims.IssuedAt == nil || claims.IssuedAt.Unix() <= 0 || !claims.IssuedAt.Before(claims.ExpiresAt.Time) || !claims.ExpiresAt.After(time.Now()) {
		return nil, model.ErrTokenInvalid
	}
	return &claims, nil
}

type modelOAuthLogoutClaims struct {
	jwt.RegisteredClaims
	SessionID string                       `json:"sid"`
	Events    map[string]common.RawMessage `json:"events"`
	Nonce     common.RawMessage            `json:"nonce"`
}

// LogoutModelOAuthSession accepts the IdP's Logout Token for one approved
// OAuth client, using that client's ID as audience instead of the API audience.
func LogoutModelOAuthSession(ctx context.Context, config model.ModelOAuthSettings, raw string) error {
	if len(raw) > maxModelOAuthJWTSize {
		return model.ErrTokenInvalid
	}
	var claims modelOAuthLogoutClaims
	err := parseModelOAuthJWT(ctx, config, raw, &claims, "logout+jwt")
	if errors.Is(err, ErrModelOAuthUnavailable) {
		return err
	}
	if err != nil || claims.Issuer != config.Issuer ||
		len(claims.Audience) != 1 || !slices.Contains(config.ApprovedClientIDs, claims.Audience[0]) ||
		claims.IssuedAt == nil || claims.IssuedAt.Unix() <= 0 || !claims.IssuedAt.Before(claims.ExpiresAt.Time) ||
		!claims.ExpiresAt.After(time.Now()) || claims.ID == "" ||
		claims.Nonce != nil || common.GetJsonType(claims.Events[modelOAuthLogoutEvent]) != "object" {
		return model.ErrTokenInvalid
	}
	kind, target := "sid", claims.SessionID
	if target == "" {
		kind, target = "sub", claims.Subject
	}
	if !ValidModelOAuthID(target) {
		return model.ErrTokenInvalid
	}
	// The signed issuance time fixes the cutoff and expiry, so retries cannot
	// extend revocation or invalidate a newer session.
	return model.RevokeModelOAuthClientSession(ctx, claims.Issuer, claims.Audience[0], kind, target,
		claims.IssuedAt.Unix(), config.RevocationTTLSeconds)
}

type modelOAuthJWTRejection struct {
	message    string
	lastLogged atomic.Int64
}

func (reason *modelOAuthJWTRejection) Error() string { return reason.message }

func (reason *modelOAuthJWTRejection) log() {
	// Invalid tokens are untrusted input. Rate-limit each fixed diagnostic
	// and never log the token or values from its headers or claims.
	now, last := time.Now().Unix(), reason.lastLogged.Load()
	if now-last >= 30 && reason.lastLogged.CompareAndSwap(last, now) {
		common.SysError(common.LogText("Model OAuth JWT rejected: %s", reason.message))
	}
}

var (
	errModelOAuthAlgorithm    = &modelOAuthJWTRejection{message: "unsupported signing algorithm"}
	errModelOAuthUnknownKID   = &modelOAuthJWTRejection{message: "kid not found in JWKS"}
	errModelOAuthKeyAlgorithm = &modelOAuthJWTRejection{message: "algorithm does not match signing key"}
)

func parseModelOAuthJWT(ctx context.Context, config model.ModelOAuthSettings, raw string, claims jwt.Claims, tokenTypes ...string) error {
	token, err := modelOAuthJWTParser.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		typ, _ := token.Header["typ"].(string)
		if kid == "" || len(kid) > 256 || !slices.Contains(tokenTypes, typ) ||
			token.Header["crit"] != nil || token.Header["jku"] != nil ||
			token.Header["x5u"] != nil || token.Header["jwk"] != nil || token.Header["b64"] != nil {
			return nil, model.ErrTokenInvalid
		}
		key, err := modelOAuthKeys.key(ctx, config, kid, token.Method.Alg())
		if err != nil {
			return nil, err
		}
		if method, ok := token.Method.(*jwt.SigningMethodRSAPSS); ok {
			// RFC 7518 §3.5 requires a hash-sized salt. Disable the library's
			// legacy auto-salt verification for this token without mutating the shared method.
			strict := *method
			strict.VerifyOptions = nil
			token.Method = &strict
		}
		return key, nil
	})
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrModelOAuthUnavailable) {
		return ErrModelOAuthUnavailable
	}
	var reason *modelOAuthJWTRejection
	if errors.As(err, &reason) {
		reason.log()
	} else if token != nil {
		alg, _ := token.Header["alg"].(string)
		if _, supported := modelOAuthAlgorithms[alg]; alg != "" && !supported {
			errModelOAuthAlgorithm.log()
		}
	}
	return err
}

func ValidModelOAuthID(id string) bool {
	return id != "" && len(id) <= 256 && !strings.ContainsFunc(id, func(r rune) bool {
		return r <= ' ' || r == 127 || r == '/'
	})
}

func ValidateModelOAuthSettings(settings model.ModelOAuthSettings) error {
	if settings.Issuer != "" {
		if err := validateModelOAuthRealmIssuer(settings.Issuer); err != nil {
			return err
		}
	}
	if settings.JWKSURL != "" {
		if _, err := modelOAuthHTTPSURL(settings.JWKSURL); err != nil {
			return err
		}
	}
	if len(settings.Audience) > 256 || strings.ContainsAny(settings.Audience, " \t\r\n") {
		return common.NewMessage("Invalid OAuth audience")
	}
	if len(settings.ApprovedClientIDs) > 100 {
		return common.NewMessage("Too many approved OAuth clients")
	}
	clients := make(map[string]bool, len(settings.ApprovedClientIDs))
	for _, id := range settings.ApprovedClientIDs {
		if !ValidModelOAuthID(id) || clients[id] {
			return common.NewMessage("Invalid or duplicate OAuth client ID")
		}
		clients[id] = true
	}
	if settings.RevocationTTLSeconds < 60 || settings.RevocationTTLSeconds > 86430 {
		return common.NewMessage("OAuth revocation TTL must be between 60 and 86430 seconds")
	}
	if settings.Enabled && (settings.Issuer == "" || settings.Audience == "" || len(settings.ApprovedClientIDs) == 0) {
		return common.NewMessage("Configure the issuer, audience and approved clients before enabling OAuth model access")
	}
	return nil
}

func ValidateModelOAuthRuntime(ctx context.Context, config model.ModelOAuthSettings) error {
	if !common.RedisEnabled || common.RDB == nil || common.RDB.Ping(ctx).Err() != nil {
		return common.NewMessage("Shared Redis is required for OAuth model access")
	}
	if _, err := loadModelOAuthKeys(ctx, config); err != nil {
		return common.NewMessage("Could not load OAuth signing keys")
	}
	return nil
}

func validateModelOAuthRealmIssuer(issuer string) error {
	parsed, err := modelOAuthHTTPSURL(issuer)
	if err != nil {
		return err
	}
	parts := strings.Split(parsed.Path, "/")
	if len(parts) < 3 || parts[len(parts)-2] != "realms" || !ValidModelOAuthID(parts[len(parts)-1]) ||
		strings.HasSuffix(issuer, "/") || parsed.RawPath != "" {
		return common.NewMessage("Enter a Keycloak realm issuer URL")
	}
	return nil
}

func modelOAuthHTTPSURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || len(raw) > 512 || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.ForceQuery {
		return nil, common.NewMessage("Enter an HTTPS URL without credentials, a query or a fragment")
	}
	return parsed, nil
}

type modelOAuthSigningKey struct {
	alg string
	key any
}

type modelOAuthKeyCache struct {
	mu          sync.Mutex
	issuer      string
	configured  string
	keys        map[string]modelOAuthSigningKey
	lastAttempt time.Time
	validUntil  time.Time
}

var modelOAuthKeys modelOAuthKeyCache

func (cache *modelOAuthKeyCache) key(ctx context.Context, config model.ModelOAuthSettings, kid, alg string) (any, error) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	now := time.Now()
	if cache.issuer != config.Issuer || cache.configured != config.JWKSURL {
		cache.issuer, cache.configured = config.Issuer, config.JWKSURL
		cache.keys, cache.lastAttempt, cache.validUntil = nil, time.Time{}, time.Time{}
	}
	stored, found := cache.keys[kid]
	fresh := now.Before(cache.validUntil)
	if !fresh || !found {
		if now.Sub(cache.lastAttempt) >= 30*time.Second {
			cache.lastAttempt = now
			keys, err := loadModelOAuthKeys(ctx, config)
			if err != nil {
				return nil, ErrModelOAuthUnavailable
			}
			cache.keys, cache.validUntil = keys, now.Add(5*time.Minute)
			stored, found = keys[kid]
		} else if !fresh {
			return nil, ErrModelOAuthUnavailable
		}
	}
	if !found {
		return nil, errModelOAuthUnknownKID
	}
	if stored.alg != alg {
		return nil, errModelOAuthKeyAlgorithm
	}
	return stored.key, nil
}

var modelOAuthMetadataClient = func() *http.Client {
	client := newProtectedFetchHTTPClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Timeout = 4 * time.Second
	return client
}()

func readModelOAuthMetadata(ctx context.Context, address string, target any) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	res, err := modelOAuthMetadataClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected OAuth metadata status %d", res.StatusCode)
	}
	const maxSize = 512 << 10
	body, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if err != nil {
		return err
	}
	if len(body) > maxSize {
		return errors.New("OAuth metadata is too large")
	}
	return common.Unmarshal(body, target)
}

func loadModelOAuthKeys(ctx context.Context, config model.ModelOAuthSettings) (map[string]modelOAuthSigningKey, error) {
	issuer, err := modelOAuthHTTPSURL(config.Issuer)
	if err != nil {
		return nil, err
	}
	address := config.JWKSURL
	if address == "" {
		var discovery struct {
			Issuer string `json:"issuer"`
			JWKS   string `json:"jwks_uri"`
		}
		if err = readModelOAuthMetadata(ctx, config.Issuer+"/.well-known/openid-configuration", &discovery); err != nil {
			return nil, err
		}
		if discovery.Issuer != config.Issuer {
			return nil, errors.New("OAuth discovery issuer mismatch")
		}
		discovered, err := modelOAuthHTTPSURL(discovery.JWKS)
		if err != nil || !strings.EqualFold(discovered.Host, issuer.Host) {
			return nil, errors.New("OAuth discovery signing keys are outside the issuer origin")
		}
		address = discovery.JWKS
	}
	if _, err = modelOAuthHTTPSURL(address); err != nil {
		return nil, err
	}
	var jwks struct {
		Keys []struct {
			KID, Kty, Use, N, E, Crv, X, Y string
			Alg                            common.RawMessage `json:"alg"`
		} `json:"keys"`
	}
	if err = readModelOAuthMetadata(ctx, address, &jwks); err != nil {
		return nil, err
	}
	keys := make(map[string]modelOAuthSigningKey, len(jwks.Keys))
	decode := base64.RawURLEncoding.Strict().DecodeString
	for _, jwk := range jwks.Keys {
		if jwk.KID == "" || jwk.Use != "" && jwk.Use != "sig" {
			continue
		}
		var alg string
		if len(jwk.Alg) == 0 {
			for name, rule := range modelOAuthAlgorithms {
				if rule.infer && rule.kty == jwk.Kty && rule.crv == jwk.Crv {
					alg = name
					break
				}
			}
		} else if err := common.Unmarshal(jwk.Alg, &alg); err != nil {
			continue
		}
		rule, supported := modelOAuthAlgorithms[alg]
		if !supported || rule.kty != jwk.Kty || rule.crv != jwk.Crv {
			continue
		}
		var public any
		switch rule.kty {
		case "RSA":
			n, nErr := decode(jwk.N)
			e, eErr := decode(jwk.E)
			if nErr != nil || eErr != nil || len(n) > 1024 || len(e) > 4 {
				continue
			}
			modulus, exponent := new(big.Int).SetBytes(n), new(big.Int).SetBytes(e).Int64()
			if modulus.BitLen() < 2048 || exponent < 3 || exponent > 2147483647 || exponent%2 == 0 {
				continue
			}
			public = &rsa.PublicKey{N: modulus, E: int(exponent)}
		case "EC":
			x, xErr := decode(jwk.X)
			y, yErr := decode(jwk.Y)
			size := (rule.curve.Params().BitSize + 7) / 8
			if xErr != nil || yErr != nil || len(x) != size || len(y) != size {
				continue
			}
			point := &ecdsa.PublicKey{Curve: rule.curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
			if !point.Curve.IsOnCurve(point.X, point.Y) {
				continue
			}
			public = point
		case "OKP":
			x, err := decode(jwk.X)
			if err != nil || len(x) != ed25519.PublicKeySize {
				continue
			}
			public = ed25519.PublicKey(x)
		}
		if _, duplicate := keys[jwk.KID]; duplicate {
			return nil, errors.New("duplicate OAuth signing key ID")
		}
		keys[jwk.KID] = modelOAuthSigningKey{alg: alg, key: public}
	}
	if len(keys) == 0 {
		return nil, errors.New("OAuth issuer did not provide a supported signing key")
	}
	return keys, nil
}
