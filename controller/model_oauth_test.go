package controller

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/go-redis/redis/v8"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func TestModelOAuthSystemKeyManagementAndReadIsolation(t *testing.T) {
	db := setupTokenControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.User{}, &model.ModelOAuthBinding{}, &model.UserOAuthBinding{}))
	user := model.User{Username: "oidc-key", OidcId: "one", Password: "fixture", Status: common.UserStatusEnabled}
	require.NoError(t, db.Create(&user).Error)
	require.NoError(t, db.Transaction(func(tx *gorm.DB) error {
		return model.ConfirmModelOAuthBindingWithTx(tx, user.Id, model.ModelOAuthIdentity{Issuer: "https://issuer.example/realms/test", Subject: "one"})
	}))
	var oauthToken model.Token
	require.NoError(t, db.Where("oauth_owner_id = ?", user.Id).First(&oauthToken).Error)
	ordinary := model.Token{UserId: user.Id, Name: "Regular", Key: "ordinary-fixture", UnlimitedQuota: true}
	require.NoError(t, db.Create(&ordinary).Error)

	for _, test := range []struct {
		name, method, path string
		handler            gin.HandlerFunc
		body               any
	}{
		{"rename", http.MethodPut, "/api/token/", UpdateToken, gin.H{"id": oauthToken.Id, "name": "Changed"}},
		{"empty name", http.MethodPut, "/api/token/", UpdateToken, gin.H{"id": oauthToken.Id, "name": ""}},
		{"expiry", http.MethodPut, "/api/token/", UpdateToken, gin.H{"id": oauthToken.Id, "expired_time": 2000000000}},
		{"disable", http.MethodPut, "/api/token/?status_only=true", UpdateToken, gin.H{"id": oauthToken.Id, "status": common.TokenStatusDisabled}},
		{"credential change", http.MethodPut, "/api/token/", UpdateToken, gin.H{"id": oauthToken.Id, "key": "not-an-oauth-credential"}},
		{"single key", http.MethodPost, "/api/token/1/key", GetTokenKey, nil},
		{"single deletion", http.MethodDelete, "/api/token/1", DeleteToken, nil},
		{"batch export", http.MethodPost, "/api/token/batch/keys", GetTokenKeysBatch, gin.H{"ids": []int{ordinary.Id, oauthToken.Id}}},
		{"batch deletion", http.MethodPost, "/api/token/batch", DeleteTokenBatch, gin.H{"ids": []int{ordinary.Id, oauthToken.Id}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, out := newAuthenticatedContext(t, test.method, test.path, test.body, user.Id)
			ctx.Params = gin.Params{{Key: "id", Value: stringInt(oauthToken.Id)}}
			test.handler(ctx)
			assert.Equal(t, http.StatusForbidden, out.Code)
			assert.NotContains(t, out.Body.String(), ordinary.Key)
		})
	}
	_, err := model.GetTokenByIds(ordinary.Id, user.Id)
	require.NoError(t, err)

	ctx, response := newAuthenticatedContext(t, http.MethodPut, "/api/token/", gin.H{
		"id": oauthToken.Id, "remain_quota": 32, "model_limits_enabled": true, "model_limits": "allowed",
	}, user.Id)
	UpdateToken(ctx)
	require.True(t, decodeAPIResponse(t, response).Success)
	require.NoError(t, db.First(&oauthToken, oauthToken.Id).Error)
	assert.Equal(t, "OAuth", oauthToken.Name)
	assert.EqualValues(t, -1, oauthToken.ExpiredTime)
	assert.Equal(t, "allowed", oauthToken.ModelLimits)
	assert.Equal(t, 32, oauthToken.RemainQuota)
	assert.True(t, oauthToken.ModelLimitsEnabled)

	ctx, response = newAuthenticatedContext(t, http.MethodGet, "/api/usage/token/", nil, user.Id)
	service.SetModelOAuthCredential(ctx, &service.ModelOAuthClaims{}, &oauthToken, "")
	GetTokenUsage(ctx)
	assert.Equal(t, http.StatusOK, response.Code)
	assert.Contains(t, response.Body.String(), `"total_available":32`)

	logdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := logdb.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	model.LOG_DB = logdb
	require.NoError(t, logdb.AutoMigrate(&model.Log{}))
	require.NoError(t, logdb.Create(&model.Log{TokenId: oauthToken.Id, ModelName: "oauth-logged-model"}).Error)
	require.NoError(t, logdb.Create(&model.Log{TokenId: ordinary.Id, ModelName: "ordinary-logged-model"}).Error)
	ctx, response = newAuthenticatedContext(t, http.MethodGet, "/api/log/token", nil, user.Id)
	ctx.Set("token_id", oauthToken.Id)
	GetLogByKey(ctx)
	assert.Contains(t, response.Body.String(), "oauth-logged-model")
	assert.NotContains(t, response.Body.String(), "ordinary-logged-model")
}

func TestModelOAuthSettingsVerification(t *testing.T) {
	user, identity := setupSecurityEnrollmentTest(t)
	require.NoError(t, model.DB.Model(user).Update("role", common.RoleRootUser).Error)
	require.NoError(t, model.PublishUserAuthCache(user.Id))
	previousOptions := common.OptionMap
	common.OptionMap = make(map[string]string)
	t.Cleanup(func() { common.OptionMap = previousOptions })

	for _, test := range []struct{ name, context, code, message string }{
		{"malformed context", `{"settings":null}`, "SECURITY_CONTEXT_INVALID", "The action details are invalid."},
		{"missing issuer and approved clients", `{"settings":{"enabled":true,"audience":"new-api","revocation_ttl_seconds":330}}`, "MODEL_OAUTH_SETTINGS_INVALID", "Configure the issuer, audience and approved clients before enabling OAuth model access"},
		{"invalid issuer", `{"settings":{"issuer":"https://issuer.example","revocation_ttl_seconds":330}}`, "MODEL_OAUTH_SETTINGS_INVALID", "Enter a Keycloak realm issuer URL"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := `{"method":"password","scope":"admin.model_oauth.update","context":` + test.context + `}`
			response := securityEnrollmentRequest(http.MethodPost, "/api/verify", body, "", identity, UniversalVerify)
			assert.Equal(t, http.StatusBadRequest, response.Code)
			var result securityEnrollmentResponse
			require.NoError(t, common.Unmarshal(response.Body.Bytes(), &result))
			assert.False(t, result.Success)
			assert.Equal(t, test.code, result.Code)
			assert.Equal(t, test.message, result.Message)
			assert.Equal(t, test.message, result.MessageKey)
			assert.Empty(t, result.Data)
		})
	}

	const settings = `{"enabled":false,"issuer":"https://issuer.example/realms/test","audience":"new-api","jwks_url":"","approved_client_ids":[],"revocation_ttl_seconds":330}`
	request := `{"method":"password","password":"enrollment-password","scope":"admin.model_oauth.update","context":{"settings":` + settings + `}}`
	response := securityEnrollmentRequest(http.MethodPost, "/api/verify", request, "", identity, UniversalVerify)
	var result securityEnrollmentResponse
	require.NoError(t, common.Unmarshal(response.Body.Bytes(), &result))
	require.True(t, result.Success, result.Code)
	var proof service.SecurityProof
	require.NoError(t, common.Unmarshal(result.Data, &proof))
	require.NotEmpty(t, proof.ProofToken)

	const path = "/api/option/model_oauth"
	changed := `{"issuer":"https://issuer.example/realms/other","audience":"new-api","revocation_ttl_seconds":330}`
	response = securityEnrollmentRequest(http.MethodPatch, path, changed, proof.ProofToken, identity, UpdateModelOAuthSettings)
	assert.Equal(t, http.StatusForbidden, response.Code)
	assert.Contains(t, response.Body.String(), `"code":"SECURITY_PROOF_CONTEXT_MISMATCH"`)

	response = securityEnrollmentRequest(http.MethodPatch, path, settings, proof.ProofToken, identity, UpdateModelOAuthSettings)
	assert.Equal(t, http.StatusOK, response.Code)
	require.True(t, decodeAPIResponse(t, response).Success)

	response = securityEnrollmentRequest(http.MethodPatch, path, settings, proof.ProofToken, identity, UpdateModelOAuthSettings)
	assert.Equal(t, http.StatusForbidden, response.Code)
	assert.Contains(t, response.Body.String(), `"code":"SECURITY_PROOF_CONSUMED"`)
}

func TestModelOAuthWebhookRevokesOnlyTheSignedEventTarget(t *testing.T) {
	db := setupTokenControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.Option{}))
	issuer := "https://issuer.example/realms/test"
	secret := bytes.Repeat([]byte{42}, 32)
	config := model.ModelOAuthConfig{ModelOAuthSettings: model.ModelOAuthSettings{
		Enabled: true, Issuer: issuer, RevocationTTLSeconds: 330,
	}, WebhookSecret: string(secret)}
	data, err := common.Marshal(config)
	require.NoError(t, err)
	require.NoError(t, db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&model.Option{Key: model.ModelOAuthOptionKey, Value: string(data)}).Error)

	addr := os.Getenv("TEST_MODEL_OAUTH_REDIS")
	if addr == "" {
		addr = miniredis.RunT(t).Addr()
	}
	client := redis.NewClient(&redis.Options{Addr: addr})
	previousRedis, previousClient := common.RedisEnabled, common.RDB
	common.RedisEnabled, common.RDB = true, client
	t.Cleanup(func() {
		common.RedisEnabled, common.RDB = previousRedis, previousClient
		_ = client.Close()
	})
	ctx := context.Background()
	require.NoError(t, client.Ping(ctx).Err())
	// Isolate the test from repeat runs against a shared test instance.
	id, err := common.GenerateRandomCharsKey(12)
	require.NoError(t, err)
	const actor = "admin-actor"
	now := time.Now()
	router := gin.New()
	router.POST("/api/oauth/model/webhook", ModelOAuthWebhook)
	post := func(event gin.H, validSignature bool) int {
		t.Helper()
		event["time"], event["realmName"] = now.UnixMilli(), "test"
		body, err := common.Marshal(event)
		require.NoError(t, err)
		mac := hmac.New(sha256.New, secret)
		mac.Write(body)
		signature := hex.EncodeToString(mac.Sum(nil))
		if !validSignature {
			body = append(body, '\n')
		}
		req := httptest.NewRequest(http.MethodPost, "/api/oauth/model/webhook", bytes.NewReader(body))
		req.Header.Set("X-Keycloak-Signature", signature)
		out := httptest.NewRecorder()
		router.ServeHTTP(out, req)
		return out.Code
	}
	logout := gin.H{"type": "access.LOGOUT", "authDetails": gin.H{"userId": "person", "sessionId": id}}
	assert.Equal(t, http.StatusUnauthorized, post(logout, false))
	require.NoError(t, model.CheckModelOAuthRevocation(ctx, issuer, "person", id, now.Unix()))
	assert.Equal(t, http.StatusNoContent, post(logout, true))
	assert.Equal(t, http.StatusNoContent, post(logout, true))
	require.ErrorIs(t, model.CheckModelOAuthRevocation(ctx, issuer, "person", id, now.Unix()), model.ErrTokenInvalid)
	require.NoError(t, model.CheckModelOAuthRevocation(ctx, issuer, "person", id+"-other", now.Unix()))

	update := gin.H{
		"type": "admin.USER-UPDATE", "resourcePath": "users/" + id,
		"authDetails": gin.H{"userId": actor}, "representation": `{"enabled":true}`,
	}
	assert.Equal(t, http.StatusNoContent, post(update, true))
	require.NoError(t, model.CheckModelOAuthRevocation(ctx, issuer, id, "session", now.Unix()))
	update["representation"] = `{"enabled":false}`
	assert.Equal(t, http.StatusNoContent, post(update, true))
	require.ErrorIs(t, model.CheckModelOAuthRevocation(ctx, issuer, id, "session", now.Unix()), model.ErrTokenInvalid)
	require.NoError(t, model.CheckModelOAuthRevocation(ctx, issuer, actor, "session", now.Unix()))
	require.NoError(t, model.CheckModelOAuthRevocation(ctx, issuer, id, "session", now.Unix()+1))
}
