package controller

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
)

type modelOAuthSettingsResponse struct {
	model.ModelOAuthSettings
	WebhookSecretConfigured bool `json:"webhook_secret_configured"`
}

func modelOAuthSettingsView(config model.ModelOAuthConfig) modelOAuthSettingsResponse {
	settings := config.ModelOAuthSettings
	if settings.ApprovedClientIDs == nil {
		settings.ApprovedClientIDs = []string{}
	}
	return modelOAuthSettingsResponse{settings, config.WebhookSecret != ""}
}

func GetModelOAuthSettings(c *gin.Context) {
	config, err := model.GetModelOAuthConfig(c.Request.Context())
	if err != nil {
		common.ApiErrorStatus(c, http.StatusServiceUnavailable, common.NewMessage("OAuth model access configuration is unavailable"))
		return
	}
	common.ApiSuccess(c, modelOAuthSettingsView(config))
}

func UpdateModelOAuthSettings(c *gin.Context) {
	identity, ok := middleware.GetSessionAuthIdentity(c)
	if !ok {
		writeAccountStatusError(c, http.StatusUnauthorized, "The current sign-in method does not support security verification")
		return
	}
	var request struct {
		model.ModelOAuthSettings
		WebhookSecret *string `json:"webhook_secret"`
	}
	if err := common.DecodeJson(c.Request.Body, &request); err != nil {
		common.ApiErrorT(c, "Invalid parameters")
		return
	}
	settings := request.ModelOAuthSettings
	if err := service.ValidateModelOAuthSettings(settings); err != nil {
		common.ApiError(c, err)
		return
	}
	proofContext := service.ModelOAuthUpdateContext{Settings: settings}
	if request.WebhookSecret != nil {
		secret := *request.WebhookSecret
		if len(secret) < 32 || len(secret) > 512 || strings.TrimSpace(secret) != secret {
			common.ApiErrorT(c, "The webhook secret must be 32 to 512 bytes with no surrounding whitespace")
			return
		}
		hash := sha256.Sum256([]byte(secret))
		proofContext.WebhookSecretSHA256 = hex.EncodeToString(hash[:])
	}
	if requireAdminUserProof(c, service.VerificationScopeModelOAuthUpdate, proofContext) == nil {
		return
	}

	ctx := c.Request.Context()
	config, err := model.GetModelOAuthConfig(ctx)
	if err != nil {
		common.ApiErrorStatus(c, http.StatusServiceUnavailable, common.NewMessage("OAuth model access configuration is unavailable"))
		return
	}
	config.ModelOAuthSettings = settings
	if request.WebhookSecret != nil {
		config.WebhookSecret = *request.WebhookSecret
	}
	if config.Enabled {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := service.ValidateModelOAuthRuntime(ctx, config); err != nil {
			common.ApiError(c, err)
			return
		}
	}
	if err = model.SaveModelOAuthConfig(ctx, config); err != nil {
		common.SysError("could not save OAuth model access settings")
		common.ApiErrorStatus(c, http.StatusServiceUnavailable, common.NewMessage("OAuth model access configuration is unavailable"))
		return
	}
	recordUserSecurityAudit(c, identity.UserID, "admin.model_oauth.update", map[string]any{
		"enabled": settings.Enabled, "webhook_secret_rotated": request.WebhookSecret != nil,
	})
	common.ApiSuccess(c, modelOAuthSettingsView(config))
}

type modelOAuthWebhookEvent struct {
	Type  string `json:"type"`
	Error string `json:"error"`
	Time  int64  `json:"time"`
	Realm string `json:"realmName"`
	Auth  struct {
		UserID    string `json:"userId"`
		SessionID string `json:"sessionId"`
	} `json:"authDetails"`
	ResourcePath   string `json:"resourcePath"`
	Representation string `json:"representation"`
}

func (e modelOAuthWebhookEvent) revocationTarget() (string, string) {
	if e.Error != "" {
		return "", ""
	}
	parts := strings.Split(e.ResourcePath, "/")
	switch e.Type {
	case "access.LOGOUT", "access.REVOKE_GRANT", "access.USER_SESSION_DELETED":
		if service.ValidModelOAuthID(e.Auth.SessionID) {
			return "sid", e.Auth.SessionID
		}
		return "sub", e.Auth.UserID
	case "access.DELETE_ACCOUNT":
		return "sub", e.Auth.UserID
	case "admin.USER_SESSION-DELETE":
		if len(parts) == 2 && parts[0] == "sessions" {
			return "sid", parts[1]
		}
		if len(parts) >= 3 && parts[0] == "users" && parts[2] == "sessions" {
			if len(parts) == 4 && service.ValidModelOAuthID(parts[3]) {
				return "sid", parts[3]
			}
			if len(parts) == 3 {
				return "sub", parts[1]
			}
		}
	case "admin.USER-ACTION":
		if len(parts) == 3 && parts[0] == "users" && parts[2] == "logout" {
			return "sub", parts[1]
		}
	case "admin.USER-DELETE", "admin.USER-UPDATE":
		if len(parts) != 2 || parts[0] != "users" {
			return "", ""
		}
		if e.Type == "admin.USER-UPDATE" {
			var user struct {
				Enabled *bool `json:"enabled"`
			}
			if err := common.UnmarshalJsonStr(e.Representation, &user); err != nil || user.Enabled == nil || *user.Enabled {
				return "", ""
			}
		}
		return "sub", parts[1]
	}
	return "", ""
}

func ModelOAuthWebhook(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	config, err := model.GetModelOAuthConfig(ctx)
	if err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	if config.Issuer == "" || config.WebhookSecret == "" {
		c.Status(http.StatusNotFound)
		return
	}
	values := c.Request.Header.Values("X-Keycloak-Signature")
	if len(values) != 1 || len(values[0]) != sha256.Size*2 || values[0] != strings.ToLower(values[0]) {
		c.Status(http.StatusUnauthorized)
		return
	}
	signature, err := hex.DecodeString(values[0])
	if err != nil {
		c.Status(http.StatusUnauthorized)
		return
	}
	reader := http.MaxBytesReader(c.Writer, c.Request.Body, 256<<10)
	body, err := io.ReadAll(reader)
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			c.Status(http.StatusRequestEntityTooLarge)
		} else {
			c.Status(http.StatusBadRequest)
		}
		return
	}
	verifier := hmac.New(sha256.New, []byte(config.WebhookSecret))
	verifier.Write(body)
	if !hmac.Equal(verifier.Sum(nil), signature) {
		c.Status(http.StatusUnauthorized)
		return
	}

	var event modelOAuthWebhookEvent
	if err = common.Unmarshal(body, &event); err != nil {
		c.Status(http.StatusBadRequest)
		return
	}
	realm, err := service.ModelOAuthRealm(config.Issuer)
	if err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	if event.Realm != realm {
		c.Status(http.StatusUnauthorized)
		return
	}
	kind, target := event.revocationTarget()
	if kind == "" {
		c.Status(http.StatusNoContent)
		return
	}
	now := time.Now().Unix()
	if !service.ValidModelOAuthID(target) || event.Time <= 0 || event.Time/1000 > now+model.ModelOAuthClockSkewSeconds {
		c.Status(http.StatusBadRequest)
		return
	}
	if err := model.WriteModelOAuthRevocation(ctx, config.Issuer, kind, target, event.Time/1000, config.RevocationTTLSeconds); err != nil {
		common.SysError("could not persist OAuth webhook revocation")
		c.Status(http.StatusServiceUnavailable)
		return
	}
	c.Status(http.StatusNoContent)
}
