package controller

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
)

func modelOAuthSettingsView(settings model.ModelOAuthSettings) model.ModelOAuthSettings {
	if settings.ApprovedClientIDs == nil {
		settings.ApprovedClientIDs = []string{}
	}
	return settings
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
	var settings model.ModelOAuthSettings
	if err := common.DecodeJson(c.Request.Body, &settings); err != nil {
		common.ApiErrorT(c, "Invalid parameters")
		return
	}
	if err := service.ValidateModelOAuthSettings(settings); err != nil {
		common.ApiError(c, err)
		return
	}
	proofContext := service.ModelOAuthUpdateContext{Settings: settings}
	if requireAdminUserProof(c, service.VerificationScopeModelOAuthUpdate, proofContext) == nil {
		return
	}

	ctx := c.Request.Context()
	if settings.Enabled {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := service.ValidateModelOAuthRuntime(ctx, settings); err != nil {
			common.ApiError(c, err)
			return
		}
	}
	if err := model.SaveModelOAuthConfig(ctx, settings); err != nil {
		common.SysError("could not save OAuth model access settings")
		common.ApiErrorStatus(c, http.StatusServiceUnavailable, common.NewMessage("OAuth model access configuration is unavailable"))
		return
	}
	recordUserSecurityAudit(c, identity.UserID, "admin.model_oauth.update", map[string]any{"enabled": settings.Enabled})
	common.ApiSuccess(c, modelOAuthSettingsView(settings))
}

func ModelOAuthBackChannelLogout(c *gin.Context) {
	mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		c.Status(http.StatusBadRequest)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 20<<10)
	if err := c.Request.ParseForm(); err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			c.Status(http.StatusRequestEntityTooLarge)
		} else {
			c.Status(http.StatusBadRequest)
		}
		return
	}
	tokens := c.Request.PostForm["logout_token"]
	if len(tokens) != 1 || tokens[0] == "" {
		c.Status(http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	config, err := model.GetModelOAuthConfig(ctx)
	if err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	if config.Issuer == "" || len(config.ApprovedClientIDs) == 0 {
		c.Status(http.StatusNotFound)
		return
	}
	switch err := service.LogoutModelOAuthSession(ctx, config, tokens[0]); {
	case err == nil:
		c.Status(http.StatusOK)
	case errors.Is(err, model.ErrTokenInvalid):
		c.Status(http.StatusBadRequest)
	default:
		common.SysError("could not process OAuth back-channel logout")
		c.Status(http.StatusServiceUnavailable)
	}
}
