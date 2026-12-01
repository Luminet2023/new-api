package middleware

import (
	"errors"
	"net/http"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ModelReadTokenAuth and ModelRequestTokenAuth explicitly opt model routes
// into OAuth. Other TokenAuth callers do not inherit OAuth access.
func ModelReadTokenAuth() gin.HandlerFunc {
	return tokenAuth(service.ModelOAuthReadScope)
}

func ModelRequestTokenAuth() gin.HandlerFunc {
	return tokenAuth(service.ModelOAuthRequestScope)
}

func tryModelOAuth(c *gin.Context, scope string, relay bool) (*model.Token, bool) {
	values := c.Request.Header.Values("Authorization")
	var raw string
	for _, value := range values {
		fields := strings.Fields(value)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Bearer") && strings.Count(fields[1], ".") == 2 {
			raw = fields[1]
			break
		}
	}
	if raw == "" || !model.ModelOAuthConfigured() {
		return nil, false
	}
	ctx := c.Request.Context()
	config, err := model.GetModelOAuthConfig(ctx)
	if err == nil && !config.Enabled {
		return nil, false
	}
	var token *model.Token
	var claims *service.ModelOAuthClaims
	if err != nil {
		err = service.ErrModelOAuthUnavailable
	} else if len(values) != 1 || len(strings.Fields(values[0])) != 2 {
		err = model.ErrTokenInvalid
	} else {
		token, claims, err = service.AuthenticateModelOAuth(ctx, config, raw, scope)
	}
	if err == nil {
		service.SetModelOAuthCredential(c, claims, token, config.JWKSURL)
		return token, true
	}
	status := http.StatusUnauthorized
	message := i18n.MsgTokenInvalid
	challenge := `Bearer error="invalid_token"`
	code := types.ErrorCodeAccessDenied
	var fields gin.H
	switch {
	case errors.Is(err, model.ErrModelOAuthBindingRequired):
		status = http.StatusForbidden
		message = i18n.MsgModelOAuthBindingRequired
		code = "account_binding_required"
		challenge = ""
		fields = gin.H{"code": code}
	case errors.Is(err, service.ErrModelOAuthScope):
		status = http.StatusForbidden
		message = i18n.MsgModelOAuthInsufficientScope
		code = "insufficient_scope"
		challenge = `Bearer error="insufficient_scope"`
		if scope != "" {
			challenge += `, scope="` + scope + `"`
		}
	case errors.Is(err, model.ErrTokenInvalid), errors.Is(err, gorm.ErrRecordNotFound):
	default:
		status = http.StatusServiceUnavailable
		message = i18n.MsgModelOAuthUnavailable
		challenge = ""
	}
	if challenge != "" {
		c.Header("WWW-Authenticate", challenge)
	}
	if relay {
		abortWithOpenAiMessage(c, status, i18n.T(c, message), code)
	} else {
		common.ApiErrorStatus(c, status, errors.New(i18n.T(c, message)), fields)
		c.Abort()
	}
	return nil, true
}
