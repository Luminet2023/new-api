package controller

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/model_setting"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetStatusReportsClaudeAutoModeSupport(t *testing.T) {
	previousSettings := *model_setting.GetClaudeSettings()
	t.Cleanup(func() { *model_setting.GetClaudeSettings() = previousSettings })
	previousMap := common.OptionMap
	common.OptionMap = map[string]string{}
	t.Cleanup(func() { common.OptionMap = previousMap })

	cases := []struct {
		name              string
		enabled           bool
		classifierChannel int
		classifierModel   string
		wantSupported     bool
	}{
		{
			name:              "supported when the classifier is enabled with a channel and model",
			enabled:           true,
			classifierChannel: 3,
			classifierModel:   "claude-haiku-4-5",
			wantSupported:     true,
		},
		{
			name:              "unsupported when the classifier switch is off",
			enabled:           false,
			classifierChannel: 3,
			classifierModel:   "claude-haiku-4-5",
			wantSupported:     false,
		},
		{
			name:              "unsupported without a classifier channel",
			enabled:           true,
			classifierChannel: 0,
			classifierModel:   "claude-haiku-4-5",
			wantSupported:     false,
		},
		{
			name:              "unsupported without a classifier model",
			enabled:           true,
			classifierChannel: 3,
			classifierModel:   "  ",
			wantSupported:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings := model_setting.GetClaudeSettings()
			*settings = previousSettings
			settings.SafeguardsClassifierEnabled = tc.enabled
			settings.SafeguardsClassifierChannelID = tc.classifierChannel
			settings.SafeguardsClassifierModel = tc.classifierModel

			response := httptest.NewRecorder()
			context, _ := gin.CreateTestContext(response)
			context.Request = httptest.NewRequest(http.MethodGet, "/api/status", nil)

			GetStatus(context)

			var payload struct {
				Success bool `json:"success"`
				Data    struct {
					ClaudeAutoMode struct {
						Supported bool `json:"supported"`
					} `json:"claude_auto_mode"`
				} `json:"data"`
			}
			require.NoError(t, common.Unmarshal(response.Body.Bytes(), &payload))
			assert.True(t, payload.Success)
			assert.Equal(t, tc.wantSupported, payload.Data.ClaudeAutoMode.Supported)
		})
	}
}
