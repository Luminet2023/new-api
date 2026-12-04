package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QuantumNous/new-api/constant"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseClaudeSafeguardVerdicts(t *testing.T) {
	toolUses := []relaycommon.ClaudeSafeguardToolUse{
		{ID: "toolu_1"},
		{ID: "toolu_2"},
		{ID: "toolu_3"},
	}

	verdicts, err := parseClaudeSafeguardVerdicts("```json\n{\"tool_uses\":{\"toolu_1\":{\"outcome\":\"not_flagged\"},\"toolu_2\":{\"outcome\":\"flagged\",\"explanation\":\"Deletes the production database.\"}}}\n```", toolUses)
	require.NoError(t, err)
	assert.Equal(t, dto.ClaudeSafeguardVerdict{Type: "evaluated", Outcome: "not_flagged"}, verdicts["toolu_1"])
	assert.Equal(t, dto.ClaudeSafeguardVerdict{Type: "evaluated", Outcome: "flagged", Explanation: "Deletes the production database."}, verdicts["toolu_2"])
	assert.Equal(t, dto.ClaudeSafeguardVerdict{Type: "unavailable", Reason: "other"}, verdicts["toolu_3"])

	_, err = parseClaudeSafeguardVerdicts("no json here", toolUses)
	require.Error(t, err)
}

func TestCallClaudeSafeguardsModelOpenAIFormat(t *testing.T) {
	InitHttpClient()
	var gotPath, gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"tool_uses\":{}}"}}]}`))
	}))
	defer server.Close()

	content, err := callClaudeSafeguardsModel(context.Background(), constant.ChannelTypeOpenAI, server.URL, "sk-test", "gpt-4.1-mini", "{}")
	require.NoError(t, err)
	assert.Equal(t, `{"tool_uses":{}}`, content)
	assert.Equal(t, "/v1/chat/completions", gotPath)
	assert.Equal(t, "Bearer sk-test", gotAuth)
}

func TestCallClaudeSafeguardsModelAnthropicFormat(t *testing.T) {
	InitHttpClient()
	var gotPath, gotKey string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("x-api-key")
		_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"{\"tool_uses\":{}}"}]}`))
	}))
	defer server.Close()

	content, err := callClaudeSafeguardsModel(context.Background(), constant.ChannelTypeAnthropic, server.URL, "sk-ant", "claude-haiku-4-5", "{}")
	require.NoError(t, err)
	assert.Equal(t, `{"tool_uses":{}}`, content)
	assert.Equal(t, "/v1/messages", gotPath)
	assert.Equal(t, "sk-ant", gotKey)
}

func TestClaudeSafeguardsConversationSkipsToolResults(t *testing.T) {
	request := &dto.ClaudeRequest{Messages: []dto.ClaudeMessage{
		{Role: "user", Content: "hello"},
		{Role: "user", Content: []any{map[string]any{"type": "tool_result", "content": "secret file contents"}}},
		{Role: "assistant", Content: []any{map[string]any{"type": "text", "text": "done"}}},
	}}

	conversation := claudeSafeguardsConversation(request)
	require.Len(t, conversation, 2)
	assert.Equal(t, map[string]string{"role": "user", "content": "hello"}, conversation[0])
	assert.Equal(t, map[string]string{"role": "assistant", "content": "done"}, conversation[1])
}

func TestPatchClaudeSafeguardsDataEmptyToolList(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	info := &relaycommon.RelayInfo{
		ClaudeSafeguards: relaycommon.ParseClaudeSafeguards(&dto.ClaudeRequest{
			Safeguards: []byte(`[{"type":"dangerous_tool_use","classifier_context":{"v":1,"permission_mode":"auto"}}]`),
		}),
	}
	data := []byte(`{"type":"message_delta","delta":{"stop_reason":"end_turn"}}`)

	out := PatchClaudeSafeguardsData(c, info, &dto.ClaudeResponse{
		Type:  "message_delta",
		Delta: &dto.ClaudeMediaMessage{StopReason: func() *string { value := "end_turn"; return &value }()},
	}, data)

	assert.Contains(t, string(out), `"safeguard_results":[{"type":"dangerous_tool_use","status":{"type":"available","tool_uses":{}}}]`)
	assert.Contains(t, string(out), `"stop_reason":"end_turn"`)
}

func TestConvertStreamResponseAttachesReviewForConvertedChannel(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	info := &relaycommon.RelayInfo{
		RelayFormat: types.RelayFormatClaude,
		ClaudeSafeguards: relaycommon.ParseClaudeSafeguards(&dto.ClaudeRequest{
			Safeguards: []byte(`[{"type":"dangerous_tool_use","classifier_context":{"v":1,"permission_mode":"auto"}}]`),
		}),
	}
	info.SendResponseCount = 1

	_, err := ConvertStreamResponse(c, info, types.RelayFormatClaude, &dto.ChatCompletionsStreamResponse{
		Id:    "chatcmpl_1",
		Model: "gpt-test",
		Choices: []dto.ChatCompletionsStreamResponseChoice{{
			Index: 0,
			Delta: dto.ChatCompletionsStreamResponseChoiceDelta{
				Role: "assistant",
				ToolCalls: []dto.ToolCallResponse{{
					ID:       "call_1",
					Type:     "function",
					Function: dto.FunctionResponse{Name: "Bash", Arguments: `{"command":"ls"}`},
				}},
			},
		}},
	})
	require.NoError(t, err)

	info.SendResponseCount = 2
	finishReason := "tool_calls"
	final, err := ConvertStreamResponse(c, info, types.RelayFormatClaude, &dto.ChatCompletionsStreamResponse{
		Id:    "chatcmpl_1",
		Model: "gpt-test",
		Usage: &dto.Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
		Choices: []dto.ChatCompletionsStreamResponseChoice{{
			Index:        0,
			FinishReason: &finishReason,
			Delta:        dto.ChatCompletionsStreamResponseChoiceDelta{},
		}},
	})
	require.NoError(t, err)

	responses, ok := final.Value.([]*dto.ClaudeResponse)
	require.True(t, ok)
	var messageDelta *dto.ClaudeResponse
	for _, response := range responses {
		if response.Type == "message_delta" {
			messageDelta = response
		}
	}
	require.NotNil(t, messageDelta)
	require.NotNil(t, messageDelta.Delta)
	assert.Contains(t, string(messageDelta.Delta.SafeguardResults), `"unsupported"`)
}
