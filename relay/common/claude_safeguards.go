package common

import (
	"encoding/json"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/relaykit/dto"
)

// ClaudeSafeguardToolUse is one tool call the upstream model produced and the
// gateway still has to review before the client executes it.
type ClaudeSafeguardToolUse struct {
	ID    string
	Name  string
	Input json.RawMessage
	// BlockIndex is the Claude content block the call streams on, so parallel
	// tool calls in one response keep their argument fragments apart.
	BlockIndex int
}

// ClaudeSafeguardsState tracks the server-side dangerous-tool-use review of one
// Claude Code request. It is created from the client's safeguards field when
// the client asks for that review, and the response converter fills ToolUses
// and attaches the verdicts once the tool calls are known.
type ClaudeSafeguardsState struct {
	PermissionMode    string
	ClassifierContext json.RawMessage
	ToolUses          []ClaudeSafeguardToolUse
	// Attached is set once verdicts were written into the client response.
	Attached bool
}

// ParseClaudeSafeguards builds the review state from a parsed client request.
// It returns nil when the request is not a Claude Messages request or does not
// ask for the dangerous-tool-use review.
func ParseClaudeSafeguards(request any) *ClaudeSafeguardsState {
	claudeRequest, ok := request.(*dto.ClaudeRequest)
	if !ok || len(claudeRequest.Safeguards) == 0 {
		return nil
	}
	var safeguards []dto.ClaudeSafeguard
	if err := common.Unmarshal(claudeRequest.Safeguards, &safeguards); err != nil {
		return nil
	}
	for _, safeguard := range safeguards {
		if safeguard.Type != "dangerous_tool_use" {
			continue
		}
		state := &ClaudeSafeguardsState{ClassifierContext: safeguard.ClassifierContext}
		if len(safeguard.ClassifierContext) > 0 {
			var context dto.ClaudeSafeguardContext
			if err := common.Unmarshal(safeguard.ClassifierContext, &context); err == nil {
				state.PermissionMode = context.PermissionMode
			}
		}
		return state
	}
	return nil
}
