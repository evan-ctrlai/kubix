package agent

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/evan-ctrlai/kubix/internal/config"
)

func TestR12AgentBoundarySanitizesQuestionAndBoundsHistory(t *testing.T) {
	const rawSecret = "ghp_1234567890abcdefghijklmnop123456"
	var seenModelQuestion string
	m := modelFunc(func(ctx context.Context, messages []Message, tools []ToolDefinition) (Message, error) {
		if len(messages) >= 2 && seenModelQuestion == "" {
			seenModelQuestion = messages[1].Content
		}
		if len(messages) == 2 {
			return call("list_resources", `{"kind":"pods"}`), nil
		}
		return Message{Role: "assistant", Content: "Inspected [R1]."}, nil
	})
	rawQ := "benign-check \x1b[31m\x00 token=" + rawSecret + " " + strings.Repeat("é", 33000)
	inv := NewWithModel(backendFixture(), config.DefaultModelSettings(), false, m)
	ans := inv.Ask(context.Background(), rawQ, nil, nil)

	if strings.Contains(ans.Question, rawSecret) || strings.Contains(ans.Question, "\x1b") || strings.Contains(ans.Question, "\x00") {
		t.Fatalf("Answer.Question leaked raw secret or controls")
	}
	if seenModelQuestion == "" {
		t.Fatalf("expected model to receive sanitized question; ans=%+v", ans)
	}
	if strings.Contains(seenModelQuestion, rawSecret) || strings.Contains(seenModelQuestion, "\x1b") || strings.Contains(seenModelQuestion, "\x00") {
		t.Fatalf("model input leaked raw secret or controls")
	}
	if !strings.Contains(ans.Question, "benign-check") || !strings.Contains(seenModelQuestion, "benign-check") {
		t.Fatalf("benign text did not survive sanitization: ans=%q model=%q", ans.Question[:min(len(ans.Question), 80)], seenModelQuestion[:min(len(seenModelQuestion), 80)])
	}
	if got := utf8.RuneCountInString(ans.Question); got > MaxQuestionChars {
		t.Fatalf("sanitized input exceeded %d runes: %d", MaxQuestionChars, got)
	}
	// Verify 4-byte multibyte input stays valid UTF-8 and bounded.
	emojiSanitized := SanitizeQuestion("ok " + strings.Repeat("🚀", 33000))
	if !utf8.ValidString(emojiSanitized) || utf8.RuneCountInString(emojiSanitized) > MaxQuestionChars {
		t.Fatalf("emoji question invalid or unbounded: valid=%v runes=%d", utf8.ValidString(emojiSanitized), utf8.RuneCountInString(emojiSanitized))
	}
	if len(inv.history) < 2 {
		t.Fatalf("expected stored conversation history, got %d entries", len(inv.history))
	}
	histUser := inv.history[0].Content
	if strings.Contains(histUser, rawSecret) || strings.Contains(histUser, "\x1b") || strings.Contains(histUser, "\x00") {
		t.Fatalf("stored history leaked raw secret or controls")
	}
	if !strings.Contains(histUser, "benign-check") {
		t.Fatalf("benign text missing in stored history")
	}
	if got := utf8.RuneCountInString(histUser); got > MaxQuestionHistoryChars {
		t.Fatalf("stored history exceeded %d runes: %d", MaxQuestionHistoryChars, got)
	}
}
