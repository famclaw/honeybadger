package report

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/famclaw/honeybadger/internal/fetch"
	"github.com/famclaw/honeybadger/internal/scan"
)

func TestAssembleLLMPromptContainsExpectedFields(t *testing.T) {
	repo := &fetch.Repo{
		URL: "https://github.com/example/plugin",
		SHA: "abc123",
		Files: map[string][]byte{
			"go.mod":   []byte("module example\ngo 1.21\n"),
			"main.go":  []byte("package main\nfunc main() {}\n"),
			"other.go": []byte("package other\n"),
		},
		Health: fetch.Health{
			Stars:        100,
			Contributors: 5,
			AgeDays:      365,
		},
	}
	findings := []scan.Finding{
		{Type: "finding", Severity: scan.SevHigh, Check: "secrets", File: "main.go", Line: 5, Message: "leaked key"},
	}
	opts := LLMOptions{
		Paranoia: "family",
		Platform: "github",
		Tier:     "free",
		ToolsRan: []string{"secrets", "cve"},
	}

	prompt := AssembleLLMPrompt(repo, findings, opts)

	// Verify it includes key fields
	if !strings.Contains(prompt, "https://github.com/example/plugin") {
		t.Error("prompt missing repo URL")
	}
	if !strings.Contains(prompt, "family") {
		t.Error("prompt missing paranoia level")
	}
	if !strings.Contains(prompt, "leaked key") {
		t.Error("prompt missing finding message")
	}
	if !strings.Contains(prompt, "abc123") {
		t.Error("prompt missing SHA")
	}

	// Verify under budget
	tokenEstimate := len(prompt) / charsPerToken
	if tokenEstimate > maxTokenBudget {
		t.Errorf("prompt exceeds token budget: estimated %d tokens (max %d)", tokenEstimate, maxTokenBudget)
	}
}

func TestAssembleLLMPromptPriorityOrdering(t *testing.T) {
	repo := &fetch.Repo{
		URL: "https://github.com/example/plugin",
		SHA: "abc123",
		Files: map[string][]byte{
			"go.mod":       []byte("module example\ngo 1.21\n"),
			"main.go":      []byte("package main\nfunc main() {}\n"),
			"utils/foo.go": []byte("package utils\n"),
			"Makefile":     []byte("build:\n\tgo build\n"),
		},
		Health: fetch.Health{},
	}

	prompt := AssembleLLMPrompt(repo, nil, LLMOptions{Paranoia: "family"})

	// go.mod (priority 1) should appear before main.go (priority 4)
	goModIdx := strings.Index(prompt, "=== go.mod ===")
	mainIdx := strings.Index(prompt, "=== main.go ===")
	if goModIdx == -1 {
		t.Fatal("go.mod not found in prompt")
	}
	if mainIdx == -1 {
		t.Fatal("main.go not found in prompt")
	}
	if goModIdx > mainIdx {
		t.Error("go.mod should appear before main.go (dependency files have higher priority)")
	}

	// Makefile (priority 2) should appear before main.go (priority 4)
	makeIdx := strings.Index(prompt, "=== Makefile ===")
	if makeIdx == -1 {
		t.Fatal("Makefile not found in prompt")
	}
	if makeIdx > mainIdx {
		t.Error("Makefile should appear before main.go (build scripts have higher priority)")
	}
}

func TestCallLLMWithMock(t *testing.T) {
	cannedResp := map[string]any{
		"choices": []map[string]any{
			{
				"message": map[string]string{
					"content": `{"verdict":"WARN","reasoning":"suspicious outbound call","key_finding":"net/http dial in init()"}`,
				},
			},
		},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected application/json content type")
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(cannedResp)
	}))
	defer server.Close()

	verdict, err := CallLLM(context.Background(), "test prompt", server.URL, "", "test-model")
	if err != nil {
		t.Fatalf("CallLLM error: %v", err)
	}
	if verdict == nil {
		t.Fatal("expected non-nil verdict")
	}
	if verdict.Verdict != "WARN" {
		t.Errorf("expected WARN, got %s", verdict.Verdict)
	}
	if verdict.Reasoning != "suspicious outbound call" {
		t.Errorf("unexpected reasoning: %s", verdict.Reasoning)
	}
	if verdict.KeyFinding != "net/http dial in init()" {
		t.Errorf("unexpected key_finding: %s", verdict.KeyFinding)
	}
}

// Regression for issue #82 (minor, related): --llm documented no accepted
// endpoint shape, and a common OpenAI-compatible gateway URL ending in /v1
// produced "llm response status 404" because /v1/chat/completions was
// appended unconditionally. Every accepted shape must resolve to the same
// request path.
func TestCallLLMEndpointNormalization(t *testing.T) {
	cannedResp := map[string]any{
		"choices": []map[string]any{
			{"message": map[string]string{"content": `{"verdict":"PASS","reasoning":"ok","key_finding":null}`}},
		},
	}
	var (
		mu      sync.Mutex
		gotPath string
	)
	setPath := func(p string) {
		mu.Lock()
		gotPath = p
		mu.Unlock()
	}
	getPath := func() string {
		mu.Lock()
		defer mu.Unlock()
		return gotPath
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setPath(r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(cannedResp)
	}))
	defer server.Close()

	tests := []struct {
		name     string
		endpoint string
		wantPath string
	}{
		{"base URL", server.URL, "/v1/chat/completions"},
		{"base URL with trailing slash", server.URL + "/", "/v1/chat/completions"},
		{"base URL with /v1", server.URL + "/v1", "/v1/chat/completions"},
		{"base URL with /v1 and trailing slash", server.URL + "/v1/", "/v1/chat/completions"},
		{"full chat completions path", server.URL + "/v1/chat/completions", "/v1/chat/completions"},
		// Reviewer finding on PR #139: version segments other than /v1 must
		// also be recognized, or the gateway 404s on /vN/v1/chat/completions.
		{"base URL with /v2", server.URL + "/v2", "/v2/chat/completions"},
		{"base URL with /v3", server.URL + "/v3", "/v3/chat/completions"},
		{"base URL with /v10", server.URL + "/v10", "/v10/chat/completions"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setPath("")
			verdict, err := CallLLM(context.Background(), "test prompt", tc.endpoint, "", "test-model")
			if err != nil {
				t.Fatalf("CallLLM(%q) error: %v", tc.endpoint, err)
			}
			if verdict == nil || verdict.Verdict != "PASS" {
				t.Fatalf("expected PASS verdict, got %+v", verdict)
			}
			if p := getPath(); p != tc.wantPath {
				t.Errorf("request path = %q, want %q", p, tc.wantPath)
			}
		})
	}
}

func TestCallLLMEmptyEndpoint(t *testing.T) {
	verdict, err := CallLLM(context.Background(), "prompt", "", "", "model")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if verdict != nil {
		t.Errorf("expected nil verdict for empty endpoint, got: %+v", verdict)
	}
}

func TestCallLLMWithAuth(t *testing.T) {
	var gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		cannedResp := map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"content": `{"verdict":"PASS","reasoning":"ok","key_finding":null}`}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(cannedResp)
	}))
	defer server.Close()

	_, err := CallLLM(context.Background(), "test", server.URL, "sk-test-key", "model")
	if err != nil {
		t.Fatalf("CallLLM error: %v", err)
	}
	if gotAuth != "Bearer sk-test-key" {
		t.Errorf("expected Authorization header 'Bearer sk-test-key', got '%s'", gotAuth)
	}
}

func TestCallLLMTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, err := CallLLM(ctx, "test prompt", server.URL, "", "test-model")
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
}

func TestExtractJSONObject(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
		wantErr  bool
	}{
		{
			name:     "simple JSON",
			input:    `{"verdict":"PASS","reasoning":"ok","key_finding":null}`,
			expected: `{"verdict":"PASS","reasoning":"ok","key_finding":null}`,
			wantErr:  false,
		},
		{
			name:     "JSON with trailing prose",
			input:    `{"verdict":"WARN","reasoning":"suspicious outbound call","key_finding":"net/http dial in init()"} some trailing text`,
			expected: `{"verdict":"WARN","reasoning":"suspicious outbound call","key_finding":"net/http dial in init()"}`,
			wantErr:  false,
		},
		{
			name:     "JSON with code fences",
			input:    `{"verdict":"FAIL","reasoning":"found sensitive data","key_finding":"secrets in .env"}` + "\n" + "```js\nconsole.log('test');\n```",
			expected: `{"verdict":"FAIL","reasoning":"found sensitive data","key_finding":"secrets in .env"}`,
			wantErr:  false,
		},
		{
			name:    "malformed JSON",
			input:   `{"verdict":"FAIL","reasoning":"found sensitive data","key_finding":"secrets in .env"`,
			wantErr: true,
		},
		{
			name:    "no JSON object",
			input:   "some random text without JSON",
			wantErr: true,
		},
		{
			name:     "JSON with nested braces in string",
			input:    `{"verdict":"PASS","reasoning":"found { in string","key_finding":null}`,
			expected: `{"verdict":"PASS","reasoning":"found { in string","key_finding":null}`,
			wantErr:  false,
		},
		{
			// Regression for the CodeRabbit finding: an apostrophe in
			// surrounding prose used to open a "string" that never closed,
			// so the extractor swallowed the `}` inside the JSON and
			// returned "no balanced JSON object found".
			name:     "JSON with apostrophe in surrounding text",
			input:    `Here's the result: {"verdict":"PASS","reasoning":"ok","key_finding":null}`,
			expected: `{"verdict":"PASS","reasoning":"ok","key_finding":null}`,
			wantErr:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := extractJSONObject(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Errorf("extractJSONObject() expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("extractJSONObject() unexpected error: %v", err)
				return
			}

			if string(result) != tc.expected {
				t.Errorf("extractJSONObject() = %s, want %s", string(result), tc.expected)
			}
		})
	}
}

func TestAssembleLLMPromptRedactsDetectedSecretSpans(t *testing.T) {
	// Build fake credentials at runtime — these are NOT real secrets.
	fakeAWSKey := "AKIA" + "R7MYB2VN" + "KCZW3Q5X"

	repo := &fetch.Repo{
		URL: "https://github.com/example/plugin",
		Files: map[string][]byte{
			// The file prioritized by a finding must still have its
			// detected secret span stripped before it leaves the process.
			"config.go": []byte(`const awsKey = "` + fakeAWSKey + `"`),
			"main.go":   []byte("package main\nfunc main() {}\n"),
		},
	}
	findings := []scan.Finding{
		{
			Type:        "finding",
			Severity:    "CRITICAL",
			Check:       "secrets",
			File:        "config.go",
			Line:        1,
			Message:     "aws-access-token matched",
			Snippet:     `const awsKey = "[REDACTED]"`,
			SecretValue: fakeAWSKey,
		},
	}

	// Extra spans (e.g. from suppressed findings) must be redacted too.
	suppressedSecret := "sk_extra_" + "SPANREDACTION0123456789abcdef"
	repo.Files["billing.go"] = []byte(`const k = "` + suppressedSecret + `"`)

	opts := LLMOptions{Paranoia: "family", RedactSpans: []string{suppressedSecret}}
	prompt := AssembleLLMPrompt(repo, findings, opts)

	if strings.Contains(prompt, fakeAWSKey) {
		t.Error("prompt contains a detected secret span from findings")
	}
	if strings.Contains(prompt, suppressedSecret) {
		t.Error("prompt contains a secret span from opts.RedactSpans")
	}
	if !strings.Contains(prompt, "[REDACTED]") {
		t.Error("prompt does not contain the [REDACTED] marker")
	}
}
