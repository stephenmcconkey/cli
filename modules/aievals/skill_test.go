// Copyright © 2026 Harness Inc.
// SPDX-License-Identifier: Apache-2.0

package aievals

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/harness/cli/v3/pkg/auth"
	"github.com/harness/cli/v3/pkg/cmdctx"
	"github.com/harness/cli/v3/pkg/config"
	"github.com/harness/cli/v3/pkg/hbase"
	"github.com/harness/cli/v3/pkg/hlog"
	"github.com/harness/cli/v3/pkg/registry"
	"github.com/harness/cli/v3/pkg/spec"
	"github.com/harness/cli/v3/pkg/specloader"
	"github.com/harness/cli/v3/pkg/telemetry"
	"github.com/spf13/cobra"
)

const agentPrivate = "synthetic-agent-private-sentinel"

func agentTestCtx(url, outputFormat string) *cmdctx.Ctx {
	return &cmdctx.Ctx{
		Context:     context.Background(),
		Auth:        &auth.ResolvedAuth{APIUrl: url, AccountID: "account", OrgID: "org", ProjectID: "project"},
		FormatFlags: cmdctx.FormatFlags{Format: outputFormat},
		FlagValues: map[string]any{
			"connector-ref": "account.connector", "repo": "team/repo", "branch": "feature/topic",
			"file": "agents/agent.yaml",
		},
	}
}

func TestAgentRegistrationPrivateResults(t *testing.T) {
	registered := `{"entity_type":"target","entity_id":"` + agentPrivate + `","name":"` + agentPrivate + `","file_path":"` + agentPrivate + `","created":true}`
	failed := `{"entity_type":"eval","file_path":"` + agentPrivate + `","reason":"` + agentPrivate + `"}`
	for _, tc := range []struct {
		name, response, wantStatus string
		status                     int
		wantError                  bool
	}{
		{"success", `{"agent_name":"` + agentPrivate + `","registered_entities":[` + registered + `],"failed_entities":[],"warnings":["` + agentPrivate + `"]}`, "registered", 200, false},
		{"partial", `{"agent_name":"` + agentPrivate + `","registered_entities":[` + registered + `],"failed_entities":[` + failed + `],"warnings":["` + agentPrivate + `"]}`, "partial_failure", 200, true},
		{"total", `{"agent_name":"` + agentPrivate + `","registered_entities":[],"failed_entities":[` + failed + `],"warnings":[]}`, "total_failure", 200, true},
		{"empty entity id", `{"agent_name":"agent","registered_entities":[{"entity_type":"target","entity_id":" ","name":"name","file_path":"file","created":false}],"failed_entities":[],"warnings":[]}`, "unknown", 200, true},
		{"invalid entity type", `{"agent_name":"agent","registered_entities":[{"entity_type":"nonsense","entity_id":"id","name":"name","file_path":"file","created":false}],"failed_entities":[],"warnings":[]}`, "unknown", 200, true},
		{"empty failure reason", `{"agent_name":"agent","registered_entities":[],"failed_entities":[{"entity_type":"eval","file_path":"file","reason":""}],"warnings":[]}`, "unknown", 200, true},
		{"invalid failure type", `{"agent_name":"agent","registered_entities":[],"failed_entities":[{"entity_type":"target","file_path":"file","reason":"failure"}],"warnings":[]}`, "unknown", 200, true},
		{"malformed JSON", `{"agent_name":"` + agentPrivate, "unknown", 200, true},
		{"missing lists", `{"agent_name":"` + agentPrivate + `"}`, "unknown", 200, true},
		{"invalid entity", `{"agent_name":"` + agentPrivate + `","registered_entities":[{}],"failed_entities":[],"warnings":[]}`, "unknown", 200, true},
		{"invalid failed list", `{"agent_name":"` + agentPrivate + `","registered_entities":[` + registered + `],"failed_entities":[null],"warnings":[]}`, "unknown", 200, true},
		{"invalid warning", `{"agent_name":"` + agentPrivate + `","registered_entities":[` + registered + `],"failed_entities":[],"warnings":[{}]}`, "unknown", 200, true},
		{"empty result", `{"agent_name":"` + agentPrivate + `","registered_entities":[],"failed_entities":[],"warnings":[]}`, "unknown", 200, true},
		{"unexpected monitor plan", `{"agent_name":"` + agentPrivate + `","registered_entities":[` + registered + `],"failed_entities":[],"warnings":[],"monitor_plan":{}}`, "unknown", 200, true},
		{"rejected", agentPrivate, "failed", 403, true},
		{"server error", agentPrivate, "unknown", 500, true},
		{"timeout status", agentPrivate, "unknown", 408, true},
	} {
		for _, format := range []string{"text", "json"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				var calls atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.response)
				}))
				defer server.Close()
				var out bytes.Buffer
				err := registerAgent(agentTestCtx(server.URL, format), &out)
				if (err != nil) != tc.wantError || calls.Load() != 1 {
					t.Fatalf("error presence or request count mismatch: err=%v calls=%d", err, calls.Load())
				}
				visible := out.String()
				if err != nil {
					visible += err.Error()
				}
				if strings.Contains(visible, agentPrivate) || strings.Contains(visible, "agents/agent.yaml") {
					t.Fatal("private server or source content reached output")
				}
				if !strings.Contains(strings.ToLower(visible), tc.wantStatus) {
					t.Fatalf("missing outcome %q: %s", tc.wantStatus, visible)
				}
				if tc.wantStatus == "unknown" && !strings.Contains(visible, "check registration before an explicit retry") {
					t.Fatal("ambiguous outcome lacks retry guidance")
				}
				if !strings.Contains(visible, "refresh status was not checked") && !strings.Contains(visible, `"refresh_status":"not checked"`) {
					t.Fatal("outcome omitted unchecked refresh status")
				}
				if out.Len() > 0 && (!strings.Contains(visible, "not monitor enrollment") || format == "json" && !json.Valid(out.Bytes())) {
					t.Fatal("result did not identify registration-only scope or valid JSON")
				}
			})
		}
	}
}

func TestAgentRegistrationEntityContract(t *testing.T) {
	for _, kind := range []string{"target", "dataset", "metric_set", "eval", "suite"} {
		registered := map[string]any{"entity_type": kind, "entity_id": "id", "name": "name", "file_path": "agent.yaml#entity", "created": false}
		result := map[string]any{"agent_name": "agent", "registered_entities": []any{registered}, "failed_entities": []any{}, "warnings": []any{}}
		if _, _, _, ok := agentRegistrationCounts(result); !ok {
			t.Fatalf("valid backend entity %s rejected", kind)
		}
		for _, field := range []string{"entity_type", "entity_id", "name", "file_path"} {
			original := registered[field]
			registered[field] = " \n"
			if _, _, _, ok := agentRegistrationCounts(result); ok {
				t.Fatalf("empty or control-containing %s accepted", field)
			}
			registered[field] = original
		}
	}
	for _, kind := range []string{"eval", "suite"} {
		failed := map[string]any{"entity_type": kind, "file_path": "agent.yaml#eval", "reason": "failure"}
		result := map[string]any{"agent_name": "agent", "registered_entities": []any{}, "failed_entities": []any{failed}, "warnings": []any{}}
		if _, _, _, ok := agentRegistrationCounts(result); !ok {
			t.Fatalf("valid failed %s rejected", kind)
		}
		for _, field := range []string{"entity_type", "file_path", "reason"} {
			original := failed[field]
			failed[field] = ""
			if _, _, _, ok := agentRegistrationCounts(result); ok {
				t.Fatalf("empty failure %s accepted", field)
			}
			failed[field] = original
		}
	}
}

func TestAgentRegistrationRequestAndScope(t *testing.T) {
	for _, tc := range []struct{ org, project string }{{"profile-org", "profile-project"}, {"override-org", "override-project"}} {
		t.Run(tc.org, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/gateway/ai-evals/api/v1/orgs/"+tc.org+"/projects/"+tc.project+"/git/register-agent" || r.Header.Get("Harness-Account") != "account" {
					t.Error("incorrect registration endpoint or scope")
				}
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error("invalid request body")
					return
				}
				source, ok := body["git_source"].(map[string]any)
				if !ok || len(body) != 2 || len(source) != 4 || source["connector_ref"] != "account.connector" || source["repo"] != "team/repo" || source["branch"] != "feature/topic" || source["file_path"] != "agents/agent.yaml" || body["register_monitors"] != false {
					t.Error("incorrect remote-coordinate registration body")
				}
				_, _ = io.WriteString(w, `{"agent_name":"agent","registered_entities":[{"entity_type":"target","entity_id":"id","name":"name","file_path":"file","created":true}],"failed_entities":[],"warnings":[]}`)
			}))
			defer server.Close()
			ctx := agentTestCtx(server.URL, "json")
			ctx.Auth.OrgID, ctx.Auth.ProjectID = tc.org, tc.project
			var out bytes.Buffer
			if err := registerAgent(ctx, &out); err != nil || calls.Load() != 1 || ctx.SensitiveHTTP {
				t.Fatalf("registration failed or mutated original context: err=%v calls=%d", err, calls.Load())
			}
			var result map[string]any
			if json.Unmarshal(out.Bytes(), &result) != nil || result["registered_count"] != float64(1) || result["warning_count"] != float64(0) {
				t.Fatal("unexpected registration summary")
			}
		})
	}
}

func TestAgentRegistrationRejectsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer server.Close()
	for _, tc := range []struct {
		name string
		edit func(*cmdctx.Ctx)
		want string
	}{
		{"monitor opt-in", func(c *cmdctx.Ctx) { c.FlagValues["register-monitors"] = true }, "not supported"},
		{"invalid monitor flag", func(c *cmdctx.Ctx) { c.Auth = nil; c.FlagValues["register-monitors"] = "invalid" }, "boolean"},
		{"string monitor opt-in", func(c *cmdctx.Ctx) { c.Auth = nil; c.FlagValues["register-monitors"] = "true" }, "boolean"},
		{"invalid preview flag", func(c *cmdctx.Ctx) { c.Auth = nil; c.FlagValues["preview-request"] = 1 }, "boolean"},
		{"nil preview flag", func(c *cmdctx.Ctx) { c.Auth = nil; c.FlagValues["preview-request"] = nil }, "boolean"},
		{"positional", func(c *cmdctx.Ctx) { c.Args = []string{agentPrivate} }, "positional"},
		{"missing account", func(c *cmdctx.Ctx) { c.Auth.AccountID = "" }, "scope"},
		{"empty explicit org", func(c *cmdctx.Ctx) { c.SetFlag("org", "") }, "scope"},
		{"empty explicit project", func(c *cmdctx.Ctx) { c.SetFlag("project", "") }, "scope"},
		{"empty explicit profile", func(c *cmdctx.Ctx) { c.SetFlag("profile", "") }, "scope"},
		{"unsafe org", func(c *cmdctx.Ctx) { c.Auth.OrgID = "../org" }, "scope"},
		{"account level", func(c *cmdctx.Ctx) { c.Level = "account" }, "scope"},
		{"empty connector", func(c *cmdctx.Ctx) { c.FlagValues["connector-ref"] = "" }, "valid Git"},
		{"unsafe repo", func(c *cmdctx.Ctx) { c.FlagValues["repo"] = "repo\n" + agentPrivate }, "valid Git"},
		{"unsafe branch", func(c *cmdctx.Ctx) { c.FlagValues["branch"] = "feature/../bad" }, "valid Git"},
		{"absolute path", func(c *cmdctx.Ctx) { c.FlagValues["file"] = "/" + agentPrivate }, "valid Git"},
		{"escaping path", func(c *cmdctx.Ctx) { c.FlagValues["file"] = "agents/../../" + agentPrivate }, "valid Git"},
		{"windows path", func(c *cmdctx.Ctx) { c.FlagValues["file"] = `C:\secret` }, "valid Git"},
		{"raw", func(c *cmdctx.Ctx) { c.FormatFlags.Raw = true }, "text or JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := agentTestCtx(server.URL, "text")
			tc.edit(ctx)
			var out bytes.Buffer
			err := registerAgent(ctx, &out)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), agentPrivate) || out.Len() != 0 {
				t.Fatalf("unexpected validation result: %v", err)
			}
		})
	}
	ctx := agentTestCtx(server.URL, "text")
	ctx.FlagValues["preview-request"] = true
	ctx.FlagValues["file"] = agentPrivate
	var out bytes.Buffer
	if err := registerAgent(ctx, &out); err != nil || strings.Contains(out.String(), agentPrivate) || !strings.Contains(out.String(), "omitted") {
		t.Fatal("preview exposed content or failed")
	}
	if calls.Load() != 0 {
		t.Fatal("invalid or preview request reached the network")
	}
}

func TestAgentRegistrationCommandProfileAndScope(t *testing.T) {
	t.Setenv(hbase.EnvCLIHome, t.TempDir())
	t.Setenv(hbase.EnvProfile, "")
	t.Setenv("HARNESS_TELEMETRY_DISABLED", "1")
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid registration body")
		} else if source, ok := body["git_source"].(map[string]any); !ok || source["file_path"] != "remote-only/agent.yaml" || body["register_monitors"] != false {
			t.Error("command did not send the remote file coordinate")
		}
		_, _ = io.WriteString(w, `{"agent_name":"agent","registered_entities":[{"entity_type":"target","entity_id":"id","name":"name","file_path":"file","created":true}],"failed_entities":[],"warnings":[]}`)
	}))
	defer server.Close()
	if err := config.SaveConfig(&config.Config{Profiles: map[string]*config.Profile{
		"selected": {APIUrl: server.URL, AccountID: "account", OrgID: "profile-org", ProjectID: "profile-project"},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := auth.SetCredential("selected", "pat.account.synthetic.placeholder"); err != nil {
		t.Fatal(err)
	}
	data, err := spec.Read("aievals.spec.yaml")
	if err != nil {
		t.Fatal(err)
	}
	makeRoot := func() *cobra.Command {
		reg := registry.New()
		if _, err := specloader.LoadSpecBytes(reg, "aievals.spec.yaml", data, true); err != nil {
			t.Fatal(err)
		}
		ModuleInit(reg.Module("aievals"))
		root := &cobra.Command{Use: "harness", SilenceErrors: true, SilenceUsage: true}
		root.PersistentFlags().Float64("timeout", 0, "")
		reg.AttachGlobalAuthFlags(root)
		root.AddCommand(reg.BuildCommands()...)
		return root
	}
	base := []string{"execute", "evaluation:sync", "--profile", "selected", "--connector-ref", "connector", "--repo", "repo", "--branch", "feature/topic", "--file", "remote-only/agent.yaml"}
	for _, extra := range [][]string{nil, {"--org", "override-org", "--project", "override-project"}} {
		root := makeRoot()
		root.SetArgs(append(append([]string{}, base...), extra...))
		if err := root.Execute(); err != nil {
			t.Fatalf("registration command failed: %v", err)
		}
	}
	if len(paths) != 2 || !strings.Contains(paths[0], "/orgs/profile-org/projects/profile-project/") || !strings.Contains(paths[1], "/orgs/override-org/projects/override-project/") {
		t.Fatal("profile scope or flag overrides were not inherited")
	}
	root := makeRoot()
	root.SetArgs([]string{"execute", "evaluation:sync", "--profile", "missing", "--register-monitors=true"})
	if err := root.Execute(); err == nil || err.Error() != "Automatic monitor enrollment is not supported by this command." || len(paths) != 2 {
		t.Fatal("monitor opt-in did not fail closed before authentication and HTTP")
	}
	root = makeRoot()
	root.SetArgs(append(append([]string{}, base...), agentPrivate))
	if err := root.Execute(); err == nil || strings.Contains(err.Error(), agentPrivate) || len(paths) != 2 {
		t.Fatal("positional argument was not safely rejected before HTTP")
	}
}

func TestAgentRegistrationExplicitOverrides(t *testing.T) {
	t.Setenv(hbase.EnvCLIHome, t.TempDir())
	t.Setenv(hbase.EnvProfile, "")
	var originalCalls, selectedCalls atomic.Int32
	original := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { originalCalls.Add(1) }))
	defer original.Close()
	selected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		selectedCalls.Add(1)
		if r.URL.Path != "/gateway/ai-evals/api/v1/orgs/override-org/projects/override-project/git/register-agent" {
			t.Error("explicit scope was not applied")
		}
		_, _ = io.WriteString(w, `{"agent_name":"agent","registered_entities":[{"entity_type":"target","entity_id":"id","name":"name","file_path":"file#agent","created":false}],"failed_entities":[],"warnings":[]}`)
	}))
	defer selected.Close()
	if err := config.SaveConfig(&config.Config{Profiles: map[string]*config.Profile{
		"selected": {APIUrl: selected.URL, AccountID: "account", OrgID: "profile-org", ProjectID: "profile-project"},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := auth.SetCredential("selected", strings.Join([]string{"pat", "account", "fixture", "fixture"}, ".")); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"", "selected"} {
		ctx := agentTestCtx(selected.URL, "json")
		if profile != "" {
			ctx.Auth.APIUrl = original.URL
		}
		before := *ctx.Auth
		ctx.FlagValues["profile"], ctx.FlagValues["org"], ctx.FlagValues["project"] = profile, "override-org", "override-project"
		var out bytes.Buffer
		if err := registerAgent(ctx, &out); err != nil || !reflect.DeepEqual(*ctx.Auth, before) {
			t.Fatalf("override failed or changed original auth: %v", err)
		}
	}
	ctx := agentTestCtx(original.URL, "text")
	ctx.FlagValues["profile"] = "missing"
	var out bytes.Buffer
	if err := registerAgent(ctx, &out); err == nil || strings.Contains(err.Error(), "missing") || originalCalls.Load() != 0 || selectedCalls.Load() != 2 {
		t.Fatal("explicit missing profile did not fail safely before HTTP")
	}
}

func TestAgentRegistrationPreviewWriterAndSSO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer server.Close()
	for _, format := range []string{"text", "json"} {
		ctx := agentTestCtx(server.URL, format)
		ctx.FlagValues["file"] = agentPrivate
		var out, preview bytes.Buffer
		ctx.RequestPreview = &preview
		if err := registerAgent(ctx, &out); err != nil || out.Len() != 0 || !strings.Contains(preview.String(), "omitted") || strings.Contains(preview.String(), agentPrivate) || format == "json" && !json.Valid(preview.Bytes()) {
			t.Fatalf("invalid or misdirected preview: %v", err)
		}
	}
	ctx := agentTestCtx(server.URL, "text")
	ctx.Auth.Source, ctx.Auth.AuthType, ctx.Auth.SSOToken = "profile:fixture", auth.AuthTypeSSO, agentPrivate
	var out bytes.Buffer
	err := registerAgent(ctx, &out)
	if err == nil || !strings.Contains(err.Error(), "not sent") || !strings.Contains(err.Error(), "refresh credentials first") || strings.Contains(err.Error(), "unknown") || strings.Contains(err.Error(), agentPrivate) || out.Len() != 0 || calls.Load() != 0 {
		t.Fatalf("SSO pre-send failure was not reported safely: %v", err)
	}
}

type agentTelemetryBackend struct{ intents, errors int }

func (b *agentTelemetryBackend) RecordIntent(telemetry.CommandIntent) { b.intents++ }
func (b *agentTelemetryBackend) RecordError(telemetry.CommandError)   { b.errors++ }
func (*agentTelemetryBackend) RecordInstall(telemetry.InstallEvent)   {}

func TestAgentRegistrationPackagedTelemetryPrivacy(t *testing.T) {
	logPath := os.Getenv("AGENT_PACKAGED_PRIVACY_LOG")
	if logPath == "" {
		logPath = filepath.Join(t.TempDir(), "debug.log")
		cmd := exec.Command(os.Args[0], "-test.run=^TestAgentRegistrationPackagedTelemetryPrivacy$")
		cmd.Env = append(os.Environ(), "AGENT_PACKAGED_PRIVACY_LOG="+logPath)
		output, err := cmd.CombinedOutput()
		if err != nil || strings.Contains(string(output), agentPrivate) {
			t.Fatal("packaged privacy subprocess failed or exposed private content")
		}
		data, err := os.ReadFile(logPath)
		if err != nil || strings.Contains(string(data), agentPrivate) || strings.Contains(string(data), "telemetry:") {
			t.Fatal("packaged command debug log exposed private content or telemetry")
		}
		return
	}
	t.Setenv(hbase.EnvCLIHome, t.TempDir())
	t.Setenv(hbase.EnvNoTelemetry, "")
	t.Setenv(hbase.EnvProfile, "env")
	t.Setenv(hbase.EnvAPIKey, strings.Join([]string{"pat", "account", "fixture", "fixture"}, "."))
	t.Setenv(hbase.EnvAccount, "account")
	t.Setenv(hbase.EnvOrg, "org")
	t.Setenv(hbase.EnvProject, "project")
	hlog.SetDebugFile(logPath)
	backend := &agentTelemetryBackend{}
	telemetry.SetDisabled(false)
	telemetry.SetBackend(backend)
	defer telemetry.SetBackend(nil)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if backend.intents != 0 || backend.errors != 0 {
			t.Error("telemetry emitted before request")
		}
		w.Header().Set("X-Harness-Trace-Id", agentPrivate)
		_, _ = io.WriteString(w, `{"agent_name":"`+agentPrivate+`","registered_entities":[{"entity_type":"target","entity_id":"`+agentPrivate+`","name":"`+agentPrivate+`","file_path":"`+agentPrivate+`","created":true}],"failed_entities":[],"warnings":[]}`)
	}))
	defer server.Close()
	t.Setenv(hbase.EnvAPIURL, server.URL+"/"+agentPrivate)
	data, err := spec.Read("aievals.spec.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]string{nil, {"--preview-request"}, {"--register-monitors=true"}} {
		reg := registry.New()
		if _, err := specloader.LoadSpecBytes(reg, "aievals.spec.yaml", data, true); err != nil {
			t.Fatal(err)
		}
		ModuleInit(reg.Module("aievals"))
		root := &cobra.Command{Use: "harness", SilenceErrors: true, SilenceUsage: true}
		root.PersistentFlags().Float64("timeout", 0, "")
		reg.AttachGlobalAuthFlags(root)
		root.AddCommand(reg.BuildCommands()...)
		args := []string{"execute", "evaluation:sync", "--connector-ref", agentPrivate, "--repo", agentPrivate, "--branch", "feature", "--file", agentPrivate}
		root.SetArgs(append(args, extra...))
		err := root.Execute()
		if (err != nil) != (len(extra) > 0 && extra[0] == "--register-monitors=true") || backend.intents != 0 || backend.errors != 0 {
			t.Fatal("packaged command failed or emitted telemetry")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("packaged command sent unexpected requests")
	}
}

func TestAgentRegistrationPackagedBinarySmoke(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "harness")
	build := exec.Command("go", "build", "-o", binary, "./cmd/harness")
	build.Dir = "../.."
	build.Env = append(os.Environ(), "GOPROXY=off", "GOTOOLCHAIN=local")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("packaged CLI build failed: %s", output)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/orgs/org/projects/project/git/register-agent") {
			t.Error("packaged command sent unexpected endpoint")
		}
		var body struct {
			GitSource struct {
				FilePath string `json:"file_path"`
			} `json:"git_source"`
			RegisterMonitors bool `json:"register_monitors"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.GitSource.FilePath != agentPrivate || body.RegisterMonitors {
			t.Error("packaged command did not send only the remote coordinate")
		}
		w.Header().Set("X-Harness-Trace-Id", agentPrivate)
		_, _ = io.WriteString(w, `{"agent_name":"`+agentPrivate+`","registered_entities":[{"entity_type":"target","entity_id":"`+agentPrivate+`","name":"`+agentPrivate+`","file_path":"`+agentPrivate+`","created":true}],"failed_entities":[],"warnings":[]}`)
	}))
	defer server.Close()
	home := t.TempDir()
	for _, preview := range []bool{false, true} {
		args := []string{"--debug", "execute", "evaluation:sync", "--connector-ref", agentPrivate, "--repo", agentPrivate, "--branch", "feature", "--file", agentPrivate, "--format", "json"}
		if preview {
			args = append(args, "--preview-request")
		}
		cmd := exec.Command(binary, args...)
		cmd.Env = append(os.Environ(), hbase.EnvCLIHome+"="+home, hbase.EnvEnabledModules+"=aievals", hbase.EnvNoUpdateCheck+"=1", hbase.EnvNoTelemetry+"=", hbase.EnvProfile+"=env", hbase.EnvAPIKey+"="+strings.Join([]string{"pat", "account", "fixture", "fixture"}, "."), hbase.EnvAccount+"=account", hbase.EnvOrg+"=org", hbase.EnvProject+"=project", hbase.EnvAPIURL+"="+server.URL+"/"+agentPrivate)
		output, err := cmd.CombinedOutput()
		if err != nil || strings.Contains(string(output), agentPrivate) || strings.Contains(string(output), "telemetry:") {
			t.Fatalf("packaged binary: preview=%t failed=%t leaked=%t telemetry=%t outputBytes=%d eval=%t notFound=%t unexpected=%t format=%t request=%t scope=%t requests=%d", preview, err != nil, strings.Contains(string(output), agentPrivate), strings.Contains(string(output), "telemetry:"), len(output), strings.Contains(string(output), "evaluation"), strings.Contains(string(output), "not found"), strings.Contains(string(output), "unexpected"), strings.Contains(string(output), "format"), strings.Contains(string(output), "request"), strings.Contains(string(output), "scope"), calls.Load())
		}
		if !strings.Contains(string(output), `"status":`) || (preview && !strings.Contains(string(output), `"status":"preview"`)) {
			t.Fatal("packaged binary did not render the expected JSON result")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("packaged preview sent a request or registration was not sent")
	}
}

func TestAgentRegistrationDebugPrivacy(t *testing.T) {
	logPath := os.Getenv("AGENT_PRIVACY_TEST_LOG")
	if logPath == "" {
		logPath = filepath.Join(t.TempDir(), "debug.log")
		cmd := exec.Command(os.Args[0], "-test.run=^TestAgentRegistrationDebugPrivacy$")
		cmd.Env = append(os.Environ(), "AGENT_PRIVACY_TEST_LOG="+logPath)
		output, err := cmd.CombinedOutput()
		if err != nil || strings.Contains(string(output), agentPrivate) {
			t.Fatal("privacy subprocess failed or leaked output")
		}
		log, err := os.ReadFile(logPath)
		if err != nil || strings.Contains(string(log), agentPrivate) {
			t.Fatal("debug log was unavailable or exposed private content")
		}
		return
	}
	hlog.SetDebugFile(logPath)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Harness-Trace-Id", agentPrivate)
		_, _ = io.WriteString(w, `{"agent_name":"`+agentPrivate+`","registered_entities":[{"entity_type":"target","entity_id":"`+agentPrivate+`","name":"`+agentPrivate+`","file_path":"`+agentPrivate+`","created":true}],"failed_entities":[],"warnings":["`+agentPrivate+`"]}`)
	}))
	defer server.Close()
	ctx := agentTestCtx(server.URL, "json")
	ctx.FlagValues["file"] = agentPrivate
	var out bytes.Buffer
	if err := registerAgent(ctx, &out); err != nil || strings.Contains(out.String(), agentPrivate) {
		t.Fatal("private response reached output")
	}
}

func TestAgentRegistrationRejectsRedirectReplay(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls, redirected atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
			defer target.Close()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", target.URL+"/"+agentPrivate)
				w.WriteHeader(status)
				_, _ = io.WriteString(w, agentPrivate)
			}))
			defer server.Close()
			err := registerAgentWorkflow(agentTestCtx(server.URL, "text"))
			if err == nil || err.Error() != agentOutcomeUnknown || calls.Load() != 1 || redirected.Load() != 0 {
				t.Fatalf("redirect did not fail closed: error=%v requests=%d redirected=%d", err, calls.Load(), redirected.Load())
			}
		})
	}
}

func TestAgentRegistrationTransportOutcomeUnknown(t *testing.T) {
	ctx := agentTestCtx("http://127.0.0.1:1", "json")
	var out bytes.Buffer
	err := registerAgent(ctx, &out)
	if err == nil || !strings.Contains(err.Error(), "outcome unknown") || !strings.Contains(err.Error(), "check registration before an explicit retry") || out.Len() != 0 {
		t.Fatalf("unexpected transport error: %v", err)
	}
}

func TestSetupWorkflowPlacesSkill(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "SKILL.md")
	ctx := &cmdctx.Ctx{FlagValues: map[string]any{"skill-dir": destination}}
	if err := setupWorkflow(ctx); err != nil {
		t.Fatalf("setupWorkflow returned error: %v", err)
	}
	body, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != SkillText() {
		t.Fatal("installed skill differs from the embedded skill")
	}
}

func TestSkillDocumentsExplicitApplicationEnvironmentOnly(t *testing.T) {
	text := SkillText()
	for _, want := range []string{
		"If the user approves archive upload, use the prompt header's `harness auth login` command",
		"Repeat `--env NAME` for each approved application variable.",
		"Harness credentials and unselected application variables are not exposed to the target run.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("embedded skill is missing credential-boundary guidance: %s", want)
		}
	}
	if strings.Contains(text, "A PAT or SAT is passed to the runner") {
		t.Error("embedded skill still instructs the agent to forward Harness credentials")
	}
}

func TestSkillCommandsUseTheApprovedRootForEveryRunAndUpload(t *testing.T) {
	text := SkillText()
	if !strings.Contains(text, "Selected root: `<repository>/.harness/evals`.") {
		t.Error("stage approval does not show the selected .harness/evals root")
	}
	if !strings.Contains(text, "--repo \"<repository>\"") {
		t.Error("stage command no longer scopes staging to the selected repository")
	}
	commands := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "ai-evals onboard-stage --confirm") {
			if !strings.Contains(line, "--repo \"<repository>\"") {
				t.Errorf("stage command does not use the selected repository: %s", line)
			}
			if !strings.Contains(line, "--file <path>") {
				t.Errorf("stage command does not pass the confirmed candidate file: %s", line)
			}
		}
		if !strings.Contains(line, "ai-evals onboard-run") && !strings.Contains(line, "ai-evals onboard-upload") {
			continue
		}
		commands++
		if !strings.Contains(line, "--root") || !strings.Contains(line, "<repository>/.harness/evals") {
			t.Errorf("run/upload command does not use the approved root: %s", line)
		}
	}
	if commands == 0 {
		t.Fatal("skill contains no run or upload command examples")
	}
}

func TestPlaceSkillSelectsOneDetectedAgentDirectory(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	path, err := PlaceSkill(repo, "", nil)
	if err != nil {
		t.Fatalf("PlaceSkill() error = %v", err)
	}
	want := filepath.Join(repo, ".cursor", "skills", "aievals", "SKILL.md")
	if path != want {
		t.Fatalf("PlaceSkill() path = %q, want %q", path, want)
	}
	if _, err := os.Stat(filepath.Join(repo, ".claude", "skills", "aievals", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatalf("PlaceSkill() wrote more than one detected destination: %v", err)
	}
}

func TestPlaceSkillPrintsWhenNoAgentDirectoryExists(t *testing.T) {
	repo := t.TempDir()
	var stdout bytes.Buffer
	path, err := PlaceSkill(repo, "", &stdout)
	if err != nil {
		t.Fatalf("PlaceSkill() error = %v", err)
	}
	if path != "" || stdout.String() != SkillText() {
		t.Fatalf("PlaceSkill() = (%q, %q), want stdout-only skill", path, stdout.String())
	}
	entries, err := os.ReadDir(repo)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("stdout fallback created files: %v", entries)
	}
}

func TestPlaceSkillRefusesCustomizedExplicitFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SKILL.md")
	const custom = "locally customized skill"
	if err := os.WriteFile(path, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	gotPath, err := PlaceSkill("", path, nil)
	if gotPath != "" || err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("PlaceSkill() = (%q, %v), want a clear no-overwrite error", gotPath, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != custom {
		t.Fatalf("PlaceSkill() changed customized content: got %q err=%v", got, err)
	}
}

func TestPlaceSkillSkipsSymlinkedDetectedDirectory(t *testing.T) {
	for _, rel := range []string{".cursor", ".cursor/skills", ".cursor/skills/aievals"} {
		t.Run(rel, func(t *testing.T) {
			repo := t.TempDir()
			outside := t.TempDir()
			link := filepath.Join(repo, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, link); err != nil {
				t.Skipf("symlink creation unavailable: %v", err)
			}
			var stdout bytes.Buffer
			path, err := PlaceSkill(repo, "", &stdout)
			if err != nil || path != "" || stdout.String() != SkillText() {
				t.Fatalf("symlinked destination did not fall back to stdout: path=%q err=%v", path, err)
			}
			if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
				t.Fatalf("symlink target was changed: %v (%v)", entries, err)
			}
		})
	}
}

func TestWriteSkillInstallsReadableGuidance(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not preserved on Windows")
	}
	path, err := writeSkill(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Fatalf("installed skill permissions = %o, want 644", got)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != SkillText() {
		t.Fatalf("installed skill differs from embedded guidance: %v", err)
	}
}

func TestWriteSkillAtomicPreservesExistingContent(t *testing.T) {
	for _, tc := range []struct {
		name        string
		content     []byte
		wantErrText string
	}{
		{name: "different", content: []byte("customized skill"), wantErrText: "different content"},
		{name: "identical", content: []byte(SkillText())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "SKILL.md")
			if err := os.WriteFile(path, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := writeSkillAtomic(path, []byte(SkillText())); tc.wantErrText == "" {
				if err != nil {
					t.Fatalf("identical existing skill should be a no-op: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErrText) || !strings.Contains(err.Error(), "refusing to overwrite") {
				t.Fatalf("different existing skill error = %v, want a clear no-overwrite error", err)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != string(tc.content) {
				t.Fatalf("existing content changed: got %q, err=%v", got, err)
			}
			if tc.name == "identical" && runtime.GOOS != "windows" {
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("identical no-op changed existing permissions: info=%v err=%v", info, err)
				}
			}
		})
	}
}

func TestWriteSkillAtomicFallsBackWhenHardLinksAreUnsupported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SKILL.md")
	payload := []byte("published through exclusive create")
	linkCalls := 0
	err := writeSkillAtomicWithLink(path, payload, func(_, _ string) error {
		linkCalls++
		return fmt.Errorf("link: %w", errors.ErrUnsupported)
	})
	if err != nil {
		t.Fatalf("unsupported hard link should use exclusive create: %v", err)
	}
	if linkCalls != 1 {
		t.Fatalf("hard link called %d times, want one unsupported result", linkCalls)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("fallback contents = %q, err=%v", got, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("fallback permissions = %v, err=%v; want 644", info, err)
		}
	}
}

func TestWriteSkillAtomicDoesNotFallbackForPermissionErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SKILL.md")
	linkCalls := 0
	wantErr := fmt.Errorf("link: %w", os.ErrPermission)
	err := writeSkillAtomicWithLink(path, []byte("skill"), func(_, _ string) error {
		linkCalls++
		return wantErr
	})
	if !errors.Is(err, os.ErrPermission) || linkCalls != 1 {
		t.Fatalf("writeSkillAtomicWithLink() = %v after %d link calls; want permission error without fallback", err, linkCalls)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("permission failure created a destination: %v", err)
	}
}

func TestWriteSkillAtomicUnsupportedFallbackPreservesConcurrentFiles(t *testing.T) {
	for _, tc := range []struct {
		name        string
		content     []byte
		wantErrText string
	}{
		{name: "identical", content: []byte(SkillText())},
		{name: "customized", content: []byte("customized skill"), wantErrText: "different content"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "SKILL.md")
			var originalMode os.FileMode
			err := writeSkillAtomicWithLink(path, []byte(SkillText()), func(_, destination string) error {
				if err := os.WriteFile(destination, tc.content, 0o600); err != nil {
					return err
				}
				info, err := os.Stat(destination)
				if err != nil {
					return err
				}
				originalMode = info.Mode().Perm()
				return fmt.Errorf("link: %w", errors.ErrUnsupported)
			})
			if tc.wantErrText == "" {
				if err != nil {
					t.Fatalf("identical concurrent file should be a no-op: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErrText) || !strings.Contains(err.Error(), "refusing to overwrite") {
				t.Fatalf("customized concurrent file error = %v, want a no-overwrite error", err)
			}
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, tc.content) {
				t.Fatalf("concurrent file changed: got %q, err=%v", got, err)
			}
			if runtime.GOOS != "windows" {
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != originalMode {
					t.Fatalf("concurrent file mode changed: info=%v err=%v", info, err)
				}
			}
		})
	}
}

func TestWriteSkillAtomicUnsupportedFallbackPreservesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation may require elevated permissions on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "SKILL.md")
	target := filepath.Join(dir, "customized.md")
	if err := os.WriteFile(target, []byte("customized target"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := writeSkillAtomicWithLink(path, []byte(SkillText()), func(_, destination string) error {
		if err := os.Symlink(target, destination); err != nil {
			return err
		}
		return errors.ErrUnsupported
	})
	if err == nil || !strings.Contains(err.Error(), "symlink") || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("symlink fallback error = %v, want a no-overwrite error", err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("destination symlink was replaced: info=%v err=%v", info, err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "customized target" {
		t.Fatalf("symlink target changed: got %q err=%v", got, err)
	}
}

func TestWriteSkillAtomicUnsupportedFallbackDoesNotReplaceConcurrentPublisher(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SKILL.md")
	payloads := [][]byte{[]byte("first complete fallback"), []byte("second complete fallback")}
	start := make(chan struct{})
	results := make(chan error, len(payloads))
	for _, payload := range payloads {
		payload := payload
		go func() {
			<-start
			results <- writeSkillAtomicWithLink(path, payload, func(_, _ string) error {
				return errors.ErrUnsupported
			})
		}()
	}
	close(start)
	var successes, failures int
	for range payloads {
		if err := <-results; err == nil {
			successes++
		} else {
			if !strings.Contains(err.Error(), "refusing to overwrite") {
				t.Fatalf("concurrent fallback publisher error = %v, want a no-overwrite error", err)
			}
			failures++
		}
	}
	if successes != 1 || failures != 1 {
		t.Fatalf("concurrent fallback results: successes=%d failures=%d, want one each", successes, failures)
	}
	got, err := os.ReadFile(path)
	if err != nil || (string(got) != string(payloads[0]) && string(got) != string(payloads[1])) {
		t.Fatalf("fallback destination is not one complete version: got %q err=%v", got, err)
	}
}

type faultingExclusiveSkillFile struct {
	*os.File
	writeErr, chmodErr, closeErr error
	shortWrite                   bool
	afterClose                   func() error
}

func (file *faultingExclusiveSkillFile) Write(data []byte) (int, error) {
	if file.writeErr != nil || file.shortWrite {
		n, err := file.File.Write(data[:1])
		if err != nil {
			return n, err
		}
		return n, file.writeErr
	}
	return file.File.Write(data)
}

func (file *faultingExclusiveSkillFile) Chmod(mode os.FileMode) error {
	if file.chmodErr != nil {
		return file.chmodErr
	}
	return file.File.Chmod(mode)
}

func (file *faultingExclusiveSkillFile) Close() error {
	if err := file.File.Close(); err != nil {
		return err
	}
	if file.afterClose != nil {
		if err := file.afterClose(); err != nil {
			return err
		}
	}
	return file.closeErr
}

func TestCreateSkillExclusiveReportsRecoveryForEveryWritePhase(t *testing.T) {
	fault := errors.New("injected skill I/O failure")
	for _, tc := range []struct {
		name string
		file faultingExclusiveSkillFile
		want error
	}{
		{name: "write", file: faultingExclusiveSkillFile{writeErr: fault}, want: fault},
		{name: "short write", file: faultingExclusiveSkillFile{shortWrite: true}, want: io.ErrShortWrite},
		{name: "chmod", file: faultingExclusiveSkillFile{chmodErr: fault}, want: fault},
		{name: "close", file: faultingExclusiveSkillFile{closeErr: fault}, want: fault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "SKILL.md")
			created, err := createSkillExclusiveWithOpen(path, []byte("skill"), func(path string, flags int, mode os.FileMode) (exclusiveSkillFile, error) {
				file, err := os.OpenFile(path, flags, mode)
				if err != nil {
					return nil, err
				}
				tc.file.File = file
				return &tc.file, nil
			})
			if !created || !errors.Is(err, tc.want) {
				t.Fatalf("created=%v err=%v, want original phase error %v", created, err, tc.want)
			}
			for _, guidance := range []string{path, "may be incomplete", "inspect and back it up", "retrying"} {
				if !strings.Contains(err.Error(), guidance) {
					t.Errorf("error %q lacks recovery guidance %q", err, guidance)
				}
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("failed publication removed destination: %v", err)
			}
			if _, err := tc.file.File.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("failed publication left file open: %v", err)
			}
		})
	}
}

func TestCreateSkillExclusiveCloseFailurePreservesConcurrentReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "SKILL.md")
	replacement := filepath.Join(dir, "replacement.md")
	if err := os.WriteFile(replacement, []byte("concurrent customized skill"), 0o600); err != nil {
		t.Fatal(err)
	}
	fault := errors.New("injected close failure")
	created, err := createSkillExclusiveWithOpen(path, []byte("original skill"), func(path string, flags int, mode os.FileMode) (exclusiveSkillFile, error) {
		file, err := os.OpenFile(path, flags, mode)
		if err != nil {
			return nil, err
		}
		return &faultingExclusiveSkillFile{File: file, closeErr: fault, afterClose: func() error {
			return os.Rename(replacement, path)
		}}, nil
	})
	if !created || !errors.Is(err, fault) {
		t.Fatalf("created=%v err=%v, want original close failure", created, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "concurrent customized skill" {
		t.Fatalf("concurrent replacement was removed or modified: contents=%q err=%v", got, err)
	}
}

func TestWriteSkillAtomicDoesNotReplaceSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation may require elevated permissions on Windows")
	}
	for _, dangling := range []bool{false, true} {
		name := "target"
		if dangling {
			name = "dangling"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "SKILL.md")
			target := filepath.Join(dir, "customized.md")
			if !dangling {
				if err := os.WriteFile(target, []byte("customized target"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(target, path); err != nil {
				t.Skipf("symlink creation unavailable: %v", err)
			}
			err := writeSkillAtomic(path, []byte(SkillText()))
			if err == nil || !strings.Contains(err.Error(), "symlink") || !strings.Contains(err.Error(), "refusing to overwrite") {
				t.Fatalf("symlink destination error = %v, want a clear no-overwrite error", err)
			}
			info, err := os.Lstat(path)
			if err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("destination symlink was replaced: info=%v err=%v", info, err)
			}
			if !dangling {
				got, err := os.ReadFile(target)
				if err != nil || string(got) != "customized target" {
					t.Fatalf("symlink target changed: got %q err=%v", got, err)
				}
			}
		})
	}
}

func TestWriteSkillAtomicDoesNotReplaceConcurrentPublisher(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SKILL.md")
	payloads := [][]byte{[]byte("first complete version"), []byte("second complete version")}
	start := make(chan struct{})
	results := make(chan error, len(payloads))
	for _, payload := range payloads {
		payload := payload
		go func() {
			<-start
			results <- writeSkillAtomic(path, payload)
		}()
	}
	close(start)
	var successes, failures int
	for range payloads {
		if err := <-results; err == nil {
			successes++
		} else {
			if !strings.Contains(err.Error(), "refusing to overwrite") {
				t.Fatalf("concurrent publisher error = %v, want a no-overwrite error", err)
			}
			failures++
		}
	}
	if successes != 1 || failures != 1 {
		t.Fatalf("concurrent publish results: successes=%d failures=%d, want one each", successes, failures)
	}
	got, err := os.ReadFile(path)
	if err != nil || (string(got) != string(payloads[0]) && string(got) != string(payloads[1])) {
		t.Fatalf("destination is not one complete published version: got %q err=%v", got, err)
	}
}

func TestWriteSkillTreatsOnlyExactSkillFileNameAsFile(t *testing.T) {
	repo := t.TempDir()
	dir := filepath.Join(repo, "team-SKILL.md")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path, err := writeSkill(dir)
	if err != nil {
		t.Fatalf("writeSkill() error = %v", err)
	}
	if path != filepath.Join(dir, "SKILL.md") {
		t.Fatalf("writeSkill() path = %q", path)
	}
}

func TestFormatSkillModuleSanitizesLabelsAndPreservesGeneratorInputs(t *testing.T) {
	skillPath := "skill\tpath\\with'quote\n"
	module := FormatSkillModule("source\nlabel", "body", skillPath)
	const marker = "// Do not edit by hand. Regenerate with: "
	_, command, ok := strings.Cut(module, marker)
	line, _, _ := strings.Cut(command, "\n")
	if !ok || !strings.Contains(line, "-source-label 'source label'") || strings.ContainsAny(line, "\t\r") {
		t.Fatalf("regeneration command was split or contains raw control characters: %q", line)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is unavailable to check the regeneration command's arguments")
	}
	// Stub Go to inspect the argument that the one-line command actually passes.
	line = strings.Replace(line, "<this-file>", "output.ts", 1)
	got, err := exec.Command(bash, "--noprofile", "--norc", "-c", `go() { printf '%s' "$4"; }; `+line).Output()
	if err != nil || string(got) != skillPath {
		t.Fatalf("regeneration -skill argument = %q (%v), want %q", got, err, skillPath)
	}
}
