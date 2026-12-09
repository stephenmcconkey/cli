// Copyright © 2026 Harness Inc.
// SPDX-License-Identifier: Apache-2.0

package aievals

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/harness/cli/v3/pkg/auth"
	"github.com/harness/cli/v3/pkg/client"
	"github.com/harness/cli/v3/pkg/cmdctx"
	"github.com/harness/cli/v3/pkg/registry"
	"github.com/harness/cli/v3/pkg/spec"
)

//go:embed skill/SKILL.md
var skillText string

const skillFileName = "SKILL.md"

// SkillSourcePath is the canonical skill file consumed by the CLI and UI
// generator. Keeping the source coordinate here lets this slice stand alone.
const SkillSourcePath = "modules/aievals/skill/SKILL.md"

// ModuleInit registers AI Evals workflows.
func ModuleInit(reg registry.ModuleRegistrar) {
	reg.RegisterWorkflow("setup", setupWorkflow)
	reg.RegisterWorkflow("register_agent", registerAgentWorkflow)
}

var agentRegistrationEndpoint = spec.EndpointSpec{
	Method:      http.MethodPost,
	Path:        "/gateway/ai-evals/api/v1/orgs/{{auth.org}}/projects/{{auth.project}}/git/register-agent",
	NoAccountID: true,
	RequestHeaders: map[string]string{
		"Harness-Account": "auth.account",
	},
	BodyParams: map[string]string{
		"git_source.connector_ref": `flags["connector-ref"]`,
		"git_source.repo":          `flags.repo`,
		"git_source.branch":        `flags.branch`,
		"git_source.file_path":     `flags.file`,
		"register_monitors":        `false`,
	},
}

const agentOutcomeUnknown = "Registration outcome unknown; check registration before an explicit retry. Monitor enrollment was not requested; refresh status was not checked."

func registerAgentWorkflow(ctx *cmdctx.Ctx) error {
	return registerAgent(ctx, os.Stdout)
}

func registerAgent(ctx *cmdctx.Ctx, out io.Writer) error {
	for _, name := range []string{"register-monitors", "preview-request"} {
		if value, present := ctx.FlagValues[name]; present {
			if _, ok := value.(bool); !ok {
				return errors.New("Agent registration requires boolean monitor and preview flags.")
			}
		}
	}
	if cmdctx.GetBool(ctx.FlagValues, "register-monitors") {
		return errors.New("Automatic monitor enrollment is not supported by this command.")
	}
	if ctx.Id != "" || ctx.ParentId != "" || len(ctx.Args) != 0 {
		return errors.New("Agent registration does not accept positional arguments.")
	}
	if ctx.FormatFlags.OutFile != "" || ctx.FormatFlags.Raw || (ctx.FormatFlags.Format != "" && ctx.FormatFlags.Format != "text" && ctx.FormatFlags.Format != "json") {
		return errors.New("Agent registration supports only text or JSON output to stdout.")
	}
	connector := cmdctx.GetString(ctx.FlagValues, "connector-ref")
	repo := cmdctx.GetString(ctx.FlagValues, "repo")
	branch := cmdctx.GetString(ctx.FlagValues, "branch")
	filePath := cmdctx.GetString(ctx.FlagValues, "file")
	if !safeCoordinate(connector) || !safeCoordinate(repo) || !safeBranch(branch) || !safeRepoPath(filePath) {
		return errors.New("Agent registration requires valid Git connector, repository, branch, and repository-relative file path.")
	}
	for _, name := range []string{"profile", "org", "project"} {
		if value, present := ctx.FlagValues[name]; present {
			if text, ok := value.(string); !ok || (ctx.ProvidedFlags[name] && strings.TrimSpace(text) == "") {
				return errors.New("Agent registration requires valid credentials and account, organization, and project scope.")
			}
		} else if ctx.ProvidedFlags[name] {
			return errors.New("Agent registration requires valid credentials and account, organization, and project scope.")
		}
	}
	profile := cmdctx.GetString(ctx.FlagValues, "profile")
	org := cmdctx.GetString(ctx.FlagValues, "org")
	project := cmdctx.GetString(ctx.FlagValues, "project")
	sensitive := *ctx
	if sensitive.Auth == nil || profile != "" {
		resolved, err := auth.ResolveWithOverrides(profile, org, project)
		if err != nil {
			return errors.New("Agent registration requires valid credentials and account, organization, and project scope.")
		}
		sensitive.Auth = resolved
	} else {
		resolved := *sensitive.Auth
		if org != "" {
			resolved.OrgID = org
		}
		if project != "" {
			resolved.ProjectID = project
		}
		sensitive.Auth = &resolved
	}
	scope := sensitive.ScopedAuth()
	if !safeScope(scope.AccountID) || !safeScope(scope.OrgID) || !safeScope(scope.ProjectID) {
		return errors.New("Agent registration requires valid account, organization, and project scope.")
	}
	if ctx.RequestPreview != nil || cmdctx.GetBool(ctx.FlagValues, "preview-request") {
		if ctx.RequestPreview != nil {
			out = ctx.RequestPreview
		}
		var err error
		if ctx.FormatFlags.Format == "json" {
			err = json.NewEncoder(out).Encode(struct {
				Status string `json:"status"`
				Detail string `json:"detail"`
			}{"preview", "Sensitive registration request (body omitted); monitor enrollment is not requested."})
		} else {
			_, err = io.WriteString(out, "Sensitive registration request (body omitted); monitor enrollment is not requested.\n")
		}
		if err != nil {
			return errors.New("Unable to write registration preview.")
		}
		return nil
	}

	sensitive.SensitiveHTTP = true
	result, err := registry.CallEndpoint(&sensitive, &agentRegistrationEndpoint)
	if err != nil {
		if errors.Is(err, client.ErrSensitiveSSORefreshUnsupported) {
			return errors.New("Registration was not sent; refresh credentials first. Monitor enrollment was not requested; refresh status was not checked.")
		}
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 && apiErr.Status != http.StatusRequestTimeout {
			return fmt.Errorf("Registration failed (HTTP %d); monitor enrollment was not requested; refresh status was not checked.", apiErr.Status)
		}
		return errors.New(agentOutcomeUnknown)
	}
	registered, failed, warnings, ok := agentRegistrationCounts(result)
	if !ok || (registered == 0 && failed == 0) {
		return errors.New(agentOutcomeUnknown)
	}
	status := "registered"
	if failed > 0 {
		status = "partial_failure"
		if registered == 0 {
			status = "total_failure"
		}
	}
	if ctx.FormatFlags.Format == "json" {
		err = json.NewEncoder(out).Encode(struct {
			Status     string `json:"status"`
			Scope      string `json:"scope"`
			Registered int    `json:"registered_count"`
			Failed     int    `json:"failed_count"`
			Warnings   int    `json:"warning_count"`
			Refresh    string `json:"refresh_status"`
		}{status, "registration only; not monitor enrollment", registered, failed, warnings, "not checked"})
	} else {
		_, err = fmt.Fprintf(out, "Registration only, not monitor enrollment: %s; registered: %d, failed: %d, warnings: %d; refresh status was not checked.\n", status, registered, failed, warnings)
	}
	if err != nil {
		return errors.New("Unable to write registration result; check registration before an explicit retry.")
	}
	if failed > 0 {
		if registered == 0 {
			return errors.New("Registration failed for all entities; monitor enrollment was not requested; refresh status was not checked.")
		}
		return errors.New("Registration partially failed; monitor enrollment was not requested; refresh status was not checked.")
	}
	return nil
}

func safeScope(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

func safeCoordinate(value string) bool {
	if value == "" || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || !unicode.IsPrint(r) || r == '\\' {
			return false
		}
	}
	return true
}

func safeBranch(value string) bool {
	if !safeCoordinate(value) || strings.HasPrefix(value, "-") || strings.HasSuffix(value, ".") || strings.Contains(value, "..") || strings.Contains(value, "@{") || value == "@" || strings.ContainsAny(value, " ~^:?*[") {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

func safeRepoPath(value string) bool {
	if !safeCoordinate(value) || strings.HasPrefix(value, "/") || strings.Contains(value, ":") || path.Clean(value) != value {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

func agentRegistrationCounts(value any) (int, int, int, bool) {
	result, ok := value.(map[string]any)
	if !ok {
		return 0, 0, 0, false
	}
	name, ok := result["agent_name"].(string)
	if !ok || !meaningfulEntityString(name) || result["monitor_plan"] != nil {
		return 0, 0, 0, false
	}
	registered, ok1 := result["registered_entities"].([]any)
	failed, ok2 := result["failed_entities"].([]any)
	warnings, ok3 := result["warnings"].([]any)
	if !ok1 || !ok2 || !ok3 {
		return 0, 0, 0, false
	}
	for _, item := range registered {
		entity, ok := item.(map[string]any)
		if !ok || !hasStringFields(entity, "entity_type", "entity_id", "name", "file_path") {
			return 0, 0, 0, false
		}
		switch entity["entity_type"] {
		case "target", "dataset", "metric_set", "eval", "suite":
		default:
			return 0, 0, 0, false
		}
		if _, ok := entity["created"].(bool); !ok {
			return 0, 0, 0, false
		}
	}
	for _, item := range failed {
		entity, ok := item.(map[string]any)
		if !ok || !hasStringFields(entity, "entity_type", "file_path", "reason") {
			return 0, 0, 0, false
		}
		if entity["entity_type"] != "eval" && entity["entity_type"] != "suite" {
			return 0, 0, 0, false
		}
	}
	for _, warning := range warnings {
		if _, ok := warning.(string); !ok {
			return 0, 0, 0, false
		}
	}
	return len(registered), len(failed), len(warnings), true
}

func hasStringFields(value map[string]any, fields ...string) bool {
	for _, field := range fields {
		text, ok := value[field].(string)
		if !ok || !meaningfulEntityString(text) {
			return false
		}
	}
	return true
}

func meaningfulEntityString(value string) bool {
	if strings.TrimSpace(value) == "" {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func setupWorkflow(ctx *cmdctx.Ctx) error {
	if ctx.Id != "" {
		return fmt.Errorf("the AI Evals skill does not accept an ID; use --repo or --skill-dir")
	}
	repo := cmdctx.GetString(ctx.FlagValues, "repo")
	if repo == "" {
		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		repo = wd
	}
	_, err := PlaceSkill(repo, cmdctx.GetString(ctx.FlagValues, "skill-dir"), os.Stdout)
	return err
}

// SkillText is the versioned static skill embedded in this package.
func SkillText() string {
	return skillText
}

// PlaceSkill writes the skill to an explicit path, a detected coding-agent
// directory under repo, or stdout when neither exists. It never prompts.
func PlaceSkill(repo, explicit string, stdout io.Writer) (string, error) {
	if stdout == nil {
		stdout = os.Stdout
	}
	if explicit != "" {
		return writeSkill(explicit)
	}
	if dest, ok := detectSkillDir(repo); ok {
		return writeSkill(dest)
	}
	if _, err := fmt.Fprint(stdout, skillText); err != nil {
		return "", err
	}
	return "", nil
}

func detectSkillDir(repo string) (string, bool) {
	if repo == "" {
		return "", false
	}
	repo, err := filepath.Abs(repo)
	if err != nil {
		return "", false
	}
	for _, dir := range []string{".cursor", ".claude"} {
		agentDir := filepath.Join(repo, dir)
		info, err := os.Lstat(agentDir)
		if err != nil || !info.IsDir() {
			continue
		}
		dest := filepath.Join(agentDir, "skills", "aievals", skillFileName)
		if !safeDetectedSkillPath(repo, dest) {
			continue
		}
		return dest, true
	}
	return "", false
}

func writeSkill(dest string) (string, error) {
	path := dest
	if filepath.Base(dest) != skillFileName {
		path = filepath.Join(dest, skillFileName)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := writeSkillAtomic(path, []byte(skillText)); err != nil {
		return "", err
	}
	return path, nil
}

func safeDetectedSkillPath(repo, dest string) bool {
	root, err := filepath.Abs(repo)
	if err != nil {
		return false
	}
	absolute, err := filepath.Abs(dest)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(root, absolute)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return false
	}
	current := root
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

func writeSkillAtomic(path string, data []byte) error {
	return writeSkillAtomicWithLink(path, data, os.Link)
}

func writeSkillAtomicWithLink(path string, data []byte, link func(string, string) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if identical, err := existingSkillMatches(path, data); err != nil {
		return err
	} else if identical {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".aievals-skill-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	// The installed skill is public guidance, not a credential-bearing runner file.
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	for attempt := 0; attempt < 3; attempt++ {
		// The temporary file is in the same directory, so linking publishes it without replacing a concurrent destination.
		linkErr := link(tmpName, path)
		if linkErr == nil {
			return nil
		}
		if !errors.Is(linkErr, os.ErrExist) {
			if !errors.Is(linkErr, errors.ErrUnsupported) {
				return linkErr
			}
			created, err := createSkillExclusive(path, data)
			if err != nil {
				return err
			}
			if created {
				return nil
			}
		}
		if identical, err := existingSkillMatches(path, data); err != nil {
			return err
		} else if identical {
			return nil
		}
	}
	return fmt.Errorf("skill destination %q kept changing while publishing; refusing to overwrite", path)
}

type exclusiveSkillFile interface {
	io.WriteCloser
	Chmod(os.FileMode) error
}

// createSkillExclusive preserves no-overwrite behavior where hard links are unsupported.
// Unlike link publication, readers may see partial content while it writes.
func createSkillExclusive(path string, data []byte) (bool, error) {
	return createSkillExclusiveWithOpen(path, data, func(path string, flags int, mode os.FileMode) (exclusiveSkillFile, error) {
		return os.OpenFile(path, flags, mode)
	})
}

func createSkillExclusiveWithOpen(path string, data []byte, open func(string, int, os.FileMode) (exclusiveSkillFile, error)) (created bool, err error) {
	file, err := open(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			// Exclusive creation owns the opened file, not a path another writer can replace.
			// Never unlink here: even a final identity check would race with replacement.
			err = fmt.Errorf("skill write failed: %w; %q may be incomplete; inspect and back it up before removing it and retrying", err, path)
		}
	}()
	n, err := file.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = file.Chmod(0o644)
	}
	return true, err
}

func existingSkillMatches(path string, data []byte) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("skill destination %q is a symlink; refusing to overwrite", path)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("skill destination %q is not a regular file; refusing to overwrite", path)
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return false, err
	}
	currentInfo, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if currentInfo.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("skill destination %q changed to a symlink; refusing to overwrite", path)
	}
	if !currentInfo.Mode().IsRegular() || !os.SameFile(openedInfo, currentInfo) {
		return false, fmt.Errorf("skill destination %q changed while checking; refusing to overwrite", path)
	}
	current, err := io.ReadAll(file)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(current, data) {
		return false, fmt.Errorf("skill destination %q already exists with different content; refusing to overwrite", path)
	}
	return true, nil
}
