package target

import (
	"net"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/codewandler/cmdrisk/internal/model"
)

type Result struct {
	Targets    []model.Target
	Candidates []model.AllowanceCandidate
	Facts      []model.Fact
}

func Resolve(ops []model.Operation, ctx model.AnalysisContext) Result {
	targets := make([]model.Target, 0)
	candidates := make([]model.AllowanceCandidate, 0)
	facts := make([]model.Fact, 0)

	for _, op := range ops {
		if op.TargetValue == "" {
			continue
		}

		category := targetCategory(op.TargetValue)
		role := targetRole(op)
		if role == "" {
			continue
		}
		locality := targetLocality(op.TargetValue, ctx)

		target := model.Target{UnitID: op.UnitID, Span: op.Span, Executable: op.Executable, Category: category, Role: role, Value: op.TargetValue, Locality: locality, Certain: op.Certain, Source: op.Source}
		targets = append(targets, target)
		candidates = append(candidates, model.AllowanceCandidate{UnitID: target.UnitID, Span: target.Span, Executable: target.Executable, Behavior: op.Kind, TargetCategory: target.Category, TargetRole: target.Role, Value: target.Value, Locality: target.Locality, Certain: target.Certain, Source: target.Source})
		facts = append(facts, model.Fact{Kind: "resolved_target", Subject: target.Value, Detail: target.Category + ":" + target.Role})
	}

	return Result{Targets: targets, Candidates: candidates, Facts: facts}
}

func targetCategory(value string) string {
	if value == "environment_variables" || value == "go_environment" {
		return "environment"
	}
	if isURL(value) {
		return "url"
	}
	if strings.HasPrefix(value, "/dev/") {
		return "device"
	}
	if looksGitRemote(value) {
		return "repo_remote"
	}
	if looksEndpointLike(value) {
		return "endpoint"
	}
	if looksHostLike(value) {
		return "host"
	}
	if looksPathLike(value) {
		return "path"
	}
	return "unknown"
}

func targetRole(op model.Operation) string {
	if op.Source == "semantic.redirection" {
		switch op.Kind {
		case string(model.BehaviorFilesystemRead):
			return "read_target"
		case string(model.BehaviorFilesystemWrite):
			return "redirect_target"
		default:
			return "redirect_target"
		}
	}

	if isURL(op.TargetValue) || looksEndpointLike(op.TargetValue) || looksGitRemote(op.TargetValue) {
		return "network_target"
	}

	switch op.Kind {
	case string(model.BehaviorFilesystemDelete):
		return "delete_target"
	case string(model.BehaviorFilesystemRead):
		return "read_target"
	case string(model.BehaviorFilesystemWrite):
		return "write_target"
	case string(model.BehaviorRawDeviceWrite):
		return "device_target"
	case string(model.BehaviorPersistenceModify):
		return "persistence_target"
	case string(model.BehaviorDynamicExecution), string(model.BehaviorCommandExecution), string(model.BehaviorRemoteExecution):
		return "execution_source"
	default:
		if looksPathLike(op.TargetValue) {
			return "path_target"
		}
		return ""
	}
}

func targetLocality(value string, ctx model.AnalysisContext) string {
	if value == "environment_variables" {
		return "secret"
	}
	if value == "go_environment" {
		return "sensitive"
	}
	value = normalizeValue(value)
	for _, prefix := range ctx.SecretPathPrefixes {
		if prefix != "" && strings.HasPrefix(value, prefix) {
			return "secret"
		}
	}
	for _, prefix := range ctx.SensitivePathPrefixes {
		if prefix != "" && strings.HasPrefix(value, prefix) {
			return "sensitive"
		}
	}
	for _, prefix := range ctx.WorkspacePathPrefixes {
		if prefix != "" && strings.HasPrefix(value, prefix) {
			return "workspace"
		}
	}
	if isURL(value) || looksEndpointLike(value) || looksGitRemote(value) || looksHostLike(value) {
		return "remote"
	}
	if filepath.IsAbs(value) || strings.HasPrefix(value, "~") {
		return "absolute"
	}
	return "unknown"
}

func isURL(value string) bool {
	parsed, err := url.Parse(normalizeValue(value))
	return err == nil && parsed.Scheme != "" && parsed.Host != ""
}

func looksPathLike(value string) bool {
	value = normalizeValue(value)
	return strings.HasPrefix(value, "/") || strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") || strings.Contains(value, "/") || strings.HasPrefix(value, "~")
}

func looksHostLike(value string) bool {
	host := normalizeValue(value)
	if strings.Contains(host, "@") {
		host = strings.SplitN(host, "@", 2)[1]
	}
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	return strings.Contains(host, ".") && !strings.Contains(host, "/") && !strings.Contains(host, "://")
}

func looksEndpointLike(value string) bool {
	value = normalizeValue(value)
	if strings.HasPrefix(value, "localhost:") {
		return true
	}
	if host, port, err := net.SplitHostPort(value); err == nil && host != "" && port != "" {
		return true
	}
	return false
}

func looksGitRemote(value string) bool {
	value = normalizeValue(value)
	return strings.Contains(value, "@") && strings.Contains(value, ":") && strings.Contains(value, "/")
}

func normalizeValue(value string) string {
	return strings.Trim(value, `"'`)
}
