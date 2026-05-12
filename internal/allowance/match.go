package allowance

import (
	"net/url"
	"strings"

	"github.com/codewandler/cmdrisk/internal/model"
)

func matchSelector(sel model.Selector, candidate model.AllowanceCandidate) bool {
	if sel.RequiresCertainty && !candidate.Certain {
		return false
	}
	if sel.Executable != "" && sel.Executable != candidate.Executable {
		return false
	}
	if sel.Behavior != "" && sel.Behavior != candidate.Behavior {
		return false
	}
	if sel.TargetCategory != "" && sel.TargetCategory != candidate.TargetCategory {
		return false
	}
	if sel.TargetRole != "" && sel.TargetRole != candidate.TargetRole {
		return false
	}
	if sel.Locality != "" && sel.Locality != candidate.Locality {
		return false
	}
	if sel.ExactPath != "" && sel.ExactPath != candidate.Value {
		return false
	}
	if sel.PathPrefix != "" && !strings.HasPrefix(candidate.Value, sel.PathPrefix) {
		return false
	}
	if sel.Host != "" && sel.Host != candidate.Value {
		return false
	}
	if sel.Domain != "" && !domainMatches(candidate, sel.Domain) {
		return false
	}
	return true
}

func domainMatches(candidate model.AllowanceCandidate, domain string) bool {
	value := candidate.Value
	if candidate.TargetCategory == "url" {
		parsed, err := url.Parse(value)
		if err == nil {
			value = parsed.Hostname()
		}
	}
	if value == domain {
		return true
	}
	return strings.HasSuffix(value, "."+domain)
}
