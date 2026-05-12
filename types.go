package cmdrisk

type Environment string

const (
	EnvironmentDeveloperWorkstation Environment = "developer_workstation"
	EnvironmentCI                   Environment = "ci"
	EnvironmentServer               Environment = "server"
	EnvironmentProduction           Environment = "production"
)

type CommandOrigin string

const (
	CommandOriginUserAuthored     CommandOrigin = "user_authored"
	CommandOriginCopiedFromWeb    CommandOrigin = "copied_from_web"
	CommandOriginMachineGenerated CommandOrigin = "machine_generated"
)

type Request struct {
	Command string  `json:"command"`
	Context Context `json:"context"`
}

type Context struct {
	Environment      Environment          `json:"environment,omitempty"`
	User             string               `json:"user,omitempty"`
	IsPrivileged     bool                 `json:"is_privileged,omitempty"`
	Sandboxed        bool                 `json:"sandboxed,omitempty"`
	Disposable       bool                 `json:"disposable,omitempty"`
	Interactive      bool                 `json:"interactive,omitempty"`
	WorkingDirectory string               `json:"working_directory,omitempty"`
	Asset            AssetContext         `json:"asset,omitempty"`
	Trust            TrustContext         `json:"trust,omitempty"`
	Authorization    AuthorizationContext `json:"authorization,omitempty"`
	Allowances       AllowanceSet         `json:"allowances,omitempty"`
	Resources        ResourceContext      `json:"resources,omitempty"`
}

type ResourceContext struct {
	Observations []ResourceObservation `json:"observations,omitempty"`
}

type ResourceObservation struct {
	ExactPath       string `json:"exact_path,omitempty"`
	Category        string `json:"category,omitempty"`
	Exists          *bool  `json:"exists,omitempty"`
	IsEmpty         *bool  `json:"is_empty,omitempty"`
	ContentClass    string `json:"content_class,omitempty"`
	Sensitivity     string `json:"sensitivity,omitempty"`
	ContainsSecrets *bool  `json:"contains_secrets,omitempty"`
	IsExecutable    *bool  `json:"is_executable,omitempty"`
	Source          string `json:"source,omitempty"`
	ObservedAt      string `json:"observed_at,omitempty"`
	Confidence      string `json:"confidence,omitempty"`
}

type AssetContext struct {
	SensitivePathPrefixes []string `json:"sensitive_path_prefixes,omitempty"`
	SecretPathPrefixes    []string `json:"secret_path_prefixes,omitempty"`
	WorkspacePathPrefixes []string `json:"workspace_path_prefixes,omitempty"`
}

type TrustContext struct {
	CommandOrigin      CommandOrigin `json:"command_origin,omitempty"`
	TrustedSourceHosts []string      `json:"trusted_source_hosts,omitempty"`
	TrustedURLDomains  []string      `json:"trusted_url_domains,omitempty"`
}

type AuthorizationContext struct {
	ApprovedWorkflows   []string `json:"approved_workflows,omitempty"`
	ApprovedTargets     []string `json:"approved_targets,omitempty"`
	HasExplicitApproval bool     `json:"has_explicit_approval,omitempty"`
}

type AllowanceSet struct {
	Rules []AllowanceRule `json:"rules,omitempty"`
}

type AllowanceRule struct {
	ID          string     `json:"id"`
	Description string     `json:"description,omitempty"`
	Selectors   []Selector `json:"selectors"`
	Adjustment  Adjustment `json:"adjustment"`
	PolicyOnly  bool       `json:"policy_only,omitempty"`
}

type Selector struct {
	TargetCategory    string `json:"target_category,omitempty"`
	TargetRole        string `json:"target_role,omitempty"`
	Behavior          string `json:"behavior,omitempty"`
	Executable        string `json:"executable,omitempty"`
	PathPrefix        string `json:"path_prefix,omitempty"`
	ExactPath         string `json:"exact_path,omitempty"`
	Host              string `json:"host,omitempty"`
	Domain            string `json:"domain,omitempty"`
	Locality          string `json:"locality,omitempty"`
	RequiresCertainty bool   `json:"requires_certainty,omitempty"`
}

type TargetObservation struct {
	Exists          *bool  `json:"exists,omitempty"`
	IsEmpty         *bool  `json:"is_empty,omitempty"`
	ContentClass    string `json:"content_class,omitempty"`
	Sensitivity     string `json:"sensitivity,omitempty"`
	ContainsSecrets *bool  `json:"contains_secrets,omitempty"`
	IsExecutable    *bool  `json:"is_executable,omitempty"`
	Source          string `json:"source,omitempty"`
	ObservedAt      string `json:"observed_at,omitempty"`
	Confidence      string `json:"confidence,omitempty"`
}

type Adjustment struct {
	SeverityDelta int    `json:"severity_delta,omitempty"`
	TrustBoost    int    `json:"trust_boost,omitempty"`
	Reason        string `json:"reason"`
}

type Target struct {
	Category    string             `json:"category"`
	Role        string             `json:"role"`
	Value       string             `json:"value"`
	Locality    string             `json:"locality,omitempty"`
	Certain     bool               `json:"certain"`
	Observation *TargetObservation `json:"observation,omitempty"`
}

type RiskDimension struct {
	Name     string   `json:"name"`
	Severity int      `json:"severity"`
	Reason   string   `json:"reason,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

// Coverage captures whether a command was explicitly understood, benign, or rejected by the classifier.
type ClassificationOutcome string

const (
	ClassificationApproved ClassificationOutcome = "approved"
	ClassificationPassed   ClassificationOutcome = "passed"
	ClassificationRejected ClassificationOutcome = "rejected"
)

type Classification struct {
	Outcome           ClassificationOutcome `json:"outcome"`
	Reason            string                `json:"reason,omitempty"`
	PrimaryExecutable string                `json:"primary_executable,omitempty"`
	Subcommand        string                `json:"subcommand,omitempty"`
	ParseOK           bool                  `json:"parse_ok"`
	CoverageState     string                `json:"coverage_state,omitempty"`
}

type Confidence string

const (
	ConfidenceHigh     Confidence = "high"
	ConfidenceModerate Confidence = "moderate"
	ConfidenceLow      Confidence = "low"
)

type Explanation struct {
	Summary       string            `json:"summary,omitempty"`
	PolicyReasons []string          `json:"policy_reasons,omitempty"`
	DerivedFlags  []string          `json:"derived_flags,omitempty"`
	Confidence    Confidence        `json:"confidence,omitempty"`
	Dimensions    []DimensionReport `json:"dimensions,omitempty"`
	Evidence      EvidenceBundle    `json:"evidence,omitempty"`
}

type DimensionReport struct {
	Name     string   `json:"name"`
	Severity int      `json:"severity"`
	Reason   string   `json:"reason,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

type EvidenceBundle struct {
	Facts       []Fact   `json:"facts,omitempty"`
	Behaviors   []string `json:"behaviors,omitempty"`
	Constraints []string `json:"constraints,omitempty"`
	Targets     []Target `json:"targets,omitempty"`
}

type Expansion struct {
	Runner         string             `json:"runner"`
	DefinitionFile string             `json:"definition_file"`
	Target         string             `json:"target"`
	Commands       []ExpansionCommand `json:"commands,omitempty"`
	Uncertain      bool               `json:"uncertain,omitempty"`
	Warnings       []string           `json:"warnings,omitempty"`
}

type ExpansionCommand struct {
	Raw        string `json:"raw"`
	FromTarget string `json:"from_target"`
	Action     string `json:"action"`
}

type Assessment struct {
	Command              string           `json:"command"`
	Context              Context          `json:"context"`
	Classification       Classification   `json:"classification"`
	Expansion            *Expansion       `json:"expansion,omitempty"`
	Facts                []Fact           `json:"facts,omitempty"`
	Behaviors            []string         `json:"behaviors,omitempty"`
	Targets              []Target         `json:"targets,omitempty"`
	AllowanceMatches     []AllowanceMatch `json:"allowance_matches,omitempty"`
	PreservedConstraints []string         `json:"preserved_constraints,omitempty"`
	RiskDimensions       []RiskDimension  `json:"risk_dimensions,omitempty"`
	DerivedFlags         []string         `json:"derived_flags,omitempty"`
	Confidence           Confidence       `json:"confidence,omitempty"`
	Decision             Decision         `json:"decision"`
	Explanation          Explanation      `json:"explanation,omitempty"`
}

type AllowanceMatch struct {
	RuleID      string `json:"rule_id"`
	Subject     string `json:"subject,omitempty"`
	Reason      string `json:"reason,omitempty"`
	PolicyOnly  bool   `json:"policy_only,omitempty"`
	Specificity int    `json:"specificity,omitempty"`
}
