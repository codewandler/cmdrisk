package model

type DimensionName string

const (
	DimensionDestructiveness      DimensionName = "destructiveness"
	DimensionScope                DimensionName = "scope"
	DimensionReversibility        DimensionName = "reversibility"
	DimensionPrivilegeSensitivity DimensionName = "privilege_sensitivity"
	DimensionRemoteExposure       DimensionName = "remote_exposure"
	DimensionDataSensitivity      DimensionName = "data_sensitivity"
	DimensionPersistence          DimensionName = "persistence"
	DimensionOperationalRisk      DimensionName = "operational_risk"
	DimensionUncertainty          DimensionName = "uncertainty"
)

type DimensionResult struct {
	Name     DimensionName
	Severity int
	Reason   string
	Evidence []Fact
}

type RiskInput struct {
	Context              AnalysisContext
	Candidates           []AllowanceCandidate
	AllowanceMatches     []AllowanceMatch
	PreservedConstraints []PreservedConstraint
	Facts                []Fact
	Behaviors            []Behavior
	Targets              []Target
}

type RiskResult struct {
	Dimensions   []DimensionResult
	DerivedFlags []string
	Confidence   string
}
