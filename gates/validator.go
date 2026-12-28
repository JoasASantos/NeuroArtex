package gates

// Built-in validation strategies used by the GateEngine during automated gate resolution.

// AutoValidator evaluates a gate based on evidence quality and vote patterns.
type AutoValidator struct{}

func (v *AutoValidator) ValidateFalsePositive(gate *ValidationGate) GateResult {
	if gate == nil {
		return GateResult{Status: StatusSkipped, Confidence: 0, ConsensusReason: "nil gate"}
	}

	score := 0.0
	hasScreenshot := false
	hasExploitOutput := false
	hasNetworkCapture := false

	for _, ev := range gate.Evidence {
		switch ev.Type {
		case "screenshot":
			hasScreenshot = true
			score += 0.15
		case "exploit_output":
			hasExploitOutput = true
			score += 0.25
		case "network_capture":
			hasNetworkCapture = true
			score += 0.2
		case "log":
			score += 0.1
		case "code_snippet":
			score += 0.1
		}
	}

	if hasExploitOutput && hasScreenshot {
		score += 0.1
	}
	if hasNetworkCapture {
		score += 0.1
	}
	if score > 1.0 {
		score = 1.0
	}

	if score >= 0.6 {
		return GateResult{Status: StatusPassed, Confidence: score, ConsensusReason: "sufficient evidence confirms finding is real"}
	}
	if score >= 0.3 {
		return GateResult{Status: StatusNeedsReview, Confidence: score, ConsensusReason: "partial evidence; needs human review"}
	}
	return GateResult{Status: StatusFailed, Confidence: score, ConsensusReason: "insufficient evidence; likely false positive"}
}

func (v *AutoValidator) ValidateExploitability(gate *ValidationGate) GateResult {
	if gate == nil {
		return GateResult{Status: StatusSkipped, Confidence: 0, ConsensusReason: "nil gate"}
	}

	hasExploitEvidence := false
	for _, ev := range gate.Evidence {
		if ev.Type == "exploit_output" {
			hasExploitEvidence = true
			break
		}
	}

	if hasExploitEvidence {
		return GateResult{Status: StatusPassed, Confidence: 0.9, ConsensusReason: "exploit output proves exploitability"}
	}

	confirmVotes := 0
	for _, vote := range gate.Votes {
		if vote.Decision == "confirm" {
			confirmVotes++
		}
	}
	if confirmVotes >= 2 {
		return GateResult{Status: StatusPassed, Confidence: 0.7, ConsensusReason: "multiple workers confirmed exploitability"}
	}

	return GateResult{Status: StatusNeedsReview, Confidence: 0.3, ConsensusReason: "no direct exploit evidence; manual verification needed"}
}

func (v *AutoValidator) ValidatePathDiscovery(gate *ValidationGate) GateResult {
	if gate == nil {
		return GateResult{Status: StatusSkipped, Confidence: 0, ConsensusReason: "nil gate"}
	}

	evidenceCount := len(gate.Evidence)
	if evidenceCount >= 3 {
		return GateResult{Status: StatusPassed, Confidence: 0.85, ConsensusReason: "multiple evidence sources confirm new attack path"}
	}
	if evidenceCount >= 1 {
		return GateResult{Status: StatusNeedsReview, Confidence: 0.5, ConsensusReason: "some evidence of new path; needs further exploration"}
	}
	return GateResult{Status: StatusFailed, Confidence: 0.1, ConsensusReason: "no evidence for new attack path"}
}

// AutoResolve runs the appropriate built-in validator based on gate type.
func (v *AutoValidator) AutoResolve(gate *ValidationGate) GateResult {
	switch gate.Type {
	case GateFalsePositive:
		return v.ValidateFalsePositive(gate)
	case GateExploitVerify:
		return v.ValidateExploitability(gate)
	case GatePathDiscovery:
		return v.ValidatePathDiscovery(gate)
	default:
		return GateResult{Status: StatusNeedsReview, Confidence: 0.5, ConsensusReason: "no auto-validator for this gate type"}
	}
}
