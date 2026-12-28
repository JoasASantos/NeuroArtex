package voting

import (
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/google/uuid"
)

type Strategy string

const (
	StrategyMajority  Strategy = "majority"
	StrategyUnanimous Strategy = "unanimous"
	StrategyWeighted  Strategy = "weighted"
	StrategyQuorum    Strategy = "quorum"
)

type VoteDecision string

const (
	DecisionConfirm   VoteDecision = "confirm"
	DecisionReject    VoteDecision = "reject"
	DecisionAbstain   VoteDecision = "abstain"
	DecisionUncertain VoteDecision = "uncertain"
)

type SessionConfig struct {
	Strategy       Strategy `json:"strategy"`
	MinVoters      int      `json:"min_voters"`
	QuorumPercent  float64  `json:"quorum_percent"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	WeightByRole   bool     `json:"weight_by_role"`
}

type Ballot struct {
	VoterID    string       `json:"voter_id"`
	VoterRole  string       `json:"voter_role"`
	Decision   VoteDecision `json:"decision"`
	Confidence float64      `json:"confidence"`
	Reasoning  string       `json:"reasoning"`
	Weight     float64      `json:"weight"`
	CastAt     time.Time    `json:"cast_at"`
}

type VotingSession struct {
	ID          string        `json:"id"`
	Topic       string        `json:"topic"`
	FindingID   string        `json:"finding_id,omitempty"`
	Config      SessionConfig `json:"config"`
	Ballots     []Ballot      `json:"ballots"`
	Outcome     *Outcome      `json:"outcome,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
	ClosedAt    *time.Time    `json:"closed_at,omitempty"`
	EligibleIDs []string      `json:"eligible_ids,omitempty"`
}

type Outcome struct {
	Decision        VoteDecision `json:"decision"`
	Confidence      float64      `json:"confidence"`
	Reason          string       `json:"reason"`
	ConfirmCount    int          `json:"confirm_count"`
	RejectCount     int          `json:"reject_count"`
	AbstainCount    int          `json:"abstain_count"`
	UncertainCount  int          `json:"uncertain_count"`
	TotalWeight     float64      `json:"total_weight"`
	ConfirmWeight   float64      `json:"confirm_weight"`
	RejectWeight    float64      `json:"reject_weight"`
}

var roleWeights = map[string]float64{
	"lead":     2.0,
	"senior":   1.5,
	"expert":   1.8,
	"standard": 1.0,
	"junior":   0.7,
	"observer": 0.3,
}

type ConsensusEngine struct {
	sessions map[string]*VotingSession
	mu       sync.RWMutex
	logger   *slog.Logger
}

func NewConsensusEngine(logger *slog.Logger) *ConsensusEngine {
	if logger == nil {
		logger = slog.Default()
	}
	return &ConsensusEngine{
		sessions: make(map[string]*VotingSession),
		logger:   logger,
	}
}

func (e *ConsensusEngine) CreateSession(topic, findingID string, config SessionConfig, eligibleIDs []string) *VotingSession {
	e.mu.Lock()
	defer e.mu.Unlock()

	if config.MinVoters < 1 {
		config.MinVoters = 1
	}
	if config.QuorumPercent <= 0 || config.QuorumPercent > 100 {
		config.QuorumPercent = 50
	}

	s := &VotingSession{
		ID:          fmt.Sprintf("vote-%s", uuid.New().String()[:8]),
		Topic:       topic,
		FindingID:   findingID,
		Config:      config,
		Ballots:     []Ballot{},
		CreatedAt:   time.Now(),
		EligibleIDs: eligibleIDs,
	}
	e.sessions[s.ID] = s
	e.logger.Info("voting session created", "id", s.ID, "topic", topic, "strategy", config.Strategy)
	return s
}

func (e *ConsensusEngine) CastBallot(sessionID string, ballot Ballot) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	s, ok := e.sessions[sessionID]
	if !ok {
		return fmt.Errorf("session %s not found", sessionID)
	}
	if s.Outcome != nil {
		return fmt.Errorf("session %s already closed", sessionID)
	}

	if len(s.EligibleIDs) > 0 {
		found := false
		for _, id := range s.EligibleIDs {
			if id == ballot.VoterID {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("voter %s not eligible for session %s", ballot.VoterID, sessionID)
		}
	}

	for _, existing := range s.Ballots {
		if existing.VoterID == ballot.VoterID {
			return fmt.Errorf("voter %s already cast ballot in session %s", ballot.VoterID, sessionID)
		}
	}

	if ballot.Weight == 0 {
		if s.Config.WeightByRole {
			if w, ok := roleWeights[ballot.VoterRole]; ok {
				ballot.Weight = w
			} else {
				ballot.Weight = 1.0
			}
		} else {
			ballot.Weight = 1.0
		}
	}

	if ballot.CastAt.IsZero() {
		ballot.CastAt = time.Now()
	}
	if ballot.Confidence < 0 {
		ballot.Confidence = 0
	}
	if ballot.Confidence > 1 {
		ballot.Confidence = 1
	}

	s.Ballots = append(s.Ballots, ballot)
	e.logger.Info("ballot cast", "session", sessionID, "voter", ballot.VoterID, "decision", ballot.Decision)
	return nil
}

func (e *ConsensusEngine) Resolve(sessionID string) (*Outcome, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	s, ok := e.sessions[sessionID]
	if !ok {
		return nil, fmt.Errorf("session %s not found", sessionID)
	}
	if s.Outcome != nil {
		return s.Outcome, nil
	}

	if len(s.Ballots) < s.Config.MinVoters {
		return nil, fmt.Errorf("not enough votes: need %d, have %d", s.Config.MinVoters, len(s.Ballots))
	}

	var outcome Outcome
	for _, b := range s.Ballots {
		switch b.Decision {
		case DecisionConfirm:
			outcome.ConfirmCount++
			outcome.ConfirmWeight += b.Weight
		case DecisionReject:
			outcome.RejectCount++
			outcome.RejectWeight += b.Weight
		case DecisionAbstain:
			outcome.AbstainCount++
		case DecisionUncertain:
			outcome.UncertainCount++
		}
		outcome.TotalWeight += b.Weight
	}

	switch s.Config.Strategy {
	case StrategyMajority:
		outcome = e.resolveMajority(outcome, s)
	case StrategyUnanimous:
		outcome = e.resolveUnanimous(outcome, s)
	case StrategyWeighted:
		outcome = e.resolveWeighted(outcome, s)
	case StrategyQuorum:
		outcome = e.resolveQuorum(outcome, s)
	default:
		outcome = e.resolveMajority(outcome, s)
	}

	var totalConf float64
	for _, b := range s.Ballots {
		totalConf += b.Confidence
	}
	if len(s.Ballots) > 0 {
		outcome.Confidence = totalConf / float64(len(s.Ballots))
	}

	s.Outcome = &outcome
	now := time.Now()
	s.ClosedAt = &now
	e.logger.Info("session resolved", "id", sessionID, "decision", outcome.Decision, "reason", outcome.Reason)
	return &outcome, nil
}

func (e *ConsensusEngine) resolveMajority(o Outcome, _ *VotingSession) Outcome {
	total := o.ConfirmCount + o.RejectCount + o.UncertainCount
	if total == 0 {
		o.Decision = DecisionAbstain
		o.Reason = "all abstained"
		return o
	}
	if o.ConfirmCount > total/2 {
		o.Decision = DecisionConfirm
		o.Reason = fmt.Sprintf("majority confirm %d/%d", o.ConfirmCount, total)
	} else if o.RejectCount > total/2 {
		o.Decision = DecisionReject
		o.Reason = fmt.Sprintf("majority reject %d/%d", o.RejectCount, total)
	} else {
		o.Decision = DecisionUncertain
		o.Reason = fmt.Sprintf("no majority: %d confirm, %d reject, %d uncertain", o.ConfirmCount, o.RejectCount, o.UncertainCount)
	}
	return o
}

func (e *ConsensusEngine) resolveUnanimous(o Outcome, s *VotingSession) Outcome {
	total := len(s.Ballots)
	if o.ConfirmCount == total {
		o.Decision = DecisionConfirm
		o.Reason = "unanimous confirm"
	} else if o.RejectCount == total {
		o.Decision = DecisionReject
		o.Reason = "unanimous reject"
	} else {
		o.Decision = DecisionUncertain
		o.Reason = fmt.Sprintf("not unanimous: %d confirm, %d reject, %d abstain, %d uncertain", o.ConfirmCount, o.RejectCount, o.AbstainCount, o.UncertainCount)
	}
	return o
}

func (e *ConsensusEngine) resolveWeighted(o Outcome, _ *VotingSession) Outcome {
	if o.TotalWeight == 0 {
		o.Decision = DecisionAbstain
		o.Reason = "no weighted votes"
		return o
	}
	confirmRatio := o.ConfirmWeight / o.TotalWeight
	rejectRatio := o.RejectWeight / o.TotalWeight
	if confirmRatio > 0.5 {
		o.Decision = DecisionConfirm
		o.Reason = fmt.Sprintf("weighted confirm %.1f%%", confirmRatio*100)
	} else if rejectRatio > 0.5 {
		o.Decision = DecisionReject
		o.Reason = fmt.Sprintf("weighted reject %.1f%%", rejectRatio*100)
	} else {
		o.Decision = DecisionUncertain
		o.Reason = fmt.Sprintf("weighted split: confirm %.1f%%, reject %.1f%%", confirmRatio*100, rejectRatio*100)
	}
	return o
}

func (e *ConsensusEngine) resolveQuorum(o Outcome, s *VotingSession) Outcome {
	eligible := len(s.EligibleIDs)
	if eligible == 0 {
		eligible = s.Config.MinVoters
	}
	participation := float64(len(s.Ballots)) / float64(eligible) * 100
	if participation < s.Config.QuorumPercent {
		o.Decision = DecisionUncertain
		o.Reason = fmt.Sprintf("quorum not met: %.1f%% < %.1f%%", participation, s.Config.QuorumPercent)
		return o
	}
	return e.resolveMajority(o, s)
}

func (e *ConsensusEngine) GetSession(id string) *VotingSession {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.sessions[id]
}

func (e *ConsensusEngine) ListOpen() []*VotingSession {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []*VotingSession
	for _, s := range e.sessions {
		if s.Outcome == nil {
			out = append(out, s)
		}
	}
	return out
}

func (e *ConsensusEngine) ExpireOverdue() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	expired := 0
	now := time.Now()
	for _, s := range e.sessions {
		if s.Outcome != nil {
			continue
		}
		if s.Config.TimeoutSeconds <= 0 {
			continue
		}
		deadline := s.CreatedAt.Add(time.Duration(s.Config.TimeoutSeconds) * time.Second)
		if now.After(deadline) {
			s.Outcome = &Outcome{
				Decision: DecisionUncertain,
				Reason:   "session expired",
			}
			t := now
			s.ClosedAt = &t
			expired++
		}
	}
	return expired
}

// RoleWeight returns the weight for a known role name.
func RoleWeight(role string) float64 {
	if w, ok := roleWeights[role]; ok {
		return w
	}
	return 1.0
}

// ConfidenceAdjust applies a Bayesian-style adjustment to confidence
// based on the number of confirming vs total votes.
func ConfidenceAdjust(confirms, total int, rawConfidence float64) float64 {
	if total == 0 {
		return 0
	}
	ratio := float64(confirms) / float64(total)
	return rawConfidence * (1 - math.Exp(-2*ratio*float64(total)))
}
