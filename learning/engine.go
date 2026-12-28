package learning

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

type LessonCategory string

const (
	CatTechniqueSuccess    LessonCategory = "technique_success"
	CatTechniqueFailure    LessonCategory = "technique_failure"
	CatFalsePositivePattern LessonCategory = "false_positive_pattern"
	CatEvasionEffective    LessonCategory = "evasion_effectiveness"
	CatToolPreference      LessonCategory = "tool_preference"
	CatTargetBehavior      LessonCategory = "target_behavior"
	CatDetectionAvoidance  LessonCategory = "detection_avoidance"
	CatOptimization        LessonCategory = "optimization"
	CatNewAttackPath       LessonCategory = "new_attack_path"
)

type Lesson struct {
	ID            string         `json:"id"`
	EngagementID  string         `json:"engagement_id,omitempty"`
	Category      LessonCategory `json:"category"`
	Summary       string         `json:"summary"`
	Details       map[string]any `json:"details"`
	Context       map[string]any `json:"context"`
	ApplicableTo  []string       `json:"applicable_to"`
	Effectiveness float64        `json:"effectiveness"`
	TimesApplied  int            `json:"times_applied"`
	LastAppliedAt *time.Time     `json:"last_applied_at,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

type Pattern struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	LessonIDs    []string `json:"lesson_ids"`
	Frequency    int      `json:"frequency"`
	Confidence   float64  `json:"confidence"`
	Tags         []string `json:"tags"`
	Suggestion   string   `json:"suggestion"`
}

type TechniqueSuggestion struct {
	TechniqueID   string  `json:"technique_id"`
	Name          string  `json:"name"`
	Reason        string  `json:"reason"`
	Score         float64 `json:"score"`
	BasedOnLesson string  `json:"based_on_lesson"`
}

type EngagementOutcome struct {
	EngagementID   string            `json:"engagement_id"`
	TargetType     string            `json:"target_type"`
	Techniques     []TechniqueResult `json:"techniques"`
	Findings       []FindingResult   `json:"findings"`
	ToolsUsed      []ToolUsage       `json:"tools_used"`
	Duration       time.Duration     `json:"duration"`
	OverallSuccess bool              `json:"overall_success"`
}

type TechniqueResult struct {
	TechniqueID string  `json:"technique_id"`
	Name        string  `json:"name"`
	Succeeded   bool    `json:"succeeded"`
	Duration    int64   `json:"duration_ms"`
	Output      string  `json:"output,omitempty"`
	ErrorMsg    string  `json:"error,omitempty"`
}

type FindingResult struct {
	ID            string  `json:"id"`
	Severity      string  `json:"severity"`
	Validated     bool    `json:"validated"`
	FalsePositive bool    `json:"false_positive"`
	Exploitable   bool    `json:"exploitable"`
	Confidence    float64 `json:"confidence"`
}

type ToolUsage struct {
	Tool      string  `json:"tool"`
	Command   string  `json:"command"`
	Succeeded bool    `json:"succeeded"`
	Duration  int64   `json:"duration_ms"`
}

type LearningEngine struct {
	lessons  map[string]*Lesson
	patterns map[string]*Pattern
	mu       sync.RWMutex
	logger   *slog.Logger
}

func NewLearningEngine(logger *slog.Logger) *LearningEngine {
	if logger == nil {
		logger = slog.Default()
	}
	return &LearningEngine{
		lessons:  make(map[string]*Lesson),
		patterns: make(map[string]*Pattern),
		logger:   logger,
	}
}

func (e *LearningEngine) RecordLesson(lesson Lesson) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if lesson.ID == "" {
		lesson.ID = uuid.New().String()
	}
	now := time.Now()
	lesson.CreatedAt = now
	lesson.UpdatedAt = now

	e.lessons[lesson.ID] = &lesson
	e.logger.Info("lesson recorded", "id", lesson.ID, "category", lesson.Category, "summary", lesson.Summary)
	return lesson.ID, nil
}

func (e *LearningEngine) LearnFromEngagement(outcome EngagementOutcome) ([]string, error) {
	var lessonIDs []string

	for _, tech := range outcome.Techniques {
		cat := CatTechniqueSuccess
		if !tech.Succeeded {
			cat = CatTechniqueFailure
		}
		lesson := Lesson{
			EngagementID: outcome.EngagementID,
			Category:     cat,
			Summary:      fmt.Sprintf("Technique %s %s against %s", tech.Name, successStr(tech.Succeeded), outcome.TargetType),
			Details: map[string]any{
				"technique_id": tech.TechniqueID,
				"duration_ms":  tech.Duration,
				"error":        tech.ErrorMsg,
			},
			Context: map[string]any{
				"target_type":     outcome.TargetType,
				"engagement_id":   outcome.EngagementID,
				"overall_success": outcome.OverallSuccess,
			},
			ApplicableTo:  []string{outcome.TargetType, tech.TechniqueID},
			Effectiveness: boolToFloat(tech.Succeeded),
		}
		id, err := e.RecordLesson(lesson)
		if err != nil {
			return lessonIDs, fmt.Errorf("recording technique lesson: %w", err)
		}
		lessonIDs = append(lessonIDs, id)
	}

	fpCount := 0
	for _, f := range outcome.Findings {
		if f.FalsePositive {
			fpCount++
		}
	}
	if fpCount > 0 {
		lesson := Lesson{
			EngagementID: outcome.EngagementID,
			Category:     CatFalsePositivePattern,
			Summary:      fmt.Sprintf("%d false positives detected in %s engagement", fpCount, outcome.TargetType),
			Details: map[string]any{
				"false_positive_count": fpCount,
				"total_findings":      len(outcome.Findings),
				"fp_rate":             float64(fpCount) / float64(max(len(outcome.Findings), 1)),
			},
			ApplicableTo:  []string{outcome.TargetType},
			Effectiveness: 1.0 - float64(fpCount)/float64(max(len(outcome.Findings), 1)),
		}
		id, _ := e.RecordLesson(lesson)
		lessonIDs = append(lessonIDs, id)
	}

	toolSuccessMap := make(map[string][]bool)
	for _, tu := range outcome.ToolsUsed {
		toolSuccessMap[tu.Tool] = append(toolSuccessMap[tu.Tool], tu.Succeeded)
	}
	for tool, results := range toolSuccessMap {
		successes := 0
		for _, r := range results {
			if r {
				successes++
			}
		}
		rate := float64(successes) / float64(len(results))
		lesson := Lesson{
			EngagementID: outcome.EngagementID,
			Category:     CatToolPreference,
			Summary:      fmt.Sprintf("Tool %s had %.0f%% success rate against %s", tool, rate*100, outcome.TargetType),
			Details: map[string]any{
				"tool":          tool,
				"total_uses":    len(results),
				"successes":     successes,
				"success_rate":  rate,
			},
			ApplicableTo:  []string{outcome.TargetType, tool},
			Effectiveness: rate,
		}
		id, _ := e.RecordLesson(lesson)
		lessonIDs = append(lessonIDs, id)
	}

	return lessonIDs, nil
}

func (e *LearningEngine) SuggestTechniques(targetType string, limit int) []TechniqueSuggestion {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if limit <= 0 {
		limit = 10
	}

	techniqueScores := make(map[string]*TechniqueSuggestion)

	for _, lesson := range e.lessons {
		if lesson.Category != CatTechniqueSuccess && lesson.Category != CatTechniqueFailure {
			continue
		}
		applicable := false
		for _, a := range lesson.ApplicableTo {
			if strings.EqualFold(a, targetType) {
				applicable = true
				break
			}
		}
		if !applicable {
			continue
		}

		techID, _ := lesson.Details["technique_id"].(string)
		if techID == "" {
			continue
		}

		existing, ok := techniqueScores[techID]
		if !ok {
			existing = &TechniqueSuggestion{
				TechniqueID:   techID,
				Name:          lesson.Summary,
				BasedOnLesson: lesson.ID,
			}
			techniqueScores[techID] = existing
		}

		if lesson.Category == CatTechniqueSuccess {
			existing.Score += lesson.Effectiveness
		} else {
			existing.Score -= 0.5
		}
	}

	var suggestions []TechniqueSuggestion
	for _, s := range techniqueScores {
		if s.Score > 0 {
			s.Reason = fmt.Sprintf("Score %.2f based on past engagements against %s", s.Score, targetType)
			suggestions = append(suggestions, *s)
		}
	}

	sort.Slice(suggestions, func(i, j int) bool {
		return suggestions[i].Score > suggestions[j].Score
	})

	if len(suggestions) > limit {
		suggestions = suggestions[:limit]
	}
	return suggestions
}

func (e *LearningEngine) IdentifyPatterns(minFrequency int) []Pattern {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if minFrequency <= 0 {
		minFrequency = 2
	}

	categoryCount := make(map[LessonCategory][]string)
	for _, lesson := range e.lessons {
		categoryCount[lesson.Category] = append(categoryCount[lesson.Category], lesson.ID)
	}

	var patterns []Pattern
	for cat, ids := range categoryCount {
		if len(ids) < minFrequency {
			continue
		}
		p := Pattern{
			ID:          uuid.New().String(),
			Name:        fmt.Sprintf("Recurring %s pattern", cat),
			Description: fmt.Sprintf("Observed %d instances of %s across engagements", len(ids), cat),
			LessonIDs:   ids,
			Frequency:   len(ids),
			Confidence:  min(float64(len(ids))/10.0, 1.0),
			Tags:        []string{string(cat)},
		}

		switch cat {
		case CatFalsePositivePattern:
			p.Suggestion = "Consider adding validation gates for similar findings to reduce false positives"
		case CatTechniqueFailure:
			p.Suggestion = "Review failed techniques and consider alternative approaches for similar targets"
		case CatTechniqueSuccess:
			p.Suggestion = "These techniques have proven effective; prioritize them in similar engagements"
		case CatToolPreference:
			p.Suggestion = "Use the highest-performing tools first for similar target types"
		case CatNewAttackPath:
			p.Suggestion = "New attack paths discovered; integrate into kill chain planning"
		default:
			p.Suggestion = "Review these lessons for actionable improvements"
		}
		patterns = append(patterns, p)
	}

	sort.Slice(patterns, func(i, j int) bool {
		return patterns[i].Frequency > patterns[j].Frequency
	})
	return patterns
}

func (e *LearningEngine) GetToolRecommendation(targetType, taskType string) []string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	toolScores := make(map[string]float64)
	for _, lesson := range e.lessons {
		if lesson.Category != CatToolPreference {
			continue
		}
		applicable := false
		for _, a := range lesson.ApplicableTo {
			if strings.EqualFold(a, targetType) {
				applicable = true
				break
			}
		}
		if !applicable {
			continue
		}
		tool, _ := lesson.Details["tool"].(string)
		rate, _ := lesson.Details["success_rate"].(float64)
		if tool != "" {
			toolScores[tool] += rate
		}
	}

	type kv struct {
		tool  string
		score float64
	}
	var sorted []kv
	for t, s := range toolScores {
		sorted = append(sorted, kv{t, s})
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].score > sorted[j].score })

	var result []string
	for _, item := range sorted {
		result = append(result, item.tool)
	}
	return result
}

func (e *LearningEngine) GetLessons(category LessonCategory, limit int) []*Lesson {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if limit <= 0 {
		limit = 50
	}

	var results []*Lesson
	for _, l := range e.lessons {
		if category != "" && l.Category != category {
			continue
		}
		results = append(results, l)
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].CreatedAt.After(results[j].CreatedAt)
	})

	if len(results) > limit {
		results = results[:limit]
	}
	return results
}

func (e *LearningEngine) MarkApplied(lessonID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	lesson, ok := e.lessons[lessonID]
	if !ok {
		return fmt.Errorf("lesson %s not found", lessonID)
	}
	lesson.TimesApplied++
	now := time.Now()
	lesson.LastAppliedAt = &now
	lesson.UpdatedAt = now
	return nil
}

func (e *LearningEngine) Stats() map[string]any {
	e.mu.RLock()
	defer e.mu.RUnlock()

	catCounts := make(map[LessonCategory]int)
	totalEffectiveness := 0.0
	count := 0
	for _, l := range e.lessons {
		catCounts[l.Category]++
		totalEffectiveness += l.Effectiveness
		count++
	}

	avgEffectiveness := 0.0
	if count > 0 {
		avgEffectiveness = totalEffectiveness / float64(count)
	}

	return map[string]any{
		"total_lessons":         count,
		"categories":            catCounts,
		"patterns":              len(e.patterns),
		"average_effectiveness": avgEffectiveness,
	}
}

func successStr(b bool) string {
	if b {
		return "succeeded"
	}
	return "failed"
}

func boolToFloat(b bool) float64 {
	if b {
		return 1.0
	}
	return 0.0
}
