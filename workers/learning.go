package workers

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"
)

type LessonType string

const (
	LessonSuccess    LessonType = "success"
	LessonFailure    LessonType = "failure"
	LessonPattern    LessonType = "pattern"
	LessonOptimize   LessonType = "optimization"
	LessonFPReduct   LessonType = "false_positive_reduction"
)

type Lesson struct {
	ID             string          `json:"id"`
	Type           LessonType      `json:"type"`
	EngagementType string          `json:"engagement_type"`
	TargetType     string          `json:"target_type"`
	Technique      string          `json:"technique"`
	Description    string          `json:"description"`
	Context        json.RawMessage `json:"context,omitempty"`
	Outcome        string          `json:"outcome"`
	Confidence     float64         `json:"confidence"`
	UseCount       int             `json:"use_count"`
	SuccessRate    float64         `json:"success_rate"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

type LessonQuery struct {
	Type           LessonType `json:"type,omitempty"`
	EngagementType string     `json:"engagement_type,omitempty"`
	TargetType     string     `json:"target_type,omitempty"`
	MinConfidence  float64    `json:"min_confidence,omitempty"`
	Limit          int        `json:"limit,omitempty"`
}

type Recommendation struct {
	LessonID    string  `json:"lesson_id"`
	Technique   string  `json:"technique"`
	Description string  `json:"description"`
	Confidence  float64 `json:"confidence"`
	SuccessRate float64 `json:"success_rate"`
	Reason      string  `json:"reason"`
}

type LearningEngine struct {
	lessons    map[string]*Lesson
	byTechnique map[string][]string // technique -> lesson IDs
	mu         sync.RWMutex
	logger     *slog.Logger
}

func NewLearningEngine(logger *slog.Logger) *LearningEngine {
	if logger == nil {
		logger = slog.Default()
	}
	return &LearningEngine{
		lessons:     make(map[string]*Lesson),
		byTechnique: make(map[string][]string),
		logger:      logger,
	}
}

func (e *LearningEngine) Record(lesson *Lesson) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if lesson.ID == "" {
		lesson.ID = fmt.Sprintf("lesson-%d", time.Now().UnixNano())
	}
	if lesson.CreatedAt.IsZero() {
		lesson.CreatedAt = time.Now()
	}
	lesson.UpdatedAt = time.Now()
	if lesson.UseCount == 0 {
		lesson.UseCount = 1
	}

	e.lessons[lesson.ID] = lesson
	e.byTechnique[lesson.Technique] = append(e.byTechnique[lesson.Technique], lesson.ID)
	e.logger.Info("lesson recorded", "id", lesson.ID, "type", lesson.Type, "technique", lesson.Technique)
	return nil
}

func (e *LearningEngine) RecordOutcome(technique, engType, targetType, outcome string, success bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, id := range e.byTechnique[technique] {
		lesson := e.lessons[id]
		if lesson.EngagementType == engType || lesson.EngagementType == "" {
			lesson.UseCount++
			if success {
				lesson.SuccessRate = (lesson.SuccessRate*float64(lesson.UseCount-1) + 1.0) / float64(lesson.UseCount)
			} else {
				lesson.SuccessRate = lesson.SuccessRate * float64(lesson.UseCount-1) / float64(lesson.UseCount)
			}
			lesson.UpdatedAt = time.Now()
			return
		}
	}

	lt := LessonSuccess
	if !success {
		lt = LessonFailure
	}
	lesson := &Lesson{
		ID:             fmt.Sprintf("lesson-%d", time.Now().UnixNano()),
		Type:           lt,
		EngagementType: engType,
		TargetType:     targetType,
		Technique:      technique,
		Outcome:        outcome,
		Confidence:     0.5,
		UseCount:       1,
		SuccessRate:    0,
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}
	if success {
		lesson.SuccessRate = 1.0
	}
	e.lessons[lesson.ID] = lesson
	e.byTechnique[technique] = append(e.byTechnique[technique], lesson.ID)
}

func (e *LearningEngine) Recommend(engType, targetType string, limit int) []Recommendation {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if limit <= 0 {
		limit = 10
	}

	type scored struct {
		lesson *Lesson
		score  float64
	}

	var candidates []scored
	for _, lesson := range e.lessons {
		if lesson.Type == LessonFailure && lesson.SuccessRate < 0.2 {
			continue
		}
		typeMatch := 1.0
		if lesson.EngagementType != "" && lesson.EngagementType != engType {
			typeMatch = 0.5
		}
		targetMatch := 1.0
		if lesson.TargetType != "" && lesson.TargetType != targetType {
			targetMatch = 0.7
		}
		score := lesson.SuccessRate * lesson.Confidence * typeMatch * targetMatch
		if lesson.UseCount > 5 {
			score *= 1.1
		}
		candidates = append(candidates, scored{lesson: lesson, score: score})
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].score > candidates[j].score
	})

	var recs []Recommendation
	seen := make(map[string]bool)
	for _, c := range candidates {
		if seen[c.lesson.Technique] {
			continue
		}
		seen[c.lesson.Technique] = true
		recs = append(recs, Recommendation{
			LessonID:    c.lesson.ID,
			Technique:   c.lesson.Technique,
			Description: c.lesson.Description,
			Confidence:  c.lesson.Confidence,
			SuccessRate: c.lesson.SuccessRate,
			Reason:      fmt.Sprintf("%.0f%% success across %d uses for %s", c.lesson.SuccessRate*100, c.lesson.UseCount, c.lesson.EngagementType),
		})
		if len(recs) >= limit {
			break
		}
	}
	return recs
}

func (e *LearningEngine) Query(q LessonQuery) []*Lesson {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var results []*Lesson
	for _, lesson := range e.lessons {
		if q.Type != "" && lesson.Type != q.Type {
			continue
		}
		if q.EngagementType != "" && lesson.EngagementType != q.EngagementType {
			continue
		}
		if q.TargetType != "" && lesson.TargetType != q.TargetType {
			continue
		}
		if q.MinConfidence > 0 && lesson.Confidence < q.MinConfidence {
			continue
		}
		results = append(results, lesson)
		if q.Limit > 0 && len(results) >= q.Limit {
			break
		}
	}
	return results
}

func (e *LearningEngine) FalsePositivePatterns() []*Lesson {
	return e.Query(LessonQuery{Type: LessonFPReduct})
}

func (e *LearningEngine) Stats() map[string]interface{} {
	e.mu.RLock()
	defer e.mu.RUnlock()
	byType := make(map[string]int)
	var totalSuccess, totalUse float64
	for _, l := range e.lessons {
		byType[string(l.Type)]++
		totalSuccess += l.SuccessRate * float64(l.UseCount)
		totalUse += float64(l.UseCount)
	}
	avgSuccess := 0.0
	if totalUse > 0 {
		avgSuccess = totalSuccess / totalUse
	}
	return map[string]interface{}{
		"total_lessons":    len(e.lessons),
		"by_type":          byType,
		"unique_techniques": len(e.byTechnique),
		"avg_success_rate": avgSuccess,
	}
}
