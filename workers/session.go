package workers

import (
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
)

// SessionStatus tracks the lifecycle of a work session.
type SessionStatus string

const (
	SessionActive    SessionStatus = "active"
	SessionPaused    SessionStatus = "paused"
	SessionResumed   SessionStatus = "resumed"
	SessionCompleted SessionStatus = "completed"
)

// Message represents one turn in a session's conversation.
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	Timestamp  time.Time  `json:"timestamp"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	TokensUsed int        `json:"tokens_used,omitempty"`
}

// ToolCall records a single tool invocation within a message.
type ToolCall struct {
	Name     string        `json:"name"`
	Input    string        `json:"input"`
	Output   string        `json:"output,omitempty"`
	Duration time.Duration `json:"duration,omitempty"`
}

// SessionCheckpoint snapshots session state so work can be resumed.
type SessionCheckpoint struct {
	ID               string         `json:"id"`
	SessionID        string         `json:"session_id"`
	CreatedAt        time.Time      `json:"created_at"`
	State            map[string]any `json:"state"`
	LastMessageIndex int            `json:"last_message_index"`
	Summary          string         `json:"summary"`
}

// WorkSession tracks a worker's ongoing task with full conversation context.
type WorkSession struct {
	ID                  string              `json:"id"`
	WorkerType          WorkerType          `json:"worker_type"`
	Model               string              `json:"model"`
	StartedAt           time.Time           `json:"started_at"`
	LastActivityAt      time.Time           `json:"last_activity_at"`
	ConversationHistory []Message           `json:"conversation_history"`
	State               map[string]any      `json:"state"`
	Checkpoint          *SessionCheckpoint  `json:"checkpoint,omitempty"`
	Status              SessionStatus       `json:"status"`
}

// SessionStore persists sessions and checkpoints.
type SessionStore interface {
	Save(session *WorkSession) error
	Load(id string) (*WorkSession, error)
	List(filter func(*WorkSession) bool) ([]*WorkSession, error)
	Delete(id string) error
	SaveCheckpoint(cp *SessionCheckpoint) error
	LoadCheckpoint(sessionID string) (*SessionCheckpoint, error)
}

// MemorySessionStore is an in-memory implementation of SessionStore.
type MemorySessionStore struct {
	mu          sync.RWMutex
	sessions    map[string]*WorkSession
	checkpoints map[string]*SessionCheckpoint // keyed by session ID (latest wins)
}

// NewMemorySessionStore creates an empty in-memory store.
func NewMemorySessionStore() *MemorySessionStore {
	return &MemorySessionStore{
		sessions:    make(map[string]*WorkSession),
		checkpoints: make(map[string]*SessionCheckpoint),
	}
}

func (m *MemorySessionStore) Save(s *WorkSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	return nil
}

func (m *MemorySessionStore) Load(id string) (*WorkSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, fmt.Errorf("session %s not found", id)
	}
	return s, nil
}

func (m *MemorySessionStore) List(filter func(*WorkSession) bool) ([]*WorkSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*WorkSession
	for _, s := range m.sessions {
		if filter == nil || filter(s) {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *MemorySessionStore) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	delete(m.checkpoints, id)
	return nil
}

func (m *MemorySessionStore) SaveCheckpoint(cp *SessionCheckpoint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.checkpoints[cp.SessionID] = cp
	return nil
}

func (m *MemorySessionStore) LoadCheckpoint(sessionID string) (*SessionCheckpoint, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp, ok := m.checkpoints[sessionID]
	if !ok {
		return nil, fmt.Errorf("no checkpoint for session %s", sessionID)
	}
	return cp, nil
}

// SessionManager handles session lifecycle.
type SessionManager struct {
	mu     sync.RWMutex
	store  SessionStore
	active map[string]*WorkSession
	logger *slog.Logger
}

// NewSessionManager creates a manager backed by the given store.
func NewSessionManager(store SessionStore, logger *slog.Logger) *SessionManager {
	if store == nil {
		store = NewMemorySessionStore()
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &SessionManager{
		store:  store,
		active: make(map[string]*WorkSession),
		logger: logger,
	}
}

// Create starts a new session.
func (sm *SessionManager) Create(wtype WorkerType, model string) *WorkSession {
	now := time.Now()
	s := &WorkSession{
		ID:                  fmt.Sprintf("sess-%s", uuid.New().String()[:8]),
		WorkerType:          wtype,
		Model:               model,
		StartedAt:           now,
		LastActivityAt:      now,
		ConversationHistory: make([]Message, 0),
		State:               make(map[string]any),
		Status:              SessionActive,
	}
	sm.mu.Lock()
	sm.active[s.ID] = s
	sm.mu.Unlock()
	_ = sm.store.Save(s)
	sm.logger.Info("session created", "id", s.ID, "type", wtype, "model", model)
	return s
}

// AddMessage appends a message to a session's conversation history.
func (sm *SessionManager) AddMessage(sessionID string, msg Message) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	s, ok := sm.active[sessionID]
	if !ok {
		return fmt.Errorf("session %s not active", sessionID)
	}
	if msg.Timestamp.IsZero() {
		msg.Timestamp = time.Now()
	}
	s.ConversationHistory = append(s.ConversationHistory, msg)
	s.LastActivityAt = msg.Timestamp
	_ = sm.store.Save(s)
	return nil
}

// SetState sets a key-value pair in the session's state map.
func (sm *SessionManager) SetState(sessionID, key string, value any) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	s, ok := sm.active[sessionID]
	if !ok {
		return fmt.Errorf("session %s not active", sessionID)
	}
	s.State[key] = value
	s.LastActivityAt = time.Now()
	return nil
}

// Checkpoint snapshots the session so it can be resumed from this point.
func (sm *SessionManager) Checkpoint(sessionID string) (*SessionCheckpoint, error) {
	sm.mu.RLock()
	s, ok := sm.active[sessionID]
	sm.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("session %s not active", sessionID)
	}

	stateCopy := make(map[string]any, len(s.State))
	for k, v := range s.State {
		stateCopy[k] = v
	}

	summary := ""
	if n := len(s.ConversationHistory); n > 0 {
		last := s.ConversationHistory[n-1]
		summary = fmt.Sprintf("%d messages; last role=%s at %s",
			n, last.Role, last.Timestamp.Format(time.RFC3339))
	}

	cp := &SessionCheckpoint{
		ID:               fmt.Sprintf("cp-%s", uuid.New().String()[:8]),
		SessionID:        sessionID,
		CreatedAt:        time.Now(),
		State:            stateCopy,
		LastMessageIndex: len(s.ConversationHistory) - 1,
		Summary:          summary,
	}

	sm.mu.Lock()
	s.Checkpoint = cp
	sm.mu.Unlock()

	if err := sm.store.SaveCheckpoint(cp); err != nil {
		return nil, fmt.Errorf("checkpoint save failed: %w", err)
	}
	sm.logger.Info("session checkpointed", "session", sessionID, "checkpoint", cp.ID)
	return cp, nil
}

// Resume restores a session from its latest checkpoint.
func (sm *SessionManager) Resume(sessionID string) (*WorkSession, error) {
	s, err := sm.store.Load(sessionID)
	if err != nil {
		return nil, fmt.Errorf("resume: %w", err)
	}

	cp, cpErr := sm.store.LoadCheckpoint(sessionID)
	if cpErr == nil && cp != nil {
		s.Checkpoint = cp
		for k, v := range cp.State {
			s.State[k] = v
		}
		if cp.LastMessageIndex >= 0 && cp.LastMessageIndex < len(s.ConversationHistory)-1 {
			s.ConversationHistory = s.ConversationHistory[:cp.LastMessageIndex+1]
		}
	}

	s.Status = SessionResumed
	s.LastActivityAt = time.Now()

	sm.mu.Lock()
	sm.active[s.ID] = s
	sm.mu.Unlock()
	_ = sm.store.Save(s)

	sm.logger.Info("session resumed", "id", sessionID, "messages", len(s.ConversationHistory))
	return s, nil
}

// Pause pauses a session without losing state.
func (sm *SessionManager) Pause(sessionID string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	s, ok := sm.active[sessionID]
	if !ok {
		return fmt.Errorf("session %s not active", sessionID)
	}
	s.Status = SessionPaused
	s.LastActivityAt = time.Now()
	_ = sm.store.Save(s)
	sm.logger.Info("session paused", "id", sessionID)
	return nil
}

// Complete marks a session as finished.
func (sm *SessionManager) Complete(sessionID string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	s, ok := sm.active[sessionID]
	if !ok {
		return fmt.Errorf("session %s not active", sessionID)
	}
	s.Status = SessionCompleted
	s.LastActivityAt = time.Now()
	_ = sm.store.Save(s)
	delete(sm.active, sessionID)
	sm.logger.Info("session completed", "id", sessionID)
	return nil
}

// Get returns a session by ID from the active set.
func (sm *SessionManager) Get(sessionID string) (*WorkSession, error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	s, ok := sm.active[sessionID]
	if !ok {
		return nil, fmt.Errorf("session %s not active", sessionID)
	}
	return s, nil
}

// ActiveSessions returns all sessions that are currently active or paused.
func (sm *SessionManager) ActiveSessions() []*WorkSession {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	out := make([]*WorkSession, 0, len(sm.active))
	for _, s := range sm.active {
		out = append(out, s)
	}
	return out
}

// Cleanup removes completed sessions older than maxAge.
func (sm *SessionManager) Cleanup(maxAge time.Duration) int {
	cutoff := time.Now().Add(-maxAge)
	all, err := sm.store.List(func(s *WorkSession) bool {
		return s.Status == SessionCompleted && s.LastActivityAt.Before(cutoff)
	})
	if err != nil {
		return 0
	}
	removed := 0
	for _, s := range all {
		if err := sm.store.Delete(s.ID); err == nil {
			removed++
		}
	}
	if removed > 0 {
		sm.logger.Info("sessions cleaned up", "removed", removed, "older_than", maxAge)
	}
	return removed
}
