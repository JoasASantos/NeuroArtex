package subscription

import (
	"context"
	"fmt"
	"sync"
	"time"
)

type Session struct {
	ID         string       `json:"id"`
	Provider   string       `json:"provider"`
	State      SessionState `json:"state"`
	CreatedAt  time.Time    `json:"created_at"`
	LastActive time.Time    `json:"last_active"`
	TaskCount  int          `json:"task_count"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

type SessionState string
const (
	SessionCreated      SessionState = "created"
	SessionConnected    SessionState = "connected"
	SessionDisconnected SessionState = "disconnected"
	SessionError        SessionState = "error"
)

type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
	registry *Registry
	nextID   int
}

func NewSessionManager(registry *Registry) *SessionManager {
	return &SessionManager{sessions: make(map[string]*Session), registry: registry}
}

func (m *SessionManager) Create(providerName string) (*Session, error) {
	m.mu.Lock(); defer m.mu.Unlock()
	if _, ok := m.registry.Get(providerName); !ok { return nil, fmt.Errorf("provider %q not registered", providerName) }
	m.nextID++
	s := &Session{ID: fmt.Sprintf("sess-%s-%04d", providerName, m.nextID), Provider: providerName, State: SessionCreated, CreatedAt: time.Now(), LastActive: time.Now(), Metadata: make(map[string]string)}
	m.sessions[s.ID] = s
	return s, nil
}

func (m *SessionManager) Connect(ctx context.Context, sessionID string) error {
	m.mu.Lock()
	session, ok := m.sessions[sessionID]
	if !ok { m.mu.Unlock(); return fmt.Errorf("session %q not found", sessionID) }
	providerName := session.Provider
	m.mu.Unlock()
	iface, err := m.registry.Activate(providerName)
	if err != nil { return err }
	if err := iface.Connect(ctx); err != nil { m.mu.Lock(); session.State = SessionError; m.mu.Unlock(); return err }
	m.mu.Lock(); session.State = SessionConnected; session.LastActive = time.Now(); m.mu.Unlock()
	return nil
}

func (m *SessionManager) Disconnect(sessionID string) error {
	m.mu.Lock(); defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok { return fmt.Errorf("session %q not found", sessionID) }
	s.State = SessionDisconnected; s.LastActive = time.Now()
	return nil
}

func (m *SessionManager) Get(sessionID string) (*Session, error) {
	m.mu.RLock(); defer m.mu.RUnlock()
	s, ok := m.sessions[sessionID]
	if !ok { return nil, fmt.Errorf("session %q not found", sessionID) }
	return s, nil
}

func (m *SessionManager) List() []*Session {
	m.mu.RLock(); defer m.mu.RUnlock()
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions { out = append(out, s) }
	return out
}

func (m *SessionManager) RecordActivity(sessionID string) {
	m.mu.Lock(); defer m.mu.Unlock()
	if s, ok := m.sessions[sessionID]; ok { s.LastActive = time.Now(); s.TaskCount++ }
}

func (m *SessionManager) Cleanup(maxInactive time.Duration) int {
	m.mu.Lock(); defer m.mu.Unlock()
	cutoff := time.Now().Add(-maxInactive); removed := 0
	for id, s := range m.sessions {
		if s.LastActive.Before(cutoff) && s.State != SessionConnected { delete(m.sessions, id); removed++ }
	}
	return removed
}

func (m *SessionManager) Destroy(sessionID string) error {
	m.mu.Lock(); defer m.mu.Unlock()
	if _, ok := m.sessions[sessionID]; !ok { return fmt.Errorf("session %q not found", sessionID) }
	delete(m.sessions, sessionID); return nil
}
