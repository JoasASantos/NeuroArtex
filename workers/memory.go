package workers

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

type MemoryType string

const (
	MemoryFinding     MemoryType = "finding"
	MemoryTechnique   MemoryType = "technique"
	MemoryCredential  MemoryType = "credential"
	MemoryTarget      MemoryType = "target"
	MemoryDecision    MemoryType = "decision"
	MemoryLearning    MemoryType = "learning"
	MemoryContext     MemoryType = "context"
)

type MemoryEntry struct {
	ID          string            `json:"id"`
	Type        MemoryType        `json:"type"`
	SessionID   string            `json:"session_id"`
	WorkerID    string            `json:"worker_id"`
	Key         string            `json:"key"`
	Value       json.RawMessage   `json:"value"`
	Tags        []string          `json:"tags"`
	Confidence  float64           `json:"confidence"`
	AccessCount int               `json:"access_count"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
	ExpiresAt   *time.Time        `json:"expires_at,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	SharedWith  []string          `json:"shared_with,omitempty"`
}

type MemoryQuery struct {
	Type      MemoryType `json:"type,omitempty"`
	SessionID string     `json:"session_id,omitempty"`
	WorkerID  string     `json:"worker_id,omitempty"`
	Tags      []string   `json:"tags,omitempty"`
	KeyPrefix string     `json:"key_prefix,omitempty"`
	Limit     int        `json:"limit,omitempty"`
}

type MemoryStats struct {
	TotalEntries    int            `json:"total_entries"`
	ByType          map[string]int `json:"by_type"`
	SharedEntries   int            `json:"shared_entries"`
	ExpiredPurged   int            `json:"expired_purged"`
}

type PersistentMemory struct {
	entries map[string]*MemoryEntry
	byKey   map[string]string // key -> entry ID
	mu      sync.RWMutex
	logger  *slog.Logger
}

func NewPersistentMemory(logger *slog.Logger) *PersistentMemory {
	if logger == nil {
		logger = slog.Default()
	}
	return &PersistentMemory{
		entries: make(map[string]*MemoryEntry),
		byKey:   make(map[string]string),
		logger:  logger,
	}
}

func (m *PersistentMemory) Store(entry *MemoryEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if entry.ID == "" {
		entry.ID = fmt.Sprintf("mem-%d", time.Now().UnixNano())
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now()
	}
	entry.UpdatedAt = time.Now()
	if entry.Metadata == nil {
		entry.Metadata = make(map[string]string)
	}

	m.entries[entry.ID] = entry
	compositeKey := fmt.Sprintf("%s:%s:%s", entry.SessionID, entry.WorkerID, entry.Key)
	m.byKey[compositeKey] = entry.ID
	m.logger.Info("memory stored", "id", entry.ID, "type", entry.Type, "key", entry.Key)
	return nil
}

func (m *PersistentMemory) Get(id string) *MemoryEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.entries[id]; ok {
		e.AccessCount++
		return e
	}
	return nil
}

func (m *PersistentMemory) GetByKey(sessionID, workerID, key string) *MemoryEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	compositeKey := fmt.Sprintf("%s:%s:%s", sessionID, workerID, key)
	if id, ok := m.byKey[compositeKey]; ok {
		if e, ok := m.entries[id]; ok {
			e.AccessCount++
			return e
		}
	}
	return nil
}

func (m *PersistentMemory) Query(q MemoryQuery) []*MemoryEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var results []*MemoryEntry
	now := time.Now()

	for _, e := range m.entries {
		if e.ExpiresAt != nil && now.After(*e.ExpiresAt) {
			continue
		}
		if q.Type != "" && e.Type != q.Type {
			continue
		}
		if q.SessionID != "" && e.SessionID != q.SessionID {
			continue
		}
		if q.WorkerID != "" && e.WorkerID != q.WorkerID {
			continue
		}
		if q.KeyPrefix != "" && len(e.Key) < len(q.KeyPrefix) {
			continue
		}
		if q.KeyPrefix != "" && e.Key[:len(q.KeyPrefix)] != q.KeyPrefix {
			continue
		}
		if len(q.Tags) > 0 {
			matched := false
			for _, qt := range q.Tags {
				for _, et := range e.Tags {
					if qt == et {
						matched = true
						break
					}
				}
				if matched {
					break
				}
			}
			if !matched {
				continue
			}
		}
		results = append(results, e)
		if q.Limit > 0 && len(results) >= q.Limit {
			break
		}
	}
	return results
}

func (m *PersistentMemory) Share(entryID string, workerIDs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[entryID]
	if !ok {
		return fmt.Errorf("entry %s not found", entryID)
	}
	seen := make(map[string]bool)
	for _, id := range e.SharedWith {
		seen[id] = true
	}
	for _, id := range workerIDs {
		if !seen[id] {
			e.SharedWith = append(e.SharedWith, id)
			seen[id] = true
		}
	}
	e.UpdatedAt = time.Now()
	return nil
}

func (m *PersistentMemory) ShareAll(sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.entries {
		if e.SessionID == sessionID {
			e.SharedWith = []string{"*"}
			e.UpdatedAt = time.Now()
		}
	}
	return nil
}

func (m *PersistentMemory) GetShared(workerID string) []*MemoryEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var results []*MemoryEntry
	now := time.Now()
	for _, e := range m.entries {
		if e.ExpiresAt != nil && now.After(*e.ExpiresAt) {
			continue
		}
		for _, sw := range e.SharedWith {
			if sw == "*" || sw == workerID {
				results = append(results, e)
				break
			}
		}
	}
	return results
}

func (m *PersistentMemory) PurgeExpired() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	purged := 0
	for id, e := range m.entries {
		if e.ExpiresAt != nil && now.After(*e.ExpiresAt) {
			compositeKey := fmt.Sprintf("%s:%s:%s", e.SessionID, e.WorkerID, e.Key)
			delete(m.byKey, compositeKey)
			delete(m.entries, id)
			purged++
		}
	}
	return purged
}

func (m *PersistentMemory) Stats() MemoryStats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := MemoryStats{
		ByType: make(map[string]int),
	}
	for _, e := range m.entries {
		s.TotalEntries++
		s.ByType[string(e.Type)]++
		if len(e.SharedWith) > 0 {
			s.SharedEntries++
		}
	}
	return s
}

func (m *PersistentMemory) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[id]
	if !ok {
		return fmt.Errorf("entry %s not found", id)
	}
	compositeKey := fmt.Sprintf("%s:%s:%s", e.SessionID, e.WorkerID, e.Key)
	delete(m.byKey, compositeKey)
	delete(m.entries, id)
	return nil
}
