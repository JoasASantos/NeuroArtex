package memory

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

type MemoryType string

const (
	MemFinding        MemoryType = "finding"
	MemTechnique      MemoryType = "technique"
	MemCredential     MemoryType = "credential"
	MemInfrastructure MemoryType = "infrastructure"
	MemRelationship   MemoryType = "relationship"
	MemLesson         MemoryType = "lesson"
	MemPattern        MemoryType = "pattern"
)

type MemoryEntry struct {
	ID           string     `json:"id"`
	Type         MemoryType `json:"type"`
	Key          string     `json:"key"`
	Value        any        `json:"value"`
	Tags         []string   `json:"tags,omitempty"`
	Source       string     `json:"source"`
	EngagementID string     `json:"engagement_id,omitempty"`
	Confidence   float64    `json:"confidence"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	AccessCount  int64      `json:"access_count"`
	SharedWith   []string   `json:"shared_with,omitempty"`
}

type MemoryRelation struct {
	ID           string    `json:"id"`
	MemoryID1    string    `json:"memory_id_1"`
	MemoryID2    string    `json:"memory_id_2"`
	Relationship string    `json:"relationship"`
	CreatedAt    time.Time `json:"created_at"`
}

type MemoryQuery struct {
	Types         []MemoryType `json:"types,omitempty"`
	Tags          []string     `json:"tags,omitempty"`
	Source        string       `json:"source,omitempty"`
	EngagementID  string       `json:"engagement_id,omitempty"`
	MinConfidence float64      `json:"min_confidence,omitempty"`
	KeyContains   string       `json:"key_contains,omitempty"`
	Limit         int          `json:"limit,omitempty"`
	Offset        int          `json:"offset,omitempty"`
	OrderBy       string       `json:"order_by,omitempty"`
}

type MemoryStore interface {
	Save(entry *MemoryEntry) error
	Get(id string) (*MemoryEntry, error)
	Search(query MemoryQuery) ([]*MemoryEntry, error)
	Update(id string, entry *MemoryEntry) error
	Delete(id string) error
	ListByType(memType MemoryType) ([]*MemoryEntry, error)
	ListByEngagement(engID string) ([]*MemoryEntry, error)
	ListShared(workerID string) ([]*MemoryEntry, error)
	Cleanup(maxAge time.Duration) (int, error)
	SaveRelation(rel *MemoryRelation) error
	GetRelations(memoryID string) ([]*MemoryRelation, error)
}

// InMemoryStore is a thread-safe in-memory implementation of MemoryStore.
type InMemoryStore struct {
	entries   map[string]*MemoryEntry
	relations map[string]*MemoryRelation
	mu        sync.RWMutex
}

func NewInMemoryStore() *InMemoryStore {
	return &InMemoryStore{
		entries:   make(map[string]*MemoryEntry),
		relations: make(map[string]*MemoryRelation),
	}
}

func (s *InMemoryStore) Save(entry *MemoryEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.ID == "" {
		entry.ID = uuid.New().String()
	}
	now := time.Now()
	entry.CreatedAt = now
	entry.UpdatedAt = now
	if entry.Confidence == 0 {
		entry.Confidence = 1.0
	}
	s.entries[entry.ID] = entry
	return nil
}

func (s *InMemoryStore) Get(id string) (*MemoryEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[id]
	if !ok {
		return nil, fmt.Errorf("memory %s not found", id)
	}
	atomic.AddInt64(&e.AccessCount, 1)
	return e, nil
}

func (s *InMemoryStore) Search(query MemoryQuery) ([]*MemoryEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var results []*MemoryEntry
	for _, e := range s.entries {
		if !matchQuery(e, query) {
			continue
		}
		results = append(results, e)
	}

	switch query.OrderBy {
	case "confidence":
		sort.Slice(results, func(i, j int) bool { return results[i].Confidence > results[j].Confidence })
	case "created_at":
		sort.Slice(results, func(i, j int) bool { return results[i].CreatedAt.After(results[j].CreatedAt) })
	case "access_count":
		sort.Slice(results, func(i, j int) bool { return results[i].AccessCount > results[j].AccessCount })
	default:
		sort.Slice(results, func(i, j int) bool { return results[i].UpdatedAt.After(results[j].UpdatedAt) })
	}

	if query.Offset > 0 && query.Offset < len(results) {
		results = results[query.Offset:]
	}
	if query.Limit > 0 && query.Limit < len(results) {
		results = results[:query.Limit]
	}
	return results, nil
}

func matchQuery(e *MemoryEntry, q MemoryQuery) bool {
	if len(q.Types) > 0 {
		found := false
		for _, t := range q.Types {
			if e.Type == t {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if q.MinConfidence > 0 && e.Confidence < q.MinConfidence {
		return false
	}
	if q.Source != "" && e.Source != q.Source {
		return false
	}
	if q.EngagementID != "" && e.EngagementID != q.EngagementID {
		return false
	}
	if q.KeyContains != "" && !strings.Contains(strings.ToLower(e.Key), strings.ToLower(q.KeyContains)) {
		return false
	}
	if len(q.Tags) > 0 {
		for _, qt := range q.Tags {
			found := false
			for _, et := range e.Tags {
				if et == qt {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	if e.ExpiresAt != nil && e.ExpiresAt.Before(time.Now()) {
		return false
	}
	return true
}

func (s *InMemoryStore) Update(id string, entry *MemoryEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[id]; !ok {
		return fmt.Errorf("memory %s not found", id)
	}
	entry.ID = id
	entry.UpdatedAt = time.Now()
	s.entries[id] = entry
	return nil
}

func (s *InMemoryStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[id]; !ok {
		return fmt.Errorf("memory %s not found", id)
	}
	delete(s.entries, id)
	return nil
}

func (s *InMemoryStore) ListByType(memType MemoryType) ([]*MemoryEntry, error) {
	return s.Search(MemoryQuery{Types: []MemoryType{memType}})
}

func (s *InMemoryStore) ListByEngagement(engID string) ([]*MemoryEntry, error) {
	return s.Search(MemoryQuery{EngagementID: engID})
}

func (s *InMemoryStore) ListShared(workerID string) ([]*MemoryEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var results []*MemoryEntry
	for _, e := range s.entries {
		for _, sw := range e.SharedWith {
			if sw == workerID {
				results = append(results, e)
				break
			}
		}
	}
	return results, nil
}

func (s *InMemoryStore) Cleanup(maxAge time.Duration) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	for id, e := range s.entries {
		if e.ExpiresAt != nil && e.ExpiresAt.Before(time.Now()) {
			delete(s.entries, id)
			removed++
		} else if e.UpdatedAt.Before(cutoff) && e.AccessCount == 0 {
			delete(s.entries, id)
			removed++
		}
	}
	return removed, nil
}

func (s *InMemoryStore) SaveRelation(rel *MemoryRelation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rel.ID == "" {
		rel.ID = uuid.New().String()
	}
	rel.CreatedAt = time.Now()
	s.relations[rel.ID] = rel
	return nil
}

func (s *InMemoryStore) GetRelations(memoryID string) ([]*MemoryRelation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var results []*MemoryRelation
	for _, r := range s.relations {
		if r.MemoryID1 == memoryID || r.MemoryID2 == memoryID {
			results = append(results, r)
		}
	}
	return results, nil
}

// SharedMemoryBus allows workers to subscribe to memory changes.
type SharedMemoryBus struct {
	subscribers map[string]chan MemoryEvent
	mu          sync.RWMutex
	bufSize     int
}

type MemoryEvent struct {
	Type   string       `json:"type"` // "created", "updated", "deleted", "shared"
	Entry  *MemoryEntry `json:"entry"`
	Source string       `json:"source"`
}

func NewSharedMemoryBus(bufSize int) *SharedMemoryBus {
	if bufSize <= 0 {
		bufSize = 64
	}
	return &SharedMemoryBus{
		subscribers: make(map[string]chan MemoryEvent),
		bufSize:     bufSize,
	}
}

func (b *SharedMemoryBus) Subscribe(workerID string) <-chan MemoryEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan MemoryEvent, b.bufSize)
	b.subscribers[workerID] = ch
	return ch
}

func (b *SharedMemoryBus) Unsubscribe(workerID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ch, ok := b.subscribers[workerID]; ok {
		close(ch)
		delete(b.subscribers, workerID)
	}
}

func (b *SharedMemoryBus) Publish(event MemoryEvent) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ch := range b.subscribers {
		select {
		case ch <- event:
		default:
			// subscriber's buffer full, drop event
		}
	}
}

// MemoryManager combines store and bus into a unified API.
type MemoryManager struct {
	store  MemoryStore
	bus    *SharedMemoryBus
	logger *slog.Logger
}

func NewMemoryManager(store MemoryStore, logger *slog.Logger) *MemoryManager {
	if store == nil {
		store = NewInMemoryStore()
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &MemoryManager{
		store:  store,
		bus:    NewSharedMemoryBus(64),
		logger: logger,
	}
}

func (m *MemoryManager) Remember(entry MemoryEntry) (string, error) {
	if err := m.store.Save(&entry); err != nil {
		return "", err
	}
	m.bus.Publish(MemoryEvent{Type: "created", Entry: &entry, Source: entry.Source})
	m.logger.Info("memory created", "id", entry.ID, "type", entry.Type, "key", entry.Key)
	return entry.ID, nil
}

func (m *MemoryManager) Recall(query MemoryQuery) ([]*MemoryEntry, error) {
	return m.store.Search(query)
}

func (m *MemoryManager) Get(id string) (*MemoryEntry, error) {
	return m.store.Get(id)
}

func (m *MemoryManager) Share(entryID, targetWorkerID string) error {
	entry, err := m.store.Get(entryID)
	if err != nil {
		return err
	}
	for _, sw := range entry.SharedWith {
		if sw == targetWorkerID {
			return nil
		}
	}
	entry.SharedWith = append(entry.SharedWith, targetWorkerID)
	if err := m.store.Update(entryID, entry); err != nil {
		return err
	}
	m.bus.Publish(MemoryEvent{Type: "shared", Entry: entry, Source: targetWorkerID})
	m.logger.Info("memory shared", "id", entryID, "target", targetWorkerID)
	return nil
}

func (m *MemoryManager) Forget(entryID string) error {
	entry, err := m.store.Get(entryID)
	if err != nil {
		return err
	}
	if err := m.store.Delete(entryID); err != nil {
		return err
	}
	m.bus.Publish(MemoryEvent{Type: "deleted", Entry: entry, Source: entry.Source})
	m.logger.Info("memory deleted", "id", entryID)
	return nil
}

func (m *MemoryManager) RelateMemories(id1, id2, relationship string) error {
	if _, err := m.store.Get(id1); err != nil {
		return fmt.Errorf("source memory: %w", err)
	}
	if _, err := m.store.Get(id2); err != nil {
		return fmt.Errorf("target memory: %w", err)
	}
	rel := &MemoryRelation{
		MemoryID1:    id1,
		MemoryID2:    id2,
		Relationship: relationship,
	}
	return m.store.SaveRelation(rel)
}

func (m *MemoryManager) GetRelated(id string) ([]*MemoryEntry, error) {
	rels, err := m.store.GetRelations(id)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var results []*MemoryEntry
	for _, rel := range rels {
		otherID := rel.MemoryID2
		if rel.MemoryID2 == id {
			otherID = rel.MemoryID1
		}
		if seen[otherID] {
			continue
		}
		seen[otherID] = true
		if entry, err := m.store.Get(otherID); err == nil {
			results = append(results, entry)
		}
	}
	return results, nil
}

func (m *MemoryManager) Subscribe(workerID string) <-chan MemoryEvent {
	return m.bus.Subscribe(workerID)
}

func (m *MemoryManager) Unsubscribe(workerID string) {
	m.bus.Unsubscribe(workerID)
}

func (m *MemoryManager) Cleanup(maxAge time.Duration) (int, error) {
	return m.store.Cleanup(maxAge)
}

func (m *MemoryManager) Store() MemoryStore { return m.store }
func (m *MemoryManager) Bus() *SharedMemoryBus { return m.bus }
