package planner

import (
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
)

type OPPLANStatus string

const (
	OPPLANDraft     OPPLANStatus = "draft"
	OPPLANActive    OPPLANStatus = "active"
	OPPLANPaused    OPPLANStatus = "paused"
	OPPLANCompleted OPPLANStatus = "completed"
	OPPLANAborted   OPPLANStatus = "aborted"
)

type ObjectiveStatus string

const (
	ObjPending    ObjectiveStatus = "pending"
	ObjReady      ObjectiveStatus = "ready"
	ObjInProgress ObjectiveStatus = "in_progress"
	ObjBlocked    ObjectiveStatus = "blocked"
	ObjCompleted  ObjectiveStatus = "completed"
	ObjFailed     ObjectiveStatus = "failed"
	ObjSkipped    ObjectiveStatus = "skipped"
)

type EvidenceRef struct {
	Type     string `json:"type"`
	Path     string `json:"path"`
	Hash     string `json:"hash"`
	Verified bool   `json:"verified"`
}

type ObjectiveOutcome struct {
	Success     bool        `json:"success"`
	Findings    []string    `json:"findings"`
	Evidence    []EvidenceRef `json:"evidence"`
	NextActions []string    `json:"next_actions"`
}

type Objective struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Description     string            `json:"description"`
	Phase           string            `json:"phase"`
	Status          ObjectiveStatus   `json:"status"`
	Priority        int               `json:"priority"`
	Prerequisites   []string          `json:"prerequisites"`
	BlockedBy       []string          `json:"blocked_by"`
	AssignedWorker  string            `json:"assigned_worker"`
	MITRETechniques []string          `json:"mitre_techniques"`
	Evidence        []EvidenceRef     `json:"evidence"`
	StartedAt       *time.Time        `json:"started_at,omitempty"`
	CompletedAt     *time.Time        `json:"completed_at,omitempty"`
	Outcome         *ObjectiveOutcome `json:"outcome,omitempty"`
}

type ThreatProfile struct {
	EmulatedActor    string   `json:"emulated_actor"`
	Motivation       string   `json:"motivation"`
	Sophistication   string   `json:"sophistication"`
	InitialAccess    []string `json:"initial_access"`
	PrimaryObjective string   `json:"primary_objective"`
}

type KillChainPhaseDesign struct {
	Phase       string   `json:"phase"`
	Techniques  []string `json:"techniques"`
	Tools       []string `json:"tools"`
	Duration    string   `json:"duration"`
	Constraints []string `json:"constraints"`
}

type TimeWindow struct {
	Start string   `json:"start"`
	End   string   `json:"end"`
	Days  []string `json:"days"`
}

type Timeline struct {
	StartDate     time.Time              `json:"start_date"`
	EndDate       time.Time              `json:"end_date"`
	PhaseSchedule map[string]TimeWindow  `json:"phase_schedule"`
}

type DeconflictionPlan struct {
	ContactInfo   string   `json:"contact_info"`
	Markers       []string `json:"markers"`
	SafeHarbor    []string `json:"safe_harbor"`
	EmergencyStop string   `json:"emergency_stop"`
}

type CONOPS struct {
	ExecutiveSummary string                 `json:"executive_summary"`
	ThreatProfile    ThreatProfile          `json:"threat_profile"`
	KillChainDesign  []KillChainPhaseDesign `json:"kill_chain_design"`
	SuccessCriteria  []string               `json:"success_criteria"`
	Timeline         *Timeline              `json:"timeline,omitempty"`
	Deconfliction    *DeconflictionPlan     `json:"deconfliction,omitempty"`
}

type GraphNode struct {
	ObjectiveID string
	InDegree    int
	OutDegree   int
}

type GraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
}

type DependencyGraph struct {
	Nodes map[string]*GraphNode
	Edges []GraphEdge
}

type OPPLANProgress struct {
	TotalObjectives    int     `json:"total_objectives"`
	Completed          int     `json:"completed"`
	InProgress         int     `json:"in_progress"`
	Failed             int     `json:"failed"`
	Blocked            int     `json:"blocked"`
	Pending            int     `json:"pending"`
	PercentComplete    float64 `json:"percent_complete"`
	EstimatedRemaining string  `json:"estimated_remaining"`
}

type OPPLAN struct {
	ID           string       `json:"id"`
	EngagementID string       `json:"engagement_id"`
	Version      int          `json:"version"`
	Status       OPPLANStatus `json:"status"`
	Objectives   []Objective  `json:"objectives"`
	Graph        *DependencyGraph `json:"graph,omitempty"`
	ConOps       *CONOPS      `json:"conops,omitempty"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
	mu           sync.RWMutex
}

func NewOPPLAN(engagementID string) *OPPLAN {
	return &OPPLAN{
		ID:           fmt.Sprintf("opplan-%s", uuid.New().String()[:8]),
		EngagementID: engagementID,
		Version:      1,
		Status:       OPPLANDraft,
		Objectives:   []Objective{},
		Graph:        &DependencyGraph{Nodes: make(map[string]*GraphNode), Edges: []GraphEdge{}},
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
}

func (op *OPPLAN) AddObjective(obj Objective) error {
	op.mu.Lock()
	defer op.mu.Unlock()

	if obj.ID == "" {
		obj.ID = fmt.Sprintf("obj-%s", uuid.New().String()[:8])
	}
	for _, existing := range op.Objectives {
		if existing.ID == obj.ID {
			return fmt.Errorf("objective %s already exists", obj.ID)
		}
	}
	if obj.Status == "" {
		obj.Status = ObjPending
	}
	if obj.Priority < 1 {
		obj.Priority = 3
	}
	if obj.Priority > 5 {
		obj.Priority = 5
	}

	op.Objectives = append(op.Objectives, obj)
	op.UpdatedAt = time.Now()
	return nil
}

func (op *OPPLAN) RemoveObjective(id string) error {
	op.mu.Lock()
	defer op.mu.Unlock()

	idx := -1
	for i, obj := range op.Objectives {
		if obj.ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return fmt.Errorf("objective %s not found", id)
	}

	for _, obj := range op.Objectives {
		for _, pre := range obj.Prerequisites {
			if pre == id {
				return fmt.Errorf("cannot remove objective %s: it is a prerequisite for %s", id, obj.ID)
			}
		}
	}

	op.Objectives = append(op.Objectives[:idx], op.Objectives[idx+1:]...)
	op.UpdatedAt = time.Now()
	return nil
}

func (op *OPPLAN) findObjective(id string) *Objective {
	for i := range op.Objectives {
		if op.Objectives[i].ID == id {
			return &op.Objectives[i]
		}
	}
	return nil
}

func (op *OPPLAN) UpdateObjectiveStatus(id string, status ObjectiveStatus, outcome *ObjectiveOutcome) error {
	op.mu.Lock()
	defer op.mu.Unlock()

	obj := op.findObjective(id)
	if obj == nil {
		return fmt.Errorf("objective %s not found", id)
	}

	obj.Status = status
	now := time.Now()
	if status == ObjInProgress && obj.StartedAt == nil {
		obj.StartedAt = &now
	}
	if status == ObjCompleted || status == ObjFailed || status == ObjSkipped {
		obj.CompletedAt = &now
	}
	if outcome != nil {
		obj.Outcome = outcome
	}
	op.UpdatedAt = now
	return nil
}

func (op *OPPLAN) BuildGraph() error {
	op.mu.Lock()
	defer op.mu.Unlock()

	graph := &DependencyGraph{
		Nodes: make(map[string]*GraphNode),
		Edges: []GraphEdge{},
	}

	objIndex := make(map[string]bool)
	for _, obj := range op.Objectives {
		objIndex[obj.ID] = true
		graph.Nodes[obj.ID] = &GraphNode{ObjectiveID: obj.ID}
	}

	for _, obj := range op.Objectives {
		for _, preID := range obj.Prerequisites {
			if !objIndex[preID] {
				return fmt.Errorf("prerequisite %s for objective %s does not exist", preID, obj.ID)
			}
			edge := GraphEdge{From: preID, To: obj.ID, Type: "prerequisite"}
			graph.Edges = append(graph.Edges, edge)
			graph.Nodes[preID].OutDegree++
			graph.Nodes[obj.ID].InDegree++
		}
	}

	if err := detectCycle(graph, op.Objectives); err != nil {
		return err
	}

	op.Graph = graph
	op.UpdatedAt = time.Now()
	return nil
}

func detectCycle(graph *DependencyGraph, objectives []Objective) error {
	adjList := make(map[string][]string)
	for _, obj := range objectives {
		adjList[obj.ID] = []string{}
	}
	for _, edge := range graph.Edges {
		adjList[edge.From] = append(adjList[edge.From], edge.To)
	}

	const (
		white = 0
		gray  = 1
		black = 2
	)
	color := make(map[string]int)
	for _, obj := range objectives {
		color[obj.ID] = white
	}

	var dfs func(node string) error
	dfs = func(node string) error {
		color[node] = gray
		for _, neighbor := range adjList[node] {
			if color[neighbor] == gray {
				return fmt.Errorf("cycle detected involving objectives %s and %s", node, neighbor)
			}
			if color[neighbor] == white {
				if err := dfs(neighbor); err != nil {
					return err
				}
			}
		}
		color[node] = black
		return nil
	}

	for _, obj := range objectives {
		if color[obj.ID] == white {
			if err := dfs(obj.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (op *OPPLAN) ValidateGraph() error {
	op.mu.RLock()
	defer op.mu.RUnlock()

	if op.Graph == nil || (len(op.Graph.Nodes) == 0 && len(op.Objectives) > 0) {
		return fmt.Errorf("graph has not been built; call BuildGraph first")
	}

	objIndex := make(map[string]bool)
	for _, obj := range op.Objectives {
		objIndex[obj.ID] = true
	}
	for _, obj := range op.Objectives {
		for _, preID := range obj.Prerequisites {
			if !objIndex[preID] {
				return fmt.Errorf("prerequisite %s for objective %s does not exist", preID, obj.ID)
			}
		}
	}

	tempGraph := &DependencyGraph{
		Nodes: make(map[string]*GraphNode),
		Edges: op.Graph.Edges,
	}
	for id, n := range op.Graph.Nodes {
		tempGraph.Nodes[id] = &GraphNode{ObjectiveID: n.ObjectiveID, InDegree: n.InDegree, OutDegree: n.OutDegree}
	}
	return detectCycle(tempGraph, op.Objectives)
}

func (op *OPPLAN) GetReadyObjectives() []Objective {
	op.mu.RLock()
	defer op.mu.RUnlock()

	completedSet := make(map[string]bool)
	for _, obj := range op.Objectives {
		if obj.Status == ObjCompleted || obj.Status == ObjSkipped {
			completedSet[obj.ID] = true
		}
	}

	var ready []Objective
	for _, obj := range op.Objectives {
		if obj.Status != ObjPending && obj.Status != ObjReady {
			continue
		}
		allPrereqsMet := true
		for _, preID := range obj.Prerequisites {
			if !completedSet[preID] {
				allPrereqsMet = false
				break
			}
		}
		if allPrereqsMet {
			ready = append(ready, obj)
		}
	}
	return ready
}

func (op *OPPLAN) TopologicalSort() ([]Objective, error) {
	op.mu.RLock()
	defer op.mu.RUnlock()

	adjList := make(map[string][]string)
	inDeg := make(map[string]int)
	objMap := make(map[string]Objective)

	for _, obj := range op.Objectives {
		adjList[obj.ID] = []string{}
		inDeg[obj.ID] = 0
		objMap[obj.ID] = obj
	}
	for _, obj := range op.Objectives {
		for _, preID := range obj.Prerequisites {
			adjList[preID] = append(adjList[preID], obj.ID)
			inDeg[obj.ID]++
		}
	}

	var queue []string
	for id, deg := range inDeg {
		if deg == 0 {
			queue = append(queue, id)
		}
	}

	var sorted []Objective
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		sorted = append(sorted, objMap[node])
		for _, neighbor := range adjList[node] {
			inDeg[neighbor]--
			if inDeg[neighbor] == 0 {
				queue = append(queue, neighbor)
			}
		}
	}

	if len(sorted) != len(op.Objectives) {
		return nil, fmt.Errorf("cycle detected: could not sort all objectives")
	}
	return sorted, nil
}

func (op *OPPLAN) GetCriticalPath() []Objective {
	op.mu.RLock()
	defer op.mu.RUnlock()

	if len(op.Objectives) == 0 {
		return nil
	}

	adjList := make(map[string][]string)
	objMap := make(map[string]Objective)
	for _, obj := range op.Objectives {
		adjList[obj.ID] = []string{}
		objMap[obj.ID] = obj
	}
	for _, obj := range op.Objectives {
		for _, preID := range obj.Prerequisites {
			adjList[preID] = append(adjList[preID], obj.ID)
		}
	}

	dist := make(map[string]int)
	parent := make(map[string]string)
	for _, obj := range op.Objectives {
		dist[obj.ID] = 0
		parent[obj.ID] = ""
	}

	sorted, err := op.topoSortInternal()
	if err != nil {
		return nil
	}

	for _, obj := range sorted {
		for _, neighbor := range adjList[obj.ID] {
			newDist := dist[obj.ID] + 1
			if newDist > dist[neighbor] {
				dist[neighbor] = newDist
				parent[neighbor] = obj.ID
			}
		}
	}

	maxDist := -1
	endNode := ""
	for id, d := range dist {
		if d > maxDist {
			maxDist = d
			endNode = id
		}
	}

	var path []Objective
	current := endNode
	for current != "" {
		path = append([]Objective{objMap[current]}, path...)
		current = parent[current]
	}
	return path
}

func (op *OPPLAN) topoSortInternal() ([]Objective, error) {
	adjList := make(map[string][]string)
	inDeg := make(map[string]int)
	objMap := make(map[string]Objective)

	for _, obj := range op.Objectives {
		adjList[obj.ID] = []string{}
		inDeg[obj.ID] = 0
		objMap[obj.ID] = obj
	}
	for _, obj := range op.Objectives {
		for _, preID := range obj.Prerequisites {
			adjList[preID] = append(adjList[preID], obj.ID)
			inDeg[obj.ID]++
		}
	}

	var queue []string
	for id, deg := range inDeg {
		if deg == 0 {
			queue = append(queue, id)
		}
	}

	var sorted []Objective
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		sorted = append(sorted, objMap[node])
		for _, neighbor := range adjList[node] {
			inDeg[neighbor]--
			if inDeg[neighbor] == 0 {
				queue = append(queue, neighbor)
			}
		}
	}

	if len(sorted) != len(objMap) {
		return nil, fmt.Errorf("cycle detected")
	}
	return sorted, nil
}

func (op *OPPLAN) GetProgress() OPPLANProgress {
	op.mu.RLock()
	defer op.mu.RUnlock()

	var p OPPLANProgress
	p.TotalObjectives = len(op.Objectives)

	for _, obj := range op.Objectives {
		switch obj.Status {
		case ObjCompleted, ObjSkipped:
			p.Completed++
		case ObjInProgress:
			p.InProgress++
		case ObjFailed:
			p.Failed++
		case ObjBlocked:
			p.Blocked++
		case ObjPending, ObjReady:
			p.Pending++
		}
	}

	if p.TotalObjectives > 0 {
		p.PercentComplete = float64(p.Completed) / float64(p.TotalObjectives) * 100
	}

	remaining := p.TotalObjectives - p.Completed - p.Failed
	if remaining <= 0 {
		p.EstimatedRemaining = "done"
	} else {
		p.EstimatedRemaining = fmt.Sprintf("%d objectives remaining", remaining)
	}
	return p
}

func (op *OPPLAN) SetCONOPS(conops CONOPS) {
	op.mu.Lock()
	defer op.mu.Unlock()
	op.ConOps = &conops
	op.UpdatedAt = time.Now()
}

func (op *OPPLAN) GenerateFromPlan(plan *Plan) error {
	op.mu.Lock()
	defer op.mu.Unlock()

	if plan == nil {
		return fmt.Errorf("plan is nil")
	}

	op.Objectives = nil

	phaseSteps := make(map[Phase][]string)
	for _, step := range plan.Steps {
		objID := fmt.Sprintf("obj-%s", uuid.New().String()[:8])

		var prereqs []string
		if prev, ok := phaseSteps[step.Phase]; ok && len(prev) > 0 {
			prereqs = []string{prev[len(prev)-1]}
		} else {
			phaseIdx := phaseIndex(step.Phase)
			if phaseIdx > 0 {
				prevPhase := PhaseOrder[phaseIdx-1]
				if ids, exists := phaseSteps[prevPhase]; exists && len(ids) > 0 {
					prereqs = []string{ids[len(ids)-1]}
				}
			}
		}

		techniques := make([]string, 0, len(step.Tools))
		for _, t := range step.Tools {
			techniques = append(techniques, t.Name)
		}

		obj := Objective{
			ID:              objID,
			Name:            step.Name,
			Description:     step.Description,
			Phase:           string(step.Phase),
			Status:          ObjPending,
			Priority:        3,
			Prerequisites:   prereqs,
			MITRETechniques: techniques,
		}
		op.Objectives = append(op.Objectives, obj)
		phaseSteps[step.Phase] = append(phaseSteps[step.Phase], objID)
	}

	op.UpdatedAt = time.Now()
	return nil
}

func phaseIndex(p Phase) int {
	for i, phase := range PhaseOrder {
		if phase == p {
			return i
		}
	}
	return -1
}
