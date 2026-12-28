package planner

import (
	"testing"
)

func TestOPPLANNew(t *testing.T) {
	op := NewOPPLAN("eng-001")
	if op.ID == "" {
		t.Fatal("expected non-empty ID")
	}
	if op.EngagementID != "eng-001" {
		t.Fatalf("expected engagement ID eng-001, got %s", op.EngagementID)
	}
	if op.Status != OPPLANDraft {
		t.Fatalf("expected draft status, got %s", op.Status)
	}
	if len(op.Objectives) != 0 {
		t.Fatal("expected empty objectives")
	}
	if op.Graph == nil {
		t.Fatal("expected non-nil graph")
	}
}

func TestOPPLANAddObjective(t *testing.T) {
	op := NewOPPLAN("eng-002")

	err := op.AddObjective(Objective{
		ID:   "obj-recon",
		Name: "Network Recon",
		Phase: "reconnaissance",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(op.Objectives) != 1 {
		t.Fatalf("expected 1 objective, got %d", len(op.Objectives))
	}
	if op.Objectives[0].Status != ObjPending {
		t.Fatalf("expected pending status, got %s", op.Objectives[0].Status)
	}
	if op.Objectives[0].Priority != 3 {
		t.Fatalf("expected priority 3, got %d", op.Objectives[0].Priority)
	}

	err = op.AddObjective(Objective{ID: "obj-recon", Name: "Duplicate"})
	if err == nil {
		t.Fatal("expected error for duplicate ID")
	}
}

func TestOPPLANRemoveObjective(t *testing.T) {
	op := NewOPPLAN("eng-003")
	op.AddObjective(Objective{ID: "obj-a", Name: "A"})
	op.AddObjective(Objective{ID: "obj-b", Name: "B", Prerequisites: []string{"obj-a"}})

	err := op.RemoveObjective("obj-a")
	if err == nil {
		t.Fatal("expected error removing objective with dependents")
	}

	err = op.RemoveObjective("obj-b")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(op.Objectives) != 1 {
		t.Fatalf("expected 1 objective, got %d", len(op.Objectives))
	}

	err = op.RemoveObjective("obj-nonexistent")
	if err == nil {
		t.Fatal("expected error for non-existent objective")
	}
}

func TestOPPLANBuildGraph(t *testing.T) {
	op := NewOPPLAN("eng-004")
	op.AddObjective(Objective{ID: "obj-1", Name: "Recon"})
	op.AddObjective(Objective{ID: "obj-2", Name: "Exploit", Prerequisites: []string{"obj-1"}})
	op.AddObjective(Objective{ID: "obj-3", Name: "Post-Ex", Prerequisites: []string{"obj-2"}})

	err := op.BuildGraph()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(op.Graph.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(op.Graph.Nodes))
	}
	if len(op.Graph.Edges) != 2 {
		t.Fatalf("expected 2 edges, got %d", len(op.Graph.Edges))
	}

	node1 := op.Graph.Nodes["obj-1"]
	if node1.OutDegree != 1 {
		t.Fatalf("expected obj-1 out-degree 1, got %d", node1.OutDegree)
	}
	if node1.InDegree != 0 {
		t.Fatalf("expected obj-1 in-degree 0, got %d", node1.InDegree)
	}
}

func TestOPPLANBuildGraphMissingPrereq(t *testing.T) {
	op := NewOPPLAN("eng-005")
	op.AddObjective(Objective{ID: "obj-1", Name: "A", Prerequisites: []string{"obj-nonexistent"}})

	err := op.BuildGraph()
	if err == nil {
		t.Fatal("expected error for missing prerequisite")
	}
}

func TestOPPLANGetReadyObjectives(t *testing.T) {
	op := NewOPPLAN("eng-006")
	op.AddObjective(Objective{ID: "obj-a", Name: "A", Status: ObjPending})
	op.AddObjective(Objective{ID: "obj-b", Name: "B", Status: ObjPending, Prerequisites: []string{"obj-a"}})
	op.AddObjective(Objective{ID: "obj-c", Name: "C", Status: ObjPending})

	ready := op.GetReadyObjectives()
	if len(ready) != 2 {
		t.Fatalf("expected 2 ready objectives (A and C), got %d", len(ready))
	}
	ids := make(map[string]bool)
	for _, r := range ready {
		ids[r.ID] = true
	}
	if !ids["obj-a"] || !ids["obj-c"] {
		t.Fatal("expected obj-a and obj-c to be ready")
	}

	op.UpdateObjectiveStatus("obj-a", ObjCompleted, nil)
	ready = op.GetReadyObjectives()
	if len(ready) != 2 {
		t.Fatalf("expected 2 ready objectives (B and C), got %d", len(ready))
	}
	ids = make(map[string]bool)
	for _, r := range ready {
		ids[r.ID] = true
	}
	if !ids["obj-b"] || !ids["obj-c"] {
		t.Fatal("expected obj-b and obj-c to be ready after obj-a completed")
	}
}

func TestOPPLANCycleDetection(t *testing.T) {
	op := NewOPPLAN("eng-007")
	op.AddObjective(Objective{ID: "obj-x", Name: "X", Prerequisites: []string{"obj-z"}})
	op.AddObjective(Objective{ID: "obj-y", Name: "Y", Prerequisites: []string{"obj-x"}})
	op.AddObjective(Objective{ID: "obj-z", Name: "Z", Prerequisites: []string{"obj-y"}})

	err := op.BuildGraph()
	if err == nil {
		t.Fatal("expected cycle detection error")
	}
}

func TestOPPLANTopologicalSort(t *testing.T) {
	op := NewOPPLAN("eng-008")
	op.AddObjective(Objective{ID: "obj-1", Name: "Recon"})
	op.AddObjective(Objective{ID: "obj-2", Name: "Scan", Prerequisites: []string{"obj-1"}})
	op.AddObjective(Objective{ID: "obj-3", Name: "Exploit", Prerequisites: []string{"obj-2"}})
	op.AddObjective(Objective{ID: "obj-4", Name: "Privesc", Prerequisites: []string{"obj-3"}})

	sorted, err := op.TopologicalSort()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sorted) != 4 {
		t.Fatalf("expected 4 sorted objectives, got %d", len(sorted))
	}

	posMap := make(map[string]int)
	for i, obj := range sorted {
		posMap[obj.ID] = i
	}
	if posMap["obj-1"] >= posMap["obj-2"] {
		t.Fatal("obj-1 must come before obj-2")
	}
	if posMap["obj-2"] >= posMap["obj-3"] {
		t.Fatal("obj-2 must come before obj-3")
	}
	if posMap["obj-3"] >= posMap["obj-4"] {
		t.Fatal("obj-3 must come before obj-4")
	}
}

func TestOPPLANTopologicalSortCycle(t *testing.T) {
	op := NewOPPLAN("eng-009")
	op.AddObjective(Objective{ID: "obj-a", Name: "A", Prerequisites: []string{"obj-b"}})
	op.AddObjective(Objective{ID: "obj-b", Name: "B", Prerequisites: []string{"obj-a"}})

	_, err := op.TopologicalSort()
	if err == nil {
		t.Fatal("expected error for cycle in topological sort")
	}
}

func TestOPPLANCriticalPath(t *testing.T) {
	op := NewOPPLAN("eng-010")
	op.AddObjective(Objective{ID: "obj-1", Name: "Start"})
	op.AddObjective(Objective{ID: "obj-2", Name: "Short Path", Prerequisites: []string{"obj-1"}})
	op.AddObjective(Objective{ID: "obj-3", Name: "Long Path Step 1", Prerequisites: []string{"obj-1"}})
	op.AddObjective(Objective{ID: "obj-4", Name: "Long Path Step 2", Prerequisites: []string{"obj-3"}})
	op.AddObjective(Objective{ID: "obj-5", Name: "Long Path Step 3", Prerequisites: []string{"obj-4"}})

	path := op.GetCriticalPath()
	if len(path) != 4 {
		t.Fatalf("expected critical path length 4 (1→3→4→5), got %d", len(path))
	}
	if path[0].ID != "obj-1" {
		t.Fatalf("expected critical path to start with obj-1, got %s", path[0].ID)
	}
	if path[len(path)-1].ID != "obj-5" {
		t.Fatalf("expected critical path to end with obj-5, got %s", path[len(path)-1].ID)
	}
}

func TestOPPLANStatusTransitions(t *testing.T) {
	op := NewOPPLAN("eng-011")
	op.AddObjective(Objective{ID: "obj-t", Name: "Test"})

	obj := op.findObjective("obj-t")
	if obj.Status != ObjPending {
		t.Fatalf("expected pending, got %s", obj.Status)
	}

	op.UpdateObjectiveStatus("obj-t", ObjInProgress, nil)
	obj = op.findObjective("obj-t")
	if obj.Status != ObjInProgress {
		t.Fatalf("expected in_progress, got %s", obj.Status)
	}
	if obj.StartedAt == nil {
		t.Fatal("expected StartedAt to be set")
	}

	outcome := &ObjectiveOutcome{
		Success:  true,
		Findings: []string{"SQLi found on /api/users"},
		Evidence: []EvidenceRef{{Type: "screenshot", Path: "/evidence/sqli.png", Verified: true}},
	}
	op.UpdateObjectiveStatus("obj-t", ObjCompleted, outcome)
	obj = op.findObjective("obj-t")
	if obj.Status != ObjCompleted {
		t.Fatalf("expected completed, got %s", obj.Status)
	}
	if obj.CompletedAt == nil {
		t.Fatal("expected CompletedAt to be set")
	}
	if obj.Outcome == nil || !obj.Outcome.Success {
		t.Fatal("expected successful outcome")
	}
	if len(obj.Outcome.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(obj.Outcome.Findings))
	}
}

func TestOPPLANProgress(t *testing.T) {
	op := NewOPPLAN("eng-012")
	op.AddObjective(Objective{ID: "obj-1", Name: "A"})
	op.AddObjective(Objective{ID: "obj-2", Name: "B"})
	op.AddObjective(Objective{ID: "obj-3", Name: "C"})
	op.AddObjective(Objective{ID: "obj-4", Name: "D"})

	p := op.GetProgress()
	if p.TotalObjectives != 4 {
		t.Fatalf("expected 4 total, got %d", p.TotalObjectives)
	}
	if p.Pending != 4 {
		t.Fatalf("expected 4 pending, got %d", p.Pending)
	}
	if p.PercentComplete != 0 {
		t.Fatalf("expected 0%%, got %.1f%%", p.PercentComplete)
	}

	op.UpdateObjectiveStatus("obj-1", ObjCompleted, nil)
	op.UpdateObjectiveStatus("obj-2", ObjInProgress, nil)
	op.UpdateObjectiveStatus("obj-3", ObjFailed, nil)

	p = op.GetProgress()
	if p.Completed != 1 {
		t.Fatalf("expected 1 completed, got %d", p.Completed)
	}
	if p.InProgress != 1 {
		t.Fatalf("expected 1 in-progress, got %d", p.InProgress)
	}
	if p.Failed != 1 {
		t.Fatalf("expected 1 failed, got %d", p.Failed)
	}
	if p.Pending != 1 {
		t.Fatalf("expected 1 pending, got %d", p.Pending)
	}
	if p.PercentComplete != 25 {
		t.Fatalf("expected 25%%, got %.1f%%", p.PercentComplete)
	}
}

func TestOPPLANSetCONOPS(t *testing.T) {
	op := NewOPPLAN("eng-013")
	conops := CONOPS{
		ExecutiveSummary: "Red team engagement targeting corporate network",
		ThreatProfile: ThreatProfile{
			EmulatedActor:    "APT29",
			Motivation:       "espionage",
			Sophistication:   "nation-state",
			InitialAccess:    []string{"spearphishing", "supply-chain"},
			PrimaryObjective: "domain admin + data exfiltration",
		},
		SuccessCriteria: []string{
			"Achieve domain admin",
			"Exfiltrate mock sensitive data",
		},
	}
	op.SetCONOPS(conops)
	if op.ConOps == nil {
		t.Fatal("expected CONOPS to be set")
	}
	if op.ConOps.ThreatProfile.EmulatedActor != "APT29" {
		t.Fatalf("expected APT29, got %s", op.ConOps.ThreatProfile.EmulatedActor)
	}
}

func TestOPPLANGenerateFromPlan(t *testing.T) {
	kcp := NewKillChainPlanner(nil)
	plan := kcp.CreatePlan("Test Plan", EngagementWeb, "example.com", []string{"*.example.com"})

	op := NewOPPLAN("eng-014")
	err := op.GenerateFromPlan(plan)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(op.Objectives) == 0 {
		t.Fatal("expected objectives to be generated from plan")
	}
	if len(op.Objectives) != len(plan.Steps) {
		t.Fatalf("expected %d objectives (one per step), got %d", len(plan.Steps), len(op.Objectives))
	}

	_, err = op.TopologicalSort()
	if err != nil {
		t.Fatalf("generated objectives should be sortable: %v", err)
	}
}

func TestOPPLANValidateGraph(t *testing.T) {
	op := NewOPPLAN("eng-015")
	op.AddObjective(Objective{ID: "obj-1", Name: "A"})
	op.AddObjective(Objective{ID: "obj-2", Name: "B", Prerequisites: []string{"obj-1"}})

	err := op.ValidateGraph()
	if err == nil || err.Error() != "graph has not been built; call BuildGraph first" {
		t.Fatalf("expected 'not built' error, got: %v", err)
	}

	err = op.BuildGraph()
	if err != nil {
		t.Fatalf("unexpected build error: %v", err)
	}
	err = op.ValidateGraph()
	if err != nil {
		t.Fatalf("expected valid graph, got: %v", err)
	}
}
