package attack

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
)

type NodeType string

const (
	NodeUser     NodeType = "user"
	NodeComputer NodeType = "computer"
	NodeGroup    NodeType = "group"
	NodeOU       NodeType = "ou"
	NodeGPO      NodeType = "gpo"
	NodeDomain   NodeType = "domain"
	NodeCertTmpl NodeType = "cert_template"
	NodeCA       NodeType = "ca"
)

type EdgeType string

const (
	EdgeMemberOf          EdgeType = "MemberOf"
	EdgeAdminTo           EdgeType = "AdminTo"
	EdgeHasSession        EdgeType = "HasSession"
	EdgeGenericAll        EdgeType = "GenericAll"
	EdgeGenericWrite      EdgeType = "GenericWrite"
	EdgeWriteDACL         EdgeType = "WriteDACL"
	EdgeWriteOwner        EdgeType = "WriteOwner"
	EdgeForceChangePass   EdgeType = "ForceChangePassword"
	EdgeAddMember         EdgeType = "AddMember"
	EdgeAllExtendedRights EdgeType = "AllExtendedRights"
	EdgeDCSync            EdgeType = "DCSync"
	EdgeGetChanges        EdgeType = "GetChanges"
	EdgeGetChangesAll     EdgeType = "GetChangesAll"
	EdgeCanRDP            EdgeType = "CanRDP"
	EdgeCanPSRemote       EdgeType = "CanPSRemote"
	EdgeExecuteDCOM       EdgeType = "ExecuteDCOM"
	EdgeAllowedToDelegate EdgeType = "AllowedToDelegate"
	EdgeAllowedToAct      EdgeType = "AllowedToAct"
	EdgeHasSPN            EdgeType = "HasSPN"
	EdgeEnrollsIn         EdgeType = "Enroll"
	EdgeOwns              EdgeType = "Owns"
	EdgeGPLink            EdgeType = "GPLink"
	EdgeContains          EdgeType = "Contains"
	EdgeTrustedBy         EdgeType = "TrustedBy"
)

type Node struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Type       NodeType       `json:"type"`
	Domain     string         `json:"domain"`
	Properties map[string]any `json:"properties"`
	HighValue  bool           `json:"high_value"`
}

type Edge struct {
	Source string   `json:"source"`
	Target string   `json:"target"`
	Type   EdgeType `json:"type"`
	IsACL  bool     `json:"is_acl"`
}

type Graph struct {
	Nodes map[string]*Node `json:"nodes"`
	Edges []*Edge          `json:"edges"`
	adj   map[string][]*Edge
}

type PathHop struct {
	Node         string   `json:"node"`
	NodeName     string   `json:"node_name"`
	Relationship EdgeType `json:"relationship"`
	Exploitable  bool     `json:"exploitable"`
	Technique    string   `json:"technique"`
	MITRE        string   `json:"mitre"`
}

type PathResult struct {
	ID     string    `json:"id"`
	Source string    `json:"source"`
	Target string    `json:"target"`
	Hops   []PathHop `json:"hops"`
	Risk   float64   `json:"risk"`
	MITRE  []string  `json:"mitre"`
	Length int       `json:"length"`
}

type ACLAbuse struct {
	Principal   string   `json:"principal"`
	Target      string   `json:"target"`
	Right       EdgeType `json:"right"`
	Exploitable bool     `json:"exploitable"`
	Technique   string   `json:"technique"`
	MITRE       string   `json:"mitre"`
}

type KerberoastTarget struct {
	Username       string  `json:"username"`
	SPN            string  `json:"spn"`
	EncryptionType string  `json:"encryption_type"`
	Crackability   float64 `json:"crackability"`
	AdminCount     bool    `json:"admin_count"`
}

type ASREPTarget struct {
	Username  string `json:"username"`
	NoPreAuth bool   `json:"no_preauth"`
	EncType   string `json:"encryption_type"`
}

type DCSyncPath struct {
	DomainController string    `json:"domain_controller"`
	Principal        string    `json:"principal"`
	Chain            []PathHop `json:"chain"`
	HasGetChanges    bool      `json:"has_get_changes"`
	HasGetChangesAll bool      `json:"has_get_changes_all"`
}

type DelegationAbuse struct {
	Source    string   `json:"source"`
	Target   string   `json:"target"`
	Type     string   `json:"type"`
	SPNs     []string `json:"spns"`
	CanAbuse bool     `json:"can_abuse"`
	Technique string  `json:"technique"`
	MITRE    string   `json:"mitre"`
}

type GPOAbuse struct {
	GPOName      string   `json:"gpo_name"`
	GPOID        string   `json:"gpo_id"`
	LinkedOUs    []string `json:"linked_ous"`
	AffectedHVTs []string `json:"affected_hvts"`
	CanModify    string   `json:"can_modify"`
	Technique    string   `json:"technique"`
	MITRE        string   `json:"mitre"`
}

type CertAbuse struct {
	TemplateName   string  `json:"template_name"`
	CAName         string  `json:"ca_name"`
	ESCType        string  `json:"esc_type"`
	Vulnerability  string  `json:"vulnerability"`
	Exploitability float64 `json:"exploitability"`
	RequiresEnroll bool    `json:"requires_enroll"`
	CanEscalate    bool    `json:"can_escalate"`
	MITRE          string  `json:"mitre"`
}

type BloodHoundData struct {
	Meta      map[string]any   `json:"meta"`
	Users     []map[string]any `json:"users,omitempty"`
	Computers []map[string]any `json:"computers,omitempty"`
	Groups    []map[string]any `json:"groups,omitempty"`
	Domains   []map[string]any `json:"domains,omitempty"`
	OUs       []map[string]any `json:"ous,omitempty"`
	GPOs      []map[string]any `json:"gpos,omitempty"`
}

type Recommendation struct {
	Path        *PathResult `json:"path"`
	Priority    int         `json:"priority"`
	Description string      `json:"description"`
	Difficulty  string      `json:"difficulty"`
	Impact      string      `json:"impact"`
	MITRE       []string    `json:"mitre"`
}

type ADPathEngine struct {
	mu    sync.RWMutex
	graph *Graph
}

func NewADPathEngine() *ADPathEngine {
	return &ADPathEngine{
		graph: &Graph{
			Nodes: make(map[string]*Node),
			Edges: make([]*Edge, 0),
			adj:   make(map[string][]*Edge),
		},
	}
}

func (e *ADPathEngine) AddNode(n *Node) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.graph.Nodes[n.ID] = n
}

func (e *ADPathEngine) AddEdge(edge *Edge) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.graph.Edges = append(e.graph.Edges, edge)
	e.graph.adj[edge.Source] = append(e.graph.adj[edge.Source], edge)
}

func (e *ADPathEngine) FindPaths(source, target string, maxDepth int) []PathResult {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.findPathsUnlocked(source, target, maxDepth)
}

func (e *ADPathEngine) AnalyzeACLs() []ACLAbuse {
	e.mu.RLock()
	defer e.mu.RUnlock()
	aclEdges := map[EdgeType]bool{
		EdgeGenericAll: true, EdgeGenericWrite: true, EdgeWriteDACL: true,
		EdgeWriteOwner: true, EdgeForceChangePass: true, EdgeAddMember: true,
		EdgeAllExtendedRights: true, EdgeOwns: true,
	}
	var abuses []ACLAbuse
	for _, edge := range e.graph.Edges {
		if aclEdges[edge.Type] {
			targetNode := e.graph.Nodes[edge.Target]
			highValue := targetNode != nil && targetNode.HighValue
			abuses = append(abuses, ACLAbuse{
				Principal: e.nodeName(edge.Source), Target: e.nodeName(edge.Target),
				Right: edge.Type, Exploitable: highValue || edge.Type == EdgeGenericAll,
				Technique: techniqueForEdge(edge.Type), MITRE: mitreForEdge(edge.Type),
			})
		}
	}
	return abuses
}

func (e *ADPathEngine) EnumerateSessions() map[string][]string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	sessions := make(map[string][]string)
	for _, edge := range e.graph.Edges {
		if edge.Type == EdgeHasSession {
			sessions[edge.Source] = append(sessions[edge.Source], edge.Target)
		}
	}
	return sessions
}

func (e *ADPathEngine) FindKerberoastable() []KerberoastTarget {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var targets []KerberoastTarget
	for _, node := range e.graph.Nodes {
		if node.Type != NodeUser { continue }
		spn, _ := node.Properties["servicePrincipalName"].(string)
		if spn == "" { continue }
		encType := "RC4"
		if et, ok := node.Properties["encryptionType"].(string); ok { encType = et }
		crack := 0.9
		if encType == "AES256" { crack = 0.3 }
		admin, _ := node.Properties["adminCount"].(bool)
		targets = append(targets, KerberoastTarget{Username: node.Name, SPN: spn, EncryptionType: encType, Crackability: crack, AdminCount: admin})
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Crackability > targets[j].Crackability })
	return targets
}

func (e *ADPathEngine) FindASREPRoastable() []ASREPTarget {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var targets []ASREPTarget
	for _, node := range e.graph.Nodes {
		if node.Type != NodeUser { continue }
		noPreAuth, _ := node.Properties["dontReqPreAuth"].(bool)
		if noPreAuth {
			targets = append(targets, ASREPTarget{Username: node.Name, NoPreAuth: true, EncType: "RC4"})
		}
	}
	return targets
}

func (e *ADPathEngine) FindDCSyncPaths() []DCSyncPath {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var paths []DCSyncPath
	for _, node := range e.graph.Nodes {
		if node.Type != NodeDomain { continue }
		for _, edge := range e.graph.Edges {
			if edge.Target != node.ID { continue }
			if edge.Type == EdgeGetChanges || edge.Type == EdgeGetChangesAll || edge.Type == EdgeDCSync {
				paths = append(paths, DCSyncPath{
					DomainController: node.Name, Principal: e.nodeName(edge.Source),
					HasGetChanges: edge.Type == EdgeGetChanges || edge.Type == EdgeDCSync,
					HasGetChangesAll: edge.Type == EdgeGetChangesAll || edge.Type == EdgeDCSync,
				})
			}
		}
	}
	return paths
}

func (e *ADPathEngine) FindDelegationAbuse() []DelegationAbuse {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var abuses []DelegationAbuse
	for _, edge := range e.graph.Edges {
		if edge.Type == EdgeAllowedToDelegate {
			abuses = append(abuses, DelegationAbuse{Source: e.nodeName(edge.Source), Target: e.nodeName(edge.Target), Type: "constrained", CanAbuse: true, Technique: "S4U2Self + S4U2Proxy", MITRE: "T1558.003"})
		}
		if edge.Type == EdgeAllowedToAct {
			abuses = append(abuses, DelegationAbuse{Source: e.nodeName(edge.Source), Target: e.nodeName(edge.Target), Type: "rbcd", CanAbuse: true, Technique: "Resource-Based Constrained Delegation", MITRE: "T1558.003"})
		}
	}
	for _, node := range e.graph.Nodes {
		if node.Type == NodeComputer {
			if uc, ok := node.Properties["unconstrainedDelegation"].(bool); ok && uc {
				abuses = append(abuses, DelegationAbuse{Source: node.Name, Type: "unconstrained", CanAbuse: true, Technique: "Unconstrained Delegation TGT capture", MITRE: "T1558.003"})
			}
		}
	}
	return abuses
}

func (e *ADPathEngine) FindGPOAbuse() []GPOAbuse {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var abuses []GPOAbuse
	for _, node := range e.graph.Nodes {
		if node.Type != NodeGPO { continue }
		var linkedOUs, hvts []string
		for _, edge := range e.graph.Edges {
			if edge.Source == node.ID && edge.Type == EdgeGPLink { linkedOUs = append(linkedOUs, e.nodeName(edge.Target)) }
		}
		for _, edge := range e.graph.Edges {
			if edge.Type == EdgeContains {
				for _, ou := range linkedOUs {
					if e.nodeName(edge.Source) == ou {
						if t := e.graph.Nodes[edge.Target]; t != nil && t.HighValue { hvts = append(hvts, t.Name) }
					}
				}
			}
		}
		var canModify string
		for _, edge := range e.graph.Edges {
			if edge.Target == node.ID && (edge.Type == EdgeGenericAll || edge.Type == EdgeGenericWrite) { canModify = e.nodeName(edge.Source); break }
		}
		if canModify != "" && len(hvts) > 0 {
			abuses = append(abuses, GPOAbuse{GPOName: node.Name, GPOID: node.ID, LinkedOUs: linkedOUs, AffectedHVTs: hvts, CanModify: canModify, Technique: "GPO modification for code execution", MITRE: "T1484.001"})
		}
	}
	return abuses
}

func (e *ADPathEngine) FindCertificateAbuse() []CertAbuse {
	e.mu.RLock()
	defer e.mu.RUnlock()
	type escCheck struct {
		esc, vuln, mitre string
		check            func(*Node) bool
	}
	checks := []escCheck{
		{"ESC1", "Enrollee supplies SAN + authentication EKU", "T1649", func(n *Node) bool { san, _ := n.Properties["enrolleeSuppliesSAN"].(bool); auth, _ := n.Properties["authenticationEKU"].(bool); return san && auth }},
		{"ESC2", "Any purpose EKU or SubCA", "T1649", func(n *Node) bool { ap, _ := n.Properties["anyPurposeEKU"].(bool); sub, _ := n.Properties["isSubCA"].(bool); return ap || sub }},
		{"ESC4", "Vulnerable template ACL", "T1649", func(n *Node) bool { v, _ := n.Properties["vulnerableACL"].(bool); return v }},
		{"ESC6", "EDITF_ATTRIBUTESUBJECTALTNAME2", "T1649", func(n *Node) bool { v, _ := n.Properties["editfFlag"].(bool); return v }},
		{"ESC8", "NTLM relay to HTTP enrollment", "T1649", func(n *Node) bool { v, _ := n.Properties["httpEnrollment"].(bool); return v }},
	}
	var abuses []CertAbuse
	for _, node := range e.graph.Nodes {
		if node.Type != NodeCertTmpl { continue }
		caName, _ := node.Properties["caName"].(string)
		for _, c := range checks {
			if c.check(node) {
				abuses = append(abuses, CertAbuse{TemplateName: node.Name, CAName: caName, ESCType: c.esc, Vulnerability: c.vuln, Exploitability: 8.0, RequiresEnroll: true, CanEscalate: true, MITRE: c.mitre})
			}
		}
	}
	return abuses
}

func (e *ADPathEngine) ImportBloodHound(data []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var bh BloodHoundData
	if err := json.Unmarshal(data, &bh); err != nil { return fmt.Errorf("parse: %w", err) }
	importList := func(items []map[string]any, ntype NodeType) {
		for _, item := range items {
			name, _ := item["name"].(string)
			id, _ := item["objectid"].(string)
			n := &Node{ID: id, Name: name, Type: ntype, Properties: item}
			if hv, ok := item["highvalue"].(bool); ok { n.HighValue = hv }
			e.graph.Nodes[id] = n
		}
	}
	importList(bh.Users, NodeUser)
	importList(bh.Computers, NodeComputer)
	importList(bh.Groups, NodeGroup)
	importList(bh.Domains, NodeDomain)
	importList(bh.OUs, NodeOU)
	importList(bh.GPOs, NodeGPO)
	return nil
}

func (e *ADPathEngine) ExportGraph() ([]byte, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return json.MarshalIndent(e.graph, "", "  ")
}

func (e *ADPathEngine) GetBloodHoundData() *BloodHoundData {
	e.mu.RLock()
	defer e.mu.RUnlock()
	bh := &BloodHoundData{Meta: map[string]any{"type": "neuroartex_export", "version": 5}}
	for _, n := range e.graph.Nodes {
		entry := map[string]any{"name": n.Name, "objectid": n.ID}
		for k, v := range n.Properties { entry[k] = v }
		switch n.Type {
		case NodeUser: bh.Users = append(bh.Users, entry)
		case NodeComputer: bh.Computers = append(bh.Computers, entry)
		case NodeGroup: bh.Groups = append(bh.Groups, entry)
		case NodeDomain: bh.Domains = append(bh.Domains, entry)
		case NodeOU: bh.OUs = append(bh.OUs, entry)
		case NodeGPO: bh.GPOs = append(bh.GPOs, entry)
		}
	}
	return bh
}

func (e *ADPathEngine) Recommend(source string) []Recommendation {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var recs []Recommendation
	p := 1
	for _, node := range e.graph.Nodes {
		if !node.HighValue || node.ID == source { continue }
		paths := e.findPathsUnlocked(source, node.ID, 6)
		for _, path := range paths {
			recs = append(recs, Recommendation{Path: &path, Priority: p, Description: fmt.Sprintf("Path to %s via %d hops", node.Name, path.Length), Difficulty: diffFromRisk(path.Risk), Impact: "high", MITRE: path.MITRE})
			p++
		}
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Path.Risk > recs[j].Path.Risk })
	if len(recs) > 10 { recs = recs[:10] }
	return recs
}

func (e *ADPathEngine) NodeStats() map[string]int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	stats := map[string]int{"edges": len(e.graph.Edges)}
	for _, n := range e.graph.Nodes { stats[string(n.Type)]++ }
	return stats
}

func (e *ADPathEngine) FindShortestPath(source, target string) *PathResult {
	e.mu.RLock()
	defer e.mu.RUnlock()
	type bfsNode struct { id string; path []PathHop }
	visited := map[string]bool{source: true}
	queue := []bfsNode{{id: source}}
	for len(queue) > 0 {
		cur := queue[0]; queue = queue[1:]
		for _, edge := range e.graph.adj[cur.id] {
			if visited[edge.Target] { continue }
			hop := PathHop{Node: edge.Target, NodeName: e.nodeName(edge.Target), Relationship: edge.Type, Exploitable: isExploitable(edge.Type), Technique: techniqueForEdge(edge.Type), MITRE: mitreForEdge(edge.Type)}
			np := make([]PathHop, len(cur.path)+1); copy(np, cur.path); np[len(cur.path)] = hop
			if edge.Target == target {
				r := PathResult{ID: genID(), Source: source, Target: target, Hops: np, Risk: calcRisk(np), MITRE: collectMITRE(np), Length: len(np)}
				return &r
			}
			visited[edge.Target] = true
			queue = append(queue, bfsNode{id: edge.Target, path: np})
		}
	}
	return nil
}

func (e *ADPathEngine) findPathsUnlocked(source, target string, maxDepth int) []PathResult {
	if maxDepth <= 0 { maxDepth = 10 }
	var results []PathResult
	visited := make(map[string]bool)
	var cur []PathHop
	var dfs func(string, int)
	dfs = func(c string, d int) {
		if d > maxDepth || len(results) >= 20 { return }
		if c == target {
			p := make([]PathHop, len(cur)); copy(p, cur)
			results = append(results, PathResult{ID: genID(), Source: source, Target: target, Hops: p, Risk: calcRisk(p), MITRE: collectMITRE(p), Length: len(p)})
			return
		}
		visited[c] = true; defer func() { visited[c] = false }()
		for _, edge := range e.graph.adj[c] {
			if !visited[edge.Target] {
				cur = append(cur, PathHop{Node: edge.Target, NodeName: e.nodeName(edge.Target), Relationship: edge.Type, Exploitable: isExploitable(edge.Type), Technique: techniqueForEdge(edge.Type), MITRE: mitreForEdge(edge.Type)})
				dfs(edge.Target, d+1)
				cur = cur[:len(cur)-1]
			}
		}
	}
	dfs(source, 0)
	sort.Slice(results, func(i, j int) bool { return results[i].Risk > results[j].Risk })
	return results
}

func (e *ADPathEngine) nodeName(id string) string {
	if n, ok := e.graph.Nodes[id]; ok { return n.Name }
	return id
}

func calcRisk(hops []PathHop) float64 {
	if len(hops) == 0 { return 0 }
	r := 10.0
	for _, h := range hops { if !h.Exploitable { r -= 2.0 } }
	r -= float64(len(hops)) * 0.5
	if r < 0 { r = 0 }
	return r
}

func collectMITRE(hops []PathHop) []string {
	seen := make(map[string]bool); var m []string
	for _, h := range hops { if h.MITRE != "" && !seen[h.MITRE] { seen[h.MITRE] = true; m = append(m, h.MITRE) } }
	return m
}

func isExploitable(t EdgeType) bool {
	return map[EdgeType]bool{EdgeGenericAll: true, EdgeGenericWrite: true, EdgeWriteDACL: true, EdgeWriteOwner: true, EdgeForceChangePass: true, EdgeAddMember: true, EdgeAdminTo: true, EdgeDCSync: true, EdgeAllowedToDelegate: true, EdgeAllowedToAct: true, EdgeOwns: true}[t]
}

func techniqueForEdge(t EdgeType) string {
	m := map[EdgeType]string{EdgeGenericAll: "Object takeover", EdgeGenericWrite: "Targeted kerberoasting", EdgeWriteDACL: "DACL modification", EdgeWriteOwner: "Take ownership", EdgeForceChangePass: "Password reset", EdgeAddMember: "Group membership abuse", EdgeAdminTo: "Local admin pivot", EdgeHasSession: "Credential harvesting", EdgeDCSync: "DCSync", EdgeAllowedToDelegate: "Constrained delegation (S4U)", EdgeAllowedToAct: "RBCD abuse", EdgeCanRDP: "RDP", EdgeCanPSRemote: "PS remoting", EdgeExecuteDCOM: "DCOM execution", EdgeOwns: "Owner abuse"}
	if s, ok := m[t]; ok { return s }
	return string(t)
}

func mitreForEdge(t EdgeType) string {
	m := map[EdgeType]string{EdgeGenericAll: "T1222.001", EdgeWriteDACL: "T1222.001", EdgeForceChangePass: "T1098", EdgeAddMember: "T1098.007", EdgeAdminTo: "T1078", EdgeHasSession: "T1550.002", EdgeDCSync: "T1003.006", EdgeAllowedToDelegate: "T1558.003", EdgeCanRDP: "T1021.001", EdgeCanPSRemote: "T1021.006", EdgeExecuteDCOM: "T1021.003"}
	return m[t]
}

func diffFromRisk(r float64) string {
	if r >= 8 { return "easy" }; if r >= 5 { return "medium" }; return "hard"
}

func genID() string { b := make([]byte, 6); _, _ = rand.Read(b); return hex.EncodeToString(b) }
