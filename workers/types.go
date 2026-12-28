package workers

import "time"

// WorkerType identifies the specialization of a worker.
type WorkerType string

const (
	WorkerRecon       WorkerType = "recon"
	WorkerExploit     WorkerType = "exploit"
	WorkerC2          WorkerType = "c2"
	WorkerMobile      WorkerType = "mobile"
	WorkerReport      WorkerType = "report"
	WorkerCodeAudit   WorkerType = "code_audit"
	WorkerOSINT       WorkerType = "osint"
	WorkerSocial      WorkerType = "social"
	WorkerCloud       WorkerType = "cloud"
	WorkerInfra       WorkerType = "infra"
	WorkerBinaryRE    WorkerType = "binary_re"
	WorkerWebExploit  WorkerType = "web_exploit"
	WorkerADAttack    WorkerType = "ad_attack"
	WorkerPhishing    WorkerType = "phishing"
	WorkerPivot       WorkerType = "pivot"
	WorkerPersistence WorkerType = "persistence"
	WorkerEvasion     WorkerType = "evasion"
	WorkerGeneral     WorkerType = "general"
)

// AllWorkerTypes is the full list of worker specializations.
var AllWorkerTypes = []WorkerType{
	WorkerRecon, WorkerExploit, WorkerC2, WorkerMobile, WorkerReport,
	WorkerCodeAudit, WorkerOSINT, WorkerSocial, WorkerCloud, WorkerInfra,
	WorkerBinaryRE, WorkerWebExploit, WorkerADAttack, WorkerPhishing,
	WorkerPivot, WorkerPersistence, WorkerEvasion, WorkerGeneral,
}

// WorkerState represents the lifecycle state of a worker.
type WorkerState string

const (
	StateIdle     WorkerState = "idle"
	StateRunning  WorkerState = "running"
	StatePaused   WorkerState = "paused"
	StateStopped  WorkerState = "stopped"
	StateError    WorkerState = "error"
	StateDraining WorkerState = "draining"
)

// Task is a unit of work dispatched to a worker.
type Task struct {
	ID          string            `json:"id"`
	Type        WorkerType        `json:"type"`
	Priority    int               `json:"priority"`
	Payload     map[string]any    `json:"payload"`
	Context     map[string]string `json:"context"`
	CreatedAt   time.Time         `json:"created_at"`
	StartedAt   *time.Time        `json:"started_at,omitempty"`
	CompletedAt *time.Time        `json:"completed_at,omitempty"`
	Status      string            `json:"status"`
	Result      any               `json:"result,omitempty"`
	Error       string            `json:"error,omitempty"`
	RetryCount  int               `json:"retry_count"`
	MaxRetries  int               `json:"max_retries"`
}

// WorkerInfo describes a worker instance for monitoring.
type WorkerInfo struct {
	ID        string      `json:"id"`
	Type      WorkerType  `json:"type"`
	State     WorkerState `json:"state"`
	Model     string      `json:"model"`
	TaskCount int         `json:"task_count"`
	StartedAt time.Time   `json:"started_at"`
	LastTask  *time.Time  `json:"last_task,omitempty"`
}
