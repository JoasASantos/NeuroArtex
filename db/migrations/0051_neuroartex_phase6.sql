-- NeuroArtex Phase 6: Persistent memory, voting, gates, learning tables
-- Adds tables for validation gates, multi-agent voting, persistent memory,
-- shared memory, self-learning, and kill chain planning.

BEGIN;

-- ============================================================
-- Persistent Memory
-- ============================================================
CREATE TABLE IF NOT EXISTS worker_memory (
    id              TEXT PRIMARY KEY,
    memory_type     TEXT NOT NULL CHECK (memory_type IN ('finding','technique','credential','target','decision','learning','context')),
    session_id      TEXT NOT NULL,
    worker_id       TEXT NOT NULL,
    key             TEXT NOT NULL,
    value           JSONB NOT NULL DEFAULT '{}',
    tags            TEXT[] DEFAULT '{}',
    confidence      DOUBLE PRECISION DEFAULT 0.5,
    access_count    INTEGER DEFAULT 0,
    shared_with     TEXT[] DEFAULT '{}',
    metadata        JSONB DEFAULT '{}',
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_worker_memory_session ON worker_memory(session_id);
CREATE INDEX idx_worker_memory_worker ON worker_memory(worker_id);
CREATE INDEX idx_worker_memory_type ON worker_memory(memory_type);
CREATE INDEX idx_worker_memory_key ON worker_memory(key);
CREATE INDEX idx_worker_memory_tags ON worker_memory USING GIN(tags);
CREATE INDEX idx_worker_memory_shared ON worker_memory USING GIN(shared_with);

-- ============================================================
-- Validation Gates
-- ============================================================
CREATE TABLE IF NOT EXISTS validation_gates (
    id              TEXT PRIMARY KEY,
    gate_type       TEXT NOT NULL CHECK (gate_type IN ('false_positive','exploit_verify','path_discovery','severity_confirm','scope_check','compliance_check')),
    finding_id      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','passed','failed','skipped','needs_review')),
    resolution      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at     TIMESTAMPTZ
);

CREATE INDEX idx_validation_gates_finding ON validation_gates(finding_id);
CREATE INDEX idx_validation_gates_status ON validation_gates(status);
CREATE INDEX idx_validation_gates_type ON validation_gates(gate_type);

CREATE TABLE IF NOT EXISTS gate_evidence (
    id              TEXT PRIMARY KEY,
    gate_id         TEXT NOT NULL REFERENCES validation_gates(id) ON DELETE CASCADE,
    evidence_type   TEXT NOT NULL,
    content         TEXT NOT NULL,
    source          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_gate_evidence_gate ON gate_evidence(gate_id);

CREATE TABLE IF NOT EXISTS gate_votes (
    id              SERIAL PRIMARY KEY,
    gate_id         TEXT NOT NULL REFERENCES validation_gates(id) ON DELETE CASCADE,
    worker_id       TEXT NOT NULL,
    worker_type     TEXT NOT NULL,
    decision        TEXT NOT NULL CHECK (decision IN ('confirm','reject','uncertain')),
    confidence      DOUBLE PRECISION DEFAULT 0.5,
    reasoning       TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(gate_id, worker_id)
);

CREATE INDEX idx_gate_votes_gate ON gate_votes(gate_id);

-- ============================================================
-- Multi-Agent Voting / Consensus
-- ============================================================
CREATE TABLE IF NOT EXISTS voting_sessions (
    id              TEXT PRIMARY KEY,
    topic           TEXT NOT NULL,
    finding_id      TEXT,
    strategy        TEXT NOT NULL CHECK (strategy IN ('majority','unanimous','weighted','quorum')),
    min_voters      INTEGER DEFAULT 1,
    quorum_percent  DOUBLE PRECISION DEFAULT 50,
    timeout_seconds INTEGER DEFAULT 300,
    weight_by_role  BOOLEAN DEFAULT FALSE,
    outcome_decision TEXT,
    outcome_confidence DOUBLE PRECISION,
    outcome_reason  TEXT,
    eligible_ids    TEXT[] DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at       TIMESTAMPTZ
);

CREATE INDEX idx_voting_sessions_finding ON voting_sessions(finding_id);
CREATE INDEX idx_voting_sessions_status ON voting_sessions((CASE WHEN closed_at IS NULL THEN 'open' ELSE 'closed' END));

CREATE TABLE IF NOT EXISTS voting_ballots (
    id              SERIAL PRIMARY KEY,
    session_id      TEXT NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
    voter_id        TEXT NOT NULL,
    voter_role      TEXT,
    decision        TEXT NOT NULL CHECK (decision IN ('confirm','reject','abstain','uncertain')),
    confidence      DOUBLE PRECISION DEFAULT 0.5,
    reasoning       TEXT,
    weight          DOUBLE PRECISION DEFAULT 1.0,
    cast_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(session_id, voter_id)
);

CREATE INDEX idx_voting_ballots_session ON voting_ballots(session_id);

-- ============================================================
-- Self-Learning / Lessons
-- ============================================================
CREATE TABLE IF NOT EXISTS learning_lessons (
    id              TEXT PRIMARY KEY,
    lesson_type     TEXT NOT NULL CHECK (lesson_type IN ('success','failure','pattern','optimization','false_positive_reduction')),
    engagement_type TEXT,
    target_type     TEXT,
    technique       TEXT NOT NULL,
    description     TEXT,
    context         JSONB DEFAULT '{}',
    outcome         TEXT,
    confidence      DOUBLE PRECISION DEFAULT 0.5,
    use_count       INTEGER DEFAULT 1,
    success_rate    DOUBLE PRECISION DEFAULT 0.0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_learning_lessons_type ON learning_lessons(lesson_type);
CREATE INDEX idx_learning_lessons_technique ON learning_lessons(technique);
CREATE INDEX idx_learning_lessons_engagement ON learning_lessons(engagement_type);

-- ============================================================
-- Kill Chain Plans
-- ============================================================
CREATE TABLE IF NOT EXISTS killchain_plans (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    engagement_type TEXT NOT NULL,
    target          TEXT NOT NULL,
    scope           TEXT[] DEFAULT '{}',
    current_phase   TEXT DEFAULT 'reconnaissance',
    status          TEXT DEFAULT 'planning' CHECK (status IN ('planning','running','paused','completed','failed')),
    memory          JSONB DEFAULT '{"discoveries":[],"credentials":[],"access_paths":[],"pivots":[],"custom_data":{}}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_killchain_plans_status ON killchain_plans(status);

CREATE TABLE IF NOT EXISTS killchain_steps (
    id              TEXT PRIMARY KEY,
    plan_id         TEXT NOT NULL REFERENCES killchain_plans(id) ON DELETE CASCADE,
    phase           TEXT NOT NULL,
    name            TEXT NOT NULL,
    description     TEXT,
    status          TEXT DEFAULT 'pending' CHECK (status IN ('pending','running','completed','failed','skipped','blocked')),
    tools           JSONB DEFAULT '[]',
    depends_on      TEXT[] DEFAULT '{}',
    output          TEXT,
    findings        TEXT[] DEFAULT '{}',
    gate_ids        TEXT[] DEFAULT '{}',
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    error           TEXT,
    retry_count     INTEGER DEFAULT 0,
    max_retries     INTEGER DEFAULT 2
);

CREATE INDEX idx_killchain_steps_plan ON killchain_steps(plan_id);
CREATE INDEX idx_killchain_steps_status ON killchain_steps(status);
CREATE INDEX idx_killchain_steps_phase ON killchain_steps(phase);

-- ============================================================
-- Gate Config Presets (stored per-engagement)
-- ============================================================
CREATE TABLE IF NOT EXISTS gate_config_presets (
    id              SERIAL PRIMARY KEY,
    preset_name     TEXT NOT NULL,
    gate_type       TEXT NOT NULL,
    enabled         BOOLEAN DEFAULT TRUE,
    auto_approve    BOOLEAN DEFAULT FALSE,
    require_votes   INTEGER DEFAULT 1,
    timeout_seconds INTEGER DEFAULT 300,
    worker_types    TEXT[] DEFAULT '{}'
);

INSERT INTO gate_config_presets (preset_name, gate_type, enabled, auto_approve, require_votes, timeout_seconds) VALUES
    ('balanced', 'false_positive', true, false, 2, 300),
    ('balanced', 'exploit_verify', true, false, 1, 600),
    ('balanced', 'path_discovery', true, true, 1, 300),
    ('balanced', 'severity_confirm', true, true, 1, 300),
    ('balanced', 'scope_check', true, false, 1, 120),
    ('balanced', 'compliance_check', true, false, 1, 120),
    ('strict', 'false_positive', true, false, 3, 300),
    ('strict', 'exploit_verify', true, false, 2, 600),
    ('strict', 'path_discovery', true, false, 2, 300),
    ('strict', 'severity_confirm', true, false, 2, 300),
    ('strict', 'scope_check', true, false, 1, 120),
    ('strict', 'compliance_check', true, false, 1, 120),
    ('fast', 'false_positive', true, true, 1, 120),
    ('fast', 'exploit_verify', true, true, 1, 300),
    ('fast', 'path_discovery', false, false, 0, 0),
    ('fast', 'severity_confirm', false, false, 0, 0),
    ('fast', 'scope_check', true, true, 1, 60),
    ('fast', 'compliance_check', false, false, 0, 0)
ON CONFLICT DO NOTHING;

COMMIT;
