-- NeuroArtex Persistent Memory Schema
-- Provides shared memory, voting, validation gates, attack planning, and self-learning

BEGIN;

-- Core memory entries table
CREATE TABLE IF NOT EXISTS memories (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    type            VARCHAR(50) NOT NULL CHECK (type IN (
        'finding', 'technique', 'credential', 'infrastructure',
        'relationship', 'lesson', 'pattern', 'context', 'decision'
    )),
    key             TEXT NOT NULL,
    value           JSONB NOT NULL DEFAULT '{}',
    tags            TEXT[] DEFAULT '{}',
    source          VARCHAR(255) NOT NULL,
    engagement_id   UUID,
    confidence      FLOAT NOT NULL DEFAULT 1.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    access_count    BIGINT NOT NULL DEFAULT 0,
    shared_with     TEXT[] DEFAULT '{}',
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_memories_type ON memories(type);
CREATE INDEX idx_memories_engagement ON memories(engagement_id);
CREATE INDEX idx_memories_source ON memories(source);
CREATE INDEX idx_memories_tags ON memories USING GIN(tags);
CREATE INDEX idx_memories_shared ON memories USING GIN(shared_with);
CREATE INDEX idx_memories_key_trgm ON memories USING GIN(key gin_trgm_ops);
CREATE INDEX idx_memories_expires ON memories(expires_at) WHERE expires_at IS NOT NULL;

-- Memory relations (graph edges between memory entries)
CREATE TABLE IF NOT EXISTS memory_relations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    memory_id_1     UUID NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    memory_id_2     UUID NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    relationship    VARCHAR(100) NOT NULL,
    weight          FLOAT NOT NULL DEFAULT 1.0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(memory_id_1, memory_id_2, relationship)
);

CREATE INDEX idx_relations_m1 ON memory_relations(memory_id_1);
CREATE INDEX idx_relations_m2 ON memory_relations(memory_id_2);

-- Voting sessions for multi-agent consensus
CREATE TABLE IF NOT EXISTS voting_sessions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID NOT NULL,
    subject_type    VARCHAR(50) NOT NULL CHECK (subject_type IN (
        'finding', 'exploit', 'technique', 'path', 'decision'
    )),
    subject_id      UUID NOT NULL,
    subject_data    JSONB NOT NULL DEFAULT '{}',
    status          VARCHAR(20) NOT NULL DEFAULT 'open' CHECK (status IN (
        'open', 'closed', 'expired', 'consensus_reached'
    )),
    required_votes  INT NOT NULL DEFAULT 3,
    consensus_threshold FLOAT NOT NULL DEFAULT 0.66,
    result          JSONB,
    opened_by       VARCHAR(255) NOT NULL,
    closes_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at       TIMESTAMPTZ
);

CREATE INDEX idx_voting_engagement ON voting_sessions(engagement_id);
CREATE INDEX idx_voting_status ON voting_sessions(status);

-- Individual ballots cast in voting sessions
CREATE TABLE IF NOT EXISTS ballots (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id      UUID NOT NULL REFERENCES voting_sessions(id) ON DELETE CASCADE,
    voter_id        VARCHAR(255) NOT NULL,
    voter_type      VARCHAR(50) NOT NULL,
    vote            VARCHAR(20) NOT NULL CHECK (vote IN (
        'confirm', 'reject', 'abstain', 'needs_more_info'
    )),
    confidence      FLOAT NOT NULL DEFAULT 1.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    reasoning       TEXT,
    evidence        JSONB DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(session_id, voter_id)
);

CREATE INDEX idx_ballots_session ON ballots(session_id);
CREATE INDEX idx_ballots_voter ON ballots(voter_id);

-- Validation gates for findings and exploits
CREATE TABLE IF NOT EXISTS validation_gates (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID NOT NULL,
    gate_type       VARCHAR(50) NOT NULL CHECK (gate_type IN (
        'false_positive', 'exploitation', 'impact', 'path_discovery',
        'credential', 'lateral_movement', 'persistence', 'exfiltration'
    )),
    subject_id      UUID NOT NULL,
    subject_type    VARCHAR(50) NOT NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN (
        'pending', 'validating', 'passed', 'failed', 'skipped', 'error'
    )),
    validation_method VARCHAR(100),
    input_data      JSONB NOT NULL DEFAULT '{}',
    output_data     JSONB DEFAULT '{}',
    validator_id    VARCHAR(255),
    attempts        INT NOT NULL DEFAULT 0,
    max_attempts    INT NOT NULL DEFAULT 3,
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_gates_engagement ON validation_gates(engagement_id);
CREATE INDEX idx_gates_status ON validation_gates(status);
CREATE INDEX idx_gates_type ON validation_gates(gate_type);

-- Attack plans (cyber kill chain)
CREATE TABLE IF NOT EXISTS attack_plans (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID NOT NULL,
    name            VARCHAR(255) NOT NULL,
    description     TEXT,
    target          JSONB NOT NULL DEFAULT '{}',
    kill_chain      JSONB NOT NULL DEFAULT '[]',
    current_phase   VARCHAR(50) NOT NULL DEFAULT 'reconnaissance' CHECK (current_phase IN (
        'reconnaissance', 'weaponization', 'delivery', 'exploitation',
        'installation', 'command_and_control', 'actions_on_objectives', 'completed', 'aborted'
    )),
    status          VARCHAR(20) NOT NULL DEFAULT 'planning' CHECK (status IN (
        'planning', 'active', 'paused', 'completed', 'aborted', 'failed'
    )),
    priority        INT NOT NULL DEFAULT 5 CHECK (priority >= 1 AND priority <= 10),
    findings        JSONB DEFAULT '[]',
    techniques_used TEXT[] DEFAULT '{}',
    tools_used      TEXT[] DEFAULT '{}',
    worker_assignments JSONB DEFAULT '{}',
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_plans_engagement ON attack_plans(engagement_id);
CREATE INDEX idx_plans_status ON attack_plans(status);
CREATE INDEX idx_plans_phase ON attack_plans(current_phase);

-- Kill chain steps (individual steps within an attack plan)
CREATE TABLE IF NOT EXISTS kill_chain_steps (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    plan_id         UUID NOT NULL REFERENCES attack_plans(id) ON DELETE CASCADE,
    phase           VARCHAR(50) NOT NULL,
    step_order      INT NOT NULL,
    name            VARCHAR(255) NOT NULL,
    description     TEXT,
    technique_id    VARCHAR(20),
    tool            VARCHAR(100),
    worker_type     VARCHAR(50),
    status          VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN (
        'pending', 'running', 'completed', 'failed', 'skipped', 'blocked'
    )),
    depends_on      UUID[],
    input_data      JSONB DEFAULT '{}',
    output_data     JSONB DEFAULT '{}',
    validation_gate_id UUID REFERENCES validation_gates(id),
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_steps_plan ON kill_chain_steps(plan_id);
CREATE INDEX idx_steps_phase ON kill_chain_steps(phase);
CREATE INDEX idx_steps_status ON kill_chain_steps(status);

-- Lessons learned (self-learning)
CREATE TABLE IF NOT EXISTS lessons_learned (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID,
    category        VARCHAR(50) NOT NULL CHECK (category IN (
        'technique_success', 'technique_failure', 'false_positive_pattern',
        'evasion_effectiveness', 'tool_preference', 'target_behavior',
        'detection_avoidance', 'optimization', 'new_attack_path'
    )),
    summary         TEXT NOT NULL,
    details         JSONB NOT NULL DEFAULT '{}',
    context         JSONB DEFAULT '{}',
    applicable_to   TEXT[] DEFAULT '{}',
    effectiveness   FLOAT CHECK (effectiveness >= 0.0 AND effectiveness <= 1.0),
    times_applied   INT NOT NULL DEFAULT 0,
    last_applied_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_lessons_category ON lessons_learned(category);
CREATE INDEX idx_lessons_engagement ON lessons_learned(engagement_id);
CREATE INDEX idx_lessons_applicable ON lessons_learned USING GIN(applicable_to);

-- Tool execution log (tracks tool usage during engagements)
CREATE TABLE IF NOT EXISTS tool_executions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID NOT NULL,
    step_id         UUID REFERENCES kill_chain_steps(id),
    tool_name       VARCHAR(100) NOT NULL,
    tool_type       VARCHAR(50) NOT NULL CHECK (tool_type IN (
        'scanner', 'exploiter', 'c2', 'browser', 'mobile', 'binary',
        'network', 'adb', 'frida', 'radare2', 'custom'
    )),
    command         TEXT,
    parameters      JSONB DEFAULT '{}',
    output          JSONB DEFAULT '{}',
    exit_code       INT,
    duration_ms     BIGINT,
    worker_id       VARCHAR(255),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_executions_engagement ON tool_executions(engagement_id);
CREATE INDEX idx_executions_tool ON tool_executions(tool_name);
CREATE INDEX idx_executions_step ON tool_executions(step_id);

-- Feature flags / engagement settings
CREATE TABLE IF NOT EXISTS engagement_settings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID NOT NULL UNIQUE,
    settings        JSONB NOT NULL DEFAULT '{
        "validation_gates": {
            "false_positive": true,
            "exploitation": true,
            "impact": true,
            "path_discovery": true,
            "credential": true,
            "lateral_movement": false,
            "persistence": false,
            "exfiltration": false
        },
        "voting": {
            "enabled": false,
            "required_votes": 3,
            "consensus_threshold": 0.66,
            "auto_close_minutes": 30
        },
        "tools": {
            "radare2": true,
            "frida": true,
            "playwright": true,
            "devtools": true,
            "adb": false,
            "nmap": true,
            "masscan": false,
            "nuclei": true
        },
        "models": {
            "multi_model": true,
            "routing_strategy": "capability_matched",
            "fallback_enabled": true
        },
        "memory": {
            "persistent": true,
            "shared": true,
            "auto_learn": true
        },
        "kill_chain": {
            "auto_advance": false,
            "require_validation": true,
            "max_parallel_phases": 2
        }
    }',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Trigger to auto-update updated_at columns
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_memories_updated_at BEFORE UPDATE ON memories
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER trg_attack_plans_updated_at BEFORE UPDATE ON attack_plans
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER trg_lessons_updated_at BEFORE UPDATE ON lessons_learned
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER trg_settings_updated_at BEFORE UPDATE ON engagement_settings
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

COMMIT;
