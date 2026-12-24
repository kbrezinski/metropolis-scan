CREATE TABLE IF NOT EXISTS task_assessment_profiles (
    task_id BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    version BIGINT NOT NULL CHECK (version > 0),
    profile JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
