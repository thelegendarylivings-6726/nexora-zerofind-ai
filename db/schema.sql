CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS zf_users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  email_verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  disabled_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS zf_email_verifications (
  token_hash TEXT PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES zf_users(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS zf_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES zf_users(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS zf_sessions_user_idx ON zf_sessions(user_id);

CREATE TABLE IF NOT EXISTS zf_domains (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES zf_users(id) ON DELETE CASCADE,
  domain TEXT NOT NULL,
  challenge_token TEXT NOT NULL,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(user_id, domain)
);
CREATE INDEX IF NOT EXISTS zf_domains_verified_idx ON zf_domains(user_id, domain, verified_at);

CREATE TABLE IF NOT EXISTS zf_audit_events (
  id BIGSERIAL PRIMARY KEY,
  user_id UUID REFERENCES zf_users(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL,
  resource_type TEXT,
  resource_id TEXT,
  request_id TEXT NOT NULL,
  outcome TEXT NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS zf_audit_user_created_idx ON zf_audit_events(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS zf_audit_request_idx ON zf_audit_events(request_id);

CREATE TABLE IF NOT EXISTS zf_assessments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES zf_users(id) ON DELETE CASCADE,
  domain_id UUID NOT NULL REFERENCES zf_domains(id) ON DELETE RESTRICT,
  request_id TEXT NOT NULL UNIQUE,
  assessment_type TEXT NOT NULL,
  status TEXT NOT NULL,
  summary JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS zf_assessments_user_created_idx ON zf_assessments(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS zf_remediation_decisions (
  id BIGSERIAL PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES zf_users(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approved_for_manual_fix','rejected')),
  rationale TEXT NOT NULL DEFAULT '',
  request_id TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS zf_remediation_user_created_idx ON zf_remediation_decisions(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS zf_sandbox_runs (
  run_id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES zf_users(id) ON DELETE CASCADE,
  filename TEXT NOT NULL,
  source_hash TEXT NOT NULL,
  proposed_source_hash TEXT NOT NULL,
  selected_finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  original_finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  proposed_finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  status TEXT NOT NULL CHECK (status IN ('preview_created','retest_passed','retest_needs_review')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  retested_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS zf_sandbox_user_created_idx ON zf_sandbox_runs(user_id, created_at DESC);
