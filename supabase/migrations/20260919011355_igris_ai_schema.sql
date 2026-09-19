/*
# Igris AI — Core Schema

1. New Tables
- `scans` — individual artifact analyses (email, text, link, audio, file)
- `cases` — investigation cases that group multiple scans
- `case_artifacts` — association table linking scans to cases
- `case_notes` — analyst notes on a case
- `timeline_events` — per-case timeline entries

2. Security
- Single-tenant app (no auth). RLS enabled on all tables.
- Policies allow anon + authenticated full CRUD (intentionally shared demo workspace).
*/

-- ============================================================
-- scans
-- ============================================================
CREATE TABLE IF NOT EXISTS scans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_type text NOT NULL CHECK (scan_type IN ('email','text','link','audio','file')),
  input_summary text,
  input_hash text,
  raw_input jsonb,
  verdict text,
  risk_score integer DEFAULT 0,
  risk_band text,
  threat_category text,
  confidence numeric(3,2) DEFAULT 0,
  severity text,
  evidence jsonb DEFAULT '[]'::jsonb,
  indicators jsonb DEFAULT '[]'::jsonb,
  explanation text,
  recommended_actions jsonb DEFAULT '[]'::jsonb,
  limitations jsonb DEFAULT '[]'::jsonb,
  llm_reasoning text,
  metadata jsonb DEFAULT '{}'::jsonb,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE scans ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "anon_select_scans" ON scans;
CREATE POLICY "anon_select_scans" ON scans FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_scans" ON scans;
CREATE POLICY "anon_insert_scans" ON scans FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_scans" ON scans;
CREATE POLICY "anon_update_scans" ON scans FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_scans" ON scans;
CREATE POLICY "anon_delete_scans" ON scans FOR DELETE
  TO anon, authenticated USING (true);

CREATE INDEX IF NOT EXISTS idx_scans_type ON scans(scan_type);
CREATE INDEX IF NOT EXISTS idx_scans_risk ON scans(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);

-- ============================================================
-- cases
-- ============================================================
CREATE TABLE IF NOT EXISTS cases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_number text UNIQUE NOT NULL DEFAULT ('IGR-' || upper(substr(encode(gen_random_bytes(3), 'hex'), 1, 6))),
  title text NOT NULL,
  description text,
  severity text DEFAULT 'medium' CHECK (severity IN ('low','medium','high','critical')),
  status text DEFAULT 'open' CHECK (status IN ('open','investigating','contained','resolved')),
  correlation_summary text,
  correlated_risk_score integer DEFAULT 0,
  correlation_factors jsonb DEFAULT '[]'::jsonb,
  assigned_analyst text,
  metadata jsonb DEFAULT '{}'::jsonb,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

ALTER TABLE cases ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "anon_select_cases" ON cases;
CREATE POLICY "anon_select_cases" ON cases FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_cases" ON cases;
CREATE POLICY "anon_insert_cases" ON cases FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_cases" ON cases;
CREATE POLICY "anon_update_cases" ON cases FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_cases" ON cases;
CREATE POLICY "anon_delete_cases" ON cases FOR DELETE
  TO anon, authenticated USING (true);

CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
CREATE INDEX IF NOT EXISTS idx_cases_severity ON cases(severity);
CREATE INDEX IF NOT EXISTS idx_cases_created ON cases(created_at DESC);

-- ============================================================
-- case_artifacts
-- ============================================================
CREATE TABLE IF NOT EXISTS case_artifacts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  scan_id uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  relationship_note text,
  created_at timestamptz DEFAULT now(),
  UNIQUE(case_id, scan_id)
);

ALTER TABLE case_artifacts ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "anon_select_case_artifacts" ON case_artifacts;
CREATE POLICY "anon_select_case_artifacts" ON case_artifacts FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_case_artifacts" ON case_artifacts;
CREATE POLICY "anon_insert_case_artifacts" ON case_artifacts FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_case_artifacts" ON case_artifacts;
CREATE POLICY "anon_update_case_artifacts" ON case_artifacts FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_case_artifacts" ON case_artifacts;
CREATE POLICY "anon_delete_case_artifacts" ON case_artifacts FOR DELETE
  TO anon, authenticated USING (true);

CREATE INDEX IF NOT EXISTS idx_case_artifacts_case ON case_artifacts(case_id);
CREATE INDEX IF NOT EXISTS idx_case_artifacts_scan ON case_artifacts(scan_id);

-- ============================================================
-- case_notes
-- ============================================================
CREATE TABLE IF NOT EXISTS case_notes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  note text NOT NULL,
  author text DEFAULT 'analyst',
  created_at timestamptz DEFAULT now()
);

ALTER TABLE case_notes ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "anon_select_case_notes" ON case_notes;
CREATE POLICY "anon_select_case_notes" ON case_notes FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_case_notes" ON case_notes;
CREATE POLICY "anon_insert_case_notes" ON case_notes FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_case_notes" ON case_notes;
CREATE POLICY "anon_update_case_notes" ON case_notes FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_case_notes" ON case_notes;
CREATE POLICY "anon_delete_case_notes" ON case_notes FOR DELETE
  TO anon, authenticated USING (true);

CREATE INDEX IF NOT EXISTS idx_case_notes_case ON case_notes(case_id);

-- ============================================================
-- timeline_events
-- ============================================================
CREATE TABLE IF NOT EXISTS timeline_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid REFERENCES cases(id) ON DELETE CASCADE,
  scan_id uuid REFERENCES scans(id) ON DELETE SET NULL,
  event_type text NOT NULL,
  title text NOT NULL,
  description text,
  severity text,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE timeline_events ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "anon_select_timeline_events" ON timeline_events;
CREATE POLICY "anon_select_timeline_events" ON timeline_events FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_timeline_events" ON timeline_events;
CREATE POLICY "anon_insert_timeline_events" ON timeline_events FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_timeline_events" ON timeline_events;
CREATE POLICY "anon_update_timeline_events" ON timeline_events FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_timeline_events" ON timeline_events;
CREATE POLICY "anon_delete_timeline_events" ON timeline_events FOR DELETE
  TO anon, authenticated USING (true);

CREATE INDEX IF NOT EXISTS idx_timeline_case ON timeline_events(case_id);
CREATE INDEX IF NOT EXISTS idx_timeline_created ON timeline_events(created_at DESC);

-- ============================================================
-- updated_at trigger for cases
-- ============================================================
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS trigger AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS cases_updated_at ON cases;
CREATE TRIGGER cases_updated_at BEFORE UPDATE ON cases
  FOR EACH ROW EXECUTE FUNCTION update_updated_at();