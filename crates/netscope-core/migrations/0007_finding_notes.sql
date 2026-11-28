-- Explanations attached to a finding ([LocalizedText] as JSON).
ALTER TABLE findings ADD COLUMN notes_json TEXT NOT NULL DEFAULT '[]';
