CREATE TABLE web_testers (
  email TEXT PRIMARY KEY CHECK (email = lower(email) AND char_length(email) BETWEEN 3 AND 254),
  name TEXT CHECK (name IS NULL OR char_length(btrim(name)) BETWEEN 1 AND 120),
  session_revocation_pending BOOLEAN NOT NULL DEFAULT false
);
