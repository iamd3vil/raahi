-- Monotonic committed authentication generation for cancellation-safe cluster
-- snapshot publication and primary in-memory authorization reconciliation.
ALTER TABLE settings ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 0;
