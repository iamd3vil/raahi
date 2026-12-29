-- Refine config_version / cert_version triggers so routine observation-only writes
-- (discovery `last_seen_at` / `missing_since` refreshes and ACME `acme_status`-only
-- updates) do not trigger needless proxy rebuilds, cache purges, or cluster churn (R8-1).

DROP TRIGGER IF EXISTS trg_cfg_ver_targets_upd;
CREATE TRIGGER trg_cfg_ver_targets_upd AFTER UPDATE ON targets
WHEN OLD.service_id IS NOT NEW.service_id
  OR OLD.host IS NOT NEW.host
  OR OLD.port IS NOT NEW.port
  OR OLD.weight IS NOT NEW.weight
  OR OLD.priority IS NOT NEW.priority
  OR OLD.enabled IS NOT NEW.enabled
  OR OLD.state IS NOT NEW.state
  OR OLD.metadata IS NOT NEW.metadata
BEGIN
    UPDATE settings SET config_version = config_version + 1 WHERE id = 1;
END;

DROP TRIGGER IF EXISTS trg_cert_ver_certificates_upd;
CREATE TRIGGER trg_cert_ver_certificates_upd AFTER UPDATE ON certificates
WHEN OLD.name IS NOT NEW.name
  OR OLD.sni IS NOT NEW.sni
  OR OLD.cert_pem IS NOT NEW.cert_pem
  OR OLD.key_pem IS NOT NEW.key_pem
BEGIN
    UPDATE settings SET cert_version = cert_version + 1 WHERE id = 1;
END;
