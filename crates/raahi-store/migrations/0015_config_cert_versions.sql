-- Committed SQLite generations for routing configuration and TLS certificates so
-- interrupted configuration/certificate mutations and concurrent reloads are
-- deterministically recoverable and strictly ordered (R7-2, R7-3).
ALTER TABLE settings ADD COLUMN config_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE settings ADD COLUMN cert_version INTEGER NOT NULL DEFAULT 0;

-- Routing / proxy configuration triggers.
CREATE TRIGGER trg_cfg_ver_services_ins AFTER INSERT ON services
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_services_upd AFTER UPDATE ON services
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_services_del AFTER DELETE ON services
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;

CREATE TRIGGER trg_cfg_ver_targets_ins AFTER INSERT ON targets
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_targets_upd AFTER UPDATE ON targets
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_targets_del AFTER DELETE ON targets
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;

CREATE TRIGGER trg_cfg_ver_routes_ins AFTER INSERT ON routes
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_routes_upd AFTER UPDATE ON routes
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_routes_del AFTER DELETE ON routes
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;

CREATE TRIGGER trg_cfg_ver_stream_routes_ins AFTER INSERT ON stream_routes
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_stream_routes_upd AFTER UPDATE ON stream_routes
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_stream_routes_del AFTER DELETE ON stream_routes
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;

CREATE TRIGGER trg_cfg_ver_plugins_ins AFTER INSERT ON plugins
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_plugins_upd AFTER UPDATE ON plugins
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_plugins_del AFTER DELETE ON plugins
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;

CREATE TRIGGER trg_cfg_ver_consumers_ins AFTER INSERT ON consumers
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_consumers_upd AFTER UPDATE ON consumers
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_consumers_del AFTER DELETE ON consumers
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;

CREATE TRIGGER trg_cfg_ver_credentials_ins AFTER INSERT ON consumer_credentials
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_credentials_upd AFTER UPDATE ON consumer_credentials
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_credentials_del AFTER DELETE ON consumer_credentials
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;

CREATE TRIGGER trg_cfg_ver_wasm_ins AFTER INSERT ON wasm_modules
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_wasm_upd AFTER UPDATE ON wasm_modules
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_wasm_del AFTER DELETE ON wasm_modules
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;

CREATE TRIGGER trg_cfg_ver_discovery_ins AFTER INSERT ON discovery_sources
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_discovery_upd AFTER UPDATE ON discovery_sources
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cfg_ver_discovery_del AFTER DELETE ON discovery_sources
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;

CREATE TRIGGER trg_cfg_ver_settings_upd
AFTER UPDATE OF proxy_http_addr, proxy_https_addr, admin_addr, default_lb, http3_enabled, active_certificate_id ON settings
WHEN NEW.id = 1
BEGIN UPDATE settings SET config_version = config_version + 1 WHERE id = 1; END;

-- TLS certificate triggers (including default/active certificate selection).
CREATE TRIGGER trg_cert_ver_certificates_ins AFTER INSERT ON certificates
BEGIN UPDATE settings SET cert_version = cert_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cert_ver_certificates_upd AFTER UPDATE ON certificates
BEGIN UPDATE settings SET cert_version = cert_version + 1 WHERE id = 1; END;
CREATE TRIGGER trg_cert_ver_certificates_del AFTER DELETE ON certificates
BEGIN UPDATE settings SET cert_version = cert_version + 1 WHERE id = 1; END;

CREATE TRIGGER trg_cert_ver_settings_active_upd
AFTER UPDATE OF active_certificate_id ON settings
WHEN NEW.id = 1
BEGIN UPDATE settings SET cert_version = cert_version + 1 WHERE id = 1; END;
