-- Opt-in HTTP/3 (QUIC over UDP) on the HTTPS listen address.
ALTER TABLE settings ADD COLUMN http3_enabled INTEGER NOT NULL DEFAULT 0;
