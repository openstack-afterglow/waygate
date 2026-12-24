-- NULL preserves legacy client routing and means agent capability is not yet known.
ALTER TABLE waygate_clients ADD COLUMN IF NOT EXISTS allowed_destinations JSON NULL;
ALTER TABLE waygate_servers ADD COLUMN IF NOT EXISTS supports_destination_policy BOOLEAN NULL;
