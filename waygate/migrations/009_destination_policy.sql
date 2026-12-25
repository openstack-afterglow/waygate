-- NULL preserves legacy client routing and means agent capability is not yet known.
ALTER TABLE waygate_clients ADD COLUMN IF NOT EXISTS allowed_destinations JSON NULL;
ALTER TABLE waygate_clients ADD COLUMN IF NOT EXISTS policy_enabled BOOLEAN NULL;
ALTER TABLE waygate_servers ADD COLUMN IF NOT EXISTS supports_destination_policy BOOLEAN NULL;
-- Older API processes ignore the policy. They must see such a client as disabled and be unable to enable it.
ALTER TABLE waygate_clients ADD CONSTRAINT IF NOT EXISTS ck_waygate_client_policy_enabled
  CHECK (allowed_destinations IS NULL OR enabled = 0);
