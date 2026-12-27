-- 500_download_ticket_credential.sql
-- GHSA-232w-gqv5-g79g: a download ticket records the credential that minted
-- it, so redemption can refuse a ticket whose credential was revoked, expired
-- or signed out since.
--
-- * `api_token_id`: the API token, when one minted the ticket.
-- * `session_family_ids`: the families that end the access token, when one
--   minted the ticket (`Claims::session_families`): its session, and for a
--   token from a credential exchange the credential at the root of it.
-- * `credential_iat_ms`: the issued-at of a minting access token, in
--   milliseconds, compared with the owner's credential-change watermark.
--
-- All three are nullable, and NULL means "not recorded": a ticket minted by a
-- replica that does not know the columns yet redeems as before. Tickets live
-- ten minutes at most. No foreign keys on purpose: a token row that is gone is
-- a dead credential, and redemption reads it that way.
--
-- Catalogue-only (nullable columns without a default): no table rewrite.
-- Down path: drop the three columns.
ALTER TABLE download_tickets
    ADD COLUMN IF NOT EXISTS api_token_id UUID,
    ADD COLUMN IF NOT EXISTS session_family_ids UUID[],
    ADD COLUMN IF NOT EXISTS credential_iat_ms BIGINT;
