-- No client timestamps, network metadata, event types or user IDs in the dedup table.
CREATE TABLE IF NOT EXISTS seen (
    digest TEXT PRIMARY KEY NOT NULL,
    day TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS expiry ON seen(day);
CREATE TABLE IF NOT EXISTS totals (
    day TEXT PRIMARY KEY NOT NULL,
    session INTEGER NOT NULL,
    download INTEGER NOT NULL,
    minute INTEGER NOT NULL,
    burst INTEGER NOT NULL
);
