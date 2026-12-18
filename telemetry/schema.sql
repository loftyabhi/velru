-- No client timestamps, network metadata, event types or user IDs in the dedup table.
CREATE TABLE IF NOT EXISTS seen (
    digest TEXT PRIMARY KEY NOT NULL,
    day TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS expiry ON seen(day);

-- Legacy v1 daily aggregate counters (preserved cleanly for v1 endpoints).
CREATE TABLE IF NOT EXISTS totals (
    day TEXT PRIMARY KEY NOT NULL,
    session INTEGER NOT NULL,
    download INTEGER NOT NULL,
    minute INTEGER NOT NULL,
    burst INTEGER NOT NULL
);

-- P17 v2 rollup counters by source (flasher | launcher) and kind.
CREATE TABLE IF NOT EXISTS totals_v2 (
    day TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    count INTEGER NOT NULL,
    minute INTEGER NOT NULL,
    burst INTEGER NOT NULL,
    PRIMARY KEY (day, source, kind)
);

-- Coarse monthly hardware, OS, boot-mode, and compatibility distribution counts (public >= 20).
CREATE TABLE IF NOT EXISTS hw_monthly (
    month TEXT NOT NULL,
    dim TEXT NOT NULL,
    key TEXT NOT NULL,
    total INTEGER NOT NULL,
    PRIMARY KEY (month, dim, key)
);

-- Rounded flash-duration histograms (USB speed x host OS family) without individual timing rows.
CREATE TABLE IF NOT EXISTS flash_hist (
    month TEXT NOT NULL,
    usb_speed TEXT NOT NULL,
    host_os TEXT NOT NULL,
    bucket_ms INTEGER NOT NULL,
    total INTEGER NOT NULL,
    sum_total_ms INTEGER NOT NULL,
    PRIMARY KEY (month, usb_speed, host_os, bucket_ms)
);

-- Redacted structured error rollups for maintainer debugging (never exposed on GitHub Pages).
CREATE TABLE IF NOT EXISTS error_aggregates (
    day TEXT NOT NULL,
    source TEXT NOT NULL,
    app_version TEXT NOT NULL,
    stage TEXT NOT NULL,
    error_code TEXT NOT NULL,
    hw_sig TEXT NOT NULL,
    signature TEXT NOT NULL,
    occurrence_count INTEGER NOT NULL,
    PRIMARY KEY (day, source, app_version, stage, error_code, hw_sig)
);
CREATE INDEX IF NOT EXISTS err_day_idx ON error_aggregates(day);

-- Independent diagnostic rollups only. No raw payload, device or per-event join key.
CREATE TABLE IF NOT EXISTS private_monthly (
    month TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    dim TEXT NOT NULL,
    key TEXT NOT NULL,
    total INTEGER NOT NULL,
    sum_ms INTEGER NOT NULL,
    PRIMARY KEY (month,source,kind,dim,key)
);

-- Permanent community boot compatibility counts per OS release and firmware mode (never expired).
CREATE TABLE IF NOT EXISTS boot_compatibility (
    release_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    verified_count INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (release_id, mode)
);

-- Issue #40 v3 health supervisor & safe containment incident rollups (private admin only, 3-month retention).
CREATE TABLE IF NOT EXISTS incidents_v3 (
    day TEXT NOT NULL,
    source TEXT NOT NULL,
    app_version TEXT NOT NULL,
    incident_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    component TEXT NOT NULL,
    kernel_category TEXT NOT NULL,
    boot_mode TEXT NOT NULL,
    phase TEXT NOT NULL,
    metric_bucket TEXT NOT NULL,
    attempted_action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    occurrence_count INTEGER NOT NULL,
    sum_duration_ms INTEGER NOT NULL,
    PRIMARY KEY (day, source, app_version, incident_type, severity, component, kernel_category, boot_mode, phase, metric_bucket, attempted_action, outcome)
);
CREATE INDEX IF NOT EXISTS inc_v3_day_idx ON incidents_v3(day);

-- Issue #35 Dynamic ISO catalogue revisions (draft -> validated -> published -> superseded).
CREATE TABLE IF NOT EXISTS catalogue_revisions (
    revision INTEGER PRIMARY KEY NOT NULL,
    status TEXT NOT NULL,
    actor TEXT NOT NULL,
    summary TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    signature_b64 TEXT,
    created_at TEXT NOT NULL,
    published_at TEXT
);

-- Supersede only when the conditional publish actually updated a row.
CREATE TRIGGER IF NOT EXISTS catalogue_publish
AFTER UPDATE OF status ON catalogue_revisions
WHEN NEW.status='published'
BEGIN
    UPDATE catalogue_revisions SET status='superseded'
    WHERE status='published' AND revision<>NEW.revision;
END;
