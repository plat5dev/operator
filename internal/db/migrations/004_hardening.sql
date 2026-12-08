-- Schema and index hygiene hardening (Wave 4 Item 20):
-- 1. Build the covering index on audit_export_index (occurred_at, finalized_xid DESC,
--    finalized_seq DESC) under a temporary name FIRST (holding only SHARE lock during
--    the scan so concurrent export SELECTs continue unimpeded), then drop the old
--    audit_export_index_occurred_at and rename the new index into place so ACCESS
--    EXCLUSIVE is held only for the brief catalog swap rather than the full scan.
-- 2. Drop the dead audit_events_finalized_seq partitioned index added in
--    002_export.sql and superseded by audit_export_index in 003_lockfree_worm.sql
--    at the end of the transaction so ACCESS EXCLUSIVE on audit_events is never
--    held across the index build above. Dropping the parent index cascades to
--    existing partitions and prevents future partitions created by ensure_partition
--    from inheriting it.
-- Note: audit_events.outcome CHECK (outcome IN ('pending', 'rejected',
-- 'responded', 'no_response')) is already enforced since 001_init.sql.

CREATE INDEX audit_export_index_occurred_at_covering
    ON audit_export_index (occurred_at, finalized_xid DESC, finalized_seq DESC);

DROP INDEX IF EXISTS audit_export_index_occurred_at;
ALTER INDEX audit_export_index_occurred_at_covering
    RENAME TO audit_export_index_occurred_at;

DROP INDEX IF EXISTS audit_events_finalized_seq;
