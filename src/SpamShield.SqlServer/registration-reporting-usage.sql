-- DBA read-only storage diagnostics for all reporting deployments in this database.
-- Approximate rows, reserved/used size including all indexes; not per-tenant data.
-- Run under an approved diagnostic identity with DMV access, not the application writer.
SELECT OBJECT_NAME(object_id) AS TableName,
    SUM(CASE WHEN index_id IN (0, 1) THEN row_count ELSE 0 END) AS ApproximateRows,
    CAST(SUM(reserved_page_count) * 8.0 / 1024 AS decimal(19, 2)) AS ReservedMB,
    CAST(SUM(used_page_count) * 8.0 / 1024 AS decimal(19, 2)) AS UsedMB
FROM sys.dm_db_partition_stats
WHERE object_id IN (
    OBJECT_ID(N'dbo.SpamShieldRegistrationEvent', N'U'),
    OBJECT_ID(N'dbo.SpamShieldRegistrationFinding', N'U'),
    OBJECT_ID(N'dbo.SpamShieldRegistrationHourly', N'U'),
    OBJECT_ID(N'dbo.SpamShieldRegistrationReasonHourly', N'U'))
GROUP BY object_id
ORDER BY TableName;
