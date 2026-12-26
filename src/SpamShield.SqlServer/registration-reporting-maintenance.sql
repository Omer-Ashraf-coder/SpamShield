-- Optional explicit maintenance deployment. Run as a migration administrator in
-- the intended reporting database after registration-events-schema.sql.
-- No data is deleted, no jobs are created, and no users are assigned by this setup.
-- Install the updated event writer on ALL reporting hosts before scheduling cleanup.
-- Index creation can lock tables; stage and schedule this migration appropriately.
SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF OBJECT_ID(N'dbo.SpamShieldRegistrationEvent', N'U') IS NULL
    OR OBJECT_ID(N'dbo.SpamShieldRegistrationFinding', N'U') IS NULL
    OR OBJECT_ID(N'dbo.SpamShieldRegistrationHourly', N'U') IS NULL
    OR OBJECT_ID(N'dbo.SpamShieldRegistrationReasonHourly', N'U') IS NULL
    THROW 50020, 'Install registration reporting schema first.', 1;
IF EXISTS (SELECT 1 FROM sys.database_principals
    WHERE name = N'SpamShieldReportingMaintenance' AND type <> 'R')
    THROW 50021, 'Maintenance role name is already in use.', 1;
IF OBJECT_ID(N'dbo.SpamShieldPruneRegistrationReporting') IS NOT NULL
    AND OBJECT_ID(N'dbo.SpamShieldPruneRegistrationReporting', N'P') IS NULL
    THROW 50022, 'Maintenance procedure name is already in use.', 1;
IF DATABASE_PRINCIPAL_ID(N'SpamShieldReportingMaintenance') IS NULL
    CREATE ROLE [SpamShieldReportingMaintenance] AUTHORIZATION [dbo];

-- Deployment + time access paths keep scoped expiry checks and ordered deletes bounded.
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.SpamShieldRegistrationEvent') AND name = N'IX_SpamShieldRegistrationEvent_DeploymentExpiry')
    CREATE INDEX IX_SpamShieldRegistrationEvent_DeploymentExpiry ON dbo.SpamShieldRegistrationEvent (DeploymentId, EventUtc);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.SpamShieldRegistrationHourly') AND name = N'IX_SpamShieldRegistrationHourly_DeploymentExpiry')
    CREATE INDEX IX_SpamShieldRegistrationHourly_DeploymentExpiry ON dbo.SpamShieldRegistrationHourly (DeploymentId, HourUtc);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.SpamShieldRegistrationReasonHourly') AND name = N'IX_SpamShieldRegistrationReasonHourly_DeploymentExpiry')
    CREATE INDEX IX_SpamShieldRegistrationReasonHourly_DeploymentExpiry ON dbo.SpamShieldRegistrationReasonHourly (DeploymentId, HourUtc);

EXEC(N'CREATE OR ALTER PROCEDURE dbo.SpamShieldPruneRegistrationReporting
    @DeploymentId varchar(128),
    @DetailRetentionDays int = 30,
    @AnalyticsRetentionMonths int = 13,
    @BatchSize int = 500,
    @MaxBatchesPerTable int = 20,
    @DryRun bit = 1
AS
BEGIN
    SET NOCOUNT ON;
    -- Never keep all batches inside an outer or implicit transaction. Do not
    -- abort an unrelated caller transaction while refusing this invocation.
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
    BEGIN
        RAISERROR(''Run maintenance without an outer or implicit transaction.'', 16, 1);
        RETURN;
    END;
    SET XACT_ABORT ON;
    IF @DeploymentId IS NULL OR LEN(@DeploymentId) NOT BETWEEN 1 AND 64
        OR DATALENGTH(@DeploymentId) <> LEN(@DeploymentId)
        OR @DeploymentId COLLATE Latin1_General_100_BIN2 LIKE ''%[^a-zA-Z0-9_-]%''
        THROW 50024, ''Invalid reporting deployment ID.'', 1;
    IF @DetailRetentionDays IS NULL OR @DetailRetentionDays NOT BETWEEN 30 AND 365
        OR @AnalyticsRetentionMonths IS NULL OR @AnalyticsRetentionMonths NOT BETWEEN 2 AND 60
        OR @BatchSize IS NULL OR @BatchSize NOT BETWEEN 1 AND 1000
        OR @MaxBatchesPerTable IS NULL OR @MaxBatchesPerTable NOT BETWEEN 1 AND 50
        OR @DryRun IS NULL
        THROW 50025, ''Invalid reporting retention limits.'', 1;

    DECLARE @Now datetime2(7) = SYSUTCDATETIME();
    DECLARE @DetailCutoff datetime2(7) = DATEADD(day, -@DetailRetentionDays, @Now);
    DECLARE @AnalyticsCutoff datetime2(7) = DATEADD(month, -@AnalyticsRetentionMonths, @Now);
    IF @AnalyticsCutoff > @DetailCutoff
        THROW 50026, ''Analytics retention must cover the detail retention window.'', 1;
    DECLARE @Deployment varchar(64) = @DeploymentId;
    DECLARE @EventsDeleted int = 0, @HourlyDeleted int = 0, @ReasonsDeleted int = 0;
    DECLARE @Batch int, @Deleted int;

    -- Prefer live reporting when transactions collide. A timeout/deadlock can
    -- leave prior batches committed; retry a future scheduled run.
    SET DEADLOCK_PRIORITY LOW;
    SET LOCK_TIMEOUT 2000;

    IF @DryRun = 0
    BEGIN

        SET @Batch = 0;
        WHILE @Batch < @MaxBatchesPerTable
        BEGIN
            ;WITH expired AS (
                SELECT TOP (@BatchSize) *
                FROM dbo.SpamShieldRegistrationEvent
                WHERE DeploymentId = @Deployment AND EventUtc < @DetailCutoff
                ORDER BY EventUtc, Scope, AttemptId
            )
            DELETE FROM expired;
            SET @Deleted = @@ROWCOUNT;
            SET @EventsDeleted += @Deleted;
            SET @Batch += 1;
            IF @Deleted < @BatchSize BREAK;
        END;

        SET @Batch = 0;
        WHILE @Batch < @MaxBatchesPerTable
        BEGIN
            ;WITH expired AS (
                SELECT TOP (@BatchSize) *
                FROM dbo.SpamShieldRegistrationHourly
                WHERE DeploymentId = @Deployment AND HourUtc < @AnalyticsCutoff
                ORDER BY HourUtc, Scope, Outcome, Recommendation
            )
            DELETE FROM expired;
            SET @Deleted = @@ROWCOUNT;
            SET @HourlyDeleted += @Deleted;
            SET @Batch += 1;
            IF @Deleted < @BatchSize BREAK;
        END;

        SET @Batch = 0;
        WHILE @Batch < @MaxBatchesPerTable
        BEGIN
            ;WITH expired AS (
                SELECT TOP (@BatchSize) *
                FROM dbo.SpamShieldRegistrationReasonHourly
                WHERE DeploymentId = @Deployment AND HourUtc < @AnalyticsCutoff
                ORDER BY HourUtc, Scope, Outcome, Reason
            )
            DELETE FROM expired;
            SET @Deleted = @@ROWCOUNT;
            SET @ReasonsDeleted += @Deleted;
            SET @Batch += 1;
            IF @Deleted < @BatchSize BREAK;
        END;

    END;

    -- The finding foreign key cascades when an event is deleted. Rollups are
    -- independent and are NOT decremented when individual receipts expire.
    -- A dry run returns cutoffs and existence flags only (no customer data or DML).
    SELECT @DryRun AS DryRun, @DetailCutoff AS DetailCutoffUtc, @AnalyticsCutoff AS AnalyticsCutoffUtc,
        @EventsDeleted AS EventsDeleted, @HourlyDeleted AS HourlyRowsDeleted, @ReasonsDeleted AS ReasonHourlyRowsDeleted,
        CAST(CASE WHEN EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationEvent
            WHERE DeploymentId = @Deployment AND EventUtc < @DetailCutoff) THEN 1 ELSE 0 END AS bit) AS MoreExpiredEvents,
        CAST(CASE WHEN EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationHourly
            WHERE DeploymentId = @Deployment AND HourUtc < @AnalyticsCutoff) THEN 1 ELSE 0 END AS bit) AS MoreExpiredHourly,
        CAST(CASE WHEN EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationReasonHourly
            WHERE DeploymentId = @Deployment AND HourUtc < @AnalyticsCutoff) THEN 1 ELSE 0 END AS bit) AS MoreExpiredReasons;
END;
');
GRANT EXECUTE ON OBJECT::dbo.SpamShieldPruneRegistrationReporting TO [SpamShieldReportingMaintenance];
COMMIT TRANSACTION;
-- Membership is an explicit administrator decision. Do not grant this role to the web application.
