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

-- Optional managed retention: one small row per explicitly provisioned deployment.
IF OBJECT_ID(N'dbo.SpamShieldReportingRetentionSetting') IS NOT NULL
    AND OBJECT_ID(N'dbo.SpamShieldReportingRetentionSetting', N'U') IS NULL
    THROW 50022, 'Retention settings object name is already in use.', 1;
IF OBJECT_ID(N'dbo.SpamShieldSaveReportingRetention') IS NOT NULL
    AND OBJECT_ID(N'dbo.SpamShieldSaveReportingRetention', N'P') IS NULL
    THROW 50022, 'Retention settings procedure name is already in use.', 1;
IF EXISTS (SELECT 1 FROM sys.database_principals
    WHERE name = N'SpamShieldReportingRetentionAdmin' AND type <> 'R')
    THROW 50021, 'Retention settings role name is already in use.', 1;
IF DATABASE_PRINCIPAL_ID(N'SpamShieldReportingRetentionAdmin') IS NULL
    CREATE ROLE [SpamShieldReportingRetentionAdmin] AUTHORIZATION [dbo];

-- Separate lock namespace; public users cannot take the maintenance lock.
-- Nest only the two existing authorized roles. No login is automatically assigned.
IF EXISTS (SELECT 1 FROM sys.database_principals
    WHERE name = N'SpamShieldReportingRetentionLock' AND type <> 'R')
    THROW 50021, 'Retention lock role name is already in use.', 1;
IF DATABASE_PRINCIPAL_ID(N'SpamShieldReportingRetentionLock') IS NULL
    CREATE ROLE [SpamShieldReportingRetentionLock] AUTHORIZATION [dbo];
IF NOT EXISTS (SELECT 1 FROM sys.database_role_members
    WHERE role_principal_id = DATABASE_PRINCIPAL_ID(N'SpamShieldReportingRetentionLock')
        AND member_principal_id = DATABASE_PRINCIPAL_ID(N'SpamShieldReportingMaintenance'))
    ALTER ROLE [SpamShieldReportingRetentionLock] ADD MEMBER [SpamShieldReportingMaintenance];
IF NOT EXISTS (SELECT 1 FROM sys.database_role_members
    WHERE role_principal_id = DATABASE_PRINCIPAL_ID(N'SpamShieldReportingRetentionLock')
        AND member_principal_id = DATABASE_PRINCIPAL_ID(N'SpamShieldReportingRetentionAdmin'))
    ALTER ROLE [SpamShieldReportingRetentionLock] ADD MEMBER [SpamShieldReportingRetentionAdmin];

IF OBJECT_ID(N'dbo.SpamShieldReportingRetentionSetting', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldReportingRetentionSetting (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL
            CONSTRAINT PK_SpamShieldReportingRetentionSetting PRIMARY KEY,
        Revision bigint NOT NULL CONSTRAINT DF_SpamShieldRetentionRevision DEFAULT 1,
        DetailRetentionDays int NOT NULL CONSTRAINT DF_SpamShieldRetentionDays DEFAULT 30,
        AnalyticsRetentionMonths int NOT NULL CONSTRAINT DF_SpamShieldRetentionMonths DEFAULT 0,
        SavedUtc datetime2(7) NOT NULL CONSTRAINT DF_SpamShieldRetentionSavedUtc DEFAULT SYSUTCDATETIME(),
        SavedBy nvarchar(128) NOT NULL CONSTRAINT DF_SpamShieldRetentionSavedBy DEFAULT N'dba',
        CONSTRAINT CK_SpamShieldRetentionRevision CHECK (Revision >= 1),
        CONSTRAINT CK_SpamShieldRetentionDays CHECK (DetailRetentionDays BETWEEN 30 AND 365),
        CONSTRAINT CK_SpamShieldRetentionMonths CHECK (AnalyticsRetentionMonths = 0 OR AnalyticsRetentionMonths BETWEEN 13 AND 60)
    );
END
ELSE
BEGIN
    -- Upgrade an earlier managed-retention installation. Preserve every existing
    -- DBA-approved cutoff; only newly provisioned rows default to no expiry.
    ALTER TABLE dbo.SpamShieldReportingRetentionSetting DROP CONSTRAINT CK_SpamShieldRetentionMonths;
    ALTER TABLE dbo.SpamShieldReportingRetentionSetting ADD CONSTRAINT CK_SpamShieldRetentionMonths
        CHECK (AnalyticsRetentionMonths = 0 OR AnalyticsRetentionMonths BETWEEN 13 AND 60);
    ALTER TABLE dbo.SpamShieldReportingRetentionSetting DROP CONSTRAINT DF_SpamShieldRetentionMonths;
    ALTER TABLE dbo.SpamShieldReportingRetentionSetting ADD CONSTRAINT DF_SpamShieldRetentionMonths
        DEFAULT 0 FOR AnalyticsRetentionMonths;
END;

-- The same per-deployment application lock is held by pruning. A save cannot
-- succeed while a cleanup using prior settings is still running.
EXEC(N'CREATE OR ALTER PROCEDURE dbo.SpamShieldSaveReportingRetention
    @DeploymentId varchar(128),
    @ExpectedRevision bigint,
    @DetailRetentionDays int,
    @ConfirmShortening bit,
    @Actor nvarchar(4000)
AS
BEGIN
    SET NOCOUNT ON;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) = 2
    BEGIN
        RAISERROR(''Save retention without an outer or implicit transaction.'', 16, 1);
        RETURN;
    END;
    SET XACT_ABORT ON;
    IF @DeploymentId IS NULL OR LEN(@DeploymentId) NOT BETWEEN 1 AND 64
        OR DATALENGTH(@DeploymentId) <> LEN(@DeploymentId)
        OR @DeploymentId COLLATE Latin1_General_100_BIN2 LIKE ''%[^a-zA-Z0-9_-]%''
        THROW 50024, ''Invalid reporting deployment ID.'', 1;
    IF @ExpectedRevision IS NULL OR @ExpectedRevision < 1
        OR @DetailRetentionDays IS NULL OR @DetailRetentionDays NOT BETWEEN 30 AND 365
        OR @ConfirmShortening IS NULL OR @Actor IS NULL OR LEN(@Actor) NOT BETWEEN 1 AND 128
        OR DATALENGTH(@Actor) > 256
        THROW 50025, ''Invalid reporting retention settings.'', 1;
    DECLARE @resource nvarchar(255) = N''SpamShield.Reporting.Retention.'' + @DeploymentId;
    DECLARE @lockResult int;
    DECLARE @result TABLE (Revision bigint, DetailRetentionDays int, AnalyticsRetentionMonths int,
        SavedUtc datetime2(7), SavedBy nvarchar(128));
    BEGIN TRY
        BEGIN TRANSACTION;
        EXEC @lockResult = sys.sp_getapplock @Resource=@resource, @LockMode=''Exclusive'',
            @LockOwner=''Transaction'', @LockTimeout=2000, @DbPrincipal=''SpamShieldReportingRetentionLock'';
        IF @lockResult < 0 THROW 50027, ''Retention maintenance or settings update busy.'', 1;
        UPDATE dbo.SpamShieldReportingRetentionSetting
        SET Revision = Revision + CASE WHEN DetailRetentionDays <> @DetailRetentionDays THEN 1 ELSE 0 END,
            SavedUtc = CASE WHEN DetailRetentionDays <> @DetailRetentionDays THEN SYSUTCDATETIME() ELSE SavedUtc END,
            SavedBy = CASE WHEN DetailRetentionDays <> @DetailRetentionDays THEN @Actor ELSE SavedBy END,
            DetailRetentionDays = @DetailRetentionDays
        OUTPUT inserted.Revision, inserted.DetailRetentionDays, inserted.AnalyticsRetentionMonths,
            inserted.SavedUtc, inserted.SavedBy INTO @result
        WHERE DeploymentId = @DeploymentId AND Revision = @ExpectedRevision
            AND (@ConfirmShortening = 1 OR @DetailRetentionDays >= DetailRetentionDays);
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH;
    -- Empty result means a stale revision, missing deployment, or unconfirmed reduction.
    SELECT Revision, DetailRetentionDays, AnalyticsRetentionMonths, SavedUtc, SavedBy FROM @result;
END;
');
GRANT SELECT ON OBJECT::dbo.SpamShieldReportingRetentionSetting TO [SpamShieldReportingRetentionAdmin];
GRANT EXECUTE ON OBJECT::dbo.SpamShieldSaveReportingRetention TO [SpamShieldReportingRetentionAdmin];
IF DATABASE_PRINCIPAL_ID(N'SpamShieldReportingReader') IS NOT NULL
    GRANT SELECT ON OBJECT::dbo.SpamShieldReportingRetentionSetting TO [SpamShieldReportingReader];

-- A single completion marker per deployment. No raw registration data and no
-- direct write grants: only the maintenance procedure updates this table.
IF OBJECT_ID(N'dbo.SpamShieldReportingCleanupStatus') IS NOT NULL
    AND OBJECT_ID(N'dbo.SpamShieldReportingCleanupStatus', N'U') IS NULL
    THROW 50022, 'Cleanup status object name is already in use.', 1;
IF OBJECT_ID(N'dbo.SpamShieldReportingCleanupStatus', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldReportingCleanupStatus (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL
            CONSTRAINT PK_SpamShieldReportingCleanupStatus PRIMARY KEY,
        LastSuccessfulUtc datetime2(7) NOT NULL,
        DetailRetentionDays int NOT NULL,
        AnalyticsRetentionMonths int NOT NULL,
        SettingsRevision bigint NULL,
        CONSTRAINT CK_SpamShieldCleanupDays CHECK (DetailRetentionDays BETWEEN 30 AND 365),
        CONSTRAINT CK_SpamShieldCleanupMonths CHECK (AnalyticsRetentionMonths = 0 OR AnalyticsRetentionMonths BETWEEN 2 AND 60),
        CONSTRAINT CK_SpamShieldCleanupRevision CHECK (SettingsRevision >= 1)
    );
END;
IF DATABASE_PRINCIPAL_ID(N'SpamShieldReportingReader') IS NOT NULL
    GRANT SELECT ON OBJECT::dbo.SpamShieldReportingCleanupStatus TO [SpamShieldReportingReader];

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
    @AnalyticsRetentionMonths int = 0,
    @BatchSize int = 500,
    @MaxBatchesPerTable int = 20,
    @DryRun bit = 1,
    @UseSavedSettings bit = 0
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
        OR @AnalyticsRetentionMonths IS NULL OR (@AnalyticsRetentionMonths <> 0 AND @AnalyticsRetentionMonths NOT BETWEEN 2 AND 60)
        OR @BatchSize IS NULL OR @BatchSize NOT BETWEEN 1 AND 1000
        OR @MaxBatchesPerTable IS NULL OR @MaxBatchesPerTable NOT BETWEEN 1 AND 50
        OR @DryRun IS NULL OR @UseSavedSettings IS NULL
        THROW 50025, ''Invalid reporting retention limits.'', 1;

    DECLARE @resource nvarchar(255) = N''SpamShield.Reporting.Retention.'' + @DeploymentId;
    DECLARE @lockResult int, @releaseResult int;
    EXEC @lockResult = sys.sp_getapplock @Resource=@resource, @LockMode=''Exclusive'',
        @LockOwner=''Session'', @LockTimeout=2000, @DbPrincipal=''SpamShieldReportingRetentionLock'';
    IF @lockResult < 0 THROW 50027, ''Retention maintenance or settings update busy.'', 1;

    BEGIN TRY
    DECLARE @SavedDays int, @SavedMonths int, @SavedRevision bigint;
    SELECT @SavedDays=DetailRetentionDays, @SavedMonths=AnalyticsRetentionMonths, @SavedRevision=Revision
        FROM dbo.SpamShieldReportingRetentionSetting WHERE DeploymentId=@DeploymentId;
    IF @UseSavedSettings = 1
    BEGIN
        IF @SavedDays IS NULL THROW 50028, ''Managed retention has not been provisioned.'', 1;
        SET @DetailRetentionDays=@SavedDays;
        SET @AnalyticsRetentionMonths=@SavedMonths;
    END
    ELSE IF @SavedDays IS NOT NULL
        THROW 50028, ''Use saved settings for this managed reporting deployment.'', 1;

    DECLARE @Now datetime2(7) = SYSUTCDATETIME();
    DECLARE @DetailCutoff datetime2(7) = DATEADD(day, -@DetailRetentionDays, @Now);
    DECLARE @AnalyticsCutoff datetime2(7) = CASE WHEN @AnalyticsRetentionMonths = 0 THEN NULL ELSE DATEADD(month, -@AnalyticsRetentionMonths, @Now) END;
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

        -- No chart truncation or scan for expiry when the DBA leaves the default.
        IF @AnalyticsCutoff IS NOT NULL
        BEGIN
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

    END;

    -- The finding foreign key cascades when an event is deleted. Rollups are
    -- independent and are NOT decremented when individual receipts expire.
    -- A dry run returns cutoffs and existence flags only (no customer data or DML).
    DECLARE @MoreEvents bit=0, @MoreHourly bit=0, @MoreReasons bit=0;
    IF EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationEvent
        WHERE DeploymentId=@Deployment AND EventUtc < @DetailCutoff) SET @MoreEvents=1;
    IF EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationHourly
        WHERE DeploymentId=@Deployment AND HourUtc < @AnalyticsCutoff) SET @MoreHourly=1;
    IF EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationReasonHourly
        WHERE DeploymentId=@Deployment AND HourUtc < @AnalyticsCutoff) SET @MoreReasons=1;

    -- Record a successful bounded invocation only once the deletes and backlog
    -- checks finish. Prior committed batches on a failure do not count as success.
    -- The session lock still serializes this marker with cleanup and settings saves.
    IF @DryRun=0
    BEGIN
        DECLARE @Completed datetime2(7)=SYSUTCDATETIME();
        UPDATE dbo.SpamShieldReportingCleanupStatus
        SET LastSuccessfulUtc=@Completed, DetailRetentionDays=@DetailRetentionDays,
            AnalyticsRetentionMonths=@AnalyticsRetentionMonths, SettingsRevision=@SavedRevision
        WHERE DeploymentId=@Deployment;
        IF @@ROWCOUNT=0
            INSERT dbo.SpamShieldReportingCleanupStatus
                (DeploymentId, LastSuccessfulUtc, DetailRetentionDays, AnalyticsRetentionMonths, SettingsRevision)
            VALUES (@Deployment, @Completed, @DetailRetentionDays, @AnalyticsRetentionMonths, @SavedRevision);
    END;

    SELECT @DryRun AS DryRun, @DetailCutoff AS DetailCutoffUtc, @AnalyticsCutoff AS AnalyticsCutoffUtc,
        @EventsDeleted AS EventsDeleted, @HourlyDeleted AS HourlyRowsDeleted, @ReasonsDeleted AS ReasonHourlyRowsDeleted,
        @MoreEvents AS MoreExpiredEvents, @MoreHourly AS MoreExpiredHourly, @MoreReasons AS MoreExpiredReasons;
    END TRY
    BEGIN CATCH
        EXEC @releaseResult = sys.sp_releaseapplock @Resource=@resource, @LockOwner=''Session'', @DbPrincipal=''SpamShieldReportingRetentionLock'';
        THROW;
    END CATCH;
    EXEC @releaseResult = sys.sp_releaseapplock @Resource=@resource, @LockOwner=''Session'', @DbPrincipal=''SpamShieldReportingRetentionLock'';
END;
');
GRANT EXECUTE ON OBJECT::dbo.SpamShieldPruneRegistrationReporting TO [SpamShieldReportingMaintenance];
COMMIT TRANSACTION;
-- Membership is an explicit administrator decision. Do not grant this role to the web application.
