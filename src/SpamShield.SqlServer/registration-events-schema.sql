-- Optional reporting schema. Apply once with a migration identity, not at application startup.
-- No enforcement or host customer tables are changed. Run in the intended reporting database.
SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF OBJECT_ID(N'dbo.SpamShieldRegistrationEvent', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldRegistrationEvent
    (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        Scope nvarchar(128) COLLATE Latin1_General_100_BIN2 NOT NULL,
        AttemptId uniqueidentifier NOT NULL,
        EventUtc datetime2(7) NOT NULL,
        SchemaVersion int NOT NULL,
        PolicyVersion bigint NOT NULL,
        Outcome varchar(24) NOT NULL,
        Mode varchar(16) NULL,
        Recommendation varchar(16) NULL,
        DetectorDecision varchar(16) NULL,
        RiskScore int NULL,
        VerificationAdmission varchar(16) NOT NULL,
        BudgetDimension varchar(64) NULL,
        Completion varchar(16) NOT NULL,
        MaskedEmail nvarchar(320) NULL,
        MaskedPhone nvarchar(40) NULL,
        MaskedCell nvarchar(40) NULL,
        HasDetail bit NOT NULL,
        RepresentedAttempts int NOT NULL,
        CONSTRAINT PK_SpamShieldRegistrationEvent PRIMARY KEY (DeploymentId, Scope, AttemptId),
        CONSTRAINT CK_SpamShieldRegistrationEvent_Count CHECK (RepresentedAttempts BETWEEN 1 AND 1000000 AND (RepresentedAttempts = 1 OR Outcome = 'RateLimited')),
        CONSTRAINT CK_SpamShieldRegistrationEvent_Score CHECK (RiskScore BETWEEN 0 AND 100),
        CONSTRAINT CK_SpamShieldRegistrationEvent_Version CHECK (SchemaVersion = 1 AND PolicyVersion >= 0)
    );
    CREATE INDEX IX_SpamShieldRegistrationEvent_Time ON dbo.SpamShieldRegistrationEvent (DeploymentId, Scope, EventUtc DESC, AttemptId);
    CREATE INDEX IX_SpamShieldRegistrationEvent_Expiry ON dbo.SpamShieldRegistrationEvent (EventUtc);
END;
IF OBJECT_ID(N'dbo.SpamShieldRegistrationFinding', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldRegistrationFinding
    (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        Scope nvarchar(128) COLLATE Latin1_General_100_BIN2 NOT NULL,
        AttemptId uniqueidentifier NOT NULL,
        Reason varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        Score int NOT NULL,
        HardReject bit NOT NULL,
        CONSTRAINT PK_SpamShieldRegistrationFinding PRIMARY KEY (DeploymentId, Scope, AttemptId, Reason),
        CONSTRAINT FK_SpamShieldRegistrationFinding_Event FOREIGN KEY (DeploymentId, Scope, AttemptId)
          REFERENCES dbo.SpamShieldRegistrationEvent (DeploymentId, Scope, AttemptId) ON DELETE CASCADE,
        CONSTRAINT CK_SpamShieldRegistrationFinding_Score CHECK (Score BETWEEN 0 AND 100)
    );
    CREATE INDEX IX_SpamShieldRegistrationFinding_Reason ON dbo.SpamShieldRegistrationFinding (DeploymentId, Scope, Reason, AttemptId);
END;
IF OBJECT_ID(N'dbo.SpamShieldRegistrationHourly', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldRegistrationHourly
    (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        Scope nvarchar(128) COLLATE Latin1_General_100_BIN2 NOT NULL,
        HourUtc datetime2(7) NOT NULL,
        Outcome varchar(24) NOT NULL,
        Recommendation varchar(16) NOT NULL,
        AttemptCount bigint NOT NULL CHECK (AttemptCount > 0),
        CONSTRAINT PK_SpamShieldRegistrationHourly PRIMARY KEY (DeploymentId, Scope, HourUtc, Outcome, Recommendation)
    );
END;
IF OBJECT_ID(N'dbo.SpamShieldRegistrationReasonHourly', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldRegistrationReasonHourly
    (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        Scope nvarchar(128) COLLATE Latin1_General_100_BIN2 NOT NULL,
        HourUtc datetime2(7) NOT NULL,
        Outcome varchar(24) NOT NULL,
        Reason varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        AttemptCount bigint NOT NULL CHECK (AttemptCount > 0),
        CONSTRAINT PK_SpamShieldRegistrationReasonHourly PRIMARY KEY (DeploymentId, Scope, HourUtc, Outcome, Reason)
    );
END;
COMMIT TRANSACTION;
-- Writer: SELECT/INSERT on Event and Finding; SELECT/INSERT/UPDATE on the two rollups.
-- No DELETE or DDL needed by the writer. Grant readers separately and always filter trusted scope.
