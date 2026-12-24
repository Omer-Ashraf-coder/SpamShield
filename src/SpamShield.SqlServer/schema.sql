-- Review and apply explicitly in the intended database, under a migration account.
-- No host registration tables are changed, and no existing state is deleted.
IF OBJECT_ID(N'dbo.SpamShieldState', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldState
    (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        StateKind tinyint NOT NULL,
        Payload varbinary(max) NOT NULL,
        CONSTRAINT PK_SpamShieldState PRIMARY KEY (DeploymentId, StateKind),
        CONSTRAINT CK_SpamShieldState_Kind CHECK (StateKind IN (1, 2)),
        CONSTRAINT CK_SpamShieldState_Payload CHECK (DATALENGTH(Payload) <= 16777216)
    );
END;
-- Separately provision two rows once per deployment. Use a unique stable ID.
-- Never overwrite or reset existing payloads. Reusing an ID with different keys fails closed.
-- INSERT INTO dbo.SpamShieldState (DeploymentId, StateKind, Payload)
-- VALUES ('staging-example', 1, 0x), ('staging-example', 2, 0x);
-- Runtime principal needs only SELECT and UPDATE on this table, not DDL, INSERT or DELETE.

-- Opt-in indexed guard storage for NEW deployment IDs only. The kind=1
-- header is still the transaction lock and format/policy fence.
IF OBJECT_ID(N'dbo.SpamShieldGuardRecord', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldGuardRecord
    (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        RecordKind tinyint NOT NULL,
        RecordKey varchar(44) COLLATE Latin1_General_100_BIN2 NOT NULL,
        ExpiresAt datetime2(7) NOT NULL,
        EventCount int NOT NULL,
        Payload varbinary(max) NOT NULL,
        CONSTRAINT PK_SpamShieldGuardRecord PRIMARY KEY (DeploymentId, RecordKind, RecordKey),
        CONSTRAINT CK_SpamShieldGuardRecord_Kind CHECK (RecordKind IN (1, 2, 3)),
        CONSTRAINT CK_SpamShieldGuardRecord_Count CHECK
            ((RecordKind = 1 AND EventCount BETWEEN 1 AND 1000000) OR (RecordKind IN (2, 3) AND EventCount = 0)),
        CONSTRAINT CK_SpamShieldGuardRecord_Payload CHECK (DATALENGTH(Payload) BETWEEN 1 AND 16777216)
    );
    CREATE INDEX IX_SpamShieldGuardRecord_Expiry ON dbo.SpamShieldGuardRecord (DeploymentId, ExpiresAt)
        INCLUDE (RecordKind, EventCount);
END;
-- Indexed guard runtime additionally needs SELECT, INSERT, UPDATE, DELETE on
-- dbo.SpamShieldGuardRecord. Never grant DDL or permissions on host tables.
