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
