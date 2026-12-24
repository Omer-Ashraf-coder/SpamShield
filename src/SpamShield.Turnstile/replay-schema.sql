-- Review and apply only in the intended database, using a migration principal.
-- No business or existing verification tables are changed.
IF OBJECT_ID(N'dbo.SpamShieldTurnstileReplayState', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldTurnstileReplayState
    (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        LastUtcTicks bigint NOT NULL,
        MaxClaims int NOT NULL,
        CONSTRAINT PK_SpamShieldTurnstileReplayState PRIMARY KEY (DeploymentId),
        CONSTRAINT CK_SpamShieldTurnstileReplayState_Time CHECK (LastUtcTicks BETWEEN 0 AND 3155378975999999999),
        CONSTRAINT CK_SpamShieldTurnstileReplayState_Capacity CHECK (MaxClaims BETWEEN 1 AND 1000000)
    );
END;
IF OBJECT_ID(N'dbo.SpamShieldTurnstileClaims', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldTurnstileClaims
    (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        TokenDigest binary(32) NOT NULL,
        ExpiresUtcTicks bigint NOT NULL,
        CONSTRAINT PK_SpamShieldTurnstileClaims PRIMARY KEY (DeploymentId, TokenDigest),
        CONSTRAINT FK_SpamShieldTurnstileClaims_State FOREIGN KEY (DeploymentId)
            REFERENCES dbo.SpamShieldTurnstileReplayState(DeploymentId),
        CONSTRAINT CK_SpamShieldTurnstileClaims_Expiry CHECK (ExpiresUtcTicks BETWEEN 1 AND 3155378975999999999)
    );
    CREATE INDEX IX_SpamShieldTurnstileClaims_Expiry
        ON dbo.SpamShieldTurnstileClaims (DeploymentId, ExpiresUtcTicks);
END;
-- Provision ONE row once per staging/deployment trust boundary. Never reset existing rows.
-- INSERT INTO dbo.SpamShieldTurnstileReplayState (DeploymentId, LastUtcTicks, MaxClaims)
-- VALUES ('test-example', 0, 20000);
-- Runtime: SELECT on both tables, UPDATE LastUtcTicks on state,
-- INSERT/DELETE on claims only. Grant no DDL or state row INSERT/DELETE rights.
