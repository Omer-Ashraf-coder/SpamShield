-- Optional policy administration. Run once with a migration identity in the approved database.
-- No registration, guard or customer tables are changed. No users or role memberships are created.
SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF OBJECT_ID(N'dbo.SpamShieldDetectorPolicy', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SpamShieldDetectorPolicy
    (
        DeploymentId varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
        Scope nvarchar(128) COLLATE Latin1_General_100_BIN2 NOT NULL,
        Version bigint NOT NULL,
        Payload varchar(2048) COLLATE Latin1_General_100_BIN2 NOT NULL,
        Actor nvarchar(128) NOT NULL,
        CreatedUtc datetime2(7) NOT NULL,
        RestoredFrom bigint NULL,
        CONSTRAINT PK_SpamShieldDetectorPolicy PRIMARY KEY (DeploymentId, Scope, Version),
        CONSTRAINT CK_SpamShieldDetectorPolicy_Version CHECK (Version BETWEEN 1 AND 10000 AND (RestoredFrom IS NULL OR RestoredFrom >= 0 AND RestoredFrom < Version)),
        CONSTRAINT CK_SpamShieldDetectorPolicy_Payload CHECK (LEN(Payload) BETWEEN 3 AND 2048),
        CONSTRAINT CK_SpamShieldDetectorPolicy_Actor CHECK (LEN(Actor) BETWEEN 1 AND 128)
    );
END;
IF EXISTS (SELECT 1 FROM sys.database_principals
           WHERE name IN (N'SpamShieldPolicyReader', N'SpamShieldPolicyAdmin') AND type <> 'R')
    THROW 50041, 'A policy role name is already used by a non-role principal.', 1;
IF DATABASE_PRINCIPAL_ID(N'SpamShieldPolicyReader') IS NULL
    CREATE ROLE [SpamShieldPolicyReader] AUTHORIZATION [dbo];
IF DATABASE_PRINCIPAL_ID(N'SpamShieldPolicyAdmin') IS NULL
    CREATE ROLE [SpamShieldPolicyAdmin] AUTHORIZATION [dbo];
GRANT SELECT ON OBJECT::dbo.SpamShieldDetectorPolicy TO [SpamShieldPolicyReader];
GRANT SELECT, INSERT ON OBJECT::dbo.SpamShieldDetectorPolicy TO [SpamShieldPolicyAdmin];
-- No UPDATE/DELETE/DDL grants. Retain revisions for the lifetime of their reporting references.
COMMIT TRANSACTION;
