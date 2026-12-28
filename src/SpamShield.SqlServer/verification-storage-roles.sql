-- Optional enforcement roles. Run after schema.sql in the intended database as a migration administrator.
-- No runtime membership, logins, new deployment rows, or existing permission revocations.
SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF OBJECT_ID(N'dbo.SpamShieldState', N'U') IS NULL
    OR OBJECT_ID(N'dbo.SpamShieldStateSeal', N'U') IS NULL
    OR OBJECT_ID(N'dbo.SpamShieldGuardRecord', N'U') IS NULL
    THROW 50010, 'Install the verification storage schema first.', 1;
IF EXISTS (SELECT 1 FROM sys.database_principals
    WHERE name IN (N'SpamShieldVerificationRuntime', N'SpamShieldIndexedGuardRuntime') AND type <> 'R')
    THROW 50011, 'Verification runtime role name is already in use.', 1;
IF DATABASE_PRINCIPAL_ID(N'SpamShieldVerificationRuntime') IS NULL
    CREATE ROLE [SpamShieldVerificationRuntime] AUTHORIZATION [dbo];
IF DATABASE_PRINCIPAL_ID(N'SpamShieldIndexedGuardRuntime') IS NULL
    CREATE ROLE [SpamShieldIndexedGuardRuntime] AUTHORIZATION [dbo];

GRANT SELECT, UPDATE ON OBJECT::dbo.SpamShieldState TO [SpamShieldVerificationRuntime];
GRANT SELECT, INSERT ON OBJECT::dbo.SpamShieldStateSeal TO [SpamShieldVerificationRuntime];
-- Optional additional membership only when using indexed admission.
GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::dbo.SpamShieldGuardRecord TO [SpamShieldIndexedGuardRuntime];
COMMIT TRANSACTION;
-- Separate reporting, replay and policy roles. Do not assign db_owner, db_datawriter
-- or a shared administrator login to the verification runtime.
-- These permissions span verification deployments in this database. Use separate
-- databases/identities for separate trust boundaries. No role prevents replay by a writer.
