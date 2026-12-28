-- Optional least-privilege roles for a dedicated reporting database.
-- Run as a migration administrator AFTER registration-events-schema.sql.
-- No users, logins or memberships are created. Review role membership separately.
SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF OBJECT_ID(N'dbo.SpamShieldRegistrationEvent', N'U') IS NULL
    OR OBJECT_ID(N'dbo.SpamShieldRegistrationFinding', N'U') IS NULL
    OR OBJECT_ID(N'dbo.SpamShieldRegistrationHourly', N'U') IS NULL
    OR OBJECT_ID(N'dbo.SpamShieldRegistrationReasonHourly', N'U') IS NULL
    THROW 50012, 'Install the reporting schema first in the intended database.', 1;

IF EXISTS (SELECT 1 FROM sys.database_principals
           WHERE name IN (N'SpamShieldReportingWriter', N'SpamShieldReportingReader') AND type <> 'R')
    THROW 50013, 'A reporting role name is already used by a non-role principal.', 1;

IF DATABASE_PRINCIPAL_ID(N'SpamShieldReportingWriter') IS NULL
    CREATE ROLE [SpamShieldReportingWriter] AUTHORIZATION [dbo];
IF DATABASE_PRINCIPAL_ID(N'SpamShieldReportingReader') IS NULL
    CREATE ROLE [SpamShieldReportingReader] AUTHORIZATION [dbo];

GRANT SELECT, INSERT ON OBJECT::dbo.SpamShieldRegistrationEvent TO [SpamShieldReportingWriter];
GRANT SELECT, INSERT ON OBJECT::dbo.SpamShieldRegistrationFinding TO [SpamShieldReportingWriter];
GRANT SELECT, INSERT, UPDATE ON OBJECT::dbo.SpamShieldRegistrationHourly TO [SpamShieldReportingWriter];
GRANT SELECT, INSERT, UPDATE ON OBJECT::dbo.SpamShieldRegistrationReasonHourly TO [SpamShieldReportingWriter];

GRANT SELECT ON OBJECT::dbo.SpamShieldRegistrationEvent TO [SpamShieldReportingReader];
GRANT SELECT ON OBJECT::dbo.SpamShieldRegistrationFinding TO [SpamShieldReportingReader];
GRANT SELECT ON OBJECT::dbo.SpamShieldRegistrationHourly TO [SpamShieldReportingReader];
GRANT SELECT ON OBJECT::dbo.SpamShieldRegistrationReasonHourly TO [SpamShieldReportingReader];
IF OBJECT_ID(N'dbo.SpamShieldReportingCleanupStatus', N'U') IS NOT NULL
    EXEC(N'GRANT SELECT ON OBJECT::dbo.SpamShieldReportingCleanupStatus TO [SpamShieldReportingReader];');
IF OBJECT_ID(N'dbo.SpamShieldReportingRetentionSetting', N'U') IS NOT NULL
    EXEC(N'GRANT SELECT ON OBJECT::dbo.SpamShieldReportingRetentionSetting TO [SpamShieldReportingReader];');
COMMIT TRANSACTION;
-- No access to guard, challenge or customer state; no membership, DELETE, ALTER or CREATE grants.
-- Existing permissions are not revoked. Both roles are database-wide for these four tables.
-- Scope filtering and staff authorization remain the responsibility of the host read API.
