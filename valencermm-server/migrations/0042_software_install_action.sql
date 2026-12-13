-- Whether a Software install installs or uninstalls: common.v1.SoftwareInstallAction. Existing rows
-- are installs (1).
ALTER TABLE software_installs ADD COLUMN action smallint NOT NULL DEFAULT 1;
