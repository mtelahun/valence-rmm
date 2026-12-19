-- The package manager (apt or dnf) a Linux Software install ran, from the Agent's outcome.
ALTER TABLE software_installs ADD COLUMN package_manager text;
