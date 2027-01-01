-- The winget setup (valencermm.common.v1.WingetSetup, encoded) an Endpoint's latest Software
-- updates report carried; NULL when it carried none.
ALTER TABLE endpoints ADD COLUMN winget_setup bytea;
