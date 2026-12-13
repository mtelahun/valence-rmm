-- Install the Software updates automatically in each Update window, before the Updates. The run
-- snapshots it when it is created; runs that exist now count as off.
ALTER TABLE update_policies ADD COLUMN software_updates boolean NOT NULL DEFAULT false;
ALTER TABLE update_policy_runs
    ADD COLUMN software_updates boolean NOT NULL DEFAULT false,
    ADD COLUMN software_install_id uuid; -- the automatic Software install; no foreign key
