-- One scheduled run per Endpoint per local date, enforced by the database: the key (endpoint_id,
-- window_start) alone lets a changed timezone open a second run for the same date. NULL on rows
-- from before this migration, except the earliest run of each (endpoint, local date); NULLs never
-- conflict, so older duplicates stay as history.
ALTER TABLE update_policy_runs ADD COLUMN run_date date;

UPDATE update_policy_runs r
SET run_date = r.rollup_local_date
FROM (SELECT DISTINCT ON (endpoint_id, rollup_local_date) endpoint_id, window_start
      FROM update_policy_runs
      WHERE rollup_local_date IS NOT NULL
      ORDER BY endpoint_id, rollup_local_date, window_start) first
WHERE r.endpoint_id = first.endpoint_id AND r.window_start = first.window_start;

CREATE UNIQUE INDEX update_policy_runs_endpoint_run_date ON update_policy_runs (endpoint_id, run_date);
