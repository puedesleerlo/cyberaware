-- Quality log: one row per check. rows_failed is the number of rows with the problem,
-- and action says what was done about it.
--   critical  the load stops and nothing is changed
--   warning   rows were left out of a clean table
--   info      an issue that cleaning cannot solve; the team has to decide how to treat it
-- What the cleaning did solve is measured in dq.before_after.

CREATE SCHEMA IF NOT EXISTS dq;
DROP TABLE IF EXISTS dq.quality_log;
CREATE TABLE dq.quality_log (
    table_name   text,
    check_name   text,
    severity     text,
    rows_checked bigint,
    rows_failed  bigint,
    action       text
);

-- 1. No clean table may be empty. rows_checked is the size of each table.
INSERT INTO dq.quality_log
SELECT table_name, 'table is empty', 'critical', row_count, (row_count = 0)::int, 'stop'
FROM (VALUES ('clean.kev',             (SELECT count(*) FROM clean.kev)),
             ('clean.nvd_cve',         (SELECT count(*) FROM clean.nvd_cve)),
             ('clean.nvd_cvss',        (SELECT count(*) FROM clean.nvd_cvss)),
             ('clean.nvd_cve_product', (SELECT count(*) FROM clean.nvd_cve_product)),
             ('clean.nvd_affected',    (SELECT count(*) FROM clean.nvd_affected)),
             ('clean.epss_scores',     (SELECT count(*) FROM clean.epss_scores))) AS sizes (table_name, row_count);

-- 2. Raw rows whose values are not in the expected form. They cannot be converted, so they are left out.
INSERT INTO dq.quality_log
SELECT 'raw.kev', 'CVE number or date not in the expected form', 'warning', count(*),
       count(*) FILTER (WHERE (cve_id ~ '^CVE-\d{4}-\d{4,}$' AND date_added ~ '^\d{4}-\d{2}-\d{2}$') IS NOT TRUE),
       'row left out of clean.kev'
FROM raw.kev;

INSERT INTO dq.quality_log
SELECT 'raw.nvd_cve', 'CVE number or date not in the expected form', 'warning', count(*),
       count(*) FILTER (WHERE (cve_id ~ '^CVE-\d{4}-\d{4,}$' AND published ~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}') IS NOT TRUE),
       'row left out of clean.nvd_cve'
FROM raw.nvd_cve;

INSERT INTO dq.quality_log
SELECT 'raw.nvd_cvss', 'score not a number from 0 to 10, or key missing', 'warning', count(*),
       count(*) FILTER (WHERE (base_score ~ '^(10(\.0+)?|\d(\.\d+)?)$'
                               AND version IS NOT NULL AND source IS NOT NULL AND type IS NOT NULL) IS NOT TRUE),
       'row left out of clean.nvd_cvss'
FROM raw.nvd_cvss;

INSERT INTO dq.quality_log
SELECT 'raw.nvd_cpe', 'product identifier not in the CPE form', 'warning', count(*),
       count(*) FILTER (WHERE (criteria ~ '^cpe:2\.3:[aoh]:[^:]+:[^:]+') IS NOT TRUE),
       'row left out of clean.nvd_cve_product'
FROM raw.nvd_cpe
WHERE vulnerable = 'true';

INSERT INTO dq.quality_log
SELECT 'raw.epss_scores', 'score or percentile not a number', 'warning', count(*),
       count(*) FILTER (WHERE (epss ~ '^(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$'
                               AND percentile ~ '^(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$') IS NOT TRUE),
       'row left out of clean.epss_scores'
FROM raw.epss_scores;

-- 3. Issues that cleaning cannot solve, measured on the clean tables.
INSERT INTO dq.quality_log
SELECT 'clean.nvd_cve', 'status Rejected', 'info', count(*),
       count(*) FILTER (WHERE vuln_status = 'Rejected'),
       'kept; in_population is false'
FROM clean.nvd_cve;

INSERT INTO dq.quality_log
SELECT 'clean.nvd_cve', 'population record with no CVSS score', 'info', count(*),
       count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM clean.nvd_cvss s WHERE s.cve_id = c.cve_id)),
       'none; cannot be ranked by CVSS'
FROM clean.nvd_cve c
WHERE in_population;

INSERT INTO dq.quality_log
SELECT 'clean.nvd_cve', 'population record with no NVD product list', 'info', count(*),
       count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM clean.nvd_cve_product p WHERE p.cve_id = c.cve_id)),
       'none; question 3 is about recovering these'
FROM clean.nvd_cve c
WHERE in_population;

INSERT INTO dq.quality_log
SELECT 'clean.epss_scores', 'population record with no score the day after', 'info', count(*),
       count(*) FILTER (WHERE e.cve_id IS NULL),
       'none yet; the first score within 30 days is the fallback'
FROM clean.nvd_cve c
LEFT JOIN clean.epss_scores e ON e.cve_id = c.cve_id AND e.days_since_published = 1
WHERE c.in_population;
