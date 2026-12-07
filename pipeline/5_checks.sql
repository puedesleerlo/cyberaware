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
       'filled in by transform.py (rules, else the LLM) before Q3 counts vendors'
FROM clean.nvd_cve c
WHERE in_population;

INSERT INTO dq.quality_log
SELECT 'clean.epss_scores', 'population record with no score the day after', 'info', count(*),
       count(*) FILTER (WHERE e.cve_id IS NULL),
       'none yet; the first score within 30 days is the fallback'
FROM clean.nvd_cve c
LEFT JOIN clean.epss_scores e ON e.cve_id = c.cve_id AND e.days_since_published = 1
WHERE c.in_population;

-- 4. Profile: the counts behind the report's table of quality issues (Table 4), one row per
--    measure, so each of them can be traced to a table. load.py exports it with the log.
DROP TABLE IF EXISTS dq.profile;
CREATE TABLE dq.profile AS
WITH config AS (
    SELECT * FROM clean.run_config
), study AS (
    SELECT c.* FROM clean.nvd_cve c CROSS JOIN config
    WHERE c.published >= config.study_start_date AND c.published < config.study_end_date + 1
), first_epss AS (
    -- each population record's first EPSS score from the day after publication to day 30
    SELECT e.cve_id, min(e.days_since_published) AS first_day
    FROM clean.epss_scores e
    JOIN clean.nvd_cve c USING (cve_id)
    WHERE c.in_population AND e.days_since_published BETWEEN 1 AND 30
    GROUP BY e.cve_id
)
SELECT 'NVD' AS source,
       'records published ' || (SELECT to_char(study_start_date, 'FMDD FMMonth YYYY') || ' to ' ||
                                       to_char(study_end_date, 'FMDD FMMonth YYYY') FROM config) AS measure,
       count(*) AS value
FROM study
UNION ALL
SELECT 'NVD', 'of these, CVE number from before ' || (SELECT extract(year FROM study_start_date)::text FROM config), count(*)
FROM study WHERE substr(cve_id, 5, 4)::int < (SELECT extract(year FROM study_start_date) FROM config)
UNION ALL
SELECT 'NVD', 'of these, status Rejected', count(*)
FROM study WHERE vuln_status = 'Rejected'
UNION ALL
SELECT 'NVD', 'population records with status ' || vuln_status, count(*)
FROM clean.nvd_cve WHERE in_population GROUP BY vuln_status
UNION ALL
SELECT 'NVD', 'population records with a CVSS score from NIST (Primary)', count(*)
FROM clean.nvd_cve c
WHERE in_population AND EXISTS (SELECT FROM clean.nvd_cvss s WHERE s.cve_id = c.cve_id AND s.source_type = 'Primary')
UNION ALL
SELECT 'NVD', 'population records with CVSS scores only from the reporter or CISA', count(*)
FROM clean.nvd_cve c
WHERE in_population
  AND EXISTS (SELECT FROM clean.nvd_cvss s WHERE s.cve_id = c.cve_id)
  AND NOT EXISTS (SELECT FROM clean.nvd_cvss s WHERE s.cve_id = c.cve_id AND s.source_type = 'Primary')
UNION ALL
SELECT 'NVD', 'population records with no product list but with reporter names', count(*)
FROM clean.nvd_cve c
WHERE in_population
  AND NOT EXISTS (SELECT FROM clean.nvd_cve_product p WHERE p.cve_id = c.cve_id)
  AND EXISTS (SELECT FROM clean.nvd_affected a WHERE a.cve_id = c.cve_id AND a.vendor IS NOT NULL)
UNION ALL
SELECT 'NVD', 'vendor identifiers in the product lists', count(DISTINCT vendor)
FROM clean.nvd_cve_product
UNION ALL
SELECT 'EPSS', 'loaded rows with the score or percentile in exponent form, such as 6e-05', count(*)
FROM raw.epss_scores WHERE epss ~ '[eE]' OR percentile ~ '[eE]'
UNION ALL
SELECT 'EPSS', 'population records with no score the day after but one within 30 days', count(*)
FROM first_epss WHERE first_day > 1
UNION ALL
SELECT 'EPSS', 'of these, median day of the first score', percentile_disc(0.5) WITHIN GROUP (ORDER BY first_day)
FROM first_epss WHERE first_day > 1
UNION ALL
SELECT 'EPSS', 'population records with no score within 30 days', count(*)
FROM clean.nvd_cve c
WHERE in_population AND NOT EXISTS (SELECT FROM first_epss f WHERE f.cve_id = c.cve_id)
UNION ALL
SELECT 'KEV', 'vendor spellings', count(DISTINCT vendor_project)
FROM clean.kev
UNION ALL
SELECT 'KEV', 'flaws with no NVD record published from ' ||
              (SELECT study_start_date::text || ' to ' || data_end_date::text FROM config), count(*)
FROM clean.kev k WHERE NOT EXISTS (SELECT FROM clean.nvd_cve c WHERE c.cve_id = k.cve_id);
