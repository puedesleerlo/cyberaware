-- Clean tables: only the columns the questions use. For each table:
--   data types      text becomes dates and numbers; rows not in the expected form are left out
--   missing values  blank text and placeholders become NULL
--   duplicates      one row is kept per key
--   keys            added last; if a row breaks one, the whole step fails and nothing changes
-- The clean schema is rebuilt from the raw tables every time.

DROP SCHEMA IF EXISTS clean CASCADE;
CREATE SCHEMA clean;

-- Persist the resolved dates supplied by load.py for all downstream steps.
CREATE TABLE clean.run_config AS TABLE pg_temp.run_config;

-- NVD: one row per CVE. in_population marks the records the questions study:
-- published within the configured study window (inclusive) and not rejected.
CREATE TABLE clean.nvd_cve AS
SELECT DISTINCT ON (cve_id)
       cve_id,
       published::timestamp                 AS published,
       vuln_status,
       NULLIF(btrim(description), '')       AS description,
       published::timestamp >= cfg.study_start_date AND published::timestamp < cfg.study_end_date + 1
           AND vuln_status IS DISTINCT FROM 'Rejected' AS in_population
FROM raw.nvd_cve
CROSS JOIN clean.run_config cfg
WHERE cve_id ~ '^CVE-\d{4}-\d{4,}$'
  AND published ~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}'
  AND published::timestamp >= cfg.study_start_date AND published::timestamp < cfg.data_end_date + 1
ORDER BY cve_id, published DESC;

ALTER TABLE clean.nvd_cve
    ADD PRIMARY KEY (cve_id),
    ALTER COLUMN published SET NOT NULL;

-- KEV: one row per CVE with confirmed attacks. If a CVE repeats, the earliest listing is kept.
-- No foreign key to nvd_cve: most KEV flaws were published before 2024.
CREATE TABLE clean.kev AS
SELECT DISTINCT ON (cve_id)
       cve_id,
       date_added::date                     AS date_added,
       NULLIF(btrim(vendor_project), '')    AS vendor_project,
       NULLIF(btrim(product), '')           AS product
FROM raw.kev
WHERE cve_id ~ '^CVE-\d{4}-\d{4,}$'
  AND date_added ~ '^\d{4}-\d{2}-\d{2}$'
  AND date_added::date <= (SELECT data_end_date FROM clean.run_config)
ORDER BY cve_id, date_added;

ALTER TABLE clean.kev
    ADD PRIMARY KEY (cve_id),
    ALTER COLUMN date_added SET NOT NULL;

-- NVD CVSS scores: a CVE can have several, by version and by who assigned them. All are kept.
-- If a key repeats, the highest score is kept.
CREATE TABLE clean.nvd_cvss AS
SELECT DISTINCT ON (cve_id, version, source, type)
       cve_id,
       version                              AS cvss_version,
       source,
       type                                 AS source_type,
       base_score::numeric(3,1)             AS base_score,
       upper(base_severity)                 AS base_severity
FROM raw.nvd_cvss
WHERE cve_id IN (SELECT cve_id FROM clean.nvd_cve)
  AND base_score ~ '^(10(\.0+)?|\d(\.\d+)?)$'
  AND version IS NOT NULL AND source IS NOT NULL AND type IS NOT NULL
ORDER BY cve_id, version, source, type, base_score DESC;

ALTER TABLE clean.nvd_cvss
    ADD PRIMARY KEY (cve_id, cvss_version, source, source_type),
    ADD FOREIGN KEY (cve_id) REFERENCES clean.nvd_cve,
    ADD CHECK (base_score BETWEEN 0 AND 10);

-- NVD product list: vendor and product are the 4th and 5th parts of the CPE identifier.
-- A colon inside a name is written "\:", so the split skips colons that follow a backslash.
CREATE TABLE clean.nvd_cve_product AS
SELECT DISTINCT
       cve_id,
       replace(parts[4], '\', '')           AS vendor,
       replace(parts[5], '\', '')           AS product
FROM (SELECT cve_id, regexp_split_to_array(criteria, '(?<!\\):') AS parts
      FROM raw.nvd_cpe
      WHERE vulnerable = 'true'
        AND criteria ~ '^cpe:2\.3:[aoh]:[^:]+:[^:]+'
        AND cve_id IN (SELECT cve_id FROM clean.nvd_cve)) AS split;

ALTER TABLE clean.nvd_cve_product
    ADD PRIMARY KEY (cve_id, vendor, product),
    ADD FOREIGN KEY (cve_id) REFERENCES clean.nvd_cve;

-- NVD reporter names: free text. Placeholders that name nothing become NULL.
-- No primary key, because vendor or product can be NULL; the rows are distinct.
CREATE TABLE clean.nvd_affected AS
SELECT DISTINCT
       cve_id,
       CASE WHEN lower(btrim(vendor))  IN ('', 'n/a', 'na', 'unknown', '-', '*') THEN NULL ELSE btrim(vendor)  END AS vendor,
       CASE WHEN lower(btrim(product)) IN ('', 'n/a', 'na', 'unknown', '-', '*') THEN NULL ELSE btrim(product) END AS product
FROM raw.nvd_affected
WHERE cve_id IN (SELECT cve_id FROM clean.nvd_cve);

ALTER TABLE clean.nvd_affected
    ADD FOREIGN KEY (cve_id) REFERENCES clean.nvd_cve;

-- EPSS: one row per CVE and day. Very low scores are written like 6e-05, so both forms are accepted.
-- "Early EPSS" in the questions is the row with days_since_published = 1.
CREATE TABLE clean.epss_scores AS
SELECT DISTINCT ON (e.cve, e.score_date)
       e.cve                                    AS cve_id,
       e.score_date::date                       AS score_date,
       e.epss::numeric                          AS epss,
       e.percentile::numeric                    AS percentile,
       e.score_date::date - c.published::date   AS days_since_published
FROM raw.epss_scores e
JOIN clean.nvd_cve c ON c.cve_id = e.cve
WHERE e.epss       ~ '^(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$'
  AND e.percentile ~ '^(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$'
  AND e.score_date::date BETWEEN (SELECT study_start_date FROM clean.run_config)
                            AND (SELECT data_end_date FROM clean.run_config)
ORDER BY e.cve, e.score_date, epss DESC;

ALTER TABLE clean.epss_scores
    ADD PRIMARY KEY (cve_id, score_date),
    ADD FOREIGN KEY (cve_id) REFERENCES clean.nvd_cve,
    ADD CHECK (epss BETWEEN 0 AND 1),
    ADD CHECK (percentile BETWEEN 0 AND 1),
    ADD CHECK (days_since_published BETWEEN 0 AND 30);
