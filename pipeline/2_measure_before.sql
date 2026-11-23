-- Measure BEFORE cleaning, on the raw tables. One row per thing the cleaning will change:
--   data type                  the type of a column that will be converted
--   blank or placeholder text  values that say nothing and will become NULL
--   null values                rows where the column is NULL
--   duplicate rows             rows beyond the first for each key
-- 4_measure_after.sql fills after_cleaning with the same measures on the clean tables.

CREATE SCHEMA IF NOT EXISTS dq;
DROP TABLE IF EXISTS dq.before_after;
CREATE TABLE dq.before_after (
    table_name      text,
    column_name     text,
    measure         text,
    cleaning        text,   -- what the cleaning does about it
    before_cleaning text,
    after_cleaning  text
);

INSERT INTO dq.before_after (table_name, column_name, measure, cleaning, before_cleaning) VALUES

-- Data types: every raw column is text.
('kev', 'date_added', 'data type', 'converted to date',
    (SELECT pg_typeof(date_added)::text FROM raw.kev LIMIT 1)),
('nvd_cve', 'published', 'data type', 'converted to timestamp',
    (SELECT pg_typeof(published)::text FROM raw.nvd_cve LIMIT 1)),
('nvd_cvss', 'base_score', 'data type', 'converted to number',
    (SELECT pg_typeof(base_score)::text FROM raw.nvd_cvss LIMIT 1)),
('epss_scores', 'score_date', 'data type', 'converted to date',
    (SELECT pg_typeof(score_date)::text FROM raw.epss_scores LIMIT 1)),
('epss_scores', 'epss', 'data type', 'converted to number',
    (SELECT pg_typeof(epss)::text FROM raw.epss_scores LIMIT 1)),
('epss_scores', 'percentile', 'data type', 'converted to number',
    (SELECT pg_typeof(percentile)::text FROM raw.epss_scores LIMIT 1)),

-- Missing values: text that says nothing, and the NULL count it changes.
('kev', 'vendor_project', 'blank text', 'set to NULL',
    (SELECT count(*) FROM raw.kev WHERE btrim(vendor_project) = '')::text),
('kev', 'vendor_project', 'null values', 'blank text set to NULL',
    (SELECT count(*) FROM raw.kev WHERE vendor_project IS NULL)::text),
('kev', 'product', 'blank text', 'set to NULL',
    (SELECT count(*) FROM raw.kev WHERE btrim(product) = '')::text),
('kev', 'product', 'null values', 'blank text set to NULL',
    (SELECT count(*) FROM raw.kev WHERE product IS NULL)::text),
('nvd_cve', 'description', 'blank text', 'set to NULL',
    (SELECT count(*) FROM raw.nvd_cve WHERE btrim(description) = '')::text),
('nvd_cve', 'description', 'null values', 'blank text set to NULL',
    (SELECT count(*) FROM raw.nvd_cve WHERE description IS NULL)::text),
('nvd_affected', 'vendor', 'blank or placeholder text', 'n/a, na, unknown, - and * set to NULL',
    (SELECT count(*) FROM raw.nvd_affected WHERE lower(btrim(vendor)) IN ('', 'n/a', 'na', 'unknown', '-', '*'))::text),
('nvd_affected', 'vendor', 'null values', 'placeholders set to NULL',
    (SELECT count(*) FROM raw.nvd_affected WHERE vendor IS NULL)::text),
('nvd_affected', 'product', 'blank or placeholder text', 'n/a, na, unknown, - and * set to NULL',
    (SELECT count(*) FROM raw.nvd_affected WHERE lower(btrim(product)) IN ('', 'n/a', 'na', 'unknown', '-', '*'))::text),
('nvd_affected', 'product', 'null values', 'placeholders set to NULL',
    (SELECT count(*) FROM raw.nvd_affected WHERE product IS NULL)::text),

-- Duplicates: rows that repeat the key of the clean table.
('kev', 'cve_id', 'duplicate rows', 'earliest listing kept',
    (SELECT count(*) - count(DISTINCT cve_id) FROM raw.kev)::text),
('nvd_cve', 'cve_id', 'duplicate rows', 'one row kept per CVE',
    (SELECT count(*) - count(DISTINCT cve_id) FROM raw.nvd_cve)::text),
('nvd_cvss', 'cve_id, cvss_version, source, source_type', 'duplicate rows', 'highest score kept',
    (SELECT count(*) - count(DISTINCT (cve_id, version, source, type)) FROM raw.nvd_cvss)::text),
('nvd_cve_product', 'cve_id, vendor, product', 'duplicate rows', 'one row kept per CVE, vendor and product',
    (SELECT count(*) - count(DISTINCT (cve_id, parts[4], parts[5]))
     FROM (SELECT cve_id, regexp_split_to_array(criteria, '(?<!\\):') AS parts
           FROM raw.nvd_cpe WHERE vulnerable = 'true') AS split)::text),
('nvd_affected', 'cve_id, vendor, product', 'duplicate rows', 'one row kept',
    (SELECT count(*) - count(DISTINCT (cve_id, vendor, product)) FROM raw.nvd_affected)::text),
('epss_scores', 'cve_id, score_date', 'duplicate rows', 'highest score kept',
    (SELECT count(*) - count(DISTINCT (cve, score_date)) FROM raw.epss_scores)::text);
