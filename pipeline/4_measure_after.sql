-- Measure AFTER cleaning, on the clean tables: the same measures as 2_measure_before.sql,
-- only for what the cleaning changed. Fills after_cleaning in dq.before_after.

UPDATE dq.before_after AS b
SET after_cleaning = a.after_cleaning
FROM (VALUES

-- Data types
('kev', 'date_added', 'data type',
    (SELECT pg_typeof(date_added)::text FROM clean.kev LIMIT 1)),
('nvd_cve', 'published', 'data type',
    (SELECT pg_typeof(published)::text FROM clean.nvd_cve LIMIT 1)),
('nvd_cvss', 'base_score', 'data type',
    (SELECT pg_typeof(base_score)::text FROM clean.nvd_cvss LIMIT 1)),
('epss_scores', 'score_date', 'data type',
    (SELECT pg_typeof(score_date)::text FROM clean.epss_scores LIMIT 1)),
('epss_scores', 'epss', 'data type',
    (SELECT pg_typeof(epss)::text FROM clean.epss_scores LIMIT 1)),
('epss_scores', 'percentile', 'data type',
    (SELECT pg_typeof(percentile)::text FROM clean.epss_scores LIMIT 1)),

-- Missing values
('kev', 'vendor_project', 'blank text',
    (SELECT count(*) FROM clean.kev WHERE btrim(vendor_project) = '')::text),
('kev', 'vendor_project', 'null values',
    (SELECT count(*) FROM clean.kev WHERE vendor_project IS NULL)::text),
('kev', 'product', 'blank text',
    (SELECT count(*) FROM clean.kev WHERE btrim(product) = '')::text),
('kev', 'product', 'null values',
    (SELECT count(*) FROM clean.kev WHERE product IS NULL)::text),
('nvd_cve', 'description', 'blank text',
    (SELECT count(*) FROM clean.nvd_cve WHERE btrim(description) = '')::text),
('nvd_cve', 'description', 'null values',
    (SELECT count(*) FROM clean.nvd_cve WHERE description IS NULL)::text),
('nvd_affected', 'vendor', 'blank or placeholder text',
    (SELECT count(*) FROM clean.nvd_affected WHERE lower(btrim(vendor)) IN ('', 'n/a', 'na', 'unknown', '-', '*'))::text),
('nvd_affected', 'vendor', 'null values',
    (SELECT count(*) FROM clean.nvd_affected WHERE vendor IS NULL)::text),
('nvd_affected', 'product', 'blank or placeholder text',
    (SELECT count(*) FROM clean.nvd_affected WHERE lower(btrim(product)) IN ('', 'n/a', 'na', 'unknown', '-', '*'))::text),
('nvd_affected', 'product', 'null values',
    (SELECT count(*) FROM clean.nvd_affected WHERE product IS NULL)::text),

-- Duplicates
('kev', 'cve_id', 'duplicate rows',
    (SELECT count(*) - count(DISTINCT cve_id) FROM clean.kev)::text),
('nvd_cve', 'cve_id', 'duplicate rows',
    (SELECT count(*) - count(DISTINCT cve_id) FROM clean.nvd_cve)::text),
('nvd_cvss', 'cve_id, cvss_version, source, source_type', 'duplicate rows',
    (SELECT count(*) - count(DISTINCT (cve_id, cvss_version, source, source_type)) FROM clean.nvd_cvss)::text),
('nvd_cve_product', 'cve_id, vendor, product', 'duplicate rows',
    (SELECT count(*) - count(DISTINCT (cve_id, vendor, product)) FROM clean.nvd_cve_product)::text),
('nvd_affected', 'cve_id, vendor, product', 'duplicate rows',
    (SELECT count(*) - count(DISTINCT (cve_id, vendor, product)) FROM clean.nvd_affected)::text),
('epss_scores', 'cve_id, score_date', 'duplicate rows',
    (SELECT count(*) - count(DISTINCT (cve_id, score_date)) FROM clean.epss_scores)::text)

) AS a (table_name, column_name, measure, after_cleaning)
WHERE b.table_name = a.table_name AND b.column_name = a.column_name AND b.measure = a.measure;
