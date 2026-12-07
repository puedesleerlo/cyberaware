-- Integration: line up what the three sources say about the same flaw.
--   dates     each flaw's early EPSS score, from the EPSS file of the day after publication
--   products  NVD product identifiers (CPE) for flaws whose NVD record has no product list,
--             recovered from the names the reporter wrote or from the description
--   vendors   CISA's KEV vendor spellings matched to NVD's vendor identifiers
-- Names are compared by a key: lower case, letters and digits only, so "Palo Alto Networks",
-- "palo_alto_networks" and "paloaltonetworks" have the same key.
-- The integrated schema is rebuilt from the clean tables every time.

DROP SCHEMA IF EXISTS integrated CASCADE;
CREATE SCHEMA integrated;

-- 1. Dates. Early EPSS is the score of the day after publication. If EPSS had not scored the
--    flaw that day, the first score within 30 days is used and flagged as a fallback.
CREATE TABLE integrated.early_epss AS
SELECT DISTINCT ON (cve_id)
       cve_id, score_date, epss, percentile, days_since_published,
       days_since_published > 1 AS fallback
FROM clean.epss_scores
WHERE days_since_published BETWEEN 1 AND 30
ORDER BY cve_id, days_since_published;

ALTER TABLE integrated.early_epss ADD PRIMARY KEY (cve_id);

-- 2. NVD's names. Every vendor and product identifier that NVD product lists use, with the
--    number of flaws that name it. It stands in for NVD's public product dictionary.
CREATE TABLE integrated.nvd_products AS
SELECT vendor, product,
       regexp_replace(lower(vendor), '[^a-z0-9]', '', 'g')  AS vendor_key,
       regexp_replace(lower(product), '[^a-z0-9]', '', 'g') AS product_key,
       count(*) AS flaws
FROM clean.nvd_cve_product
GROUP BY vendor, product;

CREATE INDEX ON integrated.nvd_products (vendor, flaws);
CREATE INDEX ON integrated.nvd_products (vendor_key);

-- One NVD vendor per key: when two identifiers share a key, the one on more flaws.
CREATE TABLE integrated.nvd_vendors AS
SELECT DISTINCT ON (vendor_key) vendor_key, vendor, sum(flaws) OVER (PARTITION BY vendor) AS flaws
FROM integrated.nvd_products
WHERE vendor_key <> ''
ORDER BY vendor_key, sum(flaws) OVER (PARTITION BY vendor) DESC, vendor;

ALTER TABLE integrated.nvd_vendors ADD PRIMARY KEY (vendor_key);

-- 3. Each flaw's reporter names as one text, such as "Apache Software Foundation / Apache Tomcat".
CREATE TABLE integrated.reporter_text AS
SELECT cve_id, string_agg(DISTINCT concat_ws(' / ', vendor, product), '; ') AS reporter_names
FROM clean.nvd_affected
WHERE vendor IS NOT NULL
GROUP BY cve_id;

ALTER TABLE integrated.reporter_text ADD PRIMARY KEY (cve_id);

-- The flaws to recover: population flaws whose NVD record has no product list.
CREATE TABLE integrated.recovery_targets AS
SELECT c.cve_id, c.description, r.reporter_names
FROM clean.nvd_cve c
LEFT JOIN integrated.reporter_text r USING (cve_id)
WHERE c.in_population
  AND NOT EXISTS (SELECT FROM clean.nvd_cve_product p WHERE p.cve_id = c.cve_id);

ALTER TABLE integrated.recovery_targets ADD PRIMARY KEY (cve_id);

-- 4. The test sample for the product recovery: 2,000 population flaws that have both an NVD
--    product list and reporter names, so each method's answer can be checked against the list.
--    Ordering by md5 gives the same pseudo-random sample on every run. Nothing below learns from it.
CREATE TABLE integrated.match_sample AS
SELECT c.cve_id, c.description, r.reporter_names
FROM clean.nvd_cve c
JOIN integrated.reporter_text r USING (cve_id)
WHERE c.in_population
  AND EXISTS (SELECT FROM clean.nvd_cve_product p WHERE p.cve_id = c.cve_id)
ORDER BY md5(c.cve_id)
LIMIT 2000;

ALTER TABLE integrated.match_sample ADD PRIMARY KEY (cve_id);

-- 5. Reporter names, keyed.
CREATE TABLE integrated.reporter_names AS
SELECT DISTINCT cve_id,
       regexp_replace(lower(vendor), '[^a-z0-9]', '', 'g')                AS vendor_key,
       coalesce(regexp_replace(lower(product), '[^a-z0-9]', '', 'g'), '') AS product_key
FROM clean.nvd_affected
WHERE vendor IS NOT NULL
  AND regexp_replace(lower(vendor), '[^a-z0-9]', '', 'g') <> '';

CREATE INDEX ON integrated.reporter_names (cve_id);

-- What NVD calls a reporter's name, learned from flaws that have both lists (not the sample):
-- the NVD vendor, and the NVD product, that most often appear with it.
CREATE TABLE integrated.learned_vendor_names AS
SELECT DISTINCT ON (r.vendor_key) r.vendor_key, p.vendor, count(DISTINCT r.cve_id) AS flaws
FROM integrated.reporter_names r
JOIN clean.nvd_cve_product p USING (cve_id)
WHERE r.cve_id NOT IN (SELECT cve_id FROM integrated.match_sample)
GROUP BY r.vendor_key, p.vendor
ORDER BY r.vendor_key, count(DISTINCT r.cve_id) DESC, p.vendor;

ALTER TABLE integrated.learned_vendor_names ADD PRIMARY KEY (vendor_key);

CREATE TABLE integrated.learned_product_names AS
SELECT DISTINCT ON (r.vendor_key, r.product_key)
       r.vendor_key, r.product_key, p.vendor, p.product, count(DISTINCT r.cve_id) AS flaws
FROM integrated.reporter_names r
JOIN clean.nvd_cve_product p USING (cve_id)
WHERE r.cve_id NOT IN (SELECT cve_id FROM integrated.match_sample)
  AND r.product_key <> ''
GROUP BY r.vendor_key, r.product_key, p.vendor, p.product
ORDER BY r.vendor_key, r.product_key, count(DISTINCT r.cve_id) DESC, p.vendor, p.product;

ALTER TABLE integrated.learned_product_names ADD PRIMARY KEY (vendor_key, product_key);

-- 6. Rule-based matcher on reporter names, for the sample and the targets. For each name:
--    a. the NVD product learned for this vendor and product name; else
--    b. the NVD vendor learned for this vendor name, or else the NVD vendor with the same key,
--       and that vendor's product with the same key as the product name, or else its most
--       common product.
--    When a flaw has several names, a learned product beats a learned vendor, which beats a
--    same-key match; then the name with more supporting flaws wins.
CREATE TABLE integrated.rule_names AS
SELECT DISTINCT ON (r.cve_id)
       r.cve_id,
       coalesce(lp.vendor, lv.vendor, nv.vendor)                       AS vendor,
       coalesce(lp.product, same_key.product, most_common.product)     AS product,
       CASE WHEN lp.vendor IS NOT NULL THEN 'learned product'
            WHEN lv.vendor IS NOT NULL THEN 'learned vendor'
            ELSE 'same key' END                                        AS step
FROM integrated.reporter_names r
LEFT JOIN integrated.learned_product_names lp ON lp.vendor_key = r.vendor_key AND lp.product_key = r.product_key
LEFT JOIN integrated.learned_vendor_names lv  ON lv.vendor_key = r.vendor_key
LEFT JOIN integrated.nvd_vendors nv           ON nv.vendor_key = r.vendor_key
LEFT JOIN LATERAL (SELECT n.product FROM integrated.nvd_products n
                   WHERE n.vendor = coalesce(lv.vendor, nv.vendor) AND n.product_key = r.product_key
                   ORDER BY n.flaws DESC LIMIT 1) same_key ON true
LEFT JOIN LATERAL (SELECT n.product FROM integrated.nvd_products n
                   WHERE n.vendor = coalesce(lv.vendor, nv.vendor)
                   ORDER BY n.flaws DESC, n.product LIMIT 1) most_common ON true
WHERE coalesce(lp.vendor, lv.vendor, nv.vendor) IS NOT NULL
  AND (r.cve_id IN (SELECT cve_id FROM integrated.match_sample)
       OR r.cve_id IN (SELECT cve_id FROM integrated.recovery_targets))
ORDER BY r.cve_id, lp.vendor IS NOT NULL DESC, lv.vendor IS NOT NULL DESC,
         coalesce(lp.flaws, lv.flaws, nv.flaws) DESC, 2, 3;

ALTER TABLE integrated.rule_names ADD PRIMARY KEY (cve_id);

-- 7. Rule-based matcher on the description, for the sample and the targets without reporter
--    names. Descriptions are cut into words, and pairs and triples of neighbouring words are
--    joined, so "Palo Alto Networks PAN-OS" yields the keys paloaltonetworks and panos.
--    20,000 other flaws with a product list (not the sample) are cut too, to learn which keys
--    are reliable.
CREATE TABLE integrated.description_keys AS
WITH documents AS (
    SELECT cve_id, description, 'sample' AS role FROM integrated.match_sample
    UNION ALL
    SELECT cve_id, description, 'target' FROM integrated.recovery_targets WHERE reporter_names IS NULL
    UNION ALL
    (SELECT c.cve_id, c.description, 'training' FROM clean.nvd_cve c
     WHERE EXISTS (SELECT FROM clean.nvd_cve_product p WHERE p.cve_id = c.cve_id)
       AND c.cve_id NOT IN (SELECT cve_id FROM integrated.match_sample)
       AND c.description IS NOT NULL
     ORDER BY md5(c.cve_id) LIMIT 20000)
), words AS (
    SELECT d.cve_id, d.role, w.word, w.position
    FROM documents d, regexp_split_to_table(lower(d.description), '[^a-z0-9]+') WITH ORDINALITY AS w(word, position)
    WHERE w.word <> ''
), grams AS (
    SELECT cve_id, role, word AS key, word || lead(word) OVER w AS key2,
           word || lead(word) OVER w || lead(word, 2) OVER w AS key3
    FROM words
    WINDOW w AS (PARTITION BY cve_id ORDER BY position)
)
SELECT DISTINCT cve_id, role, key
FROM (SELECT cve_id, role, key FROM grams
      UNION ALL SELECT cve_id, role, key2 FROM grams
      UNION ALL SELECT cve_id, role, key3 FROM grams) all_keys
WHERE length(key) >= 2;

CREATE INDEX ON integrated.description_keys (cve_id, key);
CREATE INDEX ON integrated.description_keys (key);

-- A vendor key is reliable when, in the training descriptions that contain it, the flaw's NVD
-- product list names that vendor at least half the time (and the key appears 3 or more times).
-- This drops vendor names that are also common words, such as "file" or "user".
CREATE TABLE integrated.reliable_vendor_keys AS
SELECT v.vendor_key, v.vendor, count(*) AS mentions,
       count(*) FILTER (WHERE EXISTS (SELECT FROM clean.nvd_cve_product p
                                      WHERE p.cve_id = k.cve_id AND p.vendor = v.vendor)) AS correct
FROM integrated.description_keys k
JOIN integrated.nvd_vendors v ON v.vendor_key = k.key
WHERE k.role = 'training'
GROUP BY v.vendor_key, v.vendor
HAVING count(*) >= 3
   AND count(*) FILTER (WHERE EXISTS (SELECT FROM clean.nvd_cve_product p
                                      WHERE p.cve_id = k.cve_id AND p.vendor = v.vendor)) >= 0.5 * count(*);

-- The vendor is the reliable key in the description with the best record (then the longest);
-- the product is that vendor's product whose key is also in the description (the longest),
-- or else its most common product.
CREATE TABLE integrated.rule_description AS
SELECT DISTINCT ON (k.cve_id)
       k.cve_id, rv.vendor, coalesce(named.product, most_common.product) AS product
FROM integrated.description_keys k
JOIN integrated.reliable_vendor_keys rv ON rv.vendor_key = k.key
LEFT JOIN LATERAL (SELECT n.product FROM integrated.nvd_products n
                   JOIN integrated.description_keys k2 ON k2.cve_id = k.cve_id AND k2.key = n.product_key
                   WHERE n.vendor = rv.vendor
                   ORDER BY length(n.product_key) DESC, n.flaws DESC LIMIT 1) named ON true
LEFT JOIN LATERAL (SELECT n.product FROM integrated.nvd_products n
                   WHERE n.vendor = rv.vendor
                   ORDER BY n.flaws DESC, n.product LIMIT 1) most_common ON true
WHERE k.role IN ('sample', 'target')
ORDER BY k.cve_id, rv.correct::numeric / rv.mentions DESC, length(rv.vendor_key) DESC, rv.vendor;

ALTER TABLE integrated.rule_description ADD PRIMARY KEY (cve_id);

-- 8. KEV vendors. Each CISA spelling is matched to an NVD vendor, in this order:
--    a. same key:   the NVD vendor whose key equals the spelling's key ("Microsoft" is microsoft)
--    b. reporter:   the NVD vendor learned for a reporter name with the same key ("PHP Group" is php)
--    c. same flaws: the NVD vendor most often listed on the KEV flaws with this spelling
--    Names come first because the vote of shared flaws is fooled by vendors that ship another
--    vendor's code: on the 2024-2026 KEV flaws, "Google" would become siemens (Siemens products
--    bundle Chromium) and "Linux" would become suse. Spellings matched by none keep their key.
CREATE TABLE integrated.kev_vendors AS
WITH spellings AS (
    SELECT vendor_project, regexp_replace(lower(vendor_project), '[^a-z0-9]', '', 'g') AS vendor_key,
           count(*) AS kev_flaws
    FROM clean.kev
    WHERE vendor_project IS NOT NULL
    GROUP BY vendor_project
), same_flaws AS (
    SELECT DISTINCT ON (k.vendor_project) k.vendor_project, p.vendor, count(*) AS flaws
    FROM clean.kev k
    JOIN clean.nvd_cve_product p USING (cve_id)
    GROUP BY k.vendor_project, p.vendor
    ORDER BY k.vendor_project, count(*) DESC, p.vendor
)
SELECT s.vendor_project, s.vendor_key, s.kev_flaws,
       sf.vendor AS by_same_flaws, nv.vendor AS by_same_key, lv.vendor AS by_reporter_name,
       coalesce(nv.vendor, lv.vendor, sf.vendor, s.vendor_key) AS vendor,
       CASE WHEN nv.vendor IS NOT NULL THEN 'same key'
            WHEN lv.vendor IS NOT NULL THEN 'reporter name'
            WHEN sf.vendor IS NOT NULL THEN 'same flaws'
            ELSE 'not matched' END AS matched_by
FROM spellings s
LEFT JOIN same_flaws sf                      ON sf.vendor_project = s.vendor_project
LEFT JOIN integrated.nvd_vendors nv          ON nv.vendor_key = s.vendor_key
LEFT JOIN integrated.learned_vendor_names lv ON lv.vendor_key = s.vendor_key;

ALTER TABLE integrated.kev_vendors ADD PRIMARY KEY (vendor_project);

-- 9. What the LLM is asked (pipeline/transform.py): the test sample twice, once with the
--    reporter names and once with the description only, and the recovery targets that have no
--    reporter names, from their description. On the test sample the LLM was the more accurate
--    method from the description alone (serve.recovery_accuracy), so it recovers those targets.
CREATE TABLE integrated.llm_requests AS
SELECT cve_id, 'reporter names' AS input, reporter_names, description FROM integrated.match_sample
UNION ALL
SELECT cve_id, 'description only', NULL, description FROM integrated.match_sample
UNION ALL
SELECT cve_id, 'description only', NULL, description FROM integrated.recovery_targets
WHERE reporter_names IS NULL AND description IS NOT NULL;

ALTER TABLE integrated.llm_requests ADD PRIMARY KEY (cve_id, input);
