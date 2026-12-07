-- Serving tables: the products recovered for flaws with no NVD product list (the missing-data
-- step that Q3 needs), one row per flaw with every field the questions use (serve.flaw), the
-- vendors of each flaw (serve.flaw_vendor), and the result tables that answer the three questions.
-- Rebuilt from the clean and integrated tables every time.

DROP SCHEMA IF EXISTS serve CASCADE;
CREATE SCHEMA serve;

CREATE TABLE serve.run_config AS TABLE clean.run_config;

-- Missing products. 41% of population flaws have no NVD product list, so Q3 (vendors) could not
-- count them. Before Q3 is answered they are filled in, the way a cleaning step fills missing
-- values: first the two methods are tested, then each input gets the more accurate one.
-- Each method's answer for the 2,000 test flaws, checked against the flaw's NVD product list.
-- An answer is right when its key matches the key of a vendor (or vendor and product) on the list.
-- No answer counts as wrong.
CREATE TABLE serve.recovery_test AS
WITH answers AS (
    SELECT cve_id, 'rules' AS method, 'reporter names' AS input, vendor, product FROM integrated.rule_names
    UNION ALL
    SELECT cve_id, 'rules', 'description only', vendor, product FROM integrated.rule_description
    UNION ALL
    SELECT cve_id, 'LLM', input, NULLIF(lower(vendor), 'null'), NULLIF(lower(product), 'null') FROM integrated.llm_answers
)
SELECT s.cve_id, m.method, m.input, a.vendor, a.product,
       EXISTS (SELECT FROM clean.nvd_cve_product p
               WHERE p.cve_id = s.cve_id
                 AND regexp_replace(lower(p.vendor), '[^a-z0-9]', '', 'g') = regexp_replace(lower(a.vendor), '[^a-z0-9]', '', 'g')) AS vendor_right,
       EXISTS (SELECT FROM clean.nvd_cve_product p
               WHERE p.cve_id = s.cve_id
                 AND regexp_replace(lower(p.vendor), '[^a-z0-9]', '', 'g') = regexp_replace(lower(a.vendor), '[^a-z0-9]', '', 'g')
                 AND regexp_replace(lower(p.product), '[^a-z0-9]', '', 'g') = regexp_replace(lower(a.product), '[^a-z0-9]', '', 'g')) AS product_right
FROM integrated.match_sample s
CROSS JOIN (VALUES ('rules', 'reporter names'), ('LLM', 'reporter names'),
                   ('rules', 'description only'), ('LLM', 'description only')) AS m(method, input)
LEFT JOIN answers a ON a.cve_id = s.cve_id AND a.method = m.method AND a.input = m.input;

ALTER TABLE serve.recovery_test ADD PRIMARY KEY (cve_id, method, input);

CREATE TABLE serve.recovery_accuracy AS
SELECT input, method,
       count(*)                                                        AS test_flaws,
       count(vendor)                                                   AS answered,
       count(*) FILTER (WHERE vendor_right)                            AS vendor_right,
       count(*) FILTER (WHERE product_right)                           AS product_right,
       round(100.0 * count(*) FILTER (WHERE vendor_right) / count(*), 1)  AS vendor_accuracy_pct,
       round(100.0 * count(*) FILTER (WHERE product_right) / count(*), 1) AS product_accuracy_pct
FROM serve.recovery_test
GROUP BY input, method
ORDER BY input DESC, method DESC;

-- Recovered products for the population flaws with no NVD product list. Each input gets the
-- method that was more accurate on it in the test sample (serve.recovery_accuracy):
--   reporter names    the rules (95.4% of vendors right, against 83.4% for the LLM)
--   description only  the LLM (79.8% against 50.5% for the rules). Its vendor is kept only when
--                     NVD's product lists use that vendor, and is written as NVD writes it.
CREATE TABLE serve.recovered_products AS
SELECT t.cve_id,
       coalesce(n.vendor, v.vendor)                                  AS vendor,
       coalesce(n.product, NULLIF(lower(l.product), 'null'))         AS product,
       CASE WHEN n.cve_id IS NOT NULL THEN 'reporter names, rules'
            ELSE 'description, LLM' END                              AS recovered_from
FROM integrated.recovery_targets t
LEFT JOIN integrated.rule_names n    ON n.cve_id = t.cve_id
LEFT JOIN integrated.llm_answers l   ON l.cve_id = t.cve_id AND l.input = 'description only'
                                    AND t.reporter_names IS NULL
LEFT JOIN integrated.nvd_vendors v   ON v.vendor_key = regexp_replace(lower(l.vendor), '[^a-z0-9]', '', 'g')
WHERE n.cve_id IS NOT NULL OR v.vendor IS NOT NULL;

ALTER TABLE serve.recovered_products ADD PRIMARY KEY (cve_id);

-- Bridge table: every vendor of every population flaw, from the NVD product list or recovered.
CREATE TABLE serve.flaw_vendor AS
SELECT DISTINCT p.cve_id, p.vendor, 'NVD product list' AS source
FROM clean.nvd_cve_product p
JOIN clean.nvd_cve c USING (cve_id)
WHERE c.in_population
UNION ALL
SELECT cve_id, vendor, 'recovered from ' || recovered_from
FROM serve.recovered_products;

ALTER TABLE serve.flaw_vendor ADD PRIMARY KEY (cve_id, vendor);

-- The serving table: one row per population flaw (177,947 rows), key cve_id.
--   cvss            one score per flaw: NIST's own score before the reporter's, and version
--                   3.1, then 3.0, 4.0 and 2.0, so most flaws are on the same scale
--   cvss_highest    the highest of all the flaw's scores, used to test that choice
--   cvss_reporter   the score from the reporter or CISA ("Secondary" in NVD) before NIST's: NIST
--                   scores exploited flaws first, so its score may come after the attack is known
--   early_epss      the score of the day after publication, or the fallback (integrated.early_epss)
--   later_exploited listed in KEV after the early-score date (after the day after publication
--                   when there is no early score)
--   in_score_comparison  has a CVSS score and an early EPSS score, and was not in KEV by the
--                   early-score date: the flaws Q1 and Q2 compare
--   vendor          one vendor per flaw: the KEV vendor when the NVD list includes it, else the
--                   vendor with the most products on the list, else the recovered vendor
CREATE TABLE serve.flaw AS
WITH cvss AS (
    SELECT DISTINCT ON (cve_id) cve_id, base_score, cvss_version, source_type
    FROM clean.nvd_cvss
    ORDER BY cve_id, source_type = 'Primary' DESC,
             array_position(ARRAY['3.1', '3.0', '4.0', '2.0'], cvss_version), base_score DESC
), cvss_highest AS (
    SELECT cve_id, max(base_score) AS base_score FROM clean.nvd_cvss GROUP BY cve_id
), cvss_reporter AS (
    SELECT DISTINCT ON (cve_id) cve_id, base_score
    FROM clean.nvd_cvss
    ORDER BY cve_id, source_type = 'Secondary' DESC,
             array_position(ARRAY['3.1', '3.0', '4.0', '2.0'], cvss_version), base_score DESC
), products_per_vendor AS (
    SELECT cve_id, vendor, count(*) AS products FROM clean.nvd_cve_product GROUP BY cve_id, vendor
), kev AS (
    -- An exploited flaw's vendor: the vendor matched to CISA's spelling when the flaw's NVD list
    -- names it; else the vendor with the most products on the list (KEV files VMware flaws under
    -- "Broadcom", NVD under vmware); else, with no list, the matched vendor.
    SELECT DISTINCT ON (k.cve_id) k.cve_id, k.date_added, coalesce(pv.vendor, kv.vendor) AS vendor
    FROM clean.kev k
    JOIN integrated.kev_vendors kv        ON kv.vendor_project = k.vendor_project
    LEFT JOIN products_per_vendor pv      ON pv.cve_id = k.cve_id
    ORDER BY k.cve_id, pv.vendor = kv.vendor DESC NULLS LAST, pv.products DESC NULLS LAST, pv.vendor
), main_vendor AS (
    SELECT DISTINCT ON (v.cve_id) v.cve_id, v.vendor, v.source
    FROM serve.flaw_vendor v
    LEFT JOIN kev k                  ON k.cve_id = v.cve_id
    LEFT JOIN products_per_vendor pv ON pv.cve_id = v.cve_id AND pv.vendor = v.vendor
    ORDER BY v.cve_id, k.vendor = v.vendor DESC NULLS LAST, pv.products DESC NULLS LAST, v.vendor
)
SELECT c.cve_id,
       c.published::date                         AS published,
       extract(year FROM c.published)::int       AS year,
       to_char(c.published, 'YYYY-"Q"Q')         AS quarter,
       c.vuln_status,
       s.base_score                              AS cvss,
       s.cvss_version,
       s.source_type                             AS cvss_source,
       h.base_score                              AS cvss_highest,
       r.base_score                              AS cvss_reporter,
       e.epss                                    AS early_epss,
       e.percentile                              AS early_epss_percentile,
       e.score_date                              AS early_epss_date,
       e.fallback                                AS early_epss_fallback,
       k.date_added                              AS kev_date_added,
       k.vendor                                  AS kev_vendor,
       coalesce(k.date_added > coalesce(e.score_date, c.published::date + 1), false) AS later_exploited,
       s.base_score IS NOT NULL AND e.cve_id IS NOT NULL
           AND (k.date_added IS NULL OR k.date_added > e.score_date)            AS in_score_comparison,
       mv.vendor,
       mv.source                                 AS vendor_source
FROM clean.nvd_cve c
LEFT JOIN cvss s                   ON s.cve_id = c.cve_id
LEFT JOIN cvss_highest h           ON h.cve_id = c.cve_id
LEFT JOIN cvss_reporter r          ON r.cve_id = c.cve_id
LEFT JOIN integrated.early_epss e  ON e.cve_id = c.cve_id
LEFT JOIN kev k                    ON k.cve_id = c.cve_id
LEFT JOIN main_vendor mv           ON mv.cve_id = c.cve_id
WHERE c.in_population;

ALTER TABLE serve.flaw ADD PRIMARY KEY (cve_id);

-- Q1. Each quarter, a team patches the top x% of the quarter's new flaws by one score.
-- serve.q1_score_groups has one row per quarter, score and score value; when the budget ends
-- inside a group of equal scores, each flaw of the group counts for the share of the group that
-- fits, which is the average result of breaking the tie at random. CVSS has many ties
-- (8% of compared flaws score exactly 9.8); EPSS has few.
CREATE TABLE serve.q1_score_groups AS
WITH scored AS (
    SELECT quarter, 'CVSS' AS score_name, cvss AS score, later_exploited FROM serve.flaw WHERE in_score_comparison
    UNION ALL
    SELECT quarter, 'CVSS, highest of all scores', cvss_highest, later_exploited FROM serve.flaw WHERE in_score_comparison
    UNION ALL
    SELECT quarter, 'CVSS, reporter''s score first', cvss_reporter, later_exploited FROM serve.flaw WHERE in_score_comparison
    UNION ALL
    SELECT quarter, 'early EPSS', early_epss, later_exploited FROM serve.flaw WHERE in_score_comparison
), groups AS (
    SELECT quarter, score_name, score, count(*) AS flaws, count(*) FILTER (WHERE later_exploited) AS exploited
    FROM scored
    GROUP BY quarter, score_name, score
)
SELECT quarter, score_name, score, flaws, exploited,
       sum(flaws) OVER above - flaws                         AS flaws_above,
       sum(exploited) OVER above - exploited                 AS exploited_above,
       sum(flaws) OVER (PARTITION BY quarter, score_name)     AS quarter_flaws,
       sum(exploited) OVER (PARTITION BY quarter, score_name) AS quarter_exploited
FROM groups
WINDOW above AS (PARTITION BY quarter, score_name ORDER BY score DESC);

-- Later-exploited flaws caught at every budget from 1% to 100% of each quarter's flaws.
CREATE TABLE serve.q1_budget AS
SELECT g.quarter, g.score_name, b.budget_pct, g.quarter_flaws, g.quarter_exploited,
       g.exploited_above + g.exploited * (g.quarter_flaws * b.budget_pct / 100.0 - g.flaws_above) / g.flaws AS exploited_caught
FROM serve.q1_score_groups g
CROSS JOIN generate_series(1, 100) AS b(budget_pct)
WHERE g.flaws_above < g.quarter_flaws * b.budget_pct / 100.0
  AND g.quarter_flaws * b.budget_pct / 100.0 <= g.flaws_above + g.flaws;

ALTER TABLE serve.q1_budget ADD PRIMARY KEY (quarter, score_name, budget_pct);

-- All quarters together, at every budget.
CREATE TABLE serve.q1_curve AS
SELECT score_name, budget_pct, sum(quarter_exploited) AS later_exploited,
       round(sum(exploited_caught), 1) AS caught,
       round(100 * sum(exploited_caught) / sum(quarter_exploited), 1) AS caught_pct
FROM serve.q1_budget
GROUP BY score_name, budget_pct;

-- The answer to Q1: a 5% budget, quarter by quarter and for all quarters.
CREATE TABLE serve.q1_capture AS
SELECT quarter,
       max(quarter_flaws)                                                            AS flaws,
       round(max(quarter_flaws) * 0.05, 1)                                           AS patched,
       max(quarter_exploited)                                                        AS later_exploited,
       round(sum(exploited_caught) FILTER (WHERE score_name = 'CVSS'), 1)            AS caught_cvss,
       round(sum(exploited_caught) FILTER (WHERE score_name = 'early EPSS'), 1)      AS caught_epss,
       round(100 * sum(exploited_caught) FILTER (WHERE score_name = 'CVSS') / nullif(max(quarter_exploited), 0), 1)       AS caught_cvss_pct,
       round(100 * sum(exploited_caught) FILTER (WHERE score_name = 'early EPSS') / nullif(max(quarter_exploited), 0), 1) AS caught_epss_pct
FROM serve.q1_budget
WHERE budget_pct = 5
GROUP BY quarter
UNION ALL
SELECT 'all quarters',
       sum(quarter_flaws) FILTER (WHERE score_name = 'CVSS'),
       round(sum(quarter_flaws) FILTER (WHERE score_name = 'CVSS') * 0.05, 1),
       sum(quarter_exploited) FILTER (WHERE score_name = 'CVSS'),
       round(sum(exploited_caught) FILTER (WHERE score_name = 'CVSS'), 1),
       round(sum(exploited_caught) FILTER (WHERE score_name = 'early EPSS'), 1),
       round(100 * sum(exploited_caught) FILTER (WHERE score_name = 'CVSS') / sum(quarter_exploited) FILTER (WHERE score_name = 'CVSS'), 1),
       round(100 * sum(exploited_caught) FILTER (WHERE score_name = 'early EPSS') / sum(quarter_exploited) FILTER (WHERE score_name = 'CVSS'), 1)
FROM serve.q1_budget
WHERE budget_pct = 5
ORDER BY quarter;

-- The common rule "patch every High and Critical flaw" (CVSS 7.0 or more), for comparison.
CREATE TABLE serve.q1_high_critical AS
SELECT count(*)                                                    AS flaws,
       count(*) FILTER (WHERE cvss >= 7)                           AS high_critical,
       round(100.0 * count(*) FILTER (WHERE cvss >= 7) / count(*), 1) AS high_critical_pct,
       count(*) FILTER (WHERE later_exploited)                     AS later_exploited,
       count(*) FILTER (WHERE later_exploited AND cvss >= 7)       AS later_exploited_high_critical,
       round(100.0 * count(*) FILTER (WHERE later_exploited AND cvss >= 7)
             / count(*) FILTER (WHERE later_exploited), 1)         AS caught_pct
FROM serve.flaw
WHERE in_score_comparison;

-- Q2. Where the two scores disagree: CVSS High or Critical (7.0 or more) against the upper or
-- lower half of early EPSS. The halves split the compared flaws at their median early EPSS
-- (upper half: above the median). EPSS's own percentile, which ranks a flaw against every flaw
-- EPSS scored that day, is shown as a second split: on their first day few new flaws reach its
-- upper half.
CREATE TABLE serve.q2_disagreement AS
WITH compared AS (
    SELECT cvss, early_epss, early_epss_percentile, later_exploited,
           (SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY early_epss)
            FROM serve.flaw WHERE in_score_comparison) AS median_epss
    FROM serve.flaw
    WHERE in_score_comparison
), labeled AS (
    SELECT 'median of compared flaws' AS split, cvss, later_exploited,
           CASE WHEN early_epss > median_epss THEN 'upper half' ELSE 'lower half' END AS early_epss_group
    FROM compared
    UNION ALL
    SELECT 'EPSS percentile', cvss, later_exploited,
           CASE WHEN early_epss_percentile >= 0.5 THEN 'upper half' ELSE 'lower half' END
    FROM compared
)
SELECT split,
       CASE WHEN cvss >= 7 THEN 'High or Critical' ELSE 'Low or Medium' END             AS cvss_group,
       early_epss_group,
       count(*)                                                                         AS flaws,
       round(100.0 * count(*) / sum(count(*)) OVER (PARTITION BY split), 1)             AS flaws_pct,
       count(*) FILTER (WHERE later_exploited)                                          AS later_exploited,
       round(100.0 * count(*) FILTER (WHERE later_exploited) / count(*), 2)             AS exploited_pct,
       round(100.0 * count(*) FILTER (WHERE later_exploited)
             / sum(count(*) FILTER (WHERE later_exploited)) OVER (PARTITION BY split), 1) AS share_of_exploited_pct
FROM labeled
GROUP BY split, 2, early_epss_group
ORDER BY split DESC, 2, early_epss_group DESC;

-- The median that splits the compared flaws into halves, and how many sit exactly on it. Those
-- count in the lower half (the upper half is strictly above the median), so the halves differ in size.
CREATE TABLE serve.q2_median AS
WITH m AS (
    SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY early_epss) AS median_early_epss
    FROM serve.flaw WHERE in_score_comparison
)
SELECT m.median_early_epss,
       count(*)                                                  AS compared,
       count(*) FILTER (WHERE f.early_epss > m.median_early_epss) AS above_median,
       count(*) FILTER (WHERE f.early_epss = m.median_early_epss) AS at_median,
       count(*) FILTER (WHERE f.early_epss < m.median_early_epss) AS below_median
FROM serve.flaw f, m
WHERE f.in_score_comparison
GROUP BY m.median_early_epss;

-- Q3a. The ten vendors with the most later-exploited flaws. An exploited flaw's vendor is the
-- NVD vendor that CISA's spelling was matched to; each vendor's total counts every population
-- flaw that names it, on the NVD product list or recovered.
CREATE TABLE serve.q3_top_vendors AS
WITH exploited AS (
    SELECT kev_vendor AS vendor, count(*) AS later_exploited
    FROM serve.flaw
    WHERE later_exploited
    GROUP BY kev_vendor
), totals AS (
    SELECT vendor, count(*) AS flaws FROM serve.flaw_vendor GROUP BY vendor
)
SELECT row_number() OVER (ORDER BY e.later_exploited DESC, e.vendor)                  AS rank,
       e.vendor,
       e.later_exploited,
       round(100.0 * e.later_exploited / sum(e.later_exploited) OVER (), 1)          AS share_of_exploited_pct,
       t.flaws                                                                        AS all_flaws,
       round(100.0 * e.later_exploited / t.flaws, 2)                                  AS exploited_pct
FROM exploited e
LEFT JOIN totals t USING (vendor)
ORDER BY rank
LIMIT 10;

-- Q3b. Each year, the share of flaws with no vendor: before the missing products are filled
-- in (no NVD product list) and after.
CREATE TABLE serve.q3_unknown_vendor AS
SELECT year,
       count(*)                                                                         AS flaws,
       count(*) FILTER (WHERE vendor_source IS DISTINCT FROM 'NVD product list')        AS no_product_list,
       round(100.0 * count(*) FILTER (WHERE vendor_source IS DISTINCT FROM 'NVD product list') / count(*), 1) AS no_product_list_pct,
       count(*) FILTER (WHERE vendor IS NULL)                                           AS no_vendor_after_recovery,
       round(100.0 * count(*) FILTER (WHERE vendor IS NULL) / count(*), 1)              AS no_vendor_after_recovery_pct
FROM serve.flaw
GROUP BY year
ORDER BY year;

-- KEV vendor spellings and their KEV flaws, by the rule that matched them (report Table 6), and
-- how many of those flaws have an NVD record in the configured data window.
CREATE TABLE serve.kev_vendor_match AS
SELECT kv.matched_by,
       count(DISTINCT kv.vendor_project) AS spellings,
       count(*)                          AS kev_flaws,
       count(c.cve_id)                   AS kev_flaws_with_nvd_record
FROM integrated.kev_vendors kv
JOIN clean.kev k          USING (vendor_project)
LEFT JOIN clean.nvd_cve c USING (cve_id)
GROUP BY kv.matched_by;

-- How well the integration matched, for the report and the quality log.
CREATE TABLE serve.match_quality AS
SELECT 'KEV vendor spellings matched to an NVD vendor' AS measure,
       count(*) AS total, count(*) FILTER (WHERE matched_by <> 'not matched') AS matched
FROM integrated.kev_vendors
UNION ALL
SELECT 'KEV spellings matched by the same flaws and by the same key that agree',
       count(*) FILTER (WHERE by_same_flaws IS NOT NULL AND by_same_key IS NOT NULL),
       count(*) FILTER (WHERE by_same_flaws = by_same_key)
FROM integrated.kev_vendors
UNION ALL
SELECT 'KEV flaws in the population whose NVD product list names the vendor matched to their spelling',
       count(*), count(*) FILTER (WHERE EXISTS (SELECT FROM clean.nvd_cve_product p
                                                WHERE p.cve_id = k.cve_id AND p.vendor = kv.vendor))
FROM clean.kev k
JOIN integrated.kev_vendors kv USING (vendor_project)
WHERE k.cve_id IN (SELECT cve_id FROM serve.flaw WHERE vendor_source = 'NVD product list')
UNION ALL
SELECT 'flaws with no NVD product list given a recovered product',
       (SELECT count(*) FROM integrated.recovery_targets), count(*)
FROM serve.recovered_products
UNION ALL
SELECT 'of these, flaws with reporter names (recovered by the rules)',
       (SELECT count(*) FROM integrated.recovery_targets WHERE reporter_names IS NOT NULL),
       count(*) FILTER (WHERE recovered_from = 'reporter names, rules')
FROM serve.recovered_products
UNION ALL
SELECT 'of these, flaws with a description only (recovered by the LLM)',
       (SELECT count(*) FROM integrated.recovery_targets WHERE reporter_names IS NULL),
       count(*) FILTER (WHERE recovered_from = 'description, LLM')
FROM serve.recovered_products
UNION ALL
SELECT 'population flaws with an early EPSS score (fallback in the next line)',
       count(*), count(early_epss)
FROM serve.flaw
UNION ALL
SELECT 'early EPSS scores that are the fallback (first score after day 1)',
       count(early_epss), count(*) FILTER (WHERE early_epss_fallback)
FROM serve.flaw;
