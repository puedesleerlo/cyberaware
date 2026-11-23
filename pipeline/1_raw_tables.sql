-- Raw tables: the source values as text, with no keys and no rules,
-- so nothing is changed or lost on the way in. An empty field is stored as NULL.

CREATE SCHEMA IF NOT EXISTS raw;

-- KEV (CISA): one row per CVE with confirmed attacks. Every column of the file.
DROP TABLE IF EXISTS raw.kev;
CREATE TABLE raw.kev (
    cve_id                        text,
    vendor_project                text,
    product                       text,
    vulnerability_name            text,
    date_added                    text,
    short_description             text,
    required_action               text,
    due_date                      text,
    known_ransomware_campaign_use text,
    forensic_triage               text,
    notes                         text,
    cwes                          text
);

-- EPSS (FIRST): each CVE's daily scores from its publication day to 30 days later.
DROP TABLE IF EXISTS raw.epss_scores;
CREATE TABLE raw.epss_scores (
    cve        text,
    epss       text,
    percentile text,
    score_date text    -- from the file name
);

-- NVD (NIST): the nested JSON record of each CVE, flattened into four tables.
DROP TABLE IF EXISTS raw.nvd_cve;
CREATE TABLE raw.nvd_cve (
    cve_id      text,
    published   text,
    vuln_status text,
    description text
);

DROP TABLE IF EXISTS raw.nvd_cvss;
CREATE TABLE raw.nvd_cvss (
    cve_id        text,
    source        text,
    type          text,   -- Primary (NIST) or Secondary (another organization)
    version       text,
    base_score    text,
    base_severity text
);

DROP TABLE IF EXISTS raw.nvd_cpe;
CREATE TABLE raw.nvd_cpe (
    cve_id     text,
    vulnerable text,      -- false means the row names a platform, not the flawed product
    criteria   text       -- cpe:2.3:part:vendor:product:version:...
);

DROP TABLE IF EXISTS raw.nvd_affected;
CREATE TABLE raw.nvd_affected (
    cve_id  text,
    vendor  text,
    product text
);
