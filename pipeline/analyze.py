"""Step 6: answer the questions from the serving tables.

Run from the project root, after transform.py: uv run python pipeline/analyze.py
(pipeline/manage.py sets CYBERAWARE_REPORT_DIR; by hand the output goes to report/).

Reads only the serve schema. Writes every result table to report/results/ as CSV, so each number
in the report can be traced to a table, and draws the charts of the report and the slides in report/figures/.
"""
import matplotlib
import pandas as pd
import psycopg

from config import report_dir

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

results = report_dir() / "results"
figures = report_dir() / "figures"
results.mkdir(parents=True, exist_ok=True)
figures.mkdir(parents=True, exist_ok=True)

tables = ["q1_capture", "q1_curve", "q1_high_critical", "q2_disagreement", "q2_median", "q3_top_vendors",
          "q3_unknown_vendor", "recovery_accuracy", "match_quality", "kev_vendor_match", "run_config"]
with psycopg.connect() as connection:
    data = {table: pd.read_sql(f"SELECT * FROM serve.{table}", connection) for table in tables}
    data["flaw_summary"] = pd.read_sql(
        "SELECT count(*) AS population, count(*) FILTER (WHERE in_score_comparison) AS compared, "
        "count(*) FILTER (WHERE later_exploited) AS later_exploited, "
        "count(*) FILTER (WHERE later_exploited AND in_score_comparison) AS later_exploited_compared, "
        "count(*) FILTER (WHERE kev_date_added IS NOT NULL) AS in_kev, "
        "count(*) FILTER (WHERE cvss IS NULL) AS no_cvss, count(*) FILTER (WHERE early_epss IS NULL) AS no_early_epss, "
        "count(*) FILTER (WHERE in_score_comparison AND cvss_source = 'Primary') AS compared_nist_score, "
        "count(*) FILTER (WHERE later_exploited AND cvss_source = 'Primary') AS later_exploited_nist_score, "
        "count(*) FILTER (WHERE in_score_comparison AND cvss = 9.8) AS compared_cvss_9_8 "
        "FROM serve.flaw", connection)
    data["recovered_by_source"] = pd.read_sql(
        "SELECT recovered_from, count(*) AS flaws FROM serve.recovered_products GROUP BY recovered_from", connection)
for name, frame in data.items():
    # Sorted by every column, so two runs that give the same table give the same file.
    frame.sort_values(list(frame.columns)).to_csv(results / f"{name}.csv", index=False)
    print(f"\n{name}\n{frame.to_string(index=False)}")

# Read the dates used to build the tables, even if the shell configuration has since changed.
run_config = data["run_config"].iloc[0]
study_period = f"{run_config.study_start_date} to {run_config.study_end_date}"

# Chart style: one surface, neutral text, thin marks, recessive grid. Colors follow the entity:
# early EPSS is blue, CVSS orange, the reporter's CVSS aqua, in every chart.
blue, orange, aqua, ink, ink_2, grid = "#257de0", "#f47230", "#00b894", "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({
    "font.family": ["Helvetica Neue", "Arial", "DejaVu Sans"], "font.size": 9,
    "axes.edgecolor": grid, "axes.labelcolor": ink_2, "axes.titlesize": 10, "axes.titleweight": "bold",
    "axes.titlecolor": ink, "axes.titlelocation": "left", "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": grid, "grid.linewidth": 0.6, "xtick.color": ink_2, "ytick.color": ink_2,
    "legend.frameon": False, "savefig.dpi": 220, "savefig.bbox": "tight",
})

# Figure 2. Q1: share of later-exploited flaws caught at each patching budget.
curve = data["q1_curve"]
policy = data["q1_high_critical"].iloc[0]
fig, ax = plt.subplots(figsize=(6.6, 3.1))
labels_at_5 = []
for score_name, color, style, label in [("CVSS, reporter's score first", aqua, "--", "CVSS, reporter's score first"),
                                        ("CVSS", orange, "-", "CVSS (NIST's score first)"),
                                        ("early EPSS", blue, "-", "Early EPSS")]:
    line = curve[(curve.score_name == score_name) & (curve.budget_pct <= 60)].sort_values("budget_pct")
    ax.plot(line.budget_pct, line.caught_pct, color=color, linewidth=2, linestyle=style, label=label)
    at_5 = line[line.budget_pct == 5].caught_pct.iloc[0]
    ax.plot(5, at_5, "o", color=color, markersize=6, markeredgecolor="white", markeredgewidth=1.5, zorder=3)
    labels_at_5.append((label, at_5, color))
# The values at the 5% budget, listed in the empty corner under the curves.
ax.text(7, 17, "At a 5% budget (dotted line):", fontsize=8, color=ink_2, va="bottom")
for i, (label, value, color) in enumerate(labels_at_5):
    ax.text(7, 12 - 5 * i, f"{value:.1f}%  {label}", fontsize=8, color=color, va="bottom", fontweight="bold")
ax.plot(policy.high_critical_pct, policy.caught_pct, "D", color=ink, markersize=6, zorder=3)
ax.annotate(f"Patch every High and Critical flaw:\n{policy.high_critical_pct:.0f}% of flaws, {policy.caught_pct:.0f}% caught",
            (policy.high_critical_pct, policy.caught_pct), xytext=(50, 50), textcoords="data",
            ha="center", va="center", color=ink, fontsize=8,
            arrowprops=dict(arrowstyle="-", color=ink_2, linewidth=0.8))
ax.axvline(5, color=ink_2, linewidth=0.8, linestyle=":")
ax.set_xlim(0, 60)
ax.set_ylim(0, 100)
ax.set_xlabel("Patching budget: share of each quarter's new flaws patched, highest score first (%)")
ax.set_ylabel("Later-exploited flaws caught (%)")
ax.set_title("Q1. CVSS catches more later-exploited flaws than early EPSS at almost every budget")
ax.legend(loc="lower right", fontsize=8)
fig.savefig(figures / "q1_curve.png")
plt.close(fig)

# Figure 3. Q1 by quarter, at a 5% budget.
quarters = data["q1_capture"][data["q1_capture"].quarter != "all quarters"].reset_index(drop=True)
fig, ax = plt.subplots(figsize=(6.6, 2.8))
positions = range(len(quarters))
ax.bar([p - 0.2 for p in positions], quarters.caught_epss_pct, width=0.38, color=blue, label="Early EPSS")
ax.bar([p + 0.2 for p in positions], quarters.caught_cvss_pct, width=0.38, color=orange, label="CVSS")
for p, row in quarters.iterrows():
    ax.annotate(f"n={int(row.later_exploited)}", (p, 0), xytext=(0, -30), textcoords="offset points",
                ha="center", va="top", fontsize=7, color=ink_2, annotation_clip=False)
ax.set_xticks(list(positions), [q.replace("-", "\n") for q in quarters.quarter], fontsize=7.5)
ax.set_ylim(0, 100)
ax.set_ylabel("Later-exploited flaws caught (%)")
ax.set_xlabel("Quarter of publication (n = later-exploited flaws in the quarter)", labelpad=16)
ax.set_title("Q1 by quarter of publication, patching the top 5% of each quarter's flaws")
ax.legend(loc="upper right", ncol=2)
ax.grid(axis="x", visible=False)
fig.savefig(figures / "q1_quarters.png")
plt.close(fig)

# Figure 4. Q2: share later exploited in each combination of CVSS group and early-EPSS half.
groups = data["q2_disagreement"][data["q2_disagreement"].split == "median of compared flaws"].copy()
groups["label"] = "CVSS " + groups.cvss_group + ",\nearly EPSS " + groups.early_epss_group
groups = groups.sort_values("exploited_pct")
fig, ax = plt.subplots(figsize=(6.6, 2.5))
ax.barh(groups.label, groups.exploited_pct, color=blue, height=0.55)
for y, row in enumerate(groups.itertuples()):
    ax.annotate(f"{row.exploited_pct:.2f}%  ({row.later_exploited:,} of {row.flaws:,} flaws)",
                (row.exploited_pct, y), xytext=(4, 0), textcoords="offset points", va="center", color=ink, fontsize=8)
ax.set_xlim(0, groups.exploited_pct.max() * 1.6)
ax.set_xlabel("Later exploited (% of the group's flaws)")
ax.set_title("Q2. When the scores disagree, the CVSS group predicts exploitation")
ax.grid(axis="y", visible=False)
fig.savefig(figures / "q2_disagreement.png")
plt.close(fig)

# Figure 5. The missing-product step before Q3: accuracy of the rules and the LLM on the 2,000 test flaws.
accuracy = data["recovery_accuracy"].copy()
accuracy["label"] = accuracy.method.str.replace("rules", "Rules") + "\n" + accuracy.input
fig, ax = plt.subplots(figsize=(6.6, 2.8))
positions = range(len(accuracy))
ax.bar([p - 0.2 for p in positions], accuracy.vendor_accuracy_pct, width=0.38, color=blue, label="Vendor right")
ax.bar([p + 0.2 for p in positions], accuracy.product_accuracy_pct, width=0.38, color=orange, label="Vendor and product right")
for p, row in accuracy.iterrows():
    ax.annotate(f"{row.vendor_accuracy_pct:.0f}%", (p - 0.2, row.vendor_accuracy_pct), xytext=(0, 2),
                textcoords="offset points", ha="center", va="bottom", fontsize=8, color=ink)
    ax.annotate(f"{row.product_accuracy_pct:.0f}%", (p + 0.2, row.product_accuracy_pct), xytext=(0, 2),
                textcoords="offset points", ha="center", va="bottom", fontsize=8, color=ink)
ax.set_xticks(list(positions), accuracy.label, fontsize=8)
ax.set_ylim(0, 110)
ax.set_yticks(range(0, 101, 20))
ax.set_ylabel("Test flaws (%)")
ax.set_title("Before Q3: filling missing products. Accuracy on 2,000 test flaws")
ax.legend(loc="upper right", ncol=2)
ax.grid(axis="x", visible=False)
fig.savefig(figures / "recovery_accuracy.png")
plt.close(fig)

# Figure 6. Q3: the ten vendors with the most later-exploited flaws.
vendors = data["q3_top_vendors"].sort_values("rank", ascending=False)  # rank 1 at the top
fig, ax = plt.subplots(figsize=(6.6, 3.0))
ax.barh(vendors.vendor, vendors.later_exploited, color=blue, height=0.6)
for y, row in enumerate(vendors.itertuples()):
    ax.annotate(f"{row.later_exploited}  ({row.exploited_pct:.2f}% of its {row.all_flaws:,} flaws)",
                (row.later_exploited, y), xytext=(4, 0), textcoords="offset points", va="center", fontsize=8, color=ink)
ax.set_xlim(0, vendors.later_exploited.max() * 1.7)
ax.set_xlabel(f"Later-exploited flaws published {study_period}")
ax.set_title("Q3. Ten vendors with the most later-exploited flaws")
ax.grid(axis="y", visible=False)
fig.savefig(figures / "q3_top_vendors.png")
plt.close(fig)

# Figure 7. Q3: flaws with no vendor, by year, before and after the missing products are filled in.
years = data["q3_unknown_vendor"]
fig, ax = plt.subplots(figsize=(6.6, 2.5))
positions = range(len(years))
ax.bar([p - 0.2 for p in positions], years.no_product_list_pct, width=0.38, color=orange, label="No NVD product list")
ax.bar([p + 0.2 for p in positions], years.no_vendor_after_recovery_pct, width=0.38, color=blue, label="No vendor after recovery")
for p, row in years.iterrows():
    ax.annotate(f"{row.no_product_list_pct:.1f}%", (p - 0.2, row.no_product_list_pct), xytext=(0, 2),
                textcoords="offset points", ha="center", va="bottom", fontsize=8, color=ink)
    ax.annotate(f"{row.no_vendor_after_recovery_pct:.1f}%", (p + 0.2, row.no_vendor_after_recovery_pct), xytext=(0, 2),
                textcoords="offset points", ha="center", va="bottom", fontsize=8, color=ink)
ax.set_xticks(list(positions), [f"{row.year}\n{row.flaws:,} flaws" for row in years.itertuples()], fontsize=8)
ax.set_ylim(0, 100)
ax.set_ylabel("Flaws published that year (%)")
ax.set_title("Q3. Flaws with no identified vendor, before and after recovery")
ax.legend(loc="upper left", ncol=2)
ax.grid(axis="x", visible=False)
fig.savefig(figures / "q3_unknown_vendor.png")
plt.close(fig)

# Slide 3. The problem: the share of compared flaws rated High or Critical, against the share later exploited.
fig, ax = plt.subplots(figsize=(6.6, 1.5))
exploited_pct = 100 * policy.later_exploited / policy.flaws
ax.barh(["Later confirmed exploited (KEV)", "Rated High or Critical (CVSS 7.0+)"],
        [exploited_pct, policy.high_critical_pct], color=[orange, blue], height=0.55)
ax.annotate(f"{policy.high_critical_pct:.1f}%  ({int(policy.high_critical):,} flaws)", (policy.high_critical_pct, 1),
            xytext=(4, 0), textcoords="offset points", va="center", fontsize=8, color=ink)
ax.annotate(f"{exploited_pct:.2f}%  ({int(policy.later_exploited):,} flaws)", (exploited_pct, 0),
            xytext=(4, 0), textcoords="offset points", va="center", fontsize=8, color=ink)
ax.set_xlim(0, 100)
ax.set_xlabel(f"Share of the {int(policy.flaws):,} compared flaws (%)")
ax.set_title("Half of new flaws are rated urgent; a fraction of 1% are later exploited")
ax.grid(axis="y", visible=False)
fig.savefig(figures / "problem.png")
plt.close(fig)

print("\nwrote", len(data), "CSV files to", results, "and 7 charts to", figures)
