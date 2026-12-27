"""What each quality measure is, what it should be, and why. The web page, reports and the MCP server all read this list."""

# state: good, warn, bad or unknown. limits: (good up to, warn up to); reversed when more is better.
CATALOG = [
    ("debt", "Maintainability", "Technical debt", "%", (5, 10), False,
     "Estimated time to fix the open maintainability findings, compared with the time it took to write the code (30 minutes a line).",
     "Up to 5% is an A, 10% a B, 20% a C, 50% a D. This is the SQALE method."),
    ("duplication_pct", "Maintainability", "Copied lines", "%", (3, 10), False,
     "Lines in blocks of ten or more that exist somewhere else too. A fix in one copy is easily forgotten in the others.",
     "Keep it under 3%, the common limit for new code."),
    ("complex_share", "Maintainability", "Functions that are hard to follow", "%", (2, 8), False,
     "Functions with a cognitive or cyclomatic complexity over 15.", "McCabe proposed 10 as the limit and accepted 15 with good reason. Most linters use 15."),
    ("avg_cognitive", "Maintainability", "Average cognitive complexity", "", (5, 10), False,
     "How much a reader has to keep in mind per function: nesting and jumps count more than plain steps.", "Under 5 on average, never over 15 in one function."),
    ("import_cycles", "Architecture", "Import circles", "", (0, 3), False,
     "Groups of files that import each other in a circle. None of them can be tested, moved or reused alone.",
     "Zero. Measured for JavaScript, TypeScript, Python, Java, Kotlin, Dart, C and C++."),
    ("large_files", "Architecture", "Files over 1,000 lines", "", (0, 5), False, "Files that usually hold several jobs.", "Zero."),
    ("reliability", "Reliability", "Reliability findings", "", (0, 0), False,
     "Code that can crash, lose errors, leak or deadlock.", "Zero. The worst open one sets the reliability letter."),
    ("weak_tests", "Tests", "Tests that check nothing", "", (0, 5), False, "Tests without an assertion. They pass whatever the code does.", "Zero."),
    ("test_ratio", "Tests", "Test code per line of code", "%", (50, 20), True,
     "Lines in test files compared with lines of source. It shows whether tests exist, not whether they are good.", "At least half as much test code as source is common in well-kept projects."),
    ("coverage", "Tests", "Line coverage", "%", (80, 60), True,
     "Lines that ran during the tests. Your build has to send a report: Gatecube does not run your code.", "80% on new code is the usual gate."),
    ("mutation", "Tests", "Injected bugs the tests caught", "%", (80, 60), True,
     "A mutation tool changes one line at a time and runs the tests. A change nobody notices is a line that is run but not checked. Your build has to send the report.", "80% or more."),
    ("bus_factor", "People and change", "Bus factor", "", (3, 2), True,
     "How many main authors would have to leave before most files have nobody left who wrote a real part of them. Estimated from git.", "Three or more."),
    ("single_author_pct", "People and change", "Files with one author", "%", (40, 70), False, "Files only one person has ever changed.", "Under 40%, lower for critical code."),
    ("churn", "People and change", "Code removed soon after it was written", "%", (40, 70), False,
     "Lines removed in the last 90 days for every 100 added. A rising number can mean rework.", "Watch the trend. There is no agreed limit."),
    ("comment_pct", "Documentation", "Comment lines", "%", (5, 2), True, "Share of comments in the code. Good names matter more than a high number.", "Over 5%."),
]


def values(stats, grades, aspects, extra):
    pct = lambda a, b: round(100 * a / b, 1) if b else None
    return {
        **{k: stats.get(k) for k in ("duplication_pct", "avg_cognitive", "import_cycles", "large_files", "bus_factor", "single_author_pct", "comment_pct")},
        "debt": round(100 * grades["debt_ratio"], 1) if (grades or {}).get("debt_ratio") is not None else None,
        "complex_share": pct(stats.get("complex_functions", 0), stats.get("functions")),
        "reliability": aspects.get("reliability", 0) if stats else None, "weak_tests": aspects.get("tests", 0) if stats else None,
        "test_ratio": pct(stats.get("test_lines", 0), stats.get("source_lines")),
        "churn": pct(stats.get("lines_removed_90d", 0), stats.get("lines_added_90d")),
        **extra}


def judge(stats, grades, aspects, extra):
    found = values(stats or {}, grades, aspects, extra)
    out = []
    for key, group, name, unit, (good, warn), more, meaning, target in CATALOG:
        v = found.get(key)
        if v is None:
            state = "unknown"
        elif more:
            state = "good" if v >= good else "warn" if v >= warn else "bad"
        else:
            state = "good" if v <= good else "warn" if v <= warn else "bad"
        out.append({"key": key, "group": group, "name": name, "unit": unit, "value": v, "state": state, "meaning": meaning, "target": target})
    return out
