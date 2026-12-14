#!/usr/bin/env python3
"""
Add a new "Overview" tab (first/default tab) to new_dash.py matching the
layout style AJ referenced: 4 icon-chip KPI cards, a dual-line Threat
Activity Trend, a donut-with-legend Attack Types Distribution, a compact
Recent Alerts table, and a Live Model Detection Profile grouped-bar chart.

All values are sourced from real, already-tracked data (STATS / EVENTS) --
no fabricated metrics. See accompanying chat message for which reference-
image elements were substituted with honest equivalents and why.

Pieces delivered alongside this script (must be in the same directory):
  - overview_css.txt   (new CSS rules, appended before </style>)
  - overview_js.txt    (new JS functions, appended before the final
                        setInterval(poll, 1000); poll(); lines)

Safety: backs up new_dash.py with a timestamp before editing. Runs
py_compile after all edits and auto-restores from backup on any failure.
"""
import re
import shutil
import sys
import time
import py_compile

TARGET = "new_dash.py"
CSS_FILE = "overview_css.txt"
JS_FILE = "overview_js.txt"


def must_replace(content, old, new, label):
    count = content.count(old)
    if count != 1:
        print(f"[error] expected exactly 1 occurrence of anchor '{label}', found {count}. Aborting.")
        sys.exit(1)
    return content.replace(old, new, 1)


def main():
    with open(TARGET, "r", encoding="utf-8") as f:
        content = f.read()
    with open(CSS_FILE, "r", encoding="utf-8") as f:
        overview_css = f.read()
    with open(JS_FILE, "r", encoding="utf-8") as f:
        overview_js = f.read()

    backup_path = f"{TARGET}.bak.{int(time.time())}"
    shutil.copy2(TARGET, backup_path)
    print(f"[info] backup written to {backup_path}")

    # 1. CSS: append before the single closing </style> tag.
    content = must_replace(
        content,
        "</style>",
        overview_css + "</style>",
        "closing </style> tag",
    )

    # 2. Nav: insert new "Overview" button before "Alert Queue", make
    #    Overview the active nav item, strip "active" from Alert Queue's.
    old_nav_feed = (
        '      <button class="nav-item active" data-tab="tabFeed" onclick="showTab(\'tabFeed\', this)">\n'
        '        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="6" x2="20" y2="6"></line><line x1="4" y1="12" x2="20" y2="12"></line><line x1="4" y1="18" x2="14" y2="18"></line></svg>\n'
        '        Alert Queue <span class="nav-badge" id="tabCountFeed">0</span>\n'
        '      </button>\n'
    )
    new_nav_block = (
        '      <button class="nav-item active" data-tab="tabOverview" onclick="showTab(\'tabOverview\', this)">\n'
        '        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2.5"></rect><path d="M3 9h18M9 21V9"></path></svg>\n'
        '        Overview\n'
        '      </button>\n'
        '      <button class="nav-item" data-tab="tabFeed" onclick="showTab(\'tabFeed\', this)">\n'
        '        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="6" x2="20" y2="6"></line><line x1="4" y1="12" x2="20" y2="12"></line><line x1="4" y1="18" x2="14" y2="18"></line></svg>\n'
        '        Alert Queue <span class="nav-badge" id="tabCountFeed">0</span>\n'
        '      </button>\n'
    )
    content = must_replace(content, old_nav_feed, new_nav_block, "Alert Queue nav button")

    # 3. Topbar default title text: was hardcoded to "Alert Queue"; Overview
    #    is now the default landing tab, so show its title on first paint.
    old_title = (
        '<div class="topbar-title" id="pageTitle">Alert Queue'
        '<span class="crumb">live detections &middot; Wazuh + ML fusion</span></div>'
    )
    new_title = (
        '<div class="topbar-title" id="pageTitle">Overview'
        '<span class="crumb">real-time summary across detections &amp; models</span></div>'
    )
    content = must_replace(content, old_title, new_title, "topbar default title")

    # 4. Tab panel: insert new Overview panel before the Alert Queue panel,
    #    move "active" class to the new panel.
    old_panel_open = (
        '      <!-- TAB: Alert Queue -->\n'
        '      <div class="tab-panel active" id="tabFeed">'
    )
    overview_panel = '''      <!-- TAB: Overview -->
      <div class="tab-panel active" id="tabOverview">
        <div class="ov-kpi-row">
          <div class="ov-kpi-card">
            <div class="ov-kpi-icon" style="background:#1868c222;color:#1868c2;">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l8 4v6c0 5-3.4 8.4-8 10-4.6-1.6-8-5-8-10V6z"></path></svg>
            </div>
            <div class="ov-kpi-body">
              <div class="label">Total Alerts</div>
              <div class="value" id="ovTotal">0</div>
              <div class="caption" id="ovTotalCap">all rule + ML sources</div>
            </div>
          </div>
          <div class="ov-kpi-card">
            <div class="ov-kpi-icon" style="background:#c42b2f22;color:#c42b2f;">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L1 21h22L12 2z"></path><line x1="12" y1="9" x2="12" y2="14"></line><circle cx="12" cy="17.3" r="0.6" fill="currentColor"></circle></svg>
            </div>
            <div class="ov-kpi-body">
              <div class="label">Threat Alerts</div>
              <div class="value" id="ovThreat">0</div>
              <div class="caption" id="ovThreatCap">critical + high severity</div>
            </div>
          </div>
          <div class="ov-kpi-card">
            <div class="ov-kpi-icon" style="background:#1f936122;color:#1f9361;">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>
            </div>
            <div class="ov-kpi-body">
              <div class="label">Detected Attacks</div>
              <div class="value" id="ovAttacks">0</div>
              <div class="caption" id="ovAttacksCap">distinct attack types</div>
            </div>
          </div>
          <div class="ov-kpi-card">
            <div class="ov-kpi-icon" style="background:#6c40c422;color:#6c40c4;">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"></circle><circle cx="12" cy="12" r="5"></circle><circle cx="12" cy="12" r="1" fill="currentColor"></circle></svg>
            </div>
            <div class="ov-kpi-body">
              <div class="label">ML Detection Rate</div>
              <div class="value" id="ovMlRate">0%</div>
              <div class="caption" id="ovMlRateCap">of alerts sourced from ML</div>
            </div>
          </div>
        </div>

        <div class="ov-grid">
          <div class="panel">
            <h2>Threat Activity Trend <span class="hint">rule-based vs ML-detected, last 10 min</span></h2>
            <canvas id="ovTrend" width="560" height="170"></canvas>
            <div class="ov-trend-legend">
              <span><span class="sw" style="background:#0b8f82"></span>Rule-based</span>
              <span><span class="sw" style="background:#6c40c4"></span>ML-detected</span>
            </div>
          </div>
          <div class="panel">
            <h2>Attack Types Distribution</h2>
            <div class="donut-row">
              <canvas id="donutOverviewAttack" width="110" height="110"></canvas>
              <div class="donut-legend" id="legendOverviewAttack"></div>
            </div>
          </div>
        </div>

        <div class="ov-grid-2">
          <div class="panel">
            <h2>Recent Alerts</h2>
            <table class="ov-mini-table">
              <thead><tr><th>Time</th><th>Source</th><th>Rule</th><th>Description</th><th>Level</th></tr></thead>
              <tbody id="ovRecentAlerts"></tbody>
            </table>
          </div>
          <div class="panel">
            <h2>Live Model Detection Profile <span class="hint">this session, not offline eval</span></h2>
            <canvas id="ovModelProfile" width="400" height="170"></canvas>
            <div class="ov-bar-legend">
              <span><span class="sw" style="background:#1868c2"></span>Detection share</span>
              <span><span class="sw" style="background:#c42b2f"></span>Margin vs threshold (+)</span>
              <span><span class="sw" style="background:#1f9361"></span>Margin vs threshold (-)</span>
            </div>
          </div>
        </div>
      </div>

      <!-- TAB: Alert Queue -->
      <div class="tab-panel" id="tabFeed">'''
    content = must_replace(content, old_panel_open, overview_panel, "Alert Queue panel open")

    # 5. PAGE_TITLES: add tabOverview entry.
    old_titles = '  tabFeed: ["Alert Queue", "live detections &middot; Wazuh + ML fusion"],'
    new_titles = (
        '  tabOverview: ["Overview", "real-time summary across detections &amp; models"],\n'
        '  tabFeed: ["Alert Queue", "live detections &middot; Wazuh + ML fusion"],'
    )
    content = must_replace(content, old_titles, new_titles, "PAGE_TITLES tabFeed entry")

    # 6. showTab(): re-render Overview immediately on click, same pattern as
    #    the other tabs' forced-refresh-on-switch behaviour.
    old_showtab_tail = (
        '    if (tabId === "tabInspect") renderInspectionPanel(events);\n'
        '  }\n'
        '}'
    )
    new_showtab_tail = (
        '    if (tabId === "tabInspect") renderInspectionPanel(events);\n'
        '    if (tabId === "tabOverview") renderOverview(lastPollData);\n'
        '  }\n'
        '}'
    )
    content = must_replace(content, old_showtab_tail, new_showtab_tail, "showTab tail")

    # 7. poll(): call renderOverview every tick, same as the other
    #    unconditional per-poll render calls.
    old_poll_tail = (
        '    drawTimeline(events);\n'
        '    renderModelCards(events);\n'
        '    renderRawLog(events);\n'
        '    renderInspectionPanel(events);\n'
        '  } catch (e) {'
    )
    new_poll_tail = (
        '    drawTimeline(events);\n'
        '    renderModelCards(events);\n'
        '    renderRawLog(events);\n'
        '    renderInspectionPanel(events);\n'
        '    renderOverview(data);\n'
        '  } catch (e) {'
    )
    content = must_replace(content, old_poll_tail, new_poll_tail, "poll() tail")

    # 8. Append the new JS functions right before the final init lines.
    old_init = (
        'setInterval(poll, 1000);\n'
        'poll();\n'
        '</script>'
    )
    new_init = (
        overview_js
        + '\nsetInterval(poll, 1000);\n'
        + 'poll();\n'
        + '</script>'
    )
    content = must_replace(content, old_init, new_init, "final init block")

    with open(TARGET, "w", encoding="utf-8") as f:
        f.write(content)

    print("[ok] all 8 edits applied")

    try:
        py_compile.compile(TARGET, doraise=True)
        print("[ok] py_compile check passed")
    except py_compile.PyCompileError as e:
        print(f"[error] py_compile failed after edit: {e}")
        shutil.copy2(backup_path, TARGET)
        print("[recovered] restored original file from backup")
        sys.exit(1)

    print("[done] Overview tab added successfully. Restart the dashboard to see it.")


if __name__ == "__main__":
    main()
