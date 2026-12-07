# Grafana Dashboard – SOC AI-Assisted Alert Monitoring

## Overview

This directory contains the actual Grafana dashboard export used in the SOC AI-Assisted Alert Monitoring and Triage Dashboard project.

The dashboard visualizes security alerts collected by Wazuh and indexed in the Wazuh Indexer (OpenSearch).

## Files

| File | Description |
|---|---|
| `dashboard.json` | Actual Grafana dashboard JSON export |
| `README.md` | Dashboard documentation and setup notes |

## Dashboard Details

- **Platform:** Grafana 13.2.3
- **Data source:** Wazuh Indexer (OpenSearch)
- **Index pattern:** `wazuh-alerts-*`
- **Time field:** `@timestamp`
- **Data source plugin:** Grafana OpenSearch Data Source

## Dashboard Panels

The dashboard contains 13 panels:

1. Total Security Alerts
2. Higher-Severity Alerts (Levels 7–10)
3. Security Alerts Over Time
4. Top 10 Alert Rules
5. Top 10 Alert-Generating Agents
6. Recent Security Events
7. Alert Severity Distribution
8. Failed Login Attempts
9. SSH Brute-Force Attempts
10. Successful Login Activity
11. Alerts by Severity
12. Top Source IPs – Failed Authentication
13. Top 10 Triggered Wazuh Rules

## Authentication Monitoring

The dashboard includes queries for monitoring authentication-related events:

- Failed authentication: `rule.groups:authentication_failed`
- SSH brute-force detection: `rule.id:2502`
- Successful authentication: `rule.groups:authentication_success`
- Source IP investigation: `data.srcip`

These queries help investigate suspicious login activity and identify repeated authentication failures.

## Data Flow

1. Wazuh Agent collects endpoint security events.
2. Wazuh Manager processes events and generates alerts.
3. Wazuh Indexer (OpenSearch) stores indexed alert data.
4. Grafana queries the indexed alerts.
5. Dashboard panels display security monitoring information.

## SOC Investigation Workflow

1. Monitor the total number of alerts and severity distribution.
2. Identify higher-severity alerts for investigation.
3. Review recent security events and triggered Wazuh rules.
4. Investigate failed authentication attempts and suspicious source IPs.
5. Check successful login activity for potentially suspicious access.
6. Correlate related events before deciding whether further investigation is required.

## Security Considerations

- Grafana uses a dedicated read-only OpenSearch account.
- The dashboard connects to the Wazuh Indexer through the configured data source.
- Data source credentials should be stored securely and must not be hardcoded in dashboard queries.
- Internal IP addresses and credentials should be reviewed before publishing dashboard exports.
- Alert counts represent matching alert documents, not necessarily unique security incidents.
- A high alert count does not automatically indicate malicious activity.

## Project Status

**Implemented:**
- Wazuh alert collection and indexing.
- Grafana OpenSearch data source connection.
- 13-panel security monitoring dashboard.
- Authentication-related monitoring queries.
- Dashboard JSON export.

**Planned / Future Improvements:**
- Additional File Integrity Monitoring (FIM) visualizations.
- NetAlertX network inventory integration.
- Additional detection and investigation views.
- Improved alert correlation and analysis history.

## Important Note

`dashboard.json` is an export from the actual Grafana environment. It reflects the panels, queries, and data source configuration used in this lab.

The export may require a compatible Grafana version and a separately configured Wazuh Indexer data source when imported into another environment.
