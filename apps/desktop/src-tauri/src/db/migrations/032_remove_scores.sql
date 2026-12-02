-- Legacy execution events carried a score in their title, severity, and detail.
UPDATE events
SET title = CASE WHEN instr(title, ' · SiteCMD Score ') > 0
                 THEN substr(title, 1, instr(title, ' · SiteCMD Score ') - 1)
                 ELSE title END,
    severity = COALESCE((
        SELECT CASE finding.severity WHEN 'critical' THEN 'critical' ELSE 'warning' END
        FROM scan_findings finding
        JOIN scan_runs run ON run.id = finding.run_id
        WHERE run.execution_id = json_extract(events.detail, '$.execution_id')
          AND finding.verdict IN ('fail', 'warn')
          AND finding.severity IN ('critical', 'high')
        ORDER BY finding.severity
        LIMIT 1
    ), 'info'),
    detail = json_remove(detail, '$.sitecmd_score')
WHERE source = 'internal'
  AND event_type IN ('scan', 'verification')
  AND source_id GLOB 'scan_execution_[0-9]*'
  AND CASE WHEN json_valid(detail) THEN json_type(detail, '$.sitecmd_score') IS NOT NULL END;

ALTER TABLE scan_executions DROP COLUMN score_snapshot_id;
DROP TABLE score_snapshots;

UPDATE scan_runs
SET diagnostics_json = json_remove(diagnostics_json,
    '$.securityScore', '$.performanceScore', '$.seoScore', '$.accessibilityScore',
    '$.complianceScore', '$.configScore', '$.polishScore')
WHERE json_valid(diagnostics_json);

ALTER TABLE scan_runs DROP COLUMN raw_score;
ALTER TABLE scan_runs DROP COLUMN security_score;
ALTER TABLE scan_runs DROP COLUMN performance_score;
ALTER TABLE scan_runs DROP COLUMN seo_score;
ALTER TABLE scan_runs DROP COLUMN accessibility_score;
ALTER TABLE scan_runs DROP COLUMN compliance_score;
ALTER TABLE scan_runs DROP COLUMN config_score;
ALTER TABLE scan_runs DROP COLUMN polish_score;

ALTER TABLE launch_snapshots DROP COLUMN score_percent;
ALTER TABLE regressions DROP COLUMN prev_score;
ALTER TABLE regressions DROP COLUMN score;
