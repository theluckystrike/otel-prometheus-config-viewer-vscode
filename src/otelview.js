'use strict';
// Offline parser and static auditor for otel-collector-config.yaml, prometheus.yml, alertmanager.yml and alerts.yml.
// Plain JavaScript, zero network or cloud calls, zero binary execution.

function cleanScalar(v) {
  let s = String(v == null ? '' : v).trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1);
  }
  return s;
}

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) {
      return line.slice(0, i);
    }
  }
  return line;
}

function makeFinding(severity, category, rule, line, target, message) {
  return { severity, category, rule, line, target, message };
}

function parseDurationSeconds(s) {
  const m = String(s || '').trim().match(/^(\d+)(ms|s|m|h|d)$/);
  if (!m) return null;
  const n = Number(m[1]);
  const unit = m[2];
  if (unit === 'ms') return n / 1000;
  if (unit === 's') return n;
  if (unit === 'm') return n * 60;
  if (unit === 'h') return n * 3600;
  if (unit === 'd') return n * 86400;
  return null;
}

function detectFormat(text, fileName) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.includes('otel')) return 'OTel Collector';
  if (lower.includes('alertmanager')) return 'Alertmanager';
  if (lower.includes('alert')) return 'Prometheus Alerts';
  if (lower.includes('prometheus')) return 'Prometheus';
  if (/^\s*(receivers|processors|exporters)\s*:/m.test(text) && /^\s*service\s*:/m.test(text)) return 'OTel Collector';
  if (/^\s*scrape_configs\s*:/m.test(text)) return 'Prometheus';
  if (/^\s*route\s*:/m.test(text) && /^\s*receivers\s*:/m.test(text)) return 'Alertmanager';
  if (/^\s*groups\s*:/m.test(text)) return 'Prometheus Alerts';
  return 'OTel Collector';
}

// Indentation-based YAML parser supporting maps, nested lists of maps, and inline arrays.
function parseSimpleYaml(text) {
  const lines = text.split(/\r?\n/);
  const root = {};
  const lineMap = new Map();
  const stack = [{ indent: -1, obj: root, parentObj: null, parentKey: null, path: [] }];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const cleaned = stripInlineComment(lines[idx]);
    if (!cleaned.trim()) continue;
    const indent = cleaned.match(/^(\s*)/)[1].length;
    const content = cleaned.trim();

    while (stack.length > 1 && indent <= stack[stack.length - 1].indent) {
      stack.pop();
    }
    const parent = stack[stack.length - 1];

    if (content.startsWith('- ')) {
      const rest = content.slice(2).trim();
      let arr = null;
      if (Array.isArray(parent.obj)) {
        arr = parent.obj;
      } else if (parent.parentObj && parent.parentKey) {
        if (!Array.isArray(parent.parentObj[parent.parentKey])) {
          parent.parentObj[parent.parentKey] = [];
        }
        arr = parent.parentObj[parent.parentKey];
        parent.obj = arr;
      }
      if (arr) {
        const kv = rest.match(/^([^:]+):\s*(.*)$/);
        if (kv) {
          const item = { __line: idx + 1 };
          const k = cleanScalar(kv[1]);
          const v = kv[2].trim();
          arr.push(item);
          if (!v) {
            const sub = {};
            item[k] = sub;
            stack.push({ indent, obj: item, parentObj: null, parentKey: null, path: [...parent.path, String(arr.length - 1)] });
            stack.push({ indent: indent + 1, obj: sub, parentObj: item, parentKey: k, path: [...parent.path, String(arr.length - 1), k] });
          } else {
            item[k] = parseScalarOrArray(v);
            stack.push({ indent, obj: item, parentObj: null, parentKey: null, path: [...parent.path, String(arr.length - 1)] });
          }
        } else {
          arr.push(parseScalarOrArray(rest));
        }
      }
      continue;
    }

    const m = content.match(/^([^:]+):\s*(.*)$/);
    if (!m) continue;
    const key = cleanScalar(m[1]);
    const valStr = m[2].trim();
    const fullPath = [...parent.path, key].join('.');
    if (!lineMap.has(fullPath)) lineMap.set(fullPath, idx + 1);

    if (!valStr) {
      const child = {};
      parent.obj[key] = child;
      stack.push({ indent, obj: child, parentObj: parent.obj, parentKey: key, path: [...parent.path, key] });
    } else {
      parent.obj[key] = parseScalarOrArray(valStr);
    }
  }
  return { root, lineMap, totalLines: lines.length };
}

function parseScalarOrArray(valStr) {
  if (valStr.startsWith('[') && valStr.endsWith(']')) {
    return valStr.slice(1, -1).split(',').map((x) => cleanScalar(x)).filter(Boolean);
  }
  if (valStr === '{}') return {};
  const val = cleanScalar(valStr);
  if (val === 'true') return true;
  if (val === 'false') return false;
  return val;
}

function containsInsecureTls(obj) {
  if (!obj || typeof obj !== 'object') return false;
  if (obj.insecure === true || obj.insecure === 'true' || obj.insecure_skip_verify === true) return true;
  for (const v of Object.values(obj)) {
    if (v && typeof v === 'object' && containsInsecureTls(v)) return true;
  }
  return false;
}

function containsHardcodedSecret(obj) {
  if (!obj || typeof obj !== 'object') return false;
  for (const [k, v] of Object.entries(obj)) {
    if (/^(bearer_token|password|api_key|authorization|slack_api_url)$/i.test(k) && typeof v === 'string' && v.length > 4 && !v.startsWith('${') && !v.startsWith('$env:')) {
      return `${k}`;
    }
    if (v && typeof v === 'object') {
      const nested = containsHardcodedSecret(v);
      if (nested) return nested;
    }
  }
  return null;
}

function analyzeOtel(root, lineMap, totalLines) {
  const rows = [];
  const pipelines = [];
  const scrapeJobs = [];
  const alertRules = [];
  const findings = [];
  const lineOf = (p) => lineMap.get(p) || 1;

  const receivers = root.receivers || {};
  const processors = root.processors || {};
  const exporters = root.exporters || {};
  const extensions = root.extensions || {};
  const svcPipelines = (root.service && root.service.pipelines) || {};

  const usedRecv = new Set();
  const usedProc = new Set();
  const usedExp = new Set();

  // Pipelines DAG
  for (const [pName, pVal] of Object.entries(svcPipelines)) {
    if (!pVal || typeof pVal !== 'object') continue;
    const pLine = lineOf(`service.pipelines.${pName}`);
    const rList = Array.isArray(pVal.receivers) ? pVal.receivers : [];
    const prList = Array.isArray(pVal.processors) ? pVal.processors : [];
    const eList = Array.isArray(pVal.exporters) ? pVal.exporters : [];
    rList.forEach((x) => usedRecv.add(x));
    prList.forEach((x) => usedProc.add(x));
    eList.forEach((x) => usedExp.add(x));

    const pFindings = [];
    if (!prList.some((p) => String(p).startsWith('memory_limiter'))) {
      const f = makeFinding('warning', 'pipeline', 'missing-memory-limiter', pLine, pName, `Pipeline "${pName}" has no memory_limiter processor to prevent OOM crashes.`);
      findings.push(f); pFindings.push(f);
    }
    if (!prList.some((p) => String(p).startsWith('batch'))) {
      const f = makeFinding('warning', 'pipeline', 'missing-batch-processor', pLine, pName, `Pipeline "${pName}" has no batch processor; exporting unbatched telemetry increases network overhead.`);
      findings.push(f); pFindings.push(f);
    }
    for (const r of rList) {
      if (!receivers[r]) {
        const f = makeFinding('error', 'pipeline', 'undefined-receiver', pLine, pName, `Pipeline "${pName}" references undefined receiver "${r}".`);
        findings.push(f); pFindings.push(f);
      }
    }
    for (const e of eList) {
      if (!exporters[e]) {
        const f = makeFinding('error', 'pipeline', 'undefined-exporter', pLine, pName, `Pipeline "${pName}" references undefined exporter "${e}".`);
        findings.push(f); pFindings.push(f);
      }
    }

    const dag = `[${rList.join(', ') || 'none'}] -> [${prList.join(' -> ') || 'direct'}] -> [${eList.join(', ') || 'none'}]`;
    pipelines.push({
      line: pLine,
      name: pName,
      signal: pName.split('/')[0],
      receivers: rList,
      processors: prList,
      exporters: eList,
      dag,
      risk: pFindings.length ? pFindings[0].rule : 'ok',
    });

    rows.push({
      index: rows.length + 1,
      line: pLine,
      name: pName,
      kind: 'pipeline',
      role: 'pipeline',
      detail: dag,
      badge: 'PIPELINE',
      risk: pFindings.length ? pFindings[0].rule : 'ok',
      errorCount: pFindings.filter((x) => x.severity === 'error').length,
      warningCount: pFindings.filter((x) => x.severity === 'warning').length,
      findings: pFindings,
      raw: JSON.stringify(pVal, null, 2),
      attrs: [
        { key: 'Pipeline', value: pName },
        { key: 'Receivers', value: rList.join(', ') || '(none)' },
        { key: 'Processors', value: prList.join(' -> ') || '(none)' },
        { key: 'Exporters', value: eList.join(', ') || '(none)' },
      ],
    });
  }

  // Components (receivers, processors, exporters, extensions)
  const addComp = (section, kind, badge, map, usedSet) => {
    for (const [cName, cVal] of Object.entries(map)) {
      const cLine = lineOf(`${section}.${cName}`);
      const cFindings = [];
      if (usedSet && !usedSet.has(cName)) {
        const f = makeFinding('warning', 'component', `unused-${kind}`, cLine, cName, `${badge} "${cName}" is declared under ${section} but not referenced in service.pipelines.`);
        findings.push(f); cFindings.push(f);
      }
      if (containsInsecureTls(cVal)) {
        const f = makeFinding('error', 'tls', 'otel-tls-insecure', cLine, cName, `${badge} "${cName}" disables TLS verification (insecure: true).`);
        findings.push(f); cFindings.push(f);
      }
      const secKey = containsHardcodedSecret(cVal);
      if (secKey) {
        const f = makeFinding('error', 'security', 'hardcoded-secret', cLine, cName, `${badge} "${cName}" contains a hardcoded ${secKey} instead of an environment variable.`);
        findings.push(f); cFindings.push(f);
      }
      const endpoint = (cVal && typeof cVal === 'object' && cVal.endpoint) ? String(cVal.endpoint) : JSON.stringify(cVal || {}).slice(0, 72);
      rows.push({
        index: rows.length + 1,
        line: cLine,
        name: cName,
        kind,
        role: section,
        detail: endpoint,
        badge,
        risk: cFindings.length ? cFindings[0].rule : 'ok',
        errorCount: cFindings.filter((x) => x.severity === 'error').length,
        warningCount: cFindings.filter((x) => x.severity === 'warning').length,
        findings: cFindings,
        raw: JSON.stringify(cVal || {}, null, 2),
        attrs: [
          { key: 'Component', value: cName },
          { key: 'Section', value: section },
          { key: 'Used in Pipeline', value: usedSet ? (usedSet.has(cName) ? 'yes' : 'no') : 'extension' },
          { key: 'Config', value: endpoint },
        ],
      });
    }
  };

  addComp('receivers', 'receiver', 'RECEIVER', receivers, usedRecv);
  addComp('processors', 'processor', 'PROCESSOR', processors, usedProc);
  addComp('exporters', 'exporter', 'EXPORTER', exporters, usedExp);
  addComp('extensions', 'extension', 'EXTENSION', extensions, null);

  return buildResult('OTel Collector', totalLines, rows, pipelines, scrapeJobs, alertRules, findings);
}

function analyzePrometheus(root, lineMap, totalLines) {
  const rows = [];
  const pipelines = [];
  const scrapeJobs = [];
  const alertRules = [];
  const findings = [];
  const lineOf = (p) => lineMap.get(p) || 1;

  const globalCfg = root.global || {};
  const defaultInterval = globalCfg.scrape_interval || '15s';
  const defaultEval = globalCfg.evaluation_interval || '15s';

  const jobs = Array.isArray(root.scrape_configs) ? root.scrape_configs : [];
  const seenJobs = new Set();

  for (const j of jobs) {
    if (!j || typeof j !== 'object') continue;
    const jLine = j.__line || lineOf('scrape_configs');
    const name = String(j.job_name || '(unnamed)');
    const interval = String(j.scrape_interval || defaultInterval);
    const metricsPath = String(j.metrics_path || '/metrics');
    const scheme = String(j.scheme || 'http');
    const staticCfgs = Array.isArray(j.static_configs) ? j.static_configs : [];
    const targets = [];
    for (const sc of staticCfgs) {
      if (sc && Array.isArray(sc.targets)) targets.push(...sc.targets);
    }
    const relabelCount = (Array.isArray(j.relabel_configs) ? j.relabel_configs.length : 0) + (Array.isArray(j.metric_relabel_configs) ? j.metric_relabel_configs.length : 0);

    const jFindings = [];
    if (seenJobs.has(name)) {
      const f = makeFinding('error', 'scrape', 'duplicate-job-name', jLine, name, `Duplicate scrape job_name "${name}".`);
      findings.push(f); jFindings.push(f);
    }
    seenJobs.add(name);

    const sec = parseDurationSeconds(interval);
    if (sec !== null && sec < 5) {
      const f = makeFinding('warning', 'scrape', 'aggressive-scrape-interval', jLine, name, `Scrape job "${name}" scrapes every ${interval} (< 5s), which can overload targets.`);
      findings.push(f); jFindings.push(f);
    }
    if (containsInsecureTls(j)) {
      const f = makeFinding('error', 'tls', 'prom-tls-insecure', jLine, name, `Scrape job "${name}" sets tls_config.insecure_skip_verify: true.`);
      findings.push(f); jFindings.push(f);
    }
    const secKey = containsHardcodedSecret(j);
    if (secKey) {
      const f = makeFinding('error', 'security', 'hardcoded-secret', jLine, name, `Scrape job "${name}" contains a hardcoded ${secKey}; use bearer_token_file or credentials_file.`);
      findings.push(f); jFindings.push(f);
    }

    scrapeJobs.push({
      line: jLine,
      job: name,
      interval,
      metricsPath,
      scheme,
      targets: targets.length ? targets.join(', ') : '(service discovery)',
      relabelCount,
      risk: jFindings.length ? jFindings[0].rule : 'ok',
    });

    rows.push({
      index: rows.length + 1,
      line: jLine,
      name,
      kind: 'scrape',
      role: `${interval} · ${scheme}`,
      detail: `${metricsPath} -> ${targets.length ? targets.join(', ') : '(service discovery)'}`,
      badge: 'SCRAPE',
      risk: jFindings.length ? jFindings[0].rule : 'ok',
      errorCount: jFindings.filter((x) => x.severity === 'error').length,
      warningCount: jFindings.filter((x) => x.severity === 'warning').length,
      findings: jFindings,
      raw: JSON.stringify(j, null, 2),
      attrs: [
        { key: 'Job Name', value: name },
        { key: 'Scrape Interval', value: interval },
        { key: 'Evaluation Interval', value: defaultEval },
        { key: 'Metrics Path', value: metricsPath },
        { key: 'Scheme', value: scheme },
        { key: 'Targets', value: targets.join(', ') || '(service discovery)' },
        { key: 'Relabel Rules', value: String(relabelCount) },
      ],
    });
  }

  return buildResult('Prometheus', totalLines, rows, pipelines, scrapeJobs, alertRules, findings);
}

function analyzeAlerts(root, lineMap, totalLines) {
  const rows = [];
  const pipelines = [];
  const scrapeJobs = [];
  const alertRules = [];
  const findings = [];
  const lineOf = (p) => lineMap.get(p) || 1;

  const groups = Array.isArray(root.groups) ? root.groups : [];
  for (const g of groups) {
    if (!g || typeof g !== 'object') continue;
    const gName = String(g.name || '(group)');
    const rules = Array.isArray(g.rules) ? g.rules : [];
    for (const r of rules) {
      if (!r || typeof r !== 'object') continue;
      const rLine = r.__line || lineOf('groups');
      const isAlert = Boolean(r.alert);
      const rName = String(r.alert || r.record || '(rule)');
      const expr = String(r.expr || '(no expr)');
      const forDur = r.for ? String(r.for) : '';
      const severity = (r.labels && r.labels.severity) ? String(r.labels.severity) : '';

      const rFindings = [];
      if (isAlert && !forDur) {
        const f = makeFinding('warning', 'alert', 'alert-missing-for', rLine, rName, `Alert "${rName}" has no "for" duration; transient spikes will fire immediately.`);
        findings.push(f); rFindings.push(f);
      }
      if (isAlert && !severity) {
        const f = makeFinding('warning', 'alert', 'alert-missing-severity', rLine, rName, `Alert "${rName}" has no labels.severity defined.`);
        findings.push(f); rFindings.push(f);
      }
      if (isAlert && (!r.annotations || (!r.annotations.summary && !r.annotations.description))) {
        const f = makeFinding('warning', 'alert', 'alert-missing-annotation', rLine, rName, `Alert "${rName}" has no summary or description annotation.`);
        findings.push(f); rFindings.push(f);
      }

      alertRules.push({
        line: rLine,
        group: gName,
        name: rName,
        type: isAlert ? 'alert' : 'record',
        severity: severity || (isAlert ? '(unset)' : 'record'),
        forDur: forDur || '-',
        expr,
        risk: rFindings.length ? rFindings[0].rule : 'ok',
      });

      rows.push({
        index: rows.length + 1,
        line: rLine,
        name: rName,
        kind: 'alert',
        role: isAlert ? `${severity || 'unset'} · for ${forDur || '0s'}` : 'recording rule',
        detail: expr,
        badge: isAlert ? 'ALERT' : 'RECORD',
        risk: rFindings.length ? rFindings[0].rule : 'ok',
        errorCount: rFindings.filter((x) => x.severity === 'error').length,
        warningCount: rFindings.filter((x) => x.severity === 'warning').length,
        findings: rFindings,
        raw: JSON.stringify(r, null, 2),
        attrs: [
          { key: 'Group', value: gName },
          { key: 'Rule', value: rName },
          { key: 'Type', value: isAlert ? 'Alert' : 'Recording' },
          { key: 'Severity', value: severity || '(unset)' },
          { key: 'For Duration', value: forDur || '(none)' },
          { key: 'Expression', value: expr },
        ],
      });
    }
  }

  return buildResult('Prometheus Alerts', totalLines, rows, pipelines, scrapeJobs, alertRules, findings);
}

function analyzeAlertmanager(root, lineMap, totalLines) {
  const rows = [];
  const pipelines = [];
  const scrapeJobs = [];
  const alertRules = [];
  const findings = [];
  const lineOf = (p) => lineMap.get(p) || 1;

  const receivers = Array.isArray(root.receivers) ? root.receivers : [];
  const recvNames = new Set(receivers.map((r) => r && r.name).filter(Boolean));
  const route = root.route || {};

  if (route.receiver) {
    const rLine = lineOf('route');
    const rFindings = [];
    if (!recvNames.has(route.receiver)) {
      const f = makeFinding('error', 'route', 'unknown-receiver', rLine, route.receiver, `Default route references undefined receiver "${route.receiver}".`);
      findings.push(f); rFindings.push(f);
    }
    const dag = `default -> ${route.receiver} (group_wait=${route.group_wait || '30s'}, repeat=${route.repeat_interval || '4h'})`;
    pipelines.push({
      line: rLine,
      name: 'root-route',
      signal: 'alerts',
      receivers: ['prometheus'],
      processors: Array.isArray(route.group_by) ? route.group_by : ['group_by'],
      exporters: [route.receiver],
      dag,
      risk: rFindings.length ? rFindings[0].rule : 'ok',
    });
    rows.push({
      index: rows.length + 1,
      line: rLine,
      name: 'root-route',
      kind: 'pipeline',
      role: 'default route',
      detail: dag,
      badge: 'ROUTE',
      risk: rFindings.length ? rFindings[0].rule : 'ok',
      errorCount: rFindings.filter((x) => x.severity === 'error').length,
      warningCount: rFindings.filter((x) => x.severity === 'warning').length,
      findings: rFindings,
      raw: JSON.stringify(route, null, 2),
      attrs: [
        { key: 'Receiver', value: String(route.receiver) },
        { key: 'Group By', value: Array.isArray(route.group_by) ? route.group_by.join(', ') : '(default)' },
        { key: 'Group Wait', value: String(route.group_wait || '30s') },
        { key: 'Repeat Interval', value: String(route.repeat_interval || '4h') },
      ],
    });
  }

  for (const r of receivers) {
    if (!r || typeof r !== 'object') continue;
    const rLine = r.__line || lineOf('receivers');
    const rName = String(r.name || '(receiver)');
    const rFindings = [];
    const secKey = containsHardcodedSecret(r);
    if (secKey) {
      const f = makeFinding('error', 'security', 'hardcoded-secret', rLine, rName, `Receiver "${rName}" contains hardcoded ${secKey}.`);
      findings.push(f); rFindings.push(f);
    }
    rows.push({
      index: rows.length + 1,
      line: rLine,
      name: rName,
      kind: 'receiver',
      role: 'alertmanager receiver',
      detail: Object.keys(r).filter((k) => k !== 'name' && k !== '__line').join(', ') || '(no integrations)',
      badge: 'RECEIVER',
      risk: rFindings.length ? rFindings[0].rule : 'ok',
      errorCount: rFindings.filter((x) => x.severity === 'error').length,
      warningCount: rFindings.filter((x) => x.severity === 'warning').length,
      findings: rFindings,
      raw: JSON.stringify(r, null, 2),
      attrs: [
        { key: 'Receiver', value: rName },
        { key: 'Integrations', value: Object.keys(r).filter((k) => k !== 'name' && k !== '__line').join(', ') || '(none)' },
      ],
    });
  }

  return buildResult('Alertmanager', totalLines, rows, pipelines, scrapeJobs, alertRules, findings);
}

function buildResult(format, totalLines, rows, pipelines, scrapeJobs, alertRules, findings) {
  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;
  return {
    meta: { format },
    totalLines,
    rows,
    pipelines,
    scrapeJobs,
    alertRules,
    findings,
    stats: {
      rowCount: rows.length,
      pipelineCount: pipelines.length,
      scrapeJobCount: scrapeJobs.length,
      alertRuleCount: alertRules.length,
      componentCount: rows.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function parseObsConfig(bufOrStr, fileName = 'otel-collector-config.yaml') {
  const text = Buffer.isBuffer(bufOrStr) ? bufOrStr.toString('utf8') : String(bufOrStr || '');
  const format = detectFormat(text, fileName);
  const { root, lineMap, totalLines } = parseSimpleYaml(text);
  if (format === 'Prometheus') return analyzePrometheus(root, lineMap, totalLines);
  if (format === 'Prometheus Alerts') return analyzeAlerts(root, lineMap, totalLines);
  if (format === 'Alertmanager') return analyzeAlertmanager(root, lineMap, totalLines);
  return analyzeOtel(root, lineMap, totalLines);
}

function buildAuditMarkdown(entries) {
  const out = ['# OTel & Prometheus Observability Config Audit', ''];
  for (const { fileName, parsed } of entries) {
    const s = parsed.stats;
    out.push(`## ${fileName} (${parsed.meta.format})`, '');
    out.push(`- Lines: ${parsed.totalLines}`);
    out.push(`- Pipelines: ${s.pipelineCount}`);
    out.push(`- Scrape Jobs: ${s.scrapeJobCount}`);
    out.push(`- Alert Rules: ${s.alertRuleCount}`);
    out.push(`- Findings: ${s.findingErrors} errors, ${s.findingWarnings} warnings`, '');
    if (parsed.findings.length) {
      out.push('### Static Findings', '', '| Severity | Rule | Line | Target | Message |', '| --- | --- | ---: | --- | --- |');
      for (const f of parsed.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
      }
      out.push('');
    }
    if (parsed.rows.length) {
      out.push('### Components & Rules', '', '| Line | Kind | Name | Role | Detail |', '| ---: | --- | --- | --- | --- |');
      for (const r of parsed.rows) {
        out.push(`| ${r.line} | ${r.kind} | \`${r.name}\` | ${r.role} | \`${r.detail}\` |`);
      }
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lMap = new Map(left.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const rMap = new Map(right.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, r] of rMap.entries()) {
    if (!lMap.has(k)) added.push(r);
    else {
      const l = lMap.get(k);
      if (l.role !== r.role || l.detail !== r.detail) changed.push({ left: l, right: r });
    }
  }
  for (const [k, l] of lMap.entries()) {
    if (!rMap.has(k)) removed.push(l);
  }
  const out = [
    `# Observability Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- Baseline: \`${leftName}\` (${left.meta.format}, ${left.stats.componentCount} items, ${left.stats.findingErrors} errors)`,
    `- Target: \`${rightName}\` (${right.meta.format}, ${right.stats.componentCount} items, ${right.stats.findingErrors} errors)`,
    `- Added: ${added.length} | Removed: ${removed.length} | Changed: ${changed.length}`,
    '',
  ];
  if (added.length) {
    out.push('## Added Items', '');
    for (const r of added) out.push(`- [${r.badge}] \`${r.name}\`: ${r.detail}`);
    out.push('');
  }
  if (removed.length) {
    out.push('## Removed Items', '');
    for (const r of removed) out.push(`- [${r.badge}] \`${r.name}\`: ${r.detail}`);
    out.push('');
  }
  if (changed.length) {
    out.push('## Changed Items', '');
    for (const { left: l, right: r } of changed) {
      out.push(`- [${r.badge}] \`${r.name}\`: \`${l.detail}\` -> \`${r.detail}\``);
    }
    out.push('');
  }
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = ['line', 'kind', 'name', 'role', 'detail', 'risk'].join(',');
  const lines = parsed.rows.map((r) => [r.line, r.kind, r.name, r.role, r.detail, r.risk].map(csvCell).join(','));
  return [header, ...lines].join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Observability Inventory: ${fileName}`,
    '',
    `Format: ${parsed.meta.format} | Pipelines: ${parsed.stats.pipelineCount} | Scrape Jobs: ${parsed.stats.scrapeJobCount} | Alert Rules: ${parsed.stats.alertRuleCount}`,
    '',
    '| Line | Kind | Name | Role | Detail | Status |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | ${r.kind} | \`${r.name}\` | ${r.role} | \`${r.detail}\` | ${r.risk} |`);
  }
  return out.join('\n') + '\n';
}

module.exports = {
  parseObsConfig,
  detectFormat,
  parseDurationSeconds,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
