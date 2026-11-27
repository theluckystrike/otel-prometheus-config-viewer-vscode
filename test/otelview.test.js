'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseObsConfig,
  detectFormat,
  parseDurationSeconds,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/otelview');
const { ObsViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLES = path.join(__dirname, '..', 'samples');

describe('OTel & Prometheus Config View parser', () => {
  it('detects OTel, Prometheus, Alertmanager and Alerts formats', () => {
    assert.equal(detectFormat('receivers:\n  otlp: {}', 'otel-collector-config.yaml'), 'OTel Collector');
    assert.equal(detectFormat('scrape_configs:\n  - job_name: app', 'prometheus.yml'), 'Prometheus');
    assert.equal(detectFormat('route:\n  receiver: default\nreceivers: []', 'alertmanager.yml'), 'Alertmanager');
    assert.equal(detectFormat('groups:\n  - name: slo', 'alerts.yml'), 'Prometheus Alerts');
    assert.equal(parseDurationSeconds('2s'), 2);
    assert.equal(parseDurationSeconds('5m'), 300);
  });

  it('parses sample otel-collector-config.yaml pipelines, components and findings', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'otel-collector-config.yaml'));
    const parsed = parseObsConfig(buf, 'otel-collector-config.yaml');
    assert.equal(parsed.meta.format, 'OTel Collector');
    assert.equal(parsed.stats.pipelineCount, 2);
    assert.ok(parsed.findings.some((f) => f.rule === 'missing-memory-limiter'));
    assert.ok(parsed.findings.some((f) => f.rule === 'unused-processor'));
    assert.ok(parsed.findings.some((f) => f.rule === 'otel-tls-insecure'));
  });

  it('parses sample prometheus.yml scrape jobs and intervals', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'prometheus.yml'));
    const parsed = parseObsConfig(buf, 'prometheus.yml');
    assert.equal(parsed.meta.format, 'Prometheus');
    assert.equal(parsed.stats.scrapeJobCount, 3);
    assert.ok(parsed.findings.some((f) => f.rule === 'aggressive-scrape-interval'));
    assert.ok(parsed.findings.some((f) => f.rule === 'prom-tls-insecure'));
  });

  it('parses sample alerts.yml and alertmanager.yml', () => {
    const alerts = parseObsConfig(fs.readFileSync(path.join(SAMPLES, 'alerts.yml')), 'alerts.yml');
    assert.equal(alerts.meta.format, 'Prometheus Alerts');
    assert.equal(alerts.stats.alertRuleCount, 3);
    assert.ok(alerts.findings.some((f) => f.rule === 'alert-missing-for'));

    const am = parseObsConfig(fs.readFileSync(path.join(SAMPLES, 'alertmanager.yml')), 'alertmanager.yml');
    assert.equal(am.meta.format, 'Alertmanager');
    assert.equal(am.stats.pipelineCount, 1);
  });

  it('supports view model filtering, pagination and detail', () => {
    const parsed = parseObsConfig(fs.readFileSync(path.join(SAMPLES, 'otel-collector-config.yaml')), 'otel-collector-config.yaml');
    const vm = new ObsViewModel(parsed, 'otel-collector-config.yaml', 1024);
    assert.equal(vm.summary().pipelineCount, 2);
    const filtered = vm.setFilter({ text: 'traces', kind: 'pipeline' });
    assert.equal(filtered, 1);
    const rows = vm.rows(0, 10);
    assert.equal(rows[0].name, 'traces');
    const detail = vm.detail(rows[0].index);
    assert.equal(detail.name, 'traces');
  });

  it('generates audit markdown, config diff, and CSV/MD inventories', () => {
    const o = parseObsConfig(fs.readFileSync(path.join(SAMPLES, 'otel-collector-config.yaml')), 'otel-collector-config.yaml');
    const p = parseObsConfig(fs.readFileSync(path.join(SAMPLES, 'prometheus.yml')), 'prometheus.yml');
    const audit = buildAuditMarkdown([{ fileName: 'otel-collector-config.yaml', parsed: o }]);
    assert.ok(audit.includes('# OTel & Prometheus Observability Config Audit'));
    const diff = buildDiffMarkdown('otel-collector-config.yaml', o, 'prometheus.yml', p);
    assert.ok(diff.includes('# Observability Config Diff: otel-collector-config.yaml vs prometheus.yml'));
    const csv = buildInventoryCsv(p);
    assert.ok(csv.startsWith('line,kind,name,role,detail,risk'));
    const md = buildInventoryMarkdown(p, 'prometheus.yml');
    assert.ok(md.includes('# Observability Inventory: prometheus.yml'));
  });

  it('builds strict CSP webview HTML', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'prometheus.yml', nonce: 'xyz789' });
    assert.ok(html.includes("default-src 'none'"));
    assert.ok(csp('vscode-webview://test', 'xyz789').includes("script-src 'nonce-xyz789'"));
  });
});
