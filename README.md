# OTel & Prometheus Config View for VS Code

Inspect `otel-collector-config.yaml`, `prometheus.yml`, `alertmanager.yml` and `alerts.yml` observability configurations in VS Code without running OpenTelemetry Collector, Prometheus, `promtool`, or making any network requests. Telemetry configs often hide OTel pipelines missing `memory_limiter` or `batch` processors, exporters with `tls.insecure: true`, aggressive sub-5-second Prometheus scrape intervals, or alert rules without a `for` duration or `severity` label. This extension parses OpenTelemetry, Prometheus and Alertmanager configs statically in plain JavaScript with zero cloud calls.

![OTel & Prometheus Config View showing receiver-processor-exporter pipeline DAG, scrape jobs table, alert rule severity audit, and static findings](images/screenshot.png)

## What it opens

- `otel-collector-config.yaml` and `otel-collector-config.yml` receivers, processors, exporters, extensions and `service.pipelines`.
- `prometheus.yml` and `prometheus.yaml` global intervals, `scrape_configs` jobs, static targets, relabel configs and remote write endpoints.
- `alertmanager.yml` and `alertmanager.yaml` routing trees, receivers and inhibit rules.
- `alerts.yml` and `*.alerts.yml` Prometheus alert and recording rule groups.
- Any matching file via the Command Palette or Explorer context menu (Open in OTel & Prometheus Config View).
- Nothing to install, no collector or Prometheus binary invoked, no cloud or network calls.

## The free part

- Observability summary bar: shows config format (`OTel Collector`, `Prometheus`, `Alertmanager`, or `Prometheus Alerts`), line count, pipeline count, scrape job count, alert rule count, and static findings.
- Pipeline DAG view: maps every OpenTelemetry `receivers -> processors -> exporters` signal pipeline and Alertmanager routing path.
- Scrape jobs and intervals table: lists every Prometheus scrape job with `scrape_interval`, `metrics_path`, scheme, target count and relabel count.
- Alert rule severity and threshold audit: lists alert and recording rules with group, `severity`, `for` duration, and PromQL expression.
- Static findings tab: flags missing `memory_limiter` or `batch` processors, unused OTel components, `insecure: true` TLS, aggressive scrape intervals, missing `for` or `severity` on alerts, and hardcoded tokens.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown pipeline DAG, scrape job interval, alert severity and TLS/secret audit for one observability config or a folder, compare two OTel, Prometheus or Alertmanager configs in Markdown, or export Markdown and CSV pipeline and alert inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 500-line `otel-collector-config.yaml` or `prometheus.yml` in plain text makes it easy to miss an unreferenced exporter, a missing `memory_limiter` processor, or a critical alert firing without a `for` delay. A local visualizer puts pipelines, scrape jobs, alert rules and findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-otel-prometheus-config-viewer/](https://vscode.zovo.one/extensions/zovo-otel-prometheus-config-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
