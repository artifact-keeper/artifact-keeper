#!/usr/bin/env node
// Classify the findings of the weekly Scheduled Container Scan (#4799).
//
// `:dev` tracks main, so every finding there is live on main and actionable.
// `:latest` is the frozen last stable release: a finding there that is absent
// from `:dev` was already fixed on main and clears on the next stable publish.
// Right after a release `:dev` can still be older, so its clean scan proves
// nothing until it was built at least as recently as `:latest` (#4799). Such
// findings must never be suppressed in .trivyignore -- that would record an
// exception for a build we no longer produce. OpenSCAP has no :dev scan, so
// its findings stay actionable. The backend's `-scanner` variant (grype and its
// database, #5971) is paired the same way, `:latest-scanner` with `:dev-scanner`.
//
// INPUT (--dir, default '.'): scanned-images.txt (name|ref|version|created),
// backend-trivy.sarif, backend-dev-trivy.sarif, openscap-trivy.sarif,
// backend-scanner-trivy.sarif, backend-dev-scanner-trivy.sarif. A
// missing SARIF file means the scan was skipped or failed: when the dev file
// is missing, or either image's build time is unknown, the classification is
// unknown and every latest finding stays actionable rather than being silently
// dismissed.
//
// OUTPUT (--out, default ./findings.json): JSON with `summaries` (the issue
// body lines), `totalFindings`, `actionableFindings` and `staleFindings`.
//
// Usage: node scripts/ci/trivy-findings.js [--dir DIR] [--out FILE]

'use strict';

const fs = require('fs');
const path = require('path');

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const TARGETS = [
  ['Backend (latest)', 'backend-trivy.sarif'],
  ['Backend (dev)', 'backend-dev-trivy.sarif'],
  ['OpenSCAP', 'openscap-trivy.sarif'],
  ['Backend (latest-scanner)', 'backend-scanner-trivy.sarif'],
  ['Backend (dev-scanner)', 'backend-dev-scanner-trivy.sarif'],
];

function readSarif(dir, file) {
  const full = path.join(dir, file);
  if (!fs.existsSync(full)) return null;
  return JSON.parse(fs.readFileSync(full, 'utf8'));
}

// One trivy-action SARIF report -> counts, locations and one entry per result.
function summarizeSarif(sarif) {
  const run = (sarif && sarif.runs && sarif.runs[0]) || {};
  const results = run.results || [];
  const rules = {};
  for (const rule of (run.tool && run.tool.driver && run.tool.driver.rules) || []) rules[rule.id] = rule;
  const bySeverity = {};
  const locations = {};
  const entries = [];
  for (const result of results) {
    const properties = (rules[result.ruleId] || {}).properties || {};
    const tags = properties.tags || [];
    const severity = SEVERITIES.find((s) => tags.includes(s)) || 'UNKNOWN';
    bySeverity[severity] = (bySeverity[severity] || 0) + 1;
    const location = ((result.locations || [])[0] || {}).physicalLocation || {};
    const uri = (location.artifactLocation || {}).uri || 'unknown';
    locations[uri] = (locations[uri] || 0) + 1;
    entries.push({ ruleId: result.ruleId, severity, location: uri });
  }
  return { count: results.length, bySeverity, locations, entries };
}

function readProvenance(dir) {
  const provenance = {};
  const file = path.join(dir, 'scanned-images.txt');
  if (!fs.existsSync(file)) return provenance;
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    const [name, ref, version, created] = line.split('|');
    provenance[name] = { ref, version, created };
  }
  return provenance;
}

function imageBuiltAt(provenance, name) {
  const image = provenance[name];
  const timestamp = Date.parse((image && image.created) || '');
  return Number.isFinite(timestamp) ? timestamp : null;
}

// A clean `:dev` report only rules out a `:latest` finding when it comes from
// an image that is not older than the release image (#4799).
function devIsAtLeastAsNewAsLatest(provenance, latestName = 'Backend (latest)', devName = 'Backend (dev)') {
  const dev = imageBuiltAt(provenance, devName);
  const latest = imageBuiltAt(provenance, latestName);
  return dev !== null && latest !== null && dev >= latest;
}

function severityText(summary) {
  return Object.entries(summary.bySeverity).map(([s, n]) => `${n} ${s}`).join(', ');
}

function locationText(summary) {
  return Object.entries(summary.locations).map(([l, n]) => `\`${l}\` (${n})`).join(', ');
}

function summaryLine(name, provenance, summary, present) {
  const p = provenance[name];
  const meta = p ? ` — \`${p.ref}\` (version \`${p.version}\`, built ${p.created})` : '';
  if (!present) return `- **${name}**: Scan skipped or failed${meta}`;
  if (summary.count === 0) return `- **${name}**: 0 findings${meta}`;
  return `- **${name}**: ${summary.count} finding(s) — ${severityText(summary)}${meta}\n  - Located in: ${locationText(summary)}`;
}

function isScanIssue(issue) {
  return issue.title.includes('Container scan findings');
}

function staleIssueComment(data) {
  return [
    'Closing this scan issue: all current findings are present only in the frozen `:latest` image',
    'and absent from a `:dev` image built at least as recently, so they are already fixed on `main`',
    `and clear on the next stable publish (#4799). ${data.staleFindings.length} of ${data.totalFindings} finding(s) were classified as stale.`,
  ].join('\n');
}

// A latest finding whose rule id also appears on dev is live on main, one
// that does not is already fixed only when the dev report comes from an image
// built at least as recently.
function classifyPair(latestSarif, devSarif, provenance, latestName, devName) {
  const latest = summarizeSarif(latestSarif);
  const dev = summarizeSarif(devSarif);
  const devRuleIds = new Set(dev.entries.map((e) => e.ruleId));
  const devCanRuleOutLatest = devSarif != null && devIsAtLeastAsNewAsLatest(provenance, latestName, devName);
  const liveLatest = devCanRuleOutLatest ? latest.entries.filter((e) => devRuleIds.has(e.ruleId)) : latest.entries;
  const staleFindings = devCanRuleOutLatest
    ? latest.entries.filter((e) => !devRuleIds.has(e.ruleId)).map((e) => ({ name: latestName, ...e }))
    : [];
  return { latest, dev, liveLatest, staleFindings };
}

// The decision the workflow acts on. `scanner` holds the -scanner variant's
// reports, `{ latest, dev }`, each null when that tag was not scanned.
function classify(latestSarif, devSarif, openscapSarif, provenance = {}, scanner = {}) {
  const plain = classifyPair(latestSarif, devSarif, provenance, 'Backend (latest)', 'Backend (dev)');
  const variant = classifyPair(scanner.latest || null, scanner.dev || null, provenance,
    'Backend (latest-scanner)', 'Backend (dev-scanner)');
  const openscap = summarizeSarif(openscapSarif);
  return {
    totalFindings: plain.latest.count + plain.dev.count + openscap.count + variant.latest.count + variant.dev.count,
    actionableFindings: plain.dev.count + openscap.count + plain.liveLatest.length
      + variant.dev.count + variant.liveLatest.length,
    staleFindings: plain.staleFindings.concat(variant.staleFindings),
    summaries: {
      'Backend (latest)': plain.latest,
      'Backend (dev)': plain.dev,
      OpenSCAP: openscap,
      'Backend (latest-scanner)': variant.latest,
      'Backend (dev-scanner)': variant.dev,
    },
  };
}

// `collect` is what the workflow's github-script calls; `run` is the CLI form
// used by the self-test. Both share the same classification.
function collect(dir) {
  const provenance = readProvenance(dir);
  const reports = Object.fromEntries(TARGETS.map(([name, file]) => [name, readSarif(dir, file)]));
  const result = classify(
    reports['Backend (latest)'],
    reports['Backend (dev)'],
    reports.OpenSCAP,
    provenance,
    { latest: reports['Backend (latest-scanner)'], dev: reports['Backend (dev-scanner)'] },
  );
  return {
    totalFindings: result.totalFindings,
    actionableFindings: result.actionableFindings,
    staleFindings: result.staleFindings,
    summaries: TARGETS.map(([name]) =>
      summaryLine(name, provenance, result.summaries[name], reports[name] !== null)),
  };
}

function run(dir, out) {
  const payload = collect(dir);
  fs.writeFileSync(out, JSON.stringify(payload, null, 2) + '\n');
  return payload;
}

function main() {
  const args = process.argv.slice(2);
  const value = (flag, fallback) => {
    const i = args.indexOf(flag);
    return i === -1 ? fallback : args[i + 1];
  };
  const dir = value('--dir', '.');
  const out = value('--out', path.join(dir, 'findings.json'));
  const payload = run(dir, out);
  console.log(`Total findings: ${payload.totalFindings}`);
  console.log(`Actionable findings: ${payload.actionableFindings}`);
  console.log(`Already fixed on main: ${payload.staleFindings.length}`);
}

if (require.main === module) main();

module.exports = {
  readSarif,
  summarizeSarif,
  readProvenance,
  classify,
  summaryLine,
  isScanIssue,
  staleIssueComment,
  collect,
  run,
  TARGETS,
};
