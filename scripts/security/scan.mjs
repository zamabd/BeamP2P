import { spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const target = process.argv[2]
const contexts = new Map([['backend', 'server'], ['frontend', 'client']])
if (!['secrets', 'filesystem', 'config'].includes(target) && !contexts.has(target)) {
  throw new Error('Choose secrets, filesystem, config, backend or frontend')
}
const env = process.env
const scanner = target === 'secrets' ? 'Gitleaks' : 'Trivy'
const findings = []
const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 }
let stage = 'initialization'
let status = 'ERROR'
let error
let database
let advice = 'Review advisories and rebuild with patched dependencies.'
const report = join(env.RUNNER_TEMP || tmpdir(), `security-${target}.json`)

// Never forward raw tool output, even on build or JSON errors.
function run(tool, args, accepted = [0], capture = true) {
  const result = spawnSync(tool, args, {
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', capture ? 'pipe' : 'ignore', 'pipe']
  })
  const log = result.stderr || ''
  if (result.error?.code === 'ENOENT') throw Error(`Missing executable: ${tool}`)
  if (result.error?.code === 'EACCES' || /permission denied|unauthorized|forbidden/i.test(log)) {
    throw Error('Permission denied. Check local access and registry permissions.')
  }
  if (result.error || !accepted.includes(result.status)) {
    if (/failed to (download|fetch).*db|vulnerability db|database error|trivy-db/i.test(log)) {
      throw Error('Database update failed. Check registry access and retry.')
    }
    if (/daemon|docker api|timed out|timeout|no such host|no space left/i.test(log)) {
      throw Error('Infrastructure failure. Check Docker, network, disk and runner limits.')
    }
    throw Error(`${tool} execution failed (exit ${result.status ?? 'unavailable'}). Check version and inputs.`)
  }
  return result
}

function parse(result) {
  try { return JSON.parse(result.stdout) }
  catch { throw Error('Invalid scanner JSON. Check scanner version and output size.') }
}

function secrets() {
  stage = 'Git history'
  if (existsSync('.gitleaks.toml') || existsSync('.gitleaksignore')) {
    throw Error('Review Gitleaks policy changes before enabling local overrides.')
  }
  const { BASE_SHA: base, HEAD_SHA: head } = env
  let range = '--all'
  if (env.GITHUB_EVENT_NAME === 'pull_request' || base || head) {
    for (const sha of [base, head]) {
      if (!/^[a-f0-9]{40}$/.test(sha)) throw Error('Invalid PR commit SHA.')
      run('git', ['cat-file', '-e', sha + '^{commit}'])
    }
    range = base + '..' + head
  }
  if (run('git', ['rev-parse', '--is-shallow-repository']).stdout.trim() !== 'false') {
    throw Error('Fetch full Git history before scanning.')
  }
  advice = 'Revoke and rotate exposed credentials immediately. Review history privately.'
  const scans = [['git', '--log-opts=' + range]]
  // A fresh checkout also covers the merged tree, including merge resolutions.
  if (env.GITHUB_ACTIONS === 'true') scans.push(['dir'])
  for (const args of scans) {
    stage = 'Gitleaks ' + args[0]
    const result = run('gitleaks', [...args, '--redact=100', '--exit-code=10',
      '--ignore-gitleaks-allow', '--report-format=json', '--report-path=-', '.'], [0, 10])
    const matches = parse(result)
    if (!Array.isArray(matches) || (result.status === 10) !== (matches.length > 0)) {
      throw Error('Inconsistent Gitleaks report.')
    }
    for (const match of matches) {
      const rule = /^[a-z0-9-]{1,64}$/.test(match.RuleID) ? match.RuleID : 'restricted'
      findings.push({ kind: 'secret', source: args[0], rule, block: true })
    }
  }
}

function record(kind, item, location) {
  const severity = item.Severity || 'UNKNOWN'
  if (!Object.hasOwn(counts, severity)) throw Error('Unrecognized severity.')
  counts[severity]++
  const urgent = ['HIGH', 'CRITICAL'].includes(severity)
  const vulnerability = kind === 'vulnerability'
  const fixed = Boolean(item.FixedVersion?.trim())
  const id = vulnerability ? item.VulnerabilityID : item.ID
  findings.push({
    kind, location, severity,
    id: /^[A-Za-z0-9.:_-]{1,80}$/.test(id) ? id : 'restricted',
    fixAvailable: vulnerability ? fixed : undefined,
    block: urgent && (!vulnerability || fixed)
  })
}

// Use the same cache and registry order for the preflight and the scan.
// A successful download can still contain an overdue upstream snapshot.
function prepareDatabase() {
  stage = 'Database update'
  const sources = ['--db-repository', 'ghcr.io/aquasecurity/trivy-db:2',
    '--db-repository', 'mirror.gcr.io/aquasec/trivy-db:2']
  run('trivy', ['fs', '--download-db-only', '--no-progress', '--timeout', '8m', '--config=', ...sources])
  return sources
}

function trivy() {
  const image = contexts.has(target)
  const config = target === 'config'
  const args = [image ? 'image' : config ? 'config' : 'fs',
    '--format', 'json', '--exit-code', '0', '--ignorefile=', '--config=', '--timeout', '8m']
  if (config) advice = 'Review each Dockerfile rule. Restrict runtime privileges and verify health checks.'
  if (image) {
    stage = 'Docker build'
    const tag = `beamp2p-${target}:security`
    run('docker', ['build', '--pull', '-t', tag, contexts.get(target)], [0], false)
    args.push('--image-src', 'docker', '--scanners', 'vuln,misconfig',
      '--image-config-scanners', 'misconfig,secret', tag)
    advice = 'Patch runtime packages, review USER and rebuild. Revoke exposed credentials.'
  } else {
    for (const dir of ['.git', 'client/node_modules', 'client/dist', 'client/.vite',
      'client/coverage', 'client/test-results', 'client/playwright-report', 'server/bin', 'server/tmp']) {
      args.push('--skip-dirs', dir)
    }
    if (!config) args.push('--scanners', 'vuln', '--include-dev-deps')
    args.push('.')
  }
  if (!config) args.splice(1, 0, ...prepareDatabase())
  stage = 'Trivy ' + target
  const data = parse(run('trivy', args))
  const rows = data.Results
  if (data.SchemaVersion !== 2 || !rows?.length) throw Error('Missing or unsupported Trivy results.')
  const expected = config ? ['client/Dockerfile', 'server/Dockerfile'] : ['client/package-lock.json', 'server/go.mod']
  const location = row => row.Target.replaceAll('\\', '/').replace(/^\.\//, '')
  if (image ? !rows.some(r => r.Class === 'os-pkgs') :
    !expected.every(file => rows.some(r => location(r) === file))) {
    throw Error('Incomplete scan. Check OS detection, lockfiles or Dockerfile targets.')
  }
  for (const row of rows) {
    const source = !image && expected.includes(location(row)) ? location(row) : target
    for (const issue of row.Vulnerabilities ?? []) record('vulnerability', issue, source)
    for (const issue of row.Misconfigurations ?? []) {
      if (issue.Status === 'FAIL') record('configuration', issue, source)
      else if (issue.Status !== 'PASS') throw Error('Unexpected check status or exception.')
    }
    for (const _ of row.Secrets ?? []) findings.push({ kind: 'secret', source: target, block: true })
  }
  if (!config) {
    stage = 'Database metadata'
    const db = parse(run('trivy', ['version', '--format', 'json'])).VulnerabilityDB
    if (![db?.UpdatedAt, db?.NextUpdate, db?.DownloadedAt].every(value => Number.isFinite(Date.parse(value)))) {
      throw Error('Missing vulnerability database metadata.')
    }
    database = {
      updated: new Date(db.UpdatedAt).toISOString(),
      downloaded: new Date(db.DownloadedAt).toISOString(),
      nextUpdate: new Date(db.NextUpdate).toISOString(),
      overdue: Date.parse(db.NextUpdate) < Date.now()
    }
  }
}

try {
  if (target === 'secrets') secrets()
  else trivy()
  status = findings.some(f => f.block) ? 'BLOCK' : 'PASS'
} catch (cause) {
  error = cause.constructor === Error ? cause.message : 'Unexpected scanner response.'
}
process.exitCode = status === 'PASS' ? 0 : status === 'BLOCK' ? 1 : 2

const blocking = findings.filter(f => f.block).length
const review = findings.filter(f => f.fixAvailable === false && ['HIGH', 'CRITICAL'].includes(f.severity))
const summary = [
  `### ${scanner} / ${target} — ${status}`,
  error ? `${stage}: ${error} Counts may be incomplete.` : 'Scan completed.',
  ...(database ? [`DB: ${database.updated} | Downloaded: ${database.downloaded} | Next update: ${database.nextUpdate}`,
    ...(database.overdue ? ['**DB overdue** — verify upstream publication and rescan when refreshed.'] : [])] : []),
  `Findings: ${findings.length} | Blocking: ${blocking} | Non-blocking: ${findings.length - blocking}`,
  Object.entries(counts).map(([level, n]) => level + ': ' + n).join(' | '),
  `Secrets (unrated): ${findings.filter(f => f.kind === 'secret').length}`,
  `HIGH/CRITICAL without known fix (manual review): ${review.length}`,
  advice
].join('\n\n') + '\n'
console.log(summary)
if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, summary)
writeFileSync(report, JSON.stringify({ scanner, target, status, stage, error, database, counts, blocking,
  findings, manualReview: review.map(f => f.id), advice }, null, 2), { flag: 'w', mode: 0o600 })
