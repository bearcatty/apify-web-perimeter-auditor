import assert from 'node:assert/strict';
import { auditWebPerimeters, isBlockedIp } from '../src/perimeter.js';

// 1. SSRF Regression Tests (must be rejected immediately without opening sockets)
const ssrfTargets = [
  'http://169.254.169.254/latest/meta-data/',
  'http://127.0.0.1:1',
  'http://localhost:8080/',
  'http://10.0.0.1/',
  'http://172.16.0.1/',
  'http://192.168.1.1/',
  'http://[::1]/',
  'file:///etc/passwd',
  'ftp://example.com/file',
];

const ssrfStart = Date.now();
const ssrfResults = await auditWebPerimeters(ssrfTargets, { timeoutMs: 5000 });
const ssrfElapsedMs = Date.now() - ssrfStart;

for (let i = 0; i < ssrfTargets.length; i += 1) {
  const res = ssrfResults[i];
  assert.equal(res.reachable, false, `SSRF target must not be reachable: ${ssrfTargets[i]}`);
  assert.equal(res.ssrfBlocked, true, `SSRF target must set ssrfBlocked=true: ${ssrfTargets[i]}`);
  assert.match(String(res.error || ''), /SSRF_BLOCKED/, `Expected SSRF_BLOCKED error for ${ssrfTargets[i]}`);
}
assert.ok(ssrfElapsedMs < 1500, `SSRF rejections should be instant (no sockets), took ${ssrfElapsedMs}ms`);

// Verify IPv4-mapped IPv6 blocking
assert.equal(isBlockedIp('::ffff:127.0.0.1'), true, 'Expected ::ffff:127.0.0.1 blocked');
assert.equal(isBlockedIp('::ffff:169.254.169.254'), true, 'Expected ::ffff:169.254.169.254 blocked');
assert.equal(isBlockedIp('fe80::1'), true, 'Expected fe80::1 blocked');
assert.equal(isBlockedIp('fc00::1'), true, 'Expected fc00::1 blocked');
assert.equal(isBlockedIp('100.64.0.1'), true, 'Expected CGNAT 100.64.0.1 blocked');

// 2. Live Public Website Smoke Test
const results = await auditWebPerimeters(['https://explorablepress.com']);
assert.equal(results.length, 1, 'Expected 1 audited URL');
const site = results[0];
assert.equal(site.reachable, true, `Expected explorablepress.com to be reachable: ${site.error}`);
assert.equal(site.httpsEnforced, true, 'Expected HTTPS enforced');
assert.equal(site.gitExposure.exposed, false, 'Expected /.git/HEAD not exposed');
assert.ok(typeof site.score === 'number' && site.score >= 0 && site.score <= 100, 'Expected valid 0-100 score');
assert.ok(['A', 'B', 'C', 'D', 'F'].includes(site.grade), 'Expected valid A-F grade');
assert.ok(site.robotsTxt && typeof site.robotsTxt.present === 'boolean', 'Expected robotsTxt report');
assert.ok(site.llmsTxt && typeof site.llmsTxt.present === 'boolean', 'Expected llmsTxt report');
assert.ok(site.sitemapXml && typeof site.sitemapXml.present === 'boolean', 'Expected sitemapXml report');

console.log('SMOKE_PASS apify-web-perimeter-auditor:', JSON.stringify({
  ssrfBlockedCount: ssrfResults.length,
  ssrfElapsedMs,
  url: site.finalUrl,
  httpStatus: site.httpStatus,
  score: site.score,
  grade: site.grade,
  subscores: site.subscores,
  gitExposed: site.gitExposure.exposed,
  robotsPresent: site.robotsTxt.present,
  llmsPresent: site.llmsTxt.present,
  sitemapPresent: site.sitemapXml.present,
  findingsCount: site.findings.length,
}, null, 2));
