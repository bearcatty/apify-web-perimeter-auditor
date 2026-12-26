import { Actor } from 'apify';
import { auditWebPerimeters } from './perimeter.js';

async function safeCharge(eventName, count = 1) {
  try {
    if (typeof Actor.charge === 'function') {
      await Actor.charge({ eventName, count });
    }
  } catch (err) {
    console.log(`[PPE] Skipping charge (${eventName} x${count}) in local/non-PPE runtime: ${err?.message || err}`);
  }
}

await Actor.init();

try {
  const input = (await Actor.getInput()) || {};
  const urls = Array.isArray(input.urls) && input.urls.length > 0
    ? input.urls.slice(0, 500)
    : ['https://explorablepress.com'];

  const results = await auditWebPerimeters(urls, {
    concurrency: input.concurrency ?? 5,
    timeoutMs: input.timeoutMs ?? 10000,
    userAgent: input.userAgent,
  });

  const chargeableCount = results.filter((r) => r.reachable).length;
  if (chargeableCount > 0) {
    await safeCharge('url_audited', chargeableCount);
  }
  if (results.length > 0) {
    await Actor.pushData(results);
  }

  const summary = {
    audited_count: results.length,
    average_score: results.length
      ? Math.round((results.reduce((acc, r) => acc + (r.score || 0), 0) / results.length) * 10) / 10
      : 0,
    exposed_git_count: results.filter((r) => r.gitExposure?.exposed).length,
    results: results.map((r) => ({
      url: r.url,
      score: r.score,
      grade: r.grade,
      gitExposed: Boolean(r.gitExposure?.exposed),
      llmsTxtPresent: Boolean(r.llmsTxt?.present),
      sitemapPresent: Boolean(r.sitemapXml?.present),
      findingsCount: r.findings?.length ?? 0,
    })),
  };

  await Actor.setValue('OUTPUT', summary);
  console.log(`[Web-Perimeter-Auditor] Audited ${results.length} URLs (avg score: ${summary.average_score}/100).`);
} finally {
  await Actor.exit();
}
