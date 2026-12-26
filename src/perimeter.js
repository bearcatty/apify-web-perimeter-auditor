import dns from 'node:dns/promises';
import net from 'node:net';

const DEFAULT_USER_AGENT = 'WebPerimeterAuditor/1.0 (+https://github.com/bearcatty/apify-web-perimeter-auditor)';
const AI_CRAWLERS = ['GPTBot', 'OAI-SearchBot', 'ClaudeBot', 'PerplexityBot', 'Google-Extended', 'CCBot'];
const MAX_REDIRECTS = 5;

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);

function isBlockedIpv4(ip) {
  const parts = ip.split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 Loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 Link-local & Cloud Metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 Benchmark
  if (a >= 224) return true; // 224.0.0.0/4 Multicast & 240.0.0.0/4 Reserved
  return false;
}

function isBlockedIpv6(rawIp) {
  const ip = String(rawIp || '').toLowerCase().split('%')[0];
  if (!ip) return true;

  // Unspecified & loopback
  if (ip === '::' || ip === '::1') return true;
  if (/^(?:0+:){7}0*1?$/.test(ip)) return true;

  // IPv4-mapped IPv6 (dotted quad form: ::ffff:127.0.0.1)
  const v4MappedDotted = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (v4MappedDotted) {
    return isBlockedIpv4(v4MappedDotted[1]);
  }

  // IPv4-mapped IPv6 (hex form: ::ffff:7f00:1 or 0:0:0:0:0:ffff:a9fe:a9fe)
  const v4MappedHex = ip.match(/^(?:::ffff:|(?:0+:){5}ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (v4MappedHex) {
    const hi = parseInt(v4MappedHex[1], 16);
    const lo = parseInt(v4MappedHex[2], 16);
    const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    return isBlockedIpv4(ipv4);
  }

  // Unique Local Addresses (fc00::/7 -> fc00..fdff)
  if (/^f[cd][0-9a-f]{2}:/i.test(ip) || /^f[cd][0-9a-f]{0,2}$/i.test(ip)) return true;

  // Link-Local (fe80::/10 -> fe80..febf)
  if (/^fe[89ab][0-9a-f]:/i.test(ip)) return true;

  // Multicast (ff00::/8)
  if (/^ff[0-9a-f]{2}:/i.test(ip)) return true;

  // Discard / documentation (100::/64, 2001:db8::/32)
  if (/^100::/.test(ip) || /^2001:0?db8:/i.test(ip)) return true;

  return false;
}

export function isBlockedIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) return isBlockedIpv4(ip);
  if (family === 6) return isBlockedIpv6(ip);
  return true;
}

export function normalizeUrl(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;

  // Reject any explicit non-http(s) scheme (e.g. file://, ftp://, javascript:, data:)
  const schemeMatch = s.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  let candidate = s;
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      return null;
    }
    if (!/^https?:\/\//i.test(s)) {
      return null;
    }
  } else {
    // Allow bare domain/host only if it does not look like a malformed scheme
    if (s.startsWith('/') || s.startsWith('\\')) return null;
    candidate = `https://${s}`;
  }

  try {
    const u = new URL(candidate);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (u.username || u.password) return null;
    if (!u.hostname) return null;
    return u.toString();
  } catch {
    return null;
  }
}

export async function assertSafePublicUrl(urlString) {
  let u;
  try {
    u = new URL(urlString);
  } catch {
    throw new Error('SSRF_BLOCKED: Invalid URL');
  }

  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`SSRF_BLOCKED: Disallowed scheme '${u.protocol}'`);
  }
  if (u.username || u.password) {
    throw new Error('SSRF_BLOCKED: Embedded URL credentials are not allowed');
  }

  const hostname = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) {
    throw new Error('SSRF_BLOCKED: Missing hostname');
  }

  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localdomain')
  ) {
    throw new Error(`SSRF_BLOCKED: Blocked internal hostname '${hostname}'`);
  }

  if (net.isIP(hostname) !== 0) {
    if (isBlockedIp(hostname)) {
      throw new Error(`SSRF_BLOCKED: Blocked IP address '${hostname}'`);
    }
    return u.toString();
  }

  let addresses;
  try {
    addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch (err) {
    throw new Error(`DNS_LOOKUP_FAILED: Could not resolve '${hostname}' (${err?.code || err?.message || err})`);
  }

  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new Error(`DNS_LOOKUP_FAILED: No DNS records for '${hostname}'`);
  }

  for (const entry of addresses) {
    if (isBlockedIp(entry.address)) {
      throw new Error(`SSRF_BLOCKED: Hostname '${hostname}' resolved to blocked IP '${entry.address}'`);
    }
  }

  return u.toString();
}

async function passiveFetch(url, { method = 'GET', timeoutMs = 10000, userAgent = DEFAULT_USER_AGENT, maxBytes = 65536 } = {}) {
  let currentUrl = url;
  const startTime = Date.now();

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    try {
      await assertSafePublicUrl(currentUrl);
    } catch (err) {
      return {
        ok: false,
        status: 0,
        finalUrl: currentUrl,
        contentType: '',
        headers: {},
        body: '',
        ssrfBlocked: String(err?.message || '').startsWith('SSRF_BLOCKED'),
        error: err?.message || String(err),
      };
    }

    const elapsed = Date.now() - startTime;
    const remainingMs = Math.max(500, timeoutMs - elapsed);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), remainingMs);

    try {
      const res = await fetch(currentUrl, {
        method,
        redirect: 'manual',
        headers: {
          'User-Agent': userAgent,
          Accept: 'text/html,text/plain,application/xml,*/*;q=0.8',
        },
        signal: controller.signal,
      });

      // Handle redirects manually with SSRF re-validation on every hop
      if ([301, 302, 303, 307, 308].includes(res.status)) {
        const location = res.headers.get('location');
        try {
          if (res.body) await res.body.cancel();
        } catch {
          // ignore
        }
        if (!location) {
          return {
            ok: false,
            status: res.status,
            finalUrl: currentUrl,
            contentType: '',
            headers: {},
            body: '',
            error: `HTTP ${res.status} redirect without Location header`,
          };
        }
        if (hop === MAX_REDIRECTS) {
          return {
            ok: false,
            status: res.status,
            finalUrl: currentUrl,
            contentType: '',
            headers: {},
            body: '',
            error: `Too many redirects (exceeded max ${MAX_REDIRECTS})`,
          };
        }
        currentUrl = new URL(location, currentUrl).toString();
        continue;
      }

      let body = '';
      if (method !== 'HEAD' && res.body) {
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        while (total < maxBytes) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          total += value.byteLength;
        }
        try {
          await reader.cancel();
        } catch {
          // ignore cancel errors
        }
        const merged = new Uint8Array(Math.min(total, maxBytes));
        let offset = 0;
        for (const chunk of chunks) {
          const take = Math.min(chunk.byteLength, merged.byteLength - offset);
          if (take <= 0) break;
          merged.set(chunk.subarray(0, take), offset);
          offset += take;
        }
        body = new TextDecoder('utf-8', { fatal: false }).decode(merged);
      }

      const headers = {};
      for (const [k, v] of res.headers.entries()) {
        headers[k.toLowerCase()] = v;
      }

      return {
        ok: res.ok,
        status: res.status,
        finalUrl: currentUrl,
        contentType: headers['content-type'] || '',
        headers,
        body,
        ssrfBlocked: false,
        error: null,
      };
    } catch (err) {
      return {
        ok: false,
        status: 0,
        finalUrl: currentUrl,
        contentType: '',
        headers: {},
        body: '',
        ssrfBlocked: false,
        error: err?.message || String(err),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    ok: false,
    status: 0,
    finalUrl: currentUrl,
    contentType: '',
    headers: {},
    body: '',
    ssrfBlocked: false,
    error: `Too many redirects (exceeded max ${MAX_REDIRECTS})`,
  };
}

function parseRobotsAiPolicy(robotsText) {
  const lines = String(robotsText || '').split(/\r?\n/);
  const rulesByAgent = new Map();
  const sitemaps = [];
  let currentAgents = [];

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();

    if (key === 'sitemap' && val) {
      sitemaps.push(val);
    } else if (key === 'user-agent') {
      if (currentAgents.length > 0 && rulesByAgent.get(currentAgents[0])?.length > 0) {
        currentAgents = [];
      }
      const agent = val.toLowerCase();
      currentAgents.push(agent);
      if (!rulesByAgent.has(agent)) rulesByAgent.set(agent, []);
    } else if ((key === 'disallow' || key === 'allow') && currentAgents.length > 0) {
      for (const agent of currentAgents) {
        rulesByAgent.get(agent).push({ directive: key, path: val });
      }
    }
  }

  const aiCrawlers = {};
  for (const bot of AI_CRAWLERS) {
    const specific = rulesByAgent.get(bot.toLowerCase());
    const wildcard = rulesByAgent.get('*');
    const rules = specific && specific.length > 0 ? specific : wildcard || [];
    const disallowsRoot = rules.some((r) => r.directive === 'disallow' && r.path === '/');
    const allowsRoot = rules.some((r) => r.directive === 'allow' && (r.path === '/' || r.path === ''));
    if (specific && specific.length > 0) {
      aiCrawlers[bot] = disallowsRoot && !allowsRoot ? 'disallowed' : 'allowed';
    } else if (disallowsRoot && !allowsRoot) {
      aiCrawlers[bot] = 'disallowed_by_wildcard';
    } else {
      aiCrawlers[bot] = 'allowed_default';
    }
  }

  return { sitemaps: [...new Set(sitemaps)], aiCrawlers };
}

async function auditSingleUrl(rawUrl, opts) {
  const normalized = normalizeUrl(rawUrl);
  if (!normalized) {
    return {
      url: rawUrl,
      reachable: false,
      ssrfBlocked: true,
      score: 0,
      grade: 'F',
      error: 'SSRF_BLOCKED: Invalid or disallowed URL scheme (only http:// and https:// are permitted)',
      auditedAt: new Date().toISOString(),
    };
  }

  const mainRes = await passiveFetch(normalized, opts);
  if (mainRes.error || mainRes.status === 0) {
    return {
      url: normalized,
      reachable: false,
      ssrfBlocked: Boolean(mainRes.ssrfBlocked),
      status: 0,
      score: 0,
      grade: 'F',
      error: mainRes.error || 'Connection failed',
      auditedAt: new Date().toISOString(),
    };
  }

  const finalOrigin = new URL(mainRes.finalUrl).origin;
  const [gitRes, robotsRes, llmsRes] = await Promise.all([
    passiveFetch(`${finalOrigin}/.git/HEAD`, { ...opts, maxBytes: 512 }),
    passiveFetch(`${finalOrigin}/robots.txt`, { ...opts, maxBytes: 32768 }),
    passiveFetch(`${finalOrigin}/llms.txt`, { ...opts, maxBytes: 32768 }),
  ]);

  const robotsPresent = robotsRes.status === 200 && !/<html/i.test(robotsRes.body.slice(0, 300));
  const robotsInfo = robotsPresent
    ? parseRobotsAiPolicy(robotsRes.body)
    : { sitemaps: [], aiCrawlers: {} };

  // Validate robots.txt Sitemap URL against SSRF guard before fetching
  let sitemapTarget = `${finalOrigin}/sitemap.xml`;
  if (robotsInfo.sitemaps[0]) {
    const normalizedSitemap = normalizeUrl(robotsInfo.sitemaps[0]);
    if (normalizedSitemap) {
      try {
        await assertSafePublicUrl(normalizedSitemap);
        sitemapTarget = normalizedSitemap;
      } catch {
        // Fallback to same-origin /sitemap.xml if robots.txt Sitemap points to internal/private target
      }
    }
  }

  const sitemapRes = await passiveFetch(sitemapTarget, { ...opts, maxBytes: 16384 });
  const sitemapPresent =
    sitemapRes.status === 200 &&
    (/<urlset|<sitemapindex/i.test(sitemapRes.body) || /xml/i.test(sitemapRes.contentType));

  const llmsPresent =
    llmsRes.status === 200 &&
    llmsRes.body.trim().length > 10 &&
    !/<!doctype html|<html/i.test(llmsRes.body.slice(0, 300));

  const gitHeadExposed = gitRes.status === 200 && /^ref:\s+refs\//i.test(gitRes.body.trim());

  const h = mainRes.headers;
  const hsts = h['strict-transport-security'] || null;
  const csp = h['content-security-policy'] || null;
  const xFrameOptions = h['x-frame-options'] || null;
  const cspHasFrameAncestors = Boolean(csp && /frame-ancestors/i.test(csp));
  const xContentTypeOptions = h['x-content-type-options'] || null;
  const referrerPolicy = h['referrer-policy'] || null;
  const permissionsPolicy = h['permissions-policy'] || null;
  const httpsEnforced = mainRes.finalUrl.startsWith('https://');

  const findings = [];
  let securityHeaderScore = 0;

  if (hsts) securityHeaderScore += 12;
  else findings.push('Missing Strict-Transport-Security (HSTS) header.');

  if (csp) securityHeaderScore += 12;
  else findings.push('Missing Content-Security-Policy (CSP) header.');

  if (xContentTypeOptions && /nosniff/i.test(xContentTypeOptions)) securityHeaderScore += 8;
  else findings.push('Missing X-Content-Type-Options: nosniff header.');

  if (xFrameOptions || cspHasFrameAncestors) securityHeaderScore += 6;
  else findings.push('Missing X-Frame-Options or CSP frame-ancestors clickjacking protection.');

  if (referrerPolicy) securityHeaderScore += 6;
  else findings.push('Missing Referrer-Policy header.');

  if (permissionsPolicy) securityHeaderScore += 6;
  else findings.push('Missing Permissions-Policy header.');

  let perimeterScore = 0;
  if (httpsEnforced) perimeterScore += 10;
  else findings.push('Final URL is not served over HTTPS.');

  if (!gitHeadExposed) {
    perimeterScore += 10;
  } else {
    findings.push('CRITICAL: /.git/HEAD is publicly exposed!');
  }

  let aiDiscoveryScore = 0;
  if (robotsPresent) aiDiscoveryScore += 10;
  else findings.push('Missing robots.txt.');

  if (sitemapPresent) aiDiscoveryScore += 10;
  else findings.push('Missing or invalid sitemap.xml.');

  if (llmsPresent) aiDiscoveryScore += 10;
  else findings.push('Missing llms.txt AI discovery manifest.');

  let totalScore = securityHeaderScore + perimeterScore + aiDiscoveryScore;
  if (gitHeadExposed) {
    totalScore = Math.max(0, Math.min(totalScore - 30, 35));
  }

  let grade = 'F';
  if (!gitHeadExposed) {
    if (totalScore >= 90) grade = 'A';
    else if (totalScore >= 75) grade = 'B';
    else if (totalScore >= 60) grade = 'C';
    else if (totalScore >= 45) grade = 'D';
  }

  return {
    url: normalized,
    finalUrl: mainRes.finalUrl,
    reachable: true,
    httpStatus: mainRes.status,
    httpsEnforced,
    score: totalScore,
    grade,
    subscores: {
      securityHeaders: securityHeaderScore,
      perimeterHygiene: perimeterScore,
      aiCrawlPerimeter: aiDiscoveryScore,
    },
    securityHeaders: {
      strictTransportSecurity: hsts,
      contentSecurityPolicy: csp ? `${csp.slice(0, 240)}${csp.length > 240 ? '...' : ''}` : null,
      xFrameOptions,
      xContentTypeOptions,
      referrerPolicy,
      permissionsPolicy,
      serverHeader: h.server || null,
      xPoweredBy: h['x-powered-by'] || null,
    },
    gitExposure: {
      checkedUrl: `${finalOrigin}/.git/HEAD`,
      httpStatus: gitRes.status,
      exposed: gitHeadExposed,
    },
    robotsTxt: {
      present: robotsPresent,
      httpStatus: robotsRes.status,
      sitemaps: robotsInfo.sitemaps,
      aiCrawlers: robotsInfo.aiCrawlers,
    },
    llmsTxt: {
      present: llmsPresent,
      httpStatus: llmsRes.status,
      bytes: llmsPresent ? llmsRes.body.length : 0,
      firstLine: llmsPresent ? llmsRes.body.split(/\r?\n/).find((l) => l.trim())?.trim() || null : null,
    },
    sitemapXml: {
      present: sitemapPresent,
      checkedUrl: sitemapTarget,
      httpStatus: sitemapRes.status,
    },
    findings,
    auditedAt: new Date().toISOString(),
  };
}

export async function auditWebPerimeters(urls, options = {}) {
  const concurrency = Math.max(1, Math.min(20, options.concurrency ?? 5));
  const timeoutMs = options.timeoutMs ?? 10000;
  const userAgent = options.userAgent || DEFAULT_USER_AGENT;
  const fetchOpts = { timeoutMs, userAgent };

  const results = new Array(urls.length);
  let cursor = 0;

  async function worker() {
    while (cursor < urls.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await auditSingleUrl(urls[idx], fetchOpts);
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, urls.length) }, () => worker()));
  return results;
}
