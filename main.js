import { Actor } from 'apify';
import tls from 'node:tls';

const norm = (s) => { s = String(s).trim(); if (!s) return null; if (!/^https?:\/\//i.test(s)) s = 'https://' + s; try { return new URL(s); } catch { return null; } };
const tlsInfo = (host) => new Promise((res) => {
  const sock = tls.connect({ host, port: 443, servername: host, timeout: 8000 }, () => {
    const c = sock.getPeerCertificate(); const out = { authorized: sock.authorized, protocol: sock.getProtocol(), validTo: c?.valid_to, issuer: c?.issuer?.O || c?.issuer?.CN };
    sock.end(); res(out);
  });
  sock.on('error', (e) => res({ error: e.message })); sock.on('timeout', () => { sock.destroy(); res({ error: 'timeout' }); });
});
const get = async (url, manual = true) => fetch(url, { redirect: manual ? 'manual' : 'follow', signal: AbortSignal.timeout(12000), headers: { 'user-agent': 'website-security-audit-actor/0.1 (+https://agentmarek.com)' } });

async function audit(u) {
  const host = u.hostname; const issues = []; let score = 0;
  const t = await tlsInfo(host);
  let tlsDaysLeft = null;
  if (t.error) issues.push('TLS connection failed: ' + t.error);
  else {
    tlsDaysLeft = Math.floor((new Date(t.validTo) - Date.now()) / 864e5);
    if (!t.authorized) issues.push('TLS certificate not trusted'); else score += 15;
    if (tlsDaysLeft < 0) issues.push('TLS certificate expired'); else if (tlsDaysLeft < 14) issues.push(`TLS certificate expires in ${tlsDaysLeft} days`);
    if (t.protocol && !/TLSv1\.[23]/.test(t.protocol)) issues.push('Negotiated old TLS protocol ' + t.protocol);
  }
  let httpsRedirect = null;
  try { const r = await get('http://' + host + '/'); const loc = r.headers.get('location') || ''; httpsRedirect = r.status >= 300 && r.status < 400 && /^https:/i.test(loc); } catch {}
  if (httpsRedirect) score += 10; else issues.push('http:// does not redirect to https://');
  let res; try { res = await get(u.href, false); } catch (e) { return { url: u.href, score: 0, grade: 'F', error: 'Fetch failed: ' + e.message, tlsDaysLeft, issues: [...issues, 'Site unreachable over HTTPS'] }; }
  const h = (n) => res.headers.get(n);
  const hsts = h('strict-transport-security');
  if (hsts) { score += 15; const m = +((hsts.match(/max-age=(\d+)/i) || [])[1] || 0); if (m < 15552000) issues.push('HSTS max-age under 6 months'); if (!/includeSubDomains/i.test(hsts)) issues.push('HSTS lacks includeSubDomains'); } else issues.push('No Strict-Transport-Security header');
  const csp = h('content-security-policy');
  if (csp) { score += 20; if (/unsafe-inline|unsafe-eval/.test(csp)) { score -= 5; issues.push("CSP allows 'unsafe-inline'/'unsafe-eval'"); } } else issues.push('No Content-Security-Policy header');
  const xfo = h('x-frame-options'), fa = csp && /frame-ancestors/i.test(csp);
  if (xfo || fa) score += 10; else issues.push('No clickjacking protection (X-Frame-Options or CSP frame-ancestors)');
  if (/nosniff/i.test(h('x-content-type-options') || '')) score += 10; else issues.push('No X-Content-Type-Options: nosniff');
  if (h('referrer-policy')) score += 10; else issues.push('No Referrer-Policy header');
  if (h('permissions-policy')) score += 5; else issues.push('No Permissions-Policy header');
  if (h('cross-origin-opener-policy')) score += 5;
  const srv = h('server') || ''; const xpb = h('x-powered-by');
  if (xpb || /\d+\.\d+/.test(srv)) issues.push('Server discloses software/version: ' + [srv, xpb].filter(Boolean).join(' / ')); else score += 5;
  const cookies = res.headers.getSetCookie?.() || [];
  const badCookies = cookies.filter((c) => !/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c)).map((c) => c.split('=')[0]);
  if (badCookies.length) issues.push('Cookies missing Secure/HttpOnly: ' + badCookies.join(', ')); else if (cookies.length) score += 5; else score += 5;
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : score >= 30 ? 'D' : 'F';
  return { url: u.href, status: res.status, score, grade, httpsRedirect, hsts: hsts || null, csp: !!csp, xFrameOptions: xfo || null, referrerPolicy: h('referrer-policy') || null, permissionsPolicy: !!h('permissions-policy'), server: srv || null, tlsProtocol: t.protocol || null, tlsIssuer: t.issuer || null, tlsDaysLeft, cookiesChecked: cookies.length, issues, checkedAt: new Date().toISOString() };
}

await Actor.init();
const input = (await Actor.getInput()) || {};
const urls = [...new Map((input.urls || []).map(norm).filter(Boolean).map((u) => [u.href, u])).values()].slice(0, 500);
for (const u of urls) { try { await Actor.pushData(await audit(u)); } catch (e) { await Actor.pushData({ url: u.href, error: String(e.message || e) }); } }
await Actor.exit();
