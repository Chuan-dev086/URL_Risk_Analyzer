import type { AnalysisResult, RuleFinding, RiskLevel, ParsedUrl } from '../types/url';

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'adf.ly', 'bit.do', 'cutt.ly', 'rebrand.ly', 'shorturl.at', 'tiny.cc',
  'rb.gy', 'lnkd.in', 'db.tt', 'qr.ae', 't.ly',
]);

const PHISHING_KEYWORDS = [
  'login', 'log-in', 'signin', 'sign-in', 'verify', 'verification', 'secure',
  'account', 'update', 'bank', 'password', 'passwd', 'credential', 'wallet',
  'confirm', 'suspend', 'unlock', 'billing', 'paypal', 'appleid', 'microsoft',
];

function clamp(n: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, n));
}

function levelForScore(score: number): RiskLevel {
  if (score >= 50) return 'high-risk';
  if (score >= 20) return 'suspicious';
  return 'safe';
}

function isIpHost(hostname: string): boolean {
  // IPv4
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) return true;
  // IPv6 (URL.hostname keeps brackets stripped in some cases? new URL gives "[::1]" without brackets in hostname on some engines;
  // but in browsers hostname is without brackets, host includes brackets. We'll check both forms.)
  if (hostname.startsWith('[') && hostname.endsWith(']')) return true;
  if (/^[0-9a-fA-F:]+$/.test(hostname) && hostname.includes(':')) return true;
  return false;
}

function hasNonAscii(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 127) return true;
  }
  return false;
}

function countSubdomainLabels(hostname: string): number {
  // e.g. a.b.c.example.com -> 5 labels; treat "excessive" as many labels
  if (!hostname) return 0;
  return hostname.split('.').filter(Boolean).length;
}

function parseParams(search: string): string {
  if (!search || search === '?') return '(none)';
  // Show decoded key=value pairs in a compact form
  try {
    const params = new URLSearchParams(search);
    const parts: string[] = [];
    params.forEach((v, k) => {
      parts.push(`${k}=${v}`);
    });
    return parts.length ? parts.join(', ') : '(none)';
  } catch {
    return search.slice(1);
  }
}

function buildParsed(url: URL): ParsedUrl {
  // url.hostname strips brackets for IPv6 in browsers; preserve readable form
  const hostname = url.hostname;
  return {
    protocol: url.protocol,
    hostname: hostname || '(none)',
    pathname: url.pathname || '/',
    queryParams: parseParams(url.search),
    port: url.port || '(default)',
    username: url.username || '',
  };
}

function addFinding(findings: RuleFinding[], f: RuleFinding): void {
  // avoid duplicate rule IDs
  if (!findings.some((x) => x.id === f.id)) findings.push(f);
}

function extractMarkdownLink(s: string): string {
  // [text](url) -> url (common paste format). Keeps it simple/predictable.
  const m = s.match(/^\[[^\]]*\]\(([^)\s]+)\)\s*$/);
  return m ? m[1] : s;
}

export function analyzeUrl(rawInput: string): AnalysisResult {
  const input = extractMarkdownLink(rawInput.trim());
  const findings: RuleFinding[] = [];

  if (!input) {
    return {
      input: rawInput,
      normalizedUrl: '',
      valid: false,
      score: 0,
      level: 'invalid',
      parsed: null,
      findings: [{ id: 'empty', title: 'Empty input', severity: 'low', points: 0, explanation: 'Enter a URL to analyze.' }],
    };
  }

  // Try parsing as-is first.
  let url: URL | null = null;
  let normalizedUrl = input;
  let missingScheme = false;

  try {
    url = new URL(input);
  } catch {
    // Graceful handling: if it looks like a host/path without scheme, try https://
    // but only if it doesn't contain a scheme-like prefix that just failed badly.
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(input)) {
      try {
        url = new URL('https://' + input);
        missingScheme = true;
        normalizedUrl = url.href;
      } catch {
        url = null;
      }
    }
  }

  if (!url) {
    // Could be a dangerous scheme that URL parsed oddly or truly invalid.
    // Check for dangerous schemes manually for clearer reporting.
    const lower = input.toLowerCase();
    const dangerous = ['javascript:', 'data:', 'vbscript:'].find((s) => lower.startsWith(s));
    if (dangerous) {
      addFinding(findings, {
        id: 'dangerous-scheme',
        title: 'Dangerous URL scheme',
        severity: 'high',
        points: 100,
        explanation: `The URL uses the "${dangerous}" scheme, which can execute code or embed active content. This is a common vector for XSS and phishing.`,
      });
      const score = 100;
      return { input, normalizedUrl: input, valid: true, score, level: 'high-risk', parsed: { protocol: dangerous, hostname: '(n/a)', pathname: '(n/a)', queryParams: '(n/a)', port: '(n/a)', username: '' }, findings };
    }
    return {
      input,
      normalizedUrl: input,
      valid: false,
      score: 0,
      level: 'invalid',
      parsed: null,
      findings: [{ id: 'invalid', title: 'Invalid URL', severity: 'low', points: 0, explanation: 'The input could not be parsed as a URL. Check for typos or include a scheme like https://.' }],
    };
  }

  if (!missingScheme) normalizedUrl = url.href;

  const protocol = url.protocol.toLowerCase();
  const hostname = url.hostname.toLowerCase();

  // Rule: dangerous scheme
  if (protocol === 'javascript:' || protocol === 'data:' || protocol === 'vbscript:') {
    addFinding(findings, {
      id: 'dangerous-scheme',
      title: 'Dangerous URL scheme',
      severity: 'high',
      points: 100,
      explanation: `The URL uses the "${protocol}" scheme, which can execute code or embed active content. This is a common vector for XSS and phishing.`,
    });
  }

  // Rule: non-HTTPS (only meaningful for http/https-like navigation)
  if (protocol === 'http:') {
    addFinding(findings, {
      id: 'http',
      title: 'Not using HTTPS',
      severity: 'medium',
      points: 15,
      explanation: 'The URL uses plain HTTP. Data sent over HTTP is not encrypted and can be intercepted or modified in transit.',
    });
  } else if (protocol !== 'https:' && protocol !== 'javascript:' && protocol !== 'data:' && protocol !== 'vbscript:') {
    // other schemes (ftp, file, etc.) are unusual in a web context
    addFinding(findings, {
      id: 'unusual-scheme',
      title: 'Unusual URL scheme',
      severity: 'medium',
      points: 10,
      explanation: `The URL uses the "${protocol}" scheme, which is uncommon for regular web links and may be unexpected.`,
    });
  }

  if (missingScheme) {
    addFinding(findings, {
      id: 'missing-scheme',
      title: 'Missing scheme (assumed https://)',
      severity: 'low',
      points: 5,
      explanation: 'No scheme was provided; https:// was assumed for analysis. Real links should include an explicit scheme.',
    });
  }

  // Rule: raw IP address hostname
  if (hostname && isIpHost(hostname)) {
    addFinding(findings, {
      id: 'ip-host',
      title: 'Host is a raw IP address',
      severity: 'high',
      points: 40,
      explanation: 'The URL points directly to an IP address instead of a domain name. Legitimate sites rarely do this; it is often used to evade blocklists.',
    });
  }

  // Rule: embedded credentials
  if (url.username || url.password) {
    addFinding(findings, {
      id: 'credentials',
      title: 'Embedded credentials in URL',
      severity: 'high',
      points: 45,
      explanation: 'The URL contains a username or password before the hostname (the "user@host" pattern). This is a classic phishing trick to make the real host look like part of the path.',
    });
  }

  // Rule: punycode / non-ASCII / homograph
  const hasPunycode = hostname.split('.').some((label) => label.startsWith('xn--'));
  const hasUnicode = hasNonAscii(hostname) || hasNonAscii(input);
  if (hasPunycode || hasUnicode) {
    addFinding(findings, {
      id: 'punycode',
      title: 'Punycode or non-ASCII characters in host',
      severity: 'high',
      points: 40,
      explanation: 'The hostname contains punycode (xn--) or non-ASCII characters. This can be used for homograph attacks that make a malicious domain look like a trusted one.',
    });
  }

  // Rule: excessive subdomains / suspiciously long URL
  const labels = countSubdomainLabels(hostname);
  const urlLen = input.length;
  if (labels >= 5) {
    addFinding(findings, {
      id: 'many-subdomains',
      title: 'Excessive subdomains',
      severity: 'medium',
      points: 15,
      explanation: `The hostname has ${labels} dot-separated labels. Deeply nested subdomains are often used to bury the real domain and mimic trusted brands.`,
    });
  }
  if (urlLen > 120) {
    const pts = urlLen > 200 ? 15 : 10;
    addFinding(findings, {
      id: 'long-url',
      title: 'Suspiciously long URL',
      severity: urlLen > 200 ? 'medium' : 'low',
      points: pts,
      explanation: `The URL is ${urlLen} characters long. Unusually long URLs can hide the real destination or carry obfuscated payloads.`,
    });
  }

  // Rule: known URL shortener
  const bareHost = hostname.replace(/^www\./, '');
  if (SHORTENERS.has(bareHost)) {
    addFinding(findings, {
      id: 'shortener',
      title: 'Known URL shortener',
      severity: 'medium',
      points: 20,
      explanation: `The link uses "${bareHost}", a URL shortener. Shorteners hide the real destination, which can be abused to mask malicious links.`,
    });
  }

  // Rule: phishing keywords in path/query/subdomain
  const haystack = [hostname, url.pathname, url.search].join(' ').toLowerCase();
  const matched = PHISHING_KEYWORDS.filter((kw) => haystack.includes(kw));
  if (matched.length > 0) {
    const pts = Math.min(30, 10 + (matched.length - 1) * 5);
    addFinding(findings, {
      id: 'phishing-keywords',
      title: 'Phishing-related keywords detected',
      severity: matched.length >= 3 ? 'high' : 'medium',
      points: pts,
      explanation: `Found suspicious keywords (${matched.slice(0, 6).join(', ')}${matched.length > 6 ? ', …' : ''}) in the host/path/query. These often appear in credential-harvesting pages.`,
    });
  }

  // Rule: '@' in the raw input authority area (extra guard; URL parser may normalize it)
  // The credentials rule above covers parsed creds; this catches odd manual cases.
  // (no extra rule needed — covered by url.username/password)

  // If nothing flagged, add a clean note
  if (findings.length === 0) {
    addFinding(findings, {
      id: 'clean',
      title: 'No heuristic rules triggered',
      severity: 'low',
      points: 0,
      explanation: 'No common static red flags were detected. This does NOT guarantee the URL is safe — only that it passed these basic checks.',
    });
  }

  const score = clamp(findings.reduce((sum, f) => sum + f.points, 0), 0, 100);
  const level = levelForScore(score);

  return {
    input,
    normalizedUrl,
    valid: true,
    score,
    level,
    parsed: buildParsed(url),
    findings,
  };
}
