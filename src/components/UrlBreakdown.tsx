import type { ParsedUrl } from '../types/url';

interface Props {
  parsed: ParsedUrl;
}

export function UrlBreakdown({ parsed }: Props) {
  const rows: { label: string; value: string; mono?: boolean }[] = [
    { label: 'Protocol', value: parsed.protocol, mono: true },
    { label: 'Hostname', value: parsed.hostname, mono: true },
    { label: 'Port', value: parsed.port, mono: true },
    { label: 'Path', value: parsed.pathname, mono: true },
    { label: 'Query params', value: parsed.queryParams, mono: true },
  ];
  if (parsed.username) {
    rows.push({ label: 'Username', value: parsed.username, mono: true });
  }

  return (
    <div className="panel">
      <h2>Parsed URL breakdown</h2>
      <dl className="breakdown-list">
        {rows.map((r) => (
          <div className="breakdown-row" key={r.label}>
            <dt>{r.label}</dt>
            <dd className={r.mono ? 'mono' : ''}>
              {r.label === 'Username' ? (
                <span className="warn-inline">{r.value} (credential present)</span>
              ) : (
                r.value
              )}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
