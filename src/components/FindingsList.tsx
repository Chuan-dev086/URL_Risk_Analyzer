import type { RuleFinding } from '../types/url';

interface Props {
  findings: RuleFinding[];
}

const SEVERITY_LABEL: Record<RuleFinding['severity'], string> = {
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
};

export function FindingsList({ findings }: Props) {
  if (findings.length === 0) {
    return <p className="muted">No findings.</p>;
  }

  return (
    <ul className="findings-list">
      {findings.map((f) => (
        <li key={f.id} className={`finding severity-${f.severity}`}>
          <div className="finding-top">
            <span className={`sev-pill ${f.severity}`}>{SEVERITY_LABEL[f.severity]}</span>
            <span className="finding-title">{f.title}</span>
            <span className="finding-points">
              {f.points > 0 ? `+${f.points} pts` : '0 pts'}
            </span>
          </div>
          <p className="finding-explanation">{f.explanation}</p>
        </li>
      ))}
    </ul>
  );
}
