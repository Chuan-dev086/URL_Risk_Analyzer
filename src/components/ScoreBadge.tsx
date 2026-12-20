import type { RiskLevel } from '../types/url';

interface Props {
  score: number;
  level: RiskLevel;
}

const LABELS: Record<RiskLevel, string> = {
  safe: 'SAFE',
  suspicious: 'SUSPICIOUS',
  'high-risk': 'HIGH RISK',
  invalid: 'INVALID',
};

export function ScoreBadge({ score, level }: Props) {
  const label = level === 'invalid' ? 'Invalid URL' : `Risk score ${score} out of 100, ${LABELS[level]}`;
  return (
    <div className={`score-badge ${level}`} aria-label={label} aria-live="polite">
      <div className="score-number">
        {level === 'invalid' ? '—' : score}
        {level !== 'invalid' && <span className="score-denom">/100</span>}
      </div>
      <div className="score-level">{LABELS[level]}</div>
    </div>
  );
}
