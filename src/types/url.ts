export type RiskLevel = 'safe' | 'suspicious' | 'high-risk' | 'invalid';

export type Severity = 'low' | 'medium' | 'high';

export interface RuleFinding {
  id: string;
  title: string;
  severity: Severity;
  points: number;
  explanation: string;
}

export interface ParsedUrl {
  protocol: string;
  hostname: string;
  pathname: string;
  queryParams: string;
  port: string;
  username: string;
}

export interface AnalysisResult {
  input: string;
  normalizedUrl: string;
  valid: boolean;
  score: number; // 0-100
  level: RiskLevel;
  parsed: ParsedUrl | null;
  findings: RuleFinding[];
}

export interface HistoryEntry {
  id: string;
  input: string;
  normalizedUrl: string;
  score: number;
  level: RiskLevel;
  checkedAt: string; // ISO
}
