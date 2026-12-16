import React from 'react';
import { motion, useReducedMotion } from 'framer-motion';
import { Brain, Cpu, ShieldAlert, Sparkles, TrendingDown, TrendingUp } from 'lucide-react';
import { useBrainExplain } from '../lib/hooks/useBrain';
import { Card } from './ui/Card';
import { Chip } from './ui/Chip';
import { Skeleton } from './ui/Skeleton';
import { VerdictBadge } from './ui/VerdictBadge';

interface BrainForensicCardProps {
  investigationId: string;
}

/**
 * Advisory Brain v2 classifier explanation panel.
 * Always presented as secondary advisory context separate from authoritative rule findings.
 */
export const BrainForensicCard: React.FC<BrainForensicCardProps> = ({ investigationId }) => {
  const { data: explanation, isLoading, error } = useBrainExplain(investigationId);
  const prefersReducedMotion = useReducedMotion();

  if (isLoading) {
    return (
      <Card>
        <Card.Body className="space-y-4">
          <div className="flex items-center gap-3">
            <Skeleton className="w-8 h-8 rounded-lg" />
            <Skeleton className="h-4 w-52" />
          </div>
          <Skeleton className="h-16 w-full" />
        </Card.Body>
      </Card>
    );
  }

  if (error || !explanation) {
    return null;
  }

  const content = (
    <Card>
      <Card.Header className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="w-9 h-9 rounded-lg bg-accent/15 border border-accent/30 flex items-center justify-center text-accent shrink-0">
            <Brain className="w-4 h-4" aria-hidden="true" />
          </div>
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-semibold text-ink-primary">Advisory Brain Explanation</h3>
              <Chip label="Advisory · Non-authoritative" tone="info" />
            </div>
            <p className="text-xs text-ink-muted">
              ML model distribution, rule signals, and threat memory (deterministic rules control investigation verdicts).
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <div className="text-right">
            <div className="text-xs text-ink-muted">Ensemble score</div>
            <div className="text-lg font-bold font-mono tabular-nums text-ink-primary">
              {Math.round(explanation.risk_score)}
              <span className="text-xs font-normal text-ink-muted">/100</span>
            </div>
          </div>
          <VerdictBadge verdict={explanation.verdict.toLowerCase()} size="md" />
        </div>
      </Card.Header>

      <Card.Body className="space-y-6">
        {explanation.narrative && (
          <div className="p-4 rounded-lg bg-surface-inset border border-line-subtle text-sm text-ink-secondary leading-relaxed flex items-start gap-3">
            <Sparkles className="w-4 h-4 text-accent shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <span className="font-semibold text-ink-primary block mb-0.5 text-xs">Model narrative</span>
              <p className="text-xs text-ink-secondary leading-relaxed">{explanation.narrative}</p>
            </div>
          </div>
        )}

        <div className="grid md:grid-cols-2 gap-6">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-medium text-ink-secondary flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5 text-accent" aria-hidden="true" />
                Model class probabilities
              </span>
              <span className="font-mono text-ink-muted tabular-nums">
                Predicted: {explanation.ml_label} ({(explanation.ml_confidence * 100).toFixed(0)}%)
              </span>
            </div>
            <div className="space-y-2.5 p-3.5 rounded-lg bg-surface-inset border border-line-subtle">
              {Object.entries(explanation.raw_proba || {})
                .sort(([, a], [, b]) => b - a)
                .map(([cls, prob]) => {
                  const upper = cls.toUpperCase();
                  const barColor =
                    upper === 'MALICIOUS'
                      ? 'bg-verdict-malicious-accent'
                      : upper === 'PHISHING'
                      ? 'bg-verdict-phishing-accent'
                      : upper === 'SUSPICIOUS'
                      ? 'bg-verdict-suspicious-accent'
                      : 'bg-verdict-benign-accent';

                  const pct = Math.round(prob * 100);
                  return (
                    <div key={cls} className="space-y-1">
                      <div className="flex justify-between text-xs font-mono">
                        <span className="text-ink-secondary">{cls}</span>
                        <span className="text-ink-primary font-semibold tabular-nums">{pct}%</span>
                      </div>
                      <div className="w-full h-1.5 bg-surface-elevated rounded-full overflow-hidden">
                        <div className={`h-full ${barColor} rounded-full`} style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
            </div>
          </div>

          <div className="space-y-3">
            <span className="text-xs font-medium text-ink-secondary flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-status-warning-fg" aria-hidden="true" />
              Rule signals seen by ensemble
            </span>
            <div className="space-y-2 p-3.5 rounded-lg bg-surface-inset border border-line-subtle max-h-[190px] overflow-y-auto">
              {explanation.top_rules.length === 0 ? (
                <p className="text-xs text-ink-muted">No high-severity rules reported.</p>
              ) : (
                explanation.top_rules.map((rule) => {
                  const sevTone =
                    rule.severity === 'CRITICAL' || rule.severity === 'HIGH'
                      ? 'fail'
                      : rule.severity === 'MEDIUM'
                      ? 'warning'
                      : 'neutral';
                  return (
                    <div
                      key={rule.rule_id}
                      className="flex items-start justify-between gap-2 p-2.5 rounded-md bg-surface-raised border border-line-subtle text-xs"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-accent">{rule.rule_id}</span>
                          <Chip label={rule.severity} tone={sevTone} />
                        </div>
                        <p className="text-ink-secondary text-xs line-clamp-2">{rule.description}</p>
                      </div>
                      <span className="font-mono text-status-warning-fg font-semibold whitespace-nowrap tabular-nums">
                        +{rule.points} pts
                      </span>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>

        {explanation.top_features.length > 0 && (
          <div className="space-y-3 pt-4 border-t border-line-subtle">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-medium text-ink-secondary">Top feature weights</span>
              <span className="text-ink-muted">Classifier feature importance</span>
            </div>
            <div className="grid sm:grid-cols-2 md:grid-cols-3 gap-2.5">
              {explanation.top_features.slice(0, 6).map((feat) => {
                const isRisk = feat.direction === 'increases_risk';
                const isSafe = feat.direction === 'decreases_risk';
                return (
                  <div
                    key={feat.name}
                    className="p-3 rounded-lg bg-surface-inset border border-line-subtle space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="text-ink-primary font-medium truncate" title={feat.description}>
                        {feat.description}
                      </span>
                      {isRisk && (
                        <span className="flex items-center text-verdict-malicious-fg font-mono shrink-0">
                          <TrendingUp className="w-3.5 h-3.5 mr-0.5" aria-hidden="true" />
                          +risk
                        </span>
                      )}
                      {isSafe && (
                        <span className="flex items-center text-verdict-benign-fg font-mono shrink-0">
                          <TrendingDown className="w-3.5 h-3.5 mr-0.5" aria-hidden="true" />
                          -risk
                        </span>
                      )}
                    </div>
                    <div className="flex items-center justify-between text-xs font-mono text-ink-muted tabular-nums">
                      <span>Val: {feat.value}</span>
                      <span>Imp: {(feat.importance * 100).toFixed(1)}%</span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </Card.Body>
    </Card>
  );

  if (prefersReducedMotion) {
    return content;
  }

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.16 }}>
      {content}
    </motion.div>
  );
};
