import React from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

export interface PerClassChartRow {
  label: string;
  precision: number;
  recall: number;
  f1: number;
}

export interface EnsembleWeightRow {
  component: string;
  weightPct: number;
}

interface TooltipPayloadItem {
  name?: string;
  value?: number;
  color?: string;
}

function ChartTooltipCard({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: TooltipPayloadItem[];
  label?: string;
}) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="rounded-md border border-line-default bg-surface-elevated px-3 py-2 shadow-md text-xs space-y-1">
      {label && <p className="font-semibold text-ink-primary">{label}</p>}
      {payload.map((entry, idx) => (
        <div key={idx} className="flex items-center justify-between gap-4 text-ink-secondary">
          <span className="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="w-2.5 h-2.5 rounded-sm shrink-0"
              style={{ backgroundColor: entry.color || 'rgb(var(--accent-rgb))' }}
            />
            <span>{entry.name}</span>
          </span>
          <span className="font-mono font-semibold text-ink-primary tabular-nums">
            {typeof entry.value === 'number' ? `${entry.value}%` : 'Unavailable'}
          </span>
        </div>
      ))}
    </div>
  );
}

export function PerClassMetricsChart({ data }: { data: PerClassChartRow[] }) {
  const summaryText = data
    .map((d) => `${d.label}: precision ${d.precision}%, recall ${d.recall}%, F1 ${d.f1}%`)
    .join('; ');

  return (
    <figure className="space-y-2">
      <div
        role="img"
        aria-label={`Per-class test-set precision, recall, and F1 score chart. ${summaryText}`}
        className="w-full h-[260px]"
      >
        <ResponsiveContainer width="100%" height="100%" minWidth={240} minHeight={220}>
          <BarChart data={data} margin={{ top: 8, right: 12, left: -12, bottom: 4 }} barCategoryGap="24%">
            <CartesianGrid vertical={false} strokeDasharray="2 2" stroke="rgb(var(--border-subtle-rgb))" />
            <XAxis
              dataKey="label"
              axisLine={{ stroke: 'rgb(var(--border-default-rgb))' }}
              tickLine={false}
              tick={{ fill: 'rgb(var(--text-secondary-rgb))', fontSize: 12 }}
            />
            <YAxis
              domain={[0, 100]}
              axisLine={false}
              tickLine={false}
              tickFormatter={(v: number) => `${v}%`}
              tick={{ fill: 'rgb(var(--text-secondary-rgb))', fontSize: 12 }}
            />
            <Tooltip content={<ChartTooltipCard />} cursor={{ fill: 'rgb(var(--bg-surface-elevated-rgb) / 0.5)' }} />
            <Legend
              iconType="square"
              iconSize={8}
              wrapperStyle={{
                fontSize: 12,
                color: 'rgb(var(--text-secondary-rgb))',
              }}
            />
            <Bar
              dataKey="precision"
              name="Precision"
              fill="rgb(var(--chart-1-rgb))"
              barSize={24}
              radius={[2, 2, 0, 0]}
              isAnimationActive={false}
            />
            <Bar
              dataKey="recall"
              name="Recall"
              fill="rgb(var(--chart-2-rgb))"
              barSize={24}
              radius={[2, 2, 0, 0]}
              isAnimationActive={false}
            />
            <Bar
              dataKey="f1"
              name="F1 Score"
              fill="rgb(var(--chart-3-rgb))"
              barSize={24}
              radius={[2, 2, 0, 0]}
              isAnimationActive={false}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <figcaption className="text-xs text-ink-muted">
        Colorblind-safe series (Precision, Recall, F1 Score %) paired with the exact metrics table below.
      </figcaption>
    </figure>
  );
}

export function EnsembleWeightsChart({ data }: { data: EnsembleWeightRow[] }) {
  const summaryText = data.map((d) => `${d.component}: ${d.weightPct}%`).join('; ');

  return (
    <figure className="space-y-2">
      <div
        role="img"
        aria-label={`Ensemble decision weights chart. ${summaryText}`}
        className="w-full h-[200px]"
      >
        <ResponsiveContainer width="100%" height="100%" minWidth={240} minHeight={180}>
          <BarChart
            data={data}
            layout="vertical"
            margin={{ top: 8, right: 20, left: 20, bottom: 4 }}
          >
            <CartesianGrid horizontal={false} strokeDasharray="2 2" stroke="rgb(var(--border-subtle-rgb))" />
            <XAxis
              type="number"
              domain={[0, 100]}
              axisLine={{ stroke: 'rgb(var(--border-default-rgb))' }}
              tickLine={false}
              tickFormatter={(v: number) => `${v}%`}
              tick={{ fill: 'rgb(var(--text-secondary-rgb))', fontSize: 12 }}
            />
            <YAxis
              type="category"
              dataKey="component"
              width={130}
              axisLine={false}
              tickLine={false}
              tick={{ fill: 'rgb(var(--text-secondary-rgb))', fontSize: 12 }}
            />
            <Tooltip content={<ChartTooltipCard />} cursor={{ fill: 'rgb(var(--bg-surface-elevated-rgb) / 0.5)' }} />
            <Bar
              dataKey="weightPct"
              name="Weight"
              fill="rgb(var(--chart-1-rgb))"
              barSize={20}
              radius={[0, 2, 2, 0]}
              isAnimationActive={false}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <figcaption className="text-xs text-ink-muted">
        Signal contribution weights used when combining rules, classifier probabilities, and threat memory.
      </figcaption>
    </figure>
  );
}
