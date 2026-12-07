import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { useListScans } from '@/api/generated'
import type { ScanResponse } from '@/api/generated/model'
import { useLocale, useT } from '@/i18n'
import { gradeHistory, type GradePoint } from './grade-history'

/** Line of the score over time; needs a logged-in owner (the history endpoint) and 2+ scans. */
export function GradeHistoryChart({ scan }: { scan: ScanResponse }) {
  const t = useT()
  const locale = useLocale()
  const history = useListScans()
  const points = Array.isArray(history.data) ? gradeHistory(history.data, scan, locale) : []
  if (points.length < 2) return null

  return (
    <section
      aria-labelledby="grade-history-title"
      className="space-y-3 rounded-3xl border bg-card/50 p-6"
    >
      <h2 id="grade-history-title" className="font-medium tracking-tight">
        {t.chart.title(scan.host)}
      </h2>
      <div className="h-48" aria-hidden>
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={points} margin={{ top: 8, right: 12, bottom: 0, left: -20 }}>
            <CartesianGrid vertical={false} stroke="var(--border)" />
            <XAxis
              dataKey="label"
              tickLine={false}
              axisLine={false}
              tick={{ fill: 'var(--muted-foreground)', fontSize: 12 }}
            />
            <YAxis
              domain={[0, 100]}
              ticks={[0, 60, 70, 80, 90, 100]}
              tickLine={false}
              axisLine={false}
              tick={{ fill: 'var(--muted-foreground)', fontSize: 12 }}
            />
            <Tooltip
              cursor={{ stroke: 'var(--muted-foreground)', strokeDasharray: '3 3' }}
              content={({ active, payload }) => {
                const point = payload?.[0]?.payload as GradePoint | undefined
                if (!active || !point) return null
                return (
                  <div className="rounded-xl border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-sm">
                    <p className="font-medium">{t.chart.tooltip(point.grade, point.score)}</p>
                    <p className="text-muted-foreground">{point.when}</p>
                  </div>
                )
              }}
            />
            <Line
              type="monotone"
              dataKey="score"
              stroke="var(--primary)"
              strokeWidth={2}
              dot={{ r: 4, fill: 'var(--primary)', stroke: 'var(--background)', strokeWidth: 2 }}
              activeDot={{ r: 6, stroke: 'var(--background)', strokeWidth: 2 }}
              isAnimationActive={false}
            />
          </LineChart>
        </ResponsiveContainer>
      </div>
      <details>
        <summary className="cursor-pointer text-xs text-muted-foreground">
          {t.chart.asTable}
        </summary>
        <table className="mt-2 w-full text-left text-sm">
          <thead className="text-xs text-muted-foreground">
            <tr>
              <th className="py-1 font-medium">{t.chart.scan}</th>
              <th className="py-1 font-medium">{t.chart.grade}</th>
              <th className="py-1 font-medium">{t.chart.score}</th>
            </tr>
          </thead>
          <tbody>
            {points.map((p) => (
              <tr key={p.id} className="border-t">
                <td className="py-1">{p.when}</td>
                <td className="py-1">{p.grade}</td>
                <td className="py-1">{p.score}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </section>
  )
}
