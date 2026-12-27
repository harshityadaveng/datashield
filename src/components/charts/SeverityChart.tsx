import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Shield } from "lucide-react";
import type { SeverityCountPoint } from "../../../electron/types/shared";
import { humanizeLabel } from "../../utils/format";
import { EmptyState } from "../common/EmptyState";

const SEV_COLORS: Record<SeverityCountPoint["severity"], string> = {
  info: "#4169E1",
  low: "#35C98A",
  medium: "#F0B64C",
  high: "#EF5350",
  critical: "#D32F2F",
};

export const SeverityChart: React.FC<{ data: SeverityCountPoint[] }> = ({ data }) => {
  const total = data.reduce((acc, d) => acc + d.count, 0);

  return (
    <div className="ds-card p-5">
      <div className="mb-3 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-white">Severity Distribution</h3>
          <p className="text-[11px] text-ds-muted">Breakdown across stored security events</p>
        </div>
        <span className="font-mono text-xs text-ds-muted">{total} events</span>
      </div>

      {total === 0 ? (
        <EmptyState
          icon={Shield}
          title="No severity counts yet"
          description="Events recorded locally will appear here grouped by info, low, medium, high, and critical."
        />
      ) : (
        <div className="h-[230px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={data.map((d) => ({ ...d, name: humanizeLabel(d.severity) }))}
              margin={{ top: 8, right: 10, left: -18, bottom: 0 }}
            >
              <CartesianGrid stroke="#252D3A" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="name"
                stroke="#929BAA"
                fontSize={10}
                tickLine={false}
                axisLine={false}
              />
              <YAxis
                stroke="#929BAA"
                fontSize={10}
                tickLine={false}
                axisLine={false}
                allowDecimals={false}
              />
              <Tooltip
                cursor={{ fill: "#1C2431", opacity: 0.5 }}
                contentStyle={{
                  backgroundColor: "#141923",
                  border: "1px solid #252D3A",
                  borderRadius: "10px",
                  fontSize: "12px",
                  color: "#FFFFFF",
                }}
              />
              <Bar dataKey="count" name="Events" radius={[6, 6, 0, 0]}>
                {data.map((entry) => (
                  <Cell key={entry.severity} fill={SEV_COLORS[entry.severity]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
};
