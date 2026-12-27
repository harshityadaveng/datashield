import React from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Network } from "lucide-react";
import type { TimeBucketPoint } from "../../../electron/types/shared";
import { EmptyState } from "../common/EmptyState";

export const NetworkActivityChart: React.FC<{ data: TimeBucketPoint[] }> = ({ data }) => {
  const total = data.reduce((acc, p) => acc + p.count, 0);

  return (
    <div className="ds-card p-5">
      <div className="mb-3 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-white">Network Activity (Last 24 Hours)</h3>
          <p className="text-[11px] text-ds-muted">
            Observed outbound sockets vs flagged destinations
          </p>
        </div>
        <span className="font-mono text-xs text-ds-muted">{total} records</span>
      </div>

      {total === 0 ? (
        <EmptyState
          icon={Network}
          title="No network sockets recorded yet"
          description="Network Guard populates this chart strictly from real OS socket observations stored locally in SQLite."
        />
      ) : (
        <div className="h-[230px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 8, right: 10, left: -18, bottom: 0 }}>
              <defs>
                <linearGradient id="dsNetFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#35C98A" stopOpacity={0.32} />
                  <stop offset="95%" stopColor="#35C98A" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="dsNetSuspFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#EF5350" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#EF5350" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="#252D3A" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="label"
                stroke="#929BAA"
                fontSize={10}
                tickLine={false}
                axisLine={false}
                interval={3}
              />
              <YAxis
                stroke="#929BAA"
                fontSize={10}
                tickLine={false}
                axisLine={false}
                allowDecimals={false}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#141923",
                  border: "1px solid #252D3A",
                  borderRadius: "10px",
                  fontSize: "12px",
                  color: "#FFFFFF",
                }}
              />
              <Area
                type="monotone"
                dataKey="count"
                name="Observed"
                stroke="#35C98A"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#dsNetFill)"
              />
              <Area
                type="monotone"
                dataKey="suspicious"
                name="Flagged"
                stroke="#EF5350"
                strokeWidth={1.8}
                fillOpacity={1}
                fill="url(#dsNetSuspFill)"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
};
