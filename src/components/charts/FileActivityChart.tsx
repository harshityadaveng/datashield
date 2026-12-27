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
import { BarChart3 } from "lucide-react";
import type { TimeBucketPoint } from "../../../electron/types/shared";
import { EmptyState } from "../common/EmptyState";

export const FileActivityChart: React.FC<{ data: TimeBucketPoint[] }> = ({ data }) => {
  const total = data.reduce((acc, p) => acc + p.count, 0);

  return (
    <div className="ds-card p-5">
      <div className="mb-3 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-white">File Activity (Last 24 Hours)</h3>
          <p className="text-[11px] text-ds-muted">
            Observed filesystem events vs flagged suspicious changes
          </p>
        </div>
        <span className="font-mono text-xs text-ds-muted">{total} total</span>
      </div>

      {total === 0 ? (
        <EmptyState
          icon={BarChart3}
          title="No file activity in the last 24 hours"
          description="Charts populate strictly from real local SQLite records — zero fabricated series."
        />
      ) : (
        <div className="h-[230px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 8, right: 10, left: -18, bottom: 0 }}>
              <defs>
                <linearGradient id="dsFileFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#4169E1" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#4169E1" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="dsSuspFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#F0B64C" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#F0B64C" stopOpacity={0} />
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
                stroke="#4169E1"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#dsFileFill)"
              />
              <Area
                type="monotone"
                dataKey="suspicious"
                name="Flagged"
                stroke="#F0B64C"
                strokeWidth={1.8}
                fillOpacity={1}
                fill="url(#dsSuspFill)"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
};
