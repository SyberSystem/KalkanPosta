import { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BarChart3, PieChart as PieChartIcon } from 'lucide-react';
import type {
  DocumentAnalysisRecord,
  GmailScannedMessage,
  NavSection,
  ThreatRecord,
} from '../types';
import {
  buildRiskDistributionData,
  buildScoreBuckets,
  buildThreatCategoryData,
  type AnalyticsSource,
} from '../utils/analytics';

interface OverviewChartsProps {
  messages: GmailScannedMessage[];
  threats: ThreatRecord[];
  docHistory: DocumentAnalysisRecord[];
  onNavigate: (section: NavSection) => void;
}

interface CustomTooltipPayloadItem {
  name?: string;
  value?: number;
  payload?: {
    name?: string;
    category?: string;
    range?: string;
    percentage?: number;
    color?: string;
  };
}

function ChartTooltip({
  active,
  payload,
  unit = 'kayıt',
}: {
  active?: boolean;
  payload?: CustomTooltipPayloadItem[];
  unit?: string;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const entry = payload[0];
  const label =
    entry.payload?.category || entry.payload?.name || entry.payload?.range || entry.name || '';
  const value = entry.value ?? 0;
  const pct = entry.payload?.percentage;

  return (
    <div className="bg-slate-900 text-white px-3 py-2 rounded-lg shadow-lg border border-slate-800 text-xs">
      <p className="font-semibold">{label}</p>
      <p className="font-mono tabular-nums text-slate-200 mt-0.5">
        {value} {unit}
        {typeof pct === 'number' ? ` · %${pct}` : ''}
      </p>
    </div>
  );
}

export function OverviewCharts({
  messages,
  threats,
  docHistory,
  onNavigate,
}: OverviewChartsProps) {
  const [source, setSource] = useState<AnalyticsSource>('all');

  const distribution = useMemo(
    () => buildRiskDistributionData(messages, threats, docHistory, source),
    [messages, threats, docHistory, source]
  );

  const categories = useMemo(
    () => buildThreatCategoryData(messages, threats, docHistory, source),
    [messages, threats, docHistory, source]
  );

  const scoreBuckets = useMemo(
    () => buildScoreBuckets(messages, threats, docHistory, source),
    [messages, threats, docHistory, source]
  );

  const activeSlices = distribution.items.filter((i) => i.count > 0);

  return (
    <section className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-900">
            Tehdit Türleri ve Risk Dağılımı
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Gerçek tarama sonuçları ve kayıtlı belge analizlerine göre canlı istatistikler.
          </p>
        </div>

        <div
          className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start sm:self-auto"
          role="tablist"
          aria-label="Grafik veri kaynağı"
        >
          {(
            [
              { id: 'all', label: 'Tümü' },
              { id: 'gmail', label: 'Gmail' },
              { id: 'documents', label: 'Belgeler' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={source === tab.id}
              onClick={() => setSource(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                source === tab.id
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Risk Distribution Donut Chart */}
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-6 flex flex-col">
          <div className="flex items-center justify-between gap-3 mb-4">
            <h3 className="text-sm font-semibold text-slate-900">Risk Seviyesi Dağılımı</h3>
            <span className="text-xs font-mono text-slate-500 tabular-nums">
              Toplam: {distribution.total}
            </span>
          </div>

          {distribution.total === 0 ? (
            <div className="flex-1 min-h-[240px] flex flex-col items-center justify-center text-center px-4">
              <PieChartIcon className="w-8 h-8 text-slate-300 mb-3" />
              <p className="text-sm font-medium text-slate-700">Henüz grafik verisi yok</p>
              <p className="text-xs text-slate-500 mt-1 max-w-xs">
                İlk Gmail taramasını başlattığınızda veya bir belge analiz ettiğinizde risk dağılımı burada oluşur.
              </p>
              <button
                type="button"
                onClick={() => onNavigate('scanner')}
                className="mt-4 px-3.5 py-2 text-xs font-semibold text-blue-700 bg-blue-50 border border-blue-200 rounded-lg hover:bg-blue-100 transition-colors cursor-pointer"
              >
                Gmail Taramasına Git
              </button>
            </div>
          ) : (
            <>
              <div className="relative h-[220px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={activeSlices}
                      dataKey="count"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={62}
                      outerRadius={90}
                      paddingAngle={2}
                      stroke="none"
                    >
                      {activeSlices.map((entry) => (
                        <Cell key={entry.key} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip content={<ChartTooltip unit="öğe" />} />
                  </PieChart>
                </ResponsiveContainer>
                <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
                  <span className="font-mono text-2xl font-semibold text-slate-900 tabular-nums">
                    {distribution.total}
                  </span>
                  <span className="text-[11px] text-slate-500">incelenen</span>
                </div>
              </div>

              <div className="mt-4 pt-4 border-t border-slate-100 space-y-2.5">
                {distribution.items.map((item) => (
                  <div
                    key={item.key}
                    className="flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className="w-2.5 h-2.5 rounded-sm shrink-0"
                        style={{ backgroundColor: item.color }}
                        aria-hidden="true"
                      />
                      <span className="font-medium text-slate-700 truncate">{item.name}</span>
                    </div>
                    <span className="font-mono tabular-nums text-slate-600 whitespace-nowrap">
                      {item.count} · %{item.percentage}
                    </span>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>

        {/* Threat Categories + Score Histogram */}
        <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between gap-6">
          <div>
            <div className="flex items-center justify-between gap-3 mb-4">
              <h3 className="text-sm font-semibold text-slate-900">Tespit Edilen Tehdit Türleri</h3>
              <span className="text-xs font-mono text-slate-500 tabular-nums">
                {categories.reduce((sum, c) => sum + c.count, 0)} bulgu
              </span>
            </div>

            {categories.length === 0 ? (
              <div className="h-[180px] flex flex-col items-center justify-center text-center px-4 border border-dashed border-slate-200 rounded-lg bg-slate-50/60">
                <BarChart3 className="w-7 h-7 text-slate-300 mb-2" />
                <p className="text-sm font-medium text-slate-700">Tespit edilen tehdit bulgusu yok</p>
                <p className="text-xs text-slate-500 mt-1 max-w-sm">
                  Şüpheli ek, kimlik avı, gönderici taklidi veya bağlantı bulguları yakalandığında kategori kırılımı burada görünür.
                </p>
              </div>
            ) : (
              <div className="h-[200px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={categories}
                    layout="vertical"
                    margin={{ top: 4, right: 20, left: 8, bottom: 4 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" horizontal={false} />
                    <XAxis
                      type="number"
                      allowDecimals={false}
                      tick={{ fill: '#64748B', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      axisLine={{ stroke: '#E2E8F0' }}
                      tickLine={false}
                    />
                    <YAxis
                      type="category"
                      dataKey="category"
                      width={120}
                      tick={{ fill: '#334155', fontSize: 12 }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: '#F1F5F9' }}
                      content={<ChartTooltip unit="bulgu" />}
                    />
                    <Bar dataKey="count" radius={[0, 6, 6, 0]} maxBarSize={24}>
                      {categories.map((entry) => (
                        <Cell key={entry.category} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          <div className="pt-5 border-t border-slate-200">
            <div className="flex items-center justify-between gap-3 mb-3">
              <h3 className="text-xs font-semibold text-slate-800">Risk Puanı Aralık Dağılımı</h3>
              <span className="text-[11px] font-mono text-slate-500">0–100 ölçeği</span>
            </div>
            <div className="h-[115px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={scoreBuckets}
                  margin={{ top: 4, right: 12, left: -16, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                  <XAxis
                    dataKey="range"
                    tick={{ fill: '#475569', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                    axisLine={{ stroke: '#E2E8F0' }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: '#64748B', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: '#F1F5F9' }}
                    content={<ChartTooltip unit="öğe" />}
                  />
                  <Bar dataKey="count" radius={[5, 5, 0, 0]} maxBarSize={36}>
                    {scoreBuckets.map((entry) => (
                      <Cell key={entry.range} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
