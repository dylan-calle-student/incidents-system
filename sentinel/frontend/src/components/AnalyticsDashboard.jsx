import React from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  BarChart,
  Bar,
  Cell,
} from 'recharts';
import { Activity, Globe, PieChart as PieIcon, Maximize2 } from 'lucide-react';

/** Convert ISO-2 country code (or special marker) into a flag emoji. */
export function getCountryFlag(countryCode) {
  if (!countryCode || countryCode === 'UN') return '🌐';
  if (countryCode === 'LOCAL') return '🏠';
  const code = countryCode.toUpperCase();
  if (code.length !== 2) return '🌐';
  const offset = 127397;
  return String.fromCodePoint(...[...code].map((c) => c.charCodeAt(0) + offset));
}

const TYPE_COLORS = {
  UNAUTHORIZED_SSH_LOGIN: '#ef4444',
  SSH_BRUTE_FORCE: '#f97316',
  PORT_SCAN: '#eab308',
  REVERSE_SHELL: '#dc2626',
};

export default function AnalyticsDashboard({ analytics, range, onRangeChange, onOpenThreatMap }) {
  const timeline = analytics?.timeline || [];
  const byType = analytics?.by_type || [];
  const topCountries = analytics?.top_countries || [];
  const hasData = timeline.some((t) => t.total > 0) || byType.length > 0;

  return (
    <section className="space-y-4">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Attack Timeline Chart */}
        <div className="lg:col-span-2 bg-[#111827] border border-slate-800 rounded-xl p-4 shadow-sm flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <Activity className="w-4 h-4 text-blue-400" />
                Línea de Tiempo de Amenazas
              </h3>
              <p className="text-[11px] text-slate-400">
                Volumen de incidentes detectados y alertas críticas en la ventana seleccionada
              </p>
            </div>
            <div className="flex items-center gap-1 bg-slate-900/80 p-1 rounded-lg border border-slate-800 text-[11px]">
              {[
                { id: '24h', label: 'Últimas 24h' },
                { id: '7d', label: '7 días' },
              ].map((opt) => (
                <button
                  key={opt.id}
                  onClick={() => onRangeChange(opt.id)}
                  className={`px-2.5 py-1 rounded-md font-medium transition ${
                    range === opt.id
                      ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timeline} margin={{ top: 6, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorTotal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3b82f6" stopOpacity={0.0} />
                  </linearGradient>
                  <linearGradient id="colorCritical" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis
                  dataKey="label"
                  tick={{ fill: '#94a3b8', fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                  interval="preserveStartEnd"
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: '#94a3b8', fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    fontSize: '12px',
                    color: '#f1f5f9',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="total"
                  name="Total Incidentes"
                  stroke="#3b82f6"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#colorTotal)"
                />
                <Area
                  type="monotone"
                  dataKey="critical"
                  name="Críticos"
                  stroke="#ef4444"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#colorCritical)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Top Attacking Countries (GeoIP) */}
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4 shadow-sm flex flex-col">
          <div className="flex items-start justify-between gap-2 mb-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <Globe className="w-4 h-4 text-emerald-400" />
                Origen Geográfico de Ataques
              </h3>
              <p className="text-[11px] text-slate-400">Países y redes desde donde provienen las amenazas</p>
            </div>
            {onOpenThreatMap && (
              <button
                onClick={onOpenThreatMap}
                className="px-2.5 py-1 rounded-lg text-[11px] font-medium bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 transition flex items-center gap-1 shrink-0"
                title="Abrir mapa mundial interactivo de amenazas"
              >
                <Maximize2 className="w-3 h-3" />
                Ver Mapa
              </button>
            )}
          </div>

          {topCountries.length === 0 ? (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 text-center py-8">
              Sin orígenes registrados aún. Simula o espera un evento para ver el mapa de origen.
            </div>
          ) : (
            <div className="space-y-3 flex-1">
              {topCountries.map((item) => (
                <div key={item.country} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2 text-slate-200 font-medium truncate">
                      <span className="text-base leading-none">{getCountryFlag(item.country_code)}</span>
                      <span className="truncate">{item.country}</span>
                    </span>
                    <span className="text-slate-400 font-mono text-[11px] shrink-0">
                      {item.count} ({item.percentage}%)
                    </span>
                  </div>
                  <div className="w-full h-1.5 bg-slate-800/90 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-emerald-500 to-cyan-400 rounded-full transition-all duration-500"
                      style={{ width: `${Math.max(item.percentage, 6)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Attack Type Breakdown */}
      {hasData && byType.length > 0 && (
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-4 shadow-sm">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <PieIcon className="w-4 h-4 text-amber-400" />
                Distribución por Tipo de Ataque
              </h3>
              <p className="text-[11px] text-slate-400">Clasificación automática de los vectores detectados</p>
            </div>
          </div>

          <div className="h-36 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={byType} layout="vertical" margin={{ top: 0, right: 20, left: 10, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis
                  type="category"
                  dataKey="label"
                  width={170}
                  tick={{ fill: '#cbd5e1', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    fontSize: '12px',
                    color: '#f1f5f9',
                  }}
                />
                <Bar dataKey="count" name="Incidentes" radius={[0, 6, 6, 0]} barSize={20}>
                  {byType.map((entry) => (
                    <Cell key={entry.type} fill={TYPE_COLORS[entry.type] || '#3b82f6'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}
    </section>
  );
}
