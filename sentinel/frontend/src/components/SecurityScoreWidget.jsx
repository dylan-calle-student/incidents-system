import React from 'react';
import { ShieldCheck, ShieldAlert, Cpu, HardDrive, CheckCircle2, AlertCircle } from 'lucide-react';

export default function SecurityScoreWidget({ health }) {
  if (!health) return null;

  const score = health.security_score ?? 0;
  const grade = health.grade || 'Óptimo';
  const checks = health.checks || [];

  const scoreColor =
    score >= 85
      ? 'text-emerald-400'
      : score >= 65
      ? 'text-blue-400'
      : score >= 45
      ? 'text-amber-400'
      : 'text-red-400';

  const ringStroke =
    score >= 85
      ? '#10b981'
      : score >= 65
      ? '#3b82f6'
      : score >= 45
      ? '#f59e0b'
      : '#ef4444';

  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (score / 100) * circumference;

  const ramPct =
    health.system_ram_total_mb > 0
      ? Math.min(100, Math.round((health.system_ram_used_mb / health.system_ram_total_mb) * 100))
      : 0;

  return (
    <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
      {/* Security Score Gauge */}
      <div className="lg:col-span-2 bg-[#111827] border border-slate-800 rounded-xl p-4 shadow-sm flex flex-col sm:flex-row items-center gap-5">
        <div className="relative w-24 h-24 shrink-0 flex items-center justify-center">
          <svg className="w-24 h-24 -rotate-90" viewBox="0 0 84 84">
            <circle cx="42" cy="42" r={radius} stroke="#1e293b" strokeWidth="7" fill="none" />
            <circle
              cx="42"
              cy="42"
              r={radius}
              stroke={ringStroke}
              strokeWidth="7"
              fill="none"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              className="transition-all duration-700"
            />
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <span className={`text-xl font-bold leading-none ${scoreColor}`}>{score}</span>
            <span className="text-[10px] text-slate-400 mt-0.5">/ 100</span>
          </div>
        </div>

        <div className="flex-1 w-full space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                {score >= 65 ? (
                  <ShieldCheck className="w-4 h-4 text-emerald-400" />
                ) : (
                  <ShieldAlert className="w-4 h-4 text-amber-400" />
                )}
                Índice de Seguridad del Servidor
              </h3>
              <p className="text-[11px] text-slate-400">
                Nivel de protección actual: <strong className={scoreColor}>{grade}</strong>
              </p>
            </div>
            <span className="text-[11px] px-2.5 py-1 rounded-full bg-slate-800/80 border border-slate-700/60 text-slate-300 font-mono">
              Firewall: {(health.firewall_backend || 'N/A').toUpperCase()}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
            {checks.map((chk, idx) => (
              <div
                key={idx}
                className="flex items-center gap-2 text-xs bg-slate-900/60 border border-slate-800/80 rounded-lg px-2.5 py-1.5"
              >
                {chk.ok ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                ) : (
                  <AlertCircle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                )}
                <span className={chk.ok ? 'text-slate-200 truncate' : 'text-amber-200 truncate'}>
                  {chk.label}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Lightweight Resource Footprint */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-4 shadow-sm flex flex-col justify-between space-y-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            Huella de Recursos (Agente Ligero)
          </h3>
          <p className="text-[11px] text-slate-400">Consumo mínimo optimizado para servidores VPS</p>
        </div>

        <div className="grid grid-cols-2 gap-2.5">
          <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-2.5">
            <span className="text-[10px] text-slate-400 block">RAM de Sentinel</span>
            <span className="text-lg font-bold text-cyan-400 font-mono">
              {health.agent_ram_mb > 0 ? `${health.agent_ram_mb} MB` : 'N/D'}
            </span>
          </div>
          <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-2.5">
            <span className="text-[10px] text-slate-400 block">Carga CPU ({health.cpu_count} vCPU)</span>
            <span className="text-lg font-bold text-slate-100 font-mono">
              {health.cpu_load_1m?.toFixed(2) ?? '0.00'}
            </span>
          </div>
        </div>

        <div className="space-y-1">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span className="flex items-center gap-1">
              <HardDrive className="w-3 h-3 text-slate-400" />
              Memoria del Servidor
            </span>
            <span className="font-mono text-slate-300">
              {health.system_ram_used_mb} / {health.system_ram_total_mb} MB ({ramPct}%)
            </span>
          </div>
          <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-cyan-500 to-blue-500 rounded-full transition-all duration-500"
              style={{ width: `${ramPct}%` }}
            />
          </div>
        </div>
      </div>
    </section>
  );
}
