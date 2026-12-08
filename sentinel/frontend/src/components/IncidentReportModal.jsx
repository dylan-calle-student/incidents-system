import React, { useEffect, useState } from 'react';
import { X, Printer, FileText, ShieldCheck, Globe, Ban, Loader2 } from 'lucide-react';
import { getCountryFlag } from './AnalyticsDashboard';

export default function IncidentReportModal({ onClose }) {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const loadReport = async () => {
      try {
        const res = await fetch('/api/incidents/report');
        if (res.ok) {
          setReport(await res.json());
        }
      } catch (err) {
        console.error('Error al generar reporte:', err);
      } finally {
        setLoading(false);
      }
    };
    loadReport();
  }, []);

  const handlePrint = () => {
    window.print();
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 print:static print:bg-white print:p-0">
      <div className="bg-[#0f172a] border border-slate-700/80 rounded-2xl max-w-4xl w-full max-h-[90vh] flex flex-col shadow-2xl print:max-w-none print:max-h-none print:border-0 print:shadow-none print:bg-white print:text-slate-900">
        {/* Modal Header (hidden on print) */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 print:hidden">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-blue-500/10 text-blue-400 border border-blue-500/20">
              <FileText className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-100">Reporte Ejecutivo de Seguridad</h2>
              <p className="text-[11px] text-slate-400">Vista previa lista para imprimir o guardar como PDF</p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handlePrint}
              disabled={loading || !report}
              className="px-3.5 py-1.5 rounded-lg text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white transition flex items-center gap-1.5"
            >
              <Printer className="w-3.5 h-3.5" />
              Imprimir / Guardar PDF
            </button>
            <button
              onClick={onClose}
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Printable Report Body */}
        <div className="p-6 overflow-y-auto space-y-6 bg-white text-slate-900 rounded-b-2xl print:overflow-visible print:p-4">
          {loading ? (
            <div className="py-16 flex flex-col items-center justify-center text-slate-500 gap-2">
              <Loader2 className="w-6 h-6 animate-spin text-blue-600" />
              <span className="text-xs">Generando reporte ejecutivo...</span>
            </div>
          ) : !report ? (
            <div className="py-12 text-center text-sm text-red-600">
              No se pudo cargar la información del reporte.
            </div>
          ) : (
            <>
              {/* Report Title */}
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
                <div>
                  <div className="flex items-center gap-2 text-blue-700 font-bold text-lg">
                    <ShieldCheck className="w-5 h-5" />
                    <span>Sentinel VPS — Reporte de Seguridad</span>
                  </div>
                  <p className="text-xs text-slate-500 mt-1">
                    Resumen ejecutivo de detección de amenazas y contención automatizada
                  </p>
                </div>
                <div className="text-right text-xs text-slate-500">
                  <div>
                    <strong>Fecha de emisión:</strong>{' '}
                    {new Date(report.generated_at).toLocaleString('es-ES')}
                  </div>
                  <div>
                    <strong>Índice de Seguridad:</strong>{' '}
                    <span className="font-bold text-slate-900">
                      {report.summary.security_score}/100 ({report.summary.grade})
                    </span>
                  </div>
                </div>
              </div>

              {/* Executive Summary */}
              <div className="bg-slate-50 border border-slate-200 rounded-xl p-4">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-1.5">
                  Resumen Ejecutivo
                </h3>
                <p className="text-sm text-slate-800 leading-relaxed">{report.executive_summary}</p>
              </div>

              {/* KPI Strip */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="border border-slate-200 rounded-lg p-3">
                  <span className="text-[11px] text-slate-500 block">Total Incidentes</span>
                  <span className="text-xl font-bold text-slate-900">{report.summary.total_incidents}</span>
                </div>
                <div className="border border-slate-200 rounded-lg p-3">
                  <span className="text-[11px] text-slate-500 block">Eventos Críticos</span>
                  <span className="text-xl font-bold text-red-600">{report.summary.critical_incidents}</span>
                </div>
                <div className="border border-slate-200 rounded-lg p-3">
                  <span className="text-[11px] text-slate-500 block">IPs Bloqueadas</span>
                  <span className="text-xl font-bold text-amber-600">{report.summary.blocked_ips_count}</span>
                </div>
                <div className="border border-slate-200 rounded-lg p-3">
                  <span className="text-[11px] text-slate-500 block">IPs Confiables</span>
                  <span className="text-xl font-bold text-emerald-600">{report.summary.trusted_ips_count}</span>
                </div>
              </div>

              {/* Breakdown Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="border border-slate-200 rounded-xl p-4">
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-600 mb-2 flex items-center gap-1.5">
                    <Globe className="w-3.5 h-3.5 text-emerald-600" />
                    Principales Orígenes Geográficos
                  </h4>
                  {report.top_countries.length === 0 ? (
                    <p className="text-xs text-slate-400">Sin registros geográficos.</p>
                  ) : (
                    <ul className="space-y-1.5 text-xs">
                      {report.top_countries.map((c) => (
                        <li key={c.country} className="flex items-center justify-between">
                          <span>
                            {getCountryFlag(c.country_code)} {c.country}
                          </span>
                          <span className="font-mono font-semibold">{c.count}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="border border-slate-200 rounded-xl p-4">
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-600 mb-2 flex items-center gap-1.5">
                    <Ban className="w-3.5 h-3.5 text-rose-600" />
                    IPs Bloqueadas Actualmente
                  </h4>
                  {report.blocked_ips.length === 0 ? (
                    <p className="text-xs text-slate-400">No hay IPs bloqueadas activas.</p>
                  ) : (
                    <ul className="space-y-1.5 text-xs">
                      {report.blocked_ips.slice(0, 6).map((b) => (
                        <li key={b.ip_address} className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-slate-800">{b.ip_address}</span>
                          <span className="text-slate-500 truncate">{b.reason}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              {/* Recent Incidents Table */}
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-600 mb-2">
                  Últimos Incidentes Registrados
                </h4>
                {report.recent_incidents.length === 0 ? (
                  <p className="text-xs text-slate-400 border border-slate-200 rounded-lg p-4 text-center">
                    No se registraron incidentes.
                  </p>
                ) : (
                  <div className="overflow-x-auto border border-slate-200 rounded-xl">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-100 text-slate-600 border-b border-slate-200">
                        <tr>
                          <th className="py-2 px-3">Fecha</th>
                          <th className="py-2 px-3">Tipo</th>
                          <th className="py-2 px-3">IP / Origen</th>
                          <th className="py-2 px-3">Severidad</th>
                          <th className="py-2 px-3">Acción</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200">
                        {report.recent_incidents.map((inc) => (
                          <tr key={inc.id}>
                            <td className="py-2 px-3 text-slate-600 whitespace-nowrap">
                              {inc.timestamp ? new Date(inc.timestamp).toLocaleString('es-ES') : '-'}
                            </td>
                            <td className="py-2 px-3 font-medium text-slate-800">{inc.event_type}</td>
                            <td className="py-2 px-3 font-mono text-slate-700">
                              {getCountryFlag(inc.country_code)} {inc.source_ip}
                            </td>
                            <td className="py-2 px-3 font-semibold">{inc.severity}</td>
                            <td className="py-2 px-3 font-mono text-slate-600">{inc.action_taken}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
