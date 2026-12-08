import React from 'react';
import { X, ShieldAlert, Cpu, CheckCircle, Server, Ban } from 'lucide-react';

export default function ExplainModal({ incident, onClose, onTrustIp, onExpelIp }) {
  if (!incident) return null;

  const isCritical = incident.severity === 'CRITICAL';
  const isHigh = incident.severity === 'HIGH';

  const badgeColor = isCritical
    ? 'bg-red-500/10 text-red-400 border-red-500/20'
    : isHigh
    ? 'bg-orange-500/10 text-orange-400 border-orange-500/20'
    : 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20';

  const severityEs = {
    CRITICAL: 'CRÍTICO',
    HIGH: 'ALTO',
    MEDIUM: 'MEDIO',
    LOW: 'BAJO',
  }[incident.severity] || incident.severity;

  const eventMap = {
    UNAUTHORIZED_SSH_LOGIN: 'Acceso SSH No Autorizado',
    SSH_BRUTE_FORCE: 'Fuerza Bruta SSH',
    PORT_SCAN: 'Escaneo de Puertos de Red',
    REVERSE_SHELL: 'Shell Inversa Detectada',
  };
  const eventDisplay = eventMap[incident.event_type] || incident.event_type;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
      <div className="bg-[#111827] border border-slate-800 rounded-xl max-w-2xl w-full shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Modal Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800/80 bg-slate-900/40">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-red-500/10 text-red-400 border border-red-500/20">
              <Cpu className="w-5 h-5" />
            </div>
            <div>
              <h3 className="font-semibold text-slate-100 flex items-center gap-2">
                Explicabilidad Inteligente del Incidente
                <span className={`text-xs px-2.5 py-0.5 rounded-full border font-medium ${badgeColor}`}>
                  {severityEs} ({incident.risk_score}/100)
                </span>
              </h3>
              <p className="text-xs text-slate-400">Justificación forense y traza de respuesta automatizada</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 overflow-y-auto space-y-5 text-sm">
          {/* Key Incident Metadata */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 bg-slate-900/60 p-4 rounded-lg border border-slate-800">
            <div>
              <span className="text-xs text-slate-400 block mb-1">IP de Origen</span>
              <span className="font-mono font-medium text-red-400">{incident.source_ip}</span>
            </div>
            <div>
              <span className="text-xs text-slate-400 block mb-1">Tipo de Evento</span>
              <span className="font-medium text-slate-200 text-xs">{eventDisplay}</span>
            </div>
            <div>
              <span className="text-xs text-slate-400 block mb-1">Cuenta Objetivo</span>
              <span className="font-mono text-slate-200">{incident.user_attempted || 'N/A'}</span>
            </div>
            <div>
              <span className="text-xs text-slate-400 block mb-1">Nivel de Riesgo</span>
              <div className="flex items-center gap-2">
                <span className="font-bold text-red-400">{incident.risk_score}</span>
                <div className="w-16 h-2 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-red-500 rounded-full"
                    style={{ width: `${incident.risk_score}%` }}
                  />
                </div>
              </div>
            </div>
          </div>

          {/* AI Decision Rationale */}
          <div>
            <h4 className="text-xs uppercase tracking-wider font-semibold text-slate-400 mb-2 flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 text-amber-400" />
              Razonamiento Forense Automatizado (Explicabilidad)
            </h4>
            <div className="p-4 rounded-lg bg-slate-900/90 border border-slate-800 text-slate-300 leading-relaxed whitespace-pre-line font-sans text-[13px]">
              {incident.explanation}
            </div>
          </div>

          {/* Actions & Playbook Execution */}
          <div>
            <h4 className="text-xs uppercase tracking-wider font-semibold text-slate-400 mb-2 flex items-center gap-1.5">
              <CheckCircle className="w-4 h-4 text-emerald-400" />
              Playbooks de Respuesta Ejecutados
            </h4>
            <div className="p-3.5 rounded-lg bg-emerald-500/5 border border-emerald-500/20 text-emerald-300 text-xs flex items-center gap-2">
              <span className="font-mono font-semibold">{incident.action_taken || 'SOLO REGISTRADO'}</span>
            </div>
          </div>

          {/* Raw Log Evidence */}
          {incident.raw_log && (
            <div>
              <h4 className="text-xs uppercase tracking-wider font-semibold text-slate-400 mb-2 flex items-center gap-1.5">
                <Server className="w-4 h-4 text-blue-400" />
                Evidencia de Registro sin Procesar (Log)
              </h4>
              <pre className="p-3 rounded-lg bg-black/60 border border-slate-800 font-mono text-xs text-slate-400 overflow-x-auto">
                {incident.raw_log}
              </pre>
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="px-6 py-3.5 border-t border-slate-800 bg-slate-900/40 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <button
              onClick={() => {
                onTrustIp(incident.source_ip);
                onClose();
              }}
              className="px-3 py-1.5 rounded-lg text-xs font-medium text-emerald-400 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/20 transition flex items-center gap-1.5"
            >
              Agregar a Confiables
            </button>
            {onExpelIp && (
              <button
                onClick={() => {
                  onExpelIp(incident.source_ip, incident.id);
                  onClose();
                }}
                className="px-3 py-1.5 rounded-lg text-xs font-medium text-rose-300 bg-rose-950/60 hover:bg-rose-900 border border-rose-600/40 hover:border-rose-500 transition flex items-center gap-1.5 shadow-sm"
              >
                <Ban className="w-3.5 h-3.5 text-rose-400" />
                Expulsar y Bloquear IP
              </button>
            )}
          </div>
          <button
            onClick={onClose}
            className="px-4 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 transition"
          >
            Cerrar
          </button>
        </div>
      </div>
    </div>
  );
}
