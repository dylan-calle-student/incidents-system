import React, { useState } from 'react';
import { Play, Flame, ShieldAlert, Radio, Check } from 'lucide-react';

export default function SimulationPanel({ onSimulateUnauthorized, onSimulateBruteForce, onSimulatePortScan }) {
  const [activeAction, setActiveAction] = useState(null);

  const handleAction = async (name, fn) => {
    setActiveAction(name);
    await fn();
    setTimeout(() => setActiveAction(null), 1500);
  };

  return (
    <div className="bg-[#111827] border border-slate-800 rounded-xl p-4 shadow-sm">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Radio className="w-4 h-4 text-red-500 animate-pulse" />
            Simulador de Ataques en Vivo y Banco de Evaluación
          </h3>
          <p className="text-xs text-slate-400">
            Dispare escenarios de ataque controlados para evaluar la detección, el análisis de IA y la respuesta automática
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        {/* Scenario 1: Unauthorized SSH Login */}
        <button
          onClick={() => handleAction('unauth', onSimulateUnauthorized)}
          disabled={activeAction !== null}
          className="flex items-center justify-between p-3 rounded-lg bg-red-500/10 hover:bg-red-500/15 border border-red-500/20 text-left transition group"
        >
          <div>
            <div className="flex items-center gap-1.5 text-xs font-semibold text-red-400">
              <Flame className="w-3.5 h-3.5" />
              Acceso SSH No Autorizado
            </div>
            <span className="text-[11px] text-slate-400 block mt-0.5">
              IP desconocida ingresando a la cuenta root
            </span>
          </div>
          <span className="p-1 rounded bg-red-500/20 text-red-300">
            {activeAction === 'unauth' ? <Check className="w-4 h-4" /> : <Play className="w-4 h-4" />}
          </span>
        </button>

        {/* Scenario 2: SSH Brute Force */}
        <button
          onClick={() => handleAction('brute', onSimulateBruteForce)}
          disabled={activeAction !== null}
          className="flex items-center justify-between p-3 rounded-lg bg-orange-500/10 hover:bg-orange-500/15 border border-orange-500/20 text-left transition group"
        >
          <div>
            <div className="flex items-center gap-1.5 text-xs font-semibold text-orange-400">
              <ShieldAlert className="w-3.5 h-3.5" />
              Ataque de Fuerza Bruta SSH
            </div>
            <span className="text-[11px] text-slate-400 block mt-0.5">
              10 intentos rápidos de diccionario en 60s
            </span>
          </div>
          <span className="p-1 rounded bg-orange-500/20 text-orange-300">
            {activeAction === 'brute' ? <Check className="w-4 h-4" /> : <Play className="w-4 h-4" />}
          </span>
        </button>

        {/* Scenario 3: Port Scan */}
        <button
          onClick={() => handleAction('scan', onSimulatePortScan)}
          disabled={activeAction !== null}
          className="flex items-center justify-between p-3 rounded-lg bg-yellow-500/10 hover:bg-yellow-500/15 border border-yellow-500/20 text-left transition group"
        >
          <div>
            <div className="flex items-center gap-1.5 text-xs font-semibold text-yellow-400">
              <Radio className="w-3.5 h-3.5" />
              Escaneo de Puertos de Red
            </div>
            <span className="text-[11px] text-slate-400 block mt-0.5">
              Barrido multipuerto (21, 22, 80, 443, 3306)
            </span>
          </div>
          <span className="p-1 rounded bg-yellow-500/20 text-yellow-300">
            {activeAction === 'scan' ? <Check className="w-4 h-4" /> : <Play className="w-4 h-4" />}
          </span>
        </button>
      </div>
    </div>
  );
}
