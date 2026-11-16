import React, { useState } from 'react';
import { X, ShieldCheck, Plus, Trash2, Laptop } from 'lucide-react';

export default function AllowlistModal({ trustedIps, onClose, onAddIp, onDeleteIp, onFetchClientIp }) {
  const [newIp, setNewIp] = useState('');
  const [newLabel, setNewLabel] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!newIp) return;
    setLoading(true);
    await onAddIp(newIp, newLabel || 'Dispositivo Autorizado');
    setNewIp('');
    setNewLabel('');
    setLoading(false);
  };

  const handleUseCurrentIp = async () => {
    const ip = await onFetchClientIp();
    if (ip) {
      setNewIp(ip);
      if (!newLabel) setNewLabel('Mi Dispositivo Actual');
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
      <div className="bg-[#111827] border border-slate-800 rounded-xl max-w-xl w-full shadow-2xl overflow-hidden flex flex-col max-h-[85vh]">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800/80 bg-slate-900/40">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h3 className="font-semibold text-slate-100">Lista Blanca de IPs Confiables (Allowlist)</h3>
              <p className="text-xs text-slate-400">Las IPs registradas no generarán alertas de acceso no autorizado</p>
            </div>
          </div>
          <button onClick={onClose} className="p-1 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Form to add IP */}
        <form onSubmit={handleSubmit} className="p-6 border-b border-slate-800/60 bg-slate-900/20 space-y-3">
          <div className="flex items-center justify-between">
            <label className="text-xs font-medium text-slate-300">Registrar Nueva IP Confiable</label>
            <button
              type="button"
              onClick={handleUseCurrentIp}
              className="text-xs text-emerald-400 hover:underline flex items-center gap-1"
            >
              <Laptop className="w-3.5 h-3.5" />
              Usar Mi IP Actual
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input
              type="text"
              placeholder="ej. 192.168.1.50"
              value={newIp}
              onChange={(e) => setNewIp(e.target.value)}
              className="px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500 font-mono"
              required
            />
            <input
              type="text"
              placeholder="Etiqueta (ej. Laptop Oficina)"
              value={newLabel}
              onChange={(e) => setNewLabel(e.target.value)}
              className="px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !newIp}
            className="w-full py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-lg text-xs font-medium transition flex items-center justify-center gap-1.5 shadow"
          >
            <Plus className="w-4 h-4" />
            Agregar a la Lista Confiable
          </button>
        </form>

        {/* List of existing trusted IPs */}
        <div className="p-6 overflow-y-auto space-y-2 flex-1">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 block mb-2">
            IPs Actualmente Autorizadas ({trustedIps.length})
          </span>

          {trustedIps.length === 0 ? (
            <div className="text-center py-6 text-slate-500 text-xs border border-dashed border-slate-800 rounded-lg">
              No hay IPs registradas aún. Cualquier acceso SSH externo disparará una alerta crítica.
            </div>
          ) : (
            trustedIps.map((entry) => (
              <div
                key={entry.id}
                className="flex items-center justify-between p-3 rounded-lg bg-slate-900/60 border border-slate-800 text-sm"
              >
                <div>
                  <span className="font-mono font-medium text-emerald-400 mr-2">{entry.ip_address}</span>
                  <span className="text-xs text-slate-400">{entry.label}</span>
                </div>
                <button
                  onClick={() => onDeleteIp(entry.id)}
                  className="p-1 text-slate-500 hover:text-red-400 hover:bg-red-500/10 rounded transition"
                  title="Eliminar de la lista de confianza"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-3 border-t border-slate-800 bg-slate-900/40 flex justify-end">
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
