import React, { useState, useEffect } from 'react';
import { X, Ban, Trash2, ShieldAlert, AlertTriangle, CheckCircle, RefreshCw, Flame, Shield, Terminal } from 'lucide-react';

export default function BannedIPsModal({ blockedIps, onClose, onUnblockIp, onDeleteBlocked, onManualBlock, onRefresh }) {
  const [newIp, setNewIp] = useState('');
  const [newReason, setNewReason] = useState('');
  const [loading, setLoading] = useState(false);
  const [actionMsg, setActionMsg] = useState(null);
  const [firewallInfo, setFirewallInfo] = useState({
    backend: 'ufw',
    backend_display: 'UFW (Uncomplicated Firewall)',
    binary_path: '/usr/sbin/ufw',
    can_enforce_kernel: false,
    block_syntax: 'ufw insert 1 deny from <IP> to any'
  });

  useEffect(() => {
    fetch('/api/blocked-ips/firewall-info')
      .then(res => res.json())
      .then(data => setFirewallInfo(data))
      .catch(() => {});
  }, []);

  const handleManualBlock = async (e) => {
    e.preventDefault();
    if (!newIp) return;
    setLoading(true);
    const res = await onManualBlock(newIp, newReason || 'Bloqueo manual administrativo');
    if (res?.message) {
      setActionMsg(res.message);
      setTimeout(() => setActionMsg(null), 6000);
    }
    setNewIp('');
    setNewReason('');
    setLoading(false);
  };

  const handleUnblock = async (id, ip) => {
    if (!window.confirm(`¿Desea desbloquear la IP ${ip} en el firewall del sistema?`)) return;
    const res = await onUnblockIp(id);
    if (res?.message) {
      setActionMsg(res.message);
      setTimeout(() => setActionMsg(null), 6000);
    }
  };

  const handleDelete = async (id, ip) => {
    if (!window.confirm(`¿Eliminar el registro de ${ip} y asegurar su desbloqueo?`)) return;
    await onDeleteBlocked(id);
  };

  const activeCount = blockedIps.filter(b => b.is_active).length;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
      <div className="bg-[#111827] border border-slate-800 rounded-xl max-w-2xl w-full shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800/80 bg-rose-950/20">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-rose-500/10 text-rose-400 border border-rose-500/20">
              <Ban className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="font-semibold text-slate-100">Panel de IPs Bloqueadas (Nivel de Sistema)</h3>
                <span className="px-2 py-0.5 text-xs font-mono font-medium rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/30">
                  {activeCount} activa{activeCount === 1 ? '' : 's'}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Bloqueo activo de red mediante {firewallInfo.backend_display} y expulsión de sesiones SSH
              </p>
            </div>
          </div>
          <button onClick={onClose} className="p-1 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Detected firewall info badge */}
        <div className="mx-6 mt-4 p-3 rounded-lg bg-slate-900 border border-slate-800 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-emerald-400 shrink-0" />
            <div>
              <span className="text-slate-400">Firewall Detectado: </span>
              <span className="font-semibold text-emerald-300">{firewallInfo.backend_display}</span>
              {firewallInfo.binary_path && (
                <code className="ml-2 font-mono text-[11px] text-slate-400 bg-slate-800 px-1.5 py-0.5 rounded">
                  {firewallInfo.binary_path}
                </code>
              )}
            </div>
          </div>
          {firewallInfo.can_enforce_kernel ? (
            <span className="px-2 py-0.5 rounded text-[11px] font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              ✅ Permisos Kernel Activos
            </span>
          ) : (
            <span className="px-2 py-0.5 rounded text-[11px] font-medium bg-amber-500/10 text-amber-400 border border-amber-500/20">
              ⚠️ Requiere sudo para aplicar en kernel
            </span>
          )}
        </div>

        {/* Permission tip if not root */}
        {!firewallInfo.can_enforce_kernel && (
          <div className="mx-6 mt-2 p-3 rounded-lg bg-amber-950/30 border border-amber-500/30 text-amber-300 text-xs flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 text-amber-400 mt-0.5" />
            <div className="space-y-1">
              <p className="font-medium">Para que el kernel aplique {firewallInfo.backend_display} en tiempo real:</p>
              <p className="text-slate-400 font-mono text-[11px]">
                Ejecute Sentinel con sudo: <code className="text-amber-200 bg-black/40 px-1 rounded">sudo ./run.sh</code> o configure permisos con: <code className="text-amber-200 bg-black/40 px-1 rounded">sudo ./setup_sudoers.sh</code>
              </p>
            </div>
          </div>
        )}

        {/* Action feedback alert */}
        {actionMsg && (
          <div className="mx-6 mt-3 p-3 rounded-lg bg-emerald-950/50 border border-emerald-500/40 text-emerald-300 text-xs flex items-center gap-2">
            <CheckCircle className="w-4 h-4 shrink-0 text-emerald-400" />
            <span>{actionMsg}</span>
          </div>
        )}

        {/* Form to ban IP manually */}
        <form onSubmit={handleManualBlock} className="p-6 border-b border-slate-800/60 bg-slate-900/30 space-y-3">
          <div className="flex items-center justify-between">
            <label className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
              <Flame className="w-3.5 h-3.5 text-rose-400" />
              Bloquear y Expulsar IP Manualmente
            </label>
            <span className="text-[11px] text-slate-400 font-mono">{firewallInfo.block_syntax}</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
            <input
              type="text"
              placeholder="ej. 198.51.100.42"
              value={newIp}
              onChange={(e) => setNewIp(e.target.value)}
              className="sm:col-span-5 px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-rose-500 font-mono"
              required
            />
            <input
              type="text"
              placeholder="Motivo (ej. Escaneo malicioso)"
              value={newReason}
              onChange={(e) => setNewReason(e.target.value)}
              className="sm:col-span-4 px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-rose-500"
            />
            <button
              type="submit"
              disabled={loading || !newIp}
              className="sm:col-span-3 px-3 py-2 bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-white rounded-lg text-xs font-medium flex items-center justify-center gap-1.5 transition shadow-sm"
            >
              <Ban className="w-3.5 h-3.5" />
              {loading ? 'Bloqueando...' : 'Bloquear IP'}
            </button>
          </div>
        </form>

        {/* List of blocked IPs */}
        <div className="p-6 overflow-y-auto flex-1 space-y-3">
          <div className="flex items-center justify-between mb-2">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Historial de IPs Bloqueadas ({blockedIps.length})
            </h4>
            {onRefresh && (
              <button
                onClick={onRefresh}
                className="text-xs text-slate-400 hover:text-slate-200 flex items-center gap-1 transition"
              >
                <RefreshCw className="w-3 h-3" />
                Actualizar
              </button>
            )}
          </div>

          {blockedIps.length === 0 ? (
            <div className="text-center py-10 border border-dashed border-slate-800 rounded-xl bg-slate-900/10">
              <ShieldAlert className="w-10 h-10 text-slate-600 mx-auto mb-2" />
              <p className="text-sm font-medium text-slate-300">No hay IPs bloqueadas en el firewall</p>
              <p className="text-xs text-slate-500 mt-1 max-w-sm mx-auto">
                Cuando expulse una IP desde un incidente o agregue un bloqueo manual, aparecerá aquí con su regla en {firewallInfo.backend_display}.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg overflow-hidden bg-slate-900/20">
              {blockedIps.map((entry) => (
                <div key={entry.id} className="p-3.5 flex items-center justify-between gap-3 hover:bg-slate-900/40 transition">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-bold text-rose-300">{entry.ip_address}</span>
                      {entry.is_active ? (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-medium bg-rose-500/20 text-rose-300 border border-rose-500/30 flex items-center gap-1">
                          <span className="w-1.5 h-1.5 rounded-full bg-rose-400 animate-pulse" />
                          BLOQUEADO ({firewallInfo.backend.toUpperCase()})
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-medium bg-slate-700/40 text-slate-400 border border-slate-700/50">
                          DESBLOQUEADO
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400 truncate mt-0.5">
                      Motivo: <span className="text-slate-300">{entry.reason || 'Sin motivo especificado'}</span>
                    </p>
                    <p className="text-[11px] text-slate-500 font-mono mt-0.5">
                      {new Date(entry.blocked_at).toLocaleString()}
                    </p>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {entry.is_active && (
                      <button
                        onClick={() => handleUnblock(entry.id, entry.ip_address)}
                        className="px-2.5 py-1 text-xs font-medium rounded-lg border border-slate-700 hover:border-emerald-500/50 bg-slate-800 hover:bg-emerald-950/30 text-slate-300 hover:text-emerald-300 transition"
                      >
                        Desbloquear
                      </button>
                    )}
                    <button
                      onClick={() => handleDelete(entry.id, entry.ip_address)}
                      title="Eliminar registro"
                      className="p-1.5 text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 rounded-lg transition"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Footer info note */}
        <div className="px-6 py-3 border-t border-slate-800/80 bg-slate-900/40 flex items-center justify-between text-[11px] text-slate-400">
          <div className="flex items-center gap-1.5">
            <Terminal className="w-3.5 h-3.5 text-blue-400 shrink-0" />
            <span>Sintaxis: <code className="font-mono text-slate-300">{firewallInfo.block_syntax}</code></span>
          </div>
          <button
            onClick={onClose}
            className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg font-medium transition"
          >
            Cerrar
          </button>
        </div>
      </div>
    </div>
  );
}
