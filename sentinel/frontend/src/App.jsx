import React, { useState, useEffect, useRef } from 'react';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Ban,
  Settings,
  Cpu,
  RefreshCw,
  Clock,
  Terminal,
  Trash2,
  Plus,
  FileText,
  LogOut,
  Eye,
  Volume2,
  VolumeX,
  X
} from 'lucide-react';
import ExplainModal from './components/ExplainModal';
import AllowlistModal from './components/AllowlistModal';
import SettingsModal from './components/SettingsModal';
import SimulationPanel from './components/SimulationPanel';
import BannedIPsModal from './components/BannedIPsModal';
import AnalyticsDashboard, { getCountryFlag } from './components/AnalyticsDashboard';
import SecurityScoreWidget from './components/SecurityScoreWidget';
import IncidentReportModal from './components/IncidentReportModal';
import ThreatMapModal from './components/ThreatMapModal';
import LoginScreen from './components/LoginScreen';

export default function App() {
  const [currentUser, setCurrentUser] = useState(() => {
    try {
      const saved = localStorage.getItem('sentinel_user');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const isAdmin = currentUser?.role === 'admin';

  const handleLogin = (user) => {
    localStorage.setItem('sentinel_user', JSON.stringify(user));
    setCurrentUser(user);
  };

  const handleLogout = () => {
    localStorage.removeItem('sentinel_user');
    setCurrentUser(null);
  };

  const [incidents, setIncidents] = useState([]);
  const [stats, setStats] = useState({
    total_incidents: 0,
    critical_count: 0,
    high_count: 0,
    blocked_ips_count: 0,
    trusted_ips_count: 0,
    system_status: 'SECURE',
  });
  const [trustedIps, setTrustedIps] = useState([]);
  const [blockedIps, setBlockedIps] = useState([]);
  const [settings, setSettings] = useState({});
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [showAllowlist, setShowAllowlist] = useState(false);
  const [showBannedModal, setShowBannedModal] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [filterSeverity, setFilterSeverity] = useState('ALL');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [bannerAlert, setBannerAlert] = useState(null);
  const [analytics, setAnalytics] = useState(null);
  const [analyticsRange, setAnalyticsRange] = useState('24h');
  const [systemHealth, setSystemHealth] = useState(null);
  const [showReport, setShowReport] = useState(false);
  const [showThreatMap, setShowThreatMap] = useState(false);
  const [liveThreatAlert, setLiveThreatAlert] = useState(null);
  const [soundEnabled, setSoundEnabled] = useState(true);
  const lastSeenIncidentIdRef = useRef(null);
  const soundEnabledRef = useRef(true);

  useEffect(() => {
    soundEnabledRef.current = soundEnabled;
  }, [soundEnabled]);

  const playAlertChime = () => {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const now = ctx.currentTime;
      [880, 1174.66].forEach((freq, idx) => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(freq, now + idx * 0.14);
        gain.gain.setValueAtTime(0.001, now + idx * 0.14);
        gain.gain.exponentialRampToValueAtTime(0.12, now + idx * 0.14 + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.001, now + idx * 0.14 + 0.22);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now + idx * 0.14);
        osc.stop(now + idx * 0.14 + 0.24);
      });
    } catch {
      // Ignore audio errors when autoplay is restricted
    }
  };

  // Fetch functions
  const fetchIncidents = async () => {
    try {
      const res = await fetch('/api/incidents');
      if (res.ok) {
        const data = await res.json();
        const maxId = data.reduce((acc, item) => Math.max(acc, item.id || 0), 0);
        if (lastSeenIncidentIdRef.current === null) {
          lastSeenIncidentIdRef.current = maxId;
        } else if (maxId > lastSeenIncidentIdRef.current) {
          const newest = data.find((item) => item.id === maxId);
          lastSeenIncidentIdRef.current = maxId;
          if (newest && !newest.is_resolved) {
            setLiveThreatAlert(newest);
            if (soundEnabledRef.current) {
              playAlertChime();
            }
          }
        }
        setIncidents(data);
      }
    } catch (err) {
      console.error('Error al obtener incidentes:', err);
    }
  };

  const fetchStats = async () => {
    try {
      const res = await fetch('/api/incidents/stats');
      if (res.ok) {
        const data = await res.json();
        setStats(data);
      }
    } catch (err) {
      console.error('Error al obtener estadísticas:', err);
    }
  };

  const fetchTrustedIps = async () => {
    try {
      const res = await fetch('/api/trusted-ips');
      if (res.ok) {
        const data = await res.json();
        setTrustedIps(data);
      }
    } catch (err) {
      console.error('Error al obtener IPs de confianza:', err);
    }
  };

  const fetchSettings = async () => {
    try {
      const res = await fetch('/api/settings');
      if (res.ok) {
        const data = await res.json();
        setSettings(data);
      }
    } catch (err) {
      console.error('Error al obtener configuraciones:', err);
    }
  };

  const fetchBlockedIps = async () => {
    try {
      const res = await fetch('/api/blocked-ips');
      if (res.ok) {
        const data = await res.json();
        setBlockedIps(data);
      }
    } catch (err) {
      console.error('Error al obtener IPs bloqueadas:', err);
    }
  };

  const fetchClientIp = async () => {
    try {
      const res = await fetch('/api/trusted-ips/client-ip');
      if (res.ok) {
        const data = await res.json();
        return data.ip;
      }
    } catch (err) {
      console.error('Error al obtener IP del cliente:', err);
    }
    return '';
  };

  const fetchAnalytics = async (range = analyticsRange) => {
    try {
      const res = await fetch(`/api/incidents/analytics?range=${range}`);
      if (res.ok) {
        const data = await res.json();
        setAnalytics(data);
      }
    } catch (err) {
      console.error('Error al obtener analíticas:', err);
    }
  };

  const handleAnalyticsRangeChange = async (newRange) => {
    setAnalyticsRange(newRange);
    await fetchAnalytics(newRange);
  };

  const fetchSystemHealth = async () => {
    try {
      const res = await fetch('/api/incidents/system-health');
      if (res.ok) {
        const data = await res.json();
        setSystemHealth(data);
      }
    } catch (err) {
      console.error('Error al obtener salud del sistema:', err);
    }
  };

  const reloadAll = async () => {
    setIsRefreshing(true);
    await Promise.all([
      fetchIncidents(),
      fetchStats(),
      fetchTrustedIps(),
      fetchBlockedIps(),
      fetchSettings(),
      fetchAnalytics(analyticsRange),
      fetchSystemHealth(),
    ]);
    setIsRefreshing(false);
  };

  useEffect(() => {
    reloadAll();
    const interval = setInterval(() => {
      fetchIncidents();
      fetchStats();
      fetchBlockedIps();
    }, 3000);
    return () => clearInterval(interval);
  }, []);

  // Actions
  const handleAddTrustedIp = async (ip_address, label) => {
    try {
      const res = await fetch('/api/trusted-ips', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip_address, label }),
      });
      if (res.ok) {
        await fetchTrustedIps();
        await fetchStats();
      }
    } catch (err) {
      console.error('Error al agregar IP de confianza:', err);
    }
  };

  const handleDeleteTrustedIp = async (id) => {
    try {
      const res = await fetch(`/api/trusted-ips/${id}`, { method: 'DELETE' });
      if (res.ok) {
        await fetchTrustedIps();
        await fetchStats();
      }
    } catch (err) {
      console.error('Error al eliminar IP de confianza:', err);
    }
  };

  const handleExpelIp = async (ip_address, incidentId = null) => {
    if (!window.confirm(`¿Confirmar expulsión de la IP ${ip_address}?\n\n- Se cerrarán inmediatamente todas sus sesiones activas de SSH (SIGKILL).\n- Se bloqueará la IP en el firewall del sistema (UFW / Firewalld).`)) {
      return;
    }
    try {
      const res = await fetch('/api/blocked-ips/expel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip_address, incident_id: incidentId }),
      });
      const data = await res.json();
      setBannerAlert(data.message);
      setTimeout(() => setBannerAlert(null), 6000);
      await reloadAll();
    } catch (err) {
      console.error('Error al expulsar IP:', err);
    }
  };

  const handleManualBlock = async (ip_address, reason) => {
    try {
      const res = await fetch('/api/blocked-ips', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip_address, reason }),
      });
      const data = await res.json();
      await reloadAll();
      return data;
    } catch (err) {
      console.error('Error al bloquear IP:', err);
      return { message: 'Error al conectar con la API' };
    }
  };

  const handleUnblockIp = async (id) => {
    try {
      const res = await fetch(`/api/blocked-ips/${id}/unblock`, { method: 'POST' });
      const data = await res.json();
      await reloadAll();
      return data;
    } catch (err) {
      console.error('Error al desbloquear IP:', err);
      return { message: 'Error al desbloquear IP' };
    }
  };

  const handleDeleteBlocked = async (id) => {
    try {
      await fetch(`/api/blocked-ips/${id}`, { method: 'DELETE' });
      await reloadAll();
    } catch (err) {
      console.error('Error al eliminar bloqueo de IP:', err);
    }
  };

  const handleSaveSettings = async (newSettings) => {
    try {
      await fetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newSettings),
      });
      await fetchSettings();
    } catch (err) {
      console.error('Error al guardar configuraciones:', err);
    }
  };

  const handleTestTelegram = async () => {
    try {
      const res = await fetch('/api/settings/test-telegram', { method: 'POST' });
      return await res.json();
    } catch (err) {
      return { success: false };
    }
  };

  const handleTestEmail = async () => {
    try {
      const res = await fetch('/api/settings/test-email', { method: 'POST' });
      return await res.json();
    } catch (err) {
      return { success: false };
    }
  };

  const handleTestGemini = async () => {
    try {
      const res = await fetch('/api/settings/test-gemini', { method: 'POST' });
      return await res.json();
    } catch (err) {
      return { success: false };
    }
  };

  const handleDeleteIncident = async (id) => {
    try {
      await fetch(`/api/incidents/${id}`, { method: 'DELETE' });
      await reloadAll();
    } catch (err) {
      console.error('Error al eliminar incidente:', err);
    }
  };

  // Simulations
  const handleSimulateUnauthorized = async () => {
    await fetch('/api/simulate/unauthorized-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip_address: '198.51.100.42', user: 'root' }),
    });
    await reloadAll();
  };

  const handleSimulateBruteForce = async () => {
    await fetch('/api/simulate/brute-force', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip_address: '203.0.113.88', user: 'admin', attempts: 10 }),
    });
    await reloadAll();
  };

  const handleSimulatePortScan = async () => {
    await fetch('/api/simulate/port-scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip_address: '192.0.2.77', ports: [21, 22, 23, 80, 443, 3306, 8080] }),
    });
    await reloadAll();
  };

  const severityMap = {
    CRITICAL: 'CRÍTICO',
    HIGH: 'ALTO',
    MEDIUM: 'MEDIO',
    LOW: 'BAJO',
  };

  const eventMap = {
    UNAUTHORIZED_SSH_LOGIN: 'Acceso SSH No Autorizado',
    SSH_BRUTE_FORCE: 'Fuerza Bruta SSH',
    PORT_SCAN: 'Escaneo de Puertos de Red',
    REVERSE_SHELL: 'Shell Inversa Detectada',
  };

  const filteredIncidents = incidents.filter((item) => {
    if (filterSeverity === 'ALL') return true;
    return item.severity === filterSeverity;
  });

  if (!currentUser) {
    return <LoginScreen onLogin={handleLogin} />;
  }

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100 flex flex-col font-sans">
      {/* Top Navigation */}
      <header className="border-b border-slate-800/80 bg-[#0d1322]/80 backdrop-blur sticky top-0 z-40 print:hidden">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-gradient-to-br from-red-500 to-amber-600 text-white shadow-lg shadow-red-500/20">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="font-bold text-base tracking-tight text-white">Sentinel VPS</h1>
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 font-mono">v1.0</span>
              </div>
              <p className="text-[11px] text-slate-400">Detección y Respuesta a Incidentes en Servidores</p>
            </div>
          </div>

          {/* Action buttons */}
          <div className="flex items-center gap-2 flex-wrap">
            {isAdmin ? (
              <>
                <button
                  onClick={() => setShowAllowlist(true)}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800/80 hover:bg-slate-700 text-slate-200 border border-slate-700/60 transition flex items-center gap-1.5"
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                  IPs Confiables ({stats.trusted_ips_count})
                </button>
                <button
                  onClick={() => setShowBannedModal(true)}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-rose-950/40 hover:bg-rose-900/60 text-rose-300 border border-rose-500/40 transition flex items-center gap-1.5 shadow-sm"
                >
                  <Ban className="w-3.5 h-3.5 text-rose-400" />
                  IPs Bloqueadas ({stats.blocked_ips_count})
                </button>
              </>
            ) : (
              <span className="px-2.5 py-1 rounded-lg text-xs font-medium bg-amber-500/10 text-amber-300 border border-amber-500/30 flex items-center gap-1.5">
                <Eye className="w-3.5 h-3.5" />
                Solo lectura ({currentUser.email})
              </span>
            )}
            <button
              onClick={() => setShowReport(true)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium bg-blue-600/20 hover:bg-blue-600/30 text-blue-300 border border-blue-500/30 transition flex items-center gap-1.5"
            >
              <FileText className="w-3.5 h-3.5 text-blue-400" />
              Reporte PDF
            </button>
            {isAdmin && (
              <button
                onClick={() => setShowSettings(true)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800/80 hover:bg-slate-700 text-slate-200 border border-slate-700/60 transition flex items-center gap-1.5"
              >
                <Settings className="w-3.5 h-3.5 text-blue-400" />
                Playbooks, IA y Alertas
              </button>
            )}
            <button
              onClick={() => setSoundEnabled((prev) => !prev)}
              className={`p-2 rounded-lg border transition ${
                soundEnabled
                  ? 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10 hover:bg-emerald-500/20'
                  : 'text-slate-500 border-slate-800 hover:text-slate-300 hover:bg-slate-800'
              }`}
              title={soundEnabled ? 'Silenciar alerta sonora' : 'Activar alerta sonora'}
            >
              {soundEnabled ? <Volume2 className="w-3.5 h-3.5" /> : <VolumeX className="w-3.5 h-3.5" />}
            </button>
            <button
              onClick={reloadAll}
              disabled={isRefreshing}
              className="p-2 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 border border-slate-800 transition"
              title="Actualizar datos"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
            </button>
            <button
              onClick={handleLogout}
              className="p-2 rounded-lg text-slate-400 hover:text-rose-300 hover:bg-rose-950/40 border border-slate-800 transition"
              title={`Cerrar sesión (${currentUser.email})`}
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </header>

      {/* Live Real-Time Attack Banner (Toast) */}
      {liveThreatAlert && (
        <div className="bg-gradient-to-r from-red-950/95 via-rose-950/95 to-amber-950/95 border-b border-red-500/60 px-4 py-3 shadow-lg shadow-red-950/50 animate-in fade-in print:hidden">
          <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <span className="relative flex h-3 w-3 shrink-0">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75"></span>
                <span className="relative inline-flex rounded-full h-3 w-3 bg-red-500"></span>
              </span>
              <div className="text-xs">
                <div className="flex flex-wrap items-center gap-2 font-semibold text-red-200">
                  <span>¡AMENAZA DETECTADA EN TIEMPO REAL!</span>
                  <span className="px-2 py-0.5 rounded bg-red-500/20 border border-red-400/40 font-mono text-red-100">
                    {eventMap[liveThreatAlert.event_type] || liveThreatAlert.event_type}
                  </span>
                  <span className="font-mono text-amber-300">IP: {liveThreatAlert.source_ip}</span>
                  <span className="text-slate-300">Riesgo: {liveThreatAlert.risk_score}/100</span>
                </div>
                <p className="text-[11px] text-slate-300 mt-0.5">
                  Acción: <strong className="text-white">{liveThreatAlert.action_taken || 'Analizando...'}</strong>
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                onClick={() => setSelectedIncident(liveThreatAlert)}
                className="px-2.5 py-1 rounded text-xs font-medium bg-indigo-500/20 hover:bg-indigo-500/30 text-indigo-200 border border-indigo-400/40 transition"
              >
                Explicar IA
              </button>
              {isAdmin && !blockedIps.some((b) => b.ip_address === liveThreatAlert.source_ip) && (
                <button
                  onClick={async () => {
                    await handleManualBlock(liveThreatAlert.source_ip, `Bloqueo rápido: ${liveThreatAlert.event_type}`);
                    setLiveThreatAlert(null);
                  }}
                  className="px-2.5 py-1 rounded text-xs font-medium bg-red-600 hover:bg-red-500 text-white transition"
                >
                  Bloquear IP
                </button>
              )}
              <button
                onClick={() => setLiveThreatAlert(null)}
                className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800/60 transition"
                title="Descartar aviso"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Expulsion and containment feedback alert */}
      {bannerAlert && (
        <div className="bg-rose-950/80 border-b border-rose-500/40 px-4 py-2.5 text-center text-xs text-rose-200 flex items-center justify-center gap-2 animate-in fade-in">
          <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
          <span className="font-medium">{bannerAlert}</span>
        </div>
      )}

      {/* Main Content */}
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6 flex-1 w-full print:hidden">
        {/* Status & Stats Overview Cards */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div className="bg-[#111827] border border-slate-800 p-4 rounded-xl shadow-sm">
            <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
              <span>Estado del Sistema</span>
              <span className={`w-2 h-2 rounded-full ${stats.critical_count > 0 ? 'bg-red-500 animate-ping' : 'bg-emerald-500'}`} />
            </div>
            <span className={`text-base font-bold ${stats.critical_count > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
              {stats.critical_count > 0 ? 'Alerta de Intrusión Activa' : 'Sistema Protegido'}
            </span>
          </div>

          <div className="bg-[#111827] border border-slate-800 p-4 rounded-xl shadow-sm">
            <span className="text-xs text-slate-400 block mb-1">Total de Incidentes</span>
            <span className="text-2xl font-bold text-slate-100">{stats.total_incidents}</span>
          </div>

          <div className="bg-[#111827] border border-slate-800 p-4 rounded-xl shadow-sm">
            <span className="text-xs text-slate-400 block mb-1">Alertas Críticas</span>
            <span className="text-2xl font-bold text-red-400">{stats.critical_count}</span>
          </div>

          <div className="bg-[#111827] border border-slate-800 p-4 rounded-xl shadow-sm">
            <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
              <span>Bloqueos en Firewall</span>
              <Ban className="w-3.5 h-3.5 text-amber-500" />
            </div>
            <span className="text-2xl font-bold text-amber-400">{stats.blocked_ips_count}</span>
          </div>
        </div>

        {/* Security Score & Lightweight Resource Footprint */}
        <SecurityScoreWidget health={systemHealth} />

        {/* Analytics Charts & GeoIP Origins */}
        <AnalyticsDashboard
          analytics={analytics}
          range={analyticsRange}
          onRangeChange={handleAnalyticsRangeChange}
          onOpenThreatMap={() => setShowThreatMap(true)}
        />

        {/* Attack Simulator Box (Admin only) */}
        {isAdmin && (
          <SimulationPanel
            onSimulateUnauthorized={handleSimulateUnauthorized}
            onSimulateBruteForce={handleSimulateBruteForce}
            onSimulatePortScan={handleSimulatePortScan}
          />
        )}

        {/* Incident Feed Header & Filters */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2">
          <div>
            <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
              <Terminal className="w-4 h-4 text-slate-400" />
              Telemetría de Seguridad y Flujo de Incidentes en Tiempo Real
            </h2>
            <p className="text-xs text-slate-400">Detección continua sobre registros de autenticación SSH y sondas de red de la VPS</p>
          </div>

          <div className="flex items-center gap-1.5 bg-slate-900/60 p-1 rounded-lg border border-slate-800 text-xs">
            {[
              { id: 'ALL', label: 'TODOS' },
              { id: 'CRITICAL', label: 'CRÍTICO' },
              { id: 'HIGH', label: 'ALTO' },
              { id: 'MEDIUM', label: 'MEDIO' },
            ].map(({ id, label }) => (
              <button
                key={id}
                onClick={() => setFilterSeverity(id)}
                className={`px-3 py-1 rounded-md font-medium transition ${
                  filterSeverity === id ? 'bg-slate-800 text-white shadow' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* Incident List */}
        {filteredIncidents.length === 0 ? (
          <div className="bg-[#111827] border border-slate-800/80 rounded-xl p-12 text-center">
            <div className="w-12 h-12 rounded-full bg-emerald-500/10 text-emerald-400 flex items-center justify-center mx-auto mb-3">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <h3 className="font-medium text-slate-200 text-sm">No se Detectaron Incidentes de Seguridad</h3>
            <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
              Su servidor VPS se encuentra limpio. Utilice el simulador de arriba para probar la detección, el análisis de IA y el despacho de alertas.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {filteredIncidents.map((incident) => {
              const isCrit = incident.severity === 'CRITICAL';
              const isHigh = incident.severity === 'HIGH';
              const badgeStyle = isCrit
                ? 'bg-red-500/10 text-red-400 border-red-500/20'
                : isHigh
                ? 'bg-orange-500/10 text-orange-400 border-orange-500/20'
                : 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20';

              const severityEs = severityMap[incident.severity] || incident.severity;
              const eventTitle = eventMap[incident.event_type] || incident.event_type;
              const geo = analytics?.geo_map?.[incident.source_ip];

              return (
                <div
                  key={incident.id}
                  className={`bg-[#111827] border transition rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
                    isCrit ? 'border-red-500/30 bg-red-500/[0.02]' : 'border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-start gap-3.5">
                    <div className={`p-2 rounded-lg mt-0.5 border ${badgeStyle}`}>
                      <ShieldAlert className="w-4 h-4" />
                    </div>
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`text-[11px] font-semibold uppercase px-2 py-0.5 rounded border ${badgeStyle}`}>
                          {severityEs}
                        </span>
                        <span className="font-semibold text-sm text-slate-200">{eventTitle}</span>
                        <span className="text-xs font-mono font-medium text-slate-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                          IP: <strong className="text-red-400">{incident.source_ip}</strong>
                        </span>
                        {geo && (
                          <span
                            className="text-xs text-slate-300 bg-slate-800/70 px-2 py-0.5 rounded border border-slate-700/60 flex items-center gap-1"
                            title={geo.isp || geo.country}
                          >
                            <span>{getCountryFlag(geo.country_code)}</span>
                            <span>{geo.city ? `${geo.city}, ${geo.country}` : geo.country}</span>
                          </span>
                        )}
                        {incident.user_attempted && (
                          <span className="text-xs text-slate-400 font-mono">
                            usuario: <strong className="text-slate-300">{incident.user_attempted}</strong>
                          </span>
                        )}
                      </div>

                      <p className="text-xs text-slate-400 line-clamp-1 max-w-2xl font-sans">
                        {incident.explanation.split('\n')[0]}
                      </p>

                      <div className="flex items-center gap-3 text-[11px] text-slate-500 pt-1">
                        <span className="flex items-center gap-1">
                          <Clock className="w-3 h-3" />
                          {new Date(incident.timestamp).toLocaleString('es-ES')}
                        </span>
                        <span>•</span>
                        <span className="text-emerald-400 font-mono font-medium">
                          Acciones: {incident.action_taken || 'REGISTRADO'}
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* Actions & Buttons */}
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      onClick={() => setSelectedIncident(incident)}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium bg-blue-500/10 hover:bg-blue-500/20 text-blue-400 border border-blue-500/20 transition flex items-center gap-1.5"
                    >
                      <Cpu className="w-3.5 h-3.5" />
                      Explicar (IA)
                    </button>
                    {isAdmin && (
                      <>
                        <button
                          onClick={() => handleExpelIp(incident.source_ip, incident.id)}
                          className="px-2.5 py-1.5 rounded-lg text-xs font-medium bg-rose-950/60 hover:bg-rose-900 text-rose-300 border border-rose-600/40 hover:border-rose-500 transition flex items-center gap-1.5 shadow-sm"
                          title="Expulsar sesiones activas de esta IP y bloquearla en el firewall del sistema"
                        >
                          <Ban className="w-3.5 h-3.5 text-rose-400" />
                          <span>Expulsar IP</span>
                        </button>
                        <button
                          onClick={() => handleAddTrustedIp(incident.source_ip, `Agregada desde ${eventTitle}`)}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-emerald-400 hover:bg-emerald-500/10 border border-slate-800 transition"
                          title="Agregar IP a Lista Confiable (Allowlist)"
                        >
                          <Plus className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => handleDeleteIncident(incident.id)}
                          className="p-1.5 rounded-lg text-slate-500 hover:text-red-400 hover:bg-red-500/10 border border-slate-800 transition"
                          title="Eliminar Incidente"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-800/80 py-4 text-center text-xs text-slate-500 print:hidden">
        Sentinel VPS — Prototipo de Trabajo de Grado • Universidad Mayor de San Simón • Puerto 9000
      </footer>

      {/* Modals */}
      {selectedIncident && (
        <ExplainModal
          incident={selectedIncident}
          onClose={() => setSelectedIncident(null)}
          onTrustIp={(ip) => handleAddTrustedIp(ip, 'Autorizada desde modal de explicación')}
          onExpelIp={handleExpelIp}
        />
      )}

      {showAllowlist && (
        <AllowlistModal
          trustedIps={trustedIps}
          onClose={() => setShowAllowlist(false)}
          onAddIp={handleAddTrustedIp}
          onDeleteIp={handleDeleteTrustedIp}
          onFetchClientIp={fetchClientIp}
        />
      )}

      {showBannedModal && (
        <BannedIPsModal
          blockedIps={blockedIps}
          onClose={() => setShowBannedModal(false)}
          onUnblockIp={handleUnblockIp}
          onDeleteBlocked={handleDeleteBlocked}
          onManualBlock={handleManualBlock}
          onRefresh={fetchBlockedIps}
        />
      )}

      {showSettings && (
        <SettingsModal
          settings={settings}
          onClose={() => setShowSettings(false)}
          onSave={handleSaveSettings}
          onTestTelegram={handleTestTelegram}
          onTestEmail={handleTestEmail}
          onTestGemini={handleTestGemini}
        />
      )}

      {showReport && <IncidentReportModal onClose={() => setShowReport(false)} />}

      {showThreatMap && (
        <ThreatMapModal
          analytics={analytics}
          incidents={incidents}
          onClose={() => setShowThreatMap(false)}
        />
      )}
    </div>
  );
}
