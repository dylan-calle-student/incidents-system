import React, { useEffect, useMemo, useState } from 'react';
import { geoNaturalEarth1, geoPath, geoGraticule10 } from 'd3-geo';
import { feature } from 'topojson-client';
import worldData from 'world-atlas/countries-110m.json';
import { X, Globe, Shield, Radio, Crosshair, Waves } from 'lucide-react';
import { getCountryFlag } from './AnalyticsDashboard';

const MAP_WIDTH = 960;
const MAP_HEIGHT = 480;

// Protected Sentinel VPS node coordinates (Cochabamba, Bolivia)
const SERVER_NODE = {
  name: 'Sentinel VPS (Servidor Protegido)',
  coords: [-66.1568, -17.3895],
};

const SEVERITY_COLORS = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#38bdf8',
};

export default function ThreatMapModal({ analytics, incidents = [], onClose }) {
  const [hoveredNode, setHoveredNode] = useState(null);
  const [showNoise, setShowNoise] = useState(false);
  const [noiseData, setNoiseData] = useState(null);
  const [loadingNoise, setLoadingNoise] = useState(false);

  useEffect(() => {
    if (!showNoise || noiseData) return;
    const loadNoise = async () => {
      setLoadingNoise(true);
      try {
        const res = await fetch('/api/incidents/internet-noise');
        if (res.ok) {
          setNoiseData(await res.json());
        }
      } catch (err) {
        console.error('Error al obtener ruido de internet:', err);
      } finally {
        setLoadingNoise(false);
      }
    };
    loadNoise();
  }, [showNoise, noiseData]);

  const { countries, graticulePath, projection } = useMemo(() => {
    const proj = geoNaturalEarth1()
      .scale(175)
      .translate([MAP_WIDTH / 2, MAP_HEIGHT / 2 + 15]);
    const pathGen = geoPath(proj);
    const geoCountries = feature(worldData, worldData.objects.countries).features;
    const grat = pathGen(geoGraticule10());
    return {
      countries: geoCountries.map((c, idx) => ({
        id: c.id || idx,
        d: pathGen(c),
      })),
      graticulePath: grat,
      projection: proj,
    };
  }, []);

  const serverXY = projection(SERVER_NODE.coords);

  // Build unique attacker nodes from incidents + geo_map coordinates
  const attackerNodes = useMemo(() => {
    const geoMap = analytics?.geo_map || {};
    const byIp = new Map();

    for (const inc of incidents) {
      const ip = inc.source_ip;
      const geo = geoMap[ip];
      if (!geo || geo.lat == null || geo.lon == null) continue;

      const existing = byIp.get(ip);
      const sev = (inc.severity || 'MEDIUM').toUpperCase();
      if (!existing) {
        byIp.set(ip, {
          ip,
          country: geo.country,
          country_code: geo.country_code,
          city: geo.city,
          isp: geo.isp,
          coords: [geo.lon, geo.lat],
          count: 1,
          severity: sev,
          lastEvent: inc.event_type,
        });
      } else {
        existing.count += 1;
        if (sev === 'CRITICAL') existing.severity = 'CRITICAL';
      }
    }

    return Array.from(byIp.values())
      .map((node) => {
        const xy = projection(node.coords);
        if (!xy) return null;
        // Curved quadratic Bezier arc control point
        const midX = (xy[0] + serverXY[0]) / 2;
        const midY = (xy[1] + serverXY[1]) / 2 - Math.abs(xy[0] - serverXY[0]) * 0.18 - 25;
        return {
          ...node,
          xy,
          arcPath: `M ${xy[0]} ${xy[1]} Q ${midX} ${midY} ${serverXY[0]} ${serverXY[1]}`,
          color: SEVERITY_COLORS[node.severity] || '#ef4444',
        };
      })
      .filter(Boolean);
  }, [analytics, incidents, projection, serverXY]);

  const topCountries = analytics?.top_countries || [];

  const projectedNoiseNodes = useMemo(() => {
    if (!showNoise || !noiseData?.noise_nodes) return [];
    return noiseData.noise_nodes
      .map((node) => {
        const xy = projection([node.lon, node.lat]);
        if (!xy) return null;
        const midX = (xy[0] + serverXY[0]) / 2;
        const midY = (xy[1] + serverXY[1]) / 2 - Math.abs(xy[0] - serverXY[0]) * 0.14 - 18;
        return {
          ...node,
          isNoise: true,
          xy,
          arcPath: `M ${xy[0]} ${xy[1]} Q ${midX} ${midY} ${serverXY[0]} ${serverXY[1]}`,
          color: '#38bdf8',
        };
      })
      .filter(Boolean);
  }, [showNoise, noiseData, projection, serverXY]);

  return (
    <div className="fixed inset-0 z-50 bg-black/85 backdrop-blur-md flex items-center justify-center p-3 sm:p-6">
      <div className="bg-[#070b14] border border-cyan-500/30 rounded-2xl w-full max-w-6xl max-h-[92vh] flex flex-col shadow-2xl shadow-cyan-950/50 overflow-hidden">
        {/* Top Bar */}
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-800/90 bg-[#0b1220]">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
              <Globe className="w-4 h-4 animate-pulse" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-bold text-slate-100 tracking-wide">
                  Mapa Global de Amenazas en Vivo
                </h2>
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-red-500/15 text-red-400 border border-red-500/30 font-mono flex items-center gap-1">
                  <Radio className="w-2.5 h-2.5 animate-ping" />
                  LIVE
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Visualización de vectores de ataque entrantes hacia {SERVER_NODE.name}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={() => setShowNoise((prev) => !prev)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition flex items-center gap-1.5 ${
                showNoise
                  ? 'bg-sky-500/20 text-sky-300 border-sky-400/50 shadow-sm shadow-sky-500/10'
                  : 'bg-slate-800/80 hover:bg-slate-800 text-slate-300 border-slate-700'
              }`}
              title="Mostrar tráfico de fondo y escaneos pasivos de Internet (no son amenazas)"
            >
              <Waves className="w-3.5 h-3.5 text-sky-400" />
              <span>{loadingNoise ? 'Cargando ruido...' : 'Mostrar Ruido'}</span>
            </button>
            <button
              onClick={onClose}
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Main Map + Side Feed */}
        <div className="grid grid-cols-1 lg:grid-cols-4 flex-1 overflow-hidden">
          {/* Interactive SVG Cyber Map */}
          <div className="lg:col-span-3 relative bg-[#050911] flex items-center justify-center overflow-hidden p-2">
            {/* Subtle radial glow */}
            <div className="absolute inset-0 bg-[radial-gradient(circle_at_center,rgba(6,182,212,0.08)_0%,transparent_70%)] pointer-events-none" />

            <svg
              viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
              className="w-full h-auto max-h-[65vh] select-none"
            >
              <defs>
                <filter id="glowLine" x="-20%" y="-20%" width="140%" height="140%">
                  <feGaussianBlur stdDeviation="2.5" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              {/* Graticule grid */}
              {graticulePath && (
                <path d={graticulePath} fill="none" stroke="#0f1f35" strokeWidth="0.5" />
              )}

              {/* Countries */}
              <g>
                {countries.map((c) => (
                  <path
                    key={c.id}
                    d={c.d}
                    fill="#111d32"
                    stroke="#1e3a5f"
                    strokeWidth="0.6"
                    className="hover:fill-[#172844] transition-colors"
                  />
                ))}
              </g>

              {/* Background Internet Noise Arcs (Non-threat) */}
              {showNoise && (
                <g>
                  {projectedNoiseNodes.map((node) => (
                    <path
                      key={`noise-arc-${node.ip}`}
                      d={node.arcPath}
                      fill="none"
                      stroke="#38bdf8"
                      strokeOpacity="0.35"
                      strokeWidth="1.1"
                      strokeDasharray="3 5"
                    />
                  ))}
                </g>
              )}

              {/* Attack Arcs */}
              <g filter="url(#glowLine)">
                {attackerNodes.map((node) => (
                  <g key={`arc-${node.ip}`}>
                    {/* Static faint base arc */}
                    <path
                      d={node.arcPath}
                      fill="none"
                      stroke={node.color}
                      strokeOpacity="0.22"
                      strokeWidth="1.2"
                    />
                    {/* Animated flowing laser arc */}
                    <path
                      d={node.arcPath}
                      fill="none"
                      stroke={node.color}
                      strokeWidth="2"
                      strokeLinecap="round"
                      className="threat-arc-animated"
                    />
                  </g>
                ))}
              </g>

              {/* Protected VPS Target Node */}
              {serverXY && (
                <g transform={`translate(${serverXY[0]}, ${serverXY[1]})`}>
                  <circle r="14" fill="#10b981" fillOpacity="0.18">
                    <animate attributeName="r" values="8;18;8" dur="2.4s" repeatCount="indefinite" />
                    <animate attributeName="opacity" values="0.6;0.1;0.6" dur="2.4s" repeatCount="indefinite" />
                  </circle>
                  <circle r="5" fill="#10b981" stroke="#ecfdf5" strokeWidth="1.5" />
                  <text
                    y="16"
                    textAnchor="middle"
                    fill="#6ee7b7"
                    fontSize="10"
                    fontWeight="bold"
                    className="font-mono"
                  >
                    SENTINEL VPS
                  </text>
                </g>
              )}

              {/* Background Internet Noise Origin Nodes */}
              {showNoise &&
                projectedNoiseNodes.map((node) => (
                  <g
                    key={`noise-node-${node.ip}`}
                    transform={`translate(${node.xy[0]}, ${node.xy[1]})`}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredNode(node)}
                    onMouseLeave={() => setHoveredNode(null)}
                  >
                    <circle r="7" fill="#38bdf8" fillOpacity="0.15" />
                    <circle r="3" fill="#38bdf8" stroke="#bae6fd" strokeWidth="1" />
                  </g>
                ))}

              {/* Attacker Origin Nodes */}
              {attackerNodes.map((node) => (
                <g
                  key={`node-${node.ip}`}
                  transform={`translate(${node.xy[0]}, ${node.xy[1]})`}
                  className="cursor-pointer"
                  onMouseEnter={() => setHoveredNode(node)}
                  onMouseLeave={() => setHoveredNode(null)}
                >
                  <circle r="10" fill={node.color} fillOpacity="0.25">
                    <animate attributeName="r" values="5;14;5" dur="1.8s" repeatCount="indefinite" />
                    <animate attributeName="opacity" values="0.8;0.1;0.8" dur="1.8s" repeatCount="indefinite" />
                  </circle>
                  <circle r="4.5" fill={node.color} stroke="#ffffff" strokeWidth="1.2" />
                  <text
                    y="-9"
                    textAnchor="middle"
                    fill="#e2e8f0"
                    fontSize="9.5"
                    fontWeight="600"
                  >
                    {node.country}
                  </text>
                </g>
              ))}
            </svg>

            {/* Hover Tooltip Card */}
            {hoveredNode && (
              <div className="absolute bottom-4 left-4 bg-[#0f172a]/95 border border-slate-700 rounded-xl p-3 text-xs shadow-xl max-w-xs pointer-events-none">
                <div className="flex items-center gap-2 font-bold text-slate-100 mb-1">
                  <span className="text-base">{getCountryFlag(hoveredNode.country_code)}</span>
                  <span>
                    {hoveredNode.city ? `${hoveredNode.city}, ${hoveredNode.country}` : hoveredNode.country}
                  </span>
                  {hoveredNode.isNoise && (
                    <span className="text-[9px] px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-300 border border-sky-500/30 font-mono">
                      RUIDO
                    </span>
                  )}
                </div>
                <div className="text-slate-400 font-mono text-[11px]">IP: {hoveredNode.ip}</div>
                {hoveredNode.isNoise ? (
                  <div className="text-sky-300 text-[11px] mt-0.5">
                    {hoveredNode.sample_event} (No es amenaza)
                  </div>
                ) : (
                  <div className="text-slate-400 text-[11px] mt-0.5">
                    Incidentes: <strong className="text-red-400">{hoveredNode.count}</strong> • Severidad:{' '}
                    <strong className="text-slate-200">{hoveredNode.severity}</strong>
                  </div>
                )}
              </div>
            )}

            {/* Legend */}
            <div className="absolute top-3 left-3 flex flex-wrap items-center gap-3 bg-[#0b1220]/85 border border-slate-800 rounded-lg px-3 py-1.5 text-[10px] text-slate-300">
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-red-500" /> Crítico
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-orange-500" /> Alto
              </span>
              {showNoise && (
                <span className="flex items-center gap-1.5 text-sky-300">
                  <span className="w-2 h-2 rounded-full bg-sky-400" /> Ruido de Internet
                </span>
              )}
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-emerald-500" /> Servidor Protegido
              </span>
            </div>
          </div>

          {/* Right Live Threat Feed & Country Summary */}
          <div className="border-t lg:border-t-0 lg:border-l border-slate-800 bg-[#0b1220] p-4 flex flex-col gap-4 overflow-y-auto max-h-[30vh] lg:max-h-none">
            <div>
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
                <Crosshair className="w-3.5 h-3.5 text-red-400" />
                Vectores Activos ({attackerNodes.length})
              </h3>
              {attackerNodes.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No hay ataques geolocalizados aún. Ejecuta una simulación en el panel principal para ver las rutas de ataque en vivo.
                </p>
              ) : (
                <div className="space-y-2">
                  {attackerNodes.map((node) => (
                    <div
                      key={node.ip}
                      onMouseEnter={() => setHoveredNode(node)}
                      onMouseLeave={() => setHoveredNode(null)}
                      className="bg-slate-900/80 border border-slate-800 hover:border-slate-700 rounded-lg p-2.5 text-xs transition cursor-pointer"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-200 flex items-center gap-1.5 truncate">
                          <span>{getCountryFlag(node.country_code)}</span>
                          <span className="truncate">{node.country}</span>
                        </span>
                        <span
                          className="text-[10px] px-1.5 py-0.5 rounded font-mono font-bold"
                          style={{
                            color: node.color,
                            backgroundColor: `${node.color}1a`,
                          }}
                        >
                          {node.count}x
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 mt-1 flex items-center justify-between">
                        <span>{node.ip}</span>
                        <span className="text-emerald-400 flex items-center gap-1">
                          <Shield className="w-3 h-3" /> VPS
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {showNoise && noiseData && (
              <div className="pt-2 border-t border-slate-800/80">
                <h3 className="text-xs font-bold uppercase tracking-wider text-sky-400 mb-1 flex items-center gap-1.5">
                  <Waves className="w-3.5 h-3.5" />
                  Ruido de Internet ({projectedNoiseNodes.length})
                </h3>
                <p className="text-[10px] text-slate-500 mb-2">
                  Origen: {noiseData.distro} ({noiseData.is_sample ? 'muestra local' : noiseData.source}) • No son amenazas
                </p>
                <div className="space-y-1.5">
                  {projectedNoiseNodes.slice(0, 6).map((node) => (
                    <div
                      key={`feed-noise-${node.ip}`}
                      onMouseEnter={() => setHoveredNode(node)}
                      onMouseLeave={() => setHoveredNode(null)}
                      className="flex items-center justify-between text-xs text-slate-300 bg-sky-950/20 border border-sky-900/40 rounded-md px-2 py-1 cursor-pointer"
                    >
                      <span className="flex items-center gap-1.5 truncate">
                        <span>{getCountryFlag(node.country_code)}</span>
                        <span className="truncate">{node.country}</span>
                      </span>
                      <span className="font-mono text-[10px] text-sky-300 shrink-0">{node.ip}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {topCountries.length > 0 && (
              <div className="pt-2 border-t border-slate-800/80">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2">
                  Resumen por País
                </h3>
                <div className="space-y-1.5">
                  {topCountries.map((c) => (
                    <div key={c.country} className="flex items-center justify-between text-xs text-slate-300">
                      <span className="flex items-center gap-1.5 truncate">
                        <span>{getCountryFlag(c.country_code)}</span>
                        <span className="truncate">{c.country}</span>
                      </span>
                      <span className="font-mono text-[11px] text-slate-400">
                        {c.count} ({c.percentage}%)
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
