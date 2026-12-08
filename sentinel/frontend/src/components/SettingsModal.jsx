import React, { useState } from 'react';
import { X, Settings, Send, Mail, ShieldAlert, Sparkles } from 'lucide-react';

export default function SettingsModal({ settings, onClose, onSave, onTestTelegram, onTestEmail, onTestGemini }) {
  const [formData, setFormData] = useState({ ...settings });
  const [telegramStatus, setTelegramStatus] = useState(null);
  const [emailStatus, setEmailStatus] = useState(null);
  const [geminiStatus, setGeminiStatus] = useState(null);
  const [saving, setSaving] = useState(false);

  const handleChange = (e) => {
    const { name, value, type, checked } = e.target;
    setFormData((prev) => ({
      ...prev,
      [name]: type === 'checkbox' ? checked : value,
    }));
  };

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    await onSave(formData);
    setSaving(false);
    onClose();
  };

  const handleTestGemini = async () => {
    setGeminiStatus('testing');
    const res = await onTestGemini();
    setGeminiStatus(res.success ? 'success' : 'failed');
    setTimeout(() => setGeminiStatus(null), 4000);
  };

  const handleTestTg = async () => {
    setTelegramStatus('testing');
    const res = await onTestTelegram();
    setTelegramStatus(res.success ? 'success' : 'failed');
    setTimeout(() => setTelegramStatus(null), 4000);
  };

  const handleTestMail = async () => {
    setEmailStatus('testing');
    const res = await onTestEmail();
    setEmailStatus(res.success ? 'success' : 'failed');
    setTimeout(() => setEmailStatus(null), 4000);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
      <div className="bg-[#111827] border border-slate-800 rounded-xl max-w-xl w-full shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800/80 bg-slate-900/40">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-blue-500/10 text-blue-400 border border-blue-500/20">
              <Settings className="w-5 h-5" />
            </div>
            <div>
              <h3 className="font-semibold text-slate-100">Configuración de Playbooks, IA y Alertas</h3>
              <p className="text-xs text-slate-400">Configure la IA Gemini, alertas de Telegram, Correo y mitigación activa</p>
            </div>
          </div>
          <button onClick={onClose} className="p-1 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Body Form */}
        <form onSubmit={handleSave} className="p-6 overflow-y-auto space-y-6 flex-1 text-sm">
          {/* Gemini AI Settings */}
          <div className="space-y-3 bg-gradient-to-br from-indigo-950/30 to-purple-950/20 p-4 rounded-lg border border-indigo-900/40">
            <div className="flex items-center justify-between">
              <h4 className="font-medium text-slate-200 flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-indigo-400" />
                Integración con Google Gemini AI
              </h4>
              <button
                type="button"
                onClick={handleTestGemini}
                disabled={geminiStatus === 'testing' || !formData.gemini_api_key}
                className="px-2.5 py-1 text-xs font-medium rounded bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 transition disabled:opacity-40"
              >
                {geminiStatus === 'testing' ? 'Probando...' : geminiStatus === 'success' ? '✓ IA Conectada!' : geminiStatus === 'failed' ? '✗ Error de Conexión' : 'Probar Conexión IA'}
              </button>
            </div>
            <p className="text-xs text-slate-400">
              Genera explicaciones forenses contextuales en español y calcula el puntaje dinámico de riesgo ante intrusiones.
            </p>
            <div className="space-y-2">
              <div>
                <label className="text-xs text-slate-400 block mb-1">Clave de API de Gemini (API Key)</label>
                <input
                  type="password"
                  name="gemini_api_key"
                  placeholder="AIzaSy..."
                  value={formData.gemini_api_key || ''}
                  onChange={handleChange}
                  className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded-lg text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div>
                <label className="text-xs text-slate-400 block mb-1">Modelo de Gemini</label>
                <input
                  type="text"
                  name="gemini_model"
                  placeholder="gemini-1.5-flash"
                  value={formData.gemini_model || 'gemini-1.5-flash'}
                  onChange={handleChange}
                  className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded-lg text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-indigo-500"
                />
              </div>
            </div>
          </div>

          {/* Telegram Settings */}
          <div className="space-y-3 bg-slate-900/40 p-4 rounded-lg border border-slate-800">
            <div className="flex items-center justify-between">
              <h4 className="font-medium text-slate-200 flex items-center gap-2">
                <Send className="w-4 h-4 text-sky-400" />
                Canal de Alertas por Telegram
              </h4>
              <button
                type="button"
                onClick={handleTestTg}
                disabled={telegramStatus === 'testing' || !formData.telegram_bot_token || !formData.telegram_chat_id}
                className="px-2.5 py-1 text-xs font-medium rounded bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/20 transition disabled:opacity-40"
              >
                {telegramStatus === 'testing' ? 'Enviando...' : telegramStatus === 'success' ? '✓ Enviado con Éxito!' : telegramStatus === 'failed' ? '✗ Error al Enviar' : 'Probar Telegram'}
              </button>
            </div>
            <div className="space-y-2">
              <div>
                <label className="text-xs text-slate-400 block mb-1">Token del Bot (Bot Token)</label>
                <input
                  type="text"
                  name="telegram_bot_token"
                  placeholder="123456789:ABCdefGhIJKlmNoPQRstuVWXyz"
                  value={formData.telegram_bot_token || ''}
                  onChange={handleChange}
                  className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded-lg text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
                />
              </div>
              <div>
                <label className="text-xs text-slate-400 block mb-1">ID de Chat o Canal (Chat ID)</label>
                <input
                  type="text"
                  name="telegram_chat_id"
                  placeholder="ej. -100123456789 o 987654321"
                  value={formData.telegram_chat_id || ''}
                  onChange={handleChange}
                  className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded-lg text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
                />
              </div>
            </div>
          </div>

          {/* Email Settings */}
          <div className="space-y-3 bg-slate-900/40 p-4 rounded-lg border border-slate-800">
            <div className="flex items-center justify-between">
              <h4 className="font-medium text-slate-200 flex items-center gap-2">
                <Mail className="w-4 h-4 text-purple-400" />
                Canal de Alertas por Correo (SMTP)
              </h4>
              <button
                type="button"
                onClick={handleTestMail}
                disabled={emailStatus === 'testing' || !formData.smtp_host || !formData.alert_email_to}
                className="px-2.5 py-1 text-xs font-medium rounded bg-purple-500/10 hover:bg-purple-500/20 text-purple-400 border border-purple-500/20 transition disabled:opacity-40"
              >
                {emailStatus === 'testing' ? 'Enviando...' : emailStatus === 'success' ? '✓ Enviado!' : emailStatus === 'failed' ? '✗ Error al Enviar' : 'Probar Correo'}
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <div className="sm:col-span-2">
                <label className="text-xs text-slate-400 block mb-1">Servidor SMTP</label>
                <input
                  type="text"
                  name="smtp_host"
                  placeholder="smtp.gmail.com"
                  value={formData.smtp_host || ''}
                  onChange={handleChange}
                  className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-purple-500"
                />
              </div>
              <div>
                <label className="text-xs text-slate-400 block mb-1">Puerto</label>
                <input
                  type="number"
                  name="smtp_port"
                  placeholder="587"
                  value={formData.smtp_port || 587}
                  onChange={handleChange}
                  className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-purple-500"
                />
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <div>
                <label className="text-xs text-slate-400 block mb-1">Usuario SMTP</label>
                <input
                  type="text"
                  name="smtp_user"
                  placeholder="admin@dominio.com"
                  value={formData.smtp_user || ''}
                  onChange={handleChange}
                  className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-purple-500"
                />
              </div>
              <div>
                <label className="text-xs text-slate-400 block mb-1">Contraseña SMTP</label>
                <input
                  type="password"
                  name="smtp_password"
                  placeholder="••••••••••••"
                  value={formData.smtp_password || ''}
                  onChange={handleChange}
                  className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-purple-500"
                />
              </div>
            </div>
            <div>
              <label className="text-xs text-slate-400 block mb-1">Correo Electrónico Destinatario</label>
              <input
                type="email"
                name="alert_email_to"
                placeholder="alertas@miempresa.com"
                value={formData.alert_email_to || ''}
                onChange={handleChange}
                className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-purple-500"
              />
            </div>
          </div>

          {/* Active Mitigation & Rules */}
          <div className="space-y-3 bg-slate-900/40 p-4 rounded-lg border border-slate-800">
            <h4 className="font-medium text-slate-200 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-emerald-400" />
              Modo de Respuesta y Mitigación Automática
            </h4>
            <div className="grid grid-cols-1 gap-2">
              {[
                {
                  id: 'strict',
                  title: 'Estricto (Auto-Bloqueo Inmediato)',
                  desc: 'Bloquea la IP atacante en el firewall al instante y notifica por Telegram/Correo.',
                  badge: 'Máxima Defensa',
                  color: 'border-rose-500/50 bg-rose-950/20 text-rose-300',
                },
                {
                  id: 'medium',
                  title: 'Medio (Auto-Bloqueo en 15 min sin acción humana)',
                  desc: 'Notifica de inmediato. Si ningún operador resuelve o confía la IP en 15 minutos, la bloquea automáticamente.',
                  badge: 'Equilibrado',
                  color: 'border-amber-500/50 bg-amber-950/20 text-amber-300',
                },
                {
                  id: 'manual',
                  title: 'Manual (Solo Notificación)',
                  desc: 'Nunca bloquea automáticamente. Solo envía alertas y deja la decisión de bloqueo al administrador.',
                  badge: 'Solo Alertas',
                  color: 'border-sky-500/50 bg-sky-950/20 text-sky-300',
                },
              ].map((mode) => {
                const activeMode = formData.response_mode || (formData.auto_block_enabled ? 'strict' : 'manual');
                const isSelected = activeMode === mode.id;
                return (
                  <label
                    key={mode.id}
                    className={`flex items-start gap-3 p-3 rounded-lg border cursor-pointer transition ${
                      isSelected
                        ? mode.color
                        : 'border-slate-800 bg-slate-950/60 hover:border-slate-700 text-slate-300'
                    }`}
                  >
                    <input
                      type="radio"
                      name="response_mode"
                      value={mode.id}
                      checked={isSelected}
                      onChange={() =>
                        setFormData((prev) => ({
                          ...prev,
                          response_mode: mode.id,
                          auto_block_enabled: mode.id === 'strict',
                        }))
                      }
                      className="mt-1 accent-emerald-500 cursor-pointer"
                    />
                    <div className="flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-xs text-slate-100">{mode.title}</span>
                        <span className="text-[10px] px-2 py-0.5 rounded-full bg-slate-900/80 border border-slate-700 text-slate-300">
                          {mode.badge}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-0.5">{mode.desc}</p>
                    </div>
                  </label>
                );
              })}
            </div>
            <div>
              <div className="flex justify-between text-xs text-slate-400 mb-1">
                <span>Umbral Mínimo de Riesgo para Disparar Alertas</span>
                <span className="font-bold text-slate-200">{formData.min_risk_threshold} / 100</span>
              </div>
              <input
                type="range"
                name="min_risk_threshold"
                min="30"
                max="90"
                step="5"
                value={formData.min_risk_threshold}
                onChange={handleChange}
                className="w-full accent-blue-500 cursor-pointer"
              />
            </div>
          </div>

          {/* Footer Save */}
          <div className="pt-2 flex justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 transition"
            >
              Cancelar
            </button>
            <button
              type="submit"
              disabled={saving}
              className="px-5 py-2 rounded-lg text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white transition shadow disabled:opacity-50"
            >
              Guardar Configuración
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
