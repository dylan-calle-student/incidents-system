"""Intelligent incident analysis and explainability engine with Gemini AI integration in Spanish."""

import json
import logging
from typing import Dict, Any, Tuple
import httpx
from app.config import GEMINI_API_KEY, GEMINI_MODEL

logger = logging.getLogger("sentinel.engine.analyzer")

def evaluate_incident_heuristic(
    event_type: str,
    source_ip: str,
    user_attempted: str | None,
    is_trusted: bool,
    metadata: Dict[str, Any] | None = None
) -> Tuple[int, str, str]:
    """
    Local heuristic rule engine (100% offline baseline) in Spanish.
    """
    metadata = metadata or {}
    
    # Trusted IP check
    if is_trusted:
        if event_type == "UNAUTHORIZED_SSH_LOGIN":
            return (
                10,
                "LOW",
                f"Acceso legítimo: El usuario '{user_attempted or 'desconocido'}' inició sesión exitosamente desde una IP registrada y confiable ({source_ip}). No se requiere ninguna acción."
            )
        elif event_type == "SSH_BRUTE_FORCE":
            return (
                35,
                "LOW",
                f"Anomalía menor: Intentos fallidos de SSH repetidos desde una IP confiable ({source_ip}). Probable error de contraseña por parte del administrador autorizado."
            )
        elif event_type == "PORT_SCAN":
            return (
                25,
                "LOW",
                f"Actividad interna: Detección de sondeo de puertos desde IP confiable ({source_ip}). Probable diagnóstico administrativo o prueba de vulnerabilidad interna."
            )

    # UNTRUSTED / UNREGISTERED IP SCENARIOS
    if event_type == "UNAUTHORIZED_SSH_LOGIN":
        base_score = 85
        factors = [f"La IP de origen {source_ip} NO está registrada en la lista de confianza."]
        
        if user_attempted in ("root", "admin", "administrator"):
            base_score += 10
            factors.append(f"La cuenta objetivo '{user_attempted}' posee privilegios elevados de superusuario / root.")
        else:
            factors.append(f"Cuenta objetivo accedida: '{user_attempted}'.")
            
        if metadata.get("prior_failures", 0) > 0:
            base_score += 5
            factors.append(f"El inicio de sesión fue precedido por {metadata['prior_failures']} intento(s) fallido(s).")

        risk_score = min(100, base_score)
        severity = "CRITICAL"
        
        explanation = (
            "🚨 ALERTA CRÍTICA DE SEGURIDAD: ¡Acceso SSH No Autorizado Detectado!\n"
            f"Detalles: {'; '.join(factors)}\n"
            "Análisis Forense: Una entidad externa ha obtenido acceso a la terminal shell de este VPS sin autorización previa de IP. Se recomienda la rotación inmediata de credenciales y el bloqueo preventivo de la IP."
        )
        return risk_score, severity, explanation

    elif event_type == "SSH_BRUTE_FORCE":
        attempt_count = metadata.get("attempt_count", 5)
        base_score = 65
        factors = [f"Se registraron {attempt_count} intentos fallidos de autenticación en una ventana de 60 segundos."]
        
        if user_attempted in ("root", "admin"):
            base_score += 10
            factors.append("Ataque dirigido contra cuentas administrativas críticas.")
            
        if attempt_count > 15:
            base_score += 15
            factors.append("Patrón de ataque por diccionario de alta velocidad detectado.")

        risk_score = min(95, base_score)
        severity = "HIGH" if risk_score >= 70 else "MEDIUM"
        
        explanation = (
            f"⚠️ ALERTA {severity}: Intento Continuado de Fuerza Bruta SSH.\n"
            f"Detalles: {'; '.join(factors)}\n"
            f"Análisis Forense: Un bot de escaneo hostil está ejecutando ataques de fuerza bruta contra el usuario '{user_attempted or 'root'}' desde la IP {source_ip}."
        )
        return risk_score, severity, explanation

    elif event_type == "PORT_SCAN":
        probed_ports = metadata.get("ports", [22, 80, 443])
        scan_types = metadata.get("scan_types", [])
        window_seconds = metadata.get("window_seconds", 30)
        port_count = len(probed_ports)
        base_score = 60
        factors = [
            f"{port_count} puertos distintos sondeados en {window_seconds}s "
            f"(supera el umbral de ruido de fondo <5): {', '.join(str(p) for p in probed_ports[:8])}"
        ]
        if scan_types:
            factors.append(f"Técnica(s) detectada(s): {', '.join(scan_types)}")

        if port_count > 10:
            base_score += 15
            factors.append("Barrido horizontal amplio de puertos (patrón tipo nmap).")

        risk_score = min(90, base_score)
        severity = "HIGH" if risk_score >= 75 else "MEDIUM"

        explanation = (
            f"🔍 ALERTA {severity}: Detección de Escaneo y Reconocimiento de Puertos.\n"
            f"Detalles: {'; '.join(factors)}\n"
            f"Análisis Forense: Perfilado hostil activo desde la IP {source_ip}, diferenciado del ruido de fondo de Internet por su ráfaga multi-puerto."
        )
        return risk_score, severity, explanation

    elif event_type == "REVERSE_SHELL":
        proc_name = metadata.get("process_name", user_attempted or "bash")
        pid = metadata.get("pid", "desconocido")
        peer_port = metadata.get("peer_port", "desconocido")
        fd = metadata.get("fd", "0")
        explanation = (
            f"🚨 ALERTA CRÍTICA DE SEGURIDAD: ¡Shell Inversa Detectada (Puntuación 100/100)!\n"
            f"Detalles: El proceso '{proc_name}' (PID {pid}, fd={fd}) abrió una conexión TCP saliente hacia {source_ip}:{peer_port}.\n"
            f"Análisis Forense: Una shell interactiva o intérprete con entrada/salida redirigida a un socket de red indica compromiso activo del servidor (Reverse Shell). Ningún flujo legítimo debe ejecutar una shell hacia una IP remota."
        )
        return 100, "CRITICAL", explanation

    return 50, "MEDIUM", f"Actividad sospechosa detectada desde {source_ip} ({event_type})."

# Backward compatibility alias
evaluate_incident = evaluate_incident_heuristic

async def analyze_with_gemini(
    event_type: str,
    source_ip: str,
    user_attempted: str | None,
    is_trusted: bool,
    metadata: Dict[str, Any],
    api_key: str,
    model: str = "gemini-1.5-flash"
) -> Tuple[int, str, str]:
    """
    Sends forensic data to Google Gemini API to obtain deep, contextual risk analysis in Spanish.
    """
    prompt = (
        "Eres un asistente experto en Respuesta a Incidentes de Ciberseguridad especializado en servidores Linux VPS.\n"
        "Analiza el siguiente evento de seguridad y evalúa el nivel de riesgo, severidad y la justificación forense en ESPAÑOL.\n\n"
        f"Tipo de Evento: {event_type}\n"
        f"IP Remota de Origen: {source_ip}\n"
        f"Cuenta de Usuario Objetivo: {user_attempted or 'N/A'}\n"
        f"Estado en Lista Blanca: {'IP DE CONFIANZA REGISTRADA' if is_trusted else 'IP NO REGISTRADA / NO CONFIABLE'}\n"
        f"Método de Autenticación: {metadata.get('auth_method', 'N/A')}\n"
        f"Contexto Adicional: {json.dumps(metadata)}\n\n"
        "Instrucciones:\n"
        "- Si una IP no registrada/no confiable inicia sesión por SSH con éxito, clasifícala como riesgo CRÍTICO.\n"
        "- Responde ÚNICAMENTE en formato JSON válido con el siguiente esquema:\n"
        "{\n"
        '  "risk_score": 95,\n'
        '  "severity": "CRITICAL",\n'
        '  "explanation": "2 a 3 oraciones en español explicando por qué se generó la alerta, el riesgo para el VPS y los pasos inmediatos recomendados para el administrador."\n'
        "}"
    )

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload = {
        "contents": [
            {
                "parts": [{"text": prompt}]
            }
        ],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json"
        }
    }

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            response = await client.post(url, json=payload)
            if response.status_code == 200:
                data = response.json()
                text_content = data["candidates"][0]["content"]["parts"][0]["text"]
                parsed = json.loads(text_content)
                risk_score = int(parsed.get("risk_score", 85))
                severity = str(parsed.get("severity", "CRITICAL")).upper()
                explanation = str(parsed.get("explanation", ""))
                explanation = f"✨ [Análisis IA Gemini]\n{explanation}"
                logger.info(f"Successfully evaluated incident with Gemini AI in Spanish: score={risk_score}, severity={severity}")
                return risk_score, severity, explanation
            else:
                logger.warning(f"Gemini API returned status {response.status_code}: {response.text}")
    except Exception as exc:
        logger.warning(f"Gemini API analysis failed or timed out: {exc}. Falling back to heuristic engine.")

    return evaluate_incident_heuristic(event_type, source_ip, user_attempted, is_trusted, metadata)

async def evaluate_incident_smart(
    event_type: str,
    source_ip: str,
    user_attempted: str | None,
    is_trusted: bool,
    metadata: Dict[str, Any] | None = None,
    api_key: str | None = None,
    model: str | None = None
) -> Tuple[int, str, str]:
    """
    Main evaluation entry point: Uses Gemini AI if available, otherwise heuristic engine.
    """
    key = api_key or GEMINI_API_KEY
    mod = model or GEMINI_MODEL
    if key:
        return await analyze_with_gemini(
            event_type=event_type,
            source_ip=source_ip,
            user_attempted=user_attempted,
            is_trusted=is_trusted,
            metadata=metadata or {},
            api_key=key,
            model=mod
        )
    return evaluate_incident_heuristic(event_type, source_ip, user_attempted, is_trusted, metadata)
