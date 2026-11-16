# 🛡️ Sentinel VPS — Intelligent Security Agent

A lightweight, self-hostable intrusion detection and automated response prototype built for small Virtual Private Servers (VPS). Sentinel VPS monitors authentication telemetry and network reconnaissance, scores incident risks using an AI-assisted explainability engine, dispatches real-time alerts via **Telegram** and **Email**, and applies active firewall containment (`iptables`).

This prototype directly implements the objectives from the degree project: **"Sistema Inteligente para Detectar y Responder a Incidentes de Seguridad"** (Universidad Mayor de San Simón).

---

## 🚀 Key Features

- **Unauthorized SSH Access Detection**: Instantly alerts when a successful SSH login originates from an unregistered/untrusted IP address.
- **SSH Brute Force Defense**: Detects rapid repeated authentication failures within a sliding 60-second window.
- **Port Reconnaissance Sweeps**: Identifies horizontal and vertical port scanning probes targeting your VPS services.
- **Telegram & Email Alerts**: Rich Markdown push notifications to your Telegram bot and formatted HTML security reports to your email.
- **AI Explainability Engine**: Provides transparent forensic reasoning (*Why was this incident flagged?*) directly in the dashboard.
- **Trusted IP Allowlist**: One-click registration of administrator home/office IP addresses to avoid false alarms.
- **Active Firewall Containment**: Optional automated IP blocking via `iptables` / `ufw` with safe dry-run fallback.
- **Built-in Attack Simulator**: One-click testing panel to simulate real attack scenarios without endangering live services.
- **Ultra-lightweight Footprint**: Runs on single SQLite file with negligible CPU and < 100MB RAM usage on **Port 9000**.

---

## 📦 Quick Start (Docker)

Deploy Sentinel VPS on any VPS in seconds:

```bash
cd sentinel
docker compose up -d
```

Access the web dashboard in your browser:
👉 **`http://<YOUR_VPS_IP>:9000`** (or `http://localhost:9000` locally).

To stop the agent:
```bash
docker compose down
```

---

## 💻 Quick Start (Without Docker)

You can also run directly on the host using Python 3:

```bash
cd sentinel
./run.sh
```

---

## 🔔 Configuring Alert Channels

In the Web UI, click **Playbooks & Channels** in the top navigation:

### 1. Telegram Alerts
1. Create a bot with [@BotFather](https://t.me/BotFather) on Telegram and copy the **Bot Token**.
2. Start a conversation with your bot or add it to your channel/group.
3. Obtain your Chat ID (e.g., using [@userinfobot](https://t.me/userinfobot)).
4. Enter both in the dashboard and click **Test Telegram**.

### 2. Email Alerts (SMTP)
1. Enter your SMTP Host (e.g., `smtp.gmail.com` or local Postfix), Port (`587`), and credentials (e.g. Gmail App Password).
2. Enter your Recipient Email and click **Test Email**.

---

## ⚡ Testing & Demonstration

Sentinel VPS includes an integrated evaluation testbed directly in the dashboard:
1. **Unauthorized SSH Login**: Simulates an external IP accessing the `root` account.
2. **SSH Brute Force Attack**: Simulates 10 rapid failed password attempts in 60s.
3. **Network Port Scan**: Simulates a multi-port sweep across common VPS ports.

Click any scenario button on the dashboard to observe real-time detection, AI risk scoring, explainability generation, and automated alert delivery.

---

## 📐 Architecture & Project Structure

- `backend/app/main.py`: FastAPI server running on port 9000 with SQLite database.
- `backend/app/engine/analyzer.py`: Forensic risk scoring and explainability rationale engine.
- `backend/app/collectors/auth_collector.py`: Real-time SSH authentication log parser.
- `backend/app/collectors/network_collector.py`: Network port sweep analyzer.
- `backend/app/playbooks/`: Telegram, Email, and iptables firewall dispatchers.
- `frontend/`: Fast, dark-mode Single Page Application built with React, Vite, and TailwindCSS.
