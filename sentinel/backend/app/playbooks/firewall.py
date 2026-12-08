"""Firewall and session expulsion playbook for active system-level containment.
Supports UFW (Ubuntu/Debian), Firewalld (Fedora/RHEL/Amazon Linux), and iptables (universal Linux kernel).
"""

import logging
import os
import re
import shutil
import subprocess

logger = logging.getLogger("sentinel.playbooks.firewall")

def get_binary_path(name: str) -> str | None:
    """Finds binary in standard system paths including /usr/sbin and /sbin."""
    path = shutil.which(name)
    if path:
        return path
    for common_dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]:
        candidate = os.path.join(common_dir, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None

def run_command(cmd: list[str], privileged: bool = False) -> subprocess.CompletedProcess:
    """
    Executes a system command.
    If privileged=True and not running as root, attempts execution via sudo -n.
    """
    if privileged and os.geteuid() != 0:
        sudo_cmd = ["sudo", "-n"] + cmd
        try:
            res = subprocess.run(sudo_cmd, capture_output=True, text=True)
            # If sudo succeeded or failed with a command error (not a sudo auth error), return result
            if "password is required" not in res.stderr and "a password is required" not in res.stderr:
                return res
        except Exception as exc:
            logger.debug(f"sudo command '{' '.join(sudo_cmd)}' failed: {exc}")

    return subprocess.run(cmd, capture_output=True, text=True)

def detect_firewall_backend() -> tuple[str, str | None]:
    """
    Detects the best active firewall tool on the host.
    Prioritizes active UFW (Debian/Ubuntu), then active Firewalld (Fedora/RHEL), then iptables.
    Returns (backend_name, binary_path).
    """
    ufw_bin = get_binary_path("ufw")
    if ufw_bin:
        try:
            ufw_state = run_command([ufw_bin, "status"], privileged=True)
            if ufw_state.returncode == 0 and "status: active" in ufw_state.stdout.lower():
                return "ufw", ufw_bin
        except Exception:
            pass

    firewalld_bin = get_binary_path("firewall-cmd")
    if firewalld_bin:
        try:
            state_proc = run_command([firewalld_bin, "--state"], privileged=True)
            if state_proc.returncode == 0:
                return "firewalld", firewalld_bin
        except Exception:
            pass

    iptables_bin = get_binary_path("iptables")
    if iptables_bin:
        return "iptables", iptables_bin

    return "simulated", None

def expel_ip_sessions(ip_address: str) -> tuple[int, list[str]]:
    """
    Terminates active interactive SSH sessions, systemd scopes, TTYs, and socket processes for ip_address.
    Supports Fedora/RHEL/Amazon Linux (loginctl/systemd) and Debian/Ubuntu (who/utmp/ss).
    Returns (count_of_sessions_terminated, list_of_details).
    """
    terminated_count = 0
    details = []
    seen_pids = set()
    found_ttys = set()

    # 1. Systemd loginctl & systemctl session termination (Primary for Fedora, RHEL, CentOS, AL2023)
    loginctl_bin = get_binary_path("loginctl")
    if loginctl_bin:
        try:
            list_proc = run_command([loginctl_bin, "list-sessions", "--no-legend", "--no-pager"], privileged=False)
            if list_proc.returncode == 0:
                for line in list_proc.stdout.strip().splitlines():
                    parts = line.split()
                    if not parts:
                        continue
                    sid = parts[0]

                    # Retrieve structured session properties
                    show_proc = run_command([
                        loginctl_bin, "show-session", sid,
                        "-p", "RemoteHost", "-p", "Remote", "-p", "Leader", "-p", "Scope", "-p", "TTY", "-p", "Name"
                    ], privileged=False)

                    props = {}
                    for prop_line in show_proc.stdout.strip().splitlines():
                        if "=" in prop_line:
                            k, v = prop_line.split("=", 1)
                            props[k.strip()] = v.strip()

                    remote_host = props.get("RemoteHost", "")
                    leader_pid = props.get("Leader", "")
                    scope = props.get("Scope", "")
                    tty = props.get("TTY", "")
                    user_name = props.get("Name", "")

                    # Fallback check against session-status text (handles hostname resolution / IPv6 mappings)
                    status_proc = run_command([loginctl_bin, "session-status", sid, "--no-pager"], privileged=False)
                    status_text = status_proc.stdout

                    is_match = False
                    if remote_host and (ip_address in remote_host or remote_host in ip_address):
                        is_match = True
                    elif ip_address in status_text:
                        is_match = True

                    if is_match:
                        # Terminate session via loginctl
                        term_res = run_command([loginctl_bin, "terminate-session", sid], privileged=True)
                        if term_res.returncode == 0:
                            terminated_count += 1
                            details.append(f"Sesión systemd {sid} (usuario: {user_name}) terminada con loginctl")

                        # Kill the entire cgroup scope to stop all child processes immediately
                        if scope:
                            systemctl_bin = get_binary_path("systemctl")
                            if systemctl_bin:
                                run_command([systemctl_bin, "kill", "--kill-who=all", scope], privileged=True)

                        # Kill leader PID directly with SIGKILL
                        if leader_pid and leader_pid.isdigit():
                            l_pid = int(leader_pid)
                            if l_pid not in seen_pids and l_pid > 1 and l_pid != os.getpid():
                                seen_pids.add(l_pid)
                                kill_res = run_command(["kill", "-9", str(l_pid)], privileged=True)
                                if kill_res.returncode == 0:
                                    terminated_count += 1
                                    details.append(f"Líder de sesión PID {l_pid} terminado con SIGKILL")

                        # Record TTY for terminal-level cleanup
                        if tty:
                            found_ttys.add(tty)
                            run_command(["pkill", "-9", "-t", tty], privileged=True)

        except Exception as exc:
            logger.debug(f"loginctl session expulsion error: {exc}")

    # 2. Active network sockets via ss (terminates the OpenSSH TCP socket connection)
    ss_bin = get_binary_path("ss")
    if ss_bin:
        try:
            # Privileged call allows inspecting sockets owned by root/sshd
            ss_proc = run_command([ss_bin, "-t", "-n", "-p"], privileged=True)
            if ss_proc.returncode == 0:
                for line in ss_proc.stdout.strip().splitlines():
                    if ip_address in line:
                        pids = re.findall(r'pid=(\d+)', line)
                        for pid_str in pids:
                            pid = int(pid_str)
                            if pid not in seen_pids and pid != os.getpid() and pid > 1:
                                seen_pids.add(pid)
                                kill_res = run_command(["kill", "-9", str(pid)], privileged=True)
                                if kill_res.returncode == 0:
                                    terminated_count += 1
                                    details.append(f"Socket de conexión SSH PID {pid} terminado con SIGKILL")
        except Exception as exc:
            logger.debug(f"ss process expulsion error: {exc}")

    # 3. Interactive terminal sessions via 'who' (traditional utmp check)
    who_bin = get_binary_path("who")
    if who_bin:
        try:
            who_proc = run_command([who_bin], privileged=False)
            if who_proc.returncode == 0:
                for line in who_proc.stdout.strip().splitlines():
                    if f"({ip_address})" in line or ip_address in line:
                        match_tty = re.search(r'(pts/\d+|tty\d+)', line)
                        if match_tty:
                            tty_name = match_tty.group(1)
                            found_ttys.add(tty_name)
                            pkill_res = run_command(["pkill", "-9", "-t", tty_name], privileged=True)
                            if pkill_res.returncode == 0:
                                terminated_count += 1
                                details.append(f"Terminal interactivo {tty_name} terminado con SIGKILL")
        except Exception as exc:
            logger.debug(f"who session expulsion error: {exc}")

    # 4. Fallback process inspection: terminate any shells on identified TTYs
    for tty_name in found_ttys:
        clean_tty = tty_name.replace("/dev/", "")
        run_command(["pkill", "-9", "-t", clean_tty], privileged=True)

    # 5. Permission diagnostic if 0 sessions were terminated
    if terminated_count == 0 and os.geteuid() != 0:
        # Check if sudo without password is functional for expulsion
        test_sudo = subprocess.run(["sudo", "-n", "true"], capture_output=True)
        if test_sudo.returncode != 0:
            details.append(
                "Aviso de permisos: No se pudieron terminar procesos de otros usuarios sin root. "
                "Ejecute 'sudo ./setup_sudoers.sh' o inicie Sentinel con 'sudo ./run.sh'."
            )

    return terminated_count, details

def block_ip(ip_address: str, dry_run: bool = False) -> tuple[bool, str]:
    """
    Blocks an attacker IP at system-level using UFW (preferred), Firewalld (Fedora/RHEL), or iptables.
    Returns (success: bool, message: str).
    """
    if dry_run:
        return True, f"[SIMULADO] Regla de firewall para {ip_address}"

    backend, bin_path = detect_firewall_backend()
    cmd_prefix = []
    if os.geteuid() != 0:
        cmd_prefix = ["sudo", "-n"]

    if backend == "ufw" and bin_path:
        try:
            # UFW command: ufw insert 1 deny from <ip> to any
            cmd = cmd_prefix + [bin_path, "insert", "1", "deny", "from", ip_address, "to", "any"]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if proc.returncode == 0:
                msg = f"IP {ip_address} bloqueada exitosamente en UFW (ufw insert 1 deny from {ip_address} to any)."
                logger.info(msg)
                return True, msg
            else:
                err = proc.stderr.strip() or proc.stdout.strip()
                logger.warning(f"UFW execution failed: {err}")
                return False, f"Aviso de permisos UFW: '{err}'. Ejecute con 'sudo ./run.sh' o 'sudo ./setup_sudoers.sh' para aplicar en el kernel."
        except Exception as exc:
            return False, f"Error ejecutando UFW: {exc}"

    elif backend == "firewalld" and bin_path:
        try:
            # Fedora/RHEL Firewalld command: drop source IP
            rule = f"rule family='ipv4' source address='{ip_address}' drop"
            cmd_runtime = cmd_prefix + [bin_path, f"--add-rich-rule={rule}"]
            proc = subprocess.run(cmd_runtime, capture_output=True, text=True)
            if proc.returncode == 0:
                # Also persist permanently across reboots
                cmd_perm = cmd_prefix + [bin_path, "--permanent", f"--add-rich-rule={rule}"]
                subprocess.run(cmd_perm, capture_output=True, text=True)
                msg = f"IP {ip_address} bloqueada exitosamente en Firewalld (Fedora/RHEL)."
                logger.info(msg)
                return True, msg
            else:
                err = proc.stderr.strip() or proc.stdout.strip()
                logger.warning(f"Firewalld execution failed: {err}")
                return False, f"Aviso de permisos Firewalld: '{err}'. Ejecute con 'sudo ./run.sh' o configure sudoers."
        except Exception as exc:
            return False, f"Error ejecutando Firewalld: {exc}"

    elif backend == "iptables" and bin_path:
        try:
            check_cmd = cmd_prefix + [bin_path, "-C", "INPUT", "-s", ip_address, "-j", "DROP"]
            check_proc = subprocess.run(check_cmd, capture_output=True)
            if check_proc.returncode == 0:
                return True, f"La IP {ip_address} ya se encuentra bloqueada en iptables."

            insert_cmd = cmd_prefix + [bin_path, "-I", "INPUT", "-s", ip_address, "-j", "DROP"]
            insert_proc = subprocess.run(insert_cmd, capture_output=True, text=True)
            if insert_proc.returncode == 0:
                msg = f"IP {ip_address} bloqueada exitosamente en iptables (DROP)."
                logger.info(msg)
                return True, msg
            else:
                err = insert_proc.stderr.strip() or insert_proc.stdout.strip()
                return False, f"Aviso de permisos iptables: '{err}'. Ejecute con sudo para aplicar en el kernel."
        except Exception as exc:
            return False, f"Error ejecutando iptables: {exc}"

    return True, f"IP {ip_address} registrada en lista de bloqueo."

def unblock_ip(ip_address: str, dry_run: bool = False) -> tuple[bool, str]:
    """Removes a previously blocked IP from UFW, Firewalld, or iptables."""
    if dry_run:
        return True, f"[SIMULADO] Desbloqueo de {ip_address}"

    backend, bin_path = detect_firewall_backend()
    cmd_prefix = []
    if os.geteuid() != 0:
        cmd_prefix = ["sudo", "-n"]

    if backend == "ufw" and bin_path:
        try:
            cmd = cmd_prefix + [bin_path, "delete", "deny", "from", ip_address, "to", "any"]
            subprocess.run(cmd, capture_output=True, text=True)
            return True, f"Regla de bloqueo eliminada en UFW para {ip_address}."
        except Exception as exc:
            return False, f"Error desbloqueando en UFW: {exc}"

    elif backend == "firewalld" and bin_path:
        try:
            rule = f"rule family='ipv4' source address='{ip_address}' drop"
            cmd_runtime = cmd_prefix + [bin_path, f"--remove-rich-rule={rule}"]
            subprocess.run(cmd_runtime, capture_output=True, text=True)
            cmd_perm = cmd_prefix + [bin_path, "--permanent", f"--remove-rich-rule={rule}"]
            subprocess.run(cmd_perm, capture_output=True, text=True)
            return True, f"Regla de bloqueo eliminada en Firewalld para {ip_address}."
        except Exception as exc:
            return False, f"Error desbloqueando en Firewalld: {exc}"

    elif backend == "iptables" and bin_path:
        try:
            cmd = cmd_prefix + [bin_path, "-D", "INPUT", "-s", ip_address, "-j", "DROP"]
            subprocess.run(cmd, capture_output=True, text=True)
            return True, f"Regla de bloqueo eliminada en iptables para {ip_address}."
        except Exception as exc:
            return False, f"Error desbloqueando en iptables: {exc}"

    return True, f"IP {ip_address} desbloqueada en el sistema."
