"""
Linux platform adapter.

Handles:
- systemd service management
- POSIX permissions (chmod, chown)
- UFW/nftables firewall
- Linux user/group management
- journald logging
- Paths: /etc, /var/lib, /var/log, /run
"""

import logging
import os
import shutil
import socket
import subprocess

from vnc_remote_secure.core.processes import run_cmd
from vnc_remote_secure.platform.base import PlatformAdapter

logger = logging.getLogger(__name__)


def _provision_desktop_audio(desktop_user, home):
    """Provision multiuser audio routing into the desktop user's home.

    The desktop session runs as an isolated uid while PipeWire runs as
    the service owner, and pipewire-pulse refuses cross-uid clients at
    the socket. The vnc-pulse-proxy systemd unit relays the pulse
    socket through socat running as the owner — this function wires the
    user-level half of that routing on every vnc start, because the
    desktop account is ephemeral and its home may have been wiped:

    - ``~/.vnc/audio-env`` exports ``PULSE_SERVER`` at the proxy
      socket; the xstartup is made to source it (injected into an
      existing file after the shebang, or written fresh when missing)
    - ``~/.config/pulse/cookie`` — pulse auth cookie copied from the
      service owner so libpulse trusts the relayed server

    Everything runs as the desktop user itself through the same
    passwordless ``sudo -u`` the spawn path already uses, so ownership
    is correct by construction. Best-effort: audio must never block
    the desktop from starting.
    """
    import shlex as _shlex

    if not os.path.exists(_PULSE_PROXY_SOCKET):
        return

    def _as_desktop(script, stdin_bytes=None):
        try:
            subprocess.run(
                [
                    "sudo", "-n", "-u", desktop_user,
                    "env", f"HOME={home}", "/bin/sh", "-c", script,
                ],
                input=stdin_bytes,
                capture_output=True,
                timeout=10,
                check=False,
            )
        except Exception as e:  # noqa: BLE001 - provisioning must never break start
            logger.debug("desktop audio provisioning step failed: %s", e)

    env_file = (
        "# Multiuser audio: the desktop session runs as an isolated uid\n"
        "# and pipewire-pulse restricts cross-uid clients at the socket,\n"
        "# so apps emit through the vnc-pulse-proxy relay owned by the\n"
        "# PipeWire user. Without this nothing in the session produces\n"
        "# audio and the stream carries silence.\n"
        f"export PULSE_SERVER=unix:{_PULSE_PROXY_SOCKET}\n"
    ).encode()
    vdir = _shlex.quote(os.path.join(home, ".vnc"))
    _as_desktop(f"mkdir -p {vdir} && cat >{vdir}/audio-env", stdin_bytes=env_file)

    source_line = '[ -f "$HOME/.vnc/audio-env" ] && . "$HOME/.vnc/audio-env"'
    # Inject the sourcing right after the shebang when an xstartup
    # exists but never heard of audio-env; write the known-good session
    # script when the ephemeral user's home came up empty. The sed '1a'
    # form keeps every existing line (custom GDK backend fixes etc.)
    # while guaranteeing the export precedes the exec of Xsession.
    inject = (
        f'if [ -f {vdir}/xstartup ]; then\n'
        f'  grep -q audio-env {vdir}/xstartup 2>/dev/null || '
        f"sed -i '1a {source_line}' {vdir}/xstartup\n"
        f'else\n'
        f'  cat >{vdir}/xstartup && chmod 755 {vdir}/xstartup\n'
        f'fi'
    )
    fresh_xstartup = (
        "#!/bin/sh\n"
        f"{source_line}\n"
        "unset SESSION_MANAGER\n"
        "unset DBUS_SESSION_BUS_ADDRESS\n"
        "export GDK_BACKEND=x11\n"
        "unset WAYLAND_DISPLAY\n"
        "exec /etc/X11/Xsession /usr/bin/startlxde-pi\n"
    ).encode()
    _as_desktop(inject, stdin_bytes=fresh_xstartup)

    cookie_src = os.path.expanduser("~/.config/pulse/cookie")
    try:
        with open(cookie_src, "rb") as fh:
            cookie = fh.read()
    except OSError:
        cookie = b""
    if cookie:
        cdir = _shlex.quote(os.path.join(home, ".config", "pulse"))
        _as_desktop(f"mkdir -p {cdir} && cat >{cdir}/cookie", stdin_bytes=cookie)


def _primary_lan_ip():
    """UDP socket trick for the primary LAN IP (no traffic is
    actually sent — connect() only selects the route/interface)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.connect(("8.8.8.8", 80))
        primary_ip = s.getsockname()[0]
        s.close()
        if primary_ip and not primary_ip.startswith("127."):
            return primary_ip
    except Exception as e:
        logger.debug("LAN IP detection via UDP socket failed: %s", e)
    return None


# Multiuser audio: the pulse socket relay exposed by the
# vnc-pulse-proxy systemd unit. pipewire-pulse rejects cross-uid
# clients at the socket (SO_PEERCRED), so sharing the real socket
# path is not enough — the proxy presents owner credentials.
_PULSE_PROXY_SOCKET = "/run/pulse-shared/proxy"

# Container/hypervisor bridges route only inside the host —
# advertising them as LAN access links sends clients to unreachable
# addresses. VPN interfaces (tailscale*, wg*, zt*, tun/tap*) stay:
# they are real reachability paths.
_VIRTUAL_IFACE_PREFIXES = (
    "docker",
    "br-",
    "veth",
    "virbr",
    "vboxnet",
    "vmnet",
    "lxc",
    "lxd",
    "cni",
    "flannel",
    "kube",
    "weave",
    "cali",
)


def _ip_addr_lan_ips():
    """Parse 'ip addr' output for non-loopback IPv4 addresses on
    physical-ish interfaces."""
    ips = []
    try:
        result = run_cmd(["ip", "addr"], capture_output=True, text=True, timeout=10, check=False)
        iface = ""
        for line in result.stdout.split("\n"):
            stripped = line.strip()
            # Header lines read "N: ifname: <flags>" — veth peers may
            # carry an '@ifX' suffix on the name.
            head = stripped.split(":", 2)
            if len(head) == 3 and head[0].isdigit():
                iface = head[1].strip().split("@", 1)[0]
                continue
            if "inet " in stripped and "127.0.0.1" not in stripped:
                parts = stripped.split()
                # 'ip addr' lines look like: "inet 10.0.0.5/24 brd ..."
                # The address token is the token immediately after 'inet'.
                if (
                    len(parts) >= 2
                    and parts[0] == "inet"
                    and not iface.startswith(_VIRTUAL_IFACE_PREFIXES)
                ):
                    ip = parts[1].split("/")[0]
                    if ip and not ip.startswith("127.") and ip not in ips:
                        ips.append(ip)
    except Exception as e:
        logger.debug("LAN IP detection via 'ip addr' failed: %s", e)
    return ips


class LinuxAdapter(PlatformAdapter):
    """Linux-specific platform operations."""

    def get_platform_info(self):
        """Get platform info."""
        return {
            "platform": "linux",
            "service_manager": "systemd",
            "firewall": "ufw or nftables",
            "config_dir": "/etc/vnc-remote-secure",
            "data_dir": "/var/lib/vnc-remote-secure",
            "log_dir": "/var/log/vnc-remote-secure",
            "run_dir": "/run/vnc-remote-secure",
            "default_vnc_port": 5901,
            "default_health_port": 8080,
            "default_webterm_shell": "/bin/bash",
        }

    def remove_service(self, service_name):
        """Stop and remove a systemd service."""
        from vnc_remote_secure.platform.linux.services import _check_unit_name

        _check_unit_name(service_name)
        run_cmd(["systemctl", "stop", service_name], check=False)
        run_cmd(["systemctl", "disable", service_name], check=False)
        unit_path = f"/etc/systemd/system/{service_name}.service"
        if os.path.exists(unit_path):
            os.remove(unit_path)
            run_cmd(["systemctl", "daemon-reload"], check=False)
        return True

    def remove_firewall_rule(self, rule_name):
        """Remove UFW rules carrying the ``rule_name`` comment.

        ``ufw delete`` does not accept a rule name — it needs the
        full rule spec or a number. Rules installed by
        ``install_firewall_rule`` are tagged with a comment, so the
        matching rules are located via ``ufw status numbered`` and
        deleted highest-first (numbers shift on each delete).
        """
        status = run_cmd(
            ["ufw", "status", "numbered"],
            capture_output=True,
            text=True,
        )
        if status.returncode != 0:
            return False
        import re

        nums = [
            int(m.group(1))
            for m in re.finditer(r"\[\s*(\d+)\].*" + re.escape(rule_name), status.stdout)
        ]
        ok = True
        for n in sorted(nums, reverse=True):
            res = run_cmd(
                ["ufw", "--force", "delete", str(n)],
                capture_output=True,
            )
            ok = ok and res.returncode == 0
        return ok

    def install_firewall_rule(self, port, protocol="tcp", rule_name=None):
        """Allow ``port``/``protocol`` through UFW.

        The rule is tagged with ``comment 'vnc-remote'`` (or
        ``rule_name``) so ``remove_firewall_rule`` can find and
        delete it deterministically — bare ``ufw delete <name>`` is
        not valid UFW syntax. Returns ``True`` on success.
        """
        comment = rule_name or "vnc-remote"
        result = run_cmd(
            ["ufw", "allow", f"{port}/{protocol}", "comment", comment], capture_output=True
        )
        return result.returncode == 0

    def create_runtime_user(self, username):
        """Create a Linux user.

        Delegates to ``platform.linux.users`` so the idempotent
        semantics (already-existing user -> True) live in one place.
        """
        from vnc_remote_secure.platform.linux.users import (
            create_runtime_user as _create,
        )

        return _create(username)

    def remove_runtime_user(self, username):
        """Remove a Linux user."""
        from vnc_remote_secure.platform.linux.users import (
            remove_runtime_user as _remove,
        )

        return _remove(username)

    # ---- Service-specific platform operations ----

    def get_lan_ips(self):
        """Return LAN IP addresses, filtering out virtual/loopback adapters."""
        ips = []
        primary = _primary_lan_ip()
        if primary:
            ips.append(primary)
        for ip in _ip_addr_lan_ips():
            if ip not in ips:
                ips.append(ip)
        # Filter virtual adapter ranges
        virtual_ranges = [f"172.{i}." for i in range(16, 32)]
        virtual_ranges += ["192.168.56.", "192.168.96.", "192.168.204."]
        ips = [ip for ip in ips if not any(ip.startswith(r) for r in virtual_ranges)]
        # Deduplicate preserving order
        seen = set()
        return [ip for ip in ips if not (ip in seen or seen.add(ip))]

    def start_vnc_server(self, display, geometry, depth, password):
        """Start TigerVNC/vncserver. Returns subprocess.Popen.

        The VNC password is written to a protected file (0o600) and
        passed via ``-PasswordFile`` rather than on the command line,
        to avoid exposing it in ``/proc/<pid>/cmdline``.
        """
        exe = shutil.which("tigervncserver") or shutil.which("vncserver")
        if not exe:
            from vnc_remote_secure.core.exceptions import ServiceError

            raise ServiceError("VNC server binary not found on PATH")
        cmd = [exe, display, "-geometry", geometry, "-depth", str(depth)]
        # TigerVNC's wrapper daemonizes by default: it forks Xvnc and
        # exits, so the PID the service manager records dies instantly
        # and the real Xvnc escapes start/stop/status tracking. `-fg`
        # keeps the wrapper in the foreground as Xvnc's parent, which
        # restores correct PID lifecycle management.
        if os.path.basename(exe).startswith("tigervncserver"):
            cmd.append("-fg")
        # ADR-0002: when nginx is the single entry point the RFB port
        # must not listen on all interfaces — direct RFB is only
        # reachable through the loopback websockify bridge. Without
        # nginx (development/direct-access mode) the port stays open
        # for native VNC clients. UFW is only a secondary control: it
        # may not even be installed.
        try:
            from vnc_remote_secure.core.config import get_config

            if get_config().get("nginx_enabled"):
                cmd.extend(["-localhost", "yes"])
        except Exception:  # noqa: BLE001 - config lookup is best-effort
            pass
        # Aislamiento: el escritorio gráfico corre como un usuario
        # restringido dedicado (VNC_DESKTOP_USER, p.ej. vnc-desktop), no
        # como el propietario del servicio. Se lanza vía ``sudo -u`` con
        # el HOME del usuario aislado — misma técnica que el terminal
        # web. Su .vnc/xstartup arranca startlxde-pi con la config del
        # operador clonada en su home.
        spawn_stdin = subprocess.DEVNULL
        desktop_user = os.environ.get("VNC_DESKTOP_USER", "").strip()
        isolated = False
        if desktop_user:
            try:
                import pwd

                isolated = pwd.getpwnam(desktop_user).pw_uid != os.geteuid()
            except KeyError:
                logger.warning(
                    "VNC_DESKTOP_USER=%s no existe — el escritorio corre "
                    "como el propietario del servicio",
                    desktop_user,
                )
        if password and not isolated:
            passwd_file = self._write_vnc_password_file(password)
            cmd.extend(["-PasswordFile", passwd_file])
        if isolated:
            # El -PasswordFile debe vivir en el HOME del usuario aislado
            # (él es quien lo lee, no el propietario del servicio): el
            # wrapper sudo escribe el DES-obfuscation por stdin antes de
            # exec'utar el servidor. Así ningún fichero compartido necesita
            # permisos especiales.
            import pwd as _pwd
            import shlex
            import tempfile

            from vnc_remote_secure.vendor.d3des import encrypt_vnc_password

            pw = _pwd.getpwnam(desktop_user)
            _provision_desktop_audio(desktop_user, pw.pw_dir)
            vdir = os.path.join(pw.pw_dir, ".vnc")
            vpass = os.path.join(vdir, "passwd")
            inner_args = list(cmd)
            if password:
                inner_args += ["-PasswordFile", vpass]
            inner = " ".join(shlex.quote(a) for a in inner_args)
            pre = f"mkdir -p {shlex.quote(vdir)}"
            if password:
                pre += f" && umask 077 && cat >{shlex.quote(vpass)}"
            sh_cmd = f"{pre} && exec {inner}"
            cmd = [
                "sudo", "-n", "-u", desktop_user,
                "env", f"HOME={pw.pw_dir}", "/bin/sh", "-c", sh_cmd,
            ]
            if password:
                spawn_stdin = tempfile.TemporaryFile()
                spawn_stdin.write(encrypt_vnc_password(password))
                spawn_stdin.seek(0)
        # The RFB server is an external binary that needs none of our
        # credentials — strip secret env vars like the service manager
        # does for websockify (password travels via -PasswordFile).
        try:
            from vnc_remote_secure.security.redaction import (
                sanitized_child_env,
            )

            child_env = sanitized_child_env()
        except Exception:  # noqa: BLE001 - import broken entirely
            child_env = {"PATH": os.environ.get("PATH", "")}
        # Same lifecycle contract as _start_python_service: own
        # session (the server must outlive the starting terminal) and
        # stdout/stderr into the service log — inheriting the caller's
        # stdout keeps pipes open (`vnc-remote start | grep` hangs).
        try:
            from vnc_remote_secure.core.paths import get_log_dir

            os.makedirs(get_log_dir(), exist_ok=True)
            log_fh = open(  # noqa: SIM115 - fd lives with the child
                os.path.join(get_log_dir(), "vnc.log"),
                "a",
                buffering=1,
                encoding="utf-8",
                errors="replace",
            )
        except OSError:
            log_fh = subprocess.DEVNULL
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                stdin=spawn_stdin,
                env=child_env,
                start_new_session=True,
            )
        finally:
            if log_fh is not subprocess.DEVNULL:
                log_fh.close()
            # The child already holds a dup of the password pipe — the
            # parent's TemporaryFile copy must not leak an fd per spawn.
            if spawn_stdin is not subprocess.DEVNULL:
                spawn_stdin.close()
        try:
            from vnc_remote_secure.monitoring.prometheus import inc_counter

            inc_counter("vnc_remote_vnc_server_starts_total")
        except Exception:  # noqa: BLE001 - metrics never break a spawn
            pass
        return proc

    @staticmethod
    def _write_vnc_password_file(password):
        """Write a VNC password to a protected file (0o600).

        TigerVNC expects the password file in the ``vncpasswd``
        format: the 8-byte-padded password DES-encrypted under the
        fixed VNC key (not the password as its own key). We use the
        bundled ``d3des`` implementation to produce the same format.

        The file lives under the canonical run directory (cleaned by
        uninstall) rather than a fresh ``/tmp`` mkstemp on every
        start — the previous behaviour accumulated credential files
        that were never deleted.
        """
        import tempfile

        from vnc_remote_secure.vendor.d3des import encrypt_vnc_password

        # The file must contain the classic vncpasswd obfuscation:
        # the padded password DES-encrypted under the fixed VNC key.
        encrypted = encrypt_vnc_password(password)
        try:
            from vnc_remote_secure.core.paths import get_run_dir

            base = get_run_dir()
        except Exception:  # noqa: BLE001
            base = tempfile.gettempdir()
        os.makedirs(base, exist_ok=True)
        path = os.path.join(base, "vnc_passwd.pwd")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, encrypted)
        finally:
            os.close(fd)
        return path

    def get_audio_capture_cmd(self, ffmpeg, device, bitrate):
        """Return ffmpeg input args for PulseAudio/ALSA capture."""
        if not device:
            try:
                # The capture target is the monitor of the default SINK
                # (what is playing), not the default source: on PipeWire
                # the default source often already IS a monitor, and
                # appending ".monitor" then produced a nonexistent
                # "auto_null.monitor.monitor" — ffmpeg's stream died in
                # a restart loop while the service broadcast silence.
                result = run_cmd(
                    ["pactl", "get-default-sink"], capture_output=True, text=True, timeout=5
                )
                default_sink = result.stdout.strip()
                if default_sink:
                    device = default_sink if default_sink.endswith(".monitor") else f"{default_sink}.monitor"
            except Exception as e:
                logger.debug("PulseAudio default sink detection failed: %s", e)
        if device:
            input_args = ["-f", "pulse", "-i", device]
        else:
            input_args = ["-f", "alsa", "-i", "default"]
        return input_args

    def list_audio_devices(self, ffmpeg):
        """List PulseAudio/ALSA capture devices."""
        try:
            result = run_cmd(
                ["pactl", "list", "short", "sources"], capture_output=True, text=True, timeout=10
            )
            logger.info("PulseAudio sources:")
            for line in result.stdout.strip().split("\n"):
                if line:
                    logger.info("  %s", line)
        except FileNotFoundError:
            logger.info("pactl not found, trying ALSA...")
            try:
                result = run_cmd(["arecord", "-l"], capture_output=True, text=True, timeout=10)
                logger.info("%s", result.stdout)
            except FileNotFoundError:
                logger.warning("arecord not found either")

    def create_gamepad_injector(self):
        """Return a LinuxInputInjector (or None if evdev unavailable)."""
        try:
            from vnc_remote_secure.platform.linux.gamepad import LinuxInputInjector

            return LinuxInputInjector()
        except Exception as e:
            logger.debug("Linux gamepad injector unavailable: %s", e)
            return None
