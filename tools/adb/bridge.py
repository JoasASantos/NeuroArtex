"""
NeuroArtex ADB Bridge - Android Debug Bridge integration for mobile pentest engagements.
Provides device management, app analysis, runtime instrumentation, and data extraction.
"""

import subprocess
import json
import os
import time
import re
from typing import Optional
from dataclasses import dataclass, field


@dataclass
class ADBDevice:
    serial: str
    state: str
    model: str = ""
    android_version: str = ""
    sdk_version: str = ""
    is_rooted: bool = False


@dataclass
class AppInfo:
    package: str
    version: str = ""
    target_sdk: str = ""
    permissions: list = field(default_factory=list)
    activities: list = field(default_factory=list)
    services: list = field(default_factory=list)
    receivers: list = field(default_factory=list)
    providers: list = field(default_factory=list)
    is_debuggable: bool = False
    allows_backup: bool = False


class ADBBridge:
    def __init__(self, adb_path: str = "adb", timeout: int = 30):
        self.adb_path = adb_path
        self.timeout = timeout
        self.current_device: Optional[str] = None

    def _run(self, args: list[str], device: Optional[str] = None, timeout: Optional[int] = None) -> dict:
        cmd = [self.adb_path]
        dev = device or self.current_device
        if dev:
            cmd.extend(["-s", dev])
        cmd.extend(args)

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout,
            )
            return {
                "success": result.returncode == 0,
                "stdout": result.stdout.strip(),
                "stderr": result.stderr.strip(),
                "returncode": result.returncode,
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "stdout": "", "stderr": "Command timed out", "returncode": -1}
        except FileNotFoundError:
            return {"success": False, "stdout": "", "stderr": f"ADB not found at {self.adb_path}", "returncode": -1}

    def list_devices(self) -> list[ADBDevice]:
        result = self._run(["devices", "-l"])
        if not result["success"]:
            return []

        devices = []
        for line in result["stdout"].split("\n")[1:]:
            line = line.strip()
            if not line or "offline" in line:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue

            serial = parts[0]
            state = parts[1]
            model = ""
            for p in parts[2:]:
                if p.startswith("model:"):
                    model = p.split(":", 1)[1]

            dev = ADBDevice(serial=serial, state=state, model=model)

            ver = self._run(["shell", "getprop", "ro.build.version.release"], device=serial)
            if ver["success"]:
                dev.android_version = ver["stdout"]

            sdk = self._run(["shell", "getprop", "ro.build.version.sdk"], device=serial)
            if sdk["success"]:
                dev.sdk_version = sdk["stdout"]

            root_check = self._run(["shell", "su", "-c", "id"], device=serial)
            dev.is_rooted = root_check["success"] and "uid=0" in root_check["stdout"]

            devices.append(dev)
        return devices

    def select_device(self, serial: str) -> bool:
        devices = self.list_devices()
        for d in devices:
            if d.serial == serial:
                self.current_device = serial
                return True
        return False

    def shell(self, command: str, as_root: bool = False) -> dict:
        if as_root:
            return self._run(["shell", "su", "-c", command])
        return self._run(["shell", command])

    def install_apk(self, apk_path: str, replace: bool = True) -> dict:
        args = ["install"]
        if replace:
            args.append("-r")
        args.append(apk_path)
        return self._run(args, timeout=120)

    def uninstall_app(self, package: str, keep_data: bool = False) -> dict:
        args = ["uninstall"]
        if keep_data:
            args.append("-k")
        args.append(package)
        return self._run(args)

    def list_packages(self, filter_str: str = "") -> list[str]:
        args = ["shell", "pm", "list", "packages"]
        if filter_str:
            args.append(filter_str)
        result = self._run(args)
        if not result["success"]:
            return []
        return [line.replace("package:", "") for line in result["stdout"].split("\n") if line.startswith("package:")]

    def get_app_info(self, package: str) -> Optional[AppInfo]:
        result = self._run(["shell", "dumpsys", "package", package])
        if not result["success"]:
            return None

        info = AppInfo(package=package)
        output = result["stdout"]

        ver_match = re.search(r"versionName=(\S+)", output)
        if ver_match:
            info.version = ver_match.group(1)

        sdk_match = re.search(r"targetSdk=(\d+)", output)
        if sdk_match:
            info.target_sdk = sdk_match.group(1)

        info.is_debuggable = "DEBUGGABLE" in output
        info.allows_backup = "ALLOW_BACKUP" in output

        perm_lines = re.findall(r"android\.permission\.\w+", output)
        info.permissions = list(set(perm_lines))

        act_lines = re.findall(r"(\S+/" + re.escape(package) + r"\.\w+)", output)
        info.activities = list(set(act_lines))[:20]

        return info

    def pull_file(self, remote_path: str, local_path: str) -> dict:
        return self._run(["pull", remote_path, local_path])

    def push_file(self, local_path: str, remote_path: str) -> dict:
        return self._run(["push", local_path, remote_path])

    def screenshot(self, output_path: str) -> dict:
        remote = "/sdcard/neuroartex_screen.png"
        cap = self._run(["shell", "screencap", "-p", remote])
        if not cap["success"]:
            return cap
        pull = self._run(["pull", remote, output_path])
        self._run(["shell", "rm", remote])
        return pull

    def screenrecord(self, output_path: str, duration: int = 10) -> dict:
        remote = "/sdcard/neuroartex_record.mp4"
        result = self._run(
            ["shell", "screenrecord", f"--time-limit={duration}", remote],
            timeout=duration + 10,
        )
        if not result["success"]:
            return result
        pull = self._run(["pull", remote, output_path])
        self._run(["shell", "rm", remote])
        return pull

    def logcat(self, filter_expr: str = "", lines: int = 200) -> dict:
        args = ["logcat", "-d", "-t", str(lines)]
        if filter_expr:
            args.append(filter_expr)
        return self._run(args)

    def get_prop(self, prop: str) -> str:
        result = self._run(["shell", "getprop", prop])
        return result["stdout"] if result["success"] else ""

    def forward_port(self, local_port: int, remote_port: int) -> dict:
        return self._run(["forward", f"tcp:{local_port}", f"tcp:{remote_port}"])

    def reverse_port(self, remote_port: int, local_port: int) -> dict:
        return self._run(["reverse", f"tcp:{remote_port}", f"tcp:{local_port}"])

    def start_activity(self, component: str, extras: Optional[dict] = None) -> dict:
        args = ["shell", "am", "start", "-n", component]
        if extras:
            for k, v in extras.items():
                args.extend(["--es", k, str(v)])
        return self._run(args)

    def start_service(self, component: str) -> dict:
        return self._run(["shell", "am", "startservice", component])

    def send_broadcast(self, action: str, extras: Optional[dict] = None) -> dict:
        args = ["shell", "am", "broadcast", "-a", action]
        if extras:
            for k, v in extras.items():
                args.extend(["--es", k, str(v)])
        return self._run(args)

    def input_text(self, text: str) -> dict:
        escaped = text.replace(" ", "%s").replace("'", "\\'")
        return self._run(["shell", "input", "text", escaped])

    def input_tap(self, x: int, y: int) -> dict:
        return self._run(["shell", "input", "tap", str(x), str(y)])

    def input_swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> dict:
        return self._run(["shell", "input", "swipe", str(x1), str(y1), str(x2), str(y2), str(duration_ms)])

    def input_keyevent(self, keycode: int) -> dict:
        return self._run(["shell", "input", "keyevent", str(keycode)])

    def dump_databases(self, package: str, output_dir: str, as_root: bool = True) -> list[str]:
        db_dir = f"/data/data/{package}/databases"
        result = self.shell(f"ls {db_dir}", as_root=as_root)
        if not result["success"]:
            return []

        os.makedirs(output_dir, exist_ok=True)
        pulled = []
        for db_file in result["stdout"].split("\n"):
            db_file = db_file.strip()
            if not db_file:
                continue
            remote = f"{db_dir}/{db_file}"
            local = os.path.join(output_dir, db_file)
            if as_root:
                tmp = f"/sdcard/neuroartex_db_{db_file}"
                self.shell(f"cp {remote} {tmp}", as_root=True)
                self.shell(f"chmod 644 {tmp}", as_root=True)
                self.pull_file(tmp, local)
                self.shell(f"rm {tmp}", as_root=True)
            else:
                self.pull_file(remote, local)
            pulled.append(local)
        return pulled

    def dump_shared_prefs(self, package: str, output_dir: str, as_root: bool = True) -> list[str]:
        prefs_dir = f"/data/data/{package}/shared_prefs"
        result = self.shell(f"ls {prefs_dir}", as_root=as_root)
        if not result["success"]:
            return []

        os.makedirs(output_dir, exist_ok=True)
        pulled = []
        for f in result["stdout"].split("\n"):
            f = f.strip()
            if not f:
                continue
            remote = f"{prefs_dir}/{f}"
            local = os.path.join(output_dir, f)
            if as_root:
                tmp = f"/sdcard/neuroartex_pref_{f}"
                self.shell(f"cp {remote} {tmp}", as_root=True)
                self.shell(f"chmod 644 {tmp}", as_root=True)
                self.pull_file(tmp, local)
                self.shell(f"rm {tmp}", as_root=True)
            else:
                self.pull_file(remote, local)
            pulled.append(local)
        return pulled

    def tcp_dump(self, output_path: str, interface: str = "wlan0", duration: int = 30, as_root: bool = True) -> dict:
        remote = "/sdcard/neuroartex_capture.pcap"
        self.shell(f"tcpdump -i {interface} -w {remote} &", as_root=as_root)
        time.sleep(duration)
        self.shell("killall tcpdump", as_root=as_root)
        time.sleep(1)
        result = self.pull_file(remote, output_path)
        self.shell(f"rm {remote}", as_root=as_root)
        return result

    def get_network_info(self) -> dict:
        info = {}
        ip_result = self.shell("ip addr show")
        if ip_result["success"]:
            info["interfaces"] = ip_result["stdout"]

        route_result = self.shell("ip route")
        if route_result["success"]:
            info["routes"] = route_result["stdout"]

        dns_result = self.shell("getprop net.dns1")
        if dns_result["success"]:
            info["dns1"] = dns_result["stdout"]

        wifi_result = self.shell("dumpsys wifi")
        if wifi_result["success"]:
            info["wifi"] = wifi_result["stdout"][:2000]

        return info

    def check_ssl_pinning(self, package: str) -> dict:
        result = self.shell(f"grep -r 'pinning\\|certificate\\|ssl\\|trust' /data/data/{package}/", as_root=True)
        return {
            "has_pinning_references": result["success"] and bool(result["stdout"]),
            "details": result["stdout"][:2000] if result["success"] else "",
        }

    def get_running_processes(self) -> list[dict]:
        result = self.shell("ps -A")
        if not result["success"]:
            return []

        processes = []
        lines = result["stdout"].split("\n")
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 9:
                processes.append({
                    "user": parts[0],
                    "pid": parts[1],
                    "ppid": parts[2],
                    "name": parts[-1],
                })
        return processes

    def set_proxy(self, host: str, port: int) -> dict:
        return self.shell(f"settings put global http_proxy {host}:{port}")

    def clear_proxy(self) -> dict:
        return self.shell("settings put global http_proxy :0")

    def install_ca_cert(self, cert_path: str, as_root: bool = True) -> dict:
        remote_tmp = "/sdcard/neuroartex_cert.pem"
        self.push_file(cert_path, remote_tmp)
        result = self.shell(
            f"cp {remote_tmp} /system/etc/security/cacerts/ && chmod 644 /system/etc/security/cacerts/$(basename {remote_tmp})",
            as_root=as_root,
        )
        self.shell(f"rm {remote_tmp}")
        return result

    def get_device_info(self) -> dict:
        props = [
            "ro.product.model", "ro.product.manufacturer", "ro.build.version.release",
            "ro.build.version.sdk", "ro.build.display.id", "ro.hardware",
            "ro.product.cpu.abi", "ro.build.type", "ro.debuggable",
            "ro.secure", "persist.sys.usb.config",
        ]
        info = {}
        for prop in props:
            info[prop] = self.get_prop(prop)
        return info
