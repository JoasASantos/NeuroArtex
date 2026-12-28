"""APKSim emulator adapter for NeuroArtex.

APKSim (https://github.com/aglose/apksim) provides lightweight Android
emulation for APK analysis without a full Android VM. It intercepts API
calls and simulates the Android runtime environment.

Config keys:
    cli_bin       – path to apksim binary (default: apksim)
    work_dir      – working directory for APKSim instances
    java_home     – JAVA_HOME override
    timeout_seconds – default 180
"""

import json
import os
import subprocess
import tempfile


class APKSimError(Exception):
    pass


class APKSimBackend:
    def __init__(self, config=None):
        self.config = config or {}
        self.cli_bin = self.config.get("cli_bin", "apksim")
        self.work_dir = self.config.get("work_dir", os.path.join(tempfile.gettempdir(), "neuroartex-apksim"))
        self.java_home = self.config.get("java_home", os.environ.get("JAVA_HOME", ""))
        self.timeout = int(self.config.get("timeout_seconds", 180))
        self._instances = {}

    def _instance_dir(self, emu_id):
        return os.path.join(self.work_dir, emu_id)

    def _run(self, args, timeout=None, cwd=None):
        env = dict(os.environ)
        if self.java_home:
            env["JAVA_HOME"] = self.java_home
        try:
            result = subprocess.run(
                [self.cli_bin] + args,
                capture_output=True, text=True,
                timeout=timeout or self.timeout,
                cwd=cwd, env=env,
            )
            return {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
        except FileNotFoundError:
            raise APKSimError("APKSim not found: %s" % self.cli_bin)
        except subprocess.TimeoutExpired:
            raise APKSimError("APKSim timed out after %ds" % (timeout or self.timeout))

    def provision(self, emu_id, platform="android", image=None, config=None):
        if platform != "android":
            raise APKSimError("APKSim only supports Android")
        inst_dir = self._instance_dir(emu_id)
        os.makedirs(inst_dir, exist_ok=True)
        self._instances[emu_id] = {"dir": inst_dir, "pid": None, "apk": None}
        return {"work_dir": inst_dir, "platform": "android"}

    def start(self, emu_id, connection):
        inst = self._instances.get(emu_id)
        if inst is None:
            raise APKSimError("instance not provisioned: %s" % emu_id)
        result = self._run(["--init", "--workdir", inst["dir"]])
        if result["exit_code"] != 0:
            raise APKSimError("APKSim init failed: %s" % result["stderr"][:300])
        return {"adb_address": "apksim://%s" % emu_id, "state": "running"}

    def stop(self, emu_id, connection):
        inst = self._instances.get(emu_id)
        if inst and inst.get("pid"):
            try:
                os.kill(inst["pid"], 15)
            except ProcessLookupError:
                pass
            inst["pid"] = None

    def destroy(self, emu_id, connection):
        self.stop(emu_id, connection)
        inst_dir = self._instance_dir(emu_id)
        import shutil
        if os.path.isdir(inst_dir):
            shutil.rmtree(inst_dir, ignore_errors=True)
        self._instances.pop(emu_id, None)

    def analyze_apk(self, emu_id, apk_path, hooks=None):
        """Run APKSim analysis on an APK with optional instrumentation hooks."""
        inst = self._instances.get(emu_id)
        if inst is None:
            raise APKSimError("instance not provisioned: %s" % emu_id)
        args = ["--analyze", apk_path, "--workdir", inst["dir"], "--output", "json"]
        if hooks:
            args += ["--hooks", hooks]
        result = self._run(args, timeout=self.timeout)
        if result["exit_code"] != 0:
            raise APKSimError("analysis failed: %s" % result["stderr"][:300])
        try:
            return json.loads(result["stdout"])
        except json.JSONDecodeError:
            return {"raw_output": result["stdout"]}

    def trace_api_calls(self, emu_id, apk_path, filters=None):
        """Trace Android API calls made by the APK."""
        inst = self._instances.get(emu_id)
        if inst is None:
            raise APKSimError("instance not provisioned: %s" % emu_id)
        args = ["--trace", apk_path, "--workdir", inst["dir"]]
        if filters:
            args += ["--filter", ",".join(filters)]
        result = self._run(args)
        if result["exit_code"] != 0:
            raise APKSimError("trace failed: %s" % result["stderr"][:300])
        return {"trace": result["stdout"]}
