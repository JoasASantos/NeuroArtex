"""Emulator manager for NeuroArtex mobile pentest hub.

Manages multiple emulator backends (vPhone, APKSim, REA) and provides a
unified interface for provisioning, starting, connecting, and destroying
emulated Android/iOS devices for security testing.
"""

import json
import os
import time


class EmulatorError(Exception):
    pass


class EmulatorInstance:
    def __init__(self, emu_id, backend, platform, state="stopped", connection=None):
        self.id = emu_id
        self.backend = backend
        self.platform = platform
        self.state = state
        self.connection = connection or {}
        self.created_at = time.time()

    def to_dict(self):
        return {
            "id": self.id,
            "backend": self.backend,
            "platform": self.platform,
            "state": self.state,
            "connection": self.connection,
            "created_at": self.created_at,
        }


class EmulatorManager:
    def __init__(self, config=None):
        self.config = config or {}
        self.instances = {}
        self._backends = {}
        self._next_id = 1

    def register_backend(self, name, backend):
        self._backends[name] = backend

    def available_backends(self):
        return list(self._backends.keys())

    def provision(self, backend_name, platform="android", image=None, config_override=None):
        """Provision a new emulator instance."""
        backend = self._backends.get(backend_name)
        if backend is None:
            raise EmulatorError("unknown backend: %s (available: %s)" % (backend_name, ", ".join(self.available_backends())))

        if platform not in ("android", "ios"):
            raise EmulatorError("platform must be android or ios")

        emu_id = "emu-%s-%04d" % (backend_name, self._next_id)
        self._next_id += 1

        try:
            connection = backend.provision(emu_id, platform=platform, image=image, config=config_override)
        except Exception as ex:
            raise EmulatorError("provision failed for %s: %s" % (backend_name, ex))

        instance = EmulatorInstance(emu_id, backend_name, platform, state="provisioned", connection=connection)
        self.instances[emu_id] = instance
        return instance.to_dict()

    def start(self, emu_id):
        """Start an emulator instance."""
        inst = self.instances.get(emu_id)
        if inst is None:
            raise EmulatorError("instance not found: %s" % emu_id)
        backend = self._backends.get(inst.backend)
        if backend is None:
            raise EmulatorError("backend not available: %s" % inst.backend)
        try:
            connection = backend.start(emu_id, inst.connection)
            inst.connection.update(connection or {})
            inst.state = "running"
        except Exception as ex:
            inst.state = "error"
            raise EmulatorError("start failed: %s" % ex)
        return inst.to_dict()

    def stop(self, emu_id):
        """Stop an emulator instance."""
        inst = self.instances.get(emu_id)
        if inst is None:
            raise EmulatorError("instance not found: %s" % emu_id)
        backend = self._backends.get(inst.backend)
        if backend is None:
            raise EmulatorError("backend not available: %s" % inst.backend)
        try:
            backend.stop(emu_id, inst.connection)
            inst.state = "stopped"
        except Exception as ex:
            raise EmulatorError("stop failed: %s" % ex)
        return inst.to_dict()

    def destroy(self, emu_id):
        """Destroy an emulator instance and clean up resources."""
        inst = self.instances.get(emu_id)
        if inst is None:
            raise EmulatorError("instance not found: %s" % emu_id)
        backend = self._backends.get(inst.backend)
        if backend:
            try:
                backend.destroy(emu_id, inst.connection)
            except Exception:
                pass
        del self.instances[emu_id]
        return {"id": emu_id, "state": "destroyed"}

    def list_instances(self):
        return [inst.to_dict() for inst in self.instances.values()]

    def get_instance(self, emu_id):
        inst = self.instances.get(emu_id)
        if inst is None:
            raise EmulatorError("instance not found: %s" % emu_id)
        return inst.to_dict()

    def adb_connect(self, emu_id):
        """Get ADB connection string for an Android emulator."""
        inst = self.instances.get(emu_id)
        if inst is None:
            raise EmulatorError("instance not found: %s" % emu_id)
        if inst.platform != "android":
            raise EmulatorError("ADB connect only available for Android instances")
        adb_addr = inst.connection.get("adb_address")
        if not adb_addr:
            raise EmulatorError("no ADB address available for %s" % emu_id)
        return {"adb_address": adb_addr}

    def install_apk(self, emu_id, apk_path):
        """Install an APK on a running Android emulator via ADB."""
        inst = self.instances.get(emu_id)
        if inst is None:
            raise EmulatorError("instance not found: %s" % emu_id)
        if inst.state != "running":
            raise EmulatorError("instance must be running to install APK")
        backend = self._backends.get(inst.backend)
        if backend and hasattr(backend, "install_apk"):
            return backend.install_apk(emu_id, apk_path, inst.connection)
        import subprocess
        adb_addr = inst.connection.get("adb_address", "")
        if not adb_addr:
            raise EmulatorError("no ADB address for %s" % emu_id)
        try:
            result = subprocess.run(
                ["adb", "-s", adb_addr, "install", "-r", apk_path],
                capture_output=True, text=True, timeout=120,
            )
            return {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
        except Exception as ex:
            raise EmulatorError("adb install failed: %s" % ex)

    def save_state(self, path):
        """Persist emulator state to JSON."""
        data = {"instances": {k: v.to_dict() for k, v in self.instances.items()}, "next_id": self._next_id}
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
