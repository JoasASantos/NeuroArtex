"""Advanced Frida instrumentation for NeuroArtex.

Extends the basic Frida hooks in mobile/frida/hooks.py with deeper
capabilities: live attach, memory dumping, module enumeration, Stalker
tracing, filesystem/network monitoring, and more builtin scripts.

Uses the frida CLI tools via subprocess for maximum compatibility.
When the frida Python package is importable, uses it directly for
live-attach workflows with richer output.

Requires: frida, frida-tools (pip install frida frida-tools)
"""

import json
import os
import subprocess
import tempfile
import threading
import time


class FridaAdvancedError(Exception):
    pass


ADVANCED_SCRIPTS = {
    "keylogger-android": r"""
Java.perform(function() {
    var EditText = Java.use('android.widget.EditText');
    var TextWatcher = Java.use('android.text.TextWatcher');
    EditText.addTextChangedListener.implementation = function(watcher) {
        var view_id = '';
        try { view_id = this.getResources().getResourceEntryName(this.getId()); } catch(e) {}
        var self = this;
        var tw = Java.registerClass({
            name: 'dev.neuroartex.KeyWatcher' + Date.now(),
            implements: [TextWatcher],
            methods: {
                beforeTextChanged: function(s, start, count, after) {},
                onTextChanged: function(s, start, before, count) {},
                afterTextChanged: function(editable) {
                    send({type: 'keylog', view: view_id, text: editable.toString()});
                }
            }
        });
        this.addTextChangedListener(tw.$new());
        this.addTextChangedListener.call(this, watcher);
    };
    send({type: 'keylogger', status: 'active'});
});
""",
    "clipboard-monitor": r"""
Java.perform(function() {
    var ClipboardManager = Java.use('android.content.ClipboardManager');
    ClipboardManager.setPrimaryClip.implementation = function(clip) {
        var text = '';
        try { text = clip.getItemAt(0).getText().toString(); } catch(e) {}
        send({type: 'clipboard_set', text: text});
        return this.setPrimaryClip(clip);
    };
    ClipboardManager.getPrimaryClip.implementation = function() {
        var clip = this.getPrimaryClip();
        var text = '';
        try { text = clip.getItemAt(0).getText().toString(); } catch(e) {}
        send({type: 'clipboard_get', text: text});
        return clip;
    };
    send({type: 'clipboard_monitor', status: 'active'});
});
""",
    "webview-debug-enable": r"""
Java.perform(function() {
    var WebView = Java.use('android.webkit.WebView');
    WebView.loadUrl.overload('java.lang.String').implementation = function(url) {
        WebView.setWebContentsDebuggingEnabled(true);
        send({type: 'webview_debug', url: url, debugging: true});
        return this.loadUrl(url);
    };
    try {
        WebView.setWebContentsDebuggingEnabled(true);
    } catch(e) {}
    send({type: 'webview_debug', status: 'enabled_globally'});
});
""",
    "filesystem-monitor": r"""
Interceptor.attach(Module.findExportByName(null, 'open'), {
    onEnter: function(args) {
        this.path = args[0].readUtf8String();
        this.flags = args[1].toInt32();
    },
    onLeave: function(retval) {
        if (this.path) {
            send({type: 'fs_open', path: this.path, flags: this.flags, fd: retval.toInt32()});
        }
    }
});
Interceptor.attach(Module.findExportByName(null, 'read'), {
    onEnter: function(args) {
        this.fd = args[0].toInt32();
        this.buf = args[1];
        this.count = args[2].toInt32();
    },
    onLeave: function(retval) {
        var n = retval.toInt32();
        if (n > 0 && n <= 1024) {
            send({type: 'fs_read', fd: this.fd, size: n, preview: this.buf.readUtf8String(Math.min(n, 128))});
        } else if (n > 0) {
            send({type: 'fs_read', fd: this.fd, size: n});
        }
    }
});
Interceptor.attach(Module.findExportByName(null, 'write'), {
    onEnter: function(args) {
        var fd = args[0].toInt32();
        var count = args[2].toInt32();
        if (fd > 2 && count > 0 && count <= 1024) {
            send({type: 'fs_write', fd: fd, size: count, preview: args[1].readUtf8String(Math.min(count, 128))});
        } else if (fd > 2 && count > 0) {
            send({type: 'fs_write', fd: fd, size: count});
        }
    }
});
send({type: 'filesystem_monitor', status: 'active'});
""",
    "network-monitor": r"""
Interceptor.attach(Module.findExportByName(null, 'connect'), {
    onEnter: function(args) {
        var sockaddr = args[1];
        var family = sockaddr.readU16();
        if (family === 2) { // AF_INET
            var port = (sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8();
            var ip = sockaddr.add(4).readU8() + '.' + sockaddr.add(5).readU8() + '.' +
                     sockaddr.add(6).readU8() + '.' + sockaddr.add(7).readU8();
            send({type: 'net_connect', family: 'IPv4', ip: ip, port: port});
        } else if (family === 10) { // AF_INET6
            var port = (sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8();
            send({type: 'net_connect', family: 'IPv6', port: port});
        }
    }
});
Interceptor.attach(Module.findExportByName(null, 'send'), {
    onEnter: function(args) {
        var fd = args[0].toInt32();
        var len = args[2].toInt32();
        send({type: 'net_send', fd: fd, size: len});
    }
});
Interceptor.attach(Module.findExportByName(null, 'recv'), {
    onEnter: function(args) {
        this.fd = args[0].toInt32();
        this.buf = args[1];
        this.size = args[2].toInt32();
    },
    onLeave: function(retval) {
        var n = retval.toInt32();
        if (n > 0) {
            send({type: 'net_recv', fd: this.fd, size: n});
        }
    }
});
send({type: 'network_monitor', status: 'active'});
""",
    "memory-dump": r"""
var addr = ptr('%ADDR%');
var size = %SIZE%;
var buf = addr.readByteArray(size);
send({type: 'memory_dump', address: addr.toString(), size: size}, buf);
""",
    "enumerate-modules": r"""
var modules = Process.enumerateModules();
var result = modules.map(function(m) {
    return {name: m.name, base: m.base.toString(), size: m.size, path: m.path};
});
send({type: 'modules', count: result.length, modules: result});
""",
    "enumerate-exports": r"""
var exports = Module.enumerateExports('%MODULE%');
var result = exports.map(function(e) {
    return {name: e.name, address: e.address.toString(), type: e.type};
});
send({type: 'exports', module: '%MODULE%', count: result.length, exports: result.slice(0, 500)});
""",
    "stalker-trace": r"""
var target = ptr('%FUNC_ADDR%');
var tid = Process.getCurrentThreadId();
Stalker.follow(tid, {
    events: {call: true, ret: true},
    onReceive: function(events) {
        var parsed = Stalker.parse(events, {annotate: true, stringify: true});
        send({type: 'stalker', thread: tid, events: parsed.slice(0, 200)});
    }
});
setTimeout(function() {
    Stalker.unfollow(tid);
    Stalker.flush();
    send({type: 'stalker', status: 'stopped'});
}, 5000);
""",
}


class FridaAdvanced:
    def __init__(self, config=None):
        self.config = config or {}
        self.frida_bin = self.config.get("frida_bin", "frida")
        self.frida_ps_bin = self.config.get("frida_ps_bin", "frida-ps")
        self.timeout = int(self.config.get("timeout_seconds", 120))
        self._sessions = {}

    def _device_args(self, device=None):
        args = []
        if device:
            if device == "usb":
                args.append("-U")
            elif device == "remote":
                args.append("-R")
            else:
                args.extend(["-D", device])
        return args

    def _run_script(self, target, script_code, device=None, spawn=False, timeout=None):
        fd, script_path = tempfile.mkstemp(prefix="frida-adv-", suffix=".js", text=True)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(script_code)
            args = [self.frida_bin] + self._device_args(device)
            if spawn:
                args.extend(["-f", str(target), "-l", script_path, "--no-pause"])
            else:
                args.extend(["-p", str(target), "-l", script_path])
            result = subprocess.run(
                args, capture_output=True, text=True,
                timeout=timeout or self.timeout,
            )
            return {
                "exit_code": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        except FileNotFoundError:
            raise FridaAdvancedError("frida not found: %s" % self.frida_bin)
        except subprocess.TimeoutExpired:
            raise FridaAdvancedError("frida timed out after %ds" % (timeout or self.timeout))
        finally:
            try:
                os.unlink(script_path)
            except OSError:
                pass

    def list_devices(self):
        """List available Frida devices."""
        try:
            result = subprocess.run(
                [self.frida_bin, "--list-devices", "-O"],
                capture_output=True, text=True, timeout=15,
            )
            lines = [l.strip() for l in result.stdout.strip().split("\n") if l.strip()]
            return {"devices": lines}
        except FileNotFoundError:
            raise FridaAdvancedError("frida not found: %s" % self.frida_bin)

    def list_processes(self, device=None):
        """List running processes."""
        args = [self.frida_ps_bin, "-O"] + self._device_args(device)
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=15)
            return {"processes": result.stdout}
        except FileNotFoundError:
            raise FridaAdvancedError("frida-ps not found: %s" % self.frida_ps_bin)

    def attach_live(self, target, device=None):
        """Attach to a running process and return a session handle.

        The session runs frida in the background; use inject_to_session()
        to load scripts, and detach() to clean up.
        """
        session_id = "frida-%s-%d" % (target, int(time.time()))
        fd, fifo_path = tempfile.mkstemp(prefix="frida-sess-", suffix=".js", text=True)
        with os.fdopen(fd, "w") as f:
            f.write("// session %s\nsend({type: 'attached', target: '%s'});\n" % (session_id, target))

        args = [self.frida_bin] + self._device_args(device)
        args.extend(["-p", str(target), "-l", fifo_path])

        proc = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self._sessions[session_id] = {
            "proc": proc, "target": target, "script_path": fifo_path,
        }
        return {"session_id": session_id, "pid": proc.pid, "target": target}

    def detach(self, session_id):
        """Detach from a live session."""
        sess = self._sessions.pop(session_id, None)
        if not sess:
            raise FridaAdvancedError("session not found: %s" % session_id)
        sess["proc"].terminate()
        try:
            sess["proc"].wait(timeout=5)
        except subprocess.TimeoutExpired:
            sess["proc"].kill()
        try:
            os.unlink(sess["script_path"])
        except OSError:
            pass
        return {"detached": session_id}

    def spawn_and_inject(self, package, scripts, device=None):
        """Spawn an app and inject multiple scripts.

        scripts: list of script names (from ADVANCED_SCRIPTS or builtin)
        or raw JS code strings.
        """
        combined = []
        for s in scripts:
            if s in ADVANCED_SCRIPTS:
                combined.append("// --- %s ---\n%s" % (s, ADVANCED_SCRIPTS[s]))
            else:
                combined.append(s)
        full_script = "\n\n".join(combined)
        return self._run_script(package, full_script, device=device, spawn=True)

    def monitor_filesystem(self, target, paths=None, device=None):
        """Hook filesystem calls (open/read/write) on a target process."""
        script = ADVANCED_SCRIPTS["filesystem-monitor"]
        if paths:
            filter_js = "var watchPaths = %s;\n" % json.dumps(paths)
            script = filter_js + script
        return self._run_script(target, script, device=device)

    def monitor_network(self, target, device=None):
        """Hook network calls (connect/send/recv) on a target process."""
        return self._run_script(target, ADVANCED_SCRIPTS["network-monitor"], device=device)

    def dump_memory(self, target, address, size, device=None):
        """Dump a memory region from a target process."""
        script = ADVANCED_SCRIPTS["memory-dump"]
        script = script.replace("%ADDR%", str(address)).replace("%SIZE%", str(size))
        return self._run_script(target, script, device=device)

    def enumerate_modules(self, target, device=None):
        """List all loaded modules in a target process."""
        return self._run_script(target, ADVANCED_SCRIPTS["enumerate-modules"], device=device)

    def enumerate_exports_of(self, target, module_name, device=None):
        """List exports of a specific module in a target process."""
        script = ADVANCED_SCRIPTS["enumerate-exports"].replace("%MODULE%", module_name)
        return self._run_script(target, script, device=device)

    def intercept_function(self, target, module, function,
                           on_enter_js=None, on_leave_js=None, device=None):
        """Intercept a native function with custom enter/leave handlers."""
        on_enter = on_enter_js or "send({type: 'intercept', func: '%s', event: 'enter', args: [args[0], args[1], args[2], args[3]].map(a => a.toString())});" % function
        on_leave = on_leave_js or "send({type: 'intercept', func: '%s', event: 'leave', retval: retval.toString()});" % function

        script = """
var addr = Module.findExportByName(%s, '%s');
if (addr) {
    Interceptor.attach(addr, {
        onEnter: function(args) {
            %s
        },
        onLeave: function(retval) {
            %s
        }
    });
    send({type: 'intercept_attached', module: %s, function: '%s', address: addr.toString()});
} else {
    send({type: 'intercept_error', message: 'function not found', module: %s, function: '%s'});
}
""" % (
            json.dumps(module) if module else "null", function,
            on_enter, on_leave,
            json.dumps(module) if module else "null", function,
            json.dumps(module) if module else "null", function,
        )
        return self._run_script(target, script, device=device)

    def run_stalker(self, target, function_address, device=None):
        """Trace code execution using Frida's Stalker engine."""
        script = ADVANCED_SCRIPTS["stalker-trace"].replace("%FUNC_ADDR%", str(function_address))
        return self._run_script(target, script, device=device, timeout=max(self.timeout, 30))

    def inject_keylogger(self, target, device=None, spawn=False):
        """Inject Android keylogger hook."""
        return self._run_script(target, ADVANCED_SCRIPTS["keylogger-android"],
                                device=device, spawn=spawn)

    def inject_clipboard_monitor(self, target, device=None, spawn=False):
        """Inject clipboard monitor hook."""
        return self._run_script(target, ADVANCED_SCRIPTS["clipboard-monitor"],
                                device=device, spawn=spawn)

    def enable_webview_debug(self, target, device=None, spawn=False):
        """Enable WebView remote debugging on an Android app."""
        return self._run_script(target, ADVANCED_SCRIPTS["webview-debug-enable"],
                                device=device, spawn=spawn)

    def inject_custom(self, target, script_code, device=None, spawn=False):
        """Inject arbitrary Frida script code."""
        return self._run_script(target, script_code, device=device, spawn=spawn)

    def available_scripts(self):
        """List all available advanced builtin scripts."""
        return list(ADVANCED_SCRIPTS.keys())

    def active_sessions(self):
        """List active live sessions."""
        return {
            sid: {"target": s["target"], "pid": s["proc"].pid, "alive": s["proc"].poll() is None}
            for sid, s in self._sessions.items()
        }

    def cleanup(self):
        """Detach all active sessions."""
        for sid in list(self._sessions.keys()):
            try:
                self.detach(sid)
            except FridaAdvancedError:
                pass
