"""Frida instrumentation manager for NeuroArtex.

Provides automated Frida hook injection for Android and iOS dynamic analysis.
Manages script loading, SSL pinning bypass, root/jailbreak detection bypass,
API tracing, and custom hook injection.

Requires: frida, frida-tools (pip install frida frida-tools)
"""

import json
import os
import subprocess
import tempfile
import time


class FridaError(Exception):
    pass


BUILTIN_SCRIPTS = {
    "ssl-pinning-bypass": """
Java.perform(function() {
    var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TrustManagerImpl.checkTrustedRecursive.implementation = function() {
        return Java.use('java.util.ArrayList').$new();
    };
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var TrustManager = Java.registerClass({
        name: 'dev.neuroartex.TrustManager',
        implements: [X509TrustManager],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });
    var TrustManagers = [TrustManager.$new()];
    var sslContext = SSLContext.getInstance('TLS');
    sslContext.init(null, TrustManagers, null);
    send({type: 'ssl_bypass', status: 'active'});
});
""",
    "root-detection-bypass": """
Java.perform(function() {
    var RootBeer = Java.use('com.scottyab.rootbeer.RootBeer');
    RootBeer.isRooted.implementation = function() { return false; };
    RootBeer.isRootedWithoutBusyBoxCheck.implementation = function() { return false; };
    var Build = Java.use('android.os.Build');
    Build.TAGS.value = 'release-keys';
    var Runtime = Java.use('java.lang.Runtime');
    var origExec = Runtime.exec.overload('[Ljava.lang.String;');
    origExec.implementation = function(cmd) {
        if (cmd && cmd.length > 0) {
            var c = cmd[0].toString();
            if (c.indexOf('su') !== -1 || c.indexOf('magisk') !== -1) {
                throw Java.use('java.io.IOException').$new('not found');
            }
        }
        return origExec.call(this, cmd);
    };
    send({type: 'root_bypass', status: 'active'});
});
""",
    "api-tracer": """
Java.perform(function() {
    var HttpURLConnection = Java.use('java.net.HttpURLConnection');
    HttpURLConnection.getInputStream.implementation = function() {
        var url = this.getURL().toString();
        var method = this.getRequestMethod();
        send({type: 'http_request', url: url, method: method});
        return this.getInputStream.call(this);
    };
    var OkHttpClient = Java.use('okhttp3.OkHttpClient');
    OkHttpClient.newCall.implementation = function(request) {
        send({type: 'okhttp_request', url: request.url().toString(), method: request.method()});
        return this.newCall(request);
    };
});
""",
    "crypto-tracer": """
Java.perform(function() {
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.doFinal.overload('[B').implementation = function(input) {
        var algo = this.getAlgorithm();
        var mode = this.getBlockMode ? this.getBlockMode() : 'unknown';
        send({type: 'crypto', algorithm: algo, input_len: input.length, operation: 'doFinal'});
        return this.doFinal(input);
    };
    var MessageDigest = Java.use('java.security.MessageDigest');
    MessageDigest.digest.overload('[B').implementation = function(input) {
        send({type: 'hash', algorithm: this.getAlgorithm(), input_len: input.length});
        return this.digest(input);
    };
});
""",
    "ios-jailbreak-bypass": """
if (ObjC.available) {
    var NSFileManager = ObjC.classes.NSFileManager;
    var origFileExists = NSFileManager['- fileExistsAtPath:'];
    Interceptor.attach(origFileExists.implementation, {
        onEnter: function(args) { this.path = ObjC.Object(args[2]).toString(); },
        onLeave: function(retval) {
            var jbPaths = ['/Applications/Cydia.app', '/Library/MobileSubstrate', '/bin/bash', '/usr/sbin/sshd', '/etc/apt', '/private/var/lib/apt/'];
            if (jbPaths.some(p => this.path.indexOf(p) !== -1)) { retval.replace(0); }
        }
    });
    send({type: 'jailbreak_bypass', status: 'active'});
}
""",
}


class FridaManager:
    def __init__(self, config=None):
        self.config = config or {}
        self.frida_bin = self.config.get("frida_bin", "frida")
        self.frida_server_bin = self.config.get("frida_server_bin", "")
        self.scripts_dir = self.config.get("scripts_dir", "")
        self.timeout = int(self.config.get("timeout_seconds", 120))

    def list_devices(self):
        """List available Frida devices (USB, remote, local)."""
        try:
            result = subprocess.run(
                [self.frida_bin, "--list-devices", "-O"],
                capture_output=True, text=True, timeout=15,
            )
            return {"devices": result.stdout.strip().split("\n"), "exit_code": result.returncode}
        except FileNotFoundError:
            raise FridaError("frida not found: %s" % self.frida_bin)
        except Exception as ex:
            raise FridaError("list_devices failed: %s" % ex)

    def list_processes(self, device=None):
        """List running processes on a device."""
        args = [self.frida_bin, "-ps", "-O"]
        if device:
            args += ["-D", device]
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=15)
            return {"processes": result.stdout, "exit_code": result.returncode}
        except Exception as ex:
            raise FridaError("list_processes failed: %s" % ex)

    def inject_script(self, target, script_name=None, script_code=None, device=None, spawn=False):
        """Inject a Frida script into a running process or spawn+attach."""
        if script_name and script_name in BUILTIN_SCRIPTS:
            code = BUILTIN_SCRIPTS[script_name]
        elif script_code:
            code = script_code
        elif script_name and self.scripts_dir:
            path = os.path.join(self.scripts_dir, script_name + ".js")
            if not os.path.isfile(path):
                raise FridaError("script not found: %s" % path)
            with open(path, "r") as f:
                code = f.read()
        else:
            raise FridaError("script_name or script_code is required")

        fd, script_path = tempfile.mkstemp(prefix="frida-", suffix=".js", text=True)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(code)

            args = [self.frida_bin]
            if device:
                args += ["-D", device]
            if spawn:
                args += ["-f", target, "-l", script_path, "--no-pause"]
            else:
                args += ["-p", str(target), "-l", script_path]

            result = subprocess.run(args, capture_output=True, text=True, timeout=self.timeout)
            return {
                "exit_code": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "script": script_name or "custom",
            }
        finally:
            try:
                os.unlink(script_path)
            except OSError:
                pass

    def bypass_ssl_pinning(self, target, device=None, spawn=False):
        """Inject SSL pinning bypass."""
        return self.inject_script(target, script_name="ssl-pinning-bypass", device=device, spawn=spawn)

    def bypass_root_detection(self, target, device=None, spawn=False):
        """Inject root detection bypass (Android)."""
        return self.inject_script(target, script_name="root-detection-bypass", device=device, spawn=spawn)

    def bypass_jailbreak_detection(self, target, device=None, spawn=False):
        """Inject jailbreak detection bypass (iOS)."""
        return self.inject_script(target, script_name="ios-jailbreak-bypass", device=device, spawn=spawn)

    def trace_apis(self, target, device=None, spawn=False):
        """Inject API tracer."""
        return self.inject_script(target, script_name="api-tracer", device=device, spawn=spawn)

    def trace_crypto(self, target, device=None, spawn=False):
        """Inject crypto tracer."""
        return self.inject_script(target, script_name="crypto-tracer", device=device, spawn=spawn)

    def available_builtin_scripts(self):
        """List built-in hook scripts."""
        return list(BUILTIN_SCRIPTS.keys())
