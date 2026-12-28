"""IDA Pro bridge for NeuroArtex.

Provides remote interaction with IDA Pro for binary analysis. Supports
headless analysis via idat/idat64 and IDA's HTTP debugging server for
interactive decompilation, function listing, xrefs, and string extraction.

Config keys:
    ida_path       – path to IDA Pro installation (e.g. /opt/idapro)
    idat_bin       – path to idat64 binary (auto-detected from ida_path)
    server_url     – IDA HTTP server URL for interactive mode
    api_key        – IDA server API key
    timeout_seconds – default 300
    plugins_dir    – custom IDAPython plugins directory
"""

import json
import os
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request


class IDAError(Exception):
    pass


class IDABridge:
    def __init__(self, config=None):
        self.config = config or {}
        self.ida_path = self.config.get("ida_path", os.environ.get("IDA_PATH", "/opt/idapro"))
        self.idat_bin = self.config.get("idat_bin", "")
        if not self.idat_bin:
            for candidate in ("idat64", "idat", "ida64", "ida"):
                full = os.path.join(self.ida_path, candidate)
                if os.path.isfile(full):
                    self.idat_bin = full
                    break
            if not self.idat_bin:
                self.idat_bin = "idat64"
        self.server_url = self.config.get("server_url", "").rstrip("/")
        self.api_key = self.config.get("api_key", "")
        self.timeout = int(self.config.get("timeout_seconds", 300))
        self.plugins_dir = self.config.get("plugins_dir", "")

    def _server_request(self, method, path, payload=None):
        if not self.server_url:
            raise IDAError("IDA server_url not configured; use headless mode or set server_url")
        url = self.server_url + path
        headers = {"Accept": "application/json", "User-Agent": "neuroartex-ida/1.0"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as ex:
            raise IDAError("IDA server HTTP %d: %s" % (ex.code, ex.read().decode("utf-8", "replace")[:500]))
        except Exception as ex:
            raise IDAError("IDA server request failed: %s" % ex)

    def _run_headless(self, binary_path, script_code, output_file=None):
        fd_script, script_path = tempfile.mkstemp(prefix="ida-script-", suffix=".py", text=True)
        fd_out, out_path = tempfile.mkstemp(prefix="ida-out-", suffix=".json", text=True)
        os.close(fd_out)
        try:
            full_script = 'import json, os\n'
            full_script += 'OUTPUT_PATH = %r\n' % out_path
            full_script += script_code
            full_script += '\nimport ida_pro\nida_pro.qexit(0)\n'
            with os.fdopen(fd_script, "w") as f:
                f.write(full_script)

            idb_path = binary_path + ".i64"
            args = [self.idat_bin, "-A", "-S" + script_path]
            if os.path.isfile(idb_path):
                args.append(idb_path)
            else:
                args.append(binary_path)

            env = dict(os.environ)
            env["TVHEADLESS"] = "1"
            if self.plugins_dir:
                env["IDAUSR"] = self.plugins_dir

            result = subprocess.run(args, capture_output=True, text=True, timeout=self.timeout, env=env)

            if os.path.isfile(out_path) and os.path.getsize(out_path) > 0:
                with open(out_path, "r") as f:
                    return json.load(f)
            return {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
        except FileNotFoundError:
            raise IDAError("IDA binary not found: %s" % self.idat_bin)
        except subprocess.TimeoutExpired:
            raise IDAError("IDA analysis timed out after %ds" % self.timeout)
        finally:
            for p in (script_path, out_path):
                try:
                    os.unlink(p)
                except OSError:
                    pass

    def analyze(self, binary_path):
        """Run full auto-analysis on a binary and return metadata."""
        script = """
import idautils, idaapi, idc, ida_auto
ida_auto.auto_wait()
result = {
    'entry_point': hex(idaapi.get_inf_structure().start_ea),
    'file_type': idaapi.get_file_type_name(),
    'processor': idaapi.get_inf_structure().procname,
    'bits': 64 if idaapi.get_inf_structure().is_64bit() else 32,
    'num_functions': len(list(idautils.Functions())),
    'num_segments': idaapi.get_segm_qty(),
}
with open(OUTPUT_PATH, 'w') as f:
    json.dump(result, f)
"""
        return self._run_headless(binary_path, script)

    def list_functions(self, binary_path):
        """List all functions in a binary."""
        script = """
import idautils, idc, ida_auto
ida_auto.auto_wait()
funcs = []
for ea in idautils.Functions():
    funcs.append({'address': hex(ea), 'name': idc.get_func_name(ea), 'size': idc.get_func_attr(ea, idc.FUNCATTR_END) - ea})
with open(OUTPUT_PATH, 'w') as f:
    json.dump({'functions': funcs}, f)
"""
        return self._run_headless(binary_path, script)

    def decompile(self, binary_path, function_name=None, address=None):
        """Decompile a function (requires Hex-Rays)."""
        if self.server_url:
            payload = {}
            if function_name:
                payload["function"] = function_name
            if address:
                payload["address"] = address
            return self._server_request("POST", "/api/decompile", payload=payload)

        target = ""
        if function_name:
            target = "ea = idc.get_name_ea_simple(%r)" % function_name
        elif address:
            target = "ea = %s" % address
        else:
            raise IDAError("function_name or address required")

        script = """
import idautils, idc, ida_auto, ida_hexrays
ida_auto.auto_wait()
%s
if ea != idc.BADADDR:
    cfunc = ida_hexrays.decompile(ea)
    result = {'address': hex(ea), 'pseudocode': str(cfunc) if cfunc else 'decompilation failed'}
else:
    result = {'error': 'function not found'}
with open(OUTPUT_PATH, 'w') as f:
    json.dump(result, f)
""" % target
        return self._run_headless(binary_path, script)

    def get_xrefs(self, binary_path, address):
        """Get cross-references to an address."""
        script = """
import idautils, idc, ida_auto
ida_auto.auto_wait()
ea = %s
refs_to = [{'from': hex(x.frm), 'type': idautils.XrefTypeName(x.type)} for x in idautils.XrefsTo(ea)]
refs_from = [{'to': hex(x.to), 'type': idautils.XrefTypeName(x.type)} for x in idautils.XrefsFrom(ea)]
with open(OUTPUT_PATH, 'w') as f:
    json.dump({'xrefs_to': refs_to, 'xrefs_from': refs_from}, f)
""" % address
        return self._run_headless(binary_path, script)

    def get_strings(self, binary_path, min_length=4):
        """Extract strings from a binary."""
        script = """
import idautils, ida_auto
ida_auto.auto_wait()
strings = []
for s in idautils.Strings():
    if s.length >= %d:
        strings.append({'address': hex(s.ea), 'value': str(s), 'length': s.length, 'type': s.strtype})
with open(OUTPUT_PATH, 'w') as f:
    json.dump({'strings': strings[:5000]}, f)
""" % min_length
        return self._run_headless(binary_path, script)

    def get_imports(self, binary_path):
        """List imported functions."""
        script = """
import idautils, ida_auto, ida_nalt
ida_auto.auto_wait()
imports = []
def imp_cb(ea, name, ordinal):
    imports.append({'address': hex(ea), 'name': name or '', 'ordinal': ordinal})
    return True
for i in range(ida_nalt.get_import_module_qty()):
    mod_name = ida_nalt.get_import_module_name(i)
    ida_nalt.enum_import_names(i, imp_cb)
with open(OUTPUT_PATH, 'w') as f:
    json.dump({'imports': imports}, f)
"""
        return self._run_headless(binary_path, script)

    def get_exports(self, binary_path):
        """List exported functions."""
        script = """
import idautils, ida_auto
ida_auto.auto_wait()
exports = [{'index': e[0], 'ordinal': e[1], 'address': hex(e[2]), 'name': e[3]} for e in idautils.Entries()]
with open(OUTPUT_PATH, 'w') as f:
    json.dump({'exports': exports}, f)
"""
        return self._run_headless(binary_path, script)

    def run_script(self, binary_path, script_path):
        """Run a custom IDAPython script on a binary."""
        with open(script_path, "r") as f:
            code = f.read()
        return self._run_headless(binary_path, code)
