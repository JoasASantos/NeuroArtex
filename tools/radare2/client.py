"""Radare2 integration for NeuroArtex.

Provides binary analysis via radare2 using the r2pipe subprocess pattern.
Each method spawns r2 in quiet mode (-q) with commands (-c), parses JSON
output, and returns structured results. No external pip dependencies —
communicates with r2 purely via subprocess.

Requires: radare2 installed and in PATH (or configured via r2_bin).
Optional: r2ghidra plugin for decompilation (pdg command).
"""

import json
import os
import shlex
import subprocess


class Radare2Error(Exception):
    pass


class Radare2Client:
    def __init__(self, config=None):
        self.config = config or {}
        self.r2_bin = self.config.get("r2_bin", "r2")
        self.timeout = int(self.config.get("timeout_seconds", 120))

    def _run(self, binary_path, commands, parse_json=True):
        """Run r2 in quiet batch mode and return output."""
        if not os.path.isfile(binary_path):
            raise Radare2Error("file not found: %s" % binary_path)
        if isinstance(commands, list):
            commands = "; ".join(commands)
        args = [self.r2_bin, "-q", "-c", commands, binary_path]
        try:
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except FileNotFoundError:
            raise Radare2Error("r2 binary not found: %s" % self.r2_bin)
        except subprocess.TimeoutExpired:
            raise Radare2Error("r2 timed out after %ds" % self.timeout)

        if result.returncode != 0 and not result.stdout.strip():
            raise Radare2Error("r2 error (exit %d): %s" % (result.returncode, result.stderr.strip()[:500]))

        stdout = result.stdout.strip()
        if not parse_json:
            return stdout

        if not stdout:
            return {}
        try:
            return json.loads(stdout)
        except json.JSONDecodeError:
            return {"raw": stdout}

    def analyze(self, binary_path):
        """Run full analysis (aaa) and return binary info."""
        return self._run(binary_path, ["aaa", "iIj"])

    def list_functions(self, binary_path):
        """List all functions after analysis."""
        return self._run(binary_path, ["aaa", "aflj"])

    def list_strings(self, binary_path, min_length=4):
        """List strings in the binary, filtered by minimum length."""
        data = self._run(binary_path, ["izj"])
        if isinstance(data, list):
            return [s for s in data if s.get("length", 0) >= min_length]
        return data

    def list_imports(self, binary_path):
        """List imported symbols."""
        return self._run(binary_path, ["iij"])

    def list_exports(self, binary_path):
        """List exported symbols."""
        return self._run(binary_path, ["iEj"])

    def list_sections(self, binary_path):
        """List binary sections."""
        return self._run(binary_path, ["iSj"])

    def disassemble(self, binary_path, function=None, address=None, count=50):
        """Disassemble a function or address range.

        If function is given, seeks to it and prints the full function (pdf).
        If address is given, disassembles `count` instructions from there (pd).
        Without either, disassembles from the entry point.
        """
        cmds = ["aaa"]
        if function:
            cmds.append("s %s" % function)
            cmds.append("pdfj")
        elif address:
            cmds.append("s %s" % address)
            cmds.append("pdj %d" % count)
        else:
            cmds.append("s entry0")
            cmds.append("pdj %d" % count)
        return self._run(binary_path, cmds)

    def decompile(self, binary_path, function=None):
        """Decompile a function using r2ghidra (pdg).

        Requires the r2ghidra plugin. If function is None, decompiles
        the function at the current seek (entry point after aaa).
        """
        cmds = ["aaa"]
        if function:
            cmds.append("s %s" % function)
        cmds.append("pdg")
        return self._run(binary_path, cmds, parse_json=False)

    def get_xrefs(self, binary_path, address):
        """Get cross-references to and from an address."""
        cmds = ["aaa", "s %s" % address]
        xrefs_to = self._run(binary_path, cmds + ["axtj"])
        xrefs_from = self._run(binary_path, cmds + ["axfj"])
        return {"xrefs_to": xrefs_to, "xrefs_from": xrefs_from}

    def search_rop(self, binary_path, gadget_len=5):
        """Search for ROP gadgets."""
        cmds = ["e search.in=io.maps", "/R/ .{1,%d}ret" % gadget_len]
        return self._run(binary_path, cmds, parse_json=False)

    def search_strings(self, binary_path, pattern):
        """Search for a string pattern in the binary."""
        cmds = ["/j %s" % pattern]
        return self._run(binary_path, cmds)

    def hex_dump(self, binary_path, address, length=256):
        """Hex dump at a given address."""
        cmds = ["s %s" % address, "pxj %d" % length]
        return self._run(binary_path, cmds)

    def get_entropy(self, binary_path):
        """Get entropy analysis of the binary (useful for packer detection)."""
        return self._run(binary_path, ["p=ej 100"], parse_json=True)

    def get_relocs(self, binary_path):
        """List relocations."""
        return self._run(binary_path, ["irj"])

    def get_symbols(self, binary_path):
        """List all symbols."""
        return self._run(binary_path, ["isj"])

    def get_headers(self, binary_path):
        """Get binary header information."""
        return self._run(binary_path, ["ihj"])

    def find_vulnerabilities(self, binary_path):
        """Run basic vulnerability checks (dangerous function calls)."""
        cmds = ["aaa", "axtj sym.imp.strcpy", "axtj sym.imp.sprintf",
                 "axtj sym.imp.gets", "axtj sym.imp.system"]
        results = {}
        for func in ("strcpy", "sprintf", "gets", "system"):
            try:
                data = self._run(binary_path, ["aaa", "axtj sym.imp.%s" % func])
                if data and data != {}:
                    results[func] = data
            except Radare2Error:
                pass
        return {"dangerous_calls": results}

    def run_command(self, binary_path, command):
        """Run an arbitrary r2 command and return raw output."""
        return self._run(binary_path, [command], parse_json=False)
