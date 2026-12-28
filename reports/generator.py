import csv
import os
import subprocess
import time
from typing import Optional, Dict, List, Any


SEVERITY_COLORS = {
    "Critical": "#DC2626",
    "High": "#EA580C",
    "Medium": "#CA8A04",
    "Low": "#2563EB",
    "Info": "#6B7280",
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]

DEFAULT_CONFIG = {
    "include_executive_summary": True,
    "include_methodology": True,
    "include_appendix": True,
    "template": "standard",
    "language": "en",
}


class ReportGenerator:
    """Generate professional PDF pentest reports per target/engagement using Typst."""

    def __init__(
        self,
        template_dir: str = "reports/templates",
        output_dir: str = "reports/output",
    ):
        self.template_dir = template_dir
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def generate(
        self,
        engagement: dict,
        findings: list,
        config: Optional[dict] = None,
    ) -> str:
        cfg = {**DEFAULT_CONFIG, **(config or {})}
        typst_content = self.generate_typst(engagement, findings, cfg)

        slug = engagement.get("target", "report").replace(" ", "_").replace("/", "_")
        ts = int(time.time())
        typ_path = os.path.join(self.output_dir, f"{slug}_{ts}.typ")
        with open(typ_path, "w") as f:
            f.write(typst_content)

        return self.compile_pdf(typ_path)

    def generate_typst(self, engagement: dict, findings: list, config: dict) -> str:
        template_name = config.get("template", "standard")
        template_path = os.path.join(self.template_dir, f"{template_name}.typ")
        if not os.path.exists(template_path):
            template_path = os.path.join(self.template_dir, "standard.typ")

        with open(template_path) as f:
            template = f.read()

        lang = config.get("language", "en")
        stats = self.get_severity_stats(findings)
        sorted_findings = sorted(
            findings, key=lambda f: SEVERITY_ORDER.index(f.get("severity", "Info"))
        )

        replacements = {
            "{{COMPANY_NAME}}": engagement.get("company_name", ""),
            "{{TARGET}}": engagement.get("target", ""),
            "{{ENGAGEMENT_NAME}}": engagement.get("name", ""),
            "{{START_DATE}}": engagement.get("start_date", ""),
            "{{END_DATE}}": engagement.get("end_date", ""),
            "{{TESTER_NAME}}": engagement.get("tester_name", ""),
            "{{TESTER_EMAIL}}": engagement.get("tester_email", ""),
            "{{CLASSIFICATION}}": engagement.get("classification", "Confidential"),
            "{{SCOPE}}": self._format_scope(engagement, lang),
            "{{TOTAL_FINDINGS}}": str(len(findings)),
            "{{CRITICAL_COUNT}}": str(stats.get("Critical", 0)),
            "{{HIGH_COUNT}}": str(stats.get("High", 0)),
            "{{MEDIUM_COUNT}}": str(stats.get("Medium", 0)),
            "{{LOW_COUNT}}": str(stats.get("Low", 0)),
            "{{INFO_COUNT}}": str(stats.get("Info", 0)),
            "{{RISK_RATING}}": self._overall_risk(stats),
            "{{EXECUTIVE_SUMMARY}}": self._executive_summary(engagement, findings, stats, lang) if config.get("include_executive_summary") else "",
            "{{FINDINGS_TABLE}}": self._findings_table(sorted_findings),
            "{{DETAILED_FINDINGS}}": self._detailed_findings(sorted_findings, lang),
            "{{METHODOLOGY_SECTION}}": self._methodology(lang) if config.get("include_methodology") else "",
            "{{APPENDIX_SECTION}}": self._appendix(findings, lang) if config.get("include_appendix") else "",
            "{{TOP_RECOMMENDATIONS}}": self._top_recommendations(sorted_findings, lang),
        }

        logo_path = engagement.get("company_logo_path", "")
        if logo_path and os.path.exists(logo_path):
            replacements["{{LOGO_BLOCK}}"] = f'#align(center)[#image("{logo_path}", width: 40%)]'
        else:
            replacements["{{LOGO_BLOCK}}"] = ""

        content = template
        for placeholder, value in replacements.items():
            content = content.replace(placeholder, value)

        return content

    def compile_pdf(self, typst_file: str) -> str:
        pdf_path = typst_file.rsplit(".", 1)[0] + ".pdf"
        try:
            subprocess.run(
                ["typst", "compile", typst_file, pdf_path],
                check=True,
                capture_output=True,
                text=True,
                timeout=60,
            )
        except FileNotFoundError:
            raise RuntimeError(
                "Typst is not installed. Install it: https://typst.app/ or `cargo install typst-cli`"
            )
        except subprocess.CalledProcessError as e:
            raise RuntimeError(f"Typst compilation failed: {e.stderr}")
        return pdf_path

    def export_findings_csv(self, findings: list, output_path: str) -> None:
        fieldnames = [
            "id", "title", "severity", "cvss_score", "status",
            "affected_hosts", "description", "impact", "remediation",
            "mitre_techniques", "references",
        ]
        with open(output_path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for finding in findings:
                row = {**finding}
                row["affected_hosts"] = ", ".join(finding.get("affected_hosts", []))
                row["mitre_techniques"] = ", ".join(finding.get("mitre_techniques", []))
                row["references"] = ", ".join(finding.get("references", []))
                writer.writerow(row)

    def get_severity_stats(self, findings: list) -> dict:
        stats: Dict[str, int] = {}
        for f in findings:
            sev = f.get("severity", "Info")
            stats[sev] = stats.get(sev, 0) + 1
        return stats

    def get_templates(self) -> list:
        templates = []
        if os.path.isdir(self.template_dir):
            for fname in sorted(os.listdir(self.template_dir)):
                if fname.endswith(".typ"):
                    templates.append(fname.rsplit(".", 1)[0])
        return templates

    # --- private helpers ---

    def _escape(self, text: str) -> str:
        if not text:
            return ""
        return (
            text.replace("\\", "\\\\")
            .replace("#", "\\#")
            .replace("@", "\\@")
            .replace("<", "\\<")
            .replace(">", "\\>")
            .replace("$", "\\$")
            .replace("\"", "\\\"")
        )

    def _severity_badge(self, severity: str) -> str:
        color = SEVERITY_COLORS.get(severity, "#6B7280")
        return f'#rect(fill: rgb("{color}"), radius: 3pt, inset: (x: 6pt, y: 3pt))[#text(fill: white, weight: "bold", size: 9pt)[{severity}]]'

    def _overall_risk(self, stats: dict) -> str:
        if stats.get("Critical", 0) > 0:
            return "Critical"
        if stats.get("High", 0) > 0:
            return "High"
        if stats.get("Medium", 0) > 0:
            return "Medium"
        if stats.get("Low", 0) > 0:
            return "Low"
        return "Informational"

    def _format_scope(self, engagement: dict, lang: str) -> str:
        scope = engagement.get("scope", "")
        if isinstance(scope, list):
            items = "\n".join(f"  - {self._escape(s)}" for s in scope)
            return items
        return self._escape(str(scope))

    def _executive_summary(self, engagement: dict, findings: list, stats: dict, lang: str) -> str:
        total = len(findings)
        risk = self._overall_risk(stats)
        target = self._escape(engagement.get("target", "the target"))
        name = self._escape(engagement.get("name", "this engagement"))

        if lang == "pt-br":
            text = f"""
=== Resumo Executivo

A avaliacao de seguranca de *{target}* ({name}) identificou *{total}* vulnerabilidades. O nivel de risco geral e classificado como *{risk}*.

#table(
  columns: (1fr, 1fr, 1fr, 1fr, 1fr),
  align: center,
  table.header(
    [*Critico*], [*Alto*], [*Medio*], [*Baixo*], [*Info*],
  ),
  [#text(fill: rgb("#DC2626"), weight: "bold")[{stats.get('Critical', 0)}]],
  [#text(fill: rgb("#EA580C"), weight: "bold")[{stats.get('High', 0)}]],
  [#text(fill: rgb("#CA8A04"), weight: "bold")[{stats.get('Medium', 0)}]],
  [#text(fill: rgb("#2563EB"), weight: "bold")[{stats.get('Low', 0)}]],
  [#text(fill: rgb("#6B7280"), weight: "bold")[{stats.get('Info', 0)}]],
)

==== Principais Recomendacoes

{{TOP_RECOMMENDATIONS}}
"""
        else:
            text = f"""
=== Executive Summary

The security assessment of *{target}* ({name}) identified *{total}* vulnerabilities. The overall risk rating is classified as *{risk}*.

#table(
  columns: (1fr, 1fr, 1fr, 1fr, 1fr),
  align: center,
  table.header(
    [*Critical*], [*High*], [*Medium*], [*Low*], [*Info*],
  ),
  [#text(fill: rgb("#DC2626"), weight: "bold")[{stats.get('Critical', 0)}]],
  [#text(fill: rgb("#EA580C"), weight: "bold")[{stats.get('High', 0)}]],
  [#text(fill: rgb("#CA8A04"), weight: "bold")[{stats.get('Medium', 0)}]],
  [#text(fill: rgb("#2563EB"), weight: "bold")[{stats.get('Low', 0)}]],
  [#text(fill: rgb("#6B7280"), weight: "bold")[{stats.get('Info', 0)}]],
)

==== Top Recommendations

{{TOP_RECOMMENDATIONS}}
"""
        return text

    def _top_recommendations(self, findings: list, lang: str) -> str:
        critical_high = [f for f in findings if f.get("severity") in ("Critical", "High")]
        if not critical_high:
            critical_high = findings[:3]
        lines = []
        for i, f in enumerate(critical_high[:5], 1):
            rem = self._escape(f.get("remediation", "Address this finding."))
            title = self._escape(f.get("title", ""))
            lines.append(f"+ *{title}*: {rem}")
        return "\n".join(lines)

    def _findings_table(self, findings: list) -> str:
        rows = []
        for f in findings:
            fid = self._escape(f.get("id", ""))
            title = self._escape(f.get("title", ""))
            sev = f.get("severity", "Info")
            cvss = str(f.get("cvss_score", "N/A"))
            status = self._escape(f.get("status", "confirmed"))
            badge = self._severity_badge(sev)
            rows.append(f"  [{fid}], [{title}], [{badge}], [{cvss}], [{status}],")
        return "\n".join(rows)

    def _detailed_findings(self, findings: list, lang: str) -> str:
        sections = []
        for f in findings:
            fid = self._escape(f.get("id", ""))
            title = self._escape(f.get("title", ""))
            sev = f.get("severity", "Info")
            cvss = str(f.get("cvss_score", "N/A"))
            desc = self._escape(f.get("description", ""))
            impact = self._escape(f.get("impact", ""))
            remediation = self._escape(f.get("remediation", ""))
            hosts = ", ".join(f.get("affected_hosts", []))
            mitre = ", ".join(f.get("mitre_techniques", []))
            refs = f.get("references", [])
            evidence_items = f.get("evidence", [])
            badge = self._severity_badge(sev)

            lbl_cvss = "CVSS Score" if lang == "en" else "Pontuacao CVSS"
            lbl_hosts = "Affected Hosts" if lang == "en" else "Hosts Afetados"
            lbl_desc = "Description" if lang == "en" else "Descricao"
            lbl_impact = "Impact" if lang == "en" else "Impacto"
            lbl_evidence = "Evidence" if lang == "en" else "Evidencia"
            lbl_remediation = "Remediation" if lang == "en" else "Remediacao"
            lbl_mitre = "MITRE ATT\\&CK" if lang == "en" else "MITRE ATT\\&CK"
            lbl_refs = "References" if lang == "en" else "Referencias"

            evidence_block = ""
            for ev in evidence_items:
                ev_str = str(ev)
                if ev_str.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".svg")):
                    if os.path.exists(ev_str):
                        evidence_block += f'\n#image("{ev_str}", width: 90%)\n'
                    else:
                        evidence_block += f"\n_{self._escape(ev_str)}_\n"
                else:
                    evidence_block += f"\n```\n{ev_str}\n```\n"

            refs_block = ""
            if refs:
                refs_block = "\n".join(f"- {self._escape(r)}" for r in refs)

            section = f"""
=== {fid} — {title}

#grid(
  columns: (auto, 1fr),
  gutter: 8pt,
  [*Severity:*], [{badge}],
  [*{lbl_cvss}:*], [*{cvss}*],
  [*{lbl_hosts}:*], [{self._escape(hosts)}],
  [*{lbl_mitre}:*], [{self._escape(mitre)}],
)

==== {lbl_desc}

{desc}

==== {lbl_impact}

{impact}

==== {lbl_evidence}

{evidence_block}

==== {lbl_remediation}

{remediation}

"""
            if refs_block:
                section += f"==== {lbl_refs}\n\n{refs_block}\n"

            sections.append(section)

        return "\n#pagebreak()\n".join(sections)

    def _methodology(self, lang: str) -> str:
        if lang == "pt-br":
            return """
== Metodologia

A avaliacao foi conduzida seguindo metodologias reconhecidas pela industria:

=== OWASP Testing Guide
O OWASP Testing Guide fornece um framework abrangente para testes de seguranca de aplicacoes web, cobrindo areas como gerenciamento de identidade, autenticacao, autorizacao, gerenciamento de sessao, validacao de entrada e logica de negocios.

=== PTES (Penetration Testing Execution Standard)
O PTES define sete fases de teste de penetracao: interacoes pre-engajamento, coleta de inteligencia, modelagem de ameacas, analise de vulnerabilidades, exploracao, pos-exploracao e relatorio.

=== MITRE ATT&CK
O framework MITRE ATT&CK foi utilizado para mapear tecnicas e taticas observadas durante a avaliacao, fornecendo contexto sobre o comportamento do adversario.

=== Ferramentas Utilizadas
As seguintes ferramentas foram utilizadas durante a avaliacao: Nmap, Nuclei, SQLMap, Burp Suite, Radare2, Frida, Masscan, entre outras integradas ao NeuroArtex.
"""
        return """
== Methodology

The assessment was conducted following industry-recognized methodologies:

=== OWASP Testing Guide
The OWASP Testing Guide provides a comprehensive framework for web application security testing, covering areas such as identity management, authentication, authorization, session management, input validation, and business logic.

=== PTES (Penetration Testing Execution Standard)
PTES defines seven phases of penetration testing: pre-engagement interactions, intelligence gathering, threat modeling, vulnerability analysis, exploitation, post-exploitation, and reporting.

=== MITRE ATT&CK
The MITRE ATT&CK framework was used to map techniques and tactics observed during the assessment, providing context on adversary behavior.

=== Tools Used
The following tools were used during the assessment: Nmap, Nuclei, SQLMap, Burp Suite, Radare2, Frida, Masscan, and other tools integrated into the NeuroArtex platform.
"""

    def _appendix(self, findings: list, lang: str) -> str:
        title = "Appendix" if lang == "en" else "Apendice"
        subtitle = "Raw finding data and additional technical details." if lang == "en" else "Dados brutos dos achados e detalhes tecnicos adicionais."
        lines = [f"== {title}", "", subtitle, ""]
        for f in findings:
            fid = self._escape(f.get("id", ""))
            title_f = self._escape(f.get("title", ""))
            lines.append(f"=== {fid} — {title_f}")
            for ev in f.get("evidence", []):
                ev_str = str(ev)
                if not ev_str.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".svg")):
                    lines.append(f"\n```\n{ev_str}\n```\n")
        return "\n".join(lines)
