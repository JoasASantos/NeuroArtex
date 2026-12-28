// NeuroArtex — Minimal Penetration Test Report Template
// Quick report format — findings only, no appendix

#set page(
  paper: "a4",
  margin: (top: 2cm, bottom: 2cm, left: 2cm, right: 2cm),
  footer: context {
    #set text(size: 8pt, fill: rgb("#6B7280"))
    #align(center)[Page #counter(page).display("1 of 1", both: true)]
  },
)

#set text(font: "Inter", size: 10pt, fill: rgb("#1F2937"))
#set heading(numbering: "1.1")
#set par(justify: true)

// --- COVER ---

#v(2cm)

{{LOGO_BLOCK}}

#align(center)[
  #text(size: 28pt, weight: "bold")[Pentest Report]
  #v(0.3cm)
  #text(size: 16pt, fill: rgb("#4B5563"))[{{ENGAGEMENT_NAME}}]
  #v(0.2cm)
  #text(size: 12pt, fill: rgb("#6B7280"))[{{TARGET}} | {{START_DATE}} — {{END_DATE}}]
  #v(0.2cm)
  #text(size: 10pt, fill: rgb("#9CA3AF"))[{{COMPANY_NAME}} | {{TESTER_NAME}} | {{CLASSIFICATION}}]
]

#v(1cm)

#line(length: 100%, stroke: 1pt + rgb("#E5E7EB"))

#v(0.5cm)

// --- SUMMARY ---

== Summary

#grid(
  columns: (1fr, 1fr, 1fr, 1fr, 1fr),
  gutter: 8pt,
  align(center)[
    #rect(fill: rgb("#DC2626"), radius: 4pt, inset: 8pt, width: 100%)[
      #text(fill: white, weight: "bold", size: 18pt)[{{CRITICAL_COUNT}}]
      #v(2pt)
      #text(fill: white, size: 8pt)[Critical]
    ]
  ],
  align(center)[
    #rect(fill: rgb("#EA580C"), radius: 4pt, inset: 8pt, width: 100%)[
      #text(fill: white, weight: "bold", size: 18pt)[{{HIGH_COUNT}}]
      #v(2pt)
      #text(fill: white, size: 8pt)[High]
    ]
  ],
  align(center)[
    #rect(fill: rgb("#CA8A04"), radius: 4pt, inset: 8pt, width: 100%)[
      #text(fill: white, weight: "bold", size: 18pt)[{{MEDIUM_COUNT}}]
      #v(2pt)
      #text(fill: white, size: 8pt)[Medium]
    ]
  ],
  align(center)[
    #rect(fill: rgb("#2563EB"), radius: 4pt, inset: 8pt, width: 100%)[
      #text(fill: white, weight: "bold", size: 18pt)[{{LOW_COUNT}}]
      #v(2pt)
      #text(fill: white, size: 8pt)[Low]
    ]
  ],
  align(center)[
    #rect(fill: rgb("#6B7280"), radius: 4pt, inset: 8pt, width: 100%)[
      #text(fill: white, weight: "bold", size: 18pt)[{{INFO_COUNT}}]
      #v(2pt)
      #text(fill: white, size: 8pt)[Info]
    ]
  ],
)

#v(0.5cm)

Overall risk: *{{RISK_RATING}}* | Total findings: *{{TOTAL_FINDINGS}}*

#pagebreak()

// --- FINDINGS TABLE ---

== Findings

#table(
  columns: (auto, 1fr, auto, auto, auto),
  align: (center, left, center, center, center),
  stroke: 0.5pt + rgb("#E5E7EB"),
  fill: (x, y) => if y == 0 { rgb("#F9FAFB") } else { none },
  table.header(
    [*ID*], [*Title*], [*Severity*], [*CVSS*], [*Status*],
  ),
{{FINDINGS_TABLE}}
)

#pagebreak()

// --- DETAILED FINDINGS ---

== Details

{{DETAILED_FINDINGS}}
