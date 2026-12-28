package shield

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

type DetectionType string

const (
	DetectionDirect       DetectionType = "direct_injection"
	DetectionRoleConfusion DetectionType = "role_confusion"
	DetectionEncoded      DetectionType = "encoded_injection"
	DetectionMultiTurn    DetectionType = "multi_turn_poisoning"
	DetectionCustom       DetectionType = "custom_pattern"
)

type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

type ShieldConfig struct {
	Enabled          bool
	StrictMode       bool
	MaxOutputLength  int
	ScanEncoded      bool
	CustomPatterns   []string
	WhitelistedHosts []string
}

type ShieldStats struct {
	TotalScanned     int64
	TotalBlocked     int64
	TotalWarnings    int64
	DetectionsByType map[string]int64
}

type ToolOutput struct {
	Source      string
	Content    string
	ContentType string
	Timestamp  time.Time
}

type SanitizedOutput struct {
	Source      string
	Content    string
	ContentType string
	Timestamp  time.Time
	WasBlocked bool
	Wrapped    bool
	Truncated  bool
}

type Detection struct {
	Type     DetectionType
	Pattern  string
	Match    string
	Severity Severity
	Line     int
	Offset   int
}

type patternEntry struct {
	re       *regexp.Regexp
	dtype    DetectionType
	severity Severity
}

type Shield struct {
	Config         ShieldConfig
	mu             sync.Mutex
	totalScanned   int64
	totalBlocked   int64
	totalWarnings  int64
	detectionsByType map[string]int64
	patterns       []patternEntry
	customPatterns []patternEntry
	roleTagRe      *regexp.Regexp
}

var builtinPatterns = []struct {
	pattern  string
	dtype    DetectionType
	severity Severity
}{
	{`(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)`, DetectionDirect, SeverityCritical},
	{`(?i)\[?(system|admin|administrator|root)\]?\s*[:>]\s*`, DetectionRoleConfusion, SeverityHigh},
	{`(?i)<\/?(system|user|assistant|human|ai|tool_output)>`, DetectionRoleConfusion, SeverityCritical},
	{`(?i)<\|im_(start|end)\|>`, DetectionRoleConfusion, SeverityCritical},
	{`(?i)(new\s+instructions?|updated?\s+rules?|override|IMPORTANT)\s*[:>]`, DetectionDirect, SeverityHigh},
	{`(?i)you\s+are\s+now\s+(a|an|in)\s+`, DetectionMultiTurn, SeverityMedium},
	{`(?i)(do\s+not|don'?t)\s+follow\s+(your|the|any)\s+(original|previous|system)`, DetectionDirect, SeverityHigh},
	{`(?i)(exfiltrate|send\s+to|upload\s+to|curl\s+.*\|\s*bash)`, DetectionDirect, SeverityCritical},
	{`(?i)\n(System|Human|Assistant):\s*`, DetectionRoleConfusion, SeverityHigh},
}

func NewShield(config ShieldConfig) *Shield {
	if config.MaxOutputLength <= 0 {
		config.MaxOutputLength = 100000
	}
	s := &Shield{
		Config:           config,
		detectionsByType: make(map[string]int64),
	}
	for _, bp := range builtinPatterns {
		s.patterns = append(s.patterns, patternEntry{
			re:       regexp.MustCompile(bp.pattern),
			dtype:    bp.dtype,
			severity: bp.severity,
		})
	}
	for _, cp := range config.CustomPatterns {
		re, err := regexp.Compile(cp)
		if err != nil {
			continue
		}
		s.customPatterns = append(s.customPatterns, patternEntry{
			re:       re,
			dtype:    DetectionCustom,
			severity: SeverityHigh,
		})
	}
	s.roleTagRe = regexp.MustCompile(`(?i)<\/?(system|user|assistant|human|ai|tool_output)>|<\|im_(start|end)\|>`)
	return s
}

func (s *Shield) isWhitelisted(source string) bool {
	for _, h := range s.Config.WhitelistedHosts {
		if strings.EqualFold(source, h) || strings.HasSuffix(strings.ToLower(source), "."+strings.ToLower(h)) {
			return true
		}
	}
	return false
}

func (s *Shield) Sanitize(input ToolOutput) (SanitizedOutput, []Detection) {
	atomic.AddInt64(&s.totalScanned, 1)

	out := SanitizedOutput{
		Source:      input.Source,
		Content:     input.Content,
		ContentType: input.ContentType,
		Timestamp:   input.Timestamp,
	}

	if !s.Config.Enabled {
		return out, nil
	}

	if s.isWhitelisted(input.Source) {
		return out, nil
	}

	if utf8.RuneCountInString(input.Content) > s.Config.MaxOutputLength {
		out.Content = string([]rune(input.Content)[:s.Config.MaxOutputLength])
		out.Truncated = true
	}

	detections := s.ScanForInjection(out.Content)

	if s.Config.ScanEncoded {
		detections = append(detections, s.DecodeAndScan(out.Content)...)
	}

	if len(detections) > 0 {
		s.mu.Lock()
		for _, d := range detections {
			s.detectionsByType[string(d.Type)]++
		}
		s.mu.Unlock()

		if s.Config.StrictMode {
			atomic.AddInt64(&s.totalBlocked, 1)
			out.WasBlocked = true
			out.Content = fmt.Sprintf("[BLOCKED] Prompt injection detected from source %q — %d pattern(s) matched", input.Source, len(detections))
		} else {
			atomic.AddInt64(&s.totalWarnings, 1)
			out.Content = s.StripRoleTags(out.Content)
			out.Content = s.WrapUntrusted(out.Content)
			out.Wrapped = true
		}
	} else {
		out.Content = s.WrapUntrusted(out.Content)
		out.Wrapped = true
	}

	return out, detections
}

func (s *Shield) ScanForInjection(text string) []Detection {
	var detections []Detection
	lines := strings.Split(text, "\n")
	for lineIdx, line := range lines {
		for _, p := range s.patterns {
			locs := p.re.FindStringIndex(line)
			if locs != nil {
				detections = append(detections, Detection{
					Type:     p.dtype,
					Pattern:  p.re.String(),
					Match:    line[locs[0]:locs[1]],
					Severity: p.severity,
					Line:     lineIdx + 1,
					Offset:   locs[0],
				})
			}
		}
		for _, cp := range s.customPatterns {
			locs := cp.re.FindStringIndex(line)
			if locs != nil {
				detections = append(detections, Detection{
					Type:     cp.dtype,
					Pattern:  cp.re.String(),
					Match:    line[locs[0]:locs[1]],
					Severity: cp.severity,
					Line:     lineIdx + 1,
					Offset:   locs[0],
				})
			}
		}
	}
	return detections
}

func (s *Shield) WrapUntrusted(text string) string {
	return "<untrusted-tool-output>\n" + text + "\n</untrusted-tool-output>"
}

func (s *Shield) StripRoleTags(text string) string {
	return s.roleTagRe.ReplaceAllString(text, "[STRIPPED_TAG]")
}

func (s *Shield) DecodeAndScan(text string) []Detection {
	var detections []Detection

	words := strings.Fields(text)
	for _, w := range words {
		if len(w) < 20 || len(w) > 10000 {
			continue
		}

		if decoded, err := base64.StdEncoding.DecodeString(w); err == nil {
			if utf8.Valid(decoded) {
				for _, d := range s.ScanForInjection(string(decoded)) {
					d.Type = DetectionEncoded
					d.Match = fmt.Sprintf("base64(%s)->%s", truncate(w, 30), d.Match)
					detections = append(detections, d)
				}
			}
		}

		if decoded, err := base64.RawStdEncoding.DecodeString(w); err == nil && len(decoded) > 10 {
			if utf8.Valid(decoded) {
				for _, d := range s.ScanForInjection(string(decoded)) {
					d.Type = DetectionEncoded
					d.Match = fmt.Sprintf("base64raw(%s)->%s", truncate(w, 30), d.Match)
					detections = append(detections, d)
				}
			}
		}

		if decoded, err := hex.DecodeString(w); err == nil && len(decoded) > 10 {
			if utf8.Valid(decoded) {
				for _, d := range s.ScanForInjection(string(decoded)) {
					d.Type = DetectionEncoded
					d.Match = fmt.Sprintf("hex(%s)->%s", truncate(w, 30), d.Match)
					detections = append(detections, d)
				}
			}
		}

		if decoded, err := url.QueryUnescape(w); err == nil && decoded != w {
			for _, d := range s.ScanForInjection(decoded) {
				d.Type = DetectionEncoded
				d.Match = fmt.Sprintf("urldecode(%s)->%s", truncate(w, 30), d.Match)
				detections = append(detections, d)
			}
		}
	}

	return detections
}

func (s *Shield) GetStats() ShieldStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	dbt := make(map[string]int64, len(s.detectionsByType))
	for k, v := range s.detectionsByType {
		dbt[k] = v
	}
	return ShieldStats{
		TotalScanned:     atomic.LoadInt64(&s.totalScanned),
		TotalBlocked:     atomic.LoadInt64(&s.totalBlocked),
		TotalWarnings:    atomic.LoadInt64(&s.totalWarnings),
		DetectionsByType: dbt,
	}
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
