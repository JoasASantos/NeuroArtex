package burp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type BurpConfig struct {
	BaseURL string `json:"base_url"`
	APIKey  string `json:"api_key"`
	Timeout int    `json:"timeout_seconds"`
}

type ScanConfig struct {
	URLs         []string            `json:"urls"`
	Scope        *ScanScope          `json:"scope,omitempty"`
	Config       map[string]string   `json:"scan_configuration,omitempty"`
	Callbacks    map[string]string   `json:"scan_callbacks,omitempty"`
	ResourcePool string              `json:"resource_pool,omitempty"`
}

type ScanScope struct {
	Include []ScopeRule `json:"include"`
	Exclude []ScopeRule `json:"exclude,omitempty"`
}

type ScopeRule struct {
	Rule     string `json:"rule"`
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol,omitempty"`
	Host     string `json:"host,omitempty"`
	Port     string `json:"port,omitempty"`
	File     string `json:"file,omitempty"`
}

type ScanStatus struct {
	TaskID     string        `json:"task_id"`
	Status     string        `json:"status"`
	IssueCount int           `json:"issue_count"`
	Progress   float64       `json:"progress_percentage"`
	Errors     []string      `json:"errors,omitempty"`
	Elapsed    time.Duration `json:"elapsed"`
}

type Issue struct {
	SerialNumber     int64  `json:"serial_number"`
	Type             string `json:"type_index"`
	Name             string `json:"name"`
	Host             string `json:"host"`
	Path             string `json:"path"`
	Severity         string `json:"severity"`
	Confidence       string `json:"confidence"`
	IssueBackground  string `json:"issue_background"`
	RemediationBG    string `json:"remediation_background"`
	IssueDetail      string `json:"issue_detail"`
	RemediationDT    string `json:"remediation_detail"`
	VulnClassif      []string `json:"vulnerability_classifications"`
	HTTPMessages     []HTTPMessage `json:"http_messages"`
}

type HTTPMessage struct {
	URL      string `json:"url"`
	Request  string `json:"request"`
	Response string `json:"response"`
}

type RepeaterRequest struct {
	Host     string            `json:"host"`
	Port     int               `json:"port"`
	UseHTTPS bool              `json:"use_https"`
	Request  string            `json:"request"`
	Headers  map[string]string `json:"headers,omitempty"`
}

type RepeaterResponse struct {
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	Elapsed    time.Duration     `json:"elapsed_ms"`
}

type IntruderConfig struct {
	Host            string            `json:"host"`
	Port            int               `json:"port"`
	UseHTTPS        bool              `json:"use_https"`
	Request         string            `json:"request"`
	Positions       []IntruderPos     `json:"positions"`
	AttackType      string            `json:"attack_type"`
	Payloads        map[int][]string  `json:"payloads"`
	PayloadEncoding bool              `json:"payload_encoding"`
}

type IntruderPos struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

type IntruderResult struct {
	Payload    string            `json:"payload"`
	StatusCode int               `json:"status_code"`
	Length     int               `json:"response_length"`
	Elapsed    time.Duration     `json:"elapsed_ms"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
}

type SitemapEntry struct {
	Host     string `json:"host"`
	URL      string `json:"url"`
	Method   string `json:"method"`
	Status   int    `json:"status_code"`
	MIMEType string `json:"mime_type"`
	Length   int    `json:"response_length"`
	HasParams bool  `json:"has_params"`
}

type ProxyHistoryEntry struct {
	Host        string            `json:"host"`
	URL         string            `json:"url"`
	Method      string            `json:"method"`
	Status      int               `json:"status_code"`
	MIMEType    string            `json:"mime_type"`
	Timestamp   time.Time         `json:"timestamp"`
	RequestLen  int               `json:"request_length"`
	ResponseLen int               `json:"response_length"`
	Headers     map[string]string `json:"headers"`
}

type BurpBridge struct {
	config     BurpConfig
	client     *http.Client
	mu         sync.RWMutex
	connected  bool
	scans      map[string]*ScanStatus
}

func NewBurpBridge() *BurpBridge {
	return &BurpBridge{
		scans: make(map[string]*ScanStatus),
	}
}

func (b *BurpBridge) Connect(config BurpConfig) error {
	if config.BaseURL == "" {
		config.BaseURL = "http://127.0.0.1:1337"
	}
	if config.Timeout == 0 {
		config.Timeout = 30
	}

	b.mu.Lock()
	b.config = config
	b.client = &http.Client{
		Timeout: time.Duration(config.Timeout) * time.Second,
	}
	b.mu.Unlock()

	version, err := b.GetVersion()
	if err != nil {
		return fmt.Errorf("failed to connect to Burp Suite at %s: %w", config.BaseURL, err)
	}

	b.mu.Lock()
	b.connected = true
	b.mu.Unlock()

	_ = version
	return nil
}

func (b *BurpBridge) IsConnected() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.connected
}

func (b *BurpBridge) GetVersion() (string, error) {
	resp, err := b.doRequest("GET", "/v0.1/", nil)
	if err != nil {
		return "", err
	}
	var result map[string]interface{}
	if err := json.Unmarshal(resp, &result); err != nil {
		return "", err
	}
	if v, ok := result["version"]; ok {
		return fmt.Sprintf("%v", v), nil
	}
	return "unknown", nil
}

func (b *BurpBridge) StartScan(config ScanConfig) (string, error) {
	body, err := json.Marshal(config)
	if err != nil {
		return "", fmt.Errorf("marshal scan config: %w", err)
	}

	resp, err := b.doRequest("POST", "/v0.1/scan", body)
	if err != nil {
		return "", err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(resp, &result); err != nil {
		return "", err
	}

	taskID := fmt.Sprintf("%v", result["task_id"])

	b.mu.Lock()
	b.scans[taskID] = &ScanStatus{
		TaskID: taskID,
		Status: "running",
	}
	b.mu.Unlock()

	return taskID, nil
}

func (b *BurpBridge) GetScanStatus(taskID string) (*ScanStatus, error) {
	resp, err := b.doRequest("GET", fmt.Sprintf("/v0.1/scan/%s", taskID), nil)
	if err != nil {
		return nil, err
	}

	var status ScanStatus
	if err := json.Unmarshal(resp, &status); err != nil {
		return nil, err
	}
	status.TaskID = taskID

	b.mu.Lock()
	b.scans[taskID] = &status
	b.mu.Unlock()

	return &status, nil
}

func (b *BurpBridge) GetScanIssues(taskID string) ([]Issue, error) {
	resp, err := b.doRequest("GET", fmt.Sprintf("/v0.1/scan/%s/issues", taskID), nil)
	if err != nil {
		return nil, err
	}

	var wrapper struct {
		Issues []Issue `json:"issues"`
	}
	if err := json.Unmarshal(resp, &wrapper); err != nil {
		return nil, err
	}
	return wrapper.Issues, nil
}

func (b *BurpBridge) CancelScan(taskID string) error {
	_, err := b.doRequest("DELETE", fmt.Sprintf("/v0.1/scan/%s", taskID), nil)
	return err
}

func (b *BurpBridge) SendToRepeater(req RepeaterRequest) (*RepeaterResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	resp, err := b.doRequest("POST", "/v0.1/repeater", body)
	if err != nil {
		return nil, err
	}

	var result RepeaterResponse
	if err := json.Unmarshal(resp, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (b *BurpBridge) RunIntruder(config IntruderConfig) ([]IntruderResult, error) {
	body, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}

	resp, err := b.doRequest("POST", "/v0.1/intruder", body)
	if err != nil {
		return nil, err
	}

	var wrapper struct {
		Results []IntruderResult `json:"results"`
	}
	if err := json.Unmarshal(resp, &wrapper); err != nil {
		return nil, err
	}
	return wrapper.Results, nil
}

func (b *BurpBridge) GetSitemap(urlPrefix string) ([]SitemapEntry, error) {
	path := "/v0.1/sitemap"
	if urlPrefix != "" {
		path += "?url_prefix=" + urlPrefix
	}

	resp, err := b.doRequest("GET", path, nil)
	if err != nil {
		return nil, err
	}

	var wrapper struct {
		Entries []SitemapEntry `json:"entries"`
	}
	if err := json.Unmarshal(resp, &wrapper); err != nil {
		return nil, err
	}
	return wrapper.Entries, nil
}

func (b *BurpBridge) GetProxyHistory(limit int) ([]ProxyHistoryEntry, error) {
	path := "/v0.1/proxy/history"
	if limit > 0 {
		path += fmt.Sprintf("?limit=%d", limit)
	}

	resp, err := b.doRequest("GET", path, nil)
	if err != nil {
		return nil, err
	}

	var wrapper struct {
		Entries []ProxyHistoryEntry `json:"entries"`
	}
	if err := json.Unmarshal(resp, &wrapper); err != nil {
		return nil, err
	}
	return wrapper.Entries, nil
}

func (b *BurpBridge) GetScope() (*ScanScope, error) {
	resp, err := b.doRequest("GET", "/v0.1/scope", nil)
	if err != nil {
		return nil, err
	}

	var scope ScanScope
	if err := json.Unmarshal(resp, &scope); err != nil {
		return nil, err
	}
	return &scope, nil
}

func (b *BurpBridge) SetScope(scope ScanScope) error {
	body, err := json.Marshal(scope)
	if err != nil {
		return err
	}
	_, err = b.doRequest("PUT", "/v0.1/scope", body)
	return err
}

func (b *BurpBridge) AddToScope(url string) error {
	body, _ := json.Marshal(map[string]string{"url": url})
	_, err := b.doRequest("POST", "/v0.1/scope", body)
	return err
}

func (b *BurpBridge) IsInScope(url string) (bool, error) {
	resp, err := b.doRequest("GET", fmt.Sprintf("/v0.1/scope/check?url=%s", url), nil)
	if err != nil {
		return false, err
	}
	var result struct {
		InScope bool `json:"in_scope"`
	}
	if err := json.Unmarshal(resp, &result); err != nil {
		return false, err
	}
	return result.InScope, nil
}

func (b *BurpBridge) GetScanConfigs() ([]map[string]string, error) {
	resp, err := b.doRequest("GET", "/v0.1/scan/configs", nil)
	if err != nil {
		return nil, err
	}

	var configs []map[string]string
	if err := json.Unmarshal(resp, &configs); err != nil {
		return nil, err
	}
	return configs, nil
}

func (b *BurpBridge) ExportIssuesJSON(taskID string) ([]byte, error) {
	issues, err := b.GetScanIssues(taskID)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(issues, "", "  ")
}

func (b *BurpBridge) ExportIssuesCSV(taskID string) (string, error) {
	issues, err := b.GetScanIssues(taskID)
	if err != nil {
		return "", err
	}

	var sb strings.Builder
	sb.WriteString("serial_number,name,host,path,severity,confidence\n")
	for _, issue := range issues {
		sb.WriteString(fmt.Sprintf("%d,%q,%q,%q,%s,%s\n",
			issue.SerialNumber, issue.Name, issue.Host, issue.Path,
			issue.Severity, issue.Confidence))
	}
	return sb.String(), nil
}

func (b *BurpBridge) WaitForScan(taskID string, timeout time.Duration) (*ScanStatus, error) {
	deadline := time.After(timeout)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-deadline:
			return nil, fmt.Errorf("timeout waiting for scan %s", taskID)
		case <-ticker.C:
			status, err := b.GetScanStatus(taskID)
			if err != nil {
				continue
			}
			if status.Status == "succeeded" || status.Status == "failed" || status.Status == "cancelled" {
				return status, nil
			}
		}
	}
}

func (b *BurpBridge) doRequest(method, path string, body []byte) ([]byte, error) {
	b.mu.RLock()
	config := b.config
	client := b.client
	b.mu.RUnlock()

	if client == nil {
		return nil, fmt.Errorf("not connected to Burp Suite")
	}

	url := config.BaseURL + path

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return nil, err
	}

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if config.APIKey != "" {
		req.Header.Set("Authorization", config.APIKey)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("burp request failed: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("burp API error %d: %s", resp.StatusCode, string(data))
	}

	return data, nil
}
