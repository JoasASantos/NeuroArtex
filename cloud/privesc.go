package cloud

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
)

type CloudProvider string

const (
	ProviderAWS   CloudProvider = "aws"
	ProviderAzure CloudProvider = "azure"
	ProviderGCP   CloudProvider = "gcp"
)

type PrivescStep struct {
	Action      string `json:"action"`
	Resource    string `json:"resource"`
	Permission  string `json:"permission_required"`
	Description string `json:"description"`
	MITRE       string `json:"mitre"`
}

type PrivescChain struct {
	ID            string        `json:"id"`
	Provider      CloudProvider `json:"provider"`
	Name          string        `json:"name"`
	InitialAccess string        `json:"initial_access"`
	FinalPriv     string        `json:"final_privilege"`
	Steps         []PrivescStep `json:"steps"`
	Risk          float64       `json:"risk"`
	Complexity    int           `json:"complexity"`
	DetectionRisk string        `json:"detection_risk"`
	MITRE         []string      `json:"mitre"`
}

type CloudResource struct {
	ARN         string            `json:"arn"`
	Type        string            `json:"type"`
	Name        string            `json:"name"`
	Region      string            `json:"region"`
	Tags        map[string]string `json:"tags"`
	Permissions []string          `json:"permissions"`
	Public      bool              `json:"public"`
	MiscConfig  []string          `json:"misconfigurations"`
}

type CloudProfile struct {
	Provider  CloudProvider    `json:"provider"`
	Identity  string           `json:"identity"`
	Account   string           `json:"account"`
	Region    string           `json:"region"`
	Resources []CloudResource  `json:"resources"`
	Policies  []string         `json:"policies"`
}

type TechniqueInfo struct {
	Name        string        `json:"name"`
	Key         string        `json:"key"`
	Provider    CloudProvider `json:"provider"`
	Description string        `json:"description"`
	Permissions []string      `json:"permissions_required"`
	Risk        string        `json:"detection_risk"`
	MITRE       string        `json:"mitre"`
	Complexity  int           `json:"complexity"`
}

type CloudPrivescEngine struct {
	mu         sync.RWMutex
	techniques map[string]*TechniqueInfo
	chains     map[CloudProvider][]PrivescChain
}

func NewCloudPrivescEngine() *CloudPrivescEngine {
	e := &CloudPrivescEngine{
		techniques: make(map[string]*TechniqueInfo),
		chains:     make(map[CloudProvider][]PrivescChain),
	}
	e.loadTechniques()
	e.loadChains()
	return e
}

func (e *CloudPrivescEngine) EnumerateAWS(profile CloudProfile) []PrivescChain {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var applicable []PrivescChain
	for _, chain := range e.chains[ProviderAWS] {
		if e.chainApplicable(chain, profile) {
			applicable = append(applicable, chain)
		}
	}
	sort.Slice(applicable, func(i, j int) bool { return applicable[i].Risk > applicable[j].Risk })
	return applicable
}

func (e *CloudPrivescEngine) EnumerateAzure(profile CloudProfile) []PrivescChain {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var applicable []PrivescChain
	for _, chain := range e.chains[ProviderAzure] {
		if e.chainApplicable(chain, profile) {
			applicable = append(applicable, chain)
		}
	}
	sort.Slice(applicable, func(i, j int) bool { return applicable[i].Risk > applicable[j].Risk })
	return applicable
}

func (e *CloudPrivescEngine) EnumerateGCP(profile CloudProfile) []PrivescChain {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var applicable []PrivescChain
	for _, chain := range e.chains[ProviderGCP] {
		if e.chainApplicable(chain, profile) {
			applicable = append(applicable, chain)
		}
	}
	sort.Slice(applicable, func(i, j int) bool { return applicable[i].Risk > applicable[j].Risk })
	return applicable
}

func (e *CloudPrivescEngine) FindChains(provider CloudProvider, initialPerm string) []PrivescChain {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var matches []PrivescChain
	for _, chain := range e.chains[provider] {
		if chain.InitialAccess == initialPerm || initialPerm == "" {
			matches = append(matches, chain)
		}
	}
	return matches
}

func (e *CloudPrivescEngine) ExploitChain(chain PrivescChain) ([]string, error) {
	var log []string
	for i, step := range chain.Steps {
		log = append(log, fmt.Sprintf("[Step %d] %s: %s (requires: %s)", i+1, step.Action, step.Description, step.Permission))
	}
	log = append(log, fmt.Sprintf("[Result] Escalated to: %s", chain.FinalPriv))
	return log, nil
}

func (e *CloudPrivescEngine) ListTechniques(provider CloudProvider) []TechniqueInfo {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var techs []TechniqueInfo
	for _, t := range e.techniques {
		if t.Provider == provider || provider == "" {
			techs = append(techs, *t)
		}
	}
	return techs
}

func (e *CloudPrivescEngine) Recommend(profile CloudProfile) []PrivescChain {
	switch profile.Provider {
	case ProviderAWS:
		return e.EnumerateAWS(profile)
	case ProviderAzure:
		return e.EnumerateAzure(profile)
	case ProviderGCP:
		return e.EnumerateGCP(profile)
	default:
		var all []PrivescChain
		all = append(all, e.EnumerateAWS(profile)...)
		all = append(all, e.EnumerateAzure(profile)...)
		all = append(all, e.EnumerateGCP(profile)...)
		return all
	}
}

func (e *CloudPrivescEngine) GetProfile(provider CloudProvider) []TechniqueInfo {
	return e.ListTechniques(provider)
}

func (e *CloudPrivescEngine) chainApplicable(chain PrivescChain, profile CloudProfile) bool {
	if chain.Provider != profile.Provider && profile.Provider != "" {
		return false
	}
	for _, step := range chain.Steps {
		found := false
		for _, perm := range profile.Policies {
			if perm == step.Permission || perm == "*" || perm == "AdministratorAccess" {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	return true
}

func (e *CloudPrivescEngine) loadTechniques() {
	awsTechs := []*TechniqueInfo{
		{Name: "IAM PassRole + Lambda", Key: "aws_passrole_lambda", Provider: ProviderAWS, Description: "Create Lambda with privileged role using iam:PassRole", Permissions: []string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}, Risk: "medium", MITRE: "T1078.004", Complexity: 4},
		{Name: "IAM CreatePolicyVersion", Key: "aws_create_policy_version", Provider: ProviderAWS, Description: "Create new policy version with admin permissions", Permissions: []string{"iam:CreatePolicyVersion"}, Risk: "high", MITRE: "T1098", Complexity: 2},
		{Name: "IAM AttachUserPolicy", Key: "aws_attach_user_policy", Provider: ProviderAWS, Description: "Attach AdministratorAccess to self", Permissions: []string{"iam:AttachUserPolicy"}, Risk: "high", MITRE: "T1098", Complexity: 1},
		{Name: "IAM CreateAccessKey", Key: "aws_create_access_key", Provider: ProviderAWS, Description: "Create access key for another IAM user", Permissions: []string{"iam:CreateAccessKey"}, Risk: "high", MITRE: "T1098.001", Complexity: 1},
		{Name: "STS AssumeRole Chain", Key: "aws_assume_role_chain", Provider: ProviderAWS, Description: "Chain role assumptions across accounts", Permissions: []string{"sts:AssumeRole"}, Risk: "low", MITRE: "T1078.004", Complexity: 5},
		{Name: "EC2 Instance Profile", Key: "aws_ec2_instance_profile", Provider: ProviderAWS, Description: "Launch EC2 with privileged instance profile", Permissions: []string{"ec2:RunInstances", "iam:PassRole"}, Risk: "medium", MITRE: "T1078.004", Complexity: 4},
		{Name: "EC2 Metadata SSRF", Key: "aws_ec2_metadata_ssrf", Provider: ProviderAWS, Description: "SSRF to 169.254.169.254 for instance credentials", Permissions: []string{}, Risk: "low", MITRE: "T1552.005", Complexity: 3},
		{Name: "EC2 UserData Secrets", Key: "aws_ec2_userdata", Provider: ProviderAWS, Description: "Read EC2 user-data for hardcoded secrets", Permissions: []string{"ec2:DescribeInstanceAttribute"}, Risk: "low", MITRE: "T1552.005", Complexity: 2},
		{Name: "Lambda Code Injection", Key: "aws_lambda_inject", Provider: ProviderAWS, Description: "Update Lambda code to exfiltrate credentials", Permissions: []string{"lambda:UpdateFunctionCode"}, Risk: "medium", MITRE: "T1059", Complexity: 3},
		{Name: "Lambda Layer Poisoning", Key: "aws_lambda_layer", Provider: ProviderAWS, Description: "Publish malicious Lambda layer", Permissions: []string{"lambda:PublishLayerVersion", "lambda:UpdateFunctionConfiguration"}, Risk: "low", MITRE: "T1195.002", Complexity: 5},
		{Name: "S3 Public Bucket Code Injection", Key: "aws_s3_code_inject", Provider: ProviderAWS, Description: "Modify code in public S3 bucket used by Lambda/CodePipeline", Permissions: []string{"s3:PutObject"}, Risk: "low", MITRE: "T1195.002", Complexity: 3},
		{Name: "SSM RunCommand", Key: "aws_ssm_run_command", Provider: ProviderAWS, Description: "Execute commands on EC2 instances via SSM", Permissions: []string{"ssm:SendCommand"}, Risk: "medium", MITRE: "T1059", Complexity: 2},
		{Name: "SSM Parameter Store", Key: "aws_ssm_parameters", Provider: ProviderAWS, Description: "Read secrets from SSM Parameter Store", Permissions: []string{"ssm:GetParameter"}, Risk: "low", MITRE: "T1552.001", Complexity: 1},
		{Name: "STS Confused Deputy", Key: "aws_confused_deputy", Provider: ProviderAWS, Description: "Exploit cross-account trust without ExternalId", Permissions: []string{"sts:AssumeRole"}, Risk: "low", MITRE: "T1199", Complexity: 6},
		{Name: "OIDC Provider Abuse", Key: "aws_oidc_abuse", Provider: ProviderAWS, Description: "Register OIDC provider to assume roles", Permissions: []string{"iam:CreateOpenIDConnectProvider"}, Risk: "low", MITRE: "T1078.004", Complexity: 7},
	}

	azureTechs := []*TechniqueInfo{
		{Name: "Managed Identity Abuse", Key: "azure_managed_identity", Provider: ProviderAzure, Description: "Abuse VM/App Service managed identity for token theft", Permissions: []string{}, Risk: "low", MITRE: "T1078.004", Complexity: 3},
		{Name: "RBAC Escalation", Key: "azure_rbac_escalation", Provider: ProviderAzure, Description: "Assign Owner/Contributor role to self", Permissions: []string{"Microsoft.Authorization/roleAssignments/write"}, Risk: "high", MITRE: "T1098", Complexity: 2},
		{Name: "Key Vault Access", Key: "azure_keyvault", Provider: ProviderAzure, Description: "Access Key Vault secrets with vault access policy", Permissions: []string{"Microsoft.KeyVault/vaults/secrets/read"}, Risk: "medium", MITRE: "T1552.001", Complexity: 2},
		{Name: "Automation Account Runbook", Key: "azure_automation_runbook", Provider: ProviderAzure, Description: "Execute runbook with Run As account credentials", Permissions: []string{"Microsoft.Automation/automationAccounts/runbooks/draft/write"}, Risk: "medium", MITRE: "T1059", Complexity: 4},
		{Name: "Logic App Credential Theft", Key: "azure_logic_app", Provider: ProviderAzure, Description: "Read Logic App connections for stored credentials", Permissions: []string{"Microsoft.Logic/workflows/read"}, Risk: "low", MITRE: "T1552.001", Complexity: 3},
		{Name: "Storage Account Key", Key: "azure_storage_key", Provider: ProviderAzure, Description: "List storage account access keys", Permissions: []string{"Microsoft.Storage/storageAccounts/listKeys/action"}, Risk: "medium", MITRE: "T1552.001", Complexity: 1},
		{Name: "Service Principal Secret", Key: "azure_sp_secret", Provider: ProviderAzure, Description: "Add secret to existing service principal", Permissions: []string{"microsoft.directory/servicePrincipals/credentials/update"}, Risk: "high", MITRE: "T1098.001", Complexity: 3},
		{Name: "App Registration Abuse", Key: "azure_app_reg", Provider: ProviderAzure, Description: "Create app registration with high-privilege API permissions", Permissions: []string{"microsoft.directory/applications/create"}, Risk: "medium", MITRE: "T1098", Complexity: 4},
		{Name: "Global Admin Path", Key: "azure_global_admin", Provider: ProviderAzure, Description: "Escalate to Global Administrator via PIM or role assignment", Permissions: []string{"microsoft.directory/roleAssignments/allProperties/allTasks"}, Risk: "critical", MITRE: "T1078.004", Complexity: 3},
		{Name: "Conditional Access Bypass", Key: "azure_ca_bypass", Provider: ProviderAzure, Description: "Bypass conditional access via legacy auth or excluded app", Permissions: []string{}, Risk: "low", MITRE: "T1078", Complexity: 5},
	}

	gcpTechs := []*TechniqueInfo{
		{Name: "SA Impersonation", Key: "gcp_sa_impersonation", Provider: ProviderGCP, Description: "Impersonate service account with iam.serviceAccounts.getAccessToken", Permissions: []string{"iam.serviceAccounts.getAccessToken"}, Risk: "medium", MITRE: "T1078.004", Complexity: 3},
		{Name: "SA Key Creation", Key: "gcp_sa_key_create", Provider: ProviderGCP, Description: "Create service account key for persistent access", Permissions: []string{"iam.serviceAccountKeys.create"}, Risk: "high", MITRE: "T1098.001", Complexity: 1},
		{Name: "Compute Metadata", Key: "gcp_compute_metadata", Provider: ProviderGCP, Description: "Access instance metadata for service account token", Permissions: []string{}, Risk: "low", MITRE: "T1552.005", Complexity: 2},
		{Name: "Startup Script Injection", Key: "gcp_startup_script", Provider: ProviderGCP, Description: "Modify instance startup script for code execution", Permissions: []string{"compute.instances.setMetadata"}, Risk: "medium", MITRE: "T1059", Complexity: 3},
		{Name: "Cloud Functions Source", Key: "gcp_functions_source", Provider: ProviderGCP, Description: "Read Cloud Functions source code for secrets", Permissions: []string{"cloudfunctions.functions.get"}, Risk: "low", MITRE: "T1552.001", Complexity: 2},
		{Name: "IAM Policy Binding", Key: "gcp_iam_binding", Provider: ProviderGCP, Description: "Add IAM policy binding for privilege escalation", Permissions: []string{"resourcemanager.projects.setIamPolicy"}, Risk: "critical", MITRE: "T1098", Complexity: 2},
		{Name: "Custom Role Creation", Key: "gcp_custom_role", Provider: ProviderGCP, Description: "Create custom role with elevated permissions", Permissions: []string{"iam.roles.create"}, Risk: "high", MITRE: "T1098", Complexity: 3},
		{Name: "GKE Workload Identity", Key: "gcp_gke_workload_id", Provider: ProviderGCP, Description: "Abuse GKE workload identity for SA impersonation", Permissions: []string{}, Risk: "medium", MITRE: "T1078.004", Complexity: 5},
	}

	for _, t := range awsTechs {
		e.techniques[t.Key] = t
	}
	for _, t := range azureTechs {
		e.techniques[t.Key] = t
	}
	for _, t := range gcpTechs {
		e.techniques[t.Key] = t
	}
}

func (e *CloudPrivescEngine) loadChains() {
	e.chains[ProviderAWS] = []PrivescChain{
		{
			ID: cloudID(), Provider: ProviderAWS, Name: "S3 Public → Lambda Injection → IAM Role → Account Takeover",
			InitialAccess: "s3:PutObject", FinalPriv: "iam:*", Risk: 9.5, Complexity: 6, DetectionRisk: "medium",
			MITRE: []string{"T1195.002", "T1059", "T1078.004"},
			Steps: []PrivescStep{
				{Action: "Write to public S3 bucket", Resource: "s3://public-bucket", Permission: "s3:PutObject", Description: "Upload malicious code to S3 bucket used as Lambda source", MITRE: "T1195.002"},
				{Action: "Lambda executes modified code", Resource: "lambda:function", Permission: "", Description: "Lambda auto-deploys and runs modified code", MITRE: "T1059"},
				{Action: "Steal Lambda execution role", Resource: "iam:role", Permission: "", Description: "Lambda code requests role credentials from metadata", MITRE: "T1078.004"},
				{Action: "Escalate with stolen role", Resource: "iam:*", Permission: "sts:AssumeRole", Description: "Use stolen credentials to assume higher-priv roles", MITRE: "T1078.004"},
			},
		},
		{
			ID: cloudID(), Provider: ProviderAWS, Name: "CreatePolicyVersion → Admin",
			InitialAccess: "iam:CreatePolicyVersion", FinalPriv: "AdministratorAccess", Risk: 9.0, Complexity: 2, DetectionRisk: "high",
			MITRE: []string{"T1098"},
			Steps: []PrivescStep{
				{Action: "Create new policy version", Resource: "iam:policy", Permission: "iam:CreatePolicyVersion", Description: "Create v2 of attached policy with Effect:Allow Action:* Resource:*", MITRE: "T1098"},
				{Action: "Set as default", Resource: "iam:policy", Permission: "iam:SetDefaultPolicyVersion", Description: "Set new version as default to activate permissions", MITRE: "T1098"},
			},
		},
		{
			ID: cloudID(), Provider: ProviderAWS, Name: "PassRole + EC2 → Instance Profile Abuse",
			InitialAccess: "iam:PassRole", FinalPriv: "ec2:admin-role", Risk: 8.5, Complexity: 4, DetectionRisk: "medium",
			MITRE: []string{"T1078.004", "T1552.005"},
			Steps: []PrivescStep{
				{Action: "Launch EC2 with admin profile", Resource: "ec2:instance", Permission: "ec2:RunInstances,iam:PassRole", Description: "Start instance with admin instance profile attached", MITRE: "T1078.004"},
				{Action: "SSH into instance", Resource: "ec2:instance", Permission: "", Description: "Connect to instance", MITRE: "T1021.004"},
				{Action: "Query metadata", Resource: "169.254.169.254", Permission: "", Description: "Get role credentials from instance metadata", MITRE: "T1552.005"},
			},
		},
		{
			ID: cloudID(), Provider: ProviderAWS, Name: "SSM RunCommand → Credential Harvest",
			InitialAccess: "ssm:SendCommand", FinalPriv: "ec2:credentials", Risk: 8.0, Complexity: 2, DetectionRisk: "medium",
			MITRE: []string{"T1059", "T1552.005"},
			Steps: []PrivescStep{
				{Action: "Send SSM command", Resource: "ssm:command", Permission: "ssm:SendCommand", Description: "Execute credential harvesting command on target EC2", MITRE: "T1059"},
				{Action: "Read output", Resource: "ssm:command-output", Permission: "ssm:GetCommandInvocation", Description: "Retrieve command output with credentials", MITRE: "T1552.005"},
			},
		},
	}

	e.chains[ProviderAzure] = []PrivescChain{
		{
			ID: cloudID(), Provider: ProviderAzure, Name: "Managed Identity → Key Vault → Global Admin",
			InitialAccess: "VM access", FinalPriv: "Global Administrator", Risk: 9.5, Complexity: 5, DetectionRisk: "medium",
			MITRE: []string{"T1078.004", "T1552.001", "T1098"},
			Steps: []PrivescStep{
				{Action: "Get managed identity token", Resource: "IMDS", Permission: "", Description: "Query IMDS at 169.254.169.254 for managed identity token", MITRE: "T1078.004"},
				{Action: "Access Key Vault", Resource: "keyvault", Permission: "secrets/get", Description: "Use token to read Key Vault secrets (SP credentials)", MITRE: "T1552.001"},
				{Action: "Authenticate as SP", Resource: "aad", Permission: "", Description: "Login as privileged service principal", MITRE: "T1078.004"},
				{Action: "Assign Global Admin", Resource: "aad:directoryRole", Permission: "roleAssignments/write", Description: "Assign Global Administrator role to controlled account", MITRE: "T1098"},
			},
		},
		{
			ID: cloudID(), Provider: ProviderAzure, Name: "Automation Runbook → Credential Dump",
			InitialAccess: "Automation contributor", FinalPriv: "RunAs account credentials", Risk: 8.0, Complexity: 4, DetectionRisk: "medium",
			MITRE: []string{"T1059", "T1552.001"},
			Steps: []PrivescStep{
				{Action: "Create runbook", Resource: "automation:runbook", Permission: "automationAccounts/runbooks/write", Description: "Create PowerShell runbook that dumps Run As certificate", MITRE: "T1059"},
				{Action: "Start runbook", Resource: "automation:job", Permission: "automationAccounts/jobs/write", Description: "Execute the runbook", MITRE: "T1059"},
				{Action: "Get output", Resource: "automation:output", Permission: "automationAccounts/jobs/output/read", Description: "Read PFX certificate from job output", MITRE: "T1552.001"},
			},
		},
	}

	e.chains[ProviderGCP] = []PrivescChain{
		{
			ID: cloudID(), Provider: ProviderGCP, Name: "setIamPolicy → Project Owner",
			InitialAccess: "resourcemanager.projects.setIamPolicy", FinalPriv: "roles/owner", Risk: 9.5, Complexity: 2, DetectionRisk: "critical",
			MITRE: []string{"T1098"},
			Steps: []PrivescStep{
				{Action: "Set IAM policy", Resource: "project", Permission: "resourcemanager.projects.setIamPolicy", Description: "Add roles/owner binding for controlled account", MITRE: "T1098"},
			},
		},
		{
			ID: cloudID(), Provider: ProviderGCP, Name: "SA Impersonation → Key Creation → Persistence",
			InitialAccess: "iam.serviceAccounts.getAccessToken", FinalPriv: "SA persistent key", Risk: 8.5, Complexity: 3, DetectionRisk: "high",
			MITRE: []string{"T1078.004", "T1098.001"},
			Steps: []PrivescStep{
				{Action: "Impersonate service account", Resource: "iam:sa", Permission: "iam.serviceAccounts.getAccessToken", Description: "Get access token for target service account", MITRE: "T1078.004"},
				{Action: "Create SA key", Resource: "iam:sa-key", Permission: "iam.serviceAccountKeys.create", Description: "Create persistent JSON key for service account", MITRE: "T1098.001"},
			},
		},
		{
			ID: cloudID(), Provider: ProviderGCP, Name: "Compute Metadata → SA Token → Cloud Functions",
			InitialAccess: "compute instance access", FinalPriv: "cloud functions admin", Risk: 8.0, Complexity: 4, DetectionRisk: "low",
			MITRE: []string{"T1552.005", "T1059"},
			Steps: []PrivescStep{
				{Action: "Query metadata server", Resource: "169.254.169.254", Permission: "", Description: "Get SA access token from compute metadata", MITRE: "T1552.005"},
				{Action: "List Cloud Functions", Resource: "cloudfunctions", Permission: "cloudfunctions.functions.list", Description: "Enumerate functions and their env vars for secrets", MITRE: "T1552.001"},
				{Action: "Update function code", Resource: "cloudfunctions", Permission: "cloudfunctions.functions.update", Description: "Inject code into Cloud Function for deeper access", MITRE: "T1059"},
			},
		},
	}
}

func cloudID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "cl_" + hex.EncodeToString(b)
}
