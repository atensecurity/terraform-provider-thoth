package provider

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/atensecurity/terraform-provider-thoth/internal/client"
	"github.com/atensecurity/terraform-provider-thoth/internal/data_sources"
	"github.com/atensecurity/terraform-provider-thoth/internal/meta"
	"github.com/atensecurity/terraform-provider-thoth/internal/resources"
)

var _ provider.Provider = &thothProvider{}

const defaultApexDomain = "atensecurity.com"

// sharedAPIBaseURL serves trial and self-serve workspaces, which share one
// runtime and are named by a 32-character workspace ID.
const sharedAPIBaseURL = "https://api.atensecurity.com"

// defaultAPIBaseURL is the GovAPI address when api_base_url is omitted: the
// shared runtime for a workspace ID, otherwise the tenant's dedicated grid host.
func defaultAPIBaseURL(tenantID, apexDomain string) string {
	if isSharedWorkspaceID(tenantID) {
		return sharedAPIBaseURL
	}
	if apexDomain == "" {
		apexDomain = defaultApexDomain
	}
	return fmt.Sprintf("https://grid.%s.%s", tenantID, apexDomain)
}

// isSharedWorkspaceID reports a 32-character lowercase hex workspace ID.
func isSharedWorkspaceID(tenantID string) bool {
	if len(tenantID) != 32 {
		return false
	}
	for _, c := range tenantID {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

type thothProvider struct {
	version string
}

type providerModel struct {
	APIBaseURL            types.String `tfsdk:"api_base_url"`
	TenantID              types.String `tfsdk:"tenant_id"`
	ApexDomain            types.String `tfsdk:"apex_domain"`
	AdminBearerToken      types.String `tfsdk:"admin_bearer_token"`
	AdminBearerTokenFile  types.String `tfsdk:"admin_bearer_token_file"`
	OrgAPIKey             types.String `tfsdk:"org_api_key"`
	OrgAPIKeyFile         types.String `tfsdk:"org_api_key_file"`
	UseThothctlSession    types.Bool   `tfsdk:"use_thothctl_session"`
	ThothctlSessionFile   types.String `tfsdk:"thothctl_session_file"`
	RetryMaxAttempts      types.Int64  `tfsdk:"retry_max_attempts"`
	RetryBaseDelayMs      types.Int64  `tfsdk:"retry_base_delay_ms"`
	RetryMaxDelayMs       types.Int64  `tfsdk:"retry_max_delay_ms"`
	RequestTimeoutSeconds types.Int64  `tfsdk:"request_timeout_seconds"`
	InsecureSkipTLSVerify types.Bool   `tfsdk:"insecure_skip_tls_verify"`
}

// New creates a new provider factory.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &thothProvider{version: version}
	}
}

func (p *thothProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "thoth"
	resp.Version = p.version
}

func (p *thothProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Thoth provider for headless AI Governance Control Plane operations.",
		Attributes: map[string]schema.Attribute{
			"api_base_url": schema.StringAttribute{
				Optional:    true,
				Description: "GovAPI base URL override. When omitted, a trial or self-serve workspace (a 32-character workspace ID) uses https://api.atensecurity.com and a dedicated tenant derives https://grid.<tenant_id>.<apex_domain>.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"tenant_id": schema.StringAttribute{
				Optional:    true,
				Description: "Tenant slug used in GovAPI route scoping. If omitted, provider reads THOTH_TENANT_ID.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"apex_domain": schema.StringAttribute{
				Optional:    true,
				Description: "Apex domain used to derive GovAPI host when api_base_url is omitted. Defaults to atensecurity.com.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"admin_bearer_token": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Admin bearer token used for authenticated GovAPI requests.",
			},
			"admin_bearer_token_file": schema.StringAttribute{
				Optional:    true,
				Description: "Path to a file containing the admin bearer token: the bare token, or a JSON object with a `token` field.",
			},
			"org_api_key": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Organization-scoped API key used for non-interactive CI/CD control-plane operations.",
			},
			"org_api_key_file": schema.StringAttribute{
				Optional:    true,
				Description: "Path to a file containing the organization-scoped API key: the bare key, or the JSON that `thothctl api-keys create --json` prints (its `api_key` field is used).",
			},
			"use_thothctl_session": schema.BoolAttribute{
				Optional: true,
				Description: "Act as the person signed in with `thothctl auth login`, renewing the session as thothctl does. " +
					"Needed for changes that belong to a person (Slack reviewers, team members). Changes that need a recent " +
					"second factor use the proof from `thothctl auth step-up`. Also read from THOTH_USE_THOTHCTL_SESSION=true.",
			},
			"thothctl_session_file": schema.StringAttribute{
				Optional:    true,
				Description: "The thothctl session to use. Defaults to the one `thothctl auth login` saved for this workspace and GovAPI (~/.thoth/sessions/).",
			},
			"retry_max_attempts": schema.Int64Attribute{
				Optional:    true,
				Description: "Maximum retry attempts for transient API/network failures.",
				Validators: []validator.Int64{
					int64validator.Between(1, 10),
				},
			},
			"retry_base_delay_ms": schema.Int64Attribute{
				Optional:    true,
				Description: "Base delay in milliseconds for exponential retry backoff.",
				Validators: []validator.Int64{
					int64validator.Between(50, 10000),
				},
			},
			"retry_max_delay_ms": schema.Int64Attribute{
				Optional:    true,
				Description: "Maximum delay in milliseconds for retry backoff.",
				Validators: []validator.Int64{
					int64validator.Between(100, 60000),
				},
			},
			"request_timeout_seconds": schema.Int64Attribute{
				Optional:    true,
				Description: "Per-request timeout in seconds.",
				Validators: []validator.Int64{
					int64validator.Between(5, 600),
				},
			},
			"insecure_skip_tls_verify": schema.BoolAttribute{
				Optional:    true,
				Description: "Skip TLS certificate verification (development/testing only).",
			},
		},
	}
}

func (p *thothProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if config.TenantID.IsUnknown() {
		resp.Diagnostics.AddError("Invalid provider configuration", "tenant_id must be a known value.")
		return
	}
	if config.APIBaseURL.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("api_base_url"),
			"Unknown api_base_url",
			"api_base_url must be known when provided.",
		)
		return
	}
	if config.ApexDomain.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("apex_domain"),
			"Unknown apex_domain",
			"apex_domain must be known when provided.",
		)
		return
	}

	tenantID := strings.TrimSpace(config.TenantID.ValueString())
	if tenantID == "" {
		tenantID = strings.TrimSpace(os.Getenv("THOTH_TENANT_ID"))
	}
	if tenantID == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("tenant_id"),
			"Missing tenant_id",
			"Set tenant_id or export THOTH_TENANT_ID.",
		)
		return
	}

	apiBaseURL := strings.TrimSpace(config.APIBaseURL.ValueString())
	if apiBaseURL == "" {
		apiBaseURL = defaultAPIBaseURL(tenantID, strings.TrimSpace(config.ApexDomain.ValueString()))
	}

	token := strings.TrimSpace(config.AdminBearerToken.ValueString())
	tokenFile := strings.TrimSpace(config.AdminBearerTokenFile.ValueString())
	orgAPIKey := strings.TrimSpace(config.OrgAPIKey.ValueString())
	orgAPIKeyFile := strings.TrimSpace(config.OrgAPIKeyFile.ValueString())
	envOrgAPIKey := strings.TrimSpace(os.Getenv("THOTH_API_KEY"))

	useSession := boolValueWithDefault(config.UseThothctlSession, strings.EqualFold(strings.TrimSpace(os.Getenv("THOTH_USE_THOTHCTL_SESSION")), "true"))
	if useSession && (token != "" || tokenFile != "" || orgAPIKey != "" || orgAPIKeyFile != "") {
		resp.Diagnostics.AddError(
			"Conflicting credentials",
			"use_thothctl_session signs in as a person; remove admin_bearer_token, org_api_key and their file settings.",
		)
		return
	}
	if token != "" && orgAPIKey != "" {
		resp.Diagnostics.AddError(
			"Conflicting credentials",
			"Set only one auth method: admin_bearer_token/admin_bearer_token_file or org_api_key/org_api_key_file.",
		)
		return
	}
	if tokenFile != "" && orgAPIKeyFile != "" {
		resp.Diagnostics.AddError(
			"Conflicting credential files",
			"Set only one auth method file: admin_bearer_token_file or org_api_key_file.",
		)
		return
	}

	if !useSession && token == "" && tokenFile == "" && orgAPIKey == "" && orgAPIKeyFile == "" && envOrgAPIKey == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("org_api_key"),
			"Missing credentials",
			"Set org_api_key/org_api_key_file (recommended for CI/CD), export THOTH_API_KEY (must be org-scoped), set use_thothctl_session = true after `thothctl auth login`, or configure admin_bearer_token/admin_bearer_token_file.",
		)
		return
	}

	if token == "" && tokenFile != "" {
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			resp.Diagnostics.AddAttributeError(
				path.Root("admin_bearer_token_file"),
				"Cannot read token file",
				fmt.Sprintf("Unable to read %q: %v", tokenFile, err),
			)
			return
		}
		parsed, err := parseBearerTokenFileContents(string(b))
		if err != nil {
			resp.Diagnostics.AddAttributeError(
				path.Root("admin_bearer_token_file"),
				"Unusable token file",
				fmt.Sprintf("Token file %q cannot be used: %v.", tokenFile, err),
			)
			return
		}
		token = parsed
	}
	if orgAPIKey == "" && orgAPIKeyFile != "" {
		b, err := os.ReadFile(orgAPIKeyFile)
		if err != nil {
			resp.Diagnostics.AddAttributeError(
				path.Root("org_api_key_file"),
				"Cannot read API key file",
				fmt.Sprintf("Unable to read %q: %v", orgAPIKeyFile, err),
			)
			return
		}
		parsed, err := parseAPIKeyFileContents(string(b))
		if err != nil {
			resp.Diagnostics.AddAttributeError(
				path.Root("org_api_key_file"),
				"Unusable API key file",
				fmt.Sprintf("API key file %q cannot be used: %v.", orgAPIKeyFile, err),
			)
			return
		}
		orgAPIKey = parsed
	}
	if token != "" && orgAPIKey != "" {
		resp.Diagnostics.AddError(
			"Conflicting credentials",
			"Both bearer token and org API key resolved. Configure only one auth method.",
		)
		return
	}
	var session *client.UserSession
	if useSession {
		sessionFile := strings.TrimSpace(config.ThothctlSessionFile.ValueString())
		if sessionFile == "" {
			defaultPath, err := client.DefaultSessionPath(tenantID, apiBaseURL)
			if err != nil {
				resp.Diagnostics.AddError("Cannot find the thothctl session", err.Error())
				return
			}
			sessionFile = defaultPath
		}
		loaded, err := client.LoadUserSession(sessionFile, tenantID, apiBaseURL)
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("use_thothctl_session"), "Cannot use the thothctl session", err.Error())
			return
		}
		session = loaded
	} else if token == "" && tokenFile == "" && orgAPIKey == "" && orgAPIKeyFile == "" {
		orgAPIKey = envOrgAPIKey
	}

	provisionedVia := "terraform"
	provisionerName := "terraform-provider-thoth"
	if strings.TrimSpace(os.Getenv("PULUMI_COMMAND")) != "" ||
		strings.TrimSpace(os.Getenv("PULUMI_HOME")) != "" ||
		strings.TrimSpace(os.Getenv("PULUMI_PROJECT")) != "" {
		provisionedVia = "pulumi"
		provisionerName = "pulumi-thoth"
	}
	providerVersion := strings.TrimSpace(p.version)
	if providerVersion == "" {
		providerVersion = "dev"
	}

	cfg := client.Config{
		BaseURL:               apiBaseURL,
		TenantID:              tenantID,
		AuthToken:             token,
		APIKey:                orgAPIKey,
		Session:               session,
		UserAgent:             fmt.Sprintf("%s/%s", provisionerName, providerVersion),
		ProvisionedVia:        provisionedVia,
		Provisioner:           provisionerName,
		ProvisionerVersion:    providerVersion,
		RetryMaxAttempts:      int(int64ValueWithDefault(config.RetryMaxAttempts, 4)),
		RetryBaseDelay:        time.Duration(int64ValueWithDefault(config.RetryBaseDelayMs, 300)) * time.Millisecond,
		RetryMaxDelay:         time.Duration(int64ValueWithDefault(config.RetryMaxDelayMs, 5000)) * time.Millisecond,
		RequestTimeout:        time.Duration(int64ValueWithDefault(config.RequestTimeoutSeconds, 30)) * time.Second,
		InsecureSkipTLSVerify: boolValueWithDefault(config.InsecureSkipTLSVerify, false),
	}

	apiClient, err := client.New(cfg)
	if err != nil {
		resp.Diagnostics.AddError(
			"Failed to configure Thoth client",
			err.Error(),
		)
		return
	}

	data := &meta.ClientData{
		Client:   apiClient,
		TenantID: cfg.TenantID,
	}
	resp.DataSourceData = data
	resp.ResourceData = data
}

func (p *thothProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		resources.NewBillingOverageCapResource,
		resources.NewDataHandlingResource,
		resources.NewRecipientPolicyResource,
		resources.NewSIEMDecisionStreamResource,
		resources.NewAgentEnforcementResource,
		resources.NewAgentBaselineSettingsResource,
		resources.NewOrgFloorResource,
		resources.NewOrgLimitsResource,
		resources.NewAgentResource,
		resources.NewGovernanceSettingsResource,
		resources.NewWebhookSettingsResource,
		resources.NewSIEMSettingsResource,
		resources.NewPAMSettingsResource,
		resources.NewOrgSecuritySettingsResource,
		resources.NewModelArtifactResource,
		resources.NewTeamMemberResource,
		resources.NewSlackApprovalsResource,
		resources.NewTenantApproversResource,
		resources.NewAgentOwnersResource,
		resources.NewMDMProviderResource,
		resources.NewMDMSyncResource,
		resources.NewBrowserProviderResource,
		resources.NewBrowserPolicyResource,
		resources.NewBrowserEnrollmentResource,
		resources.NewMCPVendorResource,
		resources.NewToolClassificationResource,
		resources.NewMCPCatalogVerifyResource,
		resources.NewFleetAPIKeyResource,
		resources.NewEndpointAPIKeyResource,
		resources.NewAgentAPIKeyResource,
		resources.NewFleetResource,
		resources.NewPolicyResource,
		resources.NewEndpointResource,
		resources.NewWebhookTestResource,
		resources.NewEvidenceBackfillResource,
		resources.NewEvidencePackResource,
		resources.NewDecisionFieldBackfillResource,
		resources.NewPolicySyncResource,
		resources.NewPolicyBundleResource,
		resources.NewPolicyExceptionResource,
		resources.NewPolicyExceptionReviewResource,
		resources.NewPolicyChangeArtifactApplyResource,
		resources.NewApprovalDecisionResource,
		resources.NewPackAssignmentResource,
		resources.NewPackAssignmentBulkResource,
	}
}

func (p *thothProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		data_sources.NewApprovalsDataSource,
		data_sources.NewPolicyArmingToolsDataSource,
		data_sources.NewScopedExceptionsDataSource,
		data_sources.NewDecisionsDataSource,
		data_sources.NewAPIKeyAuthorizationDataSource,
		data_sources.NewAPIKeysDataSource,
		data_sources.NewBillingPricingDataSource,
		data_sources.NewBillingMonthlyCostDataSource,
		data_sources.NewBillingCreditBankDataSource,
		data_sources.NewBillingEstimateDataSource,
		data_sources.NewBillingInvoicesDataSource,
		data_sources.NewBillingArtifactsDataSource,
		data_sources.NewBillingArtifactDataSource,
		data_sources.NewBillingReportsDataSource,
		data_sources.NewBillingReportDataSource,
		data_sources.NewEvidenceChainDataSource,
		data_sources.NewEvidenceVerifyDataSource,
		data_sources.NewEvidenceBundleDataSource,
		data_sources.NewEvidencePacksDataSource,
		data_sources.NewAgentObserveSummaryDataSource,
		data_sources.NewAgentBaselineDataSource,
		data_sources.NewToolInventoryDataSource,
		data_sources.NewToolClassRecommendationsDataSource,
		data_sources.NewProposalsDataSource,
		data_sources.NewOrgFloorDataSource,
		data_sources.NewOrgLimitsDataSource,
		data_sources.NewEffectiveSettingsDataSource,
		data_sources.NewSessionForensicsDataSource,
		data_sources.NewIncidentForensicsDataSource,
		data_sources.NewAgentLatestForensicsDataSource,
		data_sources.NewFleetsDataSource,
		data_sources.NewFleetDataSource,
		data_sources.NewTenantSettingsDataSource,
		data_sources.NewEndpointsDataSource,
		data_sources.NewEndpointStatsDataSource,
		data_sources.NewGovernanceFeedDataSource,
		data_sources.NewGovernancePacksDataSource,
		data_sources.NewGovernancePackRulesDataSource,
		data_sources.NewGovernancePackRuleVersionsDataSource,
		data_sources.NewGovernanceRuntimeStatusDataSource,
		data_sources.NewGovernanceDay7ReportDataSource,
		data_sources.NewGovernanceReportsOverviewDataSource,
		data_sources.NewGovernanceCostReportDataSource,
		data_sources.NewGovernanceExecutiveSummaryDataSource,
		data_sources.NewGovernanceBoardIncidentSummaryDataSource,
		data_sources.NewReportDataDataSource,
		data_sources.NewPolicyBundlesDataSource,
		data_sources.NewEffectivePolicyBundlesDataSource,
		data_sources.NewGovernanceToolsDataSource,
		data_sources.NewGovernanceEvidenceSLOsDataSource,
		data_sources.NewPolicyExceptionDataSource,
		data_sources.NewPolicyExceptionsDataSource,
		data_sources.NewModelArtifactsDataSource,
		data_sources.NewPolicyChangeArtifactDataSource,
		data_sources.NewPolicyChangeArtifactsDataSource,
		data_sources.NewAPIKeyMetricsDataSource,
		data_sources.NewMDMProvidersDataSource,
		data_sources.NewMDMSyncJobDataSource,
		data_sources.NewBrowserProvidersDataSource,
		data_sources.NewBrowserPoliciesDataSource,
		data_sources.NewBrowserEnrollmentsDataSource,
		data_sources.NewMCPVendorsDataSource,
		data_sources.NewMCPVendorDataSource,
		data_sources.NewMCPInventoryReportDataSource,
		data_sources.NewMCPInventoryDigestDataSource,
	}
}

func int64ValueWithDefault(v types.Int64, fallback int64) int64 {
	if v.IsNull() || v.IsUnknown() {
		return fallback
	}
	return v.ValueInt64()
}

func boolValueWithDefault(v types.Bool, fallback bool) bool {
	if v.IsNull() || v.IsUnknown() {
		return fallback
	}
	return v.ValueBool()
}
