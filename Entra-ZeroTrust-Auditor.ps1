<#
.SYNOPSIS
    Entra ID Zero Trust Posture & Conditional Access Auditor
.DESCRIPTION
    This script utilizes the Microsoft Graph API to assess the current Conditional Access 
    environment against core Zero Trust principles. It audits for Legacy Authentication 
    blocking, Admin MFA enforcement, and Risk-Based access policies.
    Outputs a structured JSON report for compliance and governance tracking.
.NOTES
    Author: Dhruv
    Version: 1.1.0
    Prerequisites: Microsoft.Graph.Identity.SignIns module
#>

param (
    [string]$ExportPath = "C:\temp\ZeroTrust_Audit_Report.json",
    [switch]$ShowOutput
)

# Ensure required modules are installed
$requiredModule = "Microsoft.Graph.Identity.SignIns"
if (-not (Get-Module -ListAvailable -Name $requiredModule)) {
    Write-Warning "Required module '$requiredModule' is missing. Please install it using: Install-Module $requiredModule -Force"
    Exit
}

try {
    Write-Host "[*] Connecting to Microsoft Graph API..." -ForegroundColor Cyan
    # Scopes required for reading CA policies and security baselines
    Connect-MgGraph -Scopes "Policy.Read.All", "Policy.Read.ConditionalAccess" -NoWelcome
    Write-Host "[+] Successfully connected to Entra ID." -ForegroundColor Green
    
    Write-Host "[*] Fetching Conditional Access Policies..." -ForegroundColor Cyan
    $caPolicies = Get-MgIdentityConditionalAccessPolicy

    if (-not $caPolicies) {
        Write-Warning "No Conditional Access policies found in this tenant."
        Exit
    }

    $auditResults = @()
    $legacyAuthBlocked = $false
    $adminMfaEnforced = $false
    $riskPolicyEnabled = $false

    foreach ($policy in $caPolicies) {
        # Check policy state
        $state = $policy.State
        
        # 1. Check for Legacy Authentication Block (Zero Trust Foundation)
        if ($policy.Conditions.ClientAppTypes -contains "exchangeActiveSync" -or $policy.Conditions.ClientAppTypes -contains "other") {
            if ($policy.GrantControls.BuiltInControls -contains "block" -and $state -eq "enabled") {
                $legacyAuthBlocked = $true
            }
        }

        # 2. Check for Admin MFA Enforcement
        if ($policy.Conditions.Users.IncludeRoles -match "Global Administrator" -or $policy.Conditions.Users.IncludeRoles -match "Security Administrator") {
            if ($policy.GrantControls.BuiltInControls -contains "mfa" -and $state -eq "enabled") {
                $adminMfaEnforced = $true
            }
        }

        # 3. Check for Sign-in Risk Policies (Entra ID P2 / Identity Protection)
        if ($null -ne $policy.Conditions.SignInRiskLevels -and $policy.Conditions.SignInRiskLevels.Count -gt 0) {
            if ($state -eq "enabled") {
                $riskPolicyEnabled = $true
            }
        }

        # Add individual policy data to report
        $auditResults += [PSCustomObject]@{
            PolicyName = $policy.DisplayName
            State = $policy.State
            CreatedDateTime = $policy.CreatedDateTime
            ModifiedDateTime = $policy.ModifiedDateTime
        }
    }

    # Compile the final Zero Trust Executive Summary
    $zeroTrustSummary = [PSCustomObject]@{
        ScanDate = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        TotalPoliciesAnalyzed = $caPolicies.Count
        ZeroTrustBaselines = [PSCustomObject]@{
            LegacyAuthenticationBlocked = $legacyAuthBlocked
            AdminMfaStrictlyEnforced = $adminMfaEnforced
            RiskBasedAccessEnabled = $riskPolicyEnabled
        }
        PolicyDetails = $auditResults
    }

    if ($ShowOutput) {
        $zeroTrustSummary | Format-Custom -Depth 3
    }

    # Export to JSON for Purview / Governance ingestion
    $zeroTrustSummary | ConvertTo-Json -Depth 5 | Out-File -FilePath $ExportPath -Encoding utf8
    Write-Host "[+] Audit complete. Zero Trust report exported to: $ExportPath" -ForegroundColor Green

}
catch {
    Write-Error "An error occurred during the audit: $_"
}
finally {
    Write-Host "[*] Disconnecting from Microsoft Graph..." -ForegroundColor Cyan
    Disconnect-MgGraph | Out-Null
}
