param (
  [Parameter(Mandatory = $false)] [string]$StorageAccountName,
  [Parameter(Mandatory = $false)] [string]$StorageAccountKey,
  [Parameter(Mandatory = $false)] [string]$StorageAccountFqdn,
  [Parameter(Mandatory = $true)]  [string]$ShareUrl,
  [int]$DeleteLocalProfileWhenVHDShouldApply = 1,
  [int]$IsDynamic = 1,
  [int]$FlipFlopProfileDirectoryName = 1,
  [int]$KeepLocalDir = 0,
  [int]$OutlookCachedMode = 1,
  [int]$ProfileType = 0,
  [int]$RemoveOrphanedOSTFilesOnLogoff = 1,
  [int]$RoamSearch = 1,
  [int]$ODFCEnabled = 0,
  [int]$IncludeOfficeActivation = 1,
  [int]$IncludeOneDrive = 1,
  [int]$IncludeOneNote = 1,
  [int]$IncludeOutlook = 1,
  [int]$IncludeOutlookPersonalization = 1,
  [int]$IncludeTeams = 1,
  [int]$PreventLoginWithTempProfile = 0,
  [int]$PreventLoginWithFailure = 0,
  [int]$FslogixProfilesEnabled = 1,
  [int]$CleanupInvalidSessions = 1,
  [string]$isKeyAuth = "false",
  [string]$removeAppxPackages = "true",
  [string]$LogPath = "C:\vdaas\logs\fslogix-config.log",
  [string]$LocalConfig = "C:\vdaas",
  [string]$fixRdsAgents = "false",
  [string]$downloadNewestAgent = "false",
  [string]$RegistrationToken = $null,
  [int]$IdleSessionLimitHours = 2,
  [int]$DisconnectedSessionLimitHours = 1,
  [int]$ForceLogoffAfterLimit = 1,
  [int]$ClipboardRedirection = 2,
  [int]$LocalTimezoneRedirection = 1,
  [bool]$ActivateRDAgentChecks = $false,
  [int]$RDSAgentCheckInterval = 15
)

#region Function Convert booleans
$isKeyAuth = [System.Convert]::ToBoolean($isKeyAuth)
$fixRdsAgents = [System.Convert]::ToBoolean($fixRdsAgents)
$downloadNewestAgent = [System.Convert]::ToBoolean($downloadNewestAgent)
$removeAppxPackages = [System.Convert]::ToBoolean($removeAppxPackages)
#endregion

#region Function Logging
function Write-Log {
  param([string]$Message)
  $timestamp = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
  $logMessage = "$timestamp`t$Message"
  Write-Host $logMessage
  $logDir = Split-Path -Path $LogPath
  if (-not (Test-Path -Path $logDir)) {
    New-Item -Path $logDir -ItemType Directory -Force | Out-Null
  }
  $logMessage | Out-File -FilePath $LogPath -Append
}
#endregion

# Function to create registry key if it doesn't exist
function New-RegistryKey {
  param([string]$KeyPath)
  if (-not (Test-Path $KeyPath)) {
    New-Item -Path $KeyPath -Force | Out-Null
    Write-Log "Created registry key: $KeyPath"
  }
}
#endregion

# Function to download file with retries
function DownloadFile($url, $outFile) {
  $retries = 3
  for ($i = 1; $i -le $retries; $i++) {
    try {
      Write-Log "Attempt $i to download: $url"
      (New-Object System.Net.WebClient).DownloadFile($url, $outFile)
      Write-Log "Download successful: $outFile"
      return
    }
    catch {
      if ($i -eq $retries) {
        Write-Log "Download failed after $retries attempts: $_"
        throw
      }
      Write-Log "Retrying in 10 seconds..."
      Start-Sleep -Seconds 10
    }
  }
}
#endregion

# Function to remove Appx packages
function Remove-PerUserAppxPackages {
  Write-Log "Starting AppX package cleanup for current user..."

  $userPackages = Get-AppxPackage 
  $systemWidePackages = Get-AppxPackage -AllUsers | Select-Object -ExpandProperty PackageFullName -Unique

  foreach ($pkg in $userPackages) {
    if ($systemWidePackages -notcontains $pkg.PackageFullName) {
      Write-Log "[REMOVING] $($pkg.Name) ($($pkg.PackageFullName))"
      try {
        Write-Log "Attempting to remove package: $($pkg.PackageFullName)"
        #Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction Stop
      }
      catch {
        Write-Log "[FAILED] Could not remove package: $($pkg.PackageFullName)"
      }
    }
  }
  Write-Log "AppX package cleanup completed."
}
#endregion

# Function to download with fallback
function DownloadWithFallback($urls, $destination) {
  foreach ($url in $urls) {
    try {
      Write-Output "Attempting download from $url"
      Invoke-WebRequest -Uri $url -OutFile $destination -UseBasicParsing -ErrorAction Stop
      Write-Output "Downloaded successfully from $url"
      return
    }
    catch {
      Write-Warning "Failed to download from $url. Attempting next URL..."
    }
  }
  throw "All download attempts failed for $destination"
}

#region Main script logic
if ($isKeyAuth) {
  Write-Log "Configuring cmdkey authentication for $StorageAccountFqdn..."

  New-RegistryKey -KeyPath 'HKLM:\Software\Policies\Microsoft\Windows\DeviceGuard'
  New-RegistryKey -KeyPath 'HKLM:\Software\Policies\Microsoft\AzureADAccount'

  $cmdkeyOutput = cmdkey.exe /add:$StorageAccountFqdn /user:AZURE\$StorageAccountName /pass:$StorageAccountKey 2>&1
  if ($LASTEXITCODE -eq 0) {
    Write-Log "cmdkey executed successfully."
    
    # Optional Logging of cmdkey output
    Write-Log "cmdkey output: $cmdkeyOutput"

    $successFile = Join-Path -Path (Split-Path -Path $LogPath) -ChildPath "keywritten.success"
    Set-Content -Path $successFile -Value "Credential for $StorageAccountFqdn successfully written via cmdkey." -Force
    Write-Log "Success file created: $successFile"
  }
  else {
    Write-Log "cmdkey failed with exit code $LASTEXITCODE"
    Write-Log "cmdkey output: $cmdkeyOutput"
    throw "cmdkey failed. Credential could not be written."
  }

  Set-ItemProperty -Path $fslogixProfilesKey -Name "AccessNetworkAsComputerObject" -Value 1 -Force
  Set-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\AzureADAccount" -Name "LoadCredKeyFromProfile" -Value 1 -Force -ErrorAction Ignore
  Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LsaCfgFlags" -Value 0 -Force
  Set-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\Windows\DeviceGuard" -Name "LsaCfgFlags" -Value 0 -Force

  Write-Log "FSLogix configuration with key authentication completed."
  Write-Log "Connection to share: $ShareUrl established successfully!"
}

if ($removeAppxPackages) {
  Remove-PerUserAppxPackages
}

# Startregion FSLogix Configuration
try {
  Write-Log "Starting FSLogix configuration..."

  $cleanedPath = $ShareUrl -replace "\|", "\\"

  # Define registry paths
  $fslogixProfilesKey = 'HKLM:\SOFTWARE\FSLogix\Profiles'
  $fslogixODFCKey = 'HKLM:\SOFTWARE\Policies\FSLogix\ODFC'

  foreach ($key in @($fslogixProfilesKey, $fslogixODFCKey)) {
    New-RegistryKey -KeyPath $key
  }

  if ($isKeyAuth) {
    Write-Log "Configuring cmdkey authentication for $StorageAccountFqdn..."

    New-RegistryKey -KeyPath 'HKLM:\Software\Policies\Microsoft\Windows\DeviceGuard'
    New-RegistryKey -KeyPath 'HKLM:\Software\Policies\Microsoft\AzureADAccount'

    cmdkey.exe /add:$StorageAccountFqdn /user:AZURE\$StorageAccountName /pass:$StorageAccountKey

    Set-ItemProperty -Path $fslogixProfilesKey -Name "AccessNetworkAsComputerObject" -Value 1 -Force
    Set-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\AzureADAccount" -Name "LoadCredKeyFromProfile" -Value 1 -Force -ErrorAction Ignore
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LsaCfgFlags" -Value 0 -Force
    Set-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\Windows\DeviceGuard" -Name "LsaCfgFlags" -Value 0 -Force

    Write-Log "FSLogix configuration with key authentication completed."
    Write-Log "Connection to share: $ShareUrl established successfully!"
  }

  foreach ($key in @(
      'HKLM:\SOFTWARE\FSLogix',
      'HKLM:\SOFTWARE\FSLogix\Profiles',
      'HKLM:\SOFTWARE\Policies\FSLogix'
    )) {
    New-RegistryKey -KeyPath $key
  }

  Set-ItemProperty -Path $fslogixProfilesKey -Name "Enabled" -Value 1 -Force
  Set-ItemProperty -Path $fslogixProfilesKey -Name "VHDLocations" -Value $ShareUrl -Force


  $fslogixProfileSettings = @{
    DeleteLocalProfileWhenVHDShouldApply = $DeleteLocalProfileWhenVHDShouldApply
    CleanupInvalidSessions               = $CleanupInvalidSessions
    Enabled                              = $FslogixProfilesEnabled
    VHDLocations                         = $cleanedPath
    IsDynamic                            = $IsDynamic
    PreventLoginWithFailure              = $PreventLoginWithFailure
    PreventLoginWithTempProfile          = $PreventLoginWithTempProfile
    FlipFlopProfileDirectoryName         = $FlipFlopProfileDirectoryName
    KeepLocalDir                         = $KeepLocalDir
    OutlookCachedMode                    = $OutlookCachedMode
    ProfileType                          = $ProfileType
    RemoveOrphanedOSTFilesOnLogoff       = $RemoveOrphanedOSTFilesOnLogoff
    RoamSearch                           = $RoamSearch
    SIDDirNameMatch                      = "%username%_%sid%"
    SIDDirNamePattern                    = "%username%_%sid%"
    VHDNameMatch                         = "Profile_%username%"
    VHDNamePattern                       = "Profile_%username%"
    VolumeType                           = "vhdx"
  }

  foreach ($item in $fslogixProfileSettings.GetEnumerator()) {
    Set-ItemProperty -Path $fslogixProfilesKey -Name $item.Key -Value $item.Value -Force
    Write-Log "Set FSLogix Profiles property: $($item.Key)"
  }

  $fslogixODFCSettings = @{
    VHDLocations                  = $cleanedPath
    SIDDirNameMatch               = "%username%_%sid%"
    SIDDirNamePattern             = "%username%_%sid%"
    VHDNameMatch                  = "Profile_M365_%username%"
    VHDNamePattern                = "Profile_M365_%username%"
    Enabled                       = $ODFCEnabled
    PreventLoginWithFailure       = $PreventLoginWithFailure
    PreventLoginWithTempProfile   = $PreventLoginWithTempProfile
    IncludeOfficeActivation       = $IncludeOfficeActivation
    IncludeOneDrive               = $IncludeOneDrive
    IncludeOneNote                = $IncludeOneNote
    IncludeOutlook                = $IncludeOutlook
    IncludeOutlookPersonalization = $IncludeOutlookPersonalization
    IncludeTeams                  = $IncludeTeams
    IsDynamic                     = $IsDynamic
    OutlookCachedMode             = $OutlookCachedMode
  }

  foreach ($item in $fslogixODFCSettings.GetEnumerator()) {
    if ($item.Value -is [int]) {
      $propertyType = "DWORD"
    }
    else {
      $propertyType = "String"
    }

    New-ItemProperty -Path $fslogixODFCKey -Name $item.Key -Value $item.Value -PropertyType $propertyType -Force
    Write-Log "Set FSLogix ODFC property: $($item.Key)"
  }
  Write-Log "FSLogix configuration completed successfully."
  # Endregion

  # Startregion Clipboard Redirection
  Write-Log "Starting RDP configuration..."
  try {
    $rdpPolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'

    # Add Reg Key
    New-RegistryKey -KeyPath $rdpPolicyKey 

    # Configure Clipboard Settings
    Set-ItemProperty -Path $rdpPolicyKey -Name "SCClipLevel" -Value $ClipboardRedirection -Force -ErrorAction Ignore
    Write-Log "Added Value:[$ClipboardRedirection] as SCClipLevel to [$rdpPolicyKey]"

    Set-ItemProperty -Path $rdpPolicyKey -Name "CSClipLevel" -Value $ClipboardRedirection -Force -ErrorAction Ignore
    Write-Log "Added Value:[$ClipboardRedirection] as CSClipLevel to [$rdpPolicyKey]"

    # Convert hours to milliseconds
    $idleMs = $IdleSessionLimitHours * 60 * 60 * 1000
    $disconnectedMs = $DisconnectedSessionLimitHours * 60 * 60 * 1000

    Set-ItemProperty -Path $rdpPolicyKey -Name "MaxIdleTime" -Value $idleMs -Type DWord
    Write-Log "Set MaxIdleTime to $IdleSessionLimitHours hour(s) ($idleMs ms)"

    Set-ItemProperty -Path $rdpPolicyKey -Name "MaxDisconnectionTime" -Value $disconnectedMs -Type DWord
    Write-Log "Set MaxDisconnectionTime to $DisconnectedSessionLimitHours hour(s) ($disconnectedMs ms)"

    Set-ItemProperty -Path $rdpPolicyKey -Name "fResetBroken" -Value $ForceLogoffAfterLimit -Type DWord
    Write-Log "Set fResetBroken to $ForceLogoffAfterLimit (`1 = logoff, 0 = disconnect only`)"

    # Set Local Timezone
    Set-ItemProperty -Path $rdpPolicyKey -Name "fEnableTimeZoneRedirection" -Value $LocalTimezoneRedirection -Type DWord
    Write-Log "Set Timezone Redirection to $LocalTimezoneRedirection (`1 = enabled, 0 = disabled`)"
    #endregion
  }

  catch {
    Write-Log "Error setting RDP Settings: $_"
  }
  # Endregion

  #region Configure RDP settings for AVD
  if (($fixRdsAgents -or $downloadNewestAgent) -and ($RegistrationToken.Length -gt 20)) {

    Write-Log "Uninstalling legacy AVD agents..."
    $oldApps = @(
      "Remote Desktop Agent Boot Loader",
      "Remote Desktop Services Infrastructure Agent",
      "Remote Desktop Services Infrastructure Geneva Agent",
      "Remote Desktop Services SxS Network Stack"
    )

    foreach ($app in $oldApps) {
      $product = Get-WmiObject -Class Win32_Product | Where-Object { $_.Name -like $app }
      if ($product) {
        Write-Log "Uninstalling $app..."
        $product.Uninstall()
      }
    }

    $agentPath = Join-Path $LocalConfig "Microsoft.RDInfra.RDAgent.msi"
    $bootLoaderPath = Join-Path $LocalConfig "Microsoft.RDInfra.RDAgentBootLoader.msi"

    # Define primary and fallback URLs
    $agentUrls = @(
      "https://query.prod.cms.rt.microsoft.com/cms/api/am/binary/RWrmXv",
      "https://go.microsoft.com/fwlink/?linkid=2310011"
    )

    $bootLoaderUrls = @(
      "https://query.prod.cms.rt.microsoft.com/cms/api/am/binary/RWrxrH",
      "https://go.microsoft.com/fwlink/?linkid=2311028"
    )

    # Download agent
    if (-not (Test-Path $agentPath)) {
      DownloadWithFallback -urls $agentUrls -destination $agentPath
    }

    # Download boot loader
    if (-not (Test-Path $bootLoaderPath) -or $downloadNewestAgent) {
      DownloadWithFallback -urls $bootLoaderUrls -destination $bootLoaderPath
    }

    if ([System.Environment]::OSVersion.Version.Major -gt 6) {
      Write-Log "Installing AVD agent"
      $ret = Start-Process -Wait -PassThru -FilePath $agentPath -ArgumentList "/quiet /qn /norestart /passive RegistrationToken=$RegistrationToken"
      Write-Log "AVD agent installation exit code: $($ret.ExitCode)"

      if ($ret.ExitCode -ne 0) {
        Write-Log "Retrying AVD agent installation in 15 seconds..."
        Start-Sleep -Seconds 15
        $ret = Start-Process -Wait -PassThru -FilePath $agentPath -ArgumentList "/quiet /qn /norestart /passive RegistrationToken=$RegistrationToken"
        Write-Log "Retry result: $($ret.ExitCode)"
      }

      Write-Log "Installing AVD Boot Loader"
      Start-Process -Wait -FilePath "${LocalConfig}\Microsoft.RDInfra.RDAgentBootLoader.msi" -ArgumentList "/quiet /qn /norestart /passive"
      Write-Log "Waiting for AVD Boot Loader service to start..."
      $retryCount = 0
      while ( -not (Get-Service "RDAgentBootLoader" -ErrorAction SilentlyContinue)) {
        $retry = ($retryCount -lt 6)
        Write-Log "Service RDAgentBootLoader was not found"
        if ($retry) { 
          Write-Log "Retrying again in 30 seconds, this will be retry $retryCount"
        } 
        else {
          Write-Log "Retry limit exceeded"
          throw "RDAgentBootLoader didn't become available after 6 retries"
        }            
        $retryCount++
        Start-Sleep -Seconds 30
      }

      Write-Log "Reinstalling AVD Monitoring Agent"
      $files = @(Get-ChildItem -Path "$($env:ProgramFiles)\Microsoft RDInfra\Microsoft.RDInfra.Geneva.Installer*.msi")
      if ($files.Length -eq 0) {
        Write-Log "Couldn't find binaries for AVD Monitoring Agent, downloading latest version..."
      }
      else {
        $file = $files[$files.Length - 1]
        Write-Log "Found Monitoring Agent $file starting reinstall"
        Start-Process -Wait -FilePath "$file" -ArgumentList "/quiet /qn /norestart /passive /l*v `"$($env:windir)\system32\logfiles\AVD-MonitoringAgentMsi.log`""
      }
    }
  }
  #endregion

  #region to configure RDAgent checks
  if ($ActivateRDAgentChecks) {
    Write-Log "Configuring RDAgent checks..."
    # Create the script content
    $serviceName = "RDAgentBootLoader"

    $scriptTemplate = @'
$interval = {0}
$run = $true
$counter = 0
$serviceName = "{1}"

do {{
    Start-Sleep -Seconds $interval
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue

    if ($service -ne $null -and $service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {{
        Write-Log "Starting service: $serviceName"
        Start-Service -Name $serviceName -ErrorAction SilentlyContinue
    }}

    $counter++
    if ($counter -gt 10) {{ $interval = 90 }}
    if ($counter -gt 20) {{ $run = $false }}
}} while ($run)
'@

    $scriptContent = $scriptTemplate -f $RDSAgentCheckInterval, $serviceName

    # Script Path
    $scriptPath = "$($LocalConfig)\CheckRDAgentBootLoader.ps1"

    # Create LocalConfig directory if it doesn't exist
    if (-not (Test-Path -Path $LocalConfig)) {
      New-Item -ItemType Directory -Path $LocalConfig -Force
    }

    # Write the script content to a file
    Set-Content -Path $scriptPath -Value $scriptContent -Force

    # Create Scheduled Task
    $action = New-ScheduledTaskAction -Execute "PowerShell.exe" `
      -Argument "-NoProfile -WindowStyle Hidden -File `"$scriptPath`""

    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) `
      -RepetitionInterval (New-TimeSpan -Minutes $RDSAgentCheckInterval) `
      -RepetitionDuration (New-TimeSpan -Days 90)
    
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" `
      -LogonType ServiceAccount -RunLevel Highest

    Register-ScheduledTask -TaskName "RDAgentBootLoader Monitor" `
      -Action $action `
      -Trigger $trigger `
      -Principal $principal `
      -Description "Monitors and starts the RDAgentBootLoader service"
  }
}
# endregion

catch {
  Write-Log "Error encountered: $_"
  exit 1
}