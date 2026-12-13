# Read-only on the target PC. Does not install drivers or generate input.
param([string]$OutputPath = (Join-Path $PSScriptRoot "windows-mce-check.json"))
$ErrorActionPreference = "Stop"
$roots = @(Get-PnpDevice -PresentOnly | Where-Object {
    $_.InstanceId -like 'USB\VID_1784&PID_0008*'
})
function Get-DevicePropertyValue([string]$Id, [string]$Key) {
    try { return (Get-PnpDeviceProperty -InstanceId $Id -KeyName $Key -ErrorAction Stop).Data }
    catch { return $null }
}
function Get-MceAncestor([string]$Id) {
    $seen = @{}
    for ($n = 0; $n -lt 32 -and $Id; $n++) {
        if ($seen.ContainsKey($Id)) { break }
        $seen[$Id] = $true
        foreach ($root in $roots) {
            if ($root.InstanceId -eq $Id) { return $Id }
        }
        $Id = Get-DevicePropertyValue $Id 'DEVPKEY_Device_Parent'
    }
    return $null
}
$usb = @($roots | ForEach-Object {
    [ordered]@{
        InstanceId = $_.InstanceId; Status = $_.Status; Name = $_.FriendlyName
        Service = Get-DevicePropertyValue $_.InstanceId 'DEVPKEY_Device_Service'
        DriverInf = Get-DevicePropertyValue $_.InstanceId 'DEVPKEY_Device_DriverInfPath'
        ProblemCode = Get-DevicePropertyValue $_.InstanceId 'DEVPKEY_Device_ProblemCode'
    }
})
$inputs = @(Get-PnpDevice -PresentOnly | Where-Object {
    $_.Class -in @('Keyboard', 'Mouse')
} | ForEach-Object {
    $ancestor = Get-MceAncestor $_.InstanceId
    if ($ancestor) {
        [ordered]@{ Class = $_.Class; InstanceId = $_.InstanceId; Name = $_.FriendlyName
            Status = $_.Status; MceUsbAncestor = $ancestor }
    }
})
$native = @($usb | Where-Object { $_.Service -eq 'usbcir' -and $_.Status -eq 'OK' })
$keyboard = @($inputs | Where-Object { $_.Class -eq 'Keyboard' -and $_.Status -eq 'OK' })
$mouse = @($inputs | Where-Object { $_.Class -eq 'Mouse' -and $_.Status -eq 'OK' })
$result = [ordered]@{
    Timestamp = (Get-Date).ToString('o')
    OSVersion = [Environment]::OSVersion.Version.ToString()
    Architecture = $env:PROCESSOR_ARCHITECTURE
    Usb = $usb; InputChildren = $inputs
    NativeUsbDriverLoaded = $native.Count -gt 0
    RelatedKeyboardPresent = $keyboard.Count -gt 0
    RelatedMousePresent = $mouse.Count -gt 0
    DriverStagePassed = ($native.Count -gt 0 -and $keyboard.Count -gt 0 -and $mouse.Count -gt 0)
    ActualInputTested = $false; WifiControlTested = $false; ColdStartTested = $false
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
$result | ConvertTo-Json -Depth 8
Write-Host "Saved: $OutputPath"
