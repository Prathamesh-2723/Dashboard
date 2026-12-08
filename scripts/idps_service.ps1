<#
.SYNOPSIS
  Unified startup, health check, emergency stop, and graceful shutdown helper
  for the Independent Real-Time IDPS Engine Service.
.EXAMPLE
  .\scripts\idps_service.ps1 start
  .\scripts\idps_service.ps1 status
  .\scripts\idps_service.ps1 emergency-stop
  .\scripts\idps_service.ps1 stop
#>
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("start", "status", "stop", "emergency-stop")]
    [string]$Action,
    [string]$Mode = "passive",
    [int]$Port = 8765
)

$BaseUrl = "http://127.0.0.1:$Port"
$ProjectRoot = Split-Path -Parent $PSScriptRoot

switch ($Action) {
    "start" {
        Write-Host "Starting Independent IDPS Service on $BaseUrl (mode=$Mode)..." -ForegroundColor Cyan
        Start-Process -FilePath "python" -ArgumentList "run_idps_service.py --port $Port --mode $Mode" -WorkingDirectory $ProjectRoot
        Start-Sleep -Seconds 2
        try {
            $resp = Invoke-RestMethod -Uri "$BaseUrl/health" -Method Get -TimeoutSec 3
            Write-Host "IDPS Service OPERATIONAL (PID=$($resp.service_pid), Mode=$($resp.metrics.mode))" -ForegroundColor Green
        } catch {
            Write-Warning "Service started in background; health endpoint not yet reachable: $_"
        }
    }
    "status" {
        try {
            $resp = Invoke-RestMethod -Uri "$BaseUrl/health" -Method Get -TimeoutSec 3
            $m = $resp.metrics
            Write-Host "IDPS Service: OPERATIONAL (PID=$($resp.service_pid))" -ForegroundColor Green
            Write-Host "Mode: $($m.mode) | Acquisition: $($m.acquisition_status) | Real Blocking: $($m.enforcement_capabilities.supports_real_blocking)"
            Write-Host "Observed: $($m.total_observed_packets) | Recorded: $($m.total_recorded_packets) | Forwarded: $($m.total_forwarded_packets) | Dropped: $($m.total_dropped_packets) | Held: $($m.currently_held_packets)"
            Write-Host "Recording Failures: $($m.recording_failures) | Capture Losses: $($m.capture_losses)"
        } catch {
            Write-Host "IDPS Service is NOT running on $BaseUrl." -ForegroundColor Yellow
        }
    }
    "emergency-stop" {
        try {
            $resp = Invoke-RestMethod -Uri "$BaseUrl/capture/emergency-stop" -Method Post -ContentType "application/json" -Body "{}" -TimeoutSec 3
            Write-Host "EMERGENCY STOP executed: $($resp | ConvertTo-Json -Compress)" -ForegroundColor Red
        } catch {
            Write-Error "Failed to reach IDPS service for emergency stop: $_"
        }
    }
    "stop" {
        try {
            $resp = Invoke-RestMethod -Uri "$BaseUrl/shutdown" -Method Post -ContentType "application/json" -Body "{}" -TimeoutSec 3
            Write-Host "Graceful shutdown requested: $($resp | ConvertTo-Json -Compress)" -ForegroundColor Cyan
        } catch {
            Write-Host "IDPS Service is not running on $BaseUrl." -ForegroundColor Yellow
        }
    }
}
