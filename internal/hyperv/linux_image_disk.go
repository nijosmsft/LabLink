package hyperv

// Hyper-V can replace a disk attachment with an AVHDX while an automatic
// checkpoint is active or merging. Exact filename checks cannot prove detach.
const linuxImageDiskReferencesPowerShell = `
function Test-LabLinkVHDReference([string]$Path, [string]$Target) {
    $Target = [IO.Path]::GetFullPath($Target)
    $current = $Path
    $seen = @{}
    while ($current) {
        $current = [IO.Path]::GetFullPath($current)
        if ($current.Equals($Target, [StringComparison]::OrdinalIgnoreCase)) { return $true }
        if ($seen.ContainsKey($current) -or $seen.Count -ge 64) {
            throw "VHD_PARENT_CYCLE_OR_DEPTH: '$current'"
        }
        $seen[$current] = $true
        $current = [string](Get-VHD -Path $current -ErrorAction Stop).ParentPath
    }
    return $false
}
function Get-LabLinkVHDReferences([string]$Target, $VMs) {
    foreach ($candidateVM in @($VMs)) {
        foreach ($drive in @(Get-VMHardDiskDrive -VM $candidateVM -ErrorAction Stop)) {
            if ($drive.Path -and (Test-LabLinkVHDReference ([string]$drive.Path) $Target)) {
                [pscustomobject]@{VMId=$candidateVM.Id;Drive=$drive;SnapshotId=''}
            }
        }
        foreach ($snapshot in @(Get-VMSnapshot -VM $candidateVM -ErrorAction Stop)) {
            foreach ($drive in @(Get-VMHardDiskDrive -VMSnapshot $snapshot -ErrorAction Stop)) {
                if ($drive.Path -and (Test-LabLinkVHDReference ([string]$drive.Path) $Target)) {
                    [pscustomobject]@{VMId=$candidateVM.Id;Drive=$drive;SnapshotId=[string]$snapshot.Id}
                }
            }
        }
    }
}
function Assert-LabLinkVHDUnreferenced([string]$Path) {
    if (@(Get-LabLinkVHDReferences $Path @(Get-VM -ErrorAction Stop)).Count -ne 0 -or
        [bool](Get-VHD -Path $Path -ErrorAction Stop).Attached) {
        throw "STAGING_VHDX_IN_USE: '$Path' remains attached or checkpoint-referenced"
    }
}
`
