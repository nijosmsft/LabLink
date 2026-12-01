package hyperv

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nijosmsft/lablink/internal/linuximage"
)

func diskReferenceFixture(root, mode string) string {
	return fmt.Sprintf(`
$root = [IO.Path]::GetFullPath(%s)
$mode = %s
$target = Join-Path $root 'stage.vhdx'
$child = Join-Path $root 'checkpoint.avhdx'
$osDisk = Join-Path $root 'os.vhdx'
$script:currentPath = $target
if ($mode -eq 'merging' -or $mode -eq 'snapshot') { $script:currentPath = $child }
$script:removed = 0
$script:sleeps = 0
$script:disabled = 0
function Get-VM {
    [CmdletBinding()]param($Name)
    [pscustomobject]@{Id='owned-vm';Name='builder';State='Off'}
}
function Set-VM {
    [CmdletBinding()]param($VM,[bool]$AutomaticCheckpointsEnabled)
    if ($AutomaticCheckpointsEnabled) { throw 'builder automatic checkpoints were enabled' }
    $script:disabled++
}
function Get-VMHardDiskDrive {
    [CmdletBinding()]param($VM,$VMSnapshot,$VMName)
    if ($VMSnapshot) {
        if ($mode -eq 'snapshot') { [pscustomobject]@{Path=$target} }
        return
    }
    [pscustomobject]@{Path=$osDisk}
    if ($script:currentPath) { [pscustomobject]@{Path=$script:currentPath} }
}
function Get-VMSnapshot {
    [CmdletBinding()]param($VM)
    if ($mode -eq 'snapshot') { [pscustomobject]@{Id='existing-user-checkpoint'} }
}
function Get-VHD {
    [CmdletBinding()]param($Path)
    if ($Path -eq $child) {
        if ($mode -eq 'cycle') { return [pscustomobject]@{ParentPath=$child} }
        return [pscustomobject]@{ParentPath=$target}
    }
    [pscustomobject]@{ParentPath='';Attached=($mode -eq 'mounted');VhdType='Dynamic';BlockSize=1MB;Size=32GB}
}
function Remove-VMHardDiskDrive {
    [CmdletBinding()]param($VMHardDiskDrive)
    if ($VMHardDiskDrive.Path -ne $target) { throw 'removed the wrong disk or an unmerged child' }
    $script:removed++
    $script:currentPath=''
}
function Start-Sleep {
    param($Seconds)
    $script:sleeps++
    if ($mode -eq 'merging') { $script:currentPath=$target }
}
function Move-Item {
    [CmdletBinding()]param($LiteralPath,$Destination,[switch]$Force)
    [IO.File]::WriteAllText((Join-Path $root 'unsafe-move'),'called')
    throw 'unexpected publish/state mutation while referenced'
}
`, PSLit(root), PSLit(mode))
}

func runDiskScript(t *testing.T, script string, success bool) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-Command", "& ([scriptblock]::Create([Console]::In.ReadToEnd()))")
	cmd.Stdin = strings.NewReader("$ErrorActionPreference='Stop'\n$env:PSModulePath=Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\Modules'\n" + script)
	out, err := cmd.CombinedOutput()
	if (err == nil) != success {
		t.Fatalf("disk lifecycle script err=%v, expected success=%t:\n%s", err, success, out)
	}
	return string(out)
}

func TestBuilderDetachWaitsForCheckpointMergeBeforeRemovingDisk(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state.json")
	if err := os.WriteFile(state, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	script, err := BuildLinuxImageBuilderDetachScript(LinuxImageBuilderDetachParams{
		VMName: "builder", VHDXPath: filepath.Join(root, "stage.vhdx"), StatePath: state,
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture := diskReferenceFixture(root, "merging") + `
Remove-Item Function:\Move-Item
`
	out := runDiskScript(t, fixture+script+`
if ($script:sleeps -ne 1 -or $script:removed -ne 1 -or $script:disabled -ne 1) {
    throw 'false detach: the checkpoint child was not settled and removed'
}
`, true)
	if !strings.Contains(out, `"detached":true`) {
		t.Fatalf("detach did not complete: %s", out)
	}
}

func TestBuilderDetachPreservesExistingCheckpointAndDoesNotClaimSuccess(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state.json")
	if err := os.WriteFile(state, []byte(`{"phase":"disk_attached"}`), 0600); err != nil {
		t.Fatal(err)
	}
	script, err := BuildLinuxImageBuilderDetachScript(LinuxImageBuilderDetachParams{
		VMName: "builder", VHDXPath: filepath.Join(root, "stage.vhdx"), StatePath: state,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := runDiskScript(t, diskReferenceFixture(root, "snapshot")+script, false)
	if !strings.Contains(out, "BUILDER_CHECKPOINT_DISK_IN_USE") {
		t.Fatalf("existing checkpoint was not protected: %s", out)
	}
	data, _ := os.ReadFile(state)
	if string(data) != `{"phase":"disk_attached"}` {
		t.Fatalf("failed detach cleared the attachment state: %s", data)
	}
}

func TestImagePublishRejectsActiveCheckpointAndMountedReferencesBeforeMove(t *testing.T) {
	for _, mode := range []string{"direct", "merging", "snapshot", "mounted", "detached"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			staged := filepath.Join(root, "stage.vhdx")
			if err := os.WriteFile(staged, []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			cacheKey, err := linuximage.CacheKey(strings.Repeat("a", 64), 32)
			if err != nil {
				t.Fatal(err)
			}
			final := filepath.Join(root, "published.vhdx")
			script, err := BuildLinuxImagePublishScript(LinuxImagePublishParams{
				StagedVHDX: staged, FinalVHDX: final, MetadataPath: filepath.Join(root, "metadata.json"),
				StatePath: filepath.Join(root, "state.json"),
				Metadata: linuximage.ImageMetadata{
					SchemaVersion: linuximage.TransformSchema, Source: linuximage.FixedSource(),
					ImageSHA256: strings.Repeat("a", 64), CacheKey: cacheKey, DiskSizeGB: 32,
					PreparedSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("fixture"))),
					PreparedVHDX:   final, BuilderProfile: "builder", BuilderProfileFingerprint: strings.Repeat("b", 64),
					Verification: linuximage.VerificationState{Status: linuximage.VerificationVerified, Signer: linuximage.UbuntuSigningKeyFingerprint},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			fixture := diskReferenceFixture(root, mode)
			if mode == "mounted" || mode == "snapshot" {
				fixture += "$script:currentPath=''\n"
			}
			if mode == "detached" {
				if err := os.WriteFile(filepath.Join(root, "state.json"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
				fixture += "$script:currentPath=''; Remove-Item Function:\\Move-Item\n$env:LABLINK_HYPERV_RESTRICTED='0'\n"
				out := runDiskScript(t, fixture+script+`
Set-ItemProperty -LiteralPath $finalVHDX -Name IsReadOnly -Value $false
Set-ItemProperty -LiteralPath $metadataPath -Name IsReadOnly -Value $false
`, true)
				if !strings.Contains(out, `"ready":true`) {
					t.Fatalf("unreferenced image was not published: %s", out)
				}
				return
			}
			out := runDiskScript(t, fixture+script, false)
			if !strings.Contains(out, "STAGING_VHDX_IN_USE") {
				t.Fatalf("publication did not reject %s reference: %s", mode, out)
			}
			if _, err := os.Stat(filepath.Join(root, "unsafe-move")); !os.IsNotExist(err) {
				t.Fatal("publication attempted mutation before rejecting references")
			}
			if data, err := os.ReadFile(staged); err != nil || string(data) != "fixture" {
				t.Fatalf("staging disk was changed while referenced: %v", err)
			}
		})
	}
}

func TestDiskReferenceInspectionRejectsParentCycles(t *testing.T) {
	root := t.TempDir()
	out := runDiskScript(t, diskReferenceFixture(root, "cycle")+linuxImageDiskReferencesPowerShell+
		"\nTest-LabLinkVHDReference $child $target\n", false)
	if !strings.Contains(out, "VHD_PARENT_CYCLE_OR_DEPTH") {
		t.Fatalf("cyclic disk chain did not fail explicitly: %s", out)
	}

}

func TestDiskReferenceNormalizesEquivalentPaths(t *testing.T) {
	runDiskScript(t, linuxImageDiskReferencesPowerShell+`
function Get-VHD {
    [CmdletBinding()]param($Path)
    throw 'matching the same canonical disk must not read its parent'
}
$spelled = Join-Path $env:SystemRoot '..\LabLinkFixture\stage.vhdx'
$canonical = [IO.Path]::GetFullPath($spelled)
if (-not (Test-LabLinkVHDReference $canonical $spelled)) {
    throw 'equivalent names for the same disk were not recognized'
}
`, true)
}
