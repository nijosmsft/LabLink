package mcptools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"strings"
	"time"

	"github.com/nijosmsft/lablink/internal/appliance"
	"github.com/nijosmsft/lablink/internal/hyperv"
	"github.com/nijosmsft/lablink/internal/isolated"
	"github.com/nijosmsft/lablink/internal/isolatedstate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func interruptedApplianceCall(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	switch status.Code(err) {
	case codes.Canceled, codes.Unavailable, codes.DeadlineExceeded:
		return true
	default:
		return false
	}
}

// Only inspect after an uncertain configuration result. Replaying a network
// creation here could allocate a second switch after the first one committed.
func recoverNetworkConfiguration(
	ctx context.Context,
	timeout, interval time.Duration,
	config appliance.StaticConfig,
	refresh func(context.Context) error,
	inspect func(context.Context) (isolated.ApplianceSnapshot, error),
) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var lastErr error
	for {
		if err := waitCtx.Err(); err != nil {
			return errors.Join(err, lastErr)
		}
		if refresh != nil {
			if err := refresh(waitCtx); err != nil {
				// One unrelated offline VM must not prevent verifying this
				// appliance after its own endpoint was successfully refreshed.
				log.Printf("isolated network recovery: endpoint refresh: %v", err)
			}
		}
		probeCtx, stop := context.WithTimeout(waitCtx, 5*time.Second)
		snapshot, err := inspect(probeCtx)
		stop()
		if err == nil {
			err = verifyRecoveredConfiguration(config, snapshot)
			if err == nil {
				return nil
			}
		} else if !interruptedApplianceCall(waitCtx, err) &&
			isolated.ErrorCode(err) != string(appliance.CodeNotReady) {
			return err
		}
		lastErr = err
		timer := time.NewTimer(interval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return errors.Join(waitCtx.Err(), lastErr)
		case <-timer.C:
		}
	}
}

func verifyRecoveredConfiguration(want appliance.StaticConfig, got isolated.ApplianceSnapshot) error {
	if !got.Ready || !got.PolicyVerified || got.Error != "" || got.MainIPv4 == "" {
		return errors.New("appliance networking is not verified ready")
	}
	expectedNetworks := make(map[string]appliance.StaticNetwork)
	for _, network := range want.Networks {
		expectedNetworks[network.ID] = network
	}
	actualNetworks := make(map[string]appliance.StaticNetwork)
	for _, network := range got.Config.Networks {
		expected, found := expectedNetworks[network.ID]
		if !found || network.State != "active" || network.LastError != "" || network.InterfaceName == "" {
			return fmt.Errorf("network %q is not the expected active NIC", network.ID)
		}
		var actualDNS, expectedDNS []string
		if err := json.Unmarshal([]byte(network.DNSServersJSON), &actualDNS); err != nil {
			return err
		}
		if expected.DNSServersJSON == "" {
			expected.DNSServersJSON = "[]"
		}
		if err := json.Unmarshal([]byte(expected.DNSServersJSON), &expectedDNS); err != nil {
			return err
		}
		if strings.Join(actualDNS, "\x00") != strings.Join(expectedDNS, "\x00") {
			return fmt.Errorf("network %q DNS policy differs", network.ID)
		}
		value := appliance.StaticNetwork{
			ID: network.ID, CIDR: network.CIDR, GatewayIPv4: network.GatewayIPv4,
			NICMAC: normalizeVMMAC(network.NICMAC), InterfaceName: network.InterfaceName,
			DNSServersJSON: expected.DNSServersJSON,
		}
		expected.NICMAC = normalizeVMMAC(expected.NICMAC)
		if expected.InterfaceName == "" {
			expected.InterfaceName = network.InterfaceName
		}
		expectedNetworks[network.ID] = expected
		actualNetworks[network.ID] = value
	}
	expectedGuests := make(map[string]appliance.StaticGuest)
	for _, guest := range want.Guests {
		guest.MAC = normalizeVMMAC(guest.MAC)
		expectedGuests[guest.ID] = guest
	}
	actualGuests := make(map[string]appliance.StaticGuest)
	for _, guest := range got.Config.Guests {
		if guest.State != "active" || guest.LastError != "" {
			return fmt.Errorf("guest %q is not active", guest.ID)
		}
		actualGuests[guest.ID] = appliance.StaticGuest{
			ID: guest.ID, NetworkID: guest.NetworkID, IPv4: guest.IPv4, MAC: normalizeVMMAC(guest.MAC),
		}
	}
	expectedRelays := make(map[string]appliance.StaticRelay)
	for _, relay := range want.Relays {
		expectedRelays[relay.ID] = relay
	}
	actualRelays := make(map[string]appliance.StaticRelay)
	for _, relay := range got.Config.Relays {
		if relay.State != "ready" || relay.LastBindError != "" || relay.BoundMainIP != got.MainIPv4 {
			return fmt.Errorf("relay %q is not bound to the current endpoint", relay.ID)
		}
		actualRelays[relay.ID] = appliance.StaticRelay{
			ID: relay.ID, VMID: relay.VMID, ListenPort: relay.ListenPort, TargetIPv4: relay.TargetIPv4, TargetPort: relay.TargetPort,
		}
	}
	expectedNAT := make(map[string]appliance.StaticNAT)
	forwarding := false
	for _, nat := range want.NAT {
		expectedNAT[nat.VMID] = nat
		forwarding = forwarding || nat.Enabled
	}
	actualNAT := make(map[string]appliance.StaticNAT)
	for _, nat := range got.Config.NAT {
		if nat.LastError != "" || nat.State != "enabled" && nat.State != "disabled" {
			return fmt.Errorf("guest %q has unverified NAT state", nat.VMID)
		}
		actualNAT[nat.VMID] = appliance.StaticNAT{
			VMID: nat.VMID, ConntrackMark: nat.ConntrackMark, Enabled: nat.State == "enabled",
		}
	}
	if !maps.Equal(expectedNetworks, actualNetworks) || !maps.Equal(expectedGuests, actualGuests) ||
		!maps.Equal(expectedRelays, actualRelays) || !maps.Equal(expectedNAT, actualNAT) ||
		forwarding != got.IPv4Forwarding ||
		len(actualNetworks) != len(got.Config.Networks) || len(actualGuests) != len(got.Config.Guests) ||
		len(actualRelays) != len(got.Config.Relays) || len(actualNAT) != len(got.Config.NAT) {
		return errors.New("live appliance configuration does not match the requested configuration")
	}
	return nil
}

func verifyNetworkHostBinding(ctx context.Context, deps *isolatedLifecycleDeps, target Target, orchestrator isolatedstate.Orchestrator, network isolatedstate.PrivateNetwork) error {
	script := fmt.Sprintf(`
$vm = Get-VM -Id %s -ErrorAction Stop
$switch = Get-VMSwitch -Id %s -ErrorAction Stop
if ([string]$switch.SwitchType -cne 'Private' -or [string]$switch.Name -cne %s) {
    throw 'isolated network switch identity changed during recovery'
}
$adapter = @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop | Where-Object { [string]$_.Id -ceq %s })
if ($adapter.Count -ne 1 -or [string]$adapter[0].SwitchId -ine [string]$switch.Id -or
    [string]$adapter[0].MacAddress -ine %s) {
    throw 'isolated network NIC binding changed during recovery'
}
`, hyperv.PSLit(valueOrEmpty(orchestrator.HyperVVMID)), hyperv.PSLit(valueOrEmpty(network.HyperVSwitchGUID)),
		hyperv.PSLit(network.HyperVSwitchName), hyperv.PSLit(valueOrEmpty(network.OrchestratorAdapterID)), hyperv.PSLit(network.OrchestratorMAC))
	_, _, err := runPS(ctx, deps.registry, deps.pool, target, script, 15)
	return err
}
