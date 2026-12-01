package mcptools

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nijosmsft/lablink/internal/agentclient"
	"github.com/nijosmsft/lablink/internal/appliance"
	"github.com/nijosmsft/lablink/internal/audit"
	"github.com/nijosmsft/lablink/internal/isolated"
	"github.com/nijosmsft/lablink/internal/isolatedstate"
	"github.com/nijosmsft/lablink/internal/security"
	pb "github.com/nijosmsft/lablink/proto/agent"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type networkRecoveryAgent struct {
	linuxImageMockAgent
}

func (*networkRecoveryAgent) Execute(_ *pb.ExecuteRequest, stream grpc.ServerStreamingServer[pb.ExecuteResponse]) error {
	return stream.Send(&pb.ExecuteResponse{Data: []byte("192.0.2.1\n"), Done: true, ExitCode: 0})
}

type networkRecoveryAppliance struct {
	config     appliance.StaticConfig
	configures int
	inspects   int
}

func (a *networkRecoveryAppliance) CheckReadiness(context.Context, string) (isolated.ApplianceReadiness, error) {
	return isolated.ApplianceReadiness{Ready: true}, nil
}
func (a *networkRecoveryAppliance) ConfigureStatic(_ context.Context, _ string, config appliance.StaticConfig, _ []appliance.RetiredNAT) (isolated.ApplianceSnapshot, error) {
	a.configures++
	a.config = config
	return isolated.ApplianceSnapshot{}, status.Error(codes.Canceled, "grpc: the client connection is closing")
}
func (a *networkRecoveryAppliance) InspectApplianceState(context.Context, string) (isolated.ApplianceSnapshot, error) {
	a.inspects++
	snapshot := isolated.ApplianceSnapshot{Ready: true, PolicyVerified: true, MainIPv4: "192.0.2.20"}
	for _, network := range a.config.Networks {
		snapshot.Config.Networks = append(snapshot.Config.Networks, appliance.Network{
			ID: network.ID, CIDR: network.CIDR, GatewayIPv4: network.GatewayIPv4, NICMAC: network.NICMAC,
			InterfaceName: "eth1", DNSServersJSON: network.DNSServersJSON, State: "active",
		})
	}
	return snapshot, nil
}
func (*networkRecoveryAppliance) GetRelayStats(context.Context, string, string) (appliance.RelayStats, error) {
	return appliance.RelayStats{}, errors.New("unexpected relay read")
}
func (*networkRecoveryAppliance) ValidateRelay(context.Context, string, string, bool) (isolated.RelayValidation, error) {
	return isolated.RelayValidation{}, errors.New("unexpected relay validation")
}

func TestAddNetworkLostReplyReturnsSameVerifiedResource(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	state, err := isolatedstate.Open(filepath.Join(dir, "isolated.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	host := &networkRecoveryAgent{linuxImageMockAgent: linuxImageMockAgent{responses: []string{
		`{}`, `{"switch_guid":"22222222-2222-4222-8222-222222222222","adapter_id":"private-nic"}`, `{}`,
	}}}
	address := startNodeAgent(t, host)
	reg := newRebootTestRegistry(t, map[string]string{"host": address, "orchestrator": address})
	pool := agentclient.NewPool("", security.ClientTransportConfig{Mode: security.TransportModeInsecure})
	defer pool.Close()
	record := isolatedstate.Orchestrator{
		ID: "orch-1", PhysicalHostID: "host", HostNode: "host", NodeName: "orchestrator",
		HyperVVMID: optionalTrimmed("11111111-1111-4111-8111-111111111111"), LifecycleState: isolatedstate.OrchestratorReady,
	}
	if err := state.PutOrchestrator(ctx, record); err != nil {
		t.Fatal(err)
	}
	applianceClient := &networkRecoveryAppliance{}
	refreshes := 0
	deps := &isolatedLifecycleDeps{
		state: state, registry: reg, pool: pool, appliance: applianceClient, audit: audit.NewLog(dir),
		refreshEndpoints: func(context.Context) error { refreshes++; return nil },
	}
	result, err := addSimpleIsolatedNetworkHandler(deps)(ctx, reqNoMeta("add_isolated_network", map[string]any{
		"orchestrator_id": record.ID, "display_name": "same-network",
	}))
	if err != nil || result == nil || result.IsError {
		t.Fatalf("lost response was not reconciled: %+v %v", result, err)
	}
	networks, err := state.ListNetworks(ctx, record.ID)
	if err != nil || len(networks) != 1 || networks[0].LifecycleState != isolatedstate.NetworkReady ||
		!strings.Contains(toolResultText(result), networks[0].ID) {
		t.Fatalf("operation did not return its single committed network: %+v %v", networks, err)
	}
	scripts := host.Scripts()
	if applianceClient.configures != 1 || applianceClient.inspects != 1 || refreshes != 1 ||
		len(scripts) != 3 || !strings.Contains(scripts[2], "NIC binding changed during recovery") {
		t.Fatalf("creation replayed or recovery skipped host validation: configures=%d reads=%d refreshes=%d scripts=%d",
			applianceClient.configures, applianceClient.inspects, refreshes, len(scripts))
	}
}

func recoveryConfigFixture() (appliance.StaticConfig, isolated.ApplianceSnapshot) {
	config := appliance.StaticConfig{
		Networks: []appliance.StaticNetwork{{
			ID: "net-1", CIDR: "192.168.240.0/26", GatewayIPv4: "192.168.240.1",
			NICMAC: "02155D000001", DNSServersJSON: `["192.0.2.1"]`,
		}},
		Guests: []appliance.StaticGuest{{
			ID: "guest-1", NetworkID: "net-1", IPv4: "192.168.240.10", MAC: "02155D000002",
		}},
		Relays: []appliance.StaticRelay{{
			ID: "relay-1", VMID: "guest-1", ListenPort: 20000, TargetIPv4: "192.168.240.10", TargetPort: 9091,
		}},
		NAT: []appliance.StaticNAT{{VMID: "guest-1", ConntrackMark: 101, Enabled: false}},
	}
	snapshot := isolated.ApplianceSnapshot{
		Ready: true, PolicyVerified: true, MainIPv4: "192.0.2.20",
		Config: appliance.StaticSnapshot{
			Networks: []appliance.Network{{
				ID: "net-1", CIDR: "192.168.240.0/26", GatewayIPv4: "192.168.240.1",
				NICMAC: "02:15:5d:00:00:01", InterfaceName: "eth1", DNSServersJSON: `[ "192.0.2.1" ]`, State: "active",
			}},
			Guests: []appliance.Guest{{
				ID: "guest-1", NetworkID: "net-1", IPv4: "192.168.240.10", MAC: "02155D000002", State: "active",
			}},
			Relays: []appliance.Relay{{
				ID: "relay-1", VMID: "guest-1", ListenPort: 20000, TargetIPv4: "192.168.240.10",
				TargetPort: 9091, State: "ready", BoundMainIP: "192.0.2.20",
			}},
			NAT: []appliance.NATState{{VMID: "guest-1", State: "disabled", ConntrackMark: 101}},
		},
	}
	return config, snapshot
}

func TestNetworkLostReplyRecoveryInspectsCommitWithoutReplayingCreation(t *testing.T) {
	config, committed := recoveryConfigFixture()
	reads, refreshes := 0, 0
	err := recoverNetworkConfiguration(context.Background(), time.Second, time.Millisecond,
		config, func(context.Context) error { refreshes++; return nil },
		func(context.Context) (isolated.ApplianceSnapshot, error) {
			reads++
			switch reads {
			case 1:
				return isolated.ApplianceSnapshot{}, status.Error(codes.Canceled, "grpc: the client connection is closing")
			case 2:
				pending := committed
				pending.PolicyVerified = false
				return pending, nil
			default:
				return committed, nil
			}
		})
	if err != nil || reads != 3 || refreshes != 3 {
		t.Fatalf("committed operation was not recovered by reads: %v reads=%d refreshes=%d", err, reads, refreshes)
	}
}

func TestNetworkRecoveryRejectsReadyRowWithUnverifiedLiveState(t *testing.T) {
	tests := map[string]func(*isolated.ApplianceSnapshot){
		"missing-network":    func(s *isolated.ApplianceSnapshot) { s.Config.Networks = nil },
		"wrong-NIC":          func(s *isolated.ApplianceSnapshot) { s.Config.Networks[0].NICMAC = "02155DFFFFFF" },
		"missing-interface":  func(s *isolated.ApplianceSnapshot) { s.Config.Networks[0].InterfaceName = "" },
		"wrong-subnet":       func(s *isolated.ApplianceSnapshot) { s.Config.Networks[0].CIDR = "192.168.241.0/26" },
		"wrong-DNS":          func(s *isolated.ApplianceSnapshot) { s.Config.Networks[0].DNSServersJSON = `["192.0.2.2"]` },
		"unverified-policy":  func(s *isolated.ApplianceSnapshot) { s.PolicyVerified = false },
		"old-relay":          func(s *isolated.ApplianceSnapshot) { s.Config.Relays[0].BoundMainIP = "192.0.2.10" },
		"changed-private-IP": func(s *isolated.ApplianceSnapshot) { s.Config.Guests[0].IPv4 = "192.168.240.11" },
		"changed-NAT":        func(s *isolated.ApplianceSnapshot) { s.Config.NAT[0].State = "enabled" },
		"forwarding-enabled": func(s *isolated.ApplianceSnapshot) { s.IPv4Forwarding = true },
		"duplicate-network": func(s *isolated.ApplianceSnapshot) {
			s.Config.Networks = append(s.Config.Networks, s.Config.Networks[0])
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			config, snapshot := recoveryConfigFixture()
			change(&snapshot)
			if err := verifyRecoveredConfiguration(config, snapshot); err == nil {
				t.Fatal("uncertain network configuration was reported as recovered success")
			}
		})
	}
}

func TestNetworkRecoveryBoundsUncommittedResultAndHonorsCancellation(t *testing.T) {
	config, snapshot := recoveryConfigFixture()
	snapshot.Config.Networks = nil
	err := recoverNetworkConfiguration(context.Background(), 20*time.Millisecond, time.Millisecond,
		config, nil, func(context.Context) (isolated.ApplianceSnapshot, error) { return snapshot, nil })
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "configuration") {
		t.Fatalf("uncommitted result was hidden: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if interruptedApplianceCall(ctx, status.Error(codes.Canceled, "canceled")) {
		t.Fatal("explicit caller cancellation must not start post-error recovery")
	}
	reads := 0
	err = recoverNetworkConfiguration(ctx, time.Second, time.Millisecond, config, nil,
		func(context.Context) (isolated.ApplianceSnapshot, error) { reads++; return snapshot, nil })
	if !errors.Is(err, context.Canceled) || reads != 0 {
		t.Fatalf("canceled recovery made additional calls: %v reads=%d", err, reads)
	}
	if interruptedApplianceCall(context.Background(), status.Error(codes.PermissionDenied, "bad identity")) {
		t.Fatal("authentication failure must not be retried as a connection interruption")
	}
}

func TestCreatingNetworkCannotBeUsedForGuestCreation(t *testing.T) {
	ctx := context.Background()
	state, err := isolatedstate.Open(filepath.Join(t.TempDir(), "isolated.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if err := state.PutOrchestrator(ctx, isolatedstate.Orchestrator{
		ID: "orch-1", PhysicalHostID: "host", HostNode: "host", NodeName: "orchestrator",
		LifecycleState: isolatedstate.OrchestratorReady,
	}); err != nil {
		t.Fatal(err)
	}
	if err := state.PutNetwork(ctx, isolatedstate.PrivateNetwork{
		ID: "net-1", OrchestratorID: "orch-1", CIDR: "192.168.240.0/26",
		GatewayIPv4: "192.168.240.1", OrchestratorMAC: "02155D000001",
		LifecycleState: isolatedstate.NetworkCreating,
	}); err != nil {
		t.Fatal(err)
	}
	result, err := createSimpleIsolatedVMHandler(&isolatedLifecycleDeps{state: state})(ctx,
		reqNoMeta("create_isolated_vm", map[string]any{"network_id": "net-1"}))
	if err != nil || result == nil || !result.IsError || !strings.Contains(toolResultText(result), "not verified ready") {
		t.Fatalf("guest creation proceeded using an uncertain network: %+v %v", result, err)
	}
}
