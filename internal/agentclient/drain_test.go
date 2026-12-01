package agentclient

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/nijosmsft/lablink/internal/security"
	pb "github.com/nijosmsft/lablink/proto/agent"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

type drainingTestAgent struct {
	pb.UnimplementedNodeAgentServer
	entered chan struct{}
	release chan struct{}
}

func (a *drainingTestAgent) GetInfo(ctx context.Context, _ *pb.GetInfoRequest) (*pb.GetInfoResponse, error) {
	close(a.entered)
	select {
	case <-a.release:
		return &pb.GetInfoResponse{Hostname: "finished"}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (a *drainingTestAgent) ManageVM(_ *pb.ManageVMRequest, stream grpc.ServerStreamingServer[pb.ManageVMResponse]) error {
	close(a.entered)
	select {
	case <-a.release:
		return stream.Send(&pb.ManageVMResponse{ResultJson: []byte(`{"committed":true}`)})
	case <-stream.Context().Done():
		return stream.Context().Err()
	}
}

func newDrainingTestPool(t *testing.T) (*Pool, Endpoint, *drainingTestAgent) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	agent := &drainingTestAgent{entered: make(chan struct{}), release: make(chan struct{})}
	server := grpc.NewServer()
	pb.RegisterNodeAgentServer(server, agent)
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	pool := NewPool("", security.ClientTransportConfig{Mode: security.TransportModeInsecure})
	t.Cleanup(pool.Close)
	return pool, Endpoint{Address: listener.Addr().String(), TLSServerName: "node"}, agent
}

func TestEndpointResetDrainsActiveUnaryAndStreamingRPCs(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		name := "unary"
		if streaming {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			pool, endpoint, agent := newDrainingTestPool(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client, err := pool.GetEndpointClient(endpoint)
			if err != nil {
				t.Fatal(err)
			}
			old, err := pool.getConn(endpoint.Address, endpoint.TLSServerName)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				if streaming {
					stream, err := client.ManageVM(ctx, &pb.ManageVMRequest{})
					if err == nil {
						var response *pb.ManageVMResponse
						response, err = stream.Recv()
						if err == nil && string(response.ResultJson) != `{"committed":true}` {
							err = io.ErrUnexpectedEOF
						}
						if err == nil {
							_, err = stream.Recv()
							if err == io.EOF {
								err = nil
							}
						}
					}
					done <- err
					return
				}
				_, err := client.GetInfo(ctx, &pb.GetInfoRequest{})
				done <- err
			}()
			select {
			case <-agent.entered:
			case <-ctx.Done():
				t.Fatal("RPC did not start")
			}
			if streaming {
				pool.ResetConnection(endpoint.Address)
			} else {
				pool.ResetEndpoint(endpoint)
			}
			fresh, err := pool.getConn(endpoint.Address, endpoint.TLSServerName)
			if err != nil || fresh == old {
				t.Fatalf("new requests retained the retired endpoint: %v", err)
			}
			if old.conn.GetState() == connectivity.Shutdown {
				t.Fatal("reset closed a connection while the operation was still running")
			}
			close(agent.release)
			if err := <-done; err != nil {
				t.Fatalf("committed operation lost its reply during refresh: %v", err)
			}
			deadline := time.Now().Add(time.Second)
			for old.conn.GetState() != connectivity.Shutdown && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if old.conn.GetState() != connectivity.Shutdown {
				t.Fatal("drained connection was leaked")
			}
		})
	}
}

func TestRetiredStreamDrainIsBoundedAndPoolShutdownClosesRetirees(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(map[bool]string{false: "deadline", true: "shutdown"}[shutdown], func(t *testing.T) {
			pool, endpoint, agent := newDrainingTestPool(t)
			pool.drainTimeout = 30 * time.Millisecond
			if shutdown {
				pool.drainTimeout = time.Minute
			}
			client, err := pool.GetEndpointClient(endpoint)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			stream, err := client.ManageVM(ctx, &pb.ManageVMRequest{})
			if err != nil {
				t.Fatal(err)
			}
			<-agent.entered
			pool.ResetEndpoint(endpoint)
			if shutdown {
				pool.Close()
			}
			if _, err := stream.Recv(); err == nil {
				t.Fatal("retired stream outlived its drain bound/shutdown")
			}
			if shutdown {
				if _, err := pool.GetEndpointClient(endpoint); err == nil {
					t.Fatal("a closed pool created another connection")
				}
			}
		})
	}
}

func TestTransientFailureDoesNotReplaceConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	pool := NewPool("", security.ClientTransportConfig{Mode: security.TransportModeInsecure})
	defer pool.Close()
	conn, err := pool.getConn(address)
	if err != nil {
		t.Fatal(err)
	}
	conn.conn.Connect()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for conn.conn.GetState() != connectivity.TransientFailure {
		state := conn.conn.GetState()
		if !conn.conn.WaitForStateChange(ctx, state) {
			t.Fatal("test connection never entered transient failure")
		}
	}
	next, err := pool.getConn(address)
	if err != nil || next != conn {
		t.Fatalf("transient failure replaced and closed a reconnecting connection: %v", err)
	}
}
