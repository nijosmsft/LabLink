package agentclient

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/nijosmsft/lablink/internal/security"
	pb "github.com/nijosmsft/lablink/proto/agent"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

const dialTimeout = 5 * time.Second

// Endpoint identifies a node agent without deriving its TLS identity from its
// network address.
type Endpoint struct {
	Address       string
	TLSServerName string
}

// ValidateStrict rejects endpoints that could fall back to address-derived
// certificate verification.
func (e Endpoint) ValidateStrict() error {
	if strings.TrimSpace(e.Address) == "" {
		return fmt.Errorf("agent endpoint address is required")
	}
	if strings.TrimSpace(e.TLSServerName) == "" {
		return fmt.Errorf("agent endpoint TLS server name is required")
	}
	return nil
}

// Pool manages cached gRPC connections to node agents.
type Pool struct {
	mu           sync.Mutex
	conns        map[string]*pooledConnection
	retired      map[*pooledConnection]*time.Timer
	closed       bool
	drainTimeout time.Duration
	token        string
	transport    security.ClientTransportConfig
}

// NewPool creates a new connection pool with the given auth token.
func NewPool(token string, transport security.ClientTransportConfig) *Pool {
	return &Pool{
		conns:        make(map[string]*pooledConnection),
		retired:      make(map[*pooledConnection]*time.Timer),
		drainTimeout: time.Minute,
		token:        token,
		transport:    transport,
	}
}

// GetClient returns a NodeAgent client for the given address, reusing connections.
// gRPC reconnects transiently failed connections without canceling active RPCs.
func (p *Pool) GetClient(address string, serverNameOverride ...string) (pb.NodeAgentClient, error) {
	conn, err := p.getConn(address, serverNameOverride...)
	if err != nil {
		return nil, err
	}
	return pb.NewNodeAgentClient(conn), nil
}

// GetEndpointClient returns a client for an endpoint with an explicit TLS
// identity. It never uses the pool's address-derived server-name fallback.
func (p *Pool) GetEndpointClient(endpoint Endpoint) (pb.NodeAgentClient, error) {
	if err := endpoint.ValidateStrict(); err != nil {
		return nil, err
	}
	endpoint.Address = strings.TrimSpace(endpoint.Address)
	endpoint.TLSServerName = strings.TrimSpace(endpoint.TLSServerName)
	return p.GetClient(endpoint.Address, endpoint.TLSServerName)
}

// GetMTLSEndpointClient does not allow an operator's plaintext transport opt-in
// to turn endpoint discovery into an unauthenticated identity check.
func (p *Pool) GetMTLSEndpointClient(endpoint Endpoint) (pb.NodeAgentClient, error) {
	if p.transport.Mode != security.TransportModeMTLS {
		return nil, fmt.Errorf("endpoint discovery requires an mTLS connection pool")
	}
	return p.GetEndpointClient(endpoint)
}

// ResetConnection retires cached connections for an address. Active calls drain
// for a bounded period; new callers obtain a fresh connection.
func (p *Pool) ResetConnection(address string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	prefix := address + "|"
	for cacheKey, conn := range p.conns {
		if strings.HasPrefix(cacheKey, prefix) {
			p.retireLocked(conn, "address reset")
			delete(p.conns, cacheKey)
		}
	}
}

// ResetEndpoint retires only the exact address and TLS identity pair.
func (p *Pool) ResetEndpoint(endpoint Endpoint) {
	endpoint.Address = strings.TrimSpace(endpoint.Address)
	endpoint.TLSServerName = strings.TrimSpace(endpoint.TLSServerName)
	if endpoint.Address == "" || endpoint.TLSServerName == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cacheKey := fmt.Sprintf("%s|%s", endpoint.Address, endpoint.TLSServerName)
	if conn, ok := p.conns[cacheKey]; ok {
		p.retireLocked(conn, "endpoint reset")
		delete(p.conns, cacheKey)
	}
}

func (p *Pool) getConn(address string, serverNameOverride ...string) (*pooledConnection, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, fmt.Errorf("agent connection pool is closed")
	}

	serverName := ""
	if len(serverNameOverride) > 0 {
		serverName = serverNameOverride[0]
	}
	resolvedServerName := security.ResolveServerName(address, serverName, p.transport.ServerName)
	cacheKey := fmt.Sprintf("%s|%s", address, resolvedServerName)

	if conn, ok := p.conns[cacheKey]; ok {
		state := conn.conn.GetState()
		if state == connectivity.Shutdown {
			p.retireLocked(conn, "gRPC shutdown")
			delete(p.conns, cacheKey)
		} else {
			return conn, nil
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()

	opts := []grpc.DialOption{
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(16*1024*1024), // 16MB max recv
			grpc.MaxCallSendMsgSize(16*1024*1024), // 16MB max send
		),
		// Keepalive: detect dead connections, but be tolerant during large transfers.
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second, // ping every 30s if idle
			Timeout:             15 * time.Second, // wait 15s for ping ack
			PermitWithoutStream: true,
		}),
	}
	transportCreds, err := security.NewClientCredentials(p.transport, resolvedServerName)
	if err != nil {
		return nil, err
	}
	opts = append(opts, grpc.WithTransportCredentials(transportCreds))
	if p.token != "" {
		opts = append(opts, grpc.WithPerRPCCredentials(security.TokenCredentials{
			Token:      p.token,
			RequireTLS: p.transport.Mode == security.TransportModeMTLS,
		}))
	}

	conn, err := grpc.DialContext(ctx, address, opts...)
	if err != nil {
		return nil, err
	}

	pooled := &pooledConnection{conn: conn, pool: p, key: cacheKey}
	p.conns[cacheKey] = pooled
	return pooled, nil
}

// Close closes all cached connections.
func (p *Pool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for addr, conn := range p.conns {
		conn.conn.Close()
		delete(p.conns, addr)
	}
	for conn, timer := range p.retired {
		timer.Stop()
		conn.conn.Close()
		delete(p.retired, conn)
	}
}

func (p *Pool) retireLocked(conn *pooledConnection, reason string) {
	if conn.retiring {
		return
	}
	conn.retiring = true
	log.Printf("agentclient: retire %s reason=%s active_calls=%d", conn.key, reason, conn.active)
	if conn.active == 0 {
		conn.conn.Close()
		return
	}
	p.retired[conn] = time.AfterFunc(p.drainTimeout, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if _, found := p.retired[conn]; found {
			log.Printf("agentclient: drain expired %s active_calls=%d", conn.key, conn.active)
			delete(p.retired, conn)
			conn.conn.Close()
		}
	})
}

type pooledConnection struct {
	conn     *grpc.ClientConn
	pool     *Pool
	key      string
	active   int
	retiring bool
}

func (c *pooledConnection) acquire() (func(), error) {
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || c.retiring {
		return nil, status.Error(codes.Unavailable, "agent endpoint retired; obtain a fresh client")
	}
	c.active++
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		c.active--
		if c.retiring && c.active == 0 {
			if timer, found := p.retired[c]; found {
				timer.Stop()
				delete(p.retired, c)
				c.conn.Close()
			}
		}
	}, nil
}

func (c *pooledConnection) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	release, err := c.acquire()
	if err != nil {
		return err
	}
	defer release()
	return c.conn.Invoke(ctx, method, args, reply, opts...)
}

func (c *pooledConnection) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	release, err := c.acquire()
	if err != nil {
		return nil, err
	}
	stream, err := c.conn.NewStream(ctx, desc, method, opts...)
	if err != nil {
		release()
		return nil, err
	}
	var once sync.Once
	done := func() { once.Do(release) }
	stop := context.AfterFunc(stream.Context(), done)
	return &drainingStream{ClientStream: stream, serverStreams: desc.ServerStreams, done: func() { stop(); done() }}, nil
}

type drainingStream struct {
	grpc.ClientStream
	serverStreams bool
	done          func()
}

func (s *drainingStream) RecvMsg(message any) error {
	err := s.ClientStream.RecvMsg(message)
	if err != nil || !s.serverStreams {
		s.done()
	}
	return err
}
