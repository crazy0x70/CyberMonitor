package agentrpc

import (
	"context"

	"cyber_monitor/internal/metrics"

	"google.golang.org/grpc"
)

const (
	AgentCapabilitiesHeader, AgentCapabilityDedicatedToken, AgentCapabilityRemoteUpdate = "X-CM-AGENT-CAPABILITIES", "dedicated-token", "remote-update-v2"
	ServiceName                                                                         = "cyber_monitor.agentrpc.AgentService"
	MethodRegister, MethodGetConfig, MethodReportStats, MethodReportUpdate              = "/" + ServiceName + "/Register", "/" + ServiceName + "/GetConfig", "/" + ServiceName + "/ReportStats", "/" + ServiceName + "/ReportUpdate"
)

type RegisterRequest struct{ NodeID, BootstrapToken string }
type RegisterResponse struct{ NodeID, AgentToken string }
type ConfigRequest struct {
	NodeID, AgentToken string
	Capabilities       []string
}
type UpdateInstruction struct {
	ID, Version, DownloadURL, ChecksumURL string
	RequestedAt                           int64
}
type ConfigResponse struct {
	Alias, Group, AgentToken              string
	Tests                                 []metrics.NetworkTestConfig
	TestIntervalSec, DiskCheckIntervalSec int
	Update                                *UpdateInstruction
}
type ReportStatsRequest struct {
	AgentToken string
	Stats      metrics.NodeStats
}
type ReportStatsResponse struct {
	Status        string
	RefreshConfig bool
}
type ReportUpdateRequest struct{ NodeID, AgentToken, UpdateID, State, Version, Message string }
type ReportUpdateResponse struct{ Status string }
type AgentServiceServer interface {
	Register(context.Context, *RegisterRequest) (*RegisterResponse, error)
	GetConfig(context.Context, *ConfigRequest) (*ConfigResponse, error)
	ReportStats(context.Context, *ReportStatsRequest) (*ReportStatsResponse, error)
	ReportUpdate(context.Context, *ReportUpdateRequest) (*ReportUpdateResponse, error)
}
type AgentServiceClient interface {
	Register(context.Context, *RegisterRequest, ...grpc.CallOption) (*RegisterResponse, error)
	GetConfig(context.Context, *ConfigRequest, ...grpc.CallOption) (*ConfigResponse, error)
	ReportStats(context.Context, *ReportStatsRequest, ...grpc.CallOption) (*ReportStatsResponse, error)
	ReportUpdate(context.Context, *ReportUpdateRequest, ...grpc.CallOption) (*ReportUpdateResponse, error)
}
type agentServiceClient struct{ cc grpc.ClientConnInterface }

func NewAgentServiceClient(cc grpc.ClientConnInterface) AgentServiceClient {
	return &agentServiceClient{cc}
}
func invokeUnary[Req, Resp any](ctx context.Context, cc grpc.ClientConnInterface, method string, in *Req, opts []grpc.CallOption) (*Resp, error) {
	out := new(Resp)
	if err := cc.Invoke(ctx, method, in, out, opts...); err != nil {
		return nil, err
	}
	return out, nil
}
func (c *agentServiceClient) Register(ctx context.Context, in *RegisterRequest, opts ...grpc.CallOption) (*RegisterResponse, error) {
	return invokeUnary[RegisterRequest, RegisterResponse](ctx, c.cc, MethodRegister, in, opts)
}
func (c *agentServiceClient) GetConfig(ctx context.Context, in *ConfigRequest, opts ...grpc.CallOption) (*ConfigResponse, error) {
	return invokeUnary[ConfigRequest, ConfigResponse](ctx, c.cc, MethodGetConfig, in, opts)
}
func (c *agentServiceClient) ReportStats(ctx context.Context, in *ReportStatsRequest, opts ...grpc.CallOption) (*ReportStatsResponse, error) {
	return invokeUnary[ReportStatsRequest, ReportStatsResponse](ctx, c.cc, MethodReportStats, in, opts)
}
func (c *agentServiceClient) ReportUpdate(ctx context.Context, in *ReportUpdateRequest, opts ...grpc.CallOption) (*ReportUpdateResponse, error) {
	return invokeUnary[ReportUpdateRequest, ReportUpdateResponse](ctx, c.cc, MethodReportUpdate, in, opts)
}
func RegisterAgentServiceServer(server grpc.ServiceRegistrar, srv AgentServiceServer) {
	server.RegisterService(&grpc.ServiceDesc{ServiceName: ServiceName, HandlerType: (*AgentServiceServer)(nil), Metadata: "internal/agentrpc/service.go", Methods: []grpc.MethodDesc{
		{MethodName: "Register", Handler: unaryHandler(MethodRegister, srv.Register)}, {MethodName: "GetConfig", Handler: unaryHandler(MethodGetConfig, srv.GetConfig)},
		{MethodName: "ReportStats", Handler: unaryHandler(MethodReportStats, srv.ReportStats)}, {MethodName: "ReportUpdate", Handler: unaryHandler(MethodReportUpdate, srv.ReportUpdate)},
	}}, srv)
}
func unaryHandler[Req, Resp any](method string, handler func(context.Context, *Req) (*Resp, error)) grpc.MethodHandler {
	return func(srv any, ctx context.Context, dec func(any) error, ic grpc.UnaryServerInterceptor) (any, error) {
		in := new(Req)
		if err := dec(in); err != nil {
			return nil, err
		} else if ic == nil {
			return handler(ctx, in)
		}
		return ic(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: method}, func(c context.Context, r any) (any, error) { return handler(c, r.(*Req)) })
	}
}
