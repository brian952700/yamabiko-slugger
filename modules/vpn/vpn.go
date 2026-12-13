package vpn

import "context"

// State reports the iOS system VPN connection state and live telemetry JSON
// queried from PacketTunnel.appex via sendProviderMessage.
type State struct {
	Status        string // "disconnected" | "connecting" | "connected" | "reasserting" | "disconnecting" | "invalid"
	ConnectedDate int64  // unix timestamp in seconds when connected, 0 otherwise
	TelemetryJSON string // raw JSON returned by TsubasaStatusJSON() inside PacketTunnel.appex
}

// Controller drives the iOS Network Extension (NEPacketTunnelProvider) from the
// MyGo main app via Apple's NETunnelProviderManager.
//
//mygo:native
type Controller interface {
	// Connect saves the VPN profile with configJSON and starts the system tunnel.
	Connect(ctx context.Context, configJSON string) error
	// Disconnect stops the active system tunnel.
	Disconnect(ctx context.Context) error
	// Query returns the current VPN connection status and live tunnel telemetry.
	Query(ctx context.Context) (State, error)
}
