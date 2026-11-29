package contracts

import (
	"errors"
	"time"
)

// ErrInvalidAuth is returned for an incomplete or unknown AuthContext.
var ErrInvalidAuth = errors.New("contracts: invalid auth context")

// Role is the principal role of an authenticated human/host identity. It is
// not a service/DB role (those are separate identities, PA-01 role matrix).
//
// The set is minimal on purpose: the system has one owner (contracts.md
// defaults) plus the PA-20 restricted emergency-halt identity. There is no
// "admin" or model/bot role; bots act under run-scoped leases, never as a
// principal (INV-01).
type Role string

const (
	// RoleOwner is the single authenticated owner (PA-16).
	RoleOwner Role = "owner"
	// RoleEmergencyHalt is the PA-20 restricted halt identity: may halt only.
	RoleEmergencyHalt Role = "emergency_halt"
)

func AllRoles() []Role { return []Role{RoleOwner, RoleEmergencyHalt} }

func (r Role) Valid() bool                  { return enumValid(r, AllRoles()) }
func (r Role) MarshalText() ([]byte, error) { return enumMarshal(r, AllRoles()) }
func (r *Role) UnmarshalText(b []byte) error {
	v, err := enumParse(b, AllRoles())
	if err == nil {
		*r = v
	}
	return err
}

// Channel is the ingress through which the principal authenticated.
//   - web: PA-16 PWA over the private HTTPS origin.
//   - linked_chat: PA-16 channel_links (verified external chat identity).
//   - host_cli: PA-20 trusted host CLI (emergency halt / recovery).
type Channel string

const (
	ChannelWeb        Channel = "web"
	ChannelLinkedChat Channel = "linked_chat"
	ChannelHostCLI    Channel = "host_cli"
)

func AllChannels() []Channel { return []Channel{ChannelWeb, ChannelLinkedChat, ChannelHostCLI} }

func (c Channel) Valid() bool                  { return enumValid(c, AllChannels()) }
func (c Channel) MarshalText() ([]byte, error) { return enumMarshal(c, AllChannels()) }
func (c *Channel) UnmarshalText(b []byte) error {
	v, err := enumParse(b, AllChannels())
	if err == nil {
		*c = v
	}
	return err
}

// AuthMethod is how the session was authenticated (PA-16 passkey, one-time
// host setup token, explicit offline recovery; PA-20 host-local CLI).
type AuthMethod string

const (
	AuthMethodPasskey         AuthMethod = "passkey"
	AuthMethodSetupToken      AuthMethod = "setup_token"
	AuthMethodOfflineRecovery AuthMethod = "offline_recovery"
	AuthMethodHostLocal       AuthMethod = "host_local"
	AuthMethodLinkedChannel   AuthMethod = "linked_channel"
)

func AllAuthMethods() []AuthMethod {
	return []AuthMethod{AuthMethodPasskey, AuthMethodSetupToken, AuthMethodOfflineRecovery, AuthMethodHostLocal, AuthMethodLinkedChannel}
}

func (m AuthMethod) Valid() bool                  { return enumValid(m, AllAuthMethods()) }
func (m AuthMethod) MarshalText() ([]byte, error) { return enumMarshal(m, AllAuthMethods()) }
func (m *AuthMethod) UnmarshalText(b []byte) error {
	v, err := enumParse(b, AllAuthMethods())
	if err == nil {
		*m = v
	}
	return err
}

// Principal identifies the authenticated subject within an owner.
type Principal struct {
	OwnerID   UUID    `json:"owner_id"`
	SubjectID UUID    `json:"subject_id"`
	Role      Role    `json:"role"`
	Channel   Channel `json:"channel"`
}

// Validate rejects zero IDs and unknown role/channel.
func (p Principal) Validate() error {
	if p.OwnerID.Validate() != nil || p.SubjectID.Validate() != nil || !p.Role.Valid() || !p.Channel.Valid() {
		return ErrInvalidAuth
	}
	return nil
}

// AuthContext is produced only by verified auth middleware (PA-16) or the
// host CLI authenticator (PA-20). A structurally valid AuthContext is not
// proof of authentication: it must never be decoded from model, tool or
// client payloads and handed to an Authorizer (PA-01-A02).
type AuthContext struct {
	Principal            Principal  `json:"principal"`
	SessionID            UUID       `json:"session_id"`
	AuthenticationMethod AuthMethod `json:"authentication_method"`
	AuthTime             time.Time  `json:"auth_time"`
	UVVerified           bool       `json:"uv_verified"`
}

// Validate rejects zero owner/subject/session, unknown enums and zero AuthTime.
func (a AuthContext) Validate() error {
	if err := a.Principal.Validate(); err != nil {
		return err
	}
	if a.SessionID.Validate() != nil || !a.AuthenticationMethod.Valid() || a.AuthTime.IsZero() {
		return ErrInvalidAuth
	}
	return nil
}
