package domain

import (
	"context"
	"time"
)

type RootManager string

const (
	RootManagerAPatch   RootManager = "APatch"
	RootManagerKernelSU RootManager = "KernelSU"
	RootManagerMagisk   RootManager = "Magisk"
	RootManagerNone     RootManager = "None"
)

type HealthStatus struct {
	Status   string `json:"status"`
	Version  string `json:"version"`
	MockMode bool   `json:"mockMode"`
}

type SystemStatus struct {
	Version           string             `json:"version"`
	MockMode          bool               `json:"mockMode"`
	RootManager       RootManager        `json:"rootManager"`
	Arch              string             `json:"arch"`
	AndroidABI        string             `json:"androidAbi"`
	AndroidAPI        int                `json:"androidApi"`
	UptimeSec         int64              `json:"uptimeSec"`
	ActiveDrivers     []string           `json:"activeDrivers"`
	AudioCapabilities *AudioCapabilities `json:"audioCapabilities,omitempty"`
}

type LoginRequest struct {
	Password string `json:"password"`
}

type AuthResponse struct {
	Token     string    `json:"token"`
	CSRFToken string    `json:"csrfToken"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type ChangePasswordRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

type LocalExchangeRequest struct {
	Nonce string `json:"nonce"`
}

type SimulateSMSRequest struct {
	From  string `json:"from"`
	Body  string `json:"body"`
	SubID *int   `json:"subId,omitempty"`
}

type SimulateCallRequest struct {
	Number string `json:"number"`
	SubID  *int   `json:"subId,omitempty"`
}

// MockControlService exposes deterministic simulation hooks when running with --mock.
type MockControlService interface {
	SimulateIncomingSMS(ctx context.Context, req SimulateSMSRequest) (*SMSMessage, error)
	SimulateIncomingCall(ctx context.Context, req SimulateCallRequest) (*CallInfo, error)
	SimulateRemoteAnswer(ctx context.Context, callID string) (*CallInfo, error)
	SimulateRemoteHangup(ctx context.Context, callID string) (*CallInfo, error)
}
