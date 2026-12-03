package domain

import (
	"context"
	"time"
)

const (
	StandardISDRAID = "A0000005591010FFFFFFFF8900000100"
	StandardECASDAID = "A0000005591010FFFFFFFF8900000200"
)

type ProfileState string

const (
	ProfileStateEnabled  ProfileState = "enabled"
	ProfileStateDisabled ProfileState = "disabled"
)

type ProfileClass string

const (
	ProfileClassTest         ProfileClass = "test"
	ProfileClassProvisioning ProfileClass = "provisioning"
	ProfileClassOperational  ProfileClass = "operational"
)

type IconType string

const (
	IconTypeJPEG IconType = "jpeg"
	IconTypePNG  IconType = "png"
)

// SGP.22 CancelSession reasons (ES10b CancelSession).
const (
	CancelReasonEndUserRejection = 0
	CancelReasonPostponed        = 1
	CancelReasonTimeout          = 2
	CancelReasonPPRNotAllowed    = 3
	CancelReasonMetadataMismatch = 4
	CancelReasonLoadBPPError     = 5
	CancelReasonUndefined        = 127
)

type EuiccChannel struct {
	ChannelID     string `json:"channelId"`
	Label         string `json:"label"`
	Driver        string `json:"driver"`
	SlotID        int    `json:"slotId"`
	PortID        int    `json:"portId"`
	IsInternal    bool   `json:"isInternal"`
	IsRemovable   bool   `json:"isRemovable"`
	MEPSupported  bool   `json:"mepSupported"`
	EID           string `json:"eid,omitempty"`
	ATR           string `json:"atr,omitempty"`
	ISDRAID       string `json:"isdrAid,omitempty"`
	Available     bool   `json:"available"`
	StatusMessage string `json:"statusMessage,omitempty"`
	SubID         *int   `json:"subId,omitempty"`
}

type CompatibilityCheckItem struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

type CompatibilityReport struct {
	Driver    string                   `json:"driver"`
	Target    string                   `json:"target"`
	Available bool                     `json:"available"`
	Supported bool                     `json:"supported"`
	ChannelID string                   `json:"channelId,omitempty"`
	EID       string                   `json:"eid,omitempty"`
	ATR       string                   `json:"atr,omitempty"`
	Reason    string                   `json:"reason,omitempty"`
	Checks    []CompatibilityCheckItem `json:"checks,omitempty"`
}

type EUICCInfo1 struct {
	SVN                    string   `json:"svn"`
	CiPKIDsForVerification []string `json:"ciPkIdsForVerification,omitempty"`
	CiPKIDsForSigning      []string `json:"ciPkIdsForSigning,omitempty"`
}

type ExtCardResource struct {
	InstalledApplication  int   `json:"installedApplication"`
	FreeNonVolatileMemory int64 `json:"freeNonVolatileMemory"`
	FreeVolatileMemory    int64 `json:"freeVolatileMemory"`
}

type CertificationData struct {
	PlatformLabel    string `json:"platformLabel,omitempty"`
	DiscoveryBaseURL string `json:"discoveryBaseUrl,omitempty"`
}

type EUICCInfo2 struct {
	ProfileVersion              string             `json:"profileVersion"`
	SVN                         string             `json:"svn"`
	FirmwareVersion             string             `json:"firmwareVersion"`
	ExtCardResource             ExtCardResource    `json:"extCardResource"`
	UICCCapability              []string           `json:"uiccCapability,omitempty"`
	TS102241Version             string             `json:"ts102241Version,omitempty"`
	GlobalPlatformVersion       string             `json:"globalPlatformVersion,omitempty"`
	RspCapability               []string           `json:"rspCapability,omitempty"`
	CiPKIDsForVerification      []string           `json:"ciPkIdsForVerification,omitempty"`
	CiPKIDsForSigning           []string           `json:"ciPkIdsForSigning,omitempty"`
	EuiccCategory               string             `json:"euiccCategory,omitempty"`
	ForbiddenProfilePolicyRules []string           `json:"forbiddenProfilePolicyRules,omitempty"`
	PPVersion                   string             `json:"ppVersion,omitempty"`
	SasAccreditationNumber      string             `json:"sasAccreditationNumber,omitempty"`
	CertificationData           *CertificationData `json:"certificationData,omitempty"`
	TreProperties               []string           `json:"treProperties,omitempty"`
	LPAMode                     string             `json:"lpaMode,omitempty"`
	AvailablePortCount          int                `json:"availablePortCount,omitempty"`
}

type EuiccPortInfo struct {
	PortID       int    `json:"portId"`
	Active       bool   `json:"active"`
	EnabledICCID string `json:"enabledIccid,omitempty"`
	SlotIndex    int    `json:"slotIndex"`
}

type ChipInfo struct {
	ChannelID        string          `json:"channelId"`
	EID              string          `json:"eid"`
	ATR              string          `json:"atr,omitempty"`
	DefaultDPAddress string          `json:"defaultDpAddress,omitempty"`
	RootDSAddress    string          `json:"rootDsAddress,omitempty"`
	EUICCInfo1       *EUICCInfo1     `json:"euiccInfo1,omitempty"`
	EUICCInfo2       *EUICCInfo2     `json:"euiccInfo2,omitempty"`
	Ports            []EuiccPortInfo `json:"ports,omitempty"`
}

type ProfilePolicyRules struct {
	PPR1DisableDisallowed bool  `json:"ppr1DisableDisallowed"`
	PPR2DeleteDisallowed  bool  `json:"ppr2DeleteDisallowed"`
	PPR3DeleteOnDisable   bool  `json:"ppr3DeleteOnDisable"`
	RawMask               uint8 `json:"rawMask"`
}

type NotificationConfigurationInfo struct {
	ProfileManagementOperation string `json:"profileManagementOperation"`
	NotificationAddress        string `json:"notificationAddress"`
}

type ProfileOwner struct {
	MCCMNC string `json:"mccMnc"`
	GID1   string `json:"gid1,omitempty"`
	GID2   string `json:"gid2,omitempty"`
}

type ProfileInfo struct {
	ICCID               string                          `json:"iccid"`
	ISDPAID             string                          `json:"isdpAid"`
	ProfileState        ProfileState                    `json:"profileState"`
	ProfileNickname     string                          `json:"profileNickname,omitempty"`
	ServiceProviderName string                          `json:"serviceProviderName,omitempty"`
	ProfileName         string                          `json:"profileName,omitempty"`
	IconType            IconType                        `json:"iconType,omitempty"`
	Icon                string                          `json:"icon,omitempty"`
	ProfileClass        ProfileClass                    `json:"profileClass"`
	NotificationConfig  []NotificationConfigurationInfo `json:"notificationConfig,omitempty"`
	ProfileOwner        *ProfileOwner                   `json:"profileOwner,omitempty"`
	PolicyRules         ProfilePolicyRules              `json:"policyRules"`
	PortID              int                             `json:"portId"`
}

type ActivationCode struct {
	Raw                      string `json:"raw"`
	Format                   string `json:"format"`
	SMDPAddress              string `json:"smdpAddress"`
	MatchingID               string `json:"matchingId,omitempty"`
	OID                      string `json:"oid,omitempty"`
	ConfirmationCodeRequired bool   `json:"confirmationCodeRequired"`
	IsSMDS                   bool   `json:"isSmds"`
}

type DownloadStartRequest struct {
	ActivationCode           string `json:"activationCode,omitempty"`
	SMDPAddress              string `json:"smdpAddress,omitempty"`
	MatchingID               string `json:"matchingId,omitempty"`
	OID                      string `json:"oid,omitempty"`
	IMEI                     string `json:"imei,omitempty"`
	ConfirmationCodeRequired bool   `json:"confirmationCodeRequired,omitempty"`
}

type ProfileMetadata struct {
	ICCID               string                          `json:"iccid"`
	ServiceProviderName string                          `json:"serviceProviderName,omitempty"`
	ProfileName         string                          `json:"profileName,omitempty"`
	IconType            IconType                        `json:"iconType,omitempty"`
	Icon                string                          `json:"icon,omitempty"`
	ProfileClass        ProfileClass                    `json:"profileClass,omitempty"`
	PolicyRules         ProfilePolicyRules              `json:"policyRules"`
	NotificationConfig  []NotificationConfigurationInfo `json:"notificationConfig,omitempty"`
	ProfileOwner        *ProfileOwner                   `json:"profileOwner,omitempty"`
}

type DownloadSession struct {
	SessionID       string           `json:"sessionId"`
	ChannelID       string           `json:"channelId"`
	TransactionID   string           `json:"transactionId"`
	SMDPAddress     string           `json:"smdpAddress"`
	MatchingID      string           `json:"matchingId,omitempty"`
	ProfileMetadata *ProfileMetadata `json:"profileMetadata,omitempty"`
	PPRWarning      []string         `json:"pprWarning,omitempty"`
	CCRequired      bool             `json:"ccRequired"`
	State           string           `json:"state"`
	CreatedAt       time.Time        `json:"createdAt"`
	ExpiresAt       time.Time        `json:"expiresAt"`
}

type DownloadConfirmRequest struct {
	Confirm          bool   `json:"confirm"`
	ConfirmationCode string `json:"confirmationCode,omitempty"`
}

type DownloadResult struct {
	SessionID        string       `json:"sessionId"`
	ChannelID        string       `json:"channelId"`
	ICCID            string       `json:"iccid"`
	Profile          *ProfileInfo `json:"profile,omitempty"`
	NotificationSeq  *uint64      `json:"notificationSeq,omitempty"`
	NotificationSent bool         `json:"notificationSent"`
	Status           string       `json:"status"`
}

type SMDSEvent struct {
	EventID             string `json:"eventId"`
	RSPServerAddress    string `json:"rspServerAddress"`
	MatchingID          string `json:"matchingId,omitempty"`
	ActivationCode      string `json:"activationCode,omitempty"`
	ServiceProviderName string `json:"serviceProviderName,omitempty"`
	ProfileName         string `json:"profileName,omitempty"`
}

type ProfileTarget struct {
	ICCID       string `json:"iccid,omitempty"`
	ISDPAID     string `json:"isdpAid,omitempty"`
	RefreshFlag bool   `json:"refreshFlag"`
	PortID      *int   `json:"portId,omitempty"`
	Force       bool   `json:"force,omitempty"`
}

type NotificationMeta struct {
	SeqNumber                  uint64 `json:"seqNumber"`
	ProfileManagementOperation string `json:"profileManagementOperation"`
	NotificationAddress        string `json:"notificationAddress"`
	ICCID                      string `json:"iccid,omitempty"`
}

type NotificationProcessItem struct {
	SeqNumber uint64 `json:"seqNumber"`
	Success   bool   `json:"success"`
	Removed   bool   `json:"removed"`
	Error     string `json:"error,omitempty"`
}

type BatchNotificationResult struct {
	Total     int                       `json:"total"`
	Succeeded int                       `json:"succeeded"`
	Failed    int                       `json:"failed"`
	Removed   int                       `json:"removed"`
	Results   []NotificationProcessItem `json:"results"`
}

type MemoryResetOptions struct {
	DeleteOperationalProfiles     bool `json:"deleteOperationalProfiles"`
	DeleteFieldLoadedTestProfiles bool `json:"deleteFieldLoadedTestProfiles"`
	ResetDefaultSMDPAddress       bool `json:"resetDefaultSmdpAddress"`
}

type MemoryResetRequest struct {
	ResetOptions     MemoryResetOptions `json:"resetOptions"`
	ConfirmEIDSuffix string             `json:"confirmEidSuffix"`
}

type APDUTraceEntry struct {
	Timestamp   time.Time `json:"timestamp"`
	ChannelID   string    `json:"channelId"`
	Label       string    `json:"label,omitempty"`
	CommandHex  string    `json:"commandHex"`
	ResponseHex string    `json:"responseHex"`
	SW1         byte      `json:"sw1"`
	SW2         byte      `json:"sw2"`
	SW          string    `json:"sw"`
	DurationMs  int64     `json:"durationMs"`
	Error       string    `json:"error,omitempty"`
}

type DiagnosticBundle struct {
	GeneratedAt   time.Time             `json:"generatedAt"`
	Channel       *EuiccChannel         `json:"channel,omitempty"`
	ChipInfo      *ChipInfo             `json:"chipInfo,omitempty"`
	Profiles      []ProfileInfo         `json:"profiles,omitempty"`
	Notifications []NotificationMeta    `json:"notifications,omitempty"`
	APDULog       []APDUTraceEntry      `json:"apduLog,omitempty"`
	Compatibility []CompatibilityReport `json:"compatibility,omitempty"`
}

// EuiccService defines the complete OpenEUICC-parity SGP.22 LPA contract.
type EuiccService interface {
	ListChannels(ctx context.Context) ([]EuiccChannel, error)
	CompatibilityCheck(ctx context.Context) ([]CompatibilityReport, error)
	GetChipInfo(ctx context.Context, channelID string) (*ChipInfo, error)
	SetDefaultDPAddress(ctx context.Context, channelID, smdp string) error
	ListProfiles(ctx context.Context, channelID string, includeUnfiltered bool) ([]ProfileInfo, error)
	ParseActivationCode(raw string) (*ActivationCode, error)
	InitiateDownload(ctx context.Context, channelID string, req DownloadStartRequest) (*DownloadSession, error)
	ConfirmDownload(ctx context.Context, sessionID string, req DownloadConfirmRequest) (*DownloadResult, error)
	CancelDownload(ctx context.Context, sessionID string, reason int) error
	DiscoverSMDS(ctx context.Context, channelID, smdsAddress string) ([]SMDSEvent, error)
	EnableProfile(ctx context.Context, channelID string, req ProfileTarget) error
	DisableProfile(ctx context.Context, channelID string, req ProfileTarget) error
	DeleteProfile(ctx context.Context, channelID, iccid string) error
	SetNickname(ctx context.Context, channelID, iccid, nickname string) error
	ListNotifications(ctx context.Context, channelID string, opFilter string) ([]NotificationMeta, error)
	ProcessNotification(ctx context.Context, channelID string, seqNumber uint64, removeAfter bool) error
	ProcessAllNotifications(ctx context.Context, channelID string, removeAfter bool) (*BatchNotificationResult, error)
	RemoveNotification(ctx context.Context, channelID string, seqNumber uint64) error
	MemoryReset(ctx context.Context, channelID string, req MemoryResetRequest) error
	GetAPDULog(ctx context.Context, channelID string, limit int) ([]APDUTraceEntry, error)
	ExportDiagnostics(ctx context.Context, channelID string) (*DiagnosticBundle, error)
	SetCustomISDRs(ctx context.Context, aids []string) error
	GetCustomISDRs(ctx context.Context) ([]string, error)
}
