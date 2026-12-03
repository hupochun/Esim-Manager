package euicc

import (
	"context"
	"fmt"
	"strings"

	"esim-manager/internal/apdu"
	"esim-manager/internal/domain"
	"esim-manager/internal/sgp22"
)

// Exported deterministic Mock eUICC EIDs, Channel IDs, and pre-seeded ICCIDs.
const (
	MockChannelInternalPort0 = "internal-slot0-port0"
	MockChannelInternalPort1 = "internal-slot0-port1"
	MockChannelRemovable5ber = "removable-slot1"
	MockChannelUSBCCID       = "usb-ccid-0"

	MockInternalEID  = "89049032005001000000000000000001"
	MockRemovableEID = "89049032005002000000000000000002"
	MockUSBCCIDEID   = "89049032005003000000000000000003"

	MockICCIDEnabledMain     = "89860012345678901230"
	MockICCIDDisabledTravel  = "89445098765432109870"
	MockICCIDEnabledPPR1PPR2 = "89014103211118510720"
	MockICCIDDisabledPPR2    = "89310410106543789301"
	MockICCIDTestProfile     = "89001012012341234010"
	MockICCIDProvProfile     = "89001099000000000010"
)

type mockSlotBinding struct {
	meta domain.EuiccChannel
	chip *MockChip
}

type mockAPDUDriver struct {
	driverName string
	slots      []mockSlotBinding
}

func (d *mockAPDUDriver) Name() string { return d.driverName }

func (d *mockAPDUDriver) DiscoverSlots(_ context.Context) ([]domain.EuiccChannel, error) {
	out := make([]domain.EuiccChannel, 0, len(d.slots))
	for _, s := range d.slots {
		ch := s.meta
		ch.ATR = s.chip.ATRHex()
		ch.EID = s.chip.EID
		out = append(out, ch)
	}
	return out, nil
}

func (d *mockAPDUDriver) CompatibilityCheck(ctx context.Context, isdrAIDs []string) ([]domain.CompatibilityReport, error) {
	var reports []domain.CompatibilityReport
	for _, s := range d.slots {
		rep := domain.CompatibilityReport{
			Driver:    d.driverName,
			Target:    s.meta.Label,
			Available: s.meta.Available,
			ChannelID: s.meta.ChannelID,
			EID:       s.chip.EID,
			ATR:       s.chip.ATRHex(),
			Checks: []domain.CompatibilityCheckItem{{
				Name:   "slot_presence",
				Passed: s.meta.Available,
				Detail: "mock hardware slot active",
			}},
		}
		var selected string
		for _, aidHex := range isdrAIDs {
			_, aidBytes, err := apdu.ParseValidateAID(aidHex)
			if err != nil {
				continue
			}
			lch, oErr := apdu.OpenRawISO7816Channel(ctx, s.chip.NewCardExchanger(), aidBytes)
			if oErr == nil {
				selected = aidHex
				_ = lch.Close(ctx)
				break
			}
		}
		if selected != "" {
			rep.Supported = true
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "isdr_select",
				Passed: true,
				Detail: "selected ISD-R AID " + selected,
			})
		} else {
			rep.Reason = "no matching ISD-R AID on mock chip"
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "isdr_select",
				Passed: false,
				Detail: rep.Reason,
			})
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

func (d *mockAPDUDriver) OpenChannel(ctx context.Context, channelID string, aid []byte) (apdu.LogicalChannel, error) {
	for _, s := range d.slots {
		if s.meta.ChannelID == channelID {
			if !s.meta.Available {
				return nil, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "mock channel unavailable")
			}
			return apdu.OpenRawISO7816Channel(ctx, s.chip.NewCardExchanger(), aid)
		}
	}
	return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound,
		fmt.Sprintf("mock channel %q not found on driver %s", channelID, d.driverName))
}

func (d *mockAPDUDriver) RefreshSlot(_ context.Context, _ string) error {
	return nil
}

// Options configures a deterministic Mock eUICC environment.
type Options struct {
	EventBus                         domain.EventBus
	AutoSendNotifications            bool
	AutoDeleteNotificationsAfterSend bool
	CustomISDRs                      []string
	OnISDRChanged                    func([]string)
}

// Environment bundles the real sgp22.Service with the underlying Mock chips and Mock SM-DP+/SM-DS server
// so callers can use it directly as a domain.EuiccService or inspect mock hardware state in tests.
type Environment struct {
	*sgp22.Service
	InternalChip  *MockChip
	RemovableChip *MockChip
	USBCCIDChip   *MockChip
	RSPServer     *MockRSPServer
}

var _ domain.EuiccService = (*Environment)(nil)

// NewService constructs a pre-seeded deterministic Mock EuiccService backed by real BER-TLV APDU round-trips
// through internal/sgp22 and internal/apdu.
func NewService(bus domain.EventBus) *Environment {
	return NewEnvironment(Options{
		EventBus:                         bus,
		AutoSendNotifications:            false,
		AutoDeleteNotificationsAfterSend: false,
	})
}

// NewEnvironment constructs a customizable Mock eUICC + SM-DP+/SM-DS environment.
func NewEnvironment(opts Options) *Environment {
	// 1. Internal MEP eUICC (2 ports sharing one physical chip)
	internalChip := NewMockChip(MockInternalEID, "", true, 2)
	internalChip.Profiles = []domain.ProfileInfo{
		{
			ICCID:               MockICCIDEnabledMain,
			ISDPAID:             "A0000005591010FFFFFFFF8900001001",
			ProfileState:        domain.ProfileStateEnabled,
			ProfileNickname:     "主力卡",
			ServiceProviderName: "China Mobile Mock",
			ProfileName:         "CMCC 5G Main",
			ProfileClass:        domain.ProfileClassOperational,
			ProfileOwner:        &domain.ProfileOwner{MCCMNC: "46000"},
			NotificationConfig: []domain.NotificationConfigurationInfo{
				{ProfileManagementOperation: "enable", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "disable", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "delete", NotificationAddress: DefaultMockSMDPAddress},
			},
			PortID: 0,
		},
		{
			ICCID:               MockICCIDDisabledTravel,
			ISDPAID:             "A0000005591010FFFFFFFF8900001002",
			ProfileState:        domain.ProfileStateDisabled,
			ProfileNickname:     "境外流量",
			ServiceProviderName: "GlobalRoam Telecom",
			ProfileName:         "Travel Data 20GB",
			ProfileClass:        domain.ProfileClassOperational,
			ProfileOwner:        &domain.ProfileOwner{MCCMNC: "310260"},
			NotificationConfig: []domain.NotificationConfigurationInfo{
				{ProfileManagementOperation: "enable", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "disable", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "delete", NotificationAddress: DefaultMockSMDPAddress},
			},
			PortID: 0,
		},
		{
			ICCID:               MockICCIDEnabledPPR1PPR2,
			ISDPAID:             "A0000005591010FFFFFFFF8900001003",
			ProfileState:        domain.ProfileStateEnabled,
			ProfileNickname:     "企业策略卡",
			ServiceProviderName: "Enterprise Corp",
			ProfileName:         "Corp MDM Line",
			ProfileClass:        domain.ProfileClassOperational,
			PolicyRules: domain.ProfilePolicyRules{
				PPR1DisableDisallowed: true,
				PPR2DeleteDisallowed:  true,
			},
			ProfileOwner: &domain.ProfileOwner{MCCMNC: "310410"},
			NotificationConfig: []domain.NotificationConfigurationInfo{
				{ProfileManagementOperation: "disable", NotificationAddress: DefaultMockSMDPAddress},
			},
			PortID: 1,
		},
		{
			ICCID:               MockICCIDDisabledPPR2,
			ISDPAID:             "A0000005591010FFFFFFFF8900001004",
			ProfileState:        domain.ProfileStateDisabled,
			ProfileNickname:     "锁删备份卡",
			ServiceProviderName: "Carrier Locked",
			ProfileName:         "Locked Backup Line",
			ProfileClass:        domain.ProfileClassOperational,
			PolicyRules: domain.ProfilePolicyRules{
				PPR2DeleteDisallowed: true,
			},
			ProfileOwner: &domain.ProfileOwner{MCCMNC: "311480"},
			PortID:       0,
		},
		{
			ICCID:               MockICCIDTestProfile,
			ISDPAID:             "A0000005591010FFFFFFFF8900001005",
			ProfileState:        domain.ProfileStateDisabled,
			ServiceProviderName: "GSMA TS.48",
			ProfileName:         "TS.48 Test Profile",
			ProfileClass:        domain.ProfileClassTest,
			PortID:              0,
		},
		{
			ICCID:               MockICCIDProvProfile,
			ISDPAID:             "A0000005591010FFFFFFFF8900001006",
			ProfileState:        domain.ProfileStateDisabled,
			ServiceProviderName: "Bootstrap Carrier",
			ProfileName:         "Provisioning Bootstrap",
			ProfileClass:        domain.ProfileClassProvisioning,
			PortID:              0,
		},
	}
	internalChip.Notifications = []domain.NotificationMeta{
		{
			SeqNumber:                  101,
			ProfileManagementOperation: "install",
			NotificationAddress:        DefaultMockSMDPAddress,
			ICCID:                      MockICCIDEnabledMain,
		},
		{
			SeqNumber:                  102,
			ProfileManagementOperation: "enable",
			NotificationAddress:        DefaultMockSMDPAddress,
			ICCID:                      MockICCIDEnabledMain,
		},
	}

	// 2. Removable 5ber physical SIM slot (Slot 1)
	removableChip := NewMockChip(MockRemovableEID, "3B0435626572", false, 1)
	removableChip.AllowedISDRAIDs = []string{
		domain.StandardISDRAID,
		"A0000005591010FFFFFFFF8900050500",
	}
	removableChip.Profiles = []domain.ProfileInfo{
		{
			ICCID:               "89852000112233445560",
			ISDPAID:             "A0000005591010FFFFFFFF8900002001",
			ProfileState:        domain.ProfileStateEnabled,
			ProfileNickname:     "5ber 港澳卡",
			ServiceProviderName: "5ber Roaming",
			ProfileName:         "HK Data Pass",
			ProfileClass:        domain.ProfileClassOperational,
			ProfileOwner:        &domain.ProfileOwner{MCCMNC: "45400"},
			PortID:              0,
		},
		{
			ICCID:               "89811000998877665540",
			ISDPAID:             "A0000005591010FFFFFFFF8900002002",
			ProfileState:        domain.ProfileStateDisabled,
			ServiceProviderName: "NTT Docomo Mock",
			ProfileName:         "JP 5G Travel",
			ProfileClass:        domain.ProfileClassOperational,
			ProfileOwner:        &domain.ProfileOwner{MCCMNC: "44010"},
			PortID:              0,
		},
	}
	removableChip.Notifications = []domain.NotificationMeta{
		{
			SeqNumber:                  201,
			ProfileManagementOperation: "install",
			NotificationAddress:        DefaultMockSMDPAddress,
			ICCID:                      "89852000112233445560",
		},
	}

	// 3. External USB CCID Smartcard Reader (9eSIM)
	usbChip := NewMockChip(MockUSBCCIDEID, "3B05396553494D", false, 1)
	usbChip.Profiles = []domain.ProfileInfo{
		{
			ICCID:               "89492000554433221100",
			ISDPAID:             "A0000005591010FFFFFFFF8900003001",
			ProfileState:        domain.ProfileStateDisabled,
			ServiceProviderName: "Telekom.de Mock",
			ProfileName:         "EU Roaming 9eSIM",
			ProfileClass:        domain.ProfileClassOperational,
			ProfileOwner:        &domain.ProfileOwner{MCCMNC: "26201"},
			PortID:              0,
		},
	}

	sub1 := 1
	sub2 := 2

	qmiMock := &mockAPDUDriver{
		driverName: apdu.DriverNameQMIUIM,
		slots: []mockSlotBinding{
			{
				chip: internalChip,
				meta: domain.EuiccChannel{
					ChannelID:     MockChannelInternalPort0,
					Label:         "Internal eUICC (MEP Port 0)",
					Driver:        apdu.DriverNameQMIUIM,
					SlotID:        0,
					PortID:        0,
					IsInternal:    true,
					IsRemovable:   false,
					MEPSupported:  true,
					ISDRAID:       domain.StandardISDRAID,
					Available:     true,
					StatusMessage: "ready",
					SubID:         &sub1,
				},
			},
			{
				chip: internalChip,
				meta: domain.EuiccChannel{
					ChannelID:     MockChannelInternalPort1,
					Label:         "Internal eUICC (MEP Port 1)",
					Driver:        apdu.DriverNameQMIUIM,
					SlotID:        0,
					PortID:        1,
					IsInternal:    true,
					IsRemovable:   false,
					MEPSupported:  true,
					ISDRAID:       domain.StandardISDRAID,
					Available:     true,
					StatusMessage: "ready",
				},
			},
		},
	}

	omapiMock := &mockAPDUDriver{
		driverName: apdu.DriverNameOMAPIBridge,
		slots: []mockSlotBinding{{
			chip: removableChip,
			meta: domain.EuiccChannel{
				ChannelID:     MockChannelRemovable5ber,
				Label:         "SIM2 Removable eSIM (5ber)",
				Driver:        apdu.DriverNameOMAPIBridge,
				SlotID:        1,
				PortID:        0,
				IsInternal:    false,
				IsRemovable:   true,
				MEPSupported:  false,
				ISDRAID:       domain.StandardISDRAID,
				Available:     true,
				StatusMessage: "ready",
				SubID:         &sub2,
			},
		}},
	}

	ccidMock := &mockAPDUDriver{
		driverName: apdu.DriverNameUSBCCID,
		slots: []mockSlotBinding{{
			chip: usbChip,
			meta: domain.EuiccChannel{
				ChannelID:     MockChannelUSBCCID,
				Label:         "USB CCID Reader (9eSIM)",
				Driver:        apdu.DriverNameUSBCCID,
				SlotID:        2,
				PortID:        0,
				IsInternal:    false,
				IsRemovable:   true,
				MEPSupported:  false,
				ISDRAID:       domain.StandardISDRAID,
				Available:     true,
				StatusMessage: "ready",
			},
		}},
	}

	apduMgr := apdu.NewManager(apdu.ManagerOptions{
		Drivers:       []apdu.APDUDriver{qmiMock, omapiMock, ccidMock},
		CustomISDRs:   opts.CustomISDRs,
		OnISDRChanged: opts.OnISDRChanged,
	})

	rspSrv := NewMockRSPServer()
	es9Cli := sgp22.NewES9ClientWithHTTP(rspSrv.HTTPClient())

	svc, err := sgp22.NewService(sgp22.ServiceOptions{
		APDUManager:                      apduMgr,
		ES9Client:                        es9Cli,
		EventBus:                         opts.EventBus,
		AutoSendNotifications:            opts.AutoSendNotifications,
		AutoDeleteNotificationsAfterSend: opts.AutoDeleteNotificationsAfterSend,
	})
	if err != nil {
		panic("failed to construct mock sgp22 service: " + err.Error())
	}

	// Prime the APDU trace log with one initial GetEuiccData round-trip so APDU trace viewer is non-empty immediately on boot!
	_, _ = svc.ListChannels(context.Background())
	_, _ = svc.GetChipInfo(context.Background(), MockChannelInternalPort0)

	return &Environment{
		Service:       svc,
		InternalChip:  internalChip,
		RemovableChip: removableChip,
		USBCCIDChip:   usbChip,
		RSPServer:     rspSrv,
	}
}

// ActiveDriverNames returns active driver identifiers for SystemStatus reporting.
func (e *Environment) ActiveDriverNames() []string {
	out := e.APDUManager().ActiveDriverNames()
	for i := range out {
		if !strings.HasPrefix(out[i], "mock:") {
			out[i] = "mock:" + out[i]
		}
	}
	return out
}
