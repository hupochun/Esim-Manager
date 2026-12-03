package sgp22

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf8"

	"esim-manager/internal/domain"
)

var uiccCapabilityNames = []string{
	"contactlessSupport",
	"usimSupport",
	"isimSupport",
	"csimSupport",
	"akaMilenage",
	"akaCave",
	"akaTuak128",
	"akaTuak256",
	"rfu1",
	"rfu2",
	"gbaAuthenUsim",
	"gbaAuthenIsim",
	"mbmsAuthenUsim",
	"eapClient",
	"javacard",
	"multos",
	"multipleUsimSupport",
	"multipleIsimSupport",
	"multipleCsimSupport",
	"berTlvFileSupport",
	"dfLinkSupport",
	"catTp",
	"getIdentity",
	"profile-a-x25519",
	"profile-b-p256",
	"suciCalculatorApi",
}

var rspCapabilityNames = []string{
	"additionalProfile",
	"crlSupport",
	"rpmSupport",
	"testProfileSupport",
	"deviceInfoExtensibilitySupport",
	"serviceSpecificDataSupport",
	"hriServerAddressSupport",
	"serviceProviderMessageSupport",
	"lpaProxySupport",
	"enterpriseProfilesSupport",
	"serviceDescriptionSupport",
	"deviceChangeSupport",
	"escapedSecurityDomainSupport",
	"mepSupport",
}

func decodeNamedCapabilities(bitStr []byte, names []string) []string {
	var out []string
	for i, name := range names {
		if HasBitStringBit(bitStr, i) {
			out = append(out, name)
		}
	}
	return out
}

// BuildGetEuiccDataEIDRequest builds ES10c GetEuiccDataRequest (BF3E) querying EID (5A).
func BuildGetEuiccDataEIDRequest() []byte {
	return EncodeConstructed(TagGetEuiccData, EncodeTLV(TagTagList, []byte{0x5A}))
}

// ParseGetEuiccDataEIDResponse extracts the 32-hex-character EID from BF3E response.
func ParseGetEuiccDataEIDResponse(resp []byte) (string, error) {
	root, err := DecodeSingle(resp, TagGetEuiccData)
	if err != nil {
		return "", err
	}
	eidNode, ok := root.FindChild(TagEIDOrICCID)
	if !ok || len(eidNode.Value) == 0 {
		return "", domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "GetEuiccData response missing EID tag 5A")
	}
	return strings.ToUpper(hex.EncodeToString(eidNode.Value)), nil
}

// BuildGetConfiguredAddressesRequest builds ES10a EuiccConfiguredAddressesRequest (BF3C).
func BuildGetConfiguredAddressesRequest() []byte {
	return EncodeTLV(TagConfiguredAddresses, nil)
}

// ParseGetConfiguredAddressesResponse extracts (defaultDpAddress, rootDsAddress) from BF3C response.
func ParseGetConfiguredAddressesResponse(resp []byte) (string, string, error) {
	root, err := DecodeSingle(resp, TagConfiguredAddresses)
	if err != nil {
		return "", "", err
	}
	var defaultDP, rootDS string
	if n, ok := root.FindChild(0x80); ok {
		defaultDP = strings.TrimSpace(string(n.Value))
	}
	if n, ok := root.FindChild(0x81); ok {
		rootDS = strings.TrimSpace(string(n.Value))
	}
	return defaultDP, rootDS, nil
}

// BuildSetDefaultDpAddressRequest builds ES10a SetDefaultDpAddressRequest (BF3F).
func BuildSetDefaultDpAddressRequest(smdp string) ([]byte, error) {
	trimmed := strings.TrimSpace(smdp)
	if trimmed != "" {
		if err := validateRSPHostname(trimmed); err != nil {
			return nil, err
		}
	}
	return EncodeConstructed(TagSetDefaultDpAddress, EncodeTLV(0x80, []byte(trimmed))), nil
}

// ParseSetDefaultDpAddressResponse checks result code in BF3F response (0 = ok).
func ParseSetDefaultDpAddressResponse(resp []byte) error {
	root, err := DecodeSingle(resp, TagSetDefaultDpAddress)
	if err != nil {
		return err
	}
	resNode, ok := root.FindChild(0x80)
	if !ok {
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "SetDefaultDpAddress response missing result tag 80")
	}
	if code := DecodeUint(resNode.Value); code != 0 {
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("SetDefaultDpAddress rejected by eUICC (code=%d)", code))
	}
	return nil
}

// BuildGetEuiccChallengeRequest builds ES10b GetEuiccChallengeRequest (BF2E).
func BuildGetEuiccChallengeRequest() []byte {
	return EncodeTLV(TagGetEuiccChallenge, nil)
}

// ParseGetEuiccChallengeResponse extracts the 16-byte random challenge from BF2E response.
func ParseGetEuiccChallengeResponse(resp []byte) ([]byte, error) {
	root, err := DecodeSingle(resp, TagGetEuiccChallenge)
	if err != nil {
		return nil, err
	}
	chNode, ok := root.FindChild(0x80)
	if !ok || len(chNode.Value) == 0 {
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "GetEuiccChallenge response missing challenge tag 80")
	}
	return append([]byte(nil), chNode.Value...), nil
}

// BuildGetEUICCInfo1Request builds ES10b GetEUICCInfo1Request (BF20).
func BuildGetEUICCInfo1Request() []byte {
	return EncodeTLV(TagEUICCInfo1, nil)
}

func decodePKIDSequence(parent TLVNode, tag uint32) []string {
	seqNode, ok := parent.FindChild(tag)
	if !ok {
		return nil
	}
	var out []string
	for _, c := range seqNode.Children {
		if c.Tag == TagOctetString && len(c.Value) > 0 {
			out = append(out, strings.ToLower(hex.EncodeToString(c.Value)))
		}
	}
	return out
}

// ParseEUICCInfo1Response parses BF20 into domain.EUICCInfo1 and returns canonical BF20 raw bytes.
func ParseEUICCInfo1Response(resp []byte) (*domain.EUICCInfo1, []byte, error) {
	root, err := DecodeSingle(resp, TagEUICCInfo1)
	if err != nil {
		return nil, nil, err
	}
	info := &domain.EUICCInfo1{
		CiPKIDsForVerification: decodePKIDSequence(root, 0xA9),
		CiPKIDsForSigning:      decodePKIDSequence(root, 0xAA),
	}
	if svn, ok := root.FindChild(0x82); ok {
		info.SVN = DecodeVersion(svn.Value)
	}
	return info, root.Raw, nil
}

// BuildGetEUICCInfo2Request builds ES10b GetEUICCInfo2Request (BF22).
func BuildGetEUICCInfo2Request() []byte {
	return EncodeTLV(TagEUICCInfo2, nil)
}

// ParseEUICCInfo2Response parses BF22 into domain.EUICCInfo2.
func ParseEUICCInfo2Response(resp []byte) (*domain.EUICCInfo2, error) {
	root, err := DecodeSingle(resp, TagEUICCInfo2)
	if err != nil {
		return nil, err
	}
	info := &domain.EUICCInfo2{
		CiPKIDsForVerification: decodePKIDSequence(root, 0xA9),
		CiPKIDsForSigning:      decodePKIDSequence(root, 0xAA),
	}
	if n, ok := root.FindChild(0x81); ok {
		info.ProfileVersion = DecodeVersion(n.Value)
	}
	if n, ok := root.FindChild(0x82); ok {
		info.SVN = DecodeVersion(n.Value)
	}
	if n, ok := root.FindChild(0x83); ok {
		info.FirmwareVersion = DecodeVersion(n.Value)
	}
	if n, ok := root.FindChild(0x84); ok {
		if resNodes, rErr := DecodeTLV(n.Value); rErr == nil {
			for _, rn := range resNodes {
				switch rn.Tag {
				case 0x81:
					info.ExtCardResource.InstalledApplication = int(DecodeUint(rn.Value))
				case 0x82:
					info.ExtCardResource.FreeNonVolatileMemory = int64(DecodeUint(rn.Value))
				case 0x83:
					info.ExtCardResource.FreeVolatileMemory = int64(DecodeUint(rn.Value))
				}
			}
		}
	}
	if n, ok := root.FindChild(0x85); ok {
		info.UICCCapability = decodeNamedCapabilities(n.Value, uiccCapabilityNames)
	}
	if n, ok := root.FindChild(0x86); ok {
		info.TS102241Version = DecodeVersion(n.Value)
	}
	if n, ok := root.FindChild(0x87); ok {
		info.GlobalPlatformVersion = DecodeVersion(n.Value)
	}
	if n, ok := root.FindChild(0x88); ok {
		info.RspCapability = decodeNamedCapabilities(n.Value, rspCapabilityNames)
	}
	if n, ok := root.FindChild(0x8B); ok {
		switch DecodeUint(n.Value) {
		case 1:
			info.EuiccCategory = "basicEuicc"
		case 2:
			info.EuiccCategory = "mediumEuicc"
		case 3:
			info.EuiccCategory = "contactlessEuicc"
		default:
			info.EuiccCategory = "other"
		}
	}
	if n, ok := root.FindChild(0x99); ok {
		ppr := DecodePolicyRules(n.Value)
		if ppr.PPR1DisableDisallowed {
			info.ForbiddenProfilePolicyRules = append(info.ForbiddenProfilePolicyRules, "ppr1")
		}
		if ppr.PPR2DeleteDisallowed {
			info.ForbiddenProfilePolicyRules = append(info.ForbiddenProfilePolicyRules, "ppr2")
		}
		if ppr.PPR3DeleteOnDisable {
			info.ForbiddenProfilePolicyRules = append(info.ForbiddenProfilePolicyRules, "ppr3")
		}
	}
	if n, ok := root.FindChild(TagOctetString); ok {
		info.PPVersion = DecodeVersion(n.Value)
	}
	if n, ok := root.FindChild(TagUTF8String); ok {
		info.SasAccreditationNumber = strings.TrimSpace(string(n.Value))
	}
	if n, ok := root.FindChild(0xAC); ok {
		cd := &domain.CertificationData{}
		if pl, ok := n.FindChild(0x80); ok {
			cd.PlatformLabel = string(pl.Value)
		}
		if du, ok := n.FindChild(0x81); ok {
			cd.DiscoveryBaseURL = string(du.Value)
		}
		info.CertificationData = cd
	}
	if n, ok := root.FindChild(0xAD); ok {
		for _, c := range n.Children {
			if len(c.Value) > 0 {
				info.TreProperties = append(info.TreProperties, string(c.Value))
			}
		}
	}
	if n, ok := root.FindChild(0x8E); ok {
		info.LPAMode = string(n.Value)
	}
	if n, ok := root.FindChild(0x8F); ok {
		info.AvailablePortCount = int(DecodeUint(n.Value))
	}
	if info.AvailablePortCount == 0 {
		info.AvailablePortCount = 1
	}
	return info, nil
}

// AuthenticateServerParams holds inputs received from ES9+ InitiateAuthentication plus local CtxParams1.
type AuthenticateServerParams struct {
	ServerSigned1       []byte
	ServerSignature1    []byte
	EuiccCiPKIdToBeUsed []byte
	ServerCertificate   []byte
	MatchingID          string
	IMEI                string
	TAC                 []byte
}

// EncodeIMEITBCD encodes a 14..16 digit IMEI into SGP.22 DeviceInfo.imei Octet8 (8-byte swapped-nibble TBCD padded with 'F').
func EncodeIMEITBCD(imei string) ([]byte, error) {
	var digits strings.Builder
	for _, r := range strings.TrimSpace(imei) {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		} else if r == '-' || r == ' ' {
			continue
		} else {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
				fmt.Sprintf("invalid character in IMEI %q", imei))
		}
	}
	s := digits.String()
	if len(s) < 14 || len(s) > 16 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid IMEI length %d (expected 14..16 digits)", len(s)))
	}
	for len(s) < 16 {
		s += "F"
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 8)
	for i := 0; i < 8; i++ {
		out[i] = ((raw[i] & 0x0F) << 4) | ((raw[i] >> 4) & 0x0F)
	}
	return out, nil
}

// BuildAuthenticateServerRequest constructs ES10b AuthenticateServerRequest (BF38).
func BuildAuthenticateServerRequest(p AuthenticateServerParams) []byte {
	tac := p.TAC
	if len(tac) != 4 {
		tac = []byte{0x35, 0x29, 0x06, 0x11}
	}
	devCaps := EncodeConstructed(0xA1,
		EncodeVersion(0x80, "14.0.0"), // gsmSupportedRelease
		EncodeVersion(0x81, "14.0.0"), // utranSupportedRelease
		EncodeVersion(0x85, "15.0.0"), // eutranSupportedRelease
		EncodeVersion(0x88, "2.2.2"),  // rspCrlSupportedVersion
	)
	devInfoChildren := [][]byte{
		EncodeTLV(0x80, tac),
		devCaps,
	}
	if strings.TrimSpace(p.IMEI) != "" {
		if imeiOctet8, err := EncodeIMEITBCD(p.IMEI); err == nil {
			devInfoChildren = append(devInfoChildren, EncodeTLV(0x82, imeiOctet8))
		}
	}
	devInfo := EncodeConstructed(0xA1, devInfoChildren...)

	var ctxChildren [][]byte
	if p.MatchingID != "" {
		ctxChildren = append(ctxChildren, EncodeTLV(0x80, []byte(p.MatchingID)))
	}
	ctxChildren = append(ctxChildren, devInfo)
	ctxParams1 := EncodeConstructed(0xA0, ctxChildren...)

	// ctxParamsForCommonAuthentication [0] A0 inside BF38 CHOICE
	return EncodeConstructed(
		TagAuthenticateServer,
		ensureWrappedOrRaw(TagSequence, p.ServerSigned1),
		ensureWrappedOrRaw(TagSignature, p.ServerSignature1),
		ensureWrappedOrRaw(TagOctetString, p.EuiccCiPKIdToBeUsed),
		ensureWrappedOrRaw(TagSequence, p.ServerCertificate),
		ctxParams1,
	)
}

func ensureWrappedOrRaw(defaultTag uint32, raw []byte) []byte {
	if len(raw) == 0 {
		return EncodeTLV(defaultTag, nil)
	}
	if node, err := DecodeSingle(raw, 0); err == nil && len(node.Raw) == len(raw) {
		return raw
	}
	return EncodeTLV(defaultTag, raw)
}

// ParseAuthenticateServerResponse validates BF38 response (checking for error choice 81) and returns full BF38 DER.
func ParseAuthenticateServerResponse(resp []byte) ([]byte, error) {
	root, err := DecodeSingle(resp, TagAuthenticateServer)
	if err != nil {
		return nil, err
	}
	if errNode, hasErr := root.FindChild(0x81); hasErr {
		code := DecodeUint(errNode.Value)
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("eUICC AuthenticateServer failed (authenticateErrorCode=%d)", code))
	}
	return root.Raw, nil
}

// ParseStoreMetadataRequest decodes ES9+ profileMetadata (BF25 StoreMetadataRequest) into domain.ProfileMetadata.
func ParseStoreMetadataRequest(raw []byte) (*domain.ProfileMetadata, error) {
	root, err := DecodeSingle(raw, TagStoreMetadata)
	if err != nil {
		return nil, err
	}
	meta := &domain.ProfileMetadata{
		ProfileClass: domain.ProfileClassOperational,
	}
	populateMetadataFields(root, meta)
	return meta, nil
}

func populateMetadataFields(node TLVNode, meta *domain.ProfileMetadata) {
	if n, ok := node.FindChild(TagEIDOrICCID); ok {
		meta.ICCID = DecodeICCID(n.Value)
	}
	if n, ok := node.FindChild(0x91); ok {
		meta.ServiceProviderName = string(n.Value)
	}
	if n, ok := node.FindChild(0x92); ok {
		meta.ProfileName = string(n.Value)
	}
	if n, ok := node.FindChild(0x93); ok {
		switch DecodeUint(n.Value) {
		case 0:
			meta.IconType = domain.IconTypeJPEG
		case 1:
			meta.IconType = domain.IconTypePNG
		}
	}
	if n, ok := node.FindChild(0x94); ok && len(n.Value) > 0 {
		meta.Icon = base64.StdEncoding.EncodeToString(n.Value)
	}
	if n, ok := node.FindChild(0x95); ok {
		meta.ProfileClass = decodeProfileClass(DecodeUint(n.Value))
	}
	if n, ok := node.FindChild(0x99); ok {
		meta.PolicyRules = DecodePolicyRules(n.Value)
	}
	if n, ok := node.FindChild(0xB6); ok {
		meta.NotificationConfig = decodeNotificationConfigs(n)
	}
	if n, ok := node.FindChild(0xB7); ok {
		meta.ProfileOwner = decodeProfileOwner(n)
	}
}

// ParseSmdpSigned2CCFlag inspects smdpSigned2 SEQUENCE (transactionId [0] 80, ccRequiredFlag BOOLEAN 01) for ccRequiredFlag.
func ParseSmdpSigned2CCFlag(raw []byte) bool {
	root, err := DecodeSingle(raw, 0)
	if err != nil {
		return false
	}
	for _, c := range root.Children {
		if c.Tag == 0x01 || c.Tag == 0x81 { // BOOLEAN universal tag 0x01 or context 0x81
			if len(c.Value) > 0 && c.Value[0] != 0x00 {
				return true
			}
		}
	}
	return false
}

// PrepareDownloadParams holds inputs for ES10b PrepareDownloadRequest (BF21).
type PrepareDownloadParams struct {
	SmdpSigned2     []byte
	SmdpSignature2  []byte
	HashCC          []byte // Optional 32-byte SHA-256 double hash
	SmdpCertificate []byte
}

// BuildPrepareDownloadRequest constructs ES10b PrepareDownloadRequest (BF21).
func BuildPrepareDownloadRequest(p PrepareDownloadParams) []byte {
	children := [][]byte{
		ensureWrappedOrRaw(TagSequence, p.SmdpSigned2),
		ensureWrappedOrRaw(TagSignature, p.SmdpSignature2),
	}
	if len(p.HashCC) > 0 {
		children = append(children, EncodeTLV(TagOctetString, p.HashCC))
	}
	children = append(children, ensureWrappedOrRaw(TagSequence, p.SmdpCertificate))
	return EncodeConstructed(TagPrepareDownload, children...)
}

// ParsePrepareDownloadResponse validates BF21 response and returns full BF21 DER bytes.
func ParsePrepareDownloadResponse(resp []byte) ([]byte, error) {
	root, err := DecodeSingle(resp, TagPrepareDownload)
	if err != nil {
		return nil, err
	}
	if errNode, hasErr := root.FindChild(0xA1); hasErr {
		code := uint64(127)
		if c, ok := errNode.FindChild(0x81); ok {
			code = DecodeUint(c.Value)
		}
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("eUICC PrepareDownload failed (downloadErrorCode=%d)", code))
	}
	return root.Raw, nil
}

// BPPSegment represents a single SGP.22 §5.7.2 segmented BoundProfilePackage unit for ES10b LoadBoundProfilePackage.
type BPPSegment struct {
	Stage   string
	Payload []byte
}

// SegmentBoundProfilePackage splits a BoundProfilePackage (BF36) into SGP.22 §5.7.2 segments:
//  1. BF36 header + BF23 (InitialiseSecureChannel)
//  2. A0 header + 87 chunks (ConfigureISDP)
//  3. A1 header + 88 chunks (StoreMetadata)
//  4. Optional A2 header + 87 chunks (ReplaceSessionKeys)
//  5. A3 header + 86 chunks (LoadProfileElements)
func SegmentBoundProfilePackage(bppDER []byte) ([]BPPSegment, error) {
	root, err := DecodeSingle(bppDER, TagBoundProfilePackage)
	if err != nil {
		return nil, domain.WrapError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid BoundProfilePackage (BF36)", err)
	}

	bf23, ok := root.FindChild(TagInitSecureChannel)
	if !ok {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "BoundProfilePackage missing BF23 InitialiseSecureChannel")
	}

	var segments []BPPSegment
	// Segment 1: BF36 tag+length header followed immediately by complete BF23 TLV
	seg1 := append(EncodeHeaderOnly(TagBoundProfilePackage, len(root.Value)), bf23.Raw...)
	segments = append(segments, BPPSegment{
		Stage:   "installing_secure_channel",
		Payload: seg1,
	})

	appendSeqSegments := func(seqTag uint32, stage string) {
		seqNode, exists := root.FindChild(seqTag)
		if !exists {
			return
		}
		if len(seqNode.Children) == 0 {
			segments = append(segments, BPPSegment{Stage: stage, Payload: seqNode.Raw})
			return
		}
		hdr := EncodeHeaderOnly(seqTag, len(seqNode.Value))
		for i, ch := range seqNode.Children {
			var p []byte
			if i == 0 {
				p = make([]byte, 0, len(hdr)+len(ch.Raw))
				p = append(p, hdr...)
				p = append(p, ch.Raw...)
			} else {
				p = append([]byte(nil), ch.Raw...)
			}
			segments = append(segments, BPPSegment{Stage: stage, Payload: p})
		}
	}

	appendSeqSegments(0xA0, "installing_isdp")
	appendSeqSegments(0xA1, "installing_metadata")
	appendSeqSegments(0xA2, "installing_keys")
	appendSeqSegments(0xA3, "installing_elements")

	return segments, nil
}

// ProfileInstallationOutcome holds decoded fields from BF37 ProfileInstallationResult.
type ProfileInstallationOutcome struct {
	TransactionID string
	Notification  *domain.NotificationMeta
	Success       bool
	ErrorReason   uint64
	RawPIR        []byte
}

// ParseProfileInstallationResult parses ES10b ProfileInstallationResult (BF37).
func ParseProfileInstallationResult(resp []byte) (*ProfileInstallationOutcome, error) {
	root, err := DecodeSingle(resp, TagProfileInstallRes)
	if err != nil {
		return nil, err
	}
	pirData, ok := root.FindChild(TagPIRData)
	if !ok {
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "ProfileInstallationResult missing BF27 data")
	}
	out := &ProfileInstallationOutcome{
		Success: true,
		RawPIR:  root.Raw,
	}
	if tx, ok := pirData.FindChild(0x80); ok {
		out.TransactionID = strings.ToUpper(hex.EncodeToString(tx.Value))
	}
	if nm, ok := pirData.FindChild(TagNotificationMeta); ok {
		meta := decodeNotificationMetaNode(nm)
		out.Notification = &meta
	}
	if fin, ok := pirData.FindChild(0xA2); ok {
		if errRes, hasErr := fin.FindChild(0xA1); hasErr {
			out.Success = false
			if r, ok := errRes.FindChild(0x81); ok {
				out.ErrorReason = DecodeUint(r.Value)
			}
		}
	}
	if !out.Success {
		return out, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("eUICC profile installation failed (errorReason=%d)", out.ErrorReason))
	}
	return out, nil
}

// BuildCancelSessionRequest builds ES10b CancelSessionRequest (BF41).
func BuildCancelSessionRequest(transactionIDHex string, reason int) ([]byte, error) {
	txHex := strings.TrimSpace(transactionIDHex)
	if len(txHex)%2 != 0 {
		txHex = "0" + txHex
	}
	txBytes, err := hex.DecodeString(txHex)
	if err != nil || len(txBytes) == 0 {
		txBytes = []byte(transactionIDHex)
	}
	if reason < 0 {
		reason = domain.CancelReasonEndUserRejection
	}
	return EncodeConstructed(
		TagCancelSession,
		EncodeTLV(0x80, txBytes),
		EncodeUint(0x81, uint64(reason)),
	), nil
}

// ParseCancelSessionResponse validates BF41 response and returns full BF41 DER bytes.
func ParseCancelSessionResponse(resp []byte) ([]byte, error) {
	root, err := DecodeSingle(resp, TagCancelSession)
	if err != nil {
		return nil, err
	}
	if errNode, hasErr := root.FindChild(0x81); hasErr {
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("eUICC CancelSession error (%d)", DecodeUint(errNode.Value)))
	}
	return root.Raw, nil
}

// BuildGetProfilesInfoRequest builds ES10c ProfileInfoListRequest (BF2D).
func BuildGetProfilesInfoRequest() []byte {
	return EncodeTLV(TagProfileInfoList, nil)
}

func decodeProfileClass(v uint64) domain.ProfileClass {
	switch v {
	case 0:
		return domain.ProfileClassTest
	case 1:
		return domain.ProfileClassProvisioning
	default:
		return domain.ProfileClassOperational
	}
}

func decodeNotificationConfigs(seq TLVNode) []domain.NotificationConfigurationInfo {
	var out []domain.NotificationConfigurationInfo
	for _, c := range seq.Children {
		if c.Tag != TagSequence {
			continue
		}
		var item domain.NotificationConfigurationInfo
		if op, ok := c.FindChild(0x80); ok {
			item.ProfileManagementOperation = DecodeNotificationOp(op.Value)
		}
		if addr, ok := c.FindChild(0x81); ok {
			item.NotificationAddress = string(addr.Value)
		}
		if item.NotificationAddress != "" {
			out = append(out, item)
		}
	}
	return out
}

func decodeProfileOwner(node TLVNode) *domain.ProfileOwner {
	po := &domain.ProfileOwner{}
	if m, ok := node.FindChild(0x80); ok {
		// MCC/MNC can be 3-byte PLMN BCD or printable digits
		if len(m.Value) == 3 {
			po.MCCMNC = decodePLMNBCD(m.Value)
		} else {
			po.MCCMNC = string(m.Value)
		}
	}
	if g1, ok := node.FindChild(0x81); ok && len(g1.Value) > 0 {
		po.GID1 = strings.ToUpper(hex.EncodeToString(g1.Value))
	}
	if g2, ok := node.FindChild(0x82); ok && len(g2.Value) > 0 {
		po.GID2 = strings.ToUpper(hex.EncodeToString(g2.Value))
	}
	if po.MCCMNC == "" && po.GID1 == "" && po.GID2 == "" {
		return nil
	}
	return po
}

func decodePLMNBCD(b []byte) string {
	if len(b) != 3 {
		return hex.EncodeToString(b)
	}
	mcc1 := b[0] & 0x0F
	mcc2 := (b[0] >> 4) & 0x0F
	mcc3 := b[1] & 0x0F
	mnc3 := (b[1] >> 4) & 0x0F
	mnc1 := b[2] & 0x0F
	mnc2 := (b[2] >> 4) & 0x0F
	if mnc3 == 0x0F {
		return fmt.Sprintf("%d%d%d%d%d", mcc1, mcc2, mcc3, mnc1, mnc2)
	}
	return fmt.Sprintf("%d%d%d%d%d%d", mcc1, mcc2, mcc3, mnc1, mnc2, mnc3)
}

// ParseGetProfilesInfoResponse parses ES10c ProfileInfoListResponse (BF2D) into []domain.ProfileInfo.
func ParseGetProfilesInfoResponse(resp []byte) ([]domain.ProfileInfo, error) {
	root, err := DecodeSingle(resp, TagProfileInfoList)
	if err != nil {
		return nil, err
	}
	if errNode, hasErr := root.FindChild(0x81); hasErr {
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("ProfileInfoListError (%d)", DecodeUint(errNode.Value)))
	}
	okSeq, ok := root.FindChild(0xA0)
	if !ok {
		return []domain.ProfileInfo{}, nil
	}

	profiles := make([]domain.ProfileInfo, 0, len(okSeq.Children))
	for _, entry := range okSeq.Children {
		if entry.Tag != TagProfileInfoSeq {
			continue
		}
		p := domain.ProfileInfo{
			ProfileState: domain.ProfileStateDisabled,
			ProfileClass: domain.ProfileClassOperational,
			PortID:       -1,
		}
		if n, ok := entry.FindChild(TagEIDOrICCID); ok {
			p.ICCID = DecodeICCID(n.Value)
		}
		if n, ok := entry.FindChild(TagISDPAID); ok {
			p.ISDPAID = strings.ToUpper(hex.EncodeToString(n.Value))
		}
		if n, ok := entry.FindChild(TagProfileState); ok {
			if DecodeUint(n.Value) == 1 {
				p.ProfileState = domain.ProfileStateEnabled
				p.PortID = 0
			}
		}
		if n, ok := entry.FindChild(0x90); ok {
			p.ProfileNickname = string(n.Value)
		}
		if n, ok := entry.FindChild(0x91); ok {
			p.ServiceProviderName = string(n.Value)
		}
		if n, ok := entry.FindChild(0x92); ok {
			p.ProfileName = string(n.Value)
		}
		if n, ok := entry.FindChild(0x93); ok {
			switch DecodeUint(n.Value) {
			case 0:
				p.IconType = domain.IconTypeJPEG
			case 1:
				p.IconType = domain.IconTypePNG
			}
		}
		if n, ok := entry.FindChild(0x94); ok && len(n.Value) > 0 {
			p.Icon = base64.StdEncoding.EncodeToString(n.Value)
		}
		if n, ok := entry.FindChild(0x95); ok {
			p.ProfileClass = decodeProfileClass(DecodeUint(n.Value))
		}
		if n, ok := entry.FindChild(0xB6); ok {
			p.NotificationConfig = decodeNotificationConfigs(n)
		}
		if n, ok := entry.FindChild(0xB7); ok {
			p.ProfileOwner = decodeProfileOwner(n)
		}
		if n, ok := entry.FindChild(0x99); ok {
			p.PolicyRules = DecodePolicyRules(n.Value)
		}
		if n, ok := entry.FindChild(TagProfilePort); ok {
			p.PortID = int(DecodeUint(n.Value))
		} else if p.ProfileState == domain.ProfileStateDisabled {
			p.PortID = 0
		}
		profiles = append(profiles, p)
	}
	return profiles, nil
}

func encodeProfileIdentifierChoice(iccid, isdpAID string) ([]byte, error) {
	if strings.TrimSpace(iccid) != "" {
		tbcd, err := EncodeICCIDTBCD(iccid)
		if err != nil {
			return nil, err
		}
		return EncodeTLV(TagEIDOrICCID, tbcd), nil
	}
	if strings.TrimSpace(isdpAID) != "" {
		aidClean := strings.ReplaceAll(strings.TrimSpace(isdpAID), " ", "")
		aidBytes, err := hex.DecodeString(aidClean)
		if err != nil || len(aidBytes) < 5 || len(aidBytes) > 16 {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid isdpAid hex")
		}
		return EncodeTLV(TagISDPAID, aidBytes), nil
	}
	return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "either iccid or isdpAid is required")
}

// BuildEnableProfileRequest constructs ES10c EnableProfileRequest (BF31).
func BuildEnableProfileRequest(req domain.ProfileTarget) ([]byte, error) {
	idTLV, err := encodeProfileIdentifierChoice(req.ICCID, req.ISDPAID)
	if err != nil {
		return nil, err
	}
	refByte := byte(0x00)
	if req.RefreshFlag {
		refByte = 0xFF
	}
	children := [][]byte{
		EncodeConstructed(0xA0, idTLV),
		EncodeTLV(0x81, []byte{refByte}),
	}
	if req.PortID != nil && *req.PortID >= 0 {
		children = append(children, EncodeUint(0x82, uint64(*req.PortID)))
	}
	return EncodeConstructed(TagEnableProfile, children...), nil
}

// BuildDisableProfileRequest constructs ES10c DisableProfileRequest (BF32).
func BuildDisableProfileRequest(req domain.ProfileTarget) ([]byte, error) {
	idTLV, err := encodeProfileIdentifierChoice(req.ICCID, req.ISDPAID)
	if err != nil {
		return nil, err
	}
	refByte := byte(0x00)
	if req.RefreshFlag {
		refByte = 0xFF
	}
	return EncodeConstructed(
		TagDisableProfile,
		EncodeConstructed(0xA0, idTLV),
		EncodeTLV(0x81, []byte{refByte}),
	), nil
}

// BuildDeleteProfileRequest constructs ES10c DeleteProfileRequest (BF33).
func BuildDeleteProfileRequest(iccid, isdpAID string) ([]byte, error) {
	idTLV, err := encodeProfileIdentifierChoice(iccid, isdpAID)
	if err != nil {
		return nil, err
	}
	return EncodeConstructed(TagDeleteProfile, idTLV), nil
}

// ParseProfileLifecycleResult maps SGP.22 Enable/Disable/Delete result codes into structured domain errors.
func ParseProfileLifecycleResult(resp []byte, expectedTag uint32, opName string) error {
	root, err := DecodeSingle(resp, expectedTag)
	if err != nil {
		return err
	}
	resNode, ok := root.FindChild(0x80)
	if !ok {
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU, opName+" response missing result tag 80")
	}
	code := DecodeUint(resNode.Value)
	switch code {
	case 0:
		return nil
	case 1:
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, opName+": profile ICCID/AID not found on eUICC")
	case 2:
		return domain.NewError(domain.ErrConflict, domain.CodeConflict, opName+": profile is not in required state")
	case 3:
		return domain.NewError(domain.ErrPolicyViolation, domain.CodePPRDisallowed, opName+": disallowed by Profile Policy Rules (PPR)")
	case 4:
		return domain.NewError(domain.ErrConflict, domain.CodeConflict, opName+": wrong profile re-enabling")
	case 5:
		return domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, opName+": eUICC CAT busy")
	default:
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("%s failed on eUICC (resultCode=%d)", opName, code))
	}
}

// BuildSetNicknameRequest validates UTF-8 nickname length (<= 64 bytes) and constructs ES10c SetNicknameRequest (BF29).
func BuildSetNicknameRequest(iccid, nickname string) ([]byte, error) {
	if !utf8.ValidString(nickname) {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "nickname must be valid UTF-8")
	}
	nickBytes := []byte(nickname)
	if len(nickBytes) > 64 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("nickname exceeds maximum 64 UTF-8 bytes (got %d bytes)", len(nickBytes)))
	}
	tbcd, err := EncodeICCIDTBCD(iccid)
	if err != nil {
		return nil, err
	}
	return EncodeConstructed(
		TagSetNickname,
		EncodeTLV(TagEIDOrICCID, tbcd),
		EncodeTLV(0x90, nickBytes),
	), nil
}

// ParseSetNicknameResponse checks ES10c SetNicknameResponse (BF29).
func ParseSetNicknameResponse(resp []byte) error {
	root, err := DecodeSingle(resp, TagSetNickname)
	if err != nil {
		return err
	}
	resNode, ok := root.FindChild(0x80)
	if !ok {
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "SetNickname response missing result tag 80")
	}
	switch code := DecodeUint(resNode.Value); code {
	case 0:
		return nil
	case 1:
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "SetNickname: ICCID not found on eUICC")
	default:
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU, fmt.Sprintf("SetNickname failed (code=%d)", code))
	}
}

// BuildMemoryResetRequest constructs ES10c EuiccMemoryResetRequest (BF34) from MemoryResetOptions bitmask.
func BuildMemoryResetRequest(opts domain.MemoryResetOptions) ([]byte, error) {
	var bits []int
	if opts.DeleteOperationalProfiles {
		bits = append(bits, 0)
	}
	if opts.DeleteFieldLoadedTestProfiles {
		bits = append(bits, 1)
	}
	if opts.ResetDefaultSMDPAddress {
		bits = append(bits, 2)
	}
	if len(bits) == 0 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			"at least one memory reset option must be enabled")
	}
	return EncodeConstructed(TagEuiccMemoryReset, EncodeBitString(0x82, bits)), nil
}

// ParseMemoryResetResponse checks ES10c EuiccMemoryResetResponse (BF34) (0=ok, 1=nothingToDelete).
func ParseMemoryResetResponse(resp []byte) error {
	root, err := DecodeSingle(resp, TagEuiccMemoryReset)
	if err != nil {
		return err
	}
	resNode, ok := root.FindChild(0x80)
	if !ok {
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "EuiccMemoryReset response missing result tag 80")
	}
	switch code := DecodeUint(resNode.Value); code {
	case 0, 1: // 1 = nothingToDelete (idempotent success when already empty)
		return nil
	case 5:
		return domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "EuiccMemoryReset: CAT busy")
	default:
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU, fmt.Sprintf("EuiccMemoryReset failed (code=%d)", code))
	}
}

// BuildListNotificationRequest constructs ES10b ListNotificationRequest (BF28).
func BuildListNotificationRequest(opFilter string) ([]byte, error) {
	f := strings.ToLower(strings.TrimSpace(opFilter))
	switch f {
	case "", "all":
		return EncodeTLV(TagListNotification, nil), nil
	case "install", "enable", "disable", "delete":
		return EncodeConstructed(TagListNotification, EncodeNotificationOp(0x81, f)), nil
	default:
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid notification filter %q (expected all/install/enable/disable/delete)", opFilter))
	}
}

func decodeNotificationMetaNode(nm TLVNode) domain.NotificationMeta {
	var out domain.NotificationMeta
	if s, ok := nm.FindChild(0x80); ok {
		out.SeqNumber = DecodeUint(s.Value)
	}
	if op, ok := nm.FindChild(0x81); ok {
		out.ProfileManagementOperation = DecodeNotificationOp(op.Value)
	}
	if addr, ok := nm.FindChild(TagUTF8String); ok {
		out.NotificationAddress = string(addr.Value)
	} else if addr2, ok := nm.FindChild(0x82); ok {
		out.NotificationAddress = string(addr2.Value)
	}
	if iccid, ok := nm.FindChild(TagEIDOrICCID); ok {
		out.ICCID = DecodeICCID(iccid.Value)
	}
	return out
}

// ParseListNotificationResponse parses ES10b ListNotificationResponse (BF28).
func ParseListNotificationResponse(resp []byte) ([]domain.NotificationMeta, error) {
	root, err := DecodeSingle(resp, TagListNotification)
	if err != nil {
		return nil, err
	}
	if errNode, hasErr := root.FindChild(0x81); hasErr {
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("ListNotification error (%d)", DecodeUint(errNode.Value)))
	}
	listSeq, ok := root.FindChild(0xA0)
	if !ok {
		return []domain.NotificationMeta{}, nil
	}
	out := make([]domain.NotificationMeta, 0, len(listSeq.Children))
	for _, c := range listSeq.Children {
		if c.Tag == TagNotificationMeta {
			out = append(out, decodeNotificationMetaNode(c))
		}
	}
	return out, nil
}

// BuildRetrieveNotificationRequest constructs ES10b RetrieveNotificationsListRequest (BF2B) for seqNumber.
func BuildRetrieveNotificationRequest(seqNumber uint64) []byte {
	return EncodeConstructed(
		TagRetrieveNotifList,
		EncodeConstructed(0xA0, EncodeUint(0x80, seqNumber)),
	)
}

// RetrievedPendingNotification holds a signed PendingNotification DER payload and its target receiver address.
type RetrievedPendingNotification struct {
	Meta       domain.NotificationMeta
	PendingDER []byte
}

// ParseRetrieveNotificationResponse parses ES10b RetrieveNotificationsListResponse (BF2B).
func ParseRetrieveNotificationResponse(resp []byte) ([]RetrievedPendingNotification, error) {
	root, err := DecodeSingle(resp, TagRetrieveNotifList)
	if err != nil {
		return nil, err
	}
	if errNode, hasErr := root.FindChild(0x81); hasErr {
		code := DecodeUint(errNode.Value)
		if code == 1 {
			return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "notification seqNumber not found on eUICC")
		}
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("RetrieveNotificationsList error (%d)", code))
	}
	listNode, ok := root.FindChild(0xA0)
	if !ok || len(listNode.Children) == 0 {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "no matching pending notification on eUICC")
	}

	var out []RetrievedPendingNotification
	for _, item := range listNode.Children {
		// PendingNotification CHOICE: ProfileInstallationResult (BF37) or OtherSignedNotification (30)
		var meta domain.NotificationMeta
		if item.Tag == TagProfileInstallRes {
			if pirData, ok := item.FindChild(TagPIRData); ok {
				if nm, ok := pirData.FindChild(TagNotificationMeta); ok {
					meta = decodeNotificationMetaNode(nm)
				}
			}
		} else if item.Tag == TagSequence {
			// tbsOtherNotification (30) -> NotificationMetadata (BF2F)
			for _, sub := range item.Children {
				if sub.Tag == TagNotificationMeta {
					meta = decodeNotificationMetaNode(sub)
					break
				}
				if nm, ok := sub.FindChild(TagNotificationMeta); ok {
					meta = decodeNotificationMetaNode(nm)
					break
				}
			}
		}
		out = append(out, RetrievedPendingNotification{
			Meta:       meta,
			PendingDER: item.Raw,
		})
	}
	return out, nil
}

// BuildNotificationSentRequest constructs ES10b NotificationSentRequest (BF30) to remove seqNumber from eUICC.
func BuildNotificationSentRequest(seqNumber uint64) []byte {
	return EncodeConstructed(TagNotificationSent, EncodeUint(0x80, seqNumber))
}

// ParseNotificationSentResponse parses ES10b NotificationSentResponse (BF30).
func ParseNotificationSentResponse(resp []byte) error {
	root, err := DecodeSingle(resp, TagNotificationSent)
	if err != nil {
		return err
	}
	resNode, ok := root.FindChild(0x80)
	if !ok {
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "NotificationSent response missing status tag 80")
	}
	switch code := DecodeUint(resNode.Value); code {
	case 0:
		return nil
	case 1:
		return domain.NewError(domain.ErrNotFound, domain.CodeNotFound, "notification seqNumber not found on eUICC")
	default:
		return domain.NewError(domain.ErrAPDU, domain.CodeAPDU, fmt.Sprintf("NotificationSent failed (code=%d)", code))
	}
}
