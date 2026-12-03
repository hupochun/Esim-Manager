package euicc

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"esim-manager/internal/domain"
	"esim-manager/internal/sgp22"
)

const (
	DefaultMockSMDPAddress = "mock-smdp.esim.local"
	DefaultMockSMDSAddress = "smds.gsma.mock"
	MockConfirmationCode   = "1234"

	MockMatchingIDNormal = "MATCH-STD-001"
	MockMatchingIDWithCC = "MATCH-CC-002"
	MockMatchingIDPPR    = "MATCH-PPR-003"

	MockACNormal = "LPA:1$" + DefaultMockSMDPAddress + "$" + MockMatchingIDNormal
	MockACWithCC = "LPA:1$" + DefaultMockSMDPAddress + "$" + MockMatchingIDWithCC + "$1.3.6.1.4.1$1"
	MockACPPR    = "LPA:1$" + DefaultMockSMDPAddress + "$" + MockMatchingIDPPR
)

// MockDownloadableProfile describes a profile hosted on the deterministic Mock SM-DP+.
type MockDownloadableProfile struct {
	MatchingID       string
	Metadata         domain.ProfileMetadata
	CCRequired       bool
	ConfirmationCode string
	Consumed         bool
}

type mockSMDPTransaction struct {
	txID       string
	host       string
	isSMDS     bool
	eid        string
	matchingID string
	profile    *MockDownloadableProfile
	ccFailures int
	cancelled  bool
}

// MockRSPServer implements a deterministic in-memory GSMA SGP.22 ES9+ (SM-DP+) and ES11 (SM-DS) server
// usable as both an http.RoundTripper (zero sockets needed) and an http.Handler.
type MockRSPServer struct {
	mu           sync.Mutex
	txSeq        atomic.Uint64
	catalog      map[string]*MockDownloadableProfile
	smdsByEID    map[string][]domain.SMDSEvent
	transactions map[string]*mockSMDPTransaction

	HandledNotifications [][]byte
	CancelledSessions    []string
}

// NewMockRSPServer creates a pre-seeded Mock SM-DP+ & SM-DS server.
func NewMockRSPServer() *MockRSPServer {
	srv := &MockRSPServer{
		catalog:      make(map[string]*MockDownloadableProfile),
		smdsByEID:    make(map[string][]domain.SMDSEvent),
		transactions: make(map[string]*mockSMDPTransaction),
	}
	srv.seedDefaults()
	return srv
}

func (s *MockRSPServer) seedDefaults() {
	s.catalog[MockMatchingIDNormal] = &MockDownloadableProfile{
		MatchingID: MockMatchingIDNormal,
		Metadata: domain.ProfileMetadata{
			ICCID:               "89659000112233445501",
			ServiceProviderName: "Singtel Mock",
			ProfileName:         "SG 5G Tourist 30GB",
			ProfileClass:        domain.ProfileClassOperational,
			ProfileOwner:        &domain.ProfileOwner{MCCMNC: "52501"},
			NotificationConfig: []domain.NotificationConfigurationInfo{
				{ProfileManagementOperation: "install", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "enable", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "disable", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "delete", NotificationAddress: DefaultMockSMDPAddress},
			},
		},
	}

	s.catalog[MockMatchingIDWithCC] = &MockDownloadableProfile{
		MatchingID:       MockMatchingIDWithCC,
		CCRequired:       true,
		ConfirmationCode: MockConfirmationCode,
		Metadata: domain.ProfileMetadata{
			ICCID:               "89441000223344556602",
			ServiceProviderName: "Vodafone UK Mock",
			ProfileName:         "UK Protected eSIM",
			ProfileClass:        domain.ProfileClassOperational,
			ProfileOwner:        &domain.ProfileOwner{MCCMNC: "23415"},
			NotificationConfig: []domain.NotificationConfigurationInfo{
				{ProfileManagementOperation: "install", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "delete", NotificationAddress: DefaultMockSMDPAddress},
			},
		},
	}

	s.catalog[MockMatchingIDPPR] = &MockDownloadableProfile{
		MatchingID: MockMatchingIDPPR,
		Metadata: domain.ProfileMetadata{
			ICCID:               "89331000334455667703",
			ServiceProviderName: "Orange Enterprise",
			ProfileName:         "FR Corporate PPR Line",
			ProfileClass:        domain.ProfileClassOperational,
			PolicyRules: domain.ProfilePolicyRules{
				PPR1DisableDisallowed: true,
				PPR2DeleteDisallowed:  true,
			},
			ProfileOwner: &domain.ProfileOwner{MCCMNC: "20801"},
			NotificationConfig: []domain.NotificationConfigurationInfo{
				{ProfileManagementOperation: "install", NotificationAddress: DefaultMockSMDPAddress},
			},
		},
	}

	s.smdsByEID[MockInternalEID] = []domain.SMDSEvent{
		{
			EventID:             MockMatchingIDNormal,
			RSPServerAddress:    DefaultMockSMDPAddress,
			MatchingID:          MockMatchingIDNormal,
			ActivationCode:      MockACNormal,
			ServiceProviderName: "Singtel Mock",
			ProfileName:         "SG 5G Tourist 30GB",
		},
		{
			EventID:             MockMatchingIDWithCC,
			RSPServerAddress:    DefaultMockSMDPAddress,
			MatchingID:          MockMatchingIDWithCC,
			ActivationCode:      MockACWithCC,
			ServiceProviderName: "Vodafone UK Mock",
			ProfileName:         "UK Protected eSIM",
		},
		{
			EventID:             MockMatchingIDPPR,
			RSPServerAddress:    DefaultMockSMDPAddress,
			MatchingID:          MockMatchingIDPPR,
			ActivationCode:      MockACPPR,
			ServiceProviderName: "Orange Enterprise",
			ProfileName:         "FR Corporate PPR Line",
		},
	}
	s.smdsByEID[MockRemovableEID] = []domain.SMDSEvent{
		{
			EventID:             MockMatchingIDNormal,
			RSPServerAddress:    DefaultMockSMDPAddress,
			MatchingID:          MockMatchingIDNormal,
			ActivationCode:      MockACNormal,
			ServiceProviderName: "Singtel Mock",
			ProfileName:         "SG 5G Tourist 30GB",
		},
	}
}

// HTTPClient returns an *http.Client backed by s as an in-memory RoundTripper (no TCP sockets opened).
func (s *MockRSPServer) HTTPClient() *http.Client {
	return &http.Client{Transport: s}
}

// RoundTrip implements http.RoundTripper directly in memory.
func (s *MockRSPServer) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := &memResponseRecorder{
		header: make(http.Header),
		status: http.StatusOK,
	}
	s.ServeHTTP(rec, req)
	return &http.Response{
		StatusCode: rec.status,
		Status:     fmt.Sprintf("%d %s", rec.status, http.StatusText(rec.status)),
		Header:     rec.header,
		Body:       io.NopCloser(bytes.NewReader(rec.body.Bytes())),
		Request:    req,
	}, nil
}

type memResponseRecorder struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (r *memResponseRecorder) Header() http.Header         { return r.header }
func (r *memResponseRecorder) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *memResponseRecorder) WriteHeader(statusCode int)  { r.status = statusCode }

func writeES9Success(w http.ResponseWriter, payload map[string]any) {
	if payload == nil {
		payload = make(map[string]any)
	}
	payload["header"] = map[string]any{
		"functionExecutionStatus": map[string]any{
			"status": "Executed-Success",
		},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Admin-Protocol", sgp22.ES9AdminProtocolHeader)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeES9Failed(w http.ResponseWriter, subjectCode, reasonCode, msg string) {
	body := map[string]any{
		"header": map[string]any{
			"functionExecutionStatus": map[string]any{
				"status": "Failed",
				"statusCodeData": map[string]any{
					"subjectCode": subjectCode,
					"reasonCode":  reasonCode,
					"message":     msg,
				},
			},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Admin-Protocol", sgp22.ES9AdminProtocolHeader)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(body)
}

func isSMDSHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.HasPrefix(h, "smds.") ||
		strings.Contains(h, ".smds.") ||
		strings.Contains(h, ".ds.")
}

// ServeHTTP handles ES9+ and ES11 endpoints.
func (s *MockRSPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeES9Failed(w, "8.0.0", "2.1", "unreadable request body")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	switch r.URL.Path {
	case "/gsma/rsp2/asn1/initiateAuthentication":
		s.handleInitiateAuthLocked(w, r.URL.Host, rawBody)
	case "/gsma/rsp2/asn1/authenticateClient":
		s.handleAuthenticateClientLocked(w, rawBody)
	case "/gsma/rsp2/asn1/getBoundProfilePackage":
		s.handleGetBPPLocked(w, rawBody)
	case "/gsma/rsp2/asn1/handleNotification":
		s.handleNotificationLocked(w, rawBody)
	case "/gsma/rsp2/asn1/cancelSession":
		s.handleCancelSessionLocked(w, rawBody)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *MockRSPServer) handleInitiateAuthLocked(w http.ResponseWriter, host string, rawBody []byte) {
	var req struct {
		EuiccChallenge string `json:"euiccChallenge"`
		EuiccInfo1     string `json:"euiccInfo1"`
		SmdpAddress    string `json:"smdpAddress"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeES9Failed(w, "8.0.0", "2.1", "invalid JSON")
		return
	}
	chBytes, err1 := base64.StdEncoding.DecodeString(req.EuiccChallenge)
	info1Bytes, err2 := base64.StdEncoding.DecodeString(req.EuiccInfo1)
	if err1 != nil || err2 != nil || len(chBytes) == 0 || len(info1Bytes) == 0 {
		writeES9Failed(w, "8.0.0", "2.1", "invalid euiccChallenge or euiccInfo1")
		return
	}

	seq := s.txSeq.Add(1)
	txHex := fmt.Sprintf("A0B1%08X", seq)
	txBytes, _ := hex.DecodeString(txHex)

	targetHost := req.SmdpAddress
	if targetHost == "" {
		targetHost = host
	}
	s.transactions[txHex] = &mockSMDPTransaction{
		txID:   txHex,
		host:   targetHost,
		isSMDS: isSMDSHost(targetHost) || isSMDSHost(host),
	}

	pkid, _ := hex.DecodeString("81370f5125d0b1d408d4c3b232e6d25e795bebfb")
	serverSigned1 := sgp22.EncodeConstructed(sgp22.TagSequence,
		sgp22.EncodeTLV(0x80, txBytes),
		sgp22.EncodeTLV(0x81, chBytes),
		sgp22.EncodeTLV(0x83, []byte(targetHost)),
		sgp22.EncodeTLV(0x84, bytes.Repeat([]byte{0x55}, 16)),
	)
	sig1 := sgp22.EncodeTLV(sgp22.TagSignature, bytes.Repeat([]byte{0x11}, 64))
	cert := sgp22.EncodeConstructed(sgp22.TagSequence, sgp22.EncodeTLV(0x04, []byte("MOCK-SMDP-CERT")))

	writeES9Success(w, map[string]any{
		"transactionId":       txHex,
		"serverSigned1":       base64.StdEncoding.EncodeToString(serverSigned1),
		"serverSignature1":    base64.StdEncoding.EncodeToString(sig1),
		"euiccCiPKIdToBeUsed": base64.StdEncoding.EncodeToString(pkid),
		"serverCertificate":   base64.StdEncoding.EncodeToString(cert),
	})
}

func (s *MockRSPServer) resolveProfileLocked(matchingID string) (*MockDownloadableProfile, string, string, string) {
	mid := strings.TrimSpace(matchingID)
	if mid == "" {
		// Default profile lookup when matchingID empty on non-SMDS SM-DP+
		mid = MockMatchingIDNormal
	}
	upper := strings.ToUpper(mid)
	switch {
	case strings.Contains(upper, "USED") || strings.Contains(upper, "CONSUMED"):
		return nil, "8.2.6", "3.10", "matching ID has already been used"
	case strings.Contains(upper, "REFUSED"):
		return nil, "8.2.7", "3.8", "profile download refused by operator policy"
	case strings.Contains(upper, "EID-MISMATCH"):
		return nil, "8.1.1", "3.10", "eUICC EID does not match profile reservation"
	case strings.Contains(upper, "INVALID") || strings.Contains(upper, "BAD") || strings.Contains(upper, "UNKNOWN") || strings.Contains(upper, "ERR"):
		return nil, "8.2.6", "3.8", "unknown or invalid matching ID"
	}

	if existing, ok := s.catalog[mid]; ok {
		return existing, "", "", ""
	}

	// Deterministic synthetic profile generation for valid custom/E2E matching IDs (e.g. "MATCH-123" from SPEC_01)
	sum := sha256.Sum256([]byte(mid))
	var digits strings.Builder
	digits.WriteString("8988")
	for i := 0; i < 16; i++ {
		digits.WriteByte('0' + (sum[i] % 10))
	}
	iccid := digits.String()

	ccReq := strings.Contains(upper, "CC")
	var ppr domain.ProfilePolicyRules
	if strings.Contains(upper, "PPR") {
		ppr.PPR1DisableDisallowed = true
	}

	synth := &MockDownloadableProfile{
		MatchingID:       mid,
		CCRequired:       ccReq,
		ConfirmationCode: MockConfirmationCode,
		Metadata: domain.ProfileMetadata{
			ICCID:               iccid,
			ServiceProviderName: "Mock Carrier RSP",
			ProfileName:         "eSIM " + mid,
			ProfileClass:        domain.ProfileClassOperational,
			PolicyRules:         ppr,
			ProfileOwner:        &domain.ProfileOwner{MCCMNC: "00101"},
			NotificationConfig: []domain.NotificationConfigurationInfo{
				{ProfileManagementOperation: "install", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "enable", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "disable", NotificationAddress: DefaultMockSMDPAddress},
				{ProfileManagementOperation: "delete", NotificationAddress: DefaultMockSMDPAddress},
			},
		},
	}
	s.catalog[mid] = synth
	return synth, "", "", ""
}

func encodeStoreMetadataDER(m domain.ProfileMetadata) []byte {
	var fields [][]byte
	if tbcd, err := sgp22.EncodeICCIDTBCD(m.ICCID); err == nil {
		fields = append(fields, sgp22.EncodeTLV(sgp22.TagEIDOrICCID, tbcd))
	}
	fields = append(fields, sgp22.EncodeTLV(0x91, []byte(m.ServiceProviderName)))
	fields = append(fields, sgp22.EncodeTLV(0x92, []byte(m.ProfileName)))
	cls := uint64(2)
	if m.ProfileClass == domain.ProfileClassTest {
		cls = 0
	} else if m.ProfileClass == domain.ProfileClassProvisioning {
		cls = 1
	}
	fields = append(fields, sgp22.EncodeUint(0x95, cls))
	if len(m.NotificationConfig) > 0 {
		var ncs [][]byte
		for _, nc := range m.NotificationConfig {
			ncs = append(ncs, sgp22.EncodeConstructed(sgp22.TagSequence,
				sgp22.EncodeNotificationOp(0x80, nc.ProfileManagementOperation),
				sgp22.EncodeTLV(0x81, []byte(nc.NotificationAddress)),
			))
		}
		fields = append(fields, sgp22.EncodeConstructed(0xB6, ncs...))
	}
	if m.ProfileOwner != nil && m.ProfileOwner.MCCMNC != "" {
		fields = append(fields, sgp22.EncodeConstructed(0xB7, sgp22.EncodeTLV(0x80, []byte(m.ProfileOwner.MCCMNC))))
	}
	if m.PolicyRules.PPR1DisableDisallowed || m.PolicyRules.PPR2DeleteDisallowed || m.PolicyRules.PPR3DeleteOnDisable {
		fields = append(fields, sgp22.EncodePolicyRules(0x99, m.PolicyRules))
	}
	return sgp22.EncodeConstructed(sgp22.TagStoreMetadata, fields...)
}

func (s *MockRSPServer) handleAuthenticateClientLocked(w http.ResponseWriter, rawBody []byte) {
	var req struct {
		TransactionID              string `json:"transactionId"`
		AuthenticateServerResponse string `json:"authenticateServerResponse"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeES9Failed(w, "8.0.0", "2.1", "invalid JSON")
		return
	}
	tx, ok := s.transactions[strings.TrimSpace(req.TransactionID)]
	if !ok || tx.cancelled {
		writeES9Failed(w, "8.9", "4.2", "unknown or expired transactionId")
		return
	}

	authBytes, err := base64.StdEncoding.DecodeString(req.AuthenticateServerResponse)
	if err != nil {
		writeES9Failed(w, "8.0.0", "2.1", "invalid authenticateServerResponse")
		return
	}
	root, err := sgp22.DecodeSingle(authBytes, sgp22.TagAuthenticateServer)
	if err != nil {
		writeES9Failed(w, "8.0.0", "2.1", "invalid BF38 DER")
		return
	}
	if a0, ok := root.FindChild(0xA0); ok {
		if signed1, ok := a0.FindChild(sgp22.TagSequence); ok {
			if eidNode, ok := signed1.FindChild(sgp22.TagEIDOrICCID); ok {
				tx.eid = strings.ToUpper(hex.EncodeToString(eidNode.Value))
			}
			if midNode, ok := signed1.FindChild(0x84); ok {
				tx.matchingID = string(midNode.Value)
			}
		}
	}

	// ES11 SM-DS Discovery branch
	if tx.isSMDS {
		events := s.smdsByEID[tx.eid]
		if events == nil {
			events = []domain.SMDSEvent{}
		}
		writeES9Success(w, map[string]any{
			"transactionId": tx.txID,
			"eventEntries":  events,
		})
		return
	}

	prof, sc, rc, errMsg := s.resolveProfileLocked(tx.matchingID)
	if prof == nil {
		writeES9Failed(w, sc, rc, errMsg)
		return
	}
	tx.profile = prof

	txBytes, _ := hex.DecodeString(tx.txID)
	ccBool := byte(0x00)
	if prof.CCRequired {
		ccBool = 0xFF
	}
	smdpSigned2 := sgp22.EncodeConstructed(sgp22.TagSequence,
		sgp22.EncodeTLV(0x80, txBytes),
		sgp22.EncodeTLV(0x01, []byte{ccBool}),
		sgp22.EncodeTLV(sgp22.TagOtpk, bytes.Repeat([]byte{0x04}, 65)),
	)
	metaDER := encodeStoreMetadataDER(prof.Metadata)
	sig2 := sgp22.EncodeTLV(sgp22.TagSignature, bytes.Repeat([]byte{0x22}, 64))
	cert := sgp22.EncodeConstructed(sgp22.TagSequence, sgp22.EncodeTLV(0x04, []byte("MOCK-SMDP-PB-CERT")))

	writeES9Success(w, map[string]any{
		"transactionId":   tx.txID,
		"profileMetadata": base64.StdEncoding.EncodeToString(metaDER),
		"smdpSigned2":     base64.StdEncoding.EncodeToString(smdpSigned2),
		"smdpSignature2":  base64.StdEncoding.EncodeToString(sig2),
		"smdpCertificate": base64.StdEncoding.EncodeToString(cert),
	})
}

func (s *MockRSPServer) handleGetBPPLocked(w http.ResponseWriter, rawBody []byte) {
	var req struct {
		TransactionID           string `json:"transactionId"`
		PrepareDownloadResponse string `json:"prepareDownloadResponse"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeES9Failed(w, "8.0.0", "2.1", "invalid JSON")
		return
	}
	tx, ok := s.transactions[strings.TrimSpace(req.TransactionID)]
	if !ok || tx.cancelled || tx.profile == nil {
		writeES9Failed(w, "8.9", "4.2", "unknown or expired transactionId")
		return
	}

	prepBytes, err := base64.StdEncoding.DecodeString(req.PrepareDownloadResponse)
	if err != nil {
		writeES9Failed(w, "8.0.0", "2.1", "invalid prepareDownloadResponse")
		return
	}
	prepNode, err := sgp22.DecodeSingle(prepBytes, sgp22.TagPrepareDownload)
	if err != nil {
		writeES9Failed(w, "8.0.0", "2.1", "invalid BF21 DER")
		return
	}

	var gotHashCC []byte
	if a0, ok := prepNode.FindChild(0xA0); ok {
		if signed2, ok := a0.FindChild(sgp22.TagSequence); ok {
			if hc, ok := signed2.FindChild(sgp22.TagOctetString); ok {
				gotHashCC = hc.Value
			}
		}
	}

	// Enforce Confirmation Code verification when CCRequired OR when client supplied a hashCc!
	if tx.profile.CCRequired || len(gotHashCC) > 0 {
		if len(gotHashCC) == 0 {
			writeES9Failed(w, "8.2.5", "3.1", "confirmation code is required")
			return
		}
		validCC := tx.profile.ConfirmationCode
		if validCC == "" {
			validCC = MockConfirmationCode
		}
		want1, _ := sgp22.ComputeConfirmationCodeHash(validCC, tx.txID)
		wantAlt, _ := sgp22.ComputeConfirmationCodeHash("123456", tx.txID)
		if !bytes.Equal(gotHashCC, want1) && !bytes.Equal(gotHashCC, wantAlt) {
			tx.ccFailures++
			if tx.ccFailures >= 3 {
				delete(s.transactions, tx.txID)
				writeES9Failed(w, "8.2.5", "3.8", "confirmation code verification failed: maximum attempts exceeded")
				return
			}
			writeES9Failed(w, "8.2.5", "3.8", "confirmation code verification failed")
			return
		}
	}

	txBytes, _ := hex.DecodeString(tx.txID)
	metaDER := encodeStoreMetadataDER(tx.profile.Metadata)
	mid := len(metaDER) / 2
	if mid == 0 {
		mid = len(metaDER)
	}

	// Build realistic >600-byte BoundProfilePackage (BF36) exercising STORE DATA command chaining + BPP segmentation!
	bpp := sgp22.EncodeConstructed(sgp22.TagBoundProfilePackage,
		sgp22.EncodeConstructed(sgp22.TagInitSecureChannel,
			sgp22.EncodeTLV(0x80, txBytes),
			sgp22.EncodeTLV(sgp22.TagOtpk, bytes.Repeat([]byte{0x04}, 65)),
		),
		sgp22.EncodeConstructed(0xA0,
			sgp22.EncodeTLV(0x87, bytes.Repeat([]byte{0xC1}, 48)),
		),
		sgp22.EncodeConstructed(0xA1,
			sgp22.EncodeTLV(0x88, metaDER[:mid]),
			sgp22.EncodeTLV(0x88, metaDER[mid:]),
		),
		sgp22.EncodeConstructed(0xA2,
			sgp22.EncodeTLV(0x87, bytes.Repeat([]byte{0xD0}, 32)),
		),
		sgp22.EncodeConstructed(0xA3,
			sgp22.EncodeTLV(0x86, bytes.Repeat([]byte{0xE1}, 300)),
			sgp22.EncodeTLV(0x86, bytes.Repeat([]byte{0xE2}, 260)),
		),
	)

	delete(s.transactions, tx.txID)
	writeES9Success(w, map[string]any{
		"transactionId":       tx.txID,
		"boundProfilePackage": base64.StdEncoding.EncodeToString(bpp),
	})
}

func (s *MockRSPServer) handleNotificationLocked(w http.ResponseWriter, rawBody []byte) {
	var req struct {
		PendingNotification string `json:"pendingNotification"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeES9Failed(w, "8.0.0", "2.1", "invalid JSON")
		return
	}
	der, err := base64.StdEncoding.DecodeString(req.PendingNotification)
	if err != nil || len(der) == 0 {
		writeES9Failed(w, "8.0.0", "2.1", "invalid pendingNotification base64")
		return
	}
	s.HandledNotifications = append(s.HandledNotifications, der)
	w.Header().Set("X-Admin-Protocol", sgp22.ES9AdminProtocolHeader)
	w.WriteHeader(http.StatusNoContent)
}

func (s *MockRSPServer) handleCancelSessionLocked(w http.ResponseWriter, rawBody []byte) {
	var req struct {
		TransactionID         string `json:"transactionId"`
		CancelSessionResponse string `json:"cancelSessionResponse"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeES9Failed(w, "8.0.0", "2.1", "invalid JSON")
		return
	}
	txID := strings.TrimSpace(req.TransactionID)
	if tx, ok := s.transactions[txID]; ok {
		tx.cancelled = true
		delete(s.transactions, txID)
	}
	s.CancelledSessions = append(s.CancelledSessions, txID)
	w.Header().Set("X-Admin-Protocol", sgp22.ES9AdminProtocolHeader)
	w.WriteHeader(http.StatusNoContent)
}
