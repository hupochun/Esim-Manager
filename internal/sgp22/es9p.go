package sgp22

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"esim-manager/internal/android"
	"esim-manager/internal/domain"
)

const (
	ES9AdminProtocolHeader = "gsma/rsp/v2.2.0"
	ES9UserAgent           = "gsma-rsp-lpad"
	maxES9ResponseBytes    = 16 * 1024 * 1024 // 16 MiB cap for large BoundProfilePackages
)

// ES9Client speaks GSMA SGP.22 ES9+ (SM-DP+) and ES11 (SM-DS) over HTTPS.
type ES9Client struct {
	HTTPClient       *http.Client
	AllowInsecureURL bool // Only true when explicitly testing against local http:// endpoints
}

// NewDefaultES9Client constructs an ES9Client wired with Android DNS resolution and Android/GSMA trust CAs.
func NewDefaultES9Client(cmd android.CmdExec, certOpts *android.TrustPoolOptions) (*ES9Client, error) {
	resolver := android.NewAndroidResolver(cmd)
	var opts android.TrustPoolOptions
	if certOpts != nil {
		opts = *certOpts
	} else {
		opts = android.DefaultTrustPoolOptions()
	}
	hc, err := android.NewHTTPClient(resolver, opts, 45*time.Second)
	if err != nil {
		return nil, err
	}
	return &ES9Client{HTTPClient: hc}, nil
}

// NewES9ClientWithHTTP wraps a custom *http.Client (e.g. Mock SM-DP+/SM-DS in-memory RoundTripper).
func NewES9ClientWithHTTP(hc *http.Client) *ES9Client {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &ES9Client{HTTPClient: hc}
}

func (c *ES9Client) buildEndpointURL(serverAddr, path string) (string, error) {
	addr := strings.TrimSpace(serverAddr)
	if addr == "" {
		return "", domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "RSP server address is empty")
	}
	lower := strings.ToLower(addr)
	if strings.HasPrefix(lower, "https://") {
		addr = strings.TrimRight(addr, "/")
		return addr + path, nil
	}
	if strings.HasPrefix(lower, "http://") {
		if !c.AllowInsecureURL {
			return "", domain.NewError(domain.ErrPolicyViolation, domain.CodePolicyViolation, "insecure http:// SM-DP+ URL disallowed")
		}
		addr = strings.TrimRight(addr, "/")
		return addr + path, nil
	}
	if err := validateRSPHostname(addr); err != nil {
		return "", err
	}
	return "https://" + addr + path, nil
}

type es9StatusHeader struct {
	FunctionExecutionStatus struct {
		Status         string `json:"status"`
		StatusCodeData struct {
			SubjectCode       string `json:"subjectCode"`
			ReasonCode        string `json:"reasonCode"`
			SubjectIdentifier string `json:"subjectIdentifier"`
			Message           string `json:"message"`
		} `json:"statusCodeData"`
	} `json:"functionExecutionStatus"`
}

type es9Envelope struct {
	Header es9StatusHeader `json:"header"`
}

// DescribeSMDPError returns an actionable human-readable explanation for standard SGP.22 subjectCode/reasonCode pairs.
func DescribeSMDPError(subjectCode, reasonCode, serverMsg string) string {
	sc := strings.TrimSpace(subjectCode)
	rc := strings.TrimSpace(reasonCode)
	var base string
	switch {
	case sc == "8.1.1":
		base = "eUICC EID missing, unknown, or mismatched with target profile"
	case sc == "8.2.1":
		base = "profile unavailable or in an invalid state on SM-DP+"
	case sc == "8.2.5" && rc == "3.1":
		base = "confirmation code is required by SM-DP+"
	case sc == "8.2.5":
		base = "confirmation code incorrect or maximum attempts exceeded"
	case sc == "8.2.6" && rc == "3.10":
		base = "activation code matching ID has already been used/consumed"
	case sc == "8.2.6":
		base = "activation code matching ID is invalid, unknown, or refused"
	case sc == "8.2.7":
		base = "profile download refused by carrier policy or eligibility check"
	case sc == "8.8.1" || sc == "8.8.2":
		base = "eUICC Certificate Issuer (CI PKID) not trusted by SM-DP+"
	case sc == "8.9":
		base = "RSP download transaction ID is unknown or expired"
	default:
		base = "SM-DP+ RSP operation failed"
	}
	if strings.TrimSpace(serverMsg) != "" {
		return fmt.Sprintf("%s: %s", base, strings.TrimSpace(serverMsg))
	}
	return base
}

func (c *ES9Client) postJSON(ctx context.Context, serverAddr, endpointPath string, reqBody any, out any) error {
	fullURL, err := c.buildEndpointURL(serverAddr, endpointPath)
	if err != nil {
		return err
	}
	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return domain.WrapError(domain.ErrInternal, domain.CodeInternal, "marshal ES9+ JSON request", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(rawReq))
	if err != nil {
		return domain.WrapError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "create ES9+ HTTP request", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Admin-Protocol", ES9AdminProtocolHeader)
	req.Header.Set("User-Agent", ES9UserAgent)

	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return domain.WrapError(domain.ErrSMDP, domain.CodeSMDP,
			fmt.Sprintf("ES9+ request to %s failed", serverAddr), err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxES9ResponseBytes))
	if err != nil {
		return domain.WrapError(domain.ErrSMDP, domain.CodeSMDP, "read ES9+ response body", err)
	}

	// HTTP 204 No Content is authoritative success on handleNotification / cancelSession.
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}

	if len(bytes.TrimSpace(respBytes)) > 0 {
		var env es9Envelope
		if jErr := json.Unmarshal(respBytes, &env); jErr == nil {
			st := strings.ToLower(strings.TrimSpace(env.Header.FunctionExecutionStatus.Status))
			if st == "failed" {
				scd := env.Header.FunctionExecutionStatus.StatusCodeData
				msg := DescribeSMDPError(scd.SubjectCode, scd.ReasonCode, scd.Message)
				return domain.NewSMDPError(scd.SubjectCode, scd.ReasonCode, msg)
			}
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.NewSMDPError("8.0.0", fmt.Sprintf("HTTP_%d", resp.StatusCode),
			fmt.Sprintf("SM-DP+ %s returned HTTP %d", serverAddr, resp.StatusCode))
	}

	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return domain.WrapError(domain.ErrSMDP, domain.CodeSMDP, "decode ES9+ JSON response", err)
		}
	}
	return nil
}

// InitiateAuthResult holds decoded ASN.1 payloads returned by ES9+ InitiateAuthentication.
type InitiateAuthResult struct {
	TransactionID       string
	ServerSigned1       []byte
	ServerSignature1    []byte
	EuiccCiPKIdToBeUsed []byte
	ServerCertificate   []byte
}

// InitiateAuthentication calls ES9+ POST /gsma/rsp2/asn1/initiateAuthentication.
func (c *ES9Client) InitiateAuthentication(ctx context.Context, smdpAddr string, euiccChallenge, euiccInfo1DER []byte) (*InitiateAuthResult, error) {
	cleanHost := stripURLScheme(smdpAddr)
	req := map[string]string{
		"euiccChallenge": base64.StdEncoding.EncodeToString(euiccChallenge),
		"euiccInfo1":     base64.StdEncoding.EncodeToString(euiccInfo1DER),
		"smdpAddress":    cleanHost,
	}
	var resp struct {
		TransactionID       string `json:"transactionId"`
		ServerSigned1       string `json:"serverSigned1"`
		ServerSignature1    string `json:"serverSignature1"`
		EuiccCiPKIdToBeUsed string `json:"euiccCiPKIdToBeUsed"`
		ServerCertificate   string `json:"serverCertificate"`
	}
	if err := c.postJSON(ctx, smdpAddr, "/gsma/rsp2/asn1/initiateAuthentication", req, &resp); err != nil {
		return nil, err
	}
	sSigned, err1 := base64.StdEncoding.DecodeString(resp.ServerSigned1)
	sSig, err2 := base64.StdEncoding.DecodeString(resp.ServerSignature1)
	pkid, err3 := base64.StdEncoding.DecodeString(resp.EuiccCiPKIdToBeUsed)
	sCert, err4 := base64.StdEncoding.DecodeString(resp.ServerCertificate)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || strings.TrimSpace(resp.TransactionID) == "" {
		return nil, domain.NewSMDPError("8.0.0", "2.1", "malformed base64 fields in InitiateAuthentication response")
	}
	return &InitiateAuthResult{
		TransactionID:       strings.TrimSpace(resp.TransactionID),
		ServerSigned1:       sSigned,
		ServerSignature1:    sSig,
		EuiccCiPKIdToBeUsed: pkid,
		ServerCertificate:   sCert,
	}, nil
}

// AuthenticateClientResult holds decoded payloads from ES9+ AuthenticateClient (and ES11 SM-DS event entries if SM-DS).
type AuthenticateClientResult struct {
	TransactionID   string
	ProfileMetadata *domain.ProfileMetadata
	SmdpSigned2     []byte
	SmdpSignature2  []byte
	SmdpCertificate []byte
	CCRequired      bool
	SMDSEvents      []domain.SMDSEvent
}

// AuthenticateClient calls ES9+ POST /gsma/rsp2/asn1/authenticateClient.
func (c *ES9Client) AuthenticateClient(ctx context.Context, smdpAddr, transactionID string, authServerRespDER []byte) (*AuthenticateClientResult, error) {
	req := map[string]string{
		"transactionId":              transactionID,
		"authenticateServerResponse": base64.StdEncoding.EncodeToString(authServerRespDER),
	}
	var resp struct {
		TransactionID   string             `json:"transactionId"`
		ProfileMetadata string             `json:"profileMetadata"`
		SmdpSigned2     string             `json:"smdpSigned2"`
		SmdpSignature2  string             `json:"smdpSignature2"`
		SmdpCertificate string             `json:"smdpCertificate"`
		EventEntries    []domain.SMDSEvent `json:"eventEntries,omitempty"`
	}
	if err := c.postJSON(ctx, smdpAddr, "/gsma/rsp2/asn1/authenticateClient", req, &resp); err != nil {
		return nil, err
	}

	out := &AuthenticateClientResult{
		TransactionID: firstNonEmptyStr(resp.TransactionID, transactionID),
		SMDSEvents:    resp.EventEntries,
	}
	if resp.ProfileMetadata != "" {
		rawMeta, err := base64.StdEncoding.DecodeString(resp.ProfileMetadata)
		if err != nil {
			return nil, domain.NewSMDPError("8.0.0", "2.1", "invalid base64 profileMetadata from SM-DP+")
		}
		meta, err := ParseStoreMetadataRequest(rawMeta)
		if err != nil {
			return nil, err
		}
		out.ProfileMetadata = meta
	}
	if resp.SmdpSigned2 != "" {
		b, err := base64.StdEncoding.DecodeString(resp.SmdpSigned2)
		if err != nil {
			return nil, domain.NewSMDPError("8.0.0", "2.1", "invalid base64 smdpSigned2")
		}
		out.SmdpSigned2 = b
		out.CCRequired = ParseSmdpSigned2CCFlag(b)
	}
	if resp.SmdpSignature2 != "" {
		b, err := base64.StdEncoding.DecodeString(resp.SmdpSignature2)
		if err != nil {
			return nil, domain.NewSMDPError("8.0.0", "2.1", "invalid base64 smdpSignature2")
		}
		out.SmdpSignature2 = b
	}
	if resp.SmdpCertificate != "" {
		b, err := base64.StdEncoding.DecodeString(resp.SmdpCertificate)
		if err != nil {
			return nil, domain.NewSMDPError("8.0.0", "2.1", "invalid base64 smdpCertificate")
		}
		out.SmdpCertificate = b
	}
	return out, nil
}

// GetBoundProfilePackage calls ES9+ POST /gsma/rsp2/asn1/getBoundProfilePackage.
func (c *ES9Client) GetBoundProfilePackage(ctx context.Context, smdpAddr, transactionID string, prepareDownloadRespDER []byte) ([]byte, error) {
	req := map[string]string{
		"transactionId":           transactionID,
		"prepareDownloadResponse": base64.StdEncoding.EncodeToString(prepareDownloadRespDER),
	}
	var resp struct {
		TransactionID       string `json:"transactionId"`
		BoundProfilePackage string `json:"boundProfilePackage"`
	}
	if err := c.postJSON(ctx, smdpAddr, "/gsma/rsp2/asn1/getBoundProfilePackage", req, &resp); err != nil {
		return nil, err
	}
	bpp, err := base64.StdEncoding.DecodeString(resp.BoundProfilePackage)
	if err != nil || len(bpp) == 0 {
		return nil, domain.NewSMDPError("8.0.0", "2.1", "missing or invalid base64 boundProfilePackage")
	}
	return bpp, nil
}

// HandleNotification calls ES9+ POST /gsma/rsp2/asn1/handleNotification.
func (c *ES9Client) HandleNotification(ctx context.Context, notificationAddress string, pendingNotificationDER []byte) error {
	req := map[string]string{
		"pendingNotification": base64.StdEncoding.EncodeToString(pendingNotificationDER),
	}
	return c.postJSON(ctx, notificationAddress, "/gsma/rsp2/asn1/handleNotification", req, nil)
}

// CancelSession calls ES9+ POST /gsma/rsp2/asn1/cancelSession.
func (c *ES9Client) CancelSession(ctx context.Context, smdpAddr, transactionID string, cancelSessionRespDER []byte) error {
	req := map[string]string{
		"transactionId":         transactionID,
		"cancelSessionResponse": base64.StdEncoding.EncodeToString(cancelSessionRespDER),
	}
	return c.postJSON(ctx, smdpAddr, "/gsma/rsp2/asn1/cancelSession", req, nil)
}

func stripURLScheme(addr string) string {
	s := strings.TrimSpace(addr)
	for _, pfx := range []string{"https://", "http://", "HTTPS://", "HTTP://"} {
		if strings.HasPrefix(s, pfx) {
			s = s[len(pfx):]
			break
		}
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	return s
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}
