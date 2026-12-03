package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"esim-manager/internal/config"
	"esim-manager/internal/domain"
)

func (s *Server) ensureEuicc() error {
	if s.euicc == nil {
		return domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "eUICC service is unavailable")
	}
	return nil
}

func (s *Server) handleEuiccListChannels(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channels, err := s.euicc.ListChannels(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	if channels == nil {
		channels = []domain.EuiccChannel{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"channels": channels,
		"items":    channels,
	})
}

func (s *Server) handleEuiccCompatibility(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	reports, err := s.euicc.CompatibilityCheck(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	if reports == nil {
		reports = []domain.CompatibilityReport{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"reports": reports,
		"items":   reports,
	})
}

func (s *Server) handleEuiccChipInfo(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	info, err := s.euicc.GetChipInfo(r.Context(), channelID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleEuiccSetDefaultDP(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	var req struct {
		SMDPAddress *string `json:"smdpAddress"`
	}
	if err := decodeJSONObject(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	smdp := ""
	if req.SMDPAddress != nil {
		smdp = strings.TrimSpace(*req.SMDPAddress)
	}
	if smdp == "" {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "smdpAddress is required"))
		return
	}
	if err := s.euicc.SetDefaultDPAddress(r.Context(), channelID, smdp); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"channelId":        channelID,
		"smdpAddress":      smdp,
		"defaultDpAddress": smdp,
	})
}

func (s *Server) handleEuiccListProfiles(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	unfilteredPtr, err := parseQueryOptionalBool(r, "unfiltered")
	if err != nil {
		writeError(w, err)
		return
	}
	unfiltered := unfilteredPtr != nil && *unfilteredPtr
	profiles, err := s.euicc.ListProfiles(r.Context(), channelID, unfiltered)
	if err != nil {
		writeError(w, err)
		return
	}
	if profiles == nil {
		profiles = []domain.ProfileInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profiles": profiles,
		"items":    profiles,
	})
}

type activationCodeResponse struct {
	*domain.ActivationCode
	ConfCodeRequired bool `json:"confCodeRequired"`
}

func (s *Server) handleEuiccParseActivationCode(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	var req struct {
		Raw *string `json:"raw"`
	}
	if err := decodeJSONObject(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	raw := ""
	if req.Raw != nil {
		raw = *req.Raw
	}
	ac, err := s.euicc.ParseActivationCode(raw)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, activationCodeResponse{
		ActivationCode:   ac,
		ConfCodeRequired: ac.ConfirmationCodeRequired,
	})
}

func (s *Server) handleEuiccInitiateDownload(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	var payload struct {
		ActivationCode           *string `json:"activationCode"`
		SMDPAddress              *string `json:"smdpAddress"`
		MatchingID               *string `json:"matchingId"`
		OID                      *string `json:"oid"`
		IMEI                     *string `json:"imei"`
		ConfirmationCodeRequired *bool   `json:"confirmationCodeRequired"`
	}
	if err := decodeJSONObject(r, &payload, false); err != nil {
		writeError(w, err)
		return
	}

	var req domain.DownloadStartRequest
	if payload.ActivationCode != nil {
		req.ActivationCode = strings.TrimSpace(*payload.ActivationCode)
	}
	if payload.SMDPAddress != nil {
		req.SMDPAddress = strings.TrimSpace(*payload.SMDPAddress)
	}
	if payload.MatchingID != nil {
		req.MatchingID = strings.TrimSpace(*payload.MatchingID)
	}
	if payload.OID != nil {
		req.OID = strings.TrimSpace(*payload.OID)
	}
	if payload.IMEI != nil {
		req.IMEI = strings.TrimSpace(*payload.IMEI)
	}
	if payload.ConfirmationCodeRequired != nil {
		req.ConfirmationCodeRequired = *payload.ConfirmationCodeRequired
	}

	if req.ActivationCode == "" && req.SMDPAddress == "" {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			"activationCode or smdpAddress is required"))
		return
	}

	sess, err := s.euicc.InitiateDownload(r.Context(), channelID, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleEuiccConfirmDownload(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	sessionID := strings.TrimSpace(r.PathValue("sessionId"))
	var payload struct {
		Confirm          *bool   `json:"confirm"`
		ConfirmationCode *string `json:"confirmationCode"`
	}
	if err := decodeJSONObject(r, &payload, false); err != nil {
		writeError(w, err)
		return
	}

	var req domain.DownloadConfirmRequest
	if payload.Confirm != nil {
		req.Confirm = *payload.Confirm
	}
	if payload.ConfirmationCode != nil {
		req.ConfirmationCode = *payload.ConfirmationCode
	}

	res, err := s.euicc.ConfirmDownload(r.Context(), sessionID, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleEuiccCancelDownload(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	sessionID := strings.TrimSpace(r.PathValue("sessionId"))
	var payload struct {
		Reason *int `json:"reason"`
	}
	if err := decodeJSONObject(r, &payload, true); err != nil {
		writeError(w, err)
		return
	}
	reason := domain.CancelReasonEndUserRejection
	if payload.Reason != nil {
		reason = *payload.Reason
	}
	if err := s.euicc.CancelDownload(r.Context(), sessionID, reason); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"sessionId": sessionID,
		"status":    "cancelled",
		"reason":    reason,
	})
}

func (s *Server) handleEuiccDiscoverSMDS(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	var payload struct {
		SMDSAddress *string `json:"smdsAddress"`
	}
	if err := decodeJSONObject(r, &payload, true); err != nil {
		writeError(w, err)
		return
	}
	smds := ""
	if payload.SMDSAddress != nil {
		smds = strings.TrimSpace(*payload.SMDSAddress)
	}
	events, err := s.euicc.DiscoverSMDS(r.Context(), channelID, smds)
	if err != nil {
		writeError(w, err)
		return
	}
	if events == nil {
		events = []domain.SMDSEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"smdsAddress": smds,
		"events":      events,
		"items":       events,
	})
}

func (s *Server) handleEuiccEnableProfile(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	iccid := strings.TrimSpace(r.PathValue("iccid"))
	var payload struct {
		ISDPAID     *string `json:"isdpAid"`
		RefreshFlag *bool   `json:"refreshFlag"`
		PortID      *int    `json:"portId"`
	}
	if err := decodeJSONObject(r, &payload, true); err != nil {
		writeError(w, err)
		return
	}
	refreshFlag := true
	if payload.RefreshFlag != nil {
		refreshFlag = *payload.RefreshFlag
	}
	target := domain.ProfileTarget{
		ICCID:       iccid,
		RefreshFlag: refreshFlag,
		PortID:      payload.PortID,
	}
	if payload.ISDPAID != nil {
		target.ISDPAID = strings.TrimSpace(*payload.ISDPAID)
	}
	if err := s.euicc.EnableProfile(r.Context(), channelID, target); err != nil {
		writeError(w, err)
		return
	}
	portVal := 0
	if payload.PortID != nil {
		portVal = *payload.PortID
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"channelId":    channelID,
		"iccid":        iccid,
		"profileState": domain.ProfileStateEnabled,
		"port":         portVal,
	})
}

func (s *Server) handleEuiccDisableProfile(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	iccid := strings.TrimSpace(r.PathValue("iccid"))
	var payload struct {
		ISDPAID     *string `json:"isdpAid"`
		RefreshFlag *bool   `json:"refreshFlag"`
		PortID      *int    `json:"portId"`
		Force       *bool   `json:"force"`
	}
	if err := decodeJSONObject(r, &payload, true); err != nil {
		writeError(w, err)
		return
	}
	refreshFlag := true
	if payload.RefreshFlag != nil {
		refreshFlag = *payload.RefreshFlag
	}
	force := false
	if payload.Force != nil {
		force = *payload.Force
	}
	target := domain.ProfileTarget{
		ICCID:       iccid,
		RefreshFlag: refreshFlag,
		PortID:      payload.PortID,
		Force:       force,
	}
	if payload.ISDPAID != nil {
		target.ISDPAID = strings.TrimSpace(*payload.ISDPAID)
	}
	if err := s.euicc.DisableProfile(r.Context(), channelID, target); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"channelId":    channelID,
		"iccid":        iccid,
		"profileState": domain.ProfileStateDisabled,
	})
}

func (s *Server) handleEuiccDeleteProfile(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	iccid := strings.TrimSpace(r.PathValue("iccid"))
	if err := s.euicc.DeleteProfile(r.Context(), channelID, iccid); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": true,
		"iccid":   iccid,
	})
}

func (s *Server) handleEuiccSetNickname(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	iccid := strings.TrimSpace(r.PathValue("iccid"))
	var payload struct {
		Nickname *string `json:"nickname"`
	}
	if err := decodeJSONObject(r, &payload, false); err != nil {
		writeError(w, err)
		return
	}
	nickname := ""
	if payload.Nickname != nil {
		nickname = *payload.Nickname
	}
	if len([]byte(nickname)) > 64 {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			"nickname exceeds SGP.22 limit of 64 UTF-8 bytes"))
		return
	}
	if err := s.euicc.SetNickname(r.Context(), channelID, iccid, nickname); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"iccid":    iccid,
		"nickname": nickname,
	})
}

func (s *Server) handleEuiccListNotifications(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	opFilter := strings.TrimSpace(r.URL.Query().Get("op"))
	notifs, err := s.euicc.ListNotifications(r.Context(), channelID, opFilter)
	if err != nil {
		writeError(w, err)
		return
	}
	if notifs == nil {
		notifs = []domain.NotificationMeta{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"notifications": notifs,
		"items":         notifs,
	})
}

func (s *Server) handleEuiccProcessNotification(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	seq, err := parsePathUint64(r, "seq")
	if err != nil {
		writeError(w, err)
		return
	}
	var payload struct {
		RemoveAfter *bool `json:"removeAfter"`
	}
	if err := decodeJSONObject(r, &payload, true); err != nil {
		writeError(w, err)
		return
	}
	removeAfter := true
	if payload.RemoveAfter != nil {
		removeAfter = *payload.RemoveAfter
	}
	if err := s.euicc.ProcessNotification(r.Context(), channelID, seq, removeAfter); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"seqNumber": seq,
		"processed": true,
		"removed":   removeAfter,
	})
}

type batchNotificationResponse struct {
	*domain.BatchNotificationResult
	Processed int `json:"processed"`
}

func (s *Server) handleEuiccProcessAllNotifications(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	var payload struct {
		RemoveAfter *bool `json:"removeAfter"`
	}
	if err := decodeJSONObject(r, &payload, true); err != nil {
		writeError(w, err)
		return
	}
	removeAfter := true
	if payload.RemoveAfter != nil {
		removeAfter = *payload.RemoveAfter
	}
	res, err := s.euicc.ProcessAllNotifications(r.Context(), channelID, removeAfter)
	if err != nil {
		writeError(w, err)
		return
	}
	if res == nil {
		res = &domain.BatchNotificationResult{Results: []domain.NotificationProcessItem{}}
	} else if res.Results == nil {
		res.Results = []domain.NotificationProcessItem{}
	}
	writeJSON(w, http.StatusOK, batchNotificationResponse{
		BatchNotificationResult: res,
		Processed:               res.Succeeded,
	})
}

func (s *Server) handleEuiccDeleteNotification(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	seq, err := parsePathUint64(r, "seq")
	if err != nil {
		writeError(w, err)
		return
	}
	if err := s.euicc.RemoveNotification(r.Context(), channelID, seq); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"deleted":   true,
		"seqNumber": seq,
	})
}

func (s *Server) handleEuiccMemoryReset(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	var payload struct {
		ResetOptions     json.RawMessage `json:"resetOptions"`
		ConfirmEIDSuffix *string         `json:"confirmEidSuffix"`
	}
	if err := decodeJSONObject(r, &payload, false); err != nil {
		writeError(w, err)
		return
	}

	opts, err := parseMemoryResetOptions(payload.ResetOptions)
	if err != nil {
		writeError(w, err)
		return
	}
	suffix := ""
	if payload.ConfirmEIDSuffix != nil {
		suffix = strings.TrimSpace(*payload.ConfirmEIDSuffix)
	}

	req := domain.MemoryResetRequest{
		ResetOptions:     opts,
		ConfirmEIDSuffix: suffix,
	}
	if err := s.euicc.MemoryReset(r.Context(), channelID, req); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"reset":     true,
		"channelId": channelID,
	})
}

func parseMemoryResetOptions(raw json.RawMessage) (domain.MemoryResetOptions, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return domain.MemoryResetOptions{DeleteOperationalProfiles: true}, nil
	}
	if trimmed[0] == '{' {
		var obj struct {
			DeleteOperationalProfiles     *bool `json:"deleteOperationalProfiles"`
			DeleteFieldLoadedTestProfiles *bool `json:"deleteFieldLoadedTestProfiles"`
			ResetDefaultSMDPAddress       *bool `json:"resetDefaultSmdpAddress"`
			ResetDefaultSMDPAddressAlt    *bool `json:"resetDefaultSMDPAddress"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return domain.MemoryResetOptions{}, domain.WrapError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid resetOptions object", err)
		}
		var out domain.MemoryResetOptions
		if obj.DeleteOperationalProfiles != nil {
			out.DeleteOperationalProfiles = *obj.DeleteOperationalProfiles
		}
		if obj.DeleteFieldLoadedTestProfiles != nil {
			out.DeleteFieldLoadedTestProfiles = *obj.DeleteFieldLoadedTestProfiles
		}
		if obj.ResetDefaultSMDPAddress != nil {
			out.ResetDefaultSMDPAddress = *obj.ResetDefaultSMDPAddress
		} else if obj.ResetDefaultSMDPAddressAlt != nil {
			out.ResetDefaultSMDPAddress = *obj.ResetDefaultSMDPAddressAlt
		}
		return out, nil
	}
	// Support integer bitmask (1=operational, 2=test, 4=resetDefaultSmdp)
	if (trimmed[0] >= '0' && trimmed[0] <= '9') || trimmed[0] == '-' {
		var mask int
		if err := json.Unmarshal(trimmed, &mask); err != nil || mask < 0 {
			return domain.MemoryResetOptions{}, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid resetOptions bitmask")
		}
		return domain.MemoryResetOptions{
			DeleteOperationalProfiles:     (mask & 1) != 0,
			DeleteFieldLoadedTestProfiles: (mask & 2) != 0,
			ResetDefaultSMDPAddress:       (mask & 4) != 0,
		}, nil
	}
	return domain.MemoryResetOptions{}, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "resetOptions must be an object or integer bitmask")
}

func (s *Server) handleEuiccAPDULog(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	limit, err := parseQueryInt(r, "limit", 200, 0, 5000)
	if err != nil {
		writeError(w, err)
		return
	}
	entries, err := s.euicc.GetAPDULog(r.Context(), channelID, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	if entries == nil {
		entries = []domain.APDUTraceEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"channelId": channelID,
		"entries":   entries,
		"items":     entries,
	})
}

func (s *Server) handleEuiccDiagnosticsExport(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	channelID := strings.TrimSpace(r.PathValue("channelId"))
	bundle, err := s.euicc.ExportDiagnostics(r.Context(), channelID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleEuiccGetISDRAIDs(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	aids, err := s.euicc.GetCustomISDRs(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	if aids == nil {
		aids = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"aids": aids})
}

func (s *Server) handleEuiccSetISDRAIDs(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureEuicc(); err != nil {
		writeError(w, err)
		return
	}
	aids, err := decodeISDRAIDsPayload(r)
	if err != nil {
		writeError(w, err)
		return
	}
	norm, err := normalizeAndValidateISDRAIDs(aids)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(norm) == 0 {
		writeError(w, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "aids list cannot be empty"))
		return
	}
	if err := s.euicc.SetCustomISDRs(r.Context(), norm); err != nil {
		writeError(w, err)
		return
	}

	s.cfgMu.Lock()
	s.cfg.CustomISDRs = append([]string(nil), norm...)
	if s.cfgPath != "" {
		_ = config.SaveConfig(s.cfgPath, &s.cfg)
	}
	s.cfgMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"aids": norm})
}

func decodeISDRAIDsPayload(r *http.Request) ([]string, error) {
	if r.Body == nil {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "request body is required")
	}
	defer r.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes+1))
	if err != nil || len(raw) > maxJSONBodyBytes {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid request body")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "request body cannot be empty")
	}

	switch trimmed[0] {
	case '{':
		var wrapper struct {
			AIDs *[]string `json:"aids"`
		}
		if err := json.Unmarshal(trimmed, &wrapper); err != nil || wrapper.AIDs == nil {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "expected {\"aids\": [...]} JSON payload")
		}
		return *wrapper.AIDs, nil
	case '[':
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid aids JSON array")
		}
		return list, nil
	default:
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "expected JSON object or array")
	}
}
