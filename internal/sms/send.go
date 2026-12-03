package sms

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"esim-manager/internal/domain"
)

var cmsErrorRegex = regexp.MustCompile(`\+CMS ERROR:\s*(\d+)`)

const (
	transportCmdISms     = "cmd-isms"
	transportServiceISms = "service-isms"
	transportAT          = "at"
)

func smsStatusFromType(smsType int) string {
	switch smsType {
	case domain.SMSTypeSent:
		return "sent"
	case domain.SMSTypeFailed:
		return "failed"
	case domain.SMSTypeOutbox, domain.SMSTypeQueued:
		return "queued"
	default:
		return "queued"
	}
}

func isOutboundSMSType(smsType int) bool {
	return smsType == domain.SMSTypeSent ||
		smsType == domain.SMSTypeOutbox ||
		smsType == domain.SMSTypeFailed ||
		smsType == domain.SMSTypeQueued
}

// SendSMS validates the recipient and body, splits multipart messages when needed,
// dispatches via Android `cmd isms` / `service call isms` + AT `+CMGS` fallback,
// persists sent records for synchronous AT dispatch (or reads Android ISms's own
// persisted/async queued status without creating duplicate rows), and emits TopicSmsStatus events.
func (s *Service) SendSMS(ctx context.Context, req domain.SendSMSRequest) (*domain.SMSMessage, error) {
	to, err := ValidateDestination(req.To)
	if err != nil {
		return nil, err
	}
	if req.Body == "" {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "sms body is required")
	}
	if strings.ContainsRune(req.Body, '\x00') {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "sms body must not contain NUL bytes")
	}

	subID, err := s.resolveSubID(ctx, req.SubID)
	if err != nil {
		return nil, err
	}

	parts := SplitMultipart(req.Body)
	if len(parts) == 0 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "sms body produced zero segments")
	}

	maxIDBefore, existingThreadID := s.outboundPreSendSnapshot(ctx, to)
	nowMs := s.now().UnixMilli()

	s.emitStatus(domain.SMSStatusEvent{
		ThreadID: existingThreadID,
		SubID:    subID,
		Status:   "sending",
	})

	transport, errCode, dispatchErr := s.dispatchMultipart(ctx, subID, to, req.Body, parts, req.RequestDeliveryReport)
	if dispatchErr != nil {
		failedMsg, _ := s.persistMessageRecord(
			ctx,
			to,
			req.Body,
			subID,
			domain.SMSTypeFailed,
			domain.SMSStatusFailed,
			errCode,
			nowMs,
		)
		var failedID, failedTID int64
		if failedMsg != nil {
			failedID = failedMsg.ID
			failedTID = failedMsg.ThreadID
			if failedID > 0 {
				s.recordOutboundState(failedID, domain.SMSTypeFailed)
			}
		}
		s.emitStatus(domain.SMSStatusEvent{
			MessageID: failedID,
			ThreadID:  failedTID,
			SubID:     subID,
			Status:    "failed",
			ErrorCode: errCode,
			Message:   dispatchErr.Error(),
		})
		return nil, domain.WrapError(
			domain.ErrUnavailable,
			domain.CodeUnavailable,
			"failed to send SMS",
			dispatchErr,
		)
	}

	sentStatus := domain.SMSStatusNone
	if req.RequestDeliveryReport {
		sentStatus = domain.SMSStatusPending
	}

	// Synchronous modem AT+CMGS bypasses Android's ISms provider, so persist SMSTypeSent immediately.
	if transport == transportAT {
		persisted, persistErr := s.persistMessageRecord(
			ctx,
			to,
			req.Body,
			subID,
			domain.SMSTypeSent,
			sentStatus,
			0,
			nowMs,
		)
		if persistErr != nil || persisted == nil {
			persisted = &domain.SMSMessage{
				ID:       maxIDBefore + 1,
				ThreadID: maxInt64(existingThreadID, 1),
				Address:  to,
				Date:     nowMs,
				DateSent: nowMs,
				Read:     true,
				Seen:     true,
				Type:     domain.SMSTypeSent,
				Box:      domain.SMSBoxSent,
				Status:   sentStatus,
				Body:     req.Body,
				SubID:    subID,
			}
		}
		if persisted.ID > 0 {
			s.recordOutboundState(persisted.ID, persisted.Type)
		}
		s.emitStatus(domain.SMSStatusEvent{
			MessageID: persisted.ID,
			ThreadID:  persisted.ThreadID,
			SubID:     persisted.SubID,
			Status:    "sent",
		})
		return persisted, nil
	}

	// Android ISms (`service-isms` / `cmd-isms`): check if Android already persisted an outbound row
	// (sent=2, outbox=4, failed=5, queued=6). If so, return that real row and emit its actual status.
	if persisted := s.findAutoPersistedOutboundMessage(ctx, maxIDBefore, to, req.Body, subID); persisted != nil {
		if persisted.ID > 0 {
			s.recordOutboundState(persisted.ID, persisted.Type)
		}
		s.emitStatus(domain.SMSStatusEvent{
			MessageID: persisted.ID,
			ThreadID:  persisted.ThreadID,
			SubID:     persisted.SubID,
			Status:    smsStatusFromType(persisted.Type),
			ErrorCode: persisted.ErrorCode,
		})
		return persisted, nil
	}

	// Android ISms accepted the Binder/shell call asynchronously (persistMessage=1) and has not
	// finished writing to mmssms.db yet (common on roaming carriers). Do NOT insert a synthetic
	// type=2 (sent) row that would mislead the user or duplicate Android's own row; report honest
	// queued status and let the watcher emit the final "sent"/"failed" TopicSmsStatus event.
	pending := &domain.SMSMessage{
		ID:       0,
		ThreadID: existingThreadID,
		Address:  to,
		Date:     nowMs,
		DateSent: 0,
		Read:     true,
		Seen:     true,
		Type:     domain.SMSTypeQueued,
		Box:      domain.SMSBoxQueued,
		Status:   domain.SMSStatusPending,
		Body:     req.Body,
		SubID:    subID,
	}
	s.emitStatus(domain.SMSStatusEvent{
		MessageID: 0,
		ThreadID:  existingThreadID,
		SubID:     subID,
		Status:    "queued",
	})
	return pending, nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func (s *Service) emitStatus(evt domain.SMSStatusEvent) {
	if s.bus == nil {
		return
	}
	s.bus.Publish(domain.Event{
		Topic:     domain.TopicSmsStatus,
		Timestamp: s.now().UTC(),
		Data:      evt,
	})
}

func (s *Service) dispatchMultipart(
	ctx context.Context,
	subID int,
	to string,
	fullBody string,
	parts []string,
	deliveryReport bool,
) (string, int, error) {
	// 1. Primary: `cmd isms` shell interface
	if err := s.dispatchViaCmdISms(ctx, subID, to, parts); err == nil {
		return transportCmdISms, 0, nil
	} else {
		// 2. Secondary: `service call isms` Binder transaction
		if svcErr := s.dispatchViaServiceCallISms(ctx, subID, to, parts); svcErr == nil {
			return transportServiceISms, 0, nil
		} else {
			// 3. Fallback: Modem AT `+CMGS` (3GPP TS 23.040 PDU mode + text mode fallback)
			atCode, atErr := s.dispatchViaAT(ctx, to, fullBody, parts, deliveryReport)
			if atErr == nil {
				return transportAT, 0, nil
			}
			return "", atCode, fmt.Errorf("cmd isms: %v; service call isms: %v; AT+CMGS: %w", err, svcErr, atErr)
		}
	}
}

func (s *Service) dispatchViaCmdISms(ctx context.Context, subID int, to string, parts []string) error {
	s.mu.Lock()
	unsupported := s.cmdISmsUnsupported
	s.mu.Unlock()
	if unsupported {
		return fmt.Errorf("cmd isms unsupported (cached)")
	}

	subStr := strconv.Itoa(subID)
	for _, part := range parts {
		res, err := s.execer.Run(ctx, "cmd", "isms", "send-text", "--sub", subStr, to, part)
		if err != nil {
			combinedErr := strings.ToLower(res.Stdout + "\n" + res.Stderr + "\n" + err.Error())
			if strings.Contains(combinedErr, "no shell command") || strings.Contains(combinedErr, "unknown command") {
				s.mu.Lock()
				s.cmdISmsUnsupported = true
				s.mu.Unlock()
			}
			return err
		}
		combined := strings.ToLower(res.Stdout + "\n" + res.Stderr)
		if strings.Contains(combined, "unknown command") ||
			strings.Contains(combined, "no shell command") ||
			strings.Contains(combined, "can't find service") {
			s.mu.Lock()
			s.cmdISmsUnsupported = true
			s.mu.Unlock()
			return fmt.Errorf("cmd isms rejected command: %s", truncateRunes(strings.TrimSpace(res.Stdout+" "+res.Stderr), 160))
		}
		if strings.Contains(combined, "exception") ||
			strings.Contains(combined, "error:") {
			return fmt.Errorf("cmd isms rejected command: %s", truncateRunes(strings.TrimSpace(res.Stdout+" "+res.Stderr), 160))
		}
	}
	return nil
}

func (s *Service) dispatchViaServiceCallISms(ctx context.Context, subID int, to string, parts []string) error {
	api := s.androidAPILevel(ctx)
	subStr := strconv.Itoa(subID)

	// Try last-working calling package first so SendSMS succeeds on the first Binder call;
	// otherwise try configured CallingPackage (default com.android.shell) then com.android.phone.
	s.mu.Lock()
	pref := s.preferredISmsPkg
	s.mu.Unlock()

	pkgs := make([]string, 0, 3)
	addPkg := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		for _, existing := range pkgs {
			if existing == p {
				return
			}
		}
		pkgs = append(pkgs, p)
	}
	addPkg(pref)
	addPkg(s.cfg.CallingPackage)
	addPkg("com.android.phone")

	var lastErr error
	for _, pkg := range pkgs {
		if err := s.dispatchViaServiceCallISmsWithPkg(ctx, api, subStr, pkg, to, parts); err == nil {
			s.mu.Lock()
			s.preferredISmsPkg = pkg
			s.mu.Unlock()
			return nil
		} else {
			lastErr = err
		}
	}
	return lastErr
}

func (s *Service) dispatchViaServiceCallISmsWithPkg(ctx context.Context, api int, subStr, pkg, to string, parts []string) error {
	for _, part := range parts {
		var args []string
		switch {
		case api > 0 && api <= 29:
			// Android 9-10 (API 28-29):
			// sendTextForSubscriber(int subId, String callingPkg, String destAddr, String scAddr, String text, PendingIntent sentIntent, PendingIntent deliveryIntent, boolean persistMessage)
			args = []string{
				"call", "isms", "5",
				"i32", subStr,
				"s16", pkg,
				"s16", to,
				"i32", "-1", // null scAddr -> default SMSC
				"s16", part,
				"i32", "0", // null sentIntent
				"i32", "0", // null deliveryIntent
				"i32", "1", // persistMessageForNonDefaultSmsApp = true
			}
		case api == 30:
			// Android 11 (API 30): adds attributionTag
			args = []string{
				"call", "isms", "5",
				"i32", subStr,
				"s16", pkg,
				"i32", "-1", // null attributionTag
				"s16", to,
				"i32", "-1", // null scAddr
				"s16", part,
				"i32", "0",
				"i32", "0",
				"i32", "1",
			}
		default:
			// Android 12-16+ (API 31+, default when API unknown): adds messageId (i64)
			args = []string{
				"call", "isms", "5",
				"i32", subStr,
				"s16", pkg,
				"i32", "-1", // null attributionTag
				"s16", to,
				"i32", "-1", // null scAddr
				"s16", part,
				"i32", "0",
				"i32", "0",
				"i32", "1",
				"i64", "0",
			}
		}

		res, err := s.execer.Run(ctx, "service", args...)
		if err != nil {
			return err
		}
		if !isBinderParcelOK(res.Stdout) {
			return fmt.Errorf("service call isms (%s) failed: %s", pkg, truncateRunes(strings.TrimSpace(res.Stdout+" "+res.Stderr), 160))
		}
	}
	return nil
}

// isBinderParcelOK checks that `service call` returned `Result: Parcel(00000000 ...)` (NO_ERROR).
func isBinderParcelOK(stdout string) bool {
	idx := strings.Index(stdout, "Parcel(")
	if idx < 0 {
		return false
	}
	inner := strings.TrimSpace(stdout[idx+len("Parcel("):])
	fields := strings.Fields(inner)
	if len(fields) == 0 {
		return false
	}
	statusWord := strings.TrimRight(fields[0], ")")
	return statusWord == "00000000"
}

func (s *Service) dispatchViaAT(
	ctx context.Context,
	to string,
	fullBody string,
	parts []string,
	deliveryReport bool,
) (int, error) {
	if len(s.cfg.ATDevicePaths) == 0 {
		return 0, fmt.Errorf("no AT modem device paths configured")
	}

	pdus, pduEncErr := EncodeSubmitPDUs(to, fullBody, deliveryReport)
	segInfo := ComputeSegments(fullBody)

	var lastErr error
	var lastCode int

	for _, dev := range s.cfg.ATDevicePaths {
		dev = strings.TrimSpace(dev)
		if dev == "" {
			continue
		}

		// Try 3GPP TS 23.040 PDU mode (`AT+CMGF=0` + `AT+CMGS=<len>` + `<hex>\x1a`) first:
		// supports GSM-7, UCS-2, concatenated UDH headers, and delivery reports uniformly.
		if pduEncErr == nil && len(pdus) > 0 {
			code, err := s.sendATPDUsOnDevice(ctx, dev, pdus)
			if err == nil {
				return 0, nil
			}
			lastErr = err
			if code != 0 {
				lastCode = code
			}
		}

		// Fallback to AT text mode (`AT+CMGF=1`) if message is GSM-7 without control-Z.
		if segInfo.Encoding == EncodingGSM7 && !strings.ContainsRune(fullBody, '\x1a') {
			code, err := s.sendATTextOnDevice(ctx, dev, cleanDialableDestination(to), parts)
			if err == nil {
				return 0, nil
			}
			lastErr = err
			if code != 0 {
				lastCode = code
			}
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("no responsive AT modem device")
	}
	return lastCode, lastErr
}

// atResponseReadCmd reads AT modem lines from fd 3 under a bounded 3s timeout, breaking
// immediately once `+CMGS:` followed by `OK` or any `ERROR` line arrives, and treating
// timeout exits (124/143) as non-fatal so already-captured output is parsed by checkATResponse.
const atResponseReadCmd = `if command -v timeout >/dev/null 2>&1; then ` +
	`timeout 3 sh -c 'cmgs=0; while IFS= read -r line; do printf "%s\n" "$line"; case "$line" in *+CMGS:*) cmgs=1 ;; *ERROR*) break ;; *OK*) [ "$cmgs" -eq 1 ] && break ;; esac; done' <&3; ` +
	`rc=$?; [ "$rc" -eq 0 ] || [ "$rc" -eq 124 ] || [ "$rc" -eq 143 ]; ` +
	`else ` +
	`cmgs=0; while IFS= read -r -t 3 line <&3; do printf '%s\n' "$line"; case "$line" in *+CMGS:*) cmgs=1 ;; *ERROR*) break ;; *OK*) [ "$cmgs" -eq 1 ] && break ;; esac; done; true; ` +
	`fi`

func buildATPDUScript(dev string, pdu SubmitPDU) string {
	qDev := shellSingleQuote(dev)
	return fmt.Sprintf(
		`[ -e %s ] || exit 2; exec 3<>%s || exit 3; printf 'AT+CMGF=0\r' >&3; sleep 0.05; printf 'AT+CMGS=%d\r' >&3; sleep 0.05; printf '%s\032' >&3; %s`,
		qDev, qDev, pdu.TPDULen, pdu.Hex, atResponseReadCmd,
	)
}

func buildATTextScript(dev, dialTo, part string) string {
	qDev := shellSingleQuote(dev)
	qPart := shellSingleQuote(part)
	return fmt.Sprintf(
		`[ -e %s ] || exit 2; exec 3<>%s || exit 3; printf 'AT+CMGF=1\r' >&3; sleep 0.05; printf 'AT+CMGS="%s"\r' >&3; sleep 0.05; printf '%%s\032' %s >&3; %s`,
		qDev, qDev, dialTo, qPart, atResponseReadCmd,
	)
}

func (s *Service) sendATPDUsOnDevice(ctx context.Context, dev string, pdus []SubmitPDU) (int, error) {
	for _, pdu := range pdus {
		rwScript := buildATPDUScript(dev, pdu)
		res, err := s.execer.RunShell(ctx, rwScript)
		if err != nil {
			return parseCMSErrorCode(res.Stdout + "\n" + res.Stderr), err
		}
		if code, ok := checkATResponse(res.Stdout + "\n" + res.Stderr); !ok {
			return code, fmt.Errorf("AT+CMGS PDU error on %s: %s", dev, truncateRunes(strings.TrimSpace(res.Stdout+" "+res.Stderr), 160))
		}
	}
	return 0, nil
}

func (s *Service) sendATTextOnDevice(ctx context.Context, dev, dialTo string, parts []string) (int, error) {
	for _, part := range parts {
		rwScript := buildATTextScript(dev, dialTo, part)
		res, err := s.execer.RunShell(ctx, rwScript)
		if err != nil {
			return parseCMSErrorCode(res.Stdout + "\n" + res.Stderr), err
		}
		if code, ok := checkATResponse(res.Stdout + "\n" + res.Stderr); !ok {
			return code, fmt.Errorf("AT+CMGS text error on %s: %s", dev, truncateRunes(strings.TrimSpace(res.Stdout+" "+res.Stderr), 160))
		}
	}
	return 0, nil
}

func checkATResponse(out string) (int, bool) {
	if code := parseCMSErrorCode(out); code != 0 {
		return code, false
	}
	upper := strings.ToUpper(out)
	if strings.Contains(upper, "ERROR") {
		return -1, false
	}
	if strings.Contains(upper, "+CMGS:") || strings.Contains(upper, "\nOK") || strings.HasPrefix(strings.TrimSpace(upper), "OK") {
		return 0, true
	}
	return -1, false
}

func parseCMSErrorCode(out string) int {
	m := cmsErrorRegex.FindStringSubmatch(out)
	if len(m) >= 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	return 0
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *Service) currentMaxSMSID(ctx context.Context) int64 {
	if s.isContentSMSBroken() {
		if rows, err := s.queryEmbeddedSMSDB(ctx, "SELECT COALESCE(MAX(_id), 0) AS max_id FROM sms;"); err == nil && len(rows) > 0 {
			return parseInt64Default(rows[0]["max_id"], 0)
		}
	}
	msgs, err := s.fetchAllSMSMessages(ctx, "")
	if err != nil {
		return 0
	}
	var maxID int64
	for _, m := range msgs {
		if m.ID > maxID {
			maxID = m.ID
		}
	}
	return maxID
}

func (s *Service) outboundPreSendSnapshot(ctx context.Context, to string) (maxID int64, existingThreadID int64) {
	if s.isContentSMSBroken() {
		if rows, err := s.queryEmbeddedSMSDB(ctx, "SELECT COALESCE(MAX(_id), 0) AS max_id FROM sms;"); err == nil && len(rows) > 0 {
			maxID = parseInt64Default(rows[0]["max_id"], 0)
		}
		if rows, err := s.queryEmbeddedSMSDB(ctx, fmt.Sprintf("SELECT thread_id FROM sms WHERE address = %s ORDER BY _id DESC LIMIT 1;", sqlQuote(to))); err == nil && len(rows) > 0 {
			existingThreadID = parseInt64Default(rows[0]["thread_id"], 0)
		}
		return maxID, existingThreadID
	}

	msgs, err := s.fetchAllSMSMessages(ctx, "")
	if err != nil {
		return 0, 0
	}
	normTo := NormalizeAddress(to)
	for _, m := range msgs {
		if m.ID > maxID {
			maxID = m.ID
		}
		if existingThreadID == 0 && m.ThreadID > 0 && NormalizeAddress(m.Address) == normTo {
			existingThreadID = m.ThreadID
		}
	}
	return maxID, existingThreadID
}

func (s *Service) findAutoPersistedOutboundMessage(
	ctx context.Context,
	maxIDBefore int64,
	to string,
	body string,
	subID int,
) *domain.SMSMessage {
	where := fmt.Sprintf("_id>%d AND type IN (%d,%d,%d,%d)", maxIDBefore, domain.SMSTypeSent, domain.SMSTypeOutbox, domain.SMSTypeFailed, domain.SMSTypeQueued)
	msgs, err := s.fetchAllSMSMessages(ctx, where)
	if err != nil {
		return nil
	}
	normTo := NormalizeAddress(to)
	for _, m := range msgs {
		if m.ID > maxIDBefore && isOutboundSMSType(m.Type) && NormalizeAddress(m.Address) == normTo && m.Body == body {
			cp := m
			if cp.SubID == 0 {
				cp.SubID = subID
			}
			return &cp
		}
	}
	return nil
}

func (s *Service) persistMessageRecord(
	ctx context.Context,
	address string,
	body string,
	subID int,
	smsType int,
	status int,
	errCode int,
	nowMs int64,
) (*domain.SMSMessage, error) {
	maxBefore := s.currentMaxSMSID(ctx)

	if s.isContentSMSBroken() {
		if bestPath := s.pickSMSDBPath(); bestPath != "" {
			if msgID, threadID, embErr := s.execEmbeddedSQLiteInsert(ctx, bestPath, address, body, subID, smsType, status, errCode, nowMs); embErr == nil && msgID > 0 {
				return &domain.SMSMessage{
					ID:        msgID,
					ThreadID:  threadID,
					Address:   address,
					Date:      nowMs,
					DateSent:  nowMs,
					Read:      true,
					Seen:      true,
					Type:      smsType,
					Box:       domain.SMSBoxFromType(smsType),
					Status:    status,
					Body:      body,
					SubID:     subID,
					ErrorCode: errCode,
				}, nil
			}
			s.invalidateSMSDBPathCache()
		}
		s.resetContentSMSBreaker()
	}

	args := []string{
		"insert", "--uri", uriSMS,
		"--bind", "address:s:" + address,
		"--bind", "body:s:" + body,
		"--bind", fmt.Sprintf("type:i:%d", smsType),
		"--bind", "read:i:1",
		"--bind", "seen:i:1",
		"--bind", fmt.Sprintf("status:i:%d", status),
		"--bind", fmt.Sprintf("date:l:%d", nowMs),
		"--bind", fmt.Sprintf("date_sent:l:%d", nowMs),
		"--bind", fmt.Sprintf("sub_id:i:%d", subID),
	}
	if errCode != 0 {
		args = append(args, "--bind", fmt.Sprintf("error_code:i:%d", errCode))
	}

	res, cmdErr := s.execer.Run(ctx, "content", args...)
	contentOK := cmdErr == nil && detectContentProviderError(res.Stdout+"\n"+res.Stderr) == nil

	if !contentOK {
		contentErr := contentCmdFailureErr(cmdErr, res)
		if bestPath := s.pickSMSDBPath(); bestPath != "" {
			if msgID, threadID, embErr := s.execEmbeddedSQLiteInsert(ctx, bestPath, address, body, subID, smsType, status, errCode, nowMs); embErr == nil && msgID > 0 {
				if isProviderAppOpsErr(contentErr) {
					s.tripContentSMSBreaker()
				}
				return &domain.SMSMessage{
					ID:        msgID,
					ThreadID:  threadID,
					Address:   address,
					Date:      nowMs,
					DateSent:  nowMs,
					Read:      true,
					Seen:      true,
					Type:      smsType,
					Box:       domain.SMSBoxFromType(smsType),
					Status:    status,
					Body:      body,
					SubID:     subID,
					ErrorCode: errCode,
				}, nil
			}
			s.invalidateSMSDBPathCache()
		}
		if sqlErr := s.insertSQLiteMessage(ctx, address, body, subID, smsType, status, errCode, nowMs); sqlErr != nil {
			return nil, fmt.Errorf("persist sms failed (content: %v, sqlite: %w)", cmdErr, sqlErr)
		}
	}

	// Read back the newly persisted row to obtain canonical _id and thread_id.
	msgs, fetchErr := s.fetchAllSMSMessages(ctx, fmt.Sprintf("_id>%d", maxBefore))
	if fetchErr == nil {
		normAddr := NormalizeAddress(address)
		for _, m := range msgs {
			if m.ID > maxBefore && m.Type == smsType && NormalizeAddress(m.Address) == normAddr {
				cp := m
				return &cp, nil
			}
		}
	}

	return &domain.SMSMessage{
		ID:        maxBefore + 1,
		ThreadID:  1,
		Address:   address,
		Date:      nowMs,
		DateSent:  nowMs,
		Read:      true,
		Seen:      true,
		Type:      smsType,
		Box:       domain.SMSBoxFromType(smsType),
		Status:    status,
		Body:      body,
		SubID:     subID,
		ErrorCode: errCode,
	}, nil
}

func (s *Service) insertSQLiteMessage(
	ctx context.Context,
	address string,
	body string,
	subID int,
	smsType int,
	status int,
	errCode int,
	nowMs int64,
) error {
	qAddr := sqlQuote(address)
	qBody := sqlQuote(body)
	qSnippet := sqlQuote(truncateRunes(body, 120))

	// Resolve or create canonical_addresses + threads entry, then insert into sms.
	sql := fmt.Sprintf(
		"INSERT INTO canonical_addresses(address) SELECT %s WHERE NOT EXISTS(SELECT 1 FROM canonical_addresses WHERE address=%s); "+
			"INSERT INTO threads(date, message_count, recipient_ids, snippet, read, type) "+
			"SELECT %d, 0, CAST((SELECT _id FROM canonical_addresses WHERE address=%s LIMIT 1) AS TEXT), %s, 1, 0 "+
			"WHERE NOT EXISTS(SELECT 1 FROM threads WHERE recipient_ids = CAST((SELECT _id FROM canonical_addresses WHERE address=%s LIMIT 1) AS TEXT)) "+
			"AND NOT EXISTS(SELECT 1 FROM sms WHERE address=%s); "+
			"INSERT INTO sms(thread_id, address, date, date_sent, read, seen, status, type, body, sub_id, error_code) VALUES ("+
			"COALESCE((SELECT thread_id FROM sms WHERE address=%s ORDER BY _id DESC LIMIT 1), "+
			"(SELECT _id FROM threads WHERE recipient_ids = CAST((SELECT _id FROM canonical_addresses WHERE address=%s LIMIT 1) AS TEXT) LIMIT 1), 1), "+
			"%s, %d, %d, 1, 1, %d, %d, %s, %d, %d); "+
			"UPDATE threads SET date=%d, snippet=%s, message_count=(SELECT COUNT(*) FROM sms WHERE thread_id=threads._id) "+
			"WHERE _id=(SELECT thread_id FROM sms ORDER BY _id DESC LIMIT 1);",
		qAddr, qAddr,
		nowMs, qAddr, qSnippet, qAddr, qAddr,
		qAddr, qAddr,
		qAddr, nowMs, nowMs, status, smsType, qBody, subID, errCode,
		nowMs, qSnippet,
	)
	_ = time.Millisecond
	return s.execSQLiteWrite(ctx, s.cfg.SMSDBPaths, sql)
}
