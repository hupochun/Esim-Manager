package call

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"esim-manager/internal/domain"
)

// ParsedCall represents a single active or disconnecting call extracted from Android dumpsys.
type ParsedCall struct {
	CallID          string
	Direction       domain.CallDirection
	Number          string
	ContactName     string
	State           domain.CallState
	SubID           int
	PhoneAccountID  string
	OnHold          bool
	DisconnectCause string
}

// TelecomSnapshot captures parsed active calls and audio routing state from `dumpsys telecom`.
type TelecomSnapshot struct {
	Calls         []ParsedCall
	HasAudioState bool
	Muted         bool
	SpeakerOn     bool
}

// RegistrySlotCall represents per-slot call state parsed from `dumpsys telephony.registry`.
type RegistrySlotCall struct {
	SlotIndex       int
	SubID           int
	State           domain.CallState
	Direction       domain.CallDirection
	Number          string
	DisconnectCause string
}

// ParseDumpsysTelecom parses Android 9-16 `dumpsys telecom` output into a TelecomSnapshot.
func ParseDumpsysTelecom(raw string) TelecomSnapshot {
	var snap TelecomSnapshot
	if strings.TrimSpace(raw) == "" {
		return snap
	}

	lines := strings.Split(raw, "\n")
	var currentBlock *ParsedCall

	flushBlock := func() {
		if currentBlock != nil && currentBlock.CallID != "" && currentBlock.State != "" && currentBlock.State != domain.CallStateIdle {
			snap.Calls = append(snap.Calls, *currentBlock)
		}
		currentBlock = nil
	}

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		// Parse CallAudioState / CallAudioManager audio flags.
		lower := strings.ToLower(line)
		if strings.Contains(lower, "ismuted:") || strings.Contains(lower, "mismuted:") || strings.Contains(lower, "ismuted=") {
			snap.HasAudioState = true
			if strings.Contains(lower, "ismuted: true") || strings.Contains(lower, "mismuted: true") || strings.Contains(lower, "ismuted=true") {
				snap.Muted = true
			} else if strings.Contains(lower, "ismuted: false") || strings.Contains(lower, "mismuted: false") || strings.Contains(lower, "ismuted=false") {
				snap.Muted = false
			}
			if idx := strings.Index(lower, "route:"); idx >= 0 {
				rest := strings.TrimSpace(line[idx+len("route:"):])
				routeToken := firstToken(rest)
				snap.SpeakerOn = strings.EqualFold(routeToken, "SPEAKER")
			} else if idx := strings.Index(lower, "route="); idx >= 0 {
				rest := strings.TrimSpace(line[idx+len("route="):])
				routeToken := firstToken(rest)
				snap.SpeakerOn = strings.EqualFold(routeToken, "SPEAKER")
			}
		}

		// Format 1: Compact bracketed call line, e.g.
		// [TC@1, ACTIVE, com.android.phone/..., tel:+15551234567, A, childs(0), ...]
		// or [Call id=TC@1, state=RINGING, handle=tel:+15551234567, ...]
		if strings.HasPrefix(line, "[") && (strings.Contains(line, "TC@") || strings.HasPrefix(line, "[Call ")) {
			flushBlock()
			if pc, ok := parseCompactTelecomCall(line); ok {
				snap.Calls = append(snap.Calls, pc)
			}
			continue
		}

		// Format 2: Multiline "Call TC@N [timestamp](MO - outgoing | MT - incoming)" block header.
		if strings.HasPrefix(line, "Call TC@") || strings.HasPrefix(line, "Call id=TC@") {
			flushBlock()
			currentBlock = parseMultilineCallHeader(line)
			continue
		}

		// Stop multiline block when hitting another top-level section (unindented heading ending with ':').
		if currentBlock != nil {
			leadingSpaces := len(rawLine) - len(strings.TrimLeft(rawLine, " \t"))
			if leadingSpaces <= 2 && strings.HasSuffix(line, ":") && !strings.HasPrefix(line, "State:") && !strings.HasPrefix(line, "Handle:") {
				flushBlock()
				continue
			}
			populateMultilineCallField(currentBlock, line)
		}
	}
	flushBlock()

	// Deduplicate by CallID (preferring the first occurrence in mCalls over historical call logs in dumpsys telecom).
	seen := make(map[string]struct{}, len(snap.Calls))
	deduped := make([]ParsedCall, 0, len(snap.Calls))
	for _, c := range snap.Calls {
		if _, exists := seen[c.CallID]; exists {
			continue
		}
		seen[c.CallID] = struct{}{}
		deduped = append(deduped, c)
	}
	snap.Calls = deduped
	return snap
}

func parseCompactTelecomCall(line string) (ParsedCall, bool) {
	inner := strings.TrimPrefix(line, "[")
	inner = strings.TrimSuffix(inner, "]")

	// Key-value variant: Call id=TC@1, state=RINGING, handle=tel:+1234, direction=INCOMING, subId=1
	if strings.HasPrefix(inner, "Call ") && strings.Contains(inner, "=") {
		rest := strings.TrimSpace(strings.TrimPrefix(inner, "Call "))
		parts := strings.Split(rest, ",")
		var pc ParsedCall
		for _, p := range parts {
			kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
			if len(kv) != 2 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(kv[0]))
			v := strings.TrimSpace(kv[1])
			switch k {
			case "id", "callid":
				pc.CallID = v
			case "state":
				st, hold := mapTelecomState(v)
				pc.State = st
				pc.OnHold = hold
			case "handle", "address", "number":
				pc.Number = cleanTelHandle(v)
			case "name", "callerdisplayname":
				pc.ContactName = cleanOptionalString(v)
			case "direction", "dir":
				if strings.Contains(strings.ToLower(v), "in") || strings.EqualFold(v, "mt") || strings.EqualFold(v, "i") {
					pc.Direction = domain.CallDirectionIncoming
				} else if strings.Contains(strings.ToLower(v), "out") || strings.EqualFold(v, "mo") || strings.EqualFold(v, "o") {
					pc.Direction = domain.CallDirectionOutgoing
				}
			case "subid", "subscription_id":
				if n, err := strconv.Atoi(v); err == nil {
					pc.SubID = n
				}
			case "account", "phoneaccount", "phoneaccountid":
				pc.PhoneAccountID = v
				if pc.SubID == 0 {
					if n, err := strconv.Atoi(v); err == nil {
						pc.SubID = n
					}
				}
			case "disconnectcause", "cause":
				pc.DisconnectCause = v
			}
		}
		if pc.CallID == "" || pc.State == "" || pc.State == domain.CallStateIdle {
			return ParsedCall{}, false
		}
		if pc.Direction == "" {
			pc.Direction = inferDirectionFromState(pc.State)
		}
		return pc, true
	}

	// Positional Telecom CallsManager format:
	// TC@1, ACTIVE, com.android.phone/...ConnectionService, tel:+15551234567, A, childs(0), ...
	parts := strings.Split(inner, ",")
	if len(parts) < 2 {
		return ParsedCall{}, false
	}
	id := strings.TrimSpace(parts[0])
	if !strings.HasPrefix(id, "TC@") {
		return ParsedCall{}, false
	}
	st, hold := mapTelecomState(strings.TrimSpace(parts[1]))
	if st == "" || st == domain.CallStateIdle {
		return ParsedCall{}, false
	}

	pc := ParsedCall{
		CallID: id,
		State:  st,
		OnHold: hold,
	}
	for _, rawPart := range parts[2:] {
		tok := strings.TrimSpace(rawPart)
		lowerTok := strings.ToLower(tok)
		switch {
		case strings.HasPrefix(lowerTok, "tel:") || strings.HasPrefix(lowerTok, "sip:") || strings.HasPrefix(lowerTok, "voicemail:"):
			pc.Number = cleanTelHandle(tok)
		case tok == "I" || lowerTok == "incoming" || strings.Contains(lowerTok, "mt - incoming"):
			pc.Direction = domain.CallDirectionIncoming
		case tok == "O" || lowerTok == "outgoing" || strings.Contains(lowerTok, "mo - outgoing"):
			pc.Direction = domain.CallDirectionOutgoing
		case strings.HasPrefix(lowerTok, "subid=") || strings.HasPrefix(lowerTok, "sub="):
			val := tok[strings.IndexByte(tok, '=')+1:]
			if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil {
				pc.SubID = n
			}
		}
	}
	if pc.Direction == "" {
		pc.Direction = inferDirectionFromState(pc.State)
	}
	return pc, true
}

func parseMultilineCallHeader(line string) *ParsedCall {
	pc := &ParsedCall{}
	rest := strings.TrimPrefix(line, "Call ")
	rest = strings.TrimPrefix(rest, "id=")
	fields := strings.Fields(rest)
	if len(fields) > 0 {
		pc.CallID = strings.Trim(fields[0], "[]:,")
	}
	lower := strings.ToLower(line)
	if strings.Contains(lower, "incoming") || strings.Contains(lower, "(mt") {
		pc.Direction = domain.CallDirectionIncoming
	} else if strings.Contains(lower, "outgoing") || strings.Contains(lower, "(mo") {
		pc.Direction = domain.CallDirectionOutgoing
	}
	return pc
}

func populateMultilineCallField(pc *ParsedCall, line string) {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return
	}
	key := strings.ToLower(strings.TrimSpace(line[:idx]))
	val := strings.TrimSpace(line[idx+1:])
	switch key {
	case "state":
		st, hold := mapTelecomState(firstToken(val))
		if st != "" {
			pc.State = st
			pc.OnHold = hold
		}
	case "handle", "address":
		num := cleanTelHandle(firstToken(val))
		if num != "" && !strings.Contains(num, "*") || (strings.HasPrefix(num, "*") && strings.HasSuffix(num, "#")) {
			pc.Number = num
		} else if pc.Number == "" {
			pc.Number = num
		}
	case "callerdisplayname", "contactdisplayname", "name":
		name := cleanOptionalString(val)
		if name != "" {
			pc.ContactName = name
		}
	case "targetphoneaccount":
		// Example: ComponentInfo{com.android.phone/...}, [1], UserHandle{0}
		if openIdx := strings.IndexByte(val, '['); openIdx >= 0 {
			if closeIdx := strings.IndexByte(val[openIdx+1:], ']'); closeIdx >= 0 {
				acct := strings.TrimSpace(val[openIdx+1 : openIdx+1+closeIdx])
				pc.PhoneAccountID = acct
				if n, err := strconv.Atoi(acct); err == nil {
					pc.SubID = n
				}
			}
		}
	case "disconnectcause":
		if reasonIdx := strings.Index(val, "Reason: ("); reasonIdx >= 0 {
			sub := val[reasonIdx+len("Reason: ("):]
			if end := strings.IndexByte(sub, ')'); end >= 0 {
				r := strings.TrimSpace(sub[:end])
				if r != "" {
					pc.DisconnectCause = r
					return
				}
			}
		}
		if codeIdx := strings.Index(val, "Code: ("); codeIdx >= 0 {
			sub := val[codeIdx+len("Code: ("):]
			if end := strings.IndexByte(sub, ')'); end >= 0 {
				c := strings.TrimSpace(sub[:end])
				if c != "" && c != "UNKNOWN" {
					pc.DisconnectCause = c
				}
			}
		}
	}
	if pc.Direction == "" && pc.State != "" {
		pc.Direction = inferDirectionFromState(pc.State)
	}
}

func mapTelecomState(raw string) (domain.CallState, bool) {
	s := strings.ToUpper(strings.Trim(raw, "[],;()"))
	switch s {
	case "IDLE", "NONE":
		return domain.CallStateIdle, false
	case "RINGING", "SIMULATED_RINGING", "ANSWERED", "INCOMING", "WAITING":
		return domain.CallStateRingingIncoming, false
	case "NEW", "CONNECTING", "SELECT_PHONE_ACCOUNT", "DIALING", "PULLING", "ALERTING":
		return domain.CallStateDialingOutgoing, false
	case "ACTIVE":
		return domain.CallStateActive, false
	case "ON_HOLD", "HOLDING":
		return domain.CallStateHolding, true
	case "DISCONNECTED", "DISCONNECTING", "ABORTED", "CANCELED", "CANCELLED":
		return domain.CallStateDisconnected, false
	default:
		return "", false
	}
}

func inferDirectionFromState(st domain.CallState) domain.CallDirection {
	if st == domain.CallStateRingingIncoming {
		return domain.CallDirectionIncoming
	}
	return domain.CallDirectionOutgoing
}

func cleanTelHandle(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, ",;[]()")
	for _, prefix := range []string{"tel:", "TEL:", "sip:", "SIP:", "voicemail:"} {
		if strings.HasPrefix(s, prefix) {
			s = s[len(prefix):]
			break
		}
	}
	if pathUnesc, err := url.PathUnescape(s); err == nil {
		s = pathUnesc
	}
	s = cleanOptionalString(s)
	// Ignore Android redacted handle masks like "******" if purely asterisks.
	if s != "" && strings.Trim(s, "*") == "" {
		return ""
	}
	return s
}

func cleanOptionalString(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "null") || strings.EqualFold(s, "<null>") || strings.EqualFold(s, "none") {
		return ""
	}
	return s
}

func firstToken(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return strings.Trim(fields[0], ",;[]()")
}

// ParseDumpsysTelephonyRegistry parses `dumpsys telephony.registry` output into per-slot call states.
func ParseDumpsysTelephonyRegistry(raw string) []RegistrySlotCall {
	if strings.TrimSpace(raw) == "" {
		return nil
	}

	type slotAccum struct {
		slotIndex   int
		subID       int
		callState   int
		hasState    bool
		fgState     int
		bgState     int
		ringState   int
		hasPrecise  bool
		number      string
		discCause   string
	}

	var slots []*slotAccum
	var cur *slotAccum

	ensureCur := func() *slotAccum {
		if cur == nil {
			cur = &slotAccum{slotIndex: 0, fgState: -1, bgState: -1, ringState: -1}
			slots = append(slots, cur)
		}
		return cur
	}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Phone Id=") || strings.HasPrefix(line, "PhoneId=") {
			eq := strings.IndexByte(line, '=')
			idx, _ := strconv.Atoi(firstToken(line[eq+1:]))
			cur = &slotAccum{slotIndex: idx, fgState: -1, bgState: -1, ringState: -1}
			slots = append(slots, cur)
			continue
		}

		switch {
		case strings.HasPrefix(line, "mCallState="):
			s := ensureCur()
			if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "mCallState="))); err == nil {
				s.callState = v
				s.hasState = true
			}
		case strings.HasPrefix(line, "mCallIncomingNumber="):
			s := ensureCur()
			s.number = cleanOptionalString(strings.TrimPrefix(line, "mCallIncomingNumber="))
		case strings.HasPrefix(line, "mSubId="):
			s := ensureCur()
			if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "mSubId="))); err == nil && v > 0 {
				s.subID = v
			}
		case strings.HasPrefix(line, "mForegroundCallState="):
			s := ensureCur()
			if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "mForegroundCallState="))); err == nil {
				s.fgState = v
				s.hasPrecise = true
			}
		case strings.HasPrefix(line, "mBackgroundCallState="):
			s := ensureCur()
			if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "mBackgroundCallState="))); err == nil {
				s.bgState = v
				s.hasPrecise = true
			}
		case strings.HasPrefix(line, "mRingingCallState="):
			s := ensureCur()
			if v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "mRingingCallState="))); err == nil {
				s.ringState = v
				s.hasPrecise = true
			}
		case strings.HasPrefix(line, "mPreciseCallState="):
			s := ensureCur()
			rest := strings.TrimPrefix(line, "mPreciseCallState=")
			for _, part := range strings.Split(rest, ",") {
				kv := strings.SplitN(strings.TrimSpace(part), ":", 2)
				if len(kv) != 2 {
					continue
				}
				k := strings.ToLower(strings.TrimSpace(kv[0]))
				vStr := strings.TrimSpace(kv[1])
				v, err := strconv.Atoi(vStr)
				switch k {
				case "ringing":
					if err == nil {
						s.ringState = v
						s.hasPrecise = true
					}
				case "foreground":
					if err == nil {
						s.fgState = v
						s.hasPrecise = true
					}
				case "background":
					if err == nil {
						s.bgState = v
						s.hasPrecise = true
					}
				case "disconnect cause":
					if vStr != "-1" && vStr != "0" && vStr != "" {
						s.discCause = vStr
					}
				}
			}
		}
	}

	var out []RegistrySlotCall
	for _, s := range slots {
		if !s.hasState && !s.hasPrecise {
			continue
		}
		rc := RegistrySlotCall{
			SlotIndex:       s.slotIndex,
			SubID:           s.subID,
			Number:          s.number,
			DisconnectCause: s.discCause,
		}
		// Map precise call state if available (Android PreciseCallState constants):
		// 1=ACTIVE, 2=HOLDING, 3=DIALING, 4=ALERTING, 5=INCOMING, 6=WAITING, 7=DISCONNECTED, 8=DISCONNECTING.
		switch {
		case s.callState == 1 || s.ringState == 5 || s.ringState == 6:
			rc.State = domain.CallStateRingingIncoming
			rc.Direction = domain.CallDirectionIncoming
		case s.callState == 2:
			switch {
			case s.fgState == 3 || s.fgState == 4:
				rc.State = domain.CallStateDialingOutgoing
				rc.Direction = domain.CallDirectionOutgoing
			case s.fgState == 1:
				rc.State = domain.CallStateActive
				rc.Direction = domain.CallDirectionOutgoing
			case s.bgState == 2 && s.fgState <= 0:
				rc.State = domain.CallStateHolding
				rc.Direction = domain.CallDirectionOutgoing
			default:
				rc.State = domain.CallStateActive
				rc.Direction = domain.CallDirectionOutgoing
			}
		case s.fgState == 7 || s.fgState == 8 || s.ringState == 7:
			rc.State = domain.CallStateDisconnected
			rc.Direction = domain.CallDirectionOutgoing
		default:
			rc.State = domain.CallStateIdle
		}
		if rc.State != domain.CallStateIdle {
			out = append(out, rc)
		}
	}
	return out
}

// ParseContentCallLog parses `content query --uri content://call_log/calls` stdout into CallHistoryEntry records.
func ParseContentCallLog(raw string) ([]domain.CallHistoryEntry, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "No result found.") {
		return []domain.CallHistoryEntry{}, nil
	}
	lowerTrimmed := strings.ToLower(trimmed)
	if strings.HasPrefix(lowerTrimmed, "error while accessing provider") ||
		strings.HasPrefix(lowerTrimmed, "exception occurred") ||
		strings.Contains(lowerTrimmed, "securityexception") ||
		strings.Contains(lowerTrimmed, "nullpointerexception") ||
		strings.Contains(lowerTrimmed, "runtimeexception") ||
		strings.Contains(lowerTrimmed, "remoteexception") ||
		strings.Contains(lowerTrimmed, "java.lang.") {
		return nil, fmt.Errorf("content provider call_log error: %s", trimmed)
	}

	lines := strings.Split(raw, "\n")
	entries := make([]domain.CallHistoryEntry, 0, len(lines))
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "Row:") {
			continue
		}
		// Strip "Row: <index> " prefix.
		rest := strings.TrimSpace(strings.TrimPrefix(line, "Row:"))
		if sp := strings.IndexByte(rest, ' '); sp >= 0 {
			rest = strings.TrimSpace(rest[sp+1:])
		} else {
			continue
		}

		fields := splitContentRowFields(rest)
		entry, ok := mapCallLogRecord(fields)
		if ok {
			entries = append(entries, entry)
		}
	}
	sortCallHistoryDesc(entries)
	return entries, nil
}

// splitContentRowFields parses "k1=v1, k2=v2, ..." without breaking on commas embedded inside values
// (e.g. "name=Doe, John, type=1"). Only ", <identifier>=" starts a new column.
func splitContentRowFields(row string) map[string]string {
	out := make(map[string]string)
	type span struct {
		key      string
		valStart int
		keyStart int
	}
	var spans []span

	i := 0
	for i < len(row) {
		if i == 0 {
			if eq := strings.IndexByte(row, '='); eq > 0 && isColumnIdent(row[:eq]) {
				spans = append(spans, span{key: row[:eq], keyStart: 0, valStart: eq + 1})
				i = eq + 1
				continue
			}
		}
		if i+2 < len(row) && row[i] == ',' && row[i+1] == ' ' {
			candStart := i + 2
			eqRel := strings.IndexByte(row[candStart:], '=')
			if eqRel > 0 {
				candKey := row[candStart : candStart+eqRel]
				if isColumnIdent(candKey) {
					spans = append(spans, span{
						key:      candKey,
						keyStart: i,
						valStart: candStart + eqRel + 1,
					})
					i = candStart + eqRel + 1
					continue
				}
			}
		}
		i++
	}

	for idx, sp := range spans {
		end := len(row)
		if idx+1 < len(spans) {
			end = spans[idx+1].keyStart
		}
		out[strings.ToLower(sp.key)] = row[sp.valStart:end]
	}
	return out
}

func isColumnIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func mapCallLogRecord(fields map[string]string) (domain.CallHistoryEntry, bool) {
	idStr := cleanOptionalString(fields["_id"])
	if idStr == "" {
		idStr = cleanOptionalString(fields["id"])
	}
	if idStr == "" {
		return domain.CallHistoryEntry{}, false
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		return domain.CallHistoryEntry{}, false
	}

	typ, _ := strconv.Atoi(cleanOptionalString(fields["type"]))
	dateMs, _ := strconv.ParseInt(cleanOptionalString(fields["date"]), 10, 64)
	durSec, _ := strconv.ParseInt(cleanOptionalString(fields["duration"]), 10, 64)
	newVal := cleanOptionalString(fields["new"])
	isNew := newVal == "1" || strings.EqualFold(newVal, "true")

	var subID int
	if subStr := cleanOptionalString(fields["sub_id"]); subStr != "" {
		if n, err := strconv.Atoi(subStr); err == nil {
			subID = n
		}
	}
	acctID := cleanOptionalString(fields["phone_account_id"])
	if subRaw := cleanOptionalString(fields["subscription_id"]); subRaw != "" {
		if n, err := strconv.Atoi(subRaw); err == nil && n >= 0 && n <= 100000 {
			if subID == 0 {
				subID = n
			}
		} else if acctID == "" {
			acctID = subRaw
		}
	}
	if subID == 0 && acctID != "" {
		if n, err := strconv.Atoi(acctID); err == nil && n > 0 && n <= 100000 {
			subID = n
		}
	}

	name := cleanOptionalString(fields["name"])
	if name == "" {
		name = cleanOptionalString(fields["cached_name"])
	}

	return domain.CallHistoryEntry{
		ID:               id,
		Number:           cleanOptionalString(fields["number"]),
		Name:             name,
		Type:             typ,
		TypeLabel:        domain.CallHistoryTypeLabel(typ),
		Date:             dateMs,
		Duration:         durSec,
		New:              isNew,
		SubID:            subID,
		PhoneAccountID:   acctID,
		GeocodedLocation: cleanOptionalString(fields["geocoded_location"]),
	}, true
}

// ParseSQLiteCallLogJSON parses `sqlite3 -json` output from calllog.db.
func ParseSQLiteCallLogJSON(raw string) ([]domain.CallHistoryEntry, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return []domain.CallHistoryEntry{}, nil
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(trimmed), &rows); err != nil {
		return nil, fmt.Errorf("parse sqlite3 call_log json: %w", err)
	}
	entries := make([]domain.CallHistoryEntry, 0, len(rows))
	for _, r := range rows {
		strMap := make(map[string]string, len(r))
		for k, v := range r {
			if v == nil {
				continue
			}
			switch val := v.(type) {
			case string:
				strMap[strings.ToLower(k)] = val
			case float64:
				strMap[strings.ToLower(k)] = strconv.FormatInt(int64(val), 10)
			case bool:
				if val {
					strMap[strings.ToLower(k)] = "1"
				} else {
					strMap[strings.ToLower(k)] = "0"
				}
			default:
				strMap[strings.ToLower(k)] = fmt.Sprint(val)
			}
		}
		if entry, ok := mapCallLogRecord(strMap); ok {
			entries = append(entries, entry)
		}
	}
	sortCallHistoryDesc(entries)
	return entries, nil
}

// ParseSQLiteCallLogPipe parses pipe-delimited fallback output:
// _id|number|name|type|date|duration|new|subscription_id|geocoded_location
func ParseSQLiteCallLogPipe(raw string) ([]domain.CallHistoryEntry, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []domain.CallHistoryEntry{}, nil
	}
	lines := strings.Split(trimmed, "\n")
	entries := make([]domain.CallHistoryEntry, 0, len(lines))
	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) < 6 {
			continue
		}
		m := map[string]string{
			"_id":      cols[0],
			"number":   cols[1],
			"name":     cols[2],
			"type":     cols[3],
			"date":     cols[4],
			"duration": cols[5],
		}
		if len(cols) > 6 {
			m["new"] = cols[6]
		}
		if len(cols) > 7 {
			m["subscription_id"] = cols[7]
		}
		if len(cols) > 8 {
			m["geocoded_location"] = cols[8]
		}
		if entry, ok := mapCallLogRecord(m); ok {
			entries = append(entries, entry)
		}
	}
	sortCallHistoryDesc(entries)
	return entries, nil
}

// FilterAndPaginateHistory filters call log entries and slices them according to Limit/Offset.
func FilterAndPaginateHistory(all []domain.CallHistoryEntry, filter domain.CallHistoryFilter) (*domain.CallHistoryPage, error) {
	if filter.Offset < 0 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "offset must be non-negative")
	}
	if filter.Limit < 0 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "limit must be non-negative")
	}
	limit := filter.Limit
	if limit == 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	q := strings.ToLower(strings.TrimSpace(filter.Query))
	matched := make([]domain.CallHistoryEntry, 0, len(all))
	for _, e := range all {
		if filter.Type != nil && e.Type != *filter.Type {
			continue
		}
		if filter.SubID != nil {
			subStr := strconv.Itoa(*filter.SubID)
			if e.SubID != *filter.SubID && e.PhoneAccountID != subStr {
				continue
			}
		}
		if q != "" {
			haystackMatch := strings.Contains(strings.ToLower(e.Number), q) ||
				strings.Contains(strings.ToLower(e.Name), q) ||
				strings.Contains(strings.ToLower(e.GeocodedLocation), q) ||
				strings.Contains(strings.ToLower(e.TypeLabel), q)
			if !haystackMatch {
				continue
			}
		}
		matched = append(matched, e)
	}

	sortCallHistoryDesc(matched)
	total := len(matched)
	if filter.Offset >= total {
		return &domain.CallHistoryPage{
			Items:  []domain.CallHistoryEntry{},
			Total:  total,
			Limit:  limit,
			Offset: filter.Offset,
		}, nil
	}
	end := filter.Offset + limit
	if end > total {
		end = total
	}
	page := make([]domain.CallHistoryEntry, end-filter.Offset)
	copy(page, matched[filter.Offset:end])
	return &domain.CallHistoryPage{
		Items:  page,
		Total:  total,
		Limit:  limit,
		Offset: filter.Offset,
	}, nil
}

func sortCallHistoryDesc(entries []domain.CallHistoryEntry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Date != entries[j].Date {
			return entries[i].Date > entries[j].Date
		}
		return entries[i].ID > entries[j].ID
	})
}
