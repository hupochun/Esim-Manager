package sms

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"esim-manager/internal/domain"
)

// Known column sets for Android content:// providers to accurately disambiguate
// free-text multiline/comma-containing values (such as body= and snippet=).
var (
	KnownSMSColumns = []string{
		"_id", "thread_id", "address", "person", "date", "date_sent",
		"protocol", "read", "status", "type", "reply_path_present",
		"subject", "body", "service_center", "locked", "sub_id",
		"phone_id", "error_code", "creator", "seen", "priority",
	}

	KnownConversationColumns = []string{
		"_id", "thread_id", "date", "message_count", "recipient_ids",
		"snippet", "snippet_cs", "read", "archived", "type", "error",
		"has_attachment", "address", "sub_id", "unread_count", "contact_name",
	}

	KnownCanonicalAddressColumns = []string{
		"_id", "address",
	}

	KnownSIMInfoColumns = []string{
		"_id", "sub_id", "subscription_id", "icc_id", "iccid", "sim_id",
		"slot_index", "sim_slot_index", "display_name", "carrier_name",
		"name_source", "color", "number", "display_number_format",
		"data_roaming", "mcc", "mnc", "mcc_string", "mnc_string", "mcc_mnc",
		"ehplmns", "hplmns", "phone_number_source_ims", "phone_number_source_carrier",
		"phone_number_source_uicc", "imsi", "carrier_id", "iso_country_code",
		"sim_provisioning_status", "is_embedded", "card_id", "access_rules",
		"access_rules_from_carrier_configs", "is_removable",
		"uicc_applications_enabled", "is_active", "port_index",
		"is_opportunistic", "group_uuid", "group_owner", "profile_class",
		"subscription_type", "white_listed_apn_data", "allowed_network_types_for_reasons",
		"d2d_sharing_status", "voims_opt_in_status", "nr_advanced_calling_enabled",
		"usage_setting", "last_used_tp_message_ref", "user_id",
		"enabled_mobile_data_policies", "cbs_enabled", "rcs_config",
		"cross_sim_calling_enabled", "wfc_ims_enabled", "wfc_ims_mode",
		"wfc_ims_roaming_mode", "wfc_ims_roaming_enabled", "vt_ims_enabled",
		"enhanced_4g_mode_enabled", "data_enabled_override_rules",
		"satellite_attach_enabled_for_carrier", "is_only_ntn",
		"service_capabilities", "transfer_status",
	}
)

// ParseContentQuery parses the output of `content query --uri ...` from Android's
// Content shell command, handling:
//   - "No result found." and empty output
//   - Provider error/exception diagnostics (returned as an error so sqlite3 fallback triggers)
//   - Multiline `body=` / `snippet=` values
//   - Commas inside free-text fields
//   - `NULL` values (mapped to "")
//   - Backslash-escaped delimiters (`\,`, `\\`, `\n`, `\r`, `\t` in quoted or escaped fields)
func ParseContentQuery(raw string, knownColumns []string) ([]map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "No result found.") {
		return []map[string]string{}, nil
	}

	if err := detectContentProviderError(trimmed); err != nil {
		return nil, err
	}

	colSet := make(map[string]struct{}, len(knownColumns))
	for _, c := range knownColumns {
		colSet[c] = struct{}{}
	}

	rowChunks, foundAnyRow := splitContentRows(raw, colSet)
	if !foundAnyRow {
		if strings.Contains(trimmed, "No result found") {
			return []map[string]string{}, nil
		}
		return nil, fmt.Errorf("unexpected content query output: %q", truncateRunes(trimmed, 120))
	}

	rows := make([]map[string]string, 0, len(rowChunks))
	for _, chunk := range rowChunks {
		m := parseSingleContentRow(chunk, colSet)
		if len(m) > 0 {
			rows = append(rows, m)
		}
	}
	return rows, nil
}

func detectContentProviderError(s string) error {
	lower := strings.ToLower(s)
	errorPrefixes := []string{
		"error while accessing provider",
		"could not acquire provider",
		"failed to find provider",
		"unknown uri",
		"java.lang.",
		"android.os.remoteexception",
		"android.database.",
		"securityexception",
		"illegalargumentexception",
		"illegalstateexception",
		"nullpointerexception",
	}
	// Check only before the first "Row: " so an SMS body discussing Java exceptions isn't flagged.
	checkArea := lower
	if idx := strings.Index(s, "Row: "); idx >= 0 {
		checkArea = strings.ToLower(s[:idx])
	}
	for _, p := range errorPrefixes {
		if strings.Contains(checkArea, p) {
			return fmt.Errorf("content provider error: %s", truncateRunes(strings.TrimSpace(s), 200))
		}
	}
	return nil
}

// splitContentRows splits raw content query output on lines starting with `Row: <digits> <col>=`.
func splitContentRows(raw string, colSet map[string]struct{}) ([]string, bool) {
	// Normalize CRLF -> LF while preserving internal LF in multiline bodies.
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	var rowBodies []string
	curStart := -1

	i := 0
	for i < len(norm) {
		lineStart := i
		lineEnd := strings.IndexByte(norm[i:], '\n')
		if lineEnd < 0 {
			lineEnd = len(norm)
		} else {
			lineEnd += i
		}
		line := norm[lineStart:lineEnd]
		if bodyOffset, ok := matchRowHeader(line, colSet); ok {
			if curStart >= 0 {
				// Strip the trailing '\n' right before this new Row: header.
				prevEnd := lineStart
				if prevEnd > curStart && norm[prevEnd-1] == '\n' {
					prevEnd--
				}
				rowBodies = append(rowBodies, norm[curStart:prevEnd])
			}
			curStart = lineStart + bodyOffset
		}
		i = lineEnd + 1
	}

	if curStart < 0 {
		return nil, false
	}
	tail := norm[curStart:]
	tail = strings.TrimRight(tail, "\n")
	rowBodies = append(rowBodies, tail)
	return rowBodies, true
}

// matchRowHeader matches `Row: <digits> <validCol>=` at the start of line and returns
// the byte offset where `<validCol>=` begins.
func matchRowHeader(line string, colSet map[string]struct{}) (int, bool) {
	const prefix = "Row:"
	if !strings.HasPrefix(line, prefix) {
		return 0, false
	}
	p := len(prefix)
	for p < len(line) && line[p] == ' ' {
		p++
	}
	digitStart := p
	for p < len(line) && line[p] >= '0' && line[p] <= '9' {
		p++
	}
	if p == digitStart || p >= len(line) || line[p] != ' ' {
		return 0, false
	}
	for p < len(line) && line[p] == ' ' {
		p++
	}
	colStart := p
	eqIdx := strings.IndexByte(line[colStart:], '=')
	if eqIdx <= 0 {
		return 0, false
	}
	colName := line[colStart : colStart+eqIdx]
	if !isValidColumnName(colName, colSet) {
		return 0, false
	}
	return colStart, true
}

func isIdentColumnName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
				return false
			}
		} else {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
	}
	return true
}

func isValidColumnName(name string, colSet map[string]struct{}) bool {
	if name == "" {
		return false
	}
	if len(colSet) > 0 {
		_, ok := colSet[name]
		return ok
	}
	return isIdentColumnName(name)
}

func isFreeTextColumn(name string) bool {
	switch name {
	case "body", "snippet", "subject":
		return true
	default:
		return false
	}
}

type colSpan struct {
	name     string
	valStart int
	colStart int
}

func parseSingleContentRow(chunk string, colSet map[string]struct{}) map[string]string {
	out := make(map[string]string)
	if chunk == "" {
		return out
	}

	// Locate the first `col=` at offset 0.
	firstEq := strings.IndexByte(chunk, '=')
	if firstEq <= 0 {
		return out
	}
	firstCol := chunk[:firstEq]
	if !isValidColumnName(firstCol, colSet) {
		return out
	}

	spans := []colSpan{{
		name:     firstCol,
		colStart: 0,
		valStart: firstEq + 1,
	}}
	seenCols := map[string]bool{firstCol: true}

	inQuotes := false
	// Scan for subsequent unescaped `, <col>=` boundaries outside double-quoted strings.
	for i := firstEq + 1; i < len(chunk); i++ {
		ch := chunk[i]
		if ch == '\\' {
			// Skip escaped character so `\,` or `\"` or `\\` never triggers quote/delimiter flip.
			i++
			continue
		}
		if ch == '"' {
			// Only enter quoted mode if `"` appeared right at the start of the current value
			// AND has a matching closing quote at end-of-row or before `, <col>=`.
			curValStart := spans[len(spans)-1].valStart
			if inQuotes {
				inQuotes = false
			} else if i == curValStart && hasClosingQuoteBoundary(chunk, i, colSet) {
				inQuotes = true
			}
			continue
		}
		if inQuotes {
			continue
		}

		if ch == ',' && i+2 < len(chunk) && chunk[i+1] == ' ' {
			candStart := i + 2
			eqRel := strings.IndexByte(chunk[candStart:], '=')
			if eqRel > 0 {
				candName := chunk[candStart : candStart+eqRel]
				curCol := spans[len(spans)-1].name
				// Inside free-text columns (body/snippet/subject), require candName to be in colSet
				// so text like `, code=1234` inside an SMS body is never misparsed as a column.
				// Outside free-text columns (e.g. siminfo OEM/Android 13+ metadata columns like
				// ehplmns/hplmns), accept any valid unseen SQL column identifier so unknown vendor
				// columns never get swallowed into adjacent scalar fields like mnc_string.
				validNext := isValidColumnName(candName, colSet)
				if !validNext && !isFreeTextColumn(curCol) && isIdentColumnName(candName) {
					validNext = true
				}
				if validNext && !seenCols[candName] {
					seenCols[candName] = true
					spans = append(spans, colSpan{
						name:     candName,
						colStart: i,
						valStart: candStart + eqRel + 1,
					})
					i = candStart + eqRel
				}
			}
		}
	}

	for idx, sp := range spans {
		valEnd := len(chunk)
		if idx+1 < len(spans) {
			valEnd = spans[idx+1].colStart
		}
		rawVal := chunk[sp.valStart:valEnd]
		out[sp.name] = decodeContentFieldValue(rawVal)
	}
	return out
}

func hasClosingQuoteBoundary(chunk string, openIdx int, colSet map[string]struct{}) bool {
	for i := openIdx + 1; i < len(chunk); i++ {
		if chunk[i] == '\\' {
			i++
			continue
		}
		if chunk[i] == '"' {
			if i == len(chunk)-1 {
				return true
			}
			if i+3 < len(chunk) && chunk[i+1] == ',' && chunk[i+2] == ' ' {
				rest := chunk[i+3:]
				if eq := strings.IndexByte(rest, '='); eq > 0 && isValidColumnName(rest[:eq], colSet) {
					return true
				}
			}
			return false
		}
	}
	return false
}

func decodeContentFieldValue(rawVal string) string {
	if rawVal == "NULL" {
		return ""
	}
	// Handle double-quoted field values (supporting multiline content inside quotes).
	if len(rawVal) >= 2 && rawVal[0] == '"' && rawVal[len(rawVal)-1] == '"' && !isTrailingQuoteEscaped(rawVal) {
		return unescapeQuoted(rawVal[1 : len(rawVal)-1])
	}
	// Handle backslash-escaped delimiters (`\,`, `\=`, `\\`) in unquoted values.
	if strings.ContainsRune(rawVal, '\\') {
		var sb strings.Builder
		sb.Grow(len(rawVal))
		for i := 0; i < len(rawVal); i++ {
			if rawVal[i] == '\\' && i+1 < len(rawVal) {
				next := rawVal[i+1]
				switch next {
				case ',', '=', '\\':
					sb.WriteByte(next)
					i++
					continue
				}
			}
			sb.WriteByte(rawVal[i])
		}
		return sb.String()
	}
	return rawVal
}

func isTrailingQuoteEscaped(s string) bool {
	backslashes := 0
	for i := len(s) - 2; i >= 0 && s[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 1
}

func unescapeQuoted(inner string) string {
	var sb strings.Builder
	sb.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			i++
			switch inner[i] {
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case '"', '\\', ',', '=':
				sb.WriteByte(inner[i])
			default:
				sb.WriteByte('\\')
				sb.WriteByte(inner[i])
			}
			continue
		}
		sb.WriteByte(inner[i])
	}
	return sb.String()
}

// ParseSQLiteJSON parses the JSON array emitted by `sqlite3 -json <db> <sql>`.
func ParseSQLiteJSON(raw string) ([]map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []map[string]string{}, nil
	}
	var rawRows []map[string]any
	if err := json.Unmarshal([]byte(trimmed), &rawRows); err != nil {
		return nil, fmt.Errorf("parse sqlite3 json: %w", err)
	}
	rows := make([]map[string]string, 0, len(rawRows))
	for _, r := range rawRows {
		m := make(map[string]string, len(r))
		for k, v := range r {
			if v == nil {
				m[k] = ""
				continue
			}
			switch tv := v.(type) {
			case string:
				m[k] = tv
			case float64:
				if tv == float64(int64(tv)) {
					m[k] = strconv.FormatInt(int64(tv), 10)
				} else {
					m[k] = strconv.FormatFloat(tv, 'f', -1, 64)
				}
			case bool:
				if tv {
					m[k] = "1"
				} else {
					m[k] = "0"
				}
			default:
				m[k] = fmt.Sprintf("%v", tv)
			}
		}
		rows = append(rows, m)
	}
	return rows, nil
}

// ParseSQLiteCSV parses headered RFC 4180 CSV output emitted by `sqlite3 -header -csv <db> <sql>`.
func ParseSQLiteCSV(raw string) ([]map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []map[string]string{}, nil
	}
	r := csv.NewReader(strings.NewReader(raw))
	r.LazyQuotes = true
	r.FieldsPerRecord = -1

	headers, err := r.Read()
	if err == io.EOF {
		return []map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("parse sqlite3 csv header: %w", err)
	}

	var rows []map[string]string
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse sqlite3 csv record: %w", err)
		}
		m := make(map[string]string, len(headers))
		for i, h := range headers {
			if i < len(rec) {
				if rec[i] == "NULL" {
					m[h] = ""
				} else {
					m[h] = rec[i]
				}
			} else {
				m[h] = ""
			}
		}
		rows = append(rows, m)
	}
	if rows == nil {
		rows = []map[string]string{}
	}
	return rows, nil
}

func firstNonEmpty(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != "" {
			return v
		}
	}
	return ""
}

func parseIntDefault(s string, def int) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

func parseInt64Default(s string, def int64) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func parseBoolFlag(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	return s == "1" || s == "true"
}

func isExplicitlyFalse(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	return s == "0" || s == "false"
}

func mapSIMRow(row map[string]string) (domain.SIMSubscription, bool) {
	subID := parseIntDefault(firstNonEmpty(row, "_id", "sub_id", "subscription_id"), -1)
	if subID <= 0 {
		return domain.SIMSubscription{}, false
	}
	slotIndex := parseIntDefault(firstNonEmpty(row, "sim_id", "slot_index", "sim_slot_index"), -1)
	displayName := firstNonEmpty(row, "display_name")
	carrierName := firstNonEmpty(row, "carrier_name")
	if displayName == "" {
		displayName = carrierName
	}
	number := firstNonEmpty(row, "number", "phone_number_source_ims", "phone_number_source_carrier", "phone_number_source_uicc")
	iccid := firstNonEmpty(row, "icc_id", "iccid", "card_id")

	mccMnc := firstNonEmpty(row, "mcc_mnc")
	if mccMnc == "" {
		mcc := firstNonEmpty(row, "mcc_string", "mcc")
		mnc := firstNonEmpty(row, "mnc_string", "mnc")
		if mcc != "" && mcc != "0" {
			if mnc != "" {
				// Pad numeric 1-digit MNC to 2 digits if mcc_string wasn't present.
				if row["mnc_string"] == "" && len(mnc) == 1 {
					mnc = "0" + mnc
				}
				mccMnc = mcc + mnc
			} else {
				mccMnc = mcc
			}
		}
	}

	isEmbedded := parseBoolFlag(firstNonEmpty(row, "is_embedded"))

	// In Android siminfo, sim_id >= 0 is the active physical/eSIM slot index unless explicitly inactive.
	isActive := slotIndex >= 0
	if rawActive, ok := row["is_active"]; ok && rawActive != "" {
		isActive = !isExplicitlyFalse(rawActive)
	} else if uiccEnabled, ok := row["uicc_applications_enabled"]; ok && uiccEnabled != "" {
		if isExplicitlyFalse(uiccEnabled) {
			isActive = false
		}
	}

	return domain.SIMSubscription{
		SubID:       subID,
		SlotIndex:   slotIndex,
		DisplayName: displayName,
		CarrierName: carrierName,
		Number:      number,
		ICCID:       iccid,
		MCCMNC:      mccMnc,
		IsEmbedded:  isEmbedded,
		IsActive:    isActive,
	}, true
}

func mapSMSRow(row map[string]string) (domain.SMSMessage, bool) {
	id := parseInt64Default(row["_id"], 0)
	if id <= 0 {
		return domain.SMSMessage{}, false
	}
	typ := parseIntDefault(row["type"], domain.SMSTypeInbox)
	box := domain.SMSBoxFromType(typ)
	status := parseIntDefault(row["status"], domain.SMSStatusNone)

	return domain.SMSMessage{
		ID:            id,
		ThreadID:      parseInt64Default(row["thread_id"], 0),
		Address:       row["address"],
		Date:          parseInt64Default(row["date"], 0),
		DateSent:      parseInt64Default(row["date_sent"], 0),
		Read:          parseBoolFlag(row["read"]),
		Seen:          parseBoolFlag(row["seen"]),
		Type:          typ,
		Box:           box,
		Status:        status,
		Body:          row["body"],
		Subject:       row["subject"],
		ServiceCenter: row["service_center"],
		SubID:         parseIntDefault(firstNonEmpty(row, "sub_id", "sim_id", "phone_id"), 0),
		Locked:        parseBoolFlag(row["locked"]),
		ErrorCode:     parseIntDefault(row["error_code"], 0),
	}, true
}

// cleanDialableDestination strips visual separators (spaces, hyphens, parentheses, dots)
// while validating that the destination contains only valid GSM dialable characters
// and does not begin with a leading dash.
func cleanDialableDestination(dest string) string {
	s := strings.TrimSpace(dest)
	if s == "" || strings.HasPrefix(s, "-") {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i, r := range s {
		if unicode.IsControl(r) {
			return ""
		}
		switch {
		case r == '+' && i == 0:
			sb.WriteRune(r)
		case (r >= '0' && r <= '9') || r == '*' || r == '#':
			sb.WriteRune(r)
		case r == ' ' || r == '-' || r == '(' || r == ')' || r == '.':
			continue
		default:
			return ""
		}
	}
	out := sb.String()
	if out == "+" || out == "" {
		return ""
	}
	return out
}

// ValidateDestination validates an outbound SMS recipient address and returns its normalized dialable form.
func ValidateDestination(to string) (string, error) {
	trimmed := strings.TrimSpace(to)
	if trimmed == "" {
		return "", domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "destination address 'to' is required")
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("invalid destination address %q: must not start with '-'", to))
	}
	cleaned := cleanDialableDestination(trimmed)
	if cleaned == "" {
		return "", domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("invalid destination address %q", to))
	}
	digits := strings.TrimPrefix(cleaned, "+")
	if len(digits) < 1 || len(digits) > 20 {
		return "", domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("destination address %q length out of range", to))
	}
	return cleaned, nil
}

// NormalizeAddress normalizes phone numbers for thread/filter matching while preserving alphanumeric sender IDs.
func NormalizeAddress(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if cleaned := cleanDialableDestination(trimmed); cleaned != "" {
		return cleaned
	}
	return strings.ToLower(trimmed)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

func sqlQuote(s string) string {
	clean := strings.ReplaceAll(s, "\x00", "")
	return "'" + strings.ReplaceAll(clean, "'", "''") + "'"
}
