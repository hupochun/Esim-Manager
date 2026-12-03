package apdu

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"esim-manager/internal/domain"
)

const DriverNameATSerial = "at-serial"

var DefaultATDevicePaths = []string{
	"/dev/smd7",
	"/dev/smd11",
	"/dev/umts_ATC0",
	"/dev/radio/atci1",
	"/dev/ttyUSB2",
	"/dev/ttyUSB0",
	"/dev/ttyACM0",
}

// ATExchanger abstracts an AT command channel returning lines prior to final OK / ERROR / +CME ERROR.
type ATExchanger interface {
	SendAT(ctx context.Context, command string) ([]string, error)
	Close() error
}

// ATExchangerOpener opens an ATExchanger for a modem device node path.
type ATExchangerOpener func(devicePath string, timeout time.Duration) (ATExchanger, error)

// ATSerialDriver implements 3GPP TS 27.007 logical-channel APDU transport via AT+CCHO, AT+CGLA, and AT+CCHC.
type ATSerialDriver struct {
	DevicePaths []string
	Timeout     time.Duration
	Opener      ATExchangerOpener
}

// NewATSerialDriver creates an AT command serial APDU driver probing standard Android/USB modem nodes.
func NewATSerialDriver(devicePaths []string) *ATSerialDriver {
	paths := append([]string(nil), devicePaths...)
	if len(paths) == 0 {
		paths = append([]string(nil), DefaultATDevicePaths...)
	}
	return &ATSerialDriver{
		DevicePaths: paths,
		Timeout:     5 * time.Second,
		Opener:      openFileATExchanger,
	}
}

func (d *ATSerialDriver) Name() string { return DriverNameATSerial }

func (d *ATSerialDriver) timeout() time.Duration {
	if d.Timeout <= 0 {
		return 5 * time.Second
	}
	return d.Timeout
}

type fileATExchanger struct {
	mu     sync.Mutex
	file   *os.File
	reader *bufio.Reader
	closed bool
}

func openFileATExchanger(devicePath string, timeout time.Duration) (ATExchanger, error) {
	info, err := os.Stat(devicePath)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory", devicePath)
	}
	f, err := os.OpenFile(devicePath, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	if timeout > 0 {
		_ = f.SetDeadline(time.Now().Add(timeout))
	}
	return &fileATExchanger{
		file:   f,
		reader: bufio.NewReader(f),
	}, nil
}

func (e *fileATExchanger) SendAT(ctx context.Context, command string) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		return nil, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "AT serial port closed")
	}
	deadline := time.Now().Add(5 * time.Second)
	if dl, ok := ctx.Deadline(); ok {
		deadline = dl
	}
	_ = e.file.SetDeadline(deadline)

	cmdTrimmed := strings.TrimSpace(command)
	if _, err := io.WriteString(e.file, cmdTrimmed+"\r\n"); err != nil {
		return nil, fmt.Errorf("write AT command %q: %w", cmdTrimmed, err)
	}

	var lines []string
	for {
		if err := ctx.Err(); err != nil {
			return lines, err
		}
		line, err := e.reader.ReadString('\n')
		if err != nil {
			return lines, fmt.Errorf("read AT response for %q: %w", cmdTrimmed, err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.EqualFold(trimmed, cmdTrimmed) {
			continue
		}
		if trimmed == "OK" {
			return lines, nil
		}
		if trimmed == "ERROR" || strings.HasPrefix(trimmed, "+CME ERROR:") || strings.HasPrefix(trimmed, "+CMS ERROR:") {
			return lines, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
				fmt.Sprintf("AT command %s failed: %s", cmdTrimmed, trimmed))
		}
		lines = append(lines, trimmed)
	}
}

func (e *fileATExchanger) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	return e.file.Close()
}

func formatATChannelID(idx int) string {
	return fmt.Sprintf("at-modem-%d", idx)
}

func (d *ATSerialDriver) resolvePathByChannelID(channelID string) (string, int, bool) {
	for i, p := range d.DevicePaths {
		if formatATChannelID(i) == channelID {
			return p, i, true
		}
	}
	return "", -1, false
}

func (d *ATSerialDriver) DiscoverSlots(ctx context.Context) ([]domain.EuiccChannel, error) {
	opener := d.Opener
	if opener == nil {
		opener = openFileATExchanger
	}
	var out []domain.EuiccChannel
	for i, devPath := range d.DevicePaths {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		ex, err := opener(devPath, d.timeout())
		if err != nil {
			continue
		}
		_, probeErr := ex.SendAT(ctx, "AT+CCHO=?")
		_ = ex.Close()
		ch := domain.EuiccChannel{
			ChannelID:     formatATChannelID(i),
			Label:         fmt.Sprintf("AT Modem (%s)", devPath),
			Driver:        DriverNameATSerial,
			SlotID:        200 + i,
			PortID:        0,
			IsInternal:    false,
			IsRemovable:   true,
			MEPSupported:  false,
			Available:     probeErr == nil,
			StatusMessage: "ready",
		}
		if probeErr != nil {
			ch.StatusMessage = probeErr.Error()
		}
		out = append(out, ch)
	}
	return out, nil
}

func (d *ATSerialDriver) CompatibilityCheck(ctx context.Context, isdrAIDs []string) ([]domain.CompatibilityReport, error) {
	opener := d.Opener
	if opener == nil {
		opener = openFileATExchanger
	}
	var reports []domain.CompatibilityReport
	for i, devPath := range d.DevicePaths {
		ex, err := opener(devPath, d.timeout())
		if err != nil {
			continue
		}
		chID := formatATChannelID(i)
		rep := domain.CompatibilityReport{
			Driver:    DriverNameATSerial,
			Target:    devPath,
			ChannelID: chID,
			Available: true,
		}
		_, cchoErr := ex.SendAT(ctx, "AT+CCHO=?")
		_ = ex.Close()
		if cchoErr != nil {
			rep.Reason = cchoErr.Error()
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "at_ccho_support",
				Passed: false,
				Detail: cchoErr.Error(),
			})
			reports = append(reports, rep)
			continue
		}
		rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
			Name:   "at_ccho_support",
			Passed: true,
			Detail: "AT+CCHO=? OK",
		})
		var selected string
		for _, aidHex := range isdrAIDs {
			_, aidBytes, pErr := ParseValidateAID(aidHex)
			if pErr != nil {
				continue
			}
			lch, oErr := d.OpenChannel(ctx, chID, aidBytes)
			if oErr == nil {
				selected = aidHex
				_ = lch.Close(ctx)
				break
			}
		}
		if selected != "" {
			rep.Supported = true
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "isdr_select_ccho",
				Passed: true,
				Detail: "opened logical session for " + selected,
			})
		} else {
			rep.Reason = "AT+CCHO rejected ISD-R AID"
			rep.Checks = append(rep.Checks, domain.CompatibilityCheckItem{
				Name:   "isdr_select_ccho",
				Passed: false,
				Detail: rep.Reason,
			})
		}
		reports = append(reports, rep)
	}

	if len(reports) == 0 {
		reports = append(reports, domain.CompatibilityReport{
			Driver:    DriverNameATSerial,
			Target:    strings.Join(d.DevicePaths, ","),
			Available: false,
			Supported: false,
			Reason:    "no accessible AT serial modem nodes",
		})
	}
	return reports, nil
}

// ParseATCCHOResponse extracts the integer session ID from "+CCHO: <sessionid>".
func ParseATCCHOResponse(lines []string) (int, error) {
	for _, line := range lines {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToUpper(s), "+CCHO:") {
			val := strings.TrimSpace(s[len("+CCHO:"):])
			// Some modems return "+CCHO: 1,9000"
			if idx := strings.IndexByte(val, ','); idx >= 0 {
				val = strings.TrimSpace(val[:idx])
			}
			id, err := strconv.Atoi(val)
			if err != nil {
				return 0, domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "malformed +CCHO session ID", err)
			}
			return id, nil
		}
		// Fallback for modems printing bare session integer line
		if id, err := strconv.Atoi(s); err == nil && id > 0 {
			return id, nil
		}
	}
	return 0, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "missing +CCHO session ID in AT response")
}

// ParseATCGLAResponse extracts raw response bytes (including SW1/SW2) from `+CGLA: <len>,"<hex>"`.
func ParseATCGLAResponse(lines []string) ([]byte, error) {
	for _, line := range lines {
		s := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToUpper(s), "+CGLA:") {
			continue
		}
		rest := strings.TrimSpace(s[len("+CGLA:"):])
		comma := strings.IndexByte(rest, ',')
		if comma < 0 {
			return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "malformed +CGLA response (missing comma)")
		}
		hexPart := strings.TrimSpace(rest[comma+1:])
		hexPart = strings.Trim(hexPart, "\"'")
		raw, err := hex.DecodeString(hexPart)
		if err != nil {
			return nil, domain.WrapError(domain.ErrAPDU, domain.CodeAPDU, "invalid hex in +CGLA response", err)
		}
		return raw, nil
	}
	return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "missing +CGLA line in AT response")
}

func (d *ATSerialDriver) OpenChannel(ctx context.Context, channelID string, aid []byte) (LogicalChannel, error) {
	devPath, _, ok := d.resolvePathByChannelID(channelID)
	if !ok {
		return nil, domain.NewError(domain.ErrNotFound, domain.CodeNotFound,
			fmt.Sprintf("AT channel %q not found", channelID))
	}
	opener := d.Opener
	if opener == nil {
		opener = openFileATExchanger
	}
	ex, err := opener(devPath, d.timeout())
	if err != nil {
		return nil, domain.WrapError(domain.ErrUnavailable, domain.CodeUnavailable, "open AT modem port", err)
	}
	_, _ = ex.SendAT(ctx, "ATE0")

	aidHex := strings.ToUpper(hex.EncodeToString(aid))
	lines, err := ex.SendAT(ctx, fmt.Sprintf("AT+CCHO=%q", aidHex))
	if err != nil {
		_ = ex.Close()
		return nil, err
	}
	sessID, err := ParseATCCHOResponse(lines)
	if err != nil {
		_ = ex.Close()
		return nil, err
	}
	return &atLogicalChannel{
		ex:          ex,
		sessionID:   sessID,
		selectedAID: aidHex,
	}, nil
}

func (d *ATSerialDriver) RefreshSlot(ctx context.Context, channelID string) error {
	devPath, _, ok := d.resolvePathByChannelID(channelID)
	if !ok {
		return nil
	}
	opener := d.Opener
	if opener == nil {
		opener = openFileATExchanger
	}
	ex, err := opener(devPath, d.timeout())
	if err != nil {
		return err
	}
	defer ex.Close()
	_, err = ex.SendAT(ctx, "AT+CFUN=1,1")
	return err
}

type atLogicalChannel struct {
	mu          sync.Mutex
	ex          ATExchanger
	sessionID   int
	selectedAID string
	closed      bool
}

func (c *atLogicalChannel) ChannelNumber() int     { return c.sessionID }
func (c *atLogicalChannel) SelectedAID() string    { return c.selectedAID }
func (c *atLogicalChannel) SelectResponse() []byte { return nil }

func (c *atLogicalChannel) Transmit(ctx context.Context, command []byte) ([]byte, byte, byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, 0, 0, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "AT logical channel closed")
	}
	cmdHex := strings.ToUpper(hex.EncodeToString(command))
	// 3GPP TS 27.007 §8.43: AT+CGLA=<sessionid>,<length>,"<command>" where <length> is number of hex characters (len*2).
	atCmd := fmt.Sprintf("AT+CGLA=%d,%d,%q", c.sessionID, len(cmdHex), cmdHex)
	lines, err := c.ex.SendAT(ctx, atCmd)
	if err != nil {
		return nil, 0, 0, err
	}
	rawResp, err := ParseATCGLAResponse(lines)
	if err != nil {
		return nil, 0, 0, err
	}
	return SplitStatusWord(rawResp)
}

func (c *atLogicalChannel) Close(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _ = c.ex.SendAT(closeCtx, fmt.Sprintf("AT+CCHC=%d", c.sessionID))
	cancel()
	return c.ex.Close()
}
