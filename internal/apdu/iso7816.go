package apdu

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"esim-manager/internal/domain"
)

const (
	// DefaultStoreDataChunkSize is the maximum data payload per STORE DATA APDU (<= 255 bytes per ISO 7816-4 short Lc).
	DefaultStoreDataChunkSize = 240

	insSelect        byte = 0xA4
	insManageChannel byte = 0x70
	insGetResponse   byte = 0xC0
	insStoreData     byte = 0xE2

	// GlobalPlatform 2.3 §11.11.2 / GSMA SGP.22 §5.7.1 STORE DATA P1 flags (BER-TLV structured data):
	// bit 7 = 0 -> 0x11 (more blocks follow); bit 7 = 1 -> 0x91 (last or only block).
	p1StoreDataMore byte = 0x11
	p1StoreDataLast byte = 0x91
)

// EncodeChannelCLA encodes an ISO 7816-4 logical channel number (0..19) into baseCLA (0x00 or 0x80).
func EncodeChannelCLA(baseCLA byte, channel int) (byte, error) {
	if channel < 0 || channel > 19 {
		return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("logical channel %d out of ISO 7816-4 range 0..19", channel))
	}
	if channel <= 3 {
		return (baseCLA & 0xFC) | byte(channel), nil
	}
	// Extended logical channel 4..19: bit 6 (0x40) set, bits 3..0 = channel - 4.
	return (baseCLA & 0xB0) | 0x40 | byte(channel-4), nil
}

// DecodeChannelFromCLA extracts the logical channel number (0..19) and unmasked base CLA (0x00 or 0x80).
func DecodeChannelFromCLA(cla byte) (baseCLA byte, channel int) {
	if (cla & 0x40) == 0 {
		return cla & 0xFC, int(cla & 0x03)
	}
	return cla & 0xB0, int(cla&0x0F) + 4
}

// SplitStatusWord splits a raw APDU response ending in [SW1, SW2] into (data, sw1, sw2).
func SplitStatusWord(raw []byte) ([]byte, byte, byte, error) {
	if len(raw) < 2 {
		return nil, 0, 0, domain.NewError(domain.ErrAPDU, domain.CodeAPDU,
			fmt.Sprintf("APDU response shorter than 2 status bytes (len=%d)", len(raw)))
	}
	n := len(raw)
	data := make([]byte, n-2)
	copy(data, raw[:n-2])
	return data, raw[n-2], raw[n-1], nil
}

// TransmitES10 sends an SGP.22 ES10x command payload using ISO 7816-4 STORE DATA (80 E2) command
// chunking (P1=0x11 for intermediate blocks, P1=0x91 for final/only block) and GET RESPONSE (00 C0)
// response chaining whenever the card returns SW1=0x61 (or SW1=0x6C wrong Le).
func TransmitES10(ctx context.Context, ch LogicalChannel, payload []byte, chunkSize int) ([]byte, error) {
	if ch == nil {
		return nil, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "nil APDU logical channel")
	}
	if chunkSize <= 0 || chunkSize > 255 {
		chunkSize = DefaultStoreDataChunkSize
	}

	// Determine CLA channel bits: logical-channel drivers (QMI/AT/OMAPI) virtualize channel to 0 in APDU payload
	// unless RawCLAChannel() is requested via ChannelNumber on raw TPDU transports.
	claChannel := 0
	if rawCh, ok := ch.(interface{ UsesRawCLAChannel() bool }); ok && rawCh.UsesRawCLAChannel() {
		claChannel = ch.ChannelNumber()
	}

	storeCLA, err := EncodeChannelCLA(0x80, claChannel)
	if err != nil {
		return nil, err
	}
	isoCLA, err := EncodeChannelCLA(0x00, claChannel)
	if err != nil {
		return nil, err
	}

	var chunks [][]byte
	if len(payload) == 0 {
		chunks = [][]byte{{}}
	} else {
		for off := 0; off < len(payload); off += chunkSize {
			end := min(off+chunkSize, len(payload))
			chunks = append(chunks, payload[off:end])
		}
	}

	var respBuf []byte
	for i, chunk := range chunks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		isLast := i == len(chunks)-1
		p1 := p1StoreDataMore
		if isLast {
			p1 = p1StoreDataLast
		}
		p2 := byte(i & 0xFF)

		cmd := make([]byte, 0, 5+len(chunk))
		cmd = append(cmd, storeCLA, insStoreData, p1, p2, byte(len(chunk)))
		cmd = append(cmd, chunk...)

		data, sw1, sw2, err := ch.Transmit(ctx, cmd)
		if err != nil {
			return nil, err
		}
		if len(data) > 0 {
			respBuf = append(respBuf, data...)
		}

		if !isLast {
			if sw1 != 0x90 || sw2 != 0x00 {
				return nil, domain.NewAPDUError(sw1, sw2,
					fmt.Sprintf("STORE DATA intermediate block %d failed", i))
			}
			continue
		}

		// Final block: handle 61 XX (more response bytes available) and 6C XX (exact Le retry).
		lastSent := cmd
		const maxResponseFrames = 512
		for frame := 0; frame < maxResponseFrames; frame++ {
			if sw1 == 0x90 && sw2 == 0x00 {
				return respBuf, nil
			}
			if sw1 == 0x61 {
				getResp := []byte{isoCLA, insGetResponse, 0x00, 0x00, sw2}
				lastSent = getResp
				more, nsw1, nsw2, gErr := ch.Transmit(ctx, getResp)
				if gErr != nil {
					return nil, gErr
				}
				if len(more) > 0 {
					respBuf = append(respBuf, more...)
				}
				sw1, sw2 = nsw1, nsw2
				continue
			}
			if sw1 == 0x6C {
				// Per ISO 7816-4, 6C XX instructs retrying the previous command with Le = XX.
				var retry []byte
				if len(lastSent) >= 2 && lastSent[1] == insGetResponse {
					retry = []byte{isoCLA, insGetResponse, 0x00, 0x00, sw2}
				} else {
					retry = make([]byte, len(cmd)+1)
					copy(retry, cmd)
					retry[len(cmd)] = sw2
				}
				lastSent = retry
				more, nsw1, nsw2, gErr := ch.Transmit(ctx, retry)
				if gErr != nil {
					return nil, gErr
				}
				if len(more) > 0 {
					respBuf = append(respBuf, more...)
				}
				sw1, sw2 = nsw1, nsw2
				continue
			}
			return nil, domain.NewAPDUError(sw1, sw2, "ES10 STORE DATA command rejected by eUICC")
		}
		return nil, domain.NewError(domain.ErrAPDU, domain.CodeAPDU, "exceeded maximum GET RESPONSE chaining frames")
	}

	return respBuf, nil
}

// RawCardExchanger represents a low-level full-card APDU transport (such as USB CCID or raw Mock card)
// where MANAGE CHANNEL (00 70) and SELECT by AID (00 A4 04 00) are executed directly by ISO 7816-4 APDUs.
type RawCardExchanger interface {
	ExchangeAPDU(ctx context.Context, cmd []byte) ([]byte, error)
	CloseCard() error
}

// RawISO7816Channel implements LogicalChannel over a RawCardExchanger.
type RawISO7816Channel struct {
	card        RawCardExchanger
	channelNum  int
	selectedAID string
	selectResp  []byte
	closed      bool
}

// OpenRawISO7816Channel opens a logical channel via MANAGE CHANNEL (falling back to basic channel 0 if
// single-channel card returns 6881/6A81) and selects the given AID via SELECT (00 A4 04 00).
func OpenRawISO7816Channel(ctx context.Context, card RawCardExchanger, aid []byte) (*RawISO7816Channel, error) {
	if card == nil {
		return nil, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "nil raw card exchanger")
	}
	if len(aid) < 5 || len(aid) > 16 {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "AID length must be 5..16 bytes")
	}

	chNum := 0
	allocatedDynamic := false

	// MANAGE CHANNEL (OPEN): 00 70 00 00 01
	rawOpen, err := card.ExchangeAPDU(ctx, []byte{0x00, insManageChannel, 0x00, 0x00, 0x01})
	if err != nil {
		_ = card.CloseCard()
		return nil, err
	}
	openData, sw1, sw2, err := SplitStatusWord(rawOpen)
	if err != nil {
		_ = card.CloseCard()
		return nil, err
	}
	if sw1 == 0x90 && sw2 == 0x00 && len(openData) >= 1 {
		chNum = int(openData[0])
		allocatedDynamic = chNum > 0
	} else if sw1 == 0x68 && sw2 == 0x81 || sw1 == 0x6A && sw2 == 0x81 {
		// Logical channels not supported; fall back to basic channel 0.
		chNum = 0
	} else {
		_ = card.CloseCard()
		return nil, domain.NewAPDUError(sw1, sw2, "MANAGE CHANNEL (OPEN) failed")
	}

	selCLA, err := EncodeChannelCLA(0x00, chNum)
	if err != nil {
		_ = card.CloseCard()
		return nil, err
	}

	// SELECT by DF Name (AID): CLA A4 04 00 <Lc> <AID>
	selCmd := make([]byte, 0, 5+len(aid))
	selCmd = append(selCmd, selCLA, insSelect, 0x04, 0x00, byte(len(aid)))
	selCmd = append(selCmd, aid...)

	rawSel, err := card.ExchangeAPDU(ctx, selCmd)
	if err != nil {
		if allocatedDynamic {
			_, _ = card.ExchangeAPDU(ctx, []byte{0x00, insManageChannel, 0x80, byte(chNum), 0x00})
		}
		_ = card.CloseCard()
		return nil, err
	}
	selData, sw1, sw2, err := SplitStatusWord(rawSel)
	if err != nil {
		if allocatedDynamic {
			_, _ = card.ExchangeAPDU(ctx, []byte{0x00, insManageChannel, 0x80, byte(chNum), 0x00})
		}
		_ = card.CloseCard()
		return nil, err
	}
	for sw1 == 0x61 {
		rawMore, mErr := card.ExchangeAPDU(ctx, []byte{selCLA, insGetResponse, 0x00, 0x00, sw2})
		if mErr != nil {
			break
		}
		more, nsw1, nsw2, sErr := SplitStatusWord(rawMore)
		if sErr != nil {
			break
		}
		selData = append(selData, more...)
		sw1, sw2 = nsw1, nsw2
	}

	if sw1 != 0x90 || sw2 != 0x00 {
		if allocatedDynamic {
			_, _ = card.ExchangeAPDU(ctx, []byte{0x00, insManageChannel, 0x80, byte(chNum), 0x00})
		}
		_ = card.CloseCard()
		return nil, domain.NewAPDUError(sw1, sw2, fmt.Sprintf("SELECT AID %X failed", aid))
	}

	return &RawISO7816Channel{
		card:        card,
		channelNum:  chNum,
		selectedAID: strings.ToUpper(hex.EncodeToString(aid)),
		selectResp:  selData,
	}, nil
}

func (c *RawISO7816Channel) ChannelNumber() int    { return c.channelNum }
func (c *RawISO7816Channel) SelectedAID() string   { return c.selectedAID }
func (c *RawISO7816Channel) SelectResponse() []byte { return append([]byte(nil), c.selectResp...) }
func (c *RawISO7816Channel) UsesRawCLAChannel() bool { return true }

func (c *RawISO7816Channel) Transmit(ctx context.Context, command []byte) ([]byte, byte, byte, error) {
	if c.closed {
		return nil, 0, 0, domain.NewError(domain.ErrUnavailable, domain.CodeUnavailable, "logical channel already closed")
	}
	raw, err := c.card.ExchangeAPDU(ctx, command)
	if err != nil {
		return nil, 0, 0, err
	}
	return SplitStatusWord(raw)
}

func (c *RawISO7816Channel) Close(ctx context.Context) error {
	if c.closed {
		return nil
	}
	c.closed = true
	if c.channelNum > 0 {
		_, _ = c.card.ExchangeAPDU(ctx, []byte{0x00, insManageChannel, 0x80, byte(c.channelNum), 0x00})
	}
	return c.card.CloseCard()
}

// tracedLogicalChannel wraps any LogicalChannel to record every Transmit and Close into TraceLogger.
type tracedLogicalChannel struct {
	inner     LogicalChannel
	channelID string
	logger    *TraceLogger
	unlock    func()
	closed    bool
}

func wrapTracedChannel(inner LogicalChannel, channelID string, logger *TraceLogger, unlock func()) LogicalChannel {
	return &tracedLogicalChannel{
		inner:     inner,
		channelID: channelID,
		logger:    logger,
		unlock:    unlock,
	}
}

func (t *tracedLogicalChannel) ChannelNumber() int     { return t.inner.ChannelNumber() }
func (t *tracedLogicalChannel) SelectedAID() string    { return t.inner.SelectedAID() }
func (t *tracedLogicalChannel) SelectResponse() []byte { return t.inner.SelectResponse() }

func (t *tracedLogicalChannel) UsesRawCLAChannel() bool {
	if r, ok := t.inner.(interface{ UsesRawCLAChannel() bool }); ok {
		return r.UsesRawCLAChannel()
	}
	return false
}

func (t *tracedLogicalChannel) Transmit(ctx context.Context, command []byte) ([]byte, byte, byte, error) {
	start := time.Now()
	data, sw1, sw2, err := t.inner.Transmit(ctx, command)
	dur := time.Since(start)
	label := describeAPDUCommand(command)
	t.logger.RecordExchange(t.channelID, label, command, data, sw1, sw2, dur, err)
	return data, sw1, sw2, err
}

func (t *tracedLogicalChannel) Close(ctx context.Context) error {
	if t.closed {
		return nil
	}
	t.closed = true
	err := t.inner.Close(ctx)
	if t.unlock != nil {
		t.unlock()
	}
	return err
}

func describeAPDUCommand(cmd []byte) string {
	if len(cmd) < 4 {
		return "RAW APDU"
	}
	ins := cmd[1]
	p1 := cmd[2]
	p2 := cmd[3]
	switch ins {
	case insSelect:
		return "SELECT AID"
	case insManageChannel:
		if p1 == 0x80 {
			return fmt.Sprintf("MANAGE CHANNEL CLOSE (%d)", p2)
		}
		return "MANAGE CHANNEL OPEN"
	case insGetResponse:
		return fmt.Sprintf("GET RESPONSE (Le=%d)", cmd[len(cmd)-1])
	case insStoreData:
		if p1 == p1StoreDataMore {
			return fmt.Sprintf("STORE DATA [MORE seq=%d]", p2)
		}
		if len(cmd) >= 7 && cmd[5] == 0xBF {
			return fmt.Sprintf("STORE DATA [BF%02X seq=%d]", cmd[6], p2)
		}
		return fmt.Sprintf("STORE DATA [LAST seq=%d]", p2)
	default:
		return fmt.Sprintf("APDU INS=%02X", ins)
	}
}
