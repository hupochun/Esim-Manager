//go:build linux

package apdu

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"
)

const afQIPCRTR = 42

// Linux <linux/qrtr.h> struct sockaddr_qrtr (12 bytes across 32-bit and 64-bit Linux):
type sockaddrQRTR struct {
	Family uint16
	Pad    uint16
	Node   uint32
	Port   uint32
}

type linuxQRTRTransport struct {
	fd      int
	srvNode uint32
	srvPort uint32
	closed  bool
}

func qrtrEffectiveDeadline(ctx context.Context, timeout time.Duration) time.Time {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dl := time.Now().Add(timeout)
	if ctx != nil {
		if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
			return cdl
		}
	}
	return dl
}

func setQRTRSockTimeout(fd int, opt int, rem time.Duration) {
	// Never pass 0 timeval to SO_RCVTIMEO/SO_SNDTIMEO because Linux treats {0,0} as infinite timeout.
	if rem < time.Millisecond {
		rem = time.Millisecond
	}
	tv := syscall.NsecToTimeval(rem.Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, opt, &tv)
}

func qrtrSendtoWithRetry(ctx context.Context, fd int, payload []byte, addr *sockaddrQRTR, deadline time.Time) error {
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return context.DeadlineExceeded
		}
		setQRTRSockTimeout(fd, syscall.SO_SNDTIMEO, rem)
		err := qrtrSendto(fd, payload, addr)
		if err != nil && errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

func qrtrRecvfromWithRetry(ctx context.Context, fd int, buf []byte, from *sockaddrQRTR, deadline time.Time) (int, error) {
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return 0, context.DeadlineExceeded
		}
		setQRTRSockTimeout(fd, syscall.SO_RCVTIMEO, rem)
		n, err := qrtrRecvfrom(fd, buf, from)
		if err != nil && errors.Is(err, syscall.EINTR) {
			continue
		}
		return n, err
	}
}

func dialLinuxQRTRUIM(ctx context.Context, timeout time.Duration) (QMIPacketTransport, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	fd, err := syscall.Socket(afQIPCRTR, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socket(AF_QIPCRTR): %w", err)
	}

	deadline := qrtrEffectiveDeadline(ctx, timeout)

	// Send QRTR_TYPE_NEW_LOOKUP (20-byte qrtr_ctrl_pkt) to control port (port=0xFFFFFFFE)
	lookup := make([]byte, 20)
	binary.LittleEndian.PutUint32(lookup[0:4], QRTRTypeNewLookup)
	binary.LittleEndian.PutUint32(lookup[4:8], QMIServiceUIM)
	binary.LittleEndian.PutUint32(lookup[8:12], 0) // any version/instance
	binary.LittleEndian.PutUint32(lookup[12:16], 0)
	binary.LittleEndian.PutUint32(lookup[16:20], 0)

	// Query local QRTR node ID via getsockname(fd), falling back to Node 1 (standard Linux net/qrtr local node).
	ctrlNode := uint32(1)
	var localAddr sockaddrQRTR
	for attempt := 0; attempt < 8; attempt++ {
		gErr := qrtrGetsockname(fd, &localAddr)
		if gErr != nil && errors.Is(gErr, syscall.EINTR) {
			continue
		}
		if gErr == nil && localAddr.Node != 0 && localAddr.Node != 0xFFFFFFFF {
			ctrlNode = localAddr.Node
		}
		break
	}

	ctrlAddr := sockaddrQRTR{
		Family: afQIPCRTR,
		Node:   ctrlNode,
		Port:   QRTRControlPort,
	}
	if err := qrtrSendtoWithRetry(ctx, fd, lookup, &ctrlAddr, deadline); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("QRTR lookup sendto: %w", err)
	}

	buf := make([]byte, 256)
	var srvNode, srvPort uint32
	found := false

	for time.Now().Before(deadline) {
		var from sockaddrQRTR
		n, rErr := qrtrRecvfromWithRetry(ctx, fd, buf, &from, deadline)
		if rErr != nil {
			_ = syscall.Close(fd)
			return nil, fmt.Errorf("QRTR lookup recvfrom: %w", rErr)
		}
		if n < 20 {
			continue
		}
		pktType := binary.LittleEndian.Uint32(buf[0:4])
		service := binary.LittleEndian.Uint32(buf[4:8])
		node := binary.LittleEndian.Uint32(buf[12:16])
		port := binary.LittleEndian.Uint32(buf[16:20])
		if pktType == QRTRTypeNewServer {
			if service == 0 && node == 0 && port == 0 {
				// End-of-lookup sentinel packet
				break
			}
			if service == QMIServiceUIM && port != 0 {
				srvNode = node
				srvPort = port
				found = true
				break
			}
		}
	}

	if !found {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("QMI UIM service (0x%02X) not found on AF_QIPCRTR bus", QMIServiceUIM)
	}

	return &linuxQRTRTransport{
		fd:      fd,
		srvNode: srvNode,
		srvPort: srvPort,
	}, nil
}

func (t *linuxQRTRTransport) SendQMI(ctx context.Context, payload []byte) error {
	deadline := qrtrEffectiveDeadline(ctx, 5*time.Second)
	dst := sockaddrQRTR{
		Family: afQIPCRTR,
		Node:   t.srvNode,
		Port:   t.srvPort,
	}
	return qrtrSendtoWithRetry(ctx, t.fd, payload, &dst, deadline)
}

func (t *linuxQRTRTransport) RecvQMI(ctx context.Context, timeout time.Duration) ([]byte, error) {
	deadline := qrtrEffectiveDeadline(ctx, timeout)
	buf := make([]byte, 8192)
	for {
		var from sockaddrQRTR
		n, err := qrtrRecvfromWithRetry(ctx, t.fd, buf, &from, deadline)
		if err != nil {
			return nil, err
		}
		// Ignore control port notifications arriving after initial lookup.
		if from.Port == QRTRControlPort {
			continue
		}
		out := make([]byte, n)
		copy(out, buf[:n])
		return out, nil
	}
}

func (t *linuxQRTRTransport) Close() error {
	if t.closed {
		return nil
	}
	t.closed = true
	return syscall.Close(t.fd)
}
