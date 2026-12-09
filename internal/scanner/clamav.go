package scanner

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

var ErrInfected = errors.New("file rejected by malware scanner")

type ClamAV struct { Address string; Timeout time.Duration }

func (c ClamAV) Scan(ctx context.Context, source io.Reader) error {
	timeout := c.Timeout
	if timeout == 0 { timeout = 3 * time.Minute }
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", c.Address)
	if err != nil { return fmt.Errorf("connect to malware scanner: %w", err) }
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("zINSTREAM\x00")); err != nil { return fmt.Errorf("start malware scan: %w", err) }
	buf := make([]byte, 64*1024)
	for {
		n, readErr := source.Read(buf)
		if n > 0 {
			var size [4]byte
			binary.BigEndian.PutUint32(size[:], uint32(n))
			if err := writeAll(conn, size[:]); err != nil { return fmt.Errorf("send scan chunk: %w", err) }
			if err := writeAll(conn, buf[:n]); err != nil { return fmt.Errorf("send scan data: %w", err) }
		}
		if readErr == io.EOF { break }
		if readErr != nil { return fmt.Errorf("read object for scanning: %w", readErr) }
	}
	if err := writeAll(conn, []byte{0, 0, 0, 0}); err != nil { return fmt.Errorf("finish malware scan: %w", err) }
	response, err := bufio.NewReader(conn).ReadString('\x00')
	if err != nil { return fmt.Errorf("read malware scan result: %w", err) }
	response = strings.TrimSpace(strings.TrimSuffix(response, "\x00"))
	if strings.Contains(response, "FOUND") { return ErrInfected }
	if !strings.Contains(response, "OK") { return fmt.Errorf("malware scanner returned unexpected response: %s", response) }
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data)>0 {
		n,err:=w.Write(data)
		if err!=nil { return err }
		if n==0 { return io.ErrShortWrite }
		data=data[n:]
	}
	return nil
}
