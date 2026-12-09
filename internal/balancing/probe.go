package balancing

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
)

// LocalProbe sends a small HTTP request through one entry-local SOCKS listener.
// A missing listener is a control-plane problem, not proof of tunnel failure.
func LocalProbe(ctx context.Context, _ string, port int, target string) error {
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("некорректный контрольный HTTP URL")
	}
	if port <= 0 || port > 65535 {
		return fmt.Errorf("%w: probe port is not configured", ErrControlUnavailable)
	}
	transport := &http.Transport{DisableKeepAlives: true, Proxy: nil, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) { return dialSOCKS(ctx, port, addr) }}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "revhub-tunnel-check/1")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 500 {
		return fmt.Errorf("контрольный сервер ответил HTTP %d", resp.StatusCode)
	}
	return nil
}
func dialSOCKS(ctx context.Context, port int, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrControlUnavailable, err)
	}
	success := false
	defer func() {
		if !success {
			_ = conn.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err = conn.Write([]byte{5, 1, 0}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrControlUnavailable, err)
	}
	hello := make([]byte, 2)
	if _, err = io.ReadFull(conn, hello); err != nil || hello[0] != 5 || hello[1] != 0 {
		return nil, fmt.Errorf("%w: SOCKS handshake rejected", ErrControlUnavailable)
	}
	host, rawPort, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	destPort, err := strconv.Atoi(rawPort)
	if err != nil || destPort < 1 || destPort > 65535 {
		return nil, fmt.Errorf("invalid destination port")
	}
	request := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			request = append(request, 1)
			request = append(request, v4...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("destination name too long")
		}
		request = append(request, 3, byte(len(host)))
		request = append(request, host...)
	}
	request = binary.BigEndian.AppendUint16(request, uint16(destPort))
	if _, err = conn.Write(request); err != nil {
		return nil, err
	}
	header := make([]byte, 4)
	if _, err = io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	if header[0] != 5 {
		return nil, fmt.Errorf("%w: invalid SOCKS version", ErrControlUnavailable)
	}
	if header[1] != 0 {
		return nil, fmt.Errorf("туннель не открыл назначение (SOCKS %d)", header[1])
	}
	length := 0
	switch header[3] {
	case 1:
		length = 4
	case 4:
		length = 16
	case 3:
		b := make([]byte, 1)
		if _, err = io.ReadFull(conn, b); err != nil {
			return nil, err
		}
		length = int(b[0])
	default:
		return nil, fmt.Errorf("%w: invalid SOCKS reply", ErrControlUnavailable)
	}
	if _, err = io.CopyN(io.Discard, conn, int64(length+2)); err != nil {
		return nil, err
	}
	success = true
	return conn, nil
}
