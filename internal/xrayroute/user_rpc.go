package xrayroute

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"time"
)

// Xray 26.11.9: `api adu` skips WireGuard with exit code zero. Use the
// loopback HandlerService/AlterInbound for both protocols. The subset of
// command.proto, user.proto and typed_message.proto used here consists only
// of length-delimited fields. Keep the Go binary free of a second Xray core.
func field(n byte, s string) string {
	buf := binary.AppendUvarint([]byte{n<<3 | 2}, uint64(len(s)))
	return string(buf) + s
}
func typed(name, value string) string { return field(1, name) + field(2, value) }
func userOperation(email string, a account, remove bool) string {
	const pkg = "xray.app.proxyman.command."
	if remove {
		return typed(pkg+"RemoveUserOperation", field(1, email))
	}
	var config string
	if a.Type == wgType {
		config = field(1, a.PublicKey) + field(2, a.PreSharedKey) + field(4, a.KeepAlive) + field(5, a.AllowedIPs[0])
	} else {
		config = field(1, a.ID) + field(2, a.Flow)
	}
	user := field(2, email) + field(3, typed(a.Type, config))
	return typed(pkg+"AddUserOperation", field(1, user))
}
func (x XrayCLI) alterUser(server, tag, email string, a account, remove bool) error {
	if x.BeforeAlter != nil {
		if err := x.BeforeAlter(tag, email, remove); err != nil {
			return err
		}
	}
	// server is validated by apiAddress. No proxies, redirects or user-provided URLs.
	payload := field(1, tag) + field(2, userOperation(email, a, remove))
	frame := binary.BigEndian.AppendUint32([]byte{0}, uint32(len(payload)))
	req, err := http.NewRequest("POST", "http://"+server+"/xray.app.proxyman.command.HandlerService/AlterInbound", bytes.NewReader(append(frame, payload...)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{Protocols: &protocols}
	defer transport.CloseIdleConnections()
	c := http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return errors.New("нет ответа от API Xray")
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, 6))
	if err != nil || resp.StatusCode != 200 || resp.Trailer.Get("Grpc-Status") != "0" || !bytes.Equal(reply, []byte{0, 0, 0, 0, 0}) {
		return errors.New("Xray не подтвердил операцию с клиентом")
	}
	return nil
}
