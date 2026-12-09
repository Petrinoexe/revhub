package balancing

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// A real local SOCKS5 transport and HTTP origin, not fabricated probe output.
func testSOCKSServer(t *testing.T, reject bool) (int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	count := &atomic.Int32{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				hello := make([]byte, 3)
				if _, err := io.ReadFull(conn, hello); err != nil {
					return
				}
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					return
				}
				head := make([]byte, 4)
				if _, err := io.ReadFull(conn, head); err != nil {
					return
				}
				var host string
				switch head[3] {
				case 1:
					b := make([]byte, 4)
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					host = net.IP(b).String()
				case 3:
					n := make([]byte, 1)
					if _, err := io.ReadFull(conn, n); err != nil {
						return
					}
					b := make([]byte, int(n[0]))
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					host = string(b)
				default:
					return
				}
				port := make([]byte, 2)
				if _, err := io.ReadFull(conn, port); err != nil {
					return
				}
				if reject {
					_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))), time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				count.Add(1)
				go func() { _, _ = io.Copy(upstream, conn) }()
				_, _ = io.Copy(conn, upstream)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, count
}
func TestLocalProbeTransfersRealHTTPThroughSelectedSOCKSListener(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer origin.Close()
	port, count := testSOCKSServer(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := LocalProbe(ctx, "entry", port, origin.URL); err != nil {
		t.Fatal(err)
	}
	if count.Load() != 1 {
		t.Fatal("probe did not traverse SOCKS")
	}
}
func TestLocalProbeDistinguishesUnavailableControlFromFailedEgress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := LocalProbe(ctx, "entry", port, "http://example.test/"); !errors.Is(err, ErrControlUnavailable) {
		t.Fatalf("closed control port should be unknown, got %v", err)
	}
	proxy, _ := testSOCKSServer(t, true)
	if err := LocalProbe(ctx, "entry", proxy, "http://example.test/"); err == nil || errors.Is(err, ErrControlUnavailable) {
		t.Fatalf("working proxy with a failed outbound should be a tunnel failure: %v", err)
	}
}
func TestLocalProbeRejectsMalformedDestination(t *testing.T) {
	for _, url := range []string{"file:///etc/passwd", "http://user:pass@example.test/", "not a URL"} {
		if err := LocalProbe(context.Background(), "entry", 1, url); err == nil {
			t.Fatal(fmt.Sprintf("accepted invalid target %q", url))
		}
	}
}
