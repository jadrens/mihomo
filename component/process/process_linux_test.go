package process

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
)

// An IPv4 connection accepted by a dual-stack listener lives in an AF_INET6 socket
// (::ffff:127.0.0.1), the same way every Java socket on Android does.
func TestResolveSocketByNetlinkDualStack(t *testing.T) {
	ln, err := net.Listen("tcp", "[::]:0")
	if err != nil {
		t.Skip("no dual-stack listener:", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	client, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Skip("dual-stack listener does not accept IPv4:", err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	uid, _, err := resolveSocketByNetlink("tcp", netip.MustParseAddr("127.0.0.1"), port)
	if err != nil {
		t.Fatalf("dual-stack socket not found: %v", err)
	}
	if uid != uint32(os.Getuid()) {
		t.Fatalf("uid = %d, want %d", uid, os.Getuid())
	}

	// plain AF_INET sockets keep working
	clientPort := client.LocalAddr().(*net.TCPAddr).Port
	uid, _, err = resolveSocketByNetlink("tcp", netip.MustParseAddr("127.0.0.1"), clientPort)
	if err != nil || uid != uint32(os.Getuid()) {
		t.Fatalf("AF_INET socket: uid = %d, err = %v", uid, err)
	}
}
