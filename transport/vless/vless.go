package vless

import (
	"bufio"
	"net"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/transport/vless/vision"

	"github.com/gofrs/uuid/v5"
	"google.golang.org/protobuf/proto"
)

const (
	XRO = "xtls-rprx-origin"
	XRD = "xtls-rprx-direct"
	XRS = "xtls-rprx-splice"
	XRV = "xtls-rprx-vision"

	Version byte = 0 // protocol version. preview version is 0
)

// Command types
const (
	CommandTCP byte = 1
	CommandUDP byte = 2
	CommandMux byte = 3
)

// Addr types
const (
	AtypIPv4       byte = 1
	AtypDomainName byte = 2
	AtypIPv6       byte = 3
)

// DstAddr store destination address
type DstAddr struct {
	UDP      bool
	AddrType byte
	Addr     []byte
	Port     uint16
	Mux      bool // currently used for XUDP only
}

// Client is vless connection generator
// Client is a VLESS outbound client.
type Client struct {
	uuid        uuid.UUID
	Addons      *Addons
	addonsBytes []byte
	VisionSeed  *vision.SeedConfig
}

// UUID returns the raw 16-byte VLESS user UUID.
func (c *Client) UUID() [16]byte {
	return [16]byte(c.uuid)
}

// StreamConn return a Conn with net.Conn and DstAddr
func (c *Client) StreamConn(conn net.Conn, dst *DstAddr) (net.Conn, error) {
	return newConn(conn, c, dst, false)
}

// StreamConnWithOptions returns a Conn with explicit Vision XTLS override control.
func (c *Client) StreamConnWithOptions(conn net.Conn, dst *DstAddr, disableXTLS bool) (net.Conn, error) {
	return newConn(conn, c, dst, disableXTLS)
}

func (c *Client) PacketConn(conn net.Conn, rAddr net.Addr) net.PacketConn {
	return &PacketConn{
		Conn:   conn,
		rAddr:  rAddr,
		reader: bufio.NewReaderSize(conn, packetReadBufSize),
	}
}

// NewClient return Client instance
func NewClient(uuidStr string, addons *Addons) (*Client, error) {
	uid := utils.UUIDMap(uuidStr)
	var addonsBytes []byte
	if addons != nil {
		var err error
		addonsBytes, err = proto.Marshal(addons)
		if err != nil {
			return nil, err
		}
	}

	return &Client{
		uuid:        uid,
		Addons:      addons,
		addonsBytes: addonsBytes,
	}, nil
}
