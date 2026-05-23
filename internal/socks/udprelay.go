package socks

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/easyfast2008/MooseRelayVPN/internal/session"
)

// UDPRelay handles SOCKS5 UDP ASSOCIATE for one client connection.
type UDPRelay struct {
	sess       *session.Session
	udpConn    *net.UDPConn  // local UDP listener bound for this association
	clientAddr *net.UDPAddr  // learned from first datagram
	mu         sync.Mutex
	closed     bool
}

// NewUDPRelay creates a UDP listener on a random port and returns the bind addr
// for the SOCKS5 ASSOCIATE reply.
func NewUDPRelay(sess *session.Session) (*UDPRelay, net.Addr, error) {
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, nil, fmt.Errorf("udp listen: %w", err)
	}
	relay := &UDPRelay{
		sess:    sess,
		udpConn: udpConn,
	}
	go relay.readFromClient()
	go relay.readFromTunnel()
	return relay, udpConn.LocalAddr(), nil
}

// readFromClient reads SOCKS5 UDP datagrams from the local client,
// strips the SOCKS5 UDP header, and sends them through the tunnel.
func (u *UDPRelay) readFromClient() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := u.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		u.mu.Lock()
		u.clientAddr = addr
		u.mu.Unlock()

		// Parse SOCKS5 UDP header: RSV(2) | FRAG(1) | ATYP(1) | DST.ADDR | DST.PORT(2) | DATA
		if n < 10 { // minimum header size
			continue
		}
		target, headerLen, err := parseSocksUDPHeader(buf[:n])
		if err != nil {
			continue
		}
		data := buf[headerLen:n]

		// Encode as UDP frame payload: [2-byte target len][target][datagram]
		targetBytes := []byte(target)
		payload := make([]byte, 2+len(targetBytes)+len(data))
		binary.BigEndian.PutUint16(payload[:2], uint16(len(targetBytes)))
		copy(payload[2:], targetBytes)
		copy(payload[2+len(targetBytes):], data)

		u.sess.EnqueueTxUDP(payload)
	}
}

// readFromTunnel reads UDP reply frames from the tunnel session
// and sends them back to the SOCKS5 client with proper headers.
func (u *UDPRelay) readFromTunnel() {
	for data := range u.sess.RxChan {
		u.mu.Lock()
		clientAddr := u.clientAddr
		u.mu.Unlock()
		if clientAddr == nil {
			continue
		}

		// data = [2-byte target len][target][datagram]
		if len(data) < 2 {
			continue
		}
		targetLen := int(binary.BigEndian.Uint16(data[:2]))
		if len(data) < 2+targetLen {
			continue
		}
		target := string(data[2 : 2+targetLen])
		dgram := data[2+targetLen:]

		// Build SOCKS5 UDP response header
		reply := buildSocksUDPHeader(target, dgram)
		if reply != nil {
			_, _ = u.udpConn.WriteToUDP(reply, clientAddr)
		}
	}
}

func (u *UDPRelay) Close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.closed {
		u.closed = true
		u.udpConn.Close()
		u.sess.RequestClose()
	}
}

func parseSocksUDPHeader(b []byte) (string, int, error) {
	if len(b) < 10 {
		return "", 0, fmt.Errorf("socks: short UDP header")
	}
	if b[0] != 0 || b[1] != 0 {
		return "", 0, fmt.Errorf("socks: invalid RSV")
	}
	if b[2] != 0 {
		return "", 0, fmt.Errorf("socks: fragments not supported")
	}
	atyp := b[3]
	offset := 4
	var host string
	switch atyp {
	case 1: // IPv4
		if len(b) < offset+4+2 {
			return "", 0, fmt.Errorf("socks: short IPv4 header")
		}
		ip := net.IP(b[offset : offset+4])
		offset += 4
		host = ip.String()
	case 3: // Domain name
		domainLen := int(b[offset])
		offset++
		if len(b) < offset+domainLen+2 {
			return "", 0, fmt.Errorf("socks: short domain payload")
		}
		host = string(b[offset : offset+domainLen])
		offset += domainLen
	case 4: // IPv6
		if len(b) < offset+16+2 {
			return "", 0, fmt.Errorf("socks: short IPv6 header")
		}
		ip := net.IP(b[offset : offset+16])
		offset += 16
		host = fmt.Sprintf("[%s]", ip.String())
	default:
		return "", 0, fmt.Errorf("socks: unsupported address type %d", atyp)
	}

	port := binary.BigEndian.Uint16(b[offset : offset+2])
	offset += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), offset, nil
}

func buildSocksUDPHeader(target string, data []byte) []byte {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil
	}
	port, _ := strconv.Atoi(portStr)

	var atyp byte
	var addrBytes []byte
	ip := net.ParseIP(host)
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			atyp = 1
			addrBytes = ip4
		} else {
			atyp = 4
			addrBytes = ip
		}
	} else {
		atyp = 3
		addrBytes = append([]byte{byte(len(host))}, []byte(host)...)
	}

	hdrLen := 2 + 1 + 1 + len(addrBytes) + 2
	out := make([]byte, hdrLen+len(data))
	out[0] = 0
	out[1] = 0
	out[2] = 0
	out[3] = atyp
	copy(out[4:], addrBytes)
	binary.BigEndian.PutUint16(out[4+len(addrBytes):], uint16(port))
	copy(out[hdrLen:], data)
	return out
}
