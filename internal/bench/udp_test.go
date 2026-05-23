package bench

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestUDP_Tunneling(t *testing.T) {
	// Start a UDP echo server
	udpSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	defer udpSrv.Close()

	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n > 0 {
				_, _ = udpSrv.WriteToUDP(buf[:n], addr)
			}
		}
	}()

	// Start Rig
	rig, err := NewRig()
	if err != nil {
		t.Fatalf("NewRig: %v", err)
	}
	defer rig.Close()

	// Perform SOCKS5 UDP ASSOCIATE
	socksConn, err := net.Dial("tcp", rig.SOCKSAddr())
	if err != nil {
		t.Fatalf("dial SOCKS: %v", err)
	}
	defer socksConn.Close()

	// Greeting
	if _, err := socksConn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(socksConn, resp); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	if resp[0] != 5 || resp[1] != 0 {
		t.Fatalf("socks greeting refused: %v", resp)
	}

	// UDP ASSOCIATE
	// request: ver=5, cmd=3, rsv=0, atyp=1, addr=0.0.0.0, port=0
	req := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	if _, err := socksConn.Write(req); err != nil {
		t.Fatalf("write UDP ASSOCIATE: %v", err)
	}

	respHdr := make([]byte, 4)
	if _, err := io.ReadFull(socksConn, respHdr); err != nil {
		t.Fatalf("read UDP ASSOCIATE resp: %v", err)
	}
	if respHdr[1] != 0 {
		t.Fatalf("UDP ASSOCIATE failed: %d", respHdr[1])
	}

	// Parse bind address
	var bindIP net.IP
	switch respHdr[3] {
	case 1:
		ipBytes := make([]byte, 4)
		if _, err := io.ReadFull(socksConn, ipBytes); err != nil {
			t.Fatalf("read bind IP: %v", err)
		}
		bindIP = net.IP(ipBytes)
	case 3:
		lenByte := make([]byte, 1)
		if _, err := io.ReadFull(socksConn, lenByte); err != nil {
			t.Fatalf("read bind domain len: %v", err)
		}
		domainBytes := make([]byte, int(lenByte[0]))
		if _, err := io.ReadFull(socksConn, domainBytes); err != nil {
			t.Fatalf("read bind domain: %v", err)
		}
		ips, err := net.LookupIP(string(domainBytes))
		if err != nil || len(ips) == 0 {
			t.Fatalf("resolve bind domain: %v", err)
		}
		bindIP = ips[0]
	case 4:
		ipBytes := make([]byte, 16)
		if _, err := io.ReadFull(socksConn, ipBytes); err != nil {
			t.Fatalf("read bind IP6: %v", err)
		}
		bindIP = net.IP(ipBytes)
	}

	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(socksConn, portBytes); err != nil {
		t.Fatalf("read bind port: %v", err)
	}
	bindPort := int(portBytes[0])<<8 | int(portBytes[1])
	relayAddr := &net.UDPAddr{IP: bindIP, Port: bindPort}

	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("client UDP listen: %v", err)
	}
	defer clientUDP.Close()

	echoAddr := udpSrv.LocalAddr().(*net.UDPAddr)
	echoPort := echoAddr.Port

	// Build SOCKS5 UDP header
	// RSV(2) = 0, FRAG(1) = 0, ATYP(1) = 1 (IPv4)
	hdr := []byte{0, 0, 0, 1}
	hdr = append(hdr, echoAddr.IP.To4()...)
	hdr = append(hdr, byte(echoPort>>8), byte(echoPort))

	payload := []byte("hello, UDP associate tunneling works!")
	packet := append(hdr, payload...)

	// Send to relayAddr
	_, err = clientUDP.WriteToUDP(packet, relayAddr)
	if err != nil {
		t.Fatalf("write to UDP relay: %v", err)
	}

	// Read response
	clientUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
	respBuf := make([]byte, 65535)
	n, from, err := clientUDP.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("read from UDP relay: %v", err)
	}

	// Verify sender is the UDP relay
	if from.String() != relayAddr.String() {
		t.Errorf("expected packet from relay %s, got %s", relayAddr, from)
	}

	// Verify SOCKS5 UDP header in reply
	if n < 10 {
		t.Fatalf("reply too short: %d", n)
	}
	if respBuf[0] != 0 || respBuf[1] != 0 {
		t.Errorf("invalid RSV in reply: %v", respBuf[:2])
	}
	if respBuf[2] != 0 {
		t.Errorf("fragments in reply: %d", respBuf[2])
	}
	if respBuf[3] != 1 {
		t.Errorf("unexpected ATYP in reply: %d", respBuf[3])
	}

	// Extract data
	replyData := respBuf[10:n]
	if string(replyData) != string(payload) {
		t.Errorf("expected payload %q, got %q", payload, replyData)
	}
}
