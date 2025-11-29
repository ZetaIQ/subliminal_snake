package network

import (
	"net"
	"time"
)

func ScanTCP(host string, port string, timeout time.Duration) bool {
	address := net.JoinHostPort(host, port)
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// No raw socket handling
func SimpleScanUDP(host string, port string, timeout time.Duration) bool {
	address := net.JoinHostPort(host, port)
	conn, err := net.DialTimeout("udp", address, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()

	// Send an empty packet
	_, err = conn.Write([]byte{})
	if err != nil {
		return false
	}

	// Set read deadline
	conn.SetReadDeadline(time.Now().Add(timeout))

	// Try to read response
	buf := make([]byte, 1024)
	_, err = conn.Read(buf)
	return err == nil
}
