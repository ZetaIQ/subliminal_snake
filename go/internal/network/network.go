package network

import (
	"fmt"
	"net"
)

type LocalInterfaceDetails struct {
	Name     string
	Networks []string
	IPs      []string
	MAC      string
	Flags    string
}

func GetLocalInterfaces(ifaces []net.Interface) []LocalInterfaceDetails {
	var results []LocalInterfaceDetails

	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			fmt.Println("Error:", err)
			continue
		}

		var networks []string
		var ips []string
		for _, addr := range addrs {
			networks = append(networks, addr.Network())

			// Parse IP to strip CIDR notation (/24, /8, etc.)
			ip, _, err := net.ParseCIDR(addr.String())
			if err != nil {
				// If parsing fails, use the string as-is
				ips = append(ips, addr.String())
			} else {
				// Include both IPv4 and IPv6
				ips = append(ips, ip.String())
			}
		}

		ifaceDetails := LocalInterfaceDetails{
			Name:     iface.Name,
			Networks: networks,
			IPs:      ips,
			MAC:      iface.HardwareAddr.String(),
			Flags:    iface.Flags.String(),
		}
		results = append(results, ifaceDetails)
	}
	return results
}
