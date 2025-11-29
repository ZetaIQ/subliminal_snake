package main

import (
	"flag"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/ZetaIQ/go_scanner/internal/network"
)

type ScanResult struct {
	Time time.Time
	IP   string
	Port string
	TCP  bool
	UDP  bool
}

func main() {
	ip := flag.String("ip", "127.0.0.1", "IP address to scan (default: 127.0.0.1)")
	startPort := flag.Int("start", 1, "Start of port range to scan (default: 1)")
	endPort := flag.Int("end", 1024, "End of port range to scan (default: 1024)")
	timeoutMs := flag.Int("timeout", 500, "Timeout in milliseconds (default: 500)")
	workers := flag.Int("workers", 1024, "Number of concurrent workers (default: 1024)")

	flag.Parse()

	timeout := time.Duration(*timeoutMs) * time.Millisecond

	fmt.Printf("Starting scan on IP %s from port %d to %d with %d workers and %dms timeout\n",
		*ip, *startPort, *endPort, *workers, *timeoutMs)

	var wg sync.WaitGroup
	sem := make(chan struct{}, *workers)
	results := make(chan ScanResult, *endPort-*startPort+1)
	done := make(chan bool)

	go func() {
		for result := range results {
			fmt.Printf("Time: %s\n IP: %s, Port: %s TCP: %v, UDP: %v\n",
				result.Time, result.IP, result.Port, result.TCP, result.UDP)
		}
		done <- true
	}()

	totalScans := 0
	totalScans += (*endPort - *startPort + 1)
	fmt.Printf("Launched %d total port scans\n", totalScans)

	IP := *ip
	for port := *startPort; port <= *endPort; port++ {
		wg.Add(1)

		go func(ip string, port int) {
			defer wg.Done()

			sem <- struct{}{}
			defer func() { <-sem }()

			portString := strconv.Itoa(port)
			tcpOpen := network.ScanTCP(IP, portString, timeout)
			udpOpen := network.SimpleScanUDP(IP, portString, timeout)

			if tcpOpen || udpOpen {
				results <- ScanResult{
					Time: time.Now(),
					IP:   IP,
					Port: portString,
					TCP:  tcpOpen,
					UDP:  udpOpen,
				}
			}
		}(IP, port)
	}

	wg.Wait()
	fmt.Println("All scans complete, closing results channel")
	close(results)
	<-done
	fmt.Println("Done!")
}
