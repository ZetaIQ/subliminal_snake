package app

import (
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

func RunScanner(ip string, startPort uint16, endPort uint16, timeoutMs uint16, workers uint16) []ScanResult {

	var ScanResults []ScanResult

	timeout := time.Duration(timeoutMs) * time.Millisecond

	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	results := make(chan ScanResult, endPort-startPort+1)
	done := make(chan bool)

	go func() {
		for result := range results {
			ScanResults = append(ScanResults, result)
		}
		done <- true
	}()

	var totalScans uint16 = 0
	totalScans += (endPort - startPort + 1)

	for i := int(startPort); i <= int(endPort); i++ {
		port := uint16(i)
		wg.Add(1)

		go func(ip string, port uint16) {
			defer wg.Done()

			sem <- struct{}{}
			defer func() { <-sem }()

			portString := strconv.FormatUint(uint64(port), 10)
			tcpOpen := network.ScanTCP(ip, portString, timeout)
			udpOpen := network.SimpleScanUDP(ip, portString, timeout)

			if tcpOpen || udpOpen {
				results <- ScanResult{
					Time: time.Now(),
					IP:   ip,
					Port: portString,
					TCP:  tcpOpen,
					UDP:  udpOpen,
				}
			}
		}(ip, port)
	}

	wg.Wait()
	close(results)
	<-done
	return ScanResults
}
