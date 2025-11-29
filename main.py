from py.go_scanner.go_scanner import GoScanner


def test_go_scanner():
    scanner = GoScanner()

    interfaces = scanner.get_interfaces()
    print("Network Interfaces:")
    for iface in interfaces:
        print(iface)

    scan_results = scanner.run_scanner(
        ip="127.0.0.1", start_port=1, end_port=1024, timeout_ms=100, workers=200
    )
    print("Scan Results:")
    for result in scan_results:
        print(result)


def main():
    print("Hello from subliminal-snake!")

    test_go_scanner()


if __name__ == "__main__":
    main()
