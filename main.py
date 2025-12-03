import asyncio
import argparse
import socket

from py.go_scanner.go_scanner import GoScanner
from py.rs_bann_check.rs_banner_checker import RsBannerChecker


async def integrate(
    *, ip, host, start_port, end_port, timeout_ms, workers, delay
) -> None:
    if host:
        print("Attempting to resolve A record for host:", host)
        try:
            ip = socket.gethostbyname(host)
            print(f"Resolved {host} to {ip}")
        except Exception as e:
            print(f"Failed to resolve {host}: {e}")
            return

    scanner = GoScanner()
    checker = RsBannerChecker()

    scan_results = scanner.run_scanner(
        ip=ip,
        start_port=start_port,
        end_port=end_port,
        timeout_ms=timeout_ms,
        workers=workers,
    )

    for result in scan_results:
        print(f"Scanned {result['ip']}:{result['port']} - Checking banner...")

    tasks = [
        checker.async_banner_check(ip=result["ip"], port=result["port"], delay=delay)
        for result in scan_results
    ]

    print("Integration test results:")
    results = await asyncio.gather(*tasks)
    for res in results:
        print(res)


async def main(*, ip, host, start_port, end_port, timeout_ms, workers, delay) -> None:
    await integrate(
        ip=ip,
        host=host,
        start_port=start_port,
        end_port=end_port,
        timeout_ms=timeout_ms,
        workers=workers,
        delay=delay,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Run the network scanner and banner checker."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ip", help="IP address to scan")
    group.add_argument(
        "--host", help="Hostname to resolve to an IP address before scanning"
    )
    parser.add_argument(
        "--start-port", type=int, default=1, help="Start port number (default: 1)"
    )
    parser.add_argument(
        "--end-port", type=int, default=1024, help="End port number (default: 1024)"
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=100,
        help="Timeout in milliseconds (default: 100)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=200,
        help="Number of worker threads (default: 200)",
    )
    parser.add_argument(
        "--delay",
        type=str,
        default="random",
        help="Delay between banner checks on public IPs (float seconds or 'random')",
    )

    args = parser.parse_args()

    asyncio.run(
        main(
            ip=args.ip,
            host=args.host,
            start_port=args.start_port,
            end_port=args.end_port,
            timeout_ms=args.timeout_ms,
            workers=args.workers,
            delay=args.delay,
        )
    )
