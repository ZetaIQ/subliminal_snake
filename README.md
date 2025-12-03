# Build Instructions

## Prerequisites

- Go 1.20+
- Rust (Cargo)
- Python 3.13+
- `maturin` (`pip install maturin`)

## 1. Go Scanner (Shared Library)

This compiles the Go code into a C-shared library. The Python wrapper expects the library file to be located in `py/go_scanner/`.

### Linux / macOS

1. Navigate to the `go` directory:
   ```bash
   cd go
   ```
2. Build the shared object:
   ```bash
   go build -buildmode=c-shared -o libscanner.so ./cmd/libscanner
   ```
3. Move the library to the Python package directory:
   ```bash
   mv libscanner.so ../py/go_scanner/
   ```

### Windows

1. Navigate to the `go` directory:
   ```powershell
   cd go
   ```
2. Build the DLL:
   ```powershell
   go build -buildmode=c-shared -o libscanner.dll ./cmd/libscanner
   ```
3. Move the library to the Python package directory:
   ```powershell
   move libscanner.dll ..\py\go_scanner\
   ```

## 2. Rust Banner Check (Python Extension)

This compiles the Rust code and installs it into your current Python environment.

1. Navigate to the Rust project directory:
   ```bash
   cd rs/bann_check
   ```
2. Build and install:
   ```bash
   maturin develop --release
   ```

*Note: This command builds the Rust extension and installs it directly into your active Python environment. If you need the raw binary file instead, run `maturin build --release` and look in `target/release/`.*

## 3. Running

Ensure you are in the root directory and your Python environment is active.

```bash
python main.py --ip <TARGET_IP> [OPTIONS]
```

### Arguments

| Argument | Description | Default |
|----------|-------------|---------|
| `--ip` | IP address to scan (Mutually exclusive with `--host`) | Required (or `--host`) |
| `--host` | Hostname to resolve and scan | Required (or `--ip`) |
| `--start-port` | Start port number | 1 |
| `--end-port` | End port number | 1024 |
| `--timeout-ms` | Scanner timeout in milliseconds | 100 |
| `--workers` | Number of concurrent worker threads | 200 |
| `--delay` | Delay between banner checks for public IPs (seconds or "random") | "random" |

### Example

```bash
# Scan localhost ports 1-5000
python main.py --ip 127.0.0.1 --start-port 1 --end-port 5000

# Scan a domain with custom timeout
python main.py --host example.com --timeout-ms 200 --workers 500
```
