# IPK L4 Port Scanner

## Project Overview
A network application that implements a Layer 4 (TCP/UDP) port scanner, developed in Go for the IPK course project.

## Build and Run Instructions
To build the project:
```bash
make
```

To run the project:
```bash
./ipk-L4-scan [arguments...]
```

## Implemented Features and Behavior
- Scanning of TCP and UDP ports based on user input.

## Design Decisions
- The project uses Go routines for efficient, concurrent port scanning.
- Standard Go `net` library is used for network communication.

## Testing

### 1. What was tested
The application was tested for its ability to accurately detect the states of TCP and UDP ports (open, closed, filtered) on both a local loopback interface and a remote, authoritative test server. It was also tested for correctly parsing different CLI arguments, handling edge cases (invalid hostnames, unsupported interfaces, port range formats), enforcing timeout limits (`-w`), and graceful signal handling (`SIGINT`, `SIGTERM`).

### 2. Why it was tested
The tests ensure strict adherence to the project specifications. Accurate port state resolution is the core functional requirement. Testing against the official reference server ensures that the scanner correctly handles real-world network latency and strict firewall state manipulations expected in the evaluator grading environment. Edge cases and signal manipulations verify the robustness, preventing crashes and memory leaks.

### 3. How it was tested
Testing was performed via an automated Go test suite (`ipk_test.go` triggered via the `make test` custom Makefile target), ensuring repeatable validation. The automated tests execute the compiled `ipk-L4-scan` single-file binary using `sudo ./ipk-L4-scan` and programmatically capture `stdout` and `stderr` to compare against strictly defined format strings.

### 4. Testing environment
- **Operating System:** Linux (Reference DevShell env / NixOS VM `x86_64-linux`).
- **Network Interfaces:** `tun0` (via OpenVPN) for remote outbound connections, `lo` for local isolated testing.
- **Remote Target:** Official Kolejnet testing server at `100.65.80.146:8888`.

### 5. Inputs, Expected Outputs, and Actual Outputs
Below is a specific subset of test scenarios executed against the reference test server illustrating standard behavior and verification:

**Scenario A: Single Open TCP Port**
- **Input:** `sudo ./ipk-L4-scan -i tun0 -t 9001 100.65.80.146`
- **Expected Output:** `100.65.80.146 9001 tcp open`
- **Actual Output:** `100.65.80.146 9001 tcp open` (Passed)

**Scenario B: Single Closed TCP Port**
- **Input:** `sudo ./ipk-L4-scan -i tun0 -t 9011 100.65.80.146`
- **Expected Output:** `100.65.80.146 9011 tcp closed`
- **Actual Output:** `100.65.80.146 9011 tcp closed` (Passed)

**Scenario C: UDP Port Range (Mixed states)**
- **Input:** `sudo ./ipk-L4-scan -i tun0 -u 9031-9043 100.65.80.146`
- **Expected Output:**
  ```text
    100.65.80.146 9031 udp open
    100.65.80.146 9032 udp open
    100.65.80.146 9033 udp open
    100.65.80.146 9034 udp closed
    100.65.80.146 9035 udp closed
    100.65.80.146 9036 udp closed
    100.65.80.146 9037 udp closed
    100.65.80.146 9038 udp closed
    100.65.80.146 9039 udp closed
    100.65.80.146 9040 udp closed
    100.65.80.146 9041 udp closed
    100.65.80.146 9042 udp closed
    100.65.80.146 9043 udp closed
  ```
- **Actual Output:** The exact same sequence of log lines

### Comparison with Nmap
The project acts as a lightweight, custom L4 scanner strictly modeled to academic standards, mimicking basic `nmap` functionality:
- `ipk-L4-scan` implements stealth TCP SYN scanning without completing the 3-way handshake, analogous to `nmap -sS`.
- For UDP, both tools recognize ICMP Unreachable type 3 code 3 to infer closed lines (`nmap -sU`).
- While `nmap` handles intricate and dynamic timing features to evaluate network conditions automatically, `ipk-L4-scan` leverages Go routines for standard parallelism but strictly limits retries based to the simpler static `-w` timeout argument.

## Known Limitations
No known limitations. 

## References
1. POSTEL, Jon. **RFC 793: Transmission Control Protocol**. 1981. Online. Request for Comments. Internet Engineering Task Force. Available from: [https://datatracker.ietf.org/doc/html/rfc793](https://datatracker.ietf.org/doc/html/rfc793) 
2. POSTEL, Jon. **RFC 768: User Datagram Protocol**. 1980. Online. Request for Comments. Internet Engineering Task Force. Available from: [https://datatracker.ietf.org/doc/html/rfc768](https://datatracker.ietf.org/doc/html/rfc768) 
3. LYON, Gordon. **Nmap: The Art of Port Scanning**. Online. Available from: [https://nmap.org/book/man-port-scanning-techniques.html](https://nmap.org/book/man-port-scanning-techniques.html) 
4. The Go Programming Language Specification. Online. Available from: [https://golang.org/ref/spec](https://golang.org/ref/spec)
