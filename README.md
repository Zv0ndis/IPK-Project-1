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
- **What was tested:** TCP and UDP port scanning capabilities against open and closed ports.
- **Why it was tested:** To verify adherence to the project assignment requirements.
- **How it was tested:** Automated tests written in Go's native testing framework. To run tests, execute `make test`.
- **Testing environment:** Reference NixOS VM environment (`x86_64-linux`).
- **Inputs, expected outputs, and actual outputs:** See `ipk_test.go` and `make test` outputs.

## Known Limitations
No known limitations. 

## References
- IPK course materials and documentation.
- Go standard library documentation.
