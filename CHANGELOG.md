# Changelog

All notable changes to this project are documented in this file.

## [1.0.0] - 2026-04-03
### Added
- Complete IPK scanner implementation
- Final polish before release

### Fixed
- Fixed panic on empty response

## [0.9.0] - 2026-04-02
### Added
- Abstract IP header writing
- Implemented protocol parsing
- Completed scan tests

### Changed
- Refined Makefile targets

## [0.8.0] - 2026-04-01
### Added
- Usage instructions to docs
- Handling for TCP RST responses

### Fixed
- Memory allocation block
- Cleaned up imports

## [0.7.0] - 2026-03-31
### Added
- Handling for ICMP responses
- Mock packet sender for testing
- Covered interface edge cases
- Tested concurrent routines

## [0.6.0] - 2026-03-30
### Added
- Output formatting to user
- Concurrent scanning support
- Timeout logic implementation
- Integrated pcap opening

## [0.5.0] - 2026-03-29
### Added
- Initial test structs
- Created port loop
- Implemented packet crafting

### Fixed
- Resolved variable scope issue

## [0.4.0] - 2026-03-28
### Added
- Structured scanner package
- Support to parse network interfaces
- Defined CLI arguments
- Main entry point

## [0.1.0] - 2026-03-27
### Added
- Base Makefile
- Initialized README
- Setup basic project structure