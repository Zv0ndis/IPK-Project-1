package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
)

type Config struct {
	Interface string
	TCPPorts  []int
	UDPPorts  []int
	TimeoutMs int
	Host      string
	ShowHelp  bool
	ListIfs   bool
}

func printHelp() {
	fmt.Println("Usage: ./ipk-L4-scan -i INTERFACE [-u PORTS] [-t PORTS] HOST [-w TIMEOUT] [-h | --help]")
}

func printInterfaces() {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		fmt.Printf("%s\n", i.Name)
	}
}

func parsePorts(portStr string) ([]int, error) {
	portSet := make(map[int]bool)
	var ports []int

	addPort := func(p int) {
		if !portSet[p] {
			portSet[p] = true
			ports = append(ports, p)
		}
	}

	if strings.Contains(portStr, "-") {
		parts := strings.Split(portStr, "-")
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid port range")
		}
		start, _ := strconv.Atoi(parts[0])
		end, _ := strconv.Atoi(parts[1])
		if start > end {
			start, end = end, start
		}
		for i := start; i <= end; i++ {
			addPort(i)
		}
	} else if strings.Contains(portStr, ",") {
		parts := strings.Split(portStr, ",")
		for _, p := range parts {
			port, _ := strconv.Atoi(p)
			addPort(port)
		}
	} else {
		port, _ := strconv.Atoi(portStr)
		addPort(port)
	}
	return ports, nil
}

func parseArgs(args []string) *Config {
	cfg := &Config{TimeoutMs: 1000}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-h" || arg == "--help" {
			cfg.ShowHelp = true
		} else if strings.HasPrefix(arg, "-i") {
			if len(arg) > 2 {
				cfg.Interface = arg[2:]
			} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				cfg.Interface = args[i+1]
				i++
			} else {
				cfg.ListIfs = true
			}
		} else if strings.HasPrefix(arg, "-t") {
			if len(arg) > 2 {
				ports, _ := parsePorts(arg[2:])
				cfg.TCPPorts = append(cfg.TCPPorts, ports...)
			} else if i+1 < len(args) {
				ports, _ := parsePorts(args[i+1])
				cfg.TCPPorts = append(cfg.TCPPorts, ports...)
				i++
			}
		} else if strings.HasPrefix(arg, "-u") {
			if len(arg) > 2 {
				ports, _ := parsePorts(arg[2:])
				cfg.UDPPorts = append(cfg.UDPPorts, ports...)
			} else if i+1 < len(args) {
				ports, _ := parsePorts(args[i+1])
				cfg.UDPPorts = append(cfg.UDPPorts, ports...)
				i++
			}
		} else if strings.HasPrefix(arg, "-w") {
			if len(arg) > 2 {
				cfg.TimeoutMs, _ = strconv.Atoi(arg[2:])
			} else if i+1 < len(args) {
				cfg.TimeoutMs, _ = strconv.Atoi(args[i+1])
				i++
			}
		} else if !strings.HasPrefix(arg, "-") && cfg.Host == "" {
			cfg.Host = arg
		}
	}
	return cfg
}

func main() {
	// Setup signal handling
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		os.Exit(0)
	}()

	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Error: no arguments provided")
		os.Exit(1)
	}

	cfg := parseArgs(args)

	if cfg.ShowHelp {
		printHelp()
		os.Exit(0)
	}

	if cfg.ListIfs {
		if len(args) == 1 {
			printInterfaces()
			os.Exit(0)
		} else {
			fmt.Fprintln(os.Stderr, "Error: -i specified without interface, but other arguments are present")
			os.Exit(1)
		}
	}

	if cfg.Host == "" {
		fmt.Fprintln(os.Stderr, "Error: host required")
		os.Exit(1)
	}

	if cfg.Interface == "" {
		fmt.Fprintln(os.Stderr, "Error: interface required")
		os.Exit(1)
	}

	if len(cfg.TCPPorts) == 0 && len(cfg.UDPPorts) == 0 {
		fmt.Fprintln(os.Stderr, "Error: at least one port (-t or -u) required")
		os.Exit(1)
	}

	ips, err := net.LookupIP(cfg.Host)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error looking up host %s: %v\n", cfg.Host, err)
		os.Exit(1)
	}

	performScan(cfg, ips)
}
