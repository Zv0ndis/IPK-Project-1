package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func getLocalIP(interfaceName string, dstIP net.IP) (net.IP, error) {
	isIPv6 := dstIP.To4() == nil

	if interfaceName == "lo" {
		if isIPv6 {
			return net.ParseIP("::1"), nil
		}
		return net.ParseIP("127.0.0.1"), nil
	}

	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if isIPv6 && ipnet.IP.To4() == nil {
				return ipnet.IP, nil
			} else if !isIPv6 && ipnet.IP.To4() != nil {
				return ipnet.IP.To4(), nil
			}
		}
	}
	return nil, fmt.Errorf("no suitable IP found on interface %s for dst %s", interfaceName, dstIP.String())
}

func sendTCPSyn(srcIP, dstIP net.IP, dstPort int) error {
	var ipLayer gopacket.NetworkLayer
	var networkStr, bindIP string

	isIPv6 := dstIP.To4() == nil

	if isIPv6 {
		ipLayer = &layers.IPv6{
			SrcIP:      srcIP,
			DstIP:      dstIP,
			NextHeader: layers.IPProtocolTCP,
		}
		networkStr = "ip6:tcp"
		bindIP = "::"
	} else {
		ipLayer = &layers.IPv4{
			SrcIP:    srcIP,
			DstIP:    dstIP,
			Protocol: layers.IPProtocolTCP,
		}
		networkStr = "ip4:tcp"
		bindIP = "0.0.0.0"
	}

	tcpLayer := &layers.TCP{
		SrcPort: layers.TCPPort(54321),
		DstPort: layers.TCPPort(dstPort),
		SYN:     true,
		Window:  1024,
	}
	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		ComputeChecksums: true,
		FixLengths:       true,
	}
	if err := gopacket.SerializeLayers(buf, opts, tcpLayer); err != nil {
		return err
	}

	conn, err := net.ListenPacket(networkStr, bindIP)
	if err != nil {
		return fmt.Errorf("open raw socket failed (requires root): %v", err)
	}
	defer conn.Close()

	if isIPv6 {
		_, err = conn.WriteTo(buf.Bytes(), &net.IPAddr{IP: dstIP, Zone: ""})
	} else {
		_, err = conn.WriteTo(buf.Bytes(), &net.IPAddr{IP: dstIP})
	}
	return err
}

func startPcap(iface string, bpf string) (*pcap.Handle, error) {
	inactive, err := pcap.NewInactiveHandle(iface)
	if err != nil {
		return nil, err
	}
	defer inactive.CleanUp()

	if err := inactive.SetSnapLen(1600); err != nil {
		return nil, err
	}
	if err := inactive.SetPromisc(true); err != nil {
		return nil, err
	}
	if err := inactive.SetTimeout(time.Millisecond * 10); err != nil {
		return nil, err
	}

	if err := inactive.SetImmediateMode(true); err != nil {
		return nil, err
	}

	handle, err := inactive.Activate()
	if err != nil {
		return nil, err
	}

	if err := handle.SetBPFFilter(bpf); err != nil {
		handle.Close()
		return nil, err
	}
	return handle, nil
}

func scanTCP(iface string, srcIP, dstIP net.IP, port int, timeout time.Duration) string {
	bpf := fmt.Sprintf("tcp and src host %s and src port %d", dstIP.String(), port)
	handle, err := startPcap(iface, bpf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error starting pcap (are you root?): %v\n", err)
		os.Exit(77)
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	sendSynAndWait := func(timeoutDur time.Duration) string {
		if err := sendTCPSyn(srcIP, dstIP, port); err != nil {
			fmt.Fprintf(os.Stderr, "Error sending TCP SYN (are you root?): %v\n", err)
			os.Exit(77) // NOPERM
		}

		ctx, cancel := context.WithTimeout(context.Background(), timeoutDur)
		defer cancel()

		for {
			select {
			case packet := <-packetSource.Packets():
				if packet == nil {
					continue
				}
				tcpLayer := packet.Layer(layers.LayerTypeTCP)
				if tcpLayer != nil {
					tcp, _ := tcpLayer.(*layers.TCP)
					if tcp.SYN && tcp.ACK {
						return "open"
					}
					if tcp.RST {
						return "closed"
					}
				}
			case <-ctx.Done():
				return "timeout"
			}
		}
	}

	res := sendSynAndWait(timeout)
	if res == "timeout" {
		res2 := sendSynAndWait(timeout)
		if res2 == "timeout" {
			return "filtered"
		}
		return res2
	}
	return res
}

func scanUDP(iface string, dstIP net.IP, port int, timeout time.Duration) string {
	isIPv6 := dstIP.To4() == nil

	bpf := fmt.Sprintf("icmp and src host %s", dstIP.String())
	if isIPv6 {
		bpf = fmt.Sprintf("icmp6 and src host %s", dstIP.String())
	}

	handle, err := startPcap(iface, bpf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error starting pcap (are you root?): %v\n", err)
		os.Exit(77)
	}
	defer handle.Close()

	networkStr := "udp"
	targetAddr := fmt.Sprintf("%s:%d", dstIP.String(), port)
	if isIPv6 {
		networkStr = "udp6"
		targetAddr = fmt.Sprintf("[%s]:%d", dstIP.String(), port)
	}

	conn, err := net.Dial(networkStr, targetAddr)
	if err != nil {
		return "closed"
	}
	defer conn.Close()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	sendPacketAndWait := func(timeoutDur time.Duration) string {
		ctx, cancel := context.WithTimeout(context.Background(), timeoutDur)
		defer cancel()

		if _, err := conn.Write([]byte{0}); err != nil {
			return "closed"
		}

		for {
			select {
			case packet := <-packetSource.Packets():
				if packet == nil {
					continue
				}

				if isIPv6 {
					icmpLayer := packet.Layer(layers.LayerTypeICMPv6)
					if icmpLayer != nil {
						icmp, _ := icmpLayer.(*layers.ICMPv6)
						if icmp.TypeCode.Type() == 1 && icmp.TypeCode.Code() == 4 {
							return "closed"
						}
					}
				} else {
					icmpLayer := packet.Layer(layers.LayerTypeICMPv4)
					if icmpLayer != nil {
						icmp, _ := icmpLayer.(*layers.ICMPv4)
						if icmp.TypeCode.Type() == 3 && icmp.TypeCode.Code() == 3 {
							return "closed"
						}
					}
				}
			case <-ctx.Done():
				return "timeout"
			}
		}
	}

	res := sendPacketAndWait(timeout)
	if res == "timeout" {
		res2 := sendPacketAndWait(timeout)
		if res2 == "timeout" {
			return "open"
		}
		return res2
	}
	return res
}

func performScan(cfg *Config, ips []net.IP) {
	for _, ip := range ips {
		srcIP, err := getLocalIP(cfg.Interface, ip)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error getting local IP for dst %s: %v\n", ip.String(), err)
			continue
		}

		for _, port := range cfg.UDPPorts {
			state := scanUDP(cfg.Interface, ip, port, time.Duration(cfg.TimeoutMs)*time.Millisecond)
			fmt.Printf("%s %d udp %s\n", ip.String(), port, state)
		}

		for _, port := range cfg.TCPPorts {
			state := scanTCP(cfg.Interface, srcIP, ip, port, time.Duration(cfg.TimeoutMs)*time.Millisecond)
			fmt.Printf("%s %d tcp %s\n", ip.String(), port, state)
		}
	}
}
