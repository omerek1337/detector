package sensor

import (
	"context"
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"vpn-detector/internal/model"
)

// Stream opens a source and pushes observations.
func StreamPCAP(ctx context.Context, path string, obsCh chan<- model.Observation) error {
	handle, err := pcap.OpenOffline(path)
	if err != nil {
		return fmt.Errorf("open pcap: %w", err)
	}
	defer handle.Close()
	defer close(obsCh)
	src := gopacket.NewPacketSource(handle, handle.LinkType())
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case pkt, ok := <-src.Packets():
			if !ok {
				return nil
			}
			if obs, ok := decodePacket(pkt); ok {
				obsCh <- obs
			}
		}
	}
}

// StreamLive captures from an interface.
func StreamLive(ctx context.Context, iface string, snaplen int, bpf string, obsCh chan<- model.Observation) error {
	handle, err := pcap.OpenLive(iface, int32(snaplen), true, pcap.BlockForever)
	if err != nil {
		return fmt.Errorf("open live: %w", err)
	}
	defer handle.Close()
	defer close(obsCh)
	if bpf != "" {
		if err := handle.SetBPFFilter(bpf); err != nil {
			return fmt.Errorf("set bpf: %w", err)
		}
	}
	src := gopacket.NewPacketSource(handle, handle.LinkType())
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case pkt, ok := <-src.Packets():
			if !ok {
				return nil
			}
			if obs, ok := decodePacket(pkt); ok {
				obsCh <- obs
			}
		}
	}
}

func decodePacket(pkt gopacket.Packet) (model.Observation, bool) {
	var obs model.Observation
	obs.Timestamp = pkt.Metadata().Timestamp
	obs.Length = pkt.Metadata().CaptureLength

	var tuple model.FlowTuple
	net := pkt.NetworkLayer()
	if net == nil {
		return obs, false
	}
	switch nl := net.(type) {
	case *layers.IPv4:
		tuple.SrcIP = nl.SrcIP.String()
		tuple.DstIP = nl.DstIP.String()
		obs.TTL = int(nl.TTL)
		obs.MoreFragments = nl.Flags&layers.IPv4MoreFragments != 0
		obs.FragmentOffset = int(nl.FragOffset)
		if tuple.Proto == "" {
			tuple.Proto = nl.Protocol.String()
		}
	case *layers.IPv6:
		tuple.SrcIP = nl.SrcIP.String()
		tuple.DstIP = nl.DstIP.String()
		obs.TTL = int(nl.HopLimit)
		if tuple.Proto == "" {
			tuple.Proto = nl.NextHeader.String()
		}
	default:
		return obs, false
	}

	// Transport
	if tcpLayer := pkt.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp, _ := tcpLayer.(*layers.TCP)
		tuple.Proto = "TCP"
		tuple.SrcPort = uint16(tcp.SrcPort)
		tuple.DstPort = uint16(tcp.DstPort)
		obs.TCPSyn = tcp.SYN && !tcp.ACK
		obs.TCPSynAck = tcp.SYN && tcp.ACK
		obs.TCPAck = tcp.ACK
		for _, opt := range tcp.Options {
			switch opt.OptionType {
			case layers.TCPOptionKindMSS:
				if len(opt.OptionData) >= 2 {
					obs.MSS = int(opt.OptionData[0])<<8 | int(opt.OptionData[1])
				}
			case layers.TCPOptionKindWindowScale:
				if len(opt.OptionData) > 0 {
					obs.WindowScale = int(opt.OptionData[0])
				}
			case layers.TCPOptionKindSACKPermitted:
				obs.HasSACK = true
			case layers.TCPOptionKindTimestamps:
				obs.HasTimestamp = true
				if len(opt.OptionData) >= 8 {
					obs.TSVal = uint32(opt.OptionData[0])<<24 | uint32(opt.OptionData[1])<<16 | uint32(opt.OptionData[2])<<8 | uint32(opt.OptionData[3])
					obs.TSEcho = uint32(opt.OptionData[4])<<24 | uint32(opt.OptionData[5])<<16 | uint32(opt.OptionData[6])<<8 | uint32(opt.OptionData[7])
				}
			case layers.TCPOptionKindSACK:
				obs.HasSACK = true
			}
		}
		if tcp.ECE || tcp.CWR {
			obs.HasECN = true
		}
	} else if udpLayer := pkt.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp, _ := udpLayer.(*layers.UDP)
		tuple.Proto = "UDP"
		tuple.SrcPort = uint16(udp.SrcPort)
		tuple.DstPort = uint16(udp.DstPort)
		obs.IsUDP = true
		if len(udp.Payload) > 0 {
			limit := len(udp.Payload)
			if limit > 8 {
				limit = 8
			}
			obs.PayloadPrefix = append([]byte{}, udp.Payload[:limit]...)
		}
	} else if icmpLayer := pkt.Layer(layers.LayerTypeICMPv4); icmpLayer != nil {
		icmp, _ := icmpLayer.(*layers.ICMPv4)
		tuple.Proto = "ICMP"
		obs.ICMPType = uint8(icmp.TypeCode.Type())
		obs.ICMPCode = uint8(icmp.TypeCode.Code())
	}

	if tuple.Proto == "" {
		return obs, false
	}
	obs.FlowTuple = tuple
	obs.Flow, obs.Direction = model.NormalizeFlow(tuple)
	return obs, true
}
