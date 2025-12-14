package sensor

import (
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestDecodePacketExtractsTCPFields(t *testing.T) {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	ip := &layers.IPv4{
		SrcIP:    []byte{10, 10, 0, 2},
		DstIP:    []byte{10, 30, 0, 2},
		TTL:      50,
		Protocol: layers.IPProtocolTCP,
	}
	tcp := &layers.TCP{
		SrcPort: 12345,
		DstPort: 80,
		SYN:     true,
		Options: []layers.TCPOption{
			{OptionType: layers.TCPOptionKindMSS, OptionData: []byte{0x05, 0x14}}, // 1300
			{OptionType: layers.TCPOptionKindWindowScale, OptionData: []byte{7}},
			{OptionType: layers.TCPOptionKindSACKPermitted},
		},
	}
	tcp.SetNetworkLayerForChecksum(ip)
	eth := &layers.Ethernet{SrcMAC: []byte{1, 2, 3, 4, 5, 6}, DstMAC: []byte{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	packet := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().Timestamp = time.Now()
	obs, ok := decodePacket(packet)
	if !ok {
		t.Fatalf("expected decode ok")
	}
	if obs.TTL != 50 {
		t.Fatalf("ttl=%d", obs.TTL)
	}
	if obs.MSS != 1300 {
		t.Fatalf("mss=%d", obs.MSS)
	}
	if !obs.TCPSyn {
		t.Fatalf("expected syn")
	}
	if !obs.HasSACK || obs.WindowScale != 7 {
		t.Fatalf("options missing")
	}
	if obs.Flow.Proto != "TCP" {
		t.Fatalf("flow proto mismatch")
	}
}

func TestDecodePacketFragmentAndUDP(t *testing.T) {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	ip := &layers.IPv4{
		SrcIP:    []byte{1, 1, 1, 1},
		DstIP:    []byte{2, 2, 2, 2},
		TTL:      32,
		Protocol: layers.IPProtocolUDP,
	}
	udp := &layers.UDP{
		SrcPort: 40000,
		DstPort: 443,
	}
	udp.SetNetworkLayerForChecksum(ip)
	eth := &layers.Ethernet{SrcMAC: []byte{1, 2, 3, 4, 5, 6}, DstMAC: []byte{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload([]byte{0xC1, 0x00, 0x00, 0x00})); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	packet := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().Timestamp = time.Now()
	obs, ok := decodePacket(packet)
	if !ok {
		t.Fatalf("decode failed")
	}
	if !obs.IsUDP {
		t.Fatalf("expected udp")
	}
	if obs.FlowTuple.DstPort != 443 {
		t.Fatalf("dst port mismatch")
	}
}

func TestPayloadPrefixLimited(t *testing.T) {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	ip := &layers.IPv4{
		SrcIP:    []byte{9, 9, 9, 9},
		DstIP:    []byte{8, 8, 8, 8},
		TTL:      30,
		Protocol: layers.IPProtocolUDP,
	}
	udp := &layers.UDP{SrcPort: 50000, DstPort: 1194}
	udp.SetNetworkLayerForChecksum(ip)
	payload := make([]byte, 50)
	for i := range payload {
		payload[i] = byte(i)
	}
	eth := &layers.Ethernet{SrcMAC: []byte{1, 2, 3, 4, 5, 6}, DstMAC: []byte{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	pkt := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	obs, ok := decodePacket(pkt)
	if !ok {
		t.Fatalf("decode failed")
	}
	if len(obs.PayloadPrefix) > 8 {
		t.Fatalf("payload prefix too long: %d", len(obs.PayloadPrefix))
	}
}

func TestDecodePacketFragmentFlag(t *testing.T) {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	ip := &layers.IPv4{
		SrcIP:      []byte{5, 5, 5, 5},
		DstIP:      []byte{6, 6, 6, 6},
		TTL:        60,
		Protocol:   layers.IPProtocolUDP,
		Flags:      layers.IPv4MoreFragments,
		FragOffset: 0,
	}
	udp := &layers.UDP{SrcPort: 5555, DstPort: 80}
	udp.SetNetworkLayerForChecksum(ip)
	eth := &layers.Ethernet{SrcMAC: []byte{1, 2, 3, 4, 5, 6}, DstMAC: []byte{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload([]byte{0x01, 0x02})); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	pkt := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	obs, ok := decodePacket(pkt)
	if !ok {
		t.Fatalf("decode failed")
	}
	if !obs.MoreFragments {
		t.Fatalf("expected fragment metadata")
	}
}
