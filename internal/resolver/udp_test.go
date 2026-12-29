package resolver

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestLookupWireTypeDiscardsMismatchedDatagrams(t *testing.T) {
	server := newUDPTestServer(t)
	defer server.close()

	done := make(chan error, 1)
	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			done <- err
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			done <- err
			return
		}
		question := message.Questions[0]

		// A valid query packet, a different transaction, a different opcode,
		// and a different question must all be ignored.
		server.udp.WriteToUDP(query, client)
		wrongID := responsePacket(query, message.Header.ID+1, question, nil)
		server.udp.WriteToUDP(wrongID, client)
		wrongOpcode := responsePacket(query, message.Header.ID, question, nil)
		binary.BigEndian.PutUint16(wrongOpcode[2:4], binary.BigEndian.Uint16(wrongOpcode[2:4])|0x0800)
		server.udp.WriteToUDP(wrongOpcode, client)
		wrongQuestion := question
		wrongQuestion.Type = dnsTypeAAAA
		malformedWrongQuestion := append(responsePacket(query, message.Header.ID, wrongQuestion, nil), 0xff)
		server.udp.WriteToUDP(malformedWrongQuestion, client)

		answer := makeRecord(question.Name, dnsTypeA, net.IPv4(192, 0, 2, 10).To4())
		_, err = server.udp.WriteToUDP(responsePacket(query, message.Header.ID, question, []Record{answer}), client)
		done <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := lookupWireType(ctx, server.addr(), "example.com", dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || !addrs[0].IP.Equal(net.IPv4(192, 0, 2, 10)) {
		t.Fatalf("addresses = %v", addrs)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestLookupWireTypeRejectsDatagramsFromWrongSource(t *testing.T) {
	server := newUDPTestServer(t)
	defer server.close()
	spoof, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer spoof.Close()

	done := make(chan error, 1)
	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			done <- err
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			done <- err
			return
		}
		question := message.Questions[0]
		answer := makeRecord(question.Name, dnsTypeA, net.IPv4(192, 0, 2, 11).To4())
		packet := responsePacket(query, message.Header.ID, question, []Record{answer})
		if _, err := spoof.WriteToUDP(packet, client); err != nil {
			done <- err
			return
		}
		_, err = server.udp.WriteToUDP(packet, client)
		done <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := lookupWireType(ctx, server.addr(), "example.com", dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || !addrs[0].IP.Equal(net.IPv4(192, 0, 2, 11)) {
		t.Fatalf("addresses = %v", addrs)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestLookupWireTypeRetransmitsDroppedUDPQuery(t *testing.T) {
	server := newUDPTestServer(t)
	defer server.close()

	done := make(chan error, 1)
	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			done <- err
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			done <- err
			return
		}
		query2, client2, err := server.readQuery()
		if err != nil {
			done <- err
			return
		}
		if string(query) != string(query2) || !client.IP.Equal(client2.IP) || client.Port != client2.Port {
			done <- errors.New("retransmission changed the query or client")
			return
		}
		question := message.Questions[0]
		answer := makeRecord(question.Name, dnsTypeA, net.IPv4(192, 0, 2, 12).To4())
		_, err = server.udp.WriteToUDP(responsePacket(query2, message.Header.ID, question, []Record{answer}), client2)
		done <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := lookupWireType(ctx, server.addr(), "example.com", dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || !addrs[0].IP.Equal(net.IPv4(192, 0, 2, 12)) {
		t.Fatalf("addresses = %v", addrs)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestLookupWireTypeRetransmitsAfterMalformedMatchingResponse(t *testing.T) {
	server := newUDPTestServer(t)
	defer server.close()

	done := make(chan error, 1)
	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			done <- err
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			done <- err
			return
		}
		question := message.Questions[0]
		malformed := append(responsePacket(query, message.Header.ID, question, nil), 0xff)
		if _, err := server.udp.WriteToUDP(malformed, client); err != nil {
			done <- err
			return
		}

		query2, client2, err := server.readQuery()
		if err != nil {
			done <- err
			return
		}
		if string(query) != string(query2) || !client.IP.Equal(client2.IP) || client.Port != client2.Port {
			done <- errors.New("retransmission changed the query or client")
			return
		}
		answer := makeRecord(question.Name, dnsTypeA, net.IPv4(192, 0, 2, 14).To4())
		_, err = server.udp.WriteToUDP(responsePacket(query2, message.Header.ID, question, []Record{answer}), client2)
		done <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := lookupWireType(ctx, server.addr(), "example.com", dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || !addrs[0].IP.Equal(net.IPv4(192, 0, 2, 14)) {
		t.Fatalf("addresses = %v", addrs)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestLookupWireTypeAcceptsResponseAfterMalformedMatchingBurst(t *testing.T) {
	server := newUDPTestServer(t)
	defer server.close()

	done := make(chan error, 1)
	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			done <- err
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			done <- err
			return
		}
		question := message.Questions[0]
		malformed := append(responsePacket(query, message.Header.ID, question, nil), 0xff)
		for range 8 {
			if _, err := server.udp.WriteToUDP(malformed, client); err != nil {
				done <- err
				return
			}
		}
		answer := makeRecord(question.Name, dnsTypeA, net.IPv4(192, 0, 2, 15).To4())
		_, err = server.udp.WriteToUDP(responsePacket(query, message.Header.ID, question, []Record{answer}), client)
		done <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := lookupWireType(ctx, server.addr(), "example.com", dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || !addrs[0].IP.Equal(net.IPv4(192, 0, 2, 15)) {
		t.Fatalf("addresses = %v", addrs)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestQuerySystemTypeDetailedReportsTCPFallback(t *testing.T) {
	for _, cutRecords := range []bool{false, true} {
		t.Run(fmt.Sprintf("cut records %t", cutRecords), func(t *testing.T) {
			server, tcp := newUDPAndTCPTestServer(t)
			defer server.close()
			defer tcp.Close()

			done := make(chan error, 1)
			go func() {
				query, client, err := server.readQuery()
				if err != nil {
					done <- err
					return
				}
				message, err := DecodeMessage(query)
				if err != nil {
					done <- err
					return
				}
				truncated := responsePacket(query, message.Header.ID, message.Questions[0], nil)
				binary.BigEndian.PutUint16(truncated[2:4], binary.BigEndian.Uint16(truncated[2:4])|0x0200)
				if cutRecords {
					// The datagram was cut before its records: the header claims
					// three answers, and the body does not decode.
					binary.BigEndian.PutUint16(truncated[6:8], 3)
				}
				if _, err := server.udp.WriteToUDP(truncated, client); err != nil {
					done <- err
					return
				}

				connection, err := tcp.AcceptTCP()
				if err != nil {
					done <- err
					return
				}
				defer connection.Close()
				var length [2]byte
				if _, err := io.ReadFull(connection, length[:]); err != nil {
					done <- err
					return
				}
				tcpQuery := make([]byte, int(binary.BigEndian.Uint16(length[:])))
				if _, err := io.ReadFull(connection, tcpQuery); err != nil {
					done <- err
					return
				}
				tcpMessage, err := DecodeMessage(tcpQuery)
				if err != nil {
					done <- err
					return
				}
				if tcpMessage.Header.ID != message.Header.ID {
					done <- errors.New("TCP fallback changed transaction ID")
					return
				}
				answer := makeRecord(tcpMessage.Questions[0].Name, dnsTypeA, net.IPv4(192, 0, 2, 13).To4())
				response := responsePacket(tcpQuery, tcpMessage.Header.ID, tcpMessage.Questions[0], []Record{answer})
				binary.BigEndian.PutUint16(length[:], uint16(len(response)))
				if _, err := connection.Write(length[:]); err != nil {
					done <- err
					return
				}
				_, err = connection.Write(response)
				done <- err
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			records, metadata, err := QuerySystemTypeDetailed(ctx, SystemResolverPolicy{
				Nameservers: []string{server.addr()},
				Attempts:    1,
				Timeout:     time.Second,
			}, "example.com", dnsTypeA)
			if err != nil {
				t.Fatal(err)
			}
			if len(records) != 1 || !net.IP(records[0].RData).Equal(net.IPv4(192, 0, 2, 13)) {
				t.Fatalf("records = %v", records)
			}
			if metadata.Server != server.addr() || metadata.Transport != TransportTCP || !metadata.TCPFallback || metadata.Attempts != 1 || metadata.Duration < 0 {
				t.Fatalf("query metadata = %+v, want successful TCP fallback from %s", metadata, server.addr())
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLookupUDPMessageReportsFailedTCPFallback(t *testing.T) {
	server, tcp := newUDPAndTCPTestServer(t)
	defer server.close()
	defer tcp.Close()

	done := make(chan error, 1)
	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			done <- err
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			done <- err
			return
		}
		truncated := responsePacket(query, message.Header.ID, message.Questions[0], nil)
		binary.BigEndian.PutUint16(truncated[2:4], binary.BigEndian.Uint16(truncated[2:4])|0x0200)
		if _, err := server.udp.WriteToUDP(truncated, client); err != nil {
			done <- err
			return
		}

		connection, err := tcp.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		_ = connection.Close()
		done <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, fallback, err := LookupUDPMessage(ctx, server.addr(), "example.com", dnsTypeA)
	if err == nil || !strings.Contains(err.Error(), "DNS TCP fallback") {
		t.Fatalf("error = %v, want failed TCP fallback", err)
	}
	if !fallback {
		t.Fatal("fallback = false, want attempted TCP fallback")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestLookupWireTypePreservesMatchingSERVFAIL(t *testing.T) {
	server := newUDPTestServer(t)
	defer server.close()
	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			return
		}
		response := responsePacket(query, message.Header.ID, message.Questions[0], nil)
		flags := binary.BigEndian.Uint16(response[2:4])
		binary.BigEndian.PutUint16(response[2:4], (flags&0xfff0)|2)
		_, _ = server.udp.WriteToUDP(response, client)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := lookupWireType(ctx, server.addr(), "example.com", dnsTypeA)
	if err == nil || !strings.Contains(err.Error(), "ServFail") {
		t.Fatalf("error = %v, want ServFail", err)
	}
}

type udpTestServer struct {
	udp *net.UDPConn
}

func newUDPTestServer(t *testing.T) *udpTestServer {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	return &udpTestServer{udp: conn}
}

// newUDPAndTCPTestServer returns UDP and TCP listeners that share a port, which
// the fallback tests need. The kernel selects a port for one protocol only, and
// the other protocol can refuse it: another test can use the port, or Windows
// can reserve it. Windows reserves blocks of ports for each protocol, so the
// protocol that selects the port changes with each attempt.
func newUDPAndTCPTestServer(t *testing.T) (*udpTestServer, *net.TCPListener) {
	t.Helper()
	var err error
	for attempt := range 100 {
		addr := net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
		var udp *net.UDPConn
		var tcp *net.TCPListener
		if attempt%2 == 0 {
			if tcp, err = net.ListenTCP("tcp4", &addr); err != nil {
				continue
			}
			addr.Port = tcp.Addr().(*net.TCPAddr).Port
			if udp, err = net.ListenUDP("udp4", (*net.UDPAddr)(&addr)); err != nil {
				_ = tcp.Close()
				continue
			}
		} else {
			if udp, err = net.ListenUDP("udp4", (*net.UDPAddr)(&addr)); err != nil {
				continue
			}
			addr.Port = udp.LocalAddr().(*net.UDPAddr).Port
			if tcp, err = net.ListenTCP("tcp4", &addr); err != nil {
				_ = udp.Close()
				continue
			}
		}
		return &udpTestServer{udp: udp}, tcp
	}
	t.Fatalf("could not listen on matching UDP and TCP ports: %v", err)
	return nil, nil
}

func (s *udpTestServer) addr() string { return s.udp.LocalAddr().String() }

func (s *udpTestServer) readQuery() ([]byte, *net.UDPAddr, error) {
	if err := s.udp.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return nil, nil, err
	}
	packet := make([]byte, maxDNSWirePacket+1)
	n, client, err := s.udp.ReadFromUDP(packet)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(nil), packet[:n]...), client, nil
}

func (s *udpTestServer) close() { _ = s.udp.Close() }

func TestLookupWireTypeReportsMalformedResponseInsteadOfTimeout(t *testing.T) {
	server := newUDPTestServer(t)
	defer server.close()

	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			return
		}
		// A matching response whose single answer is missing.
		malformed := responsePacket(query, message.Header.ID, message.Questions[0], nil)
		binary.BigEndian.PutUint16(malformed[6:8], 1)
		_, _ = server.udp.WriteToUDP(malformed, client)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := lookupWireType(ctx, server.addr(), "example.com", dnsTypeA)
	if err == nil || !strings.Contains(err.Error(), "invalid DNS UDP response") {
		t.Fatalf("lookupWireType() error = %v, want the decode error", err)
	}
}

func TestLookupUDPMessageRejectsTruncatedTCPResponse(t *testing.T) {
	server, tcp := newUDPAndTCPTestServer(t)
	defer server.close()
	defer tcp.Close()

	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			return
		}
		cut := func(packet []byte) []byte {
			// TC=1, and the header claims three answers that are missing.
			binary.BigEndian.PutUint16(packet[2:4], binary.BigEndian.Uint16(packet[2:4])|0x0200)
			binary.BigEndian.PutUint16(packet[6:8], 3)
			return packet
		}
		_, _ = server.udp.WriteToUDP(cut(responsePacket(query, message.Header.ID, message.Questions[0], nil)), client)
		connection, err := tcp.AcceptTCP()
		if err != nil {
			return
		}
		defer connection.Close()
		var length [2]byte
		if _, err := io.ReadFull(connection, length[:]); err != nil {
			return
		}
		tcpQuery := make([]byte, int(binary.BigEndian.Uint16(length[:])))
		if _, err := io.ReadFull(connection, tcpQuery); err != nil {
			return
		}
		response := cut(responsePacket(tcpQuery, message.Header.ID, message.Questions[0], nil))
		binary.BigEndian.PutUint16(length[:], uint16(len(response)))
		_, _ = connection.Write(append(length[:], response...))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	message, fallback, err := LookupUDPMessage(ctx, server.addr(), "example.com", dnsTypeA)
	if err == nil {
		t.Fatalf("LookupUDPMessage() = %+v, want an error for a malformed TCP response", message)
	}
	if !fallback {
		t.Fatal("LookupUDPMessage() did not report the TCP fallback")
	}
}
