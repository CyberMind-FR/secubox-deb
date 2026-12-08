// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

//go:build linux

package puits

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
)

// origDstSys : destination d'origine d'un flux TCP redirigé par nft (SO_ORIGINAL_DST, IPv4).
func origDstSys(c net.Conn) (netip.AddrPort, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, errOrigDst
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var ap netip.AddrPort
	var e2 error
	err = raw.Control(func(fd uintptr) {
		const soOriginalDst = 80
		m, err := syscall.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, soOriginalDst)
		if err != nil {
			e2 = err
			return
		}
		b := m.Multiaddr
		ap = netip.AddrPortFrom(netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]}), uint16(b[2])<<8|uint16(b[3]))
	})
	if err != nil {
		return netip.AddrPort{}, err
	}
	return ap, e2
}

// Destination d'origine d'un datagramme TFTP (#4574) : le noyau ne la rend pas pour UDP (SO_ORIGINAL_DST ne sert que
// TCP/SCTP), donc un `tftp -g -r x 203.0.113.9` restait sans cible et allait au puits. La table nft copie l'adresse
// d'origine dans la marque du paquet (`meta mark set ip daddr`, avant la redirection) ; SO_RCVMARK (Linux >= 5.19,
// sans privilège) la remet avec le datagramme, en message de contrôle SOL_SOCKET/SO_MARK.
const soRcvMark = 75

// activerMarque : SO_RCVMARK sur la socket TFTP ; un échec (noyau ancien) laisse le repli sur le dernier nom DNS.
func activerMarque(pc net.PacketConn) {
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		return
	}
	if raw, err := uc.SyscallConn(); err == nil {
		raw.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soRcvMark, 1) })
	}
}

// origineMarque : adresse IPv4 portée par la marque du datagramme (octets de contrôle de ReadMsgUDP), ou faux.
func origineMarque(oob []byte) (netip.Addr, bool) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.Addr{}, false
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_SOCKET && m.Header.Type == syscall.SO_MARK && len(m.Data) >= 4 {
			v := nativeU32(m.Data[:4])
			if v == 0 {
				return netip.Addr{}, false
			}
			return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
		}
	}
	return netip.Addr{}, false
}

// nativeU32 : la marque est un entier dans l'ordre de l'hôte (nft a converti ip daddr par ntoh).
func nativeU32(b []byte) uint32 {
	return binary.NativeEndian.Uint32(b)
}
