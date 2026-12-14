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
	// #4666 : l'écouteur 443 passe par borne() ; sans ce déballage, SO_ORIGINAL_DST échouait en silence (C2 non relayé).
	for {
		switch w := c.(type) {
		case *connBornee:
			c = w.Conn
			continue
		case connFlux:
			c = w.Conn
			continue
		}
		break
	}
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

// SBX Vivarium V5 (#4666, Partie B) — TPROXY : contrairement au DNAT (qui perd le PORT d'origine, cf. la marque), le
// hook nft `tproxy` livre le datagramme à la socket locale SANS réécrire la destination ; IP_RECVORIGDSTADDR la rend
// COMPLÈTE (IP:port) en message de contrôle. Nécessite IP_TRANSPARENT (CAP_NET_ADMIN) sur l'écouteur. La réponse réelle
// est renvoyée au clone avec pour SOURCE le nœud interrogé (IP_TRANSPARENT sur une socket liée à cette source), sinon le
// robot DHT la rejette.
const (
	ipTransparent     = 19 // IP_TRANSPARENT
	ipRecvOrigDstAddr = 20 // IP_RECVORIGDSTADDR
	ipOrigDstAddrCmsg = 20 // IP_ORIGDSTADDR (type de message de contrôle, même valeur)
)

// activerTproxy : IP_TRANSPARENT + IP_RECVORIGDSTADDR sur l'écouteur « autre » (UDP) ; un échec (privilège absent,
// noyau ancien) laisse le repli sur la marque (port perdu) et donc pas d'adhésion.
func activerTproxy(pc net.PacketConn) {
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		return
	}
	if raw, err := uc.SyscallConn(); err == nil {
		raw.Control(func(fd uintptr) {
			syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipTransparent, 1)
			syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipRecvOrigDstAddr, 1)
		})
	}
}

// origineDstUDP : destination d'origine COMPLÈTE (IP:port) portée par IP_ORIGDSTADDR (TPROXY), ou faux.
func origineDstUDP(oob []byte) (netip.AddrPort, bool) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == ipOrigDstAddrCmsg && len(m.Data) >= 8 {
			// struct sockaddr_in : famille (2), port (2, réseau), addr (4)
			port := uint16(m.Data[2])<<8 | uint16(m.Data[3])
			ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{m.Data[4], m.Data[5], m.Data[6], m.Data[7]}), port)
			if ap.Addr().IsValid() && port != 0 {
				return ap, true
			}
		}
	}
	return netip.AddrPort{}, false
}

// repondreTransparent : renvoie `rep` au clone (son adresse source sur le pont) avec pour SOURCE `source` (le nœud DHT
// réel interrogé), via une socket IP_TRANSPARENT liée à cette source, pour que le robot l'accepte. Si l'usurpation
// échoue (privilège absent, source invalide), REPLI sur une réponse en clair depuis le puits (repondreUDP d'origine).
func repondreTransparent(pc net.PacketConn, uc *net.UDPConn, src *net.UDPAddr, srcAddr net.Addr, source netip.AddrPort, rep []byte) bool {
	if usurperSource(src, source, rep) {
		return true
	}
	return repondreClair(pc, uc, src, srcAddr, rep)
}

// repondreClair : copie de repondreUDP (origdst_linux.go ne peut appeler une méthode) — réponse en clair au seul émetteur.
func repondreClair(pc net.PacketConn, uc *net.UDPConn, src *net.UDPAddr, srcAddr net.Addr, rep []byte) bool {
	switch {
	case uc != nil && src != nil:
		_, err := uc.WriteToUDP(rep, src)
		return err == nil
	case srcAddr != nil:
		_, err := pc.WriteTo(rep, srcAddr)
		return err == nil
	}
	return false
}

// usurperSource : envoie `rep` au clone avec pour source `source` (IP_TRANSPARENT). Faux si privilège/source absents.
func usurperSource(src *net.UDPAddr, source netip.AddrPort, rep []byte) bool {
	if src == nil || !source.Addr().Is4() {
		return false
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, ipTransparent, 1); err != nil {
		return false
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return false
	}
	sa4 := source.Addr().As4()
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: sa4, Port: int(source.Port())}); err != nil {
		return false
	}
	dst4, ok := netip.AddrFromSlice(src.IP)
	if !ok {
		return false
	}
	da := dst4.Unmap().As4()
	if err := syscall.Sendto(fd, rep, 0, &syscall.SockaddrInet4{Addr: da, Port: src.Port}); err != nil {
		return false
	}
	return true
}
